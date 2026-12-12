//! The explorer's reader: follows one node's chain over the encrypted link and writes each block as a file of
//! JSON, for a database that shows the chain to people. It speaks the messages of `crates/peer` as a peer with
//! no chain to give (spec: "Network") and is no part of the protocol.
//!
//! It checks that headers follow each other and that a block is its header's. The work it does not check: it
//! asks a node its operator runs, which has.

use std::fmt::Write as _;
use std::io::{self, ErrorKind};
use std::net::TcpStream;
use std::path::Path;
use std::time::Duration;

use chain::Header;
use coinbase::Made;
use hash::{Digest, Tag, hash};
use keys::TAddr;
use link::{Open, Seal};
use peer::Message;
use state::Block;

/// How long the node may take to answer.
const WAIT: Duration = Duration::from_secs(60);
/// Between two questions about a chain that has not grown.
const PAUSE: Duration = Duration::from_secs(10);
/// Blocks at the chain's end whose IDs are kept, to find where another chain leaves this one: what one
/// question for headers can name.
const KEPT: usize = 64;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [node, to] = &args[..] else {
        eprintln!("explorer <node address> <directory>");
        std::process::exit(2);
    };
    let to = Path::new(to);
    let (mut known, mut bonds) = kept(to);
    loop {
        if let Err(error) = follow(node, to, &mut known, &mut bonds) {
            eprintln!("{node}: {error}");
        }
        std::thread::sleep(PAUSE);
    }
}

/// A block at the chain's end: its height, its ID, and the relays' pool after it.
type End = (u64, Digest, u64);

/// A relay's bond as the chain registered it: the height of its block, the output, the height it ends at, the
/// relay's name and the address its pay goes to.
#[derive(Clone, PartialEq, Debug)]
struct Bond {
    height: u64,
    at: (Digest, u32),
    until: u64,
    name: [u8; 32],
    owner: TAddr,
}

/// Asks the node at `node` for its chain after `known`, for as long as the link holds, and writes each block
/// into `to` under its height: a block that replaces another takes its file. `bonds` are the relays registered
/// on that chain, which the reader keeps to follow their pool and pay as every node does (`state::State`): no
/// transaction carries them.
fn follow(node: &str, to: &Path, known: &mut Vec<End>, bonds: &mut Vec<Bond>) -> io::Result<()> {
    let mut link = Link::connect(node)?;
    loop {
        let recent = known.iter().rev().map(|(_, id, _)| *id).collect();
        let headers =
            link.ask(
                &Message::GetHeaders(recent),
                |answer| if let Message::Headers(h) = answer { Some(h) } else { None },
            )?;
        let more = headers.len() == peer::BATCH;
        for header in headers {
            let id = header.id();
            known.truncate(place(known, &header).ok_or(ErrorKind::InvalidData)?);
            let block = link.ask(&Message::GetLight(id), |answer| match answer {
                Message::Light(block) => Some(Some(block)),
                Message::Missing(_) => Some(None),
                _ => None,
            })?;
            let block = block.filter(|block| block.header == header && block.rooted()).ok_or(ErrorKind::InvalidData)?;
            bonds.retain(|bond| bond.height < header.height);
            let pool = known.last().map_or(0, |(_, _, pool)| *pool);
            let (relays, pool) = relays(&block, pool, bonds);
            let file = to.join(format!("{}.json", header.height));
            std::fs::write(file.with_extension("new"), json(&block, &id, link.protocol, &relays))?;
            std::fs::rename(file.with_extension("new"), file)?;
            known.push((header.height, id, pool));
            let past = known.len().saturating_sub(KEPT);
            known.drain(..past);
            bonds.retain(|bond| bond.until + KEPT as u64 > header.height);
            keep(to, known, bonds)?;
        }
        if !more {
            std::thread::sleep(PAUSE);
        }
    }
}

/// How many of `known`, the end of the chain read so far, stay under `header`: those up to the block it
/// follows, or none if it is the chain's first block. `None` if it follows nothing known.
fn place(known: &[End], header: &Header) -> Option<usize> {
    let after = known.iter().position(|(_, id, _)| *id == header.prev).map(|at| at + 1);
    after.or((header.height == 0 || known.is_empty()).then_some(0))
}

/// The encrypted link to the node.
struct Link {
    stream: TcpStream,
    seal: Seal,
    open: Open,
    /// The protocol the node says it runs in its first message (`Message::Am`); 0 until it has said.
    protocol: u32,
}

impl Link {
    fn connect(node: &str) -> io::Result<Link> {
        let mut stream = TcpStream::connect(node)?;
        stream.set_read_timeout(Some(WAIT))?;
        stream.set_write_timeout(Some(WAIT))?;
        let mut randomness = [0; 64];
        getrandom::fill(&mut randomness).map_err(|_| ErrorKind::Other)?;
        let (seal, open) = link::connect(&mut stream, randomness)?;
        Ok(Link { stream, seal, open, protocol: 0 })
    }

    /// Sends `message` and waits for the answer `wanted` picks. The node's question about this side's chain is
    /// answered with no headers; anything else it says meanwhile is passed over.
    fn ask<T>(&mut self, message: &Message, wanted: impl Fn(Message) -> Option<T>) -> io::Result<T> {
        self.seal.send(&mut self.stream, &message.encode())?;
        loop {
            match Message::decode(&self.open.receive(&mut self.stream)?).ok_or(ErrorKind::InvalidData)? {
                Message::GetHeaders(_) => self.seal.send(&mut self.stream, &Message::Headers(vec![]).encode())?,
                Message::Am(_, _, protocol) => self.protocol = protocol,
                answer => {
                    if let Some(wanted) = wanted(answer) {
                        return Ok(wanted);
                    }
                }
            }
        }
    }
}

/// What block `block` set aside for the relays and paid them, by the rules every node applies (`state::State`),
/// with the pool before it at `pool`; adds the relays it registers to `bonds`. Returns that and the pool after it.
fn relays(block: &Block, pool: u64, bonds: &mut Vec<Bond>) -> (Relays, u64) {
    let height = block.header.height;
    let registered: Vec<&Bond> = bonds.iter().filter(|bond| bond.until > height).collect();
    let share = money::relay_share(height, registered.len() as u64);
    let owners: Vec<_> = registered.iter().map(|bond| (bond.at, bond.owner)).collect();
    let (made, after) = coinbase::relay_pay(height, pool + share, &owners);
    let paid = made.into_iter().zip(&registered).map(|(coin, bond)| (coin, bond.name)).collect();
    for tx in &block.txs {
        if let Some(relay) = &tx.relay {
            let at = (tx.id(), u32::from(relay.bond));
            bonds.push(Bond { height, at, until: relay.until, name: relay.name, owner: relay.owner });
        }
    }
    (Relays { share, pool: after, paid }, after)
}

/// A block's part in the relays' pay: what it set aside, the pool after it, and the coins it paid with the name of
/// each relay paid.
struct Relays {
    share: u64,
    pool: u64,
    paid: Vec<(Made, [u8; 32])>,
}

/// The block as JSON: what anyone may know of it. A shielded transaction shows how many notes it spends and
/// makes, its fee and its transparent part, and no more is on the chain. Amounts are in the smallest unit; the
/// nonce is text, since it need not fit the numbers of JSON's readers. `bytes` counts each proof as its hash.
/// `merged` says a Monero block carries the work; `protocol` is the one the node it came from runs. `treasury` is
/// the coin every node makes for the treasury at this height, which no transaction carries (`coinbase::treasury`),
/// and `treasury_to` its address as text. Each transparent output is its value and address; a relay's registration
/// is the relay's name, which output is its bond, the address the bond returns to and the height it may.
/// `relay_share` is what the block set aside for the relays, `relay_pool` what the pool holds after it, and
/// `relay_paid` the coins it paid them, which no transaction carries either.
fn json(block: &Block, id: &Digest, protocol: u32, relays: &Relays) -> String {
    let Header { version, height, prev, time, difficulty, nonce, aux, .. } = &block.header;
    let merged = !aux.is_empty();
    let (coin, share) =
        coinbase::treasury(*height).map_or((String::new(), 0), |((id, _), coin)| (hex(&id), coin.value));
    let reward: u64 = block.coinbase.rewards.iter().map(|reward| reward.value).sum();
    let fees: u64 = block.txs.iter().map(|tx| tx.fee).sum();
    let mut out = format!(
        "{{\"height\":{height},\"id\":\"{}\",\"prev\":\"{}\",\"time\":{time},\"difficulty\":{difficulty},\
         \"nonce\":\"{nonce}\",\"version\":{version},\"bytes\":{},\"reward\":{reward},\"fees\":{fees},\
         \"merged\":{merged},\"protocol\":{protocol},\"treasury\":{share},\"treasury_coin\":\"{coin}\",\
         \"treasury_to\":\"{}\",\"relay_share\":{},\"relay_pool\":{},\"relay_paid\":[{}],\"txs\":[",
        hex(id),
        hex(prev),
        block.encode().len(),
        t_text(&coinbase::TREASURY),
        relays.share,
        relays.pool,
        relays
            .paid
            .iter()
            .map(|(((coin, _), out), name)| format!(
                "{{\"coin\":\"{}\",\"name\":\"{}\",\"value\":{},\"to\":\"{}\"}}",
                hex(coin),
                hex(name),
                out.value,
                t_text(&out.t_addr)
            ))
            .collect::<Vec<_>>()
            .join(","),
    );
    for (at, tx) in block.txs.iter().enumerate() {
        let spent: Vec<String> = tx
            .t_inputs
            .iter()
            .map(|input| format!("{{\"tx\":\"{}\",\"index\":{}}}", hex(&input.tx), input.index))
            .collect();
        let made: Vec<String> = tx
            .t_outputs
            .iter()
            .map(|output| format!("{{\"value\":{},\"to\":\"{}\"}}", output.value, t_text(&output.t_addr)))
            .collect();
        let relay = tx.relay.map_or("null".to_string(), |relay| {
            format!(
                "{{\"name\":\"{}\",\"bond\":{},\"owner\":\"{}\",\"until\":{}}}",
                hex(&relay.name),
                relay.bond,
                t_text(&relay.owner),
                relay.until
            )
        });
        let _ = write!(
            out,
            "{}{{\"id\":\"{}\",\"inputs\":{},\"outputs\":{},\"fee\":{},\"t_in\":[{}],\"t_out\":[{}],\"relay\":{relay}}}",
            if at == 0 { "" } else { "," },
            hex(&tx.id()),
            tx.nullifiers.len(),
            tx.outputs.len(),
            tx.fee,
            spent.join(","),
            made.join(","),
        );
    }
    out + "]}\n"
}

/// A transparent address as the wallet writes it (`wallet::t_text`, which this reader does not link for a few
/// lines): the network's prefix and `t`, then the address and an eight-byte checksum over the network, the kind
/// and the address, jumbled, in hex.
fn t_text(t_addr: &[u8]) -> String {
    let check = hash(Tag::Check, &[tx::NETWORK, b"t", t_addr]);
    let mut all = [t_addr, &check[..8]].concat();
    hash::jumble(&mut all, false);
    let test = tx::NETWORK.strip_prefix(b"null0z testnet ").map(String::from_utf8_lossy);
    format!("nlz{}t{}", test.map_or(String::new(), |number| format!("t{number}")), hex(&all))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    })
}

/// The files of the chain's end in `to`: `end`, a height, an ID and the relays' pool after it a line, oldest
/// first; `relays`, a bond a line.
fn keep(to: &Path, known: &[End], bonds: &[Bond]) -> io::Result<()> {
    let end = known.iter().fold(String::new(), |mut lines, (height, id, pool)| {
        let _ = writeln!(lines, "{height} {} {pool}", hex(id));
        lines
    });
    let relays = bonds.iter().fold(String::new(), |mut lines, bond| {
        let Bond { height, at: (tx, index), until, name, owner } = bond;
        let _ = writeln!(lines, "{height} {} {index} {until} {} {}", hex(tx), hex(name), hex(owner));
        lines
    });
    std::fs::write(to.join("relays.new"), relays)?;
    std::fs::rename(to.join("relays.new"), to.join("relays"))?;
    std::fs::write(to.join("end.new"), end)?;
    std::fs::rename(to.join("end.new"), to.join("end"))
}

/// What [`keep`] wrote, or nothing if the files are not there or not its: the chain is then read from its first
/// block.
fn kept(to: &Path) -> (Vec<End>, Vec<Bond>) {
    let end = |line: &str| match line.split(' ').collect::<Vec<_>>()[..] {
        [height, id, pool] => Some((height.parse().ok()?, bytes(id)?.try_into().ok()?, pool.parse().ok()?)),
        _ => None,
    };
    let bond = |line: &str| match line.split(' ').collect::<Vec<_>>()[..] {
        [height, tx, index, until, name, owner] => Some(Bond {
            height: height.parse().ok()?,
            at: (bytes(tx)?.try_into().ok()?, index.parse().ok()?),
            until: until.parse().ok()?,
            name: bytes(name)?.try_into().ok()?,
            owner: bytes(owner)?.try_into().ok()?,
        }),
        _ => None,
    };
    let read = |name| std::fs::read_to_string(to.join(name)).ok();
    let known: Option<Vec<End>> = read("end").and_then(|text| text.lines().map(end).collect());
    let bonds: Option<Vec<Bond>> = read("relays").and_then(|text| text.lines().map(bond).collect());
    known.zip(bonds).unwrap_or_default()
}

/// The bytes `text` gives in hex, or `None` if it is not hex.
fn bytes(text: &str) -> Option<Vec<u8>> {
    (0..text.len() / 2).map(|at| u8::from_str_radix(text.get(2 * at..2 * at + 2)?, 16).ok()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_treasury_is_written_as_the_wallet_writes_it() {
        assert_eq!(t_text(&coinbase::TREASURY), wallet::t_text(&coinbase::TREASURY));
    }

    fn header(height: u64, prev: Digest) -> Header {
        Header { version: 1, height, prev, time: 0, difficulty: 1, tree: [0; 64], txs: [0; 64], nonce: 0, aux: vec![] }
    }

    #[test]
    fn a_header_keeps_the_blocks_up_to_the_one_it_follows() {
        let known = [(1, [1; 64], 0), (2, [2; 64], 0), (3, [3; 64], 0)];
        assert_eq!(place(&known, &header(4, [3; 64])), Some(3));
        assert_eq!(place(&known, &header(3, [2; 64])), Some(2), "another third block replaces the third");
        assert_eq!(place(&known, &header(0, [0; 64])), Some(0), "a chain read from its first block");
        assert_eq!(place(&known, &header(9, [8; 64])), None, "a header that follows nothing known");
        assert_eq!(place(&[], &header(9, [8; 64])), Some(0));
    }

    #[test]
    fn the_end_of_the_chain_is_read_back_as_written() {
        let to = std::env::temp_dir().join(format!("coin-explorer-{}", std::process::id()));
        std::fs::create_dir_all(&to).unwrap();
        assert_eq!(kept(&to), (vec![], vec![]));
        let known = vec![(7, [0xab; 64], 0), (8, [0x01; 64], 1_234)];
        let bonds = vec![Bond { height: 5, at: ([3; 64], 1), until: 900, name: [4; 32], owner: [5; 128] }];
        keep(&to, &known, &bonds).unwrap();
        assert_eq!(kept(&to), (known, bonds));
        std::fs::remove_dir_all(&to).unwrap();
    }
}

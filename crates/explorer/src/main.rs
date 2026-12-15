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
use hash::Digest;
use keys::TAddr;
use link::{Open, Seal};
use peer::Message;
use state::Block;
use tx::address::t_text;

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
type End = (u64, Digest, u64, u64, coinbase::Checks);

/// An output that is part of a relay's bond, as the chain counts it: the bond itself, a coin that came to the
/// bond's address (`coinbase::home`), or a channel its hub split off it. The height of its block, the output, the
/// height the bond's term ends, the relay's name, the address it comes back to, what it holds, whether it is a
/// channel, and the height of the block that spent it, 0 while unspent.
#[derive(Clone, PartialEq, Debug)]
struct Bond {
    height: u64,
    at: (Digest, u32),
    until: u64,
    name: [u8; 32],
    owner: TAddr,
    value: u64,
    channel: bool,
    spent: u64,
    term: u64,
    posted: u64,
}

/// Asks the node at `node` for its chain after `known`, for as long as the link holds, and writes each block
/// into `to` under its height: a block that replaces another takes its file. `bonds` are the relays registered
/// on that chain, which the reader keeps to follow their pool and pay as every node does (`state::State`): no
/// transaction carries them.
fn follow(node: &str, to: &Path, known: &mut Vec<End>, bonds: &mut Vec<Bond>) -> io::Result<()> {
    let mut link = Link::connect(node)?;
    loop {
        let recent = known.iter().rev().map(|(_, id, ..)| *id).collect();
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
            bonds.iter_mut().filter(|bond| bond.spent >= header.height).for_each(|bond| bond.spent = 0);
            let start = (0, money::BOND, coinbase::Checks::default());
            let (pool, mut bond, mut checks) =
                known.last().map_or(start, |(_, _, pool, bond, checks)| (*pool, *bond, checks.clone()));
            let (relays, pool) = relays(&block, pool, &mut bond, &mut checks, bonds);
            let file = to.join(format!("{}.json", header.height));
            std::fs::write(file.with_extension("new"), json(&block, &id, link.protocol, &relays))?;
            std::fs::rename(file.with_extension("new"), file)?;
            known.push((header.height, id, pool, bond, checks));
            let past = known.len().saturating_sub(KEPT);
            known.drain(..past);
            let gone = |height: u64| height + KEPT as u64 <= header.height;
            bonds.retain(|bond| !gone(bond.until) && (bond.spent == 0 || !gone(bond.spent)));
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
    let after = known.iter().position(|(_, id, ..)| *id == header.prev).map(|at| at + 1);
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
/// with the pool before it at `pool`; marks the registered outputs it spends and adds those it registers to
/// `bonds`. Returns that and the pool after it.
fn relays(
    block: &Block,
    pool: u64,
    bond: &mut u64,
    checks: &mut coinbase::Checks,
    bonds: &mut Vec<Bond>,
) -> (Relays, u64) {
    let height = block.header.height;
    let held = bonds.iter().filter(|bond| bond.spent == 0 && bond.until > height);
    let outputs = held.clone().map(|b| ((b.at, b.name, b.until, b.owner, b.term, b.posted), b.value, !b.channel));
    let registered = coinbase::registered(height, outputs);
    // A proved wrong's pay taken back joins the pool with the block's share (`state` checks it).
    // Checked: the node's block holds these, but a reader that panics on one stops (audit #177).
    let taken = block.wrongs.iter().try_fold(0u64, |sum, wrong| sum.checked_add(wrong.taken));
    let share = taken.and_then(|taken| money::relay_share(height).checked_add(taken)).unwrap_or(u64::MAX);
    let names: Vec<_> = registered.iter().map(|(relay, _)| relay.1).collect();
    checks.take(height, &block.header.id(), &names, &block.reports); // the node checked them
    checks.hold(height, &registered);
    let paid = coinbase::bonds(height, &registered, checks);
    let (made, after) = coinbase::relay_pay(height, pool.saturating_add(share), *bond, &paid, checks);
    let in_force = std::mem::replace(bond, coinbase::next_bond(height, *bond, &paid));
    let stakes = registered
        .iter()
        .map(|relay| {
            let own: Vec<&Bond> = held.clone().filter(|bond| bond.name == relay.0.1).collect();
            let channels = own.iter().filter(|bond| bond.channel).map(|bond| bond.value).sum();
            (relay.0.1, own.iter().map(|bond| bond.value).sum(), channels, relay.0.2)
        })
        .collect();
    let mut coins: Vec<((Digest, u32), u64, TAddr)> = Vec::new();
    for tx in &block.txs {
        for input in &tx.t_inputs {
            if let Some(bond) = bonds.iter_mut().find(|bond| bond.spent == 0 && bond.at == (input.tx, input.index)) {
                bond.spent = height;
            }
        }
        if let Some(relay) = &tx.relay {
            let (at, value) = (
                (tx.id(), u32::from(relay.bond)),
                tx.t_outputs.get(usize::from(relay.bond)).map_or(0, |out| out.value),
            );
            let (until, name, owner, channel) = (relay.until, relay.name, relay.owner, relay.receiver.is_some());
            // Split off a bond it spends, it keeps that bond's term and what it had to post, as the state reckons it.
            let split = bonds.iter().find(|bond| {
                bond.spent == height
                    && tx.t_inputs.iter().any(|input| (input.tx, input.index) == bond.at)
                    && (bond.name, bond.until) == (name, until)
            });
            let (term, posted) =
                split.map_or((until.saturating_sub(height), in_force), |bond| (bond.term, bond.posted));
            bonds.push(Bond { height, at, until, name, owner, value, channel, spent: 0, term, posted });
        }
        coins.extend((0u32..).zip(&tx.t_outputs).map(|(index, out)| ((tx.id(), index), out.value, out.t_addr)));
    }
    // Coins that come to a bond's address are the bond's (`coinbase::home`), as the state counts them: a bond spent
    // here counts too, raised in place; relay pay does not.
    let homes: Vec<(TAddr, Bond)> = bonds
        .iter()
        .filter(|bond| bond.spent == 0 || bond.spent == height)
        .map(|bond| (coinbase::home(&bond.name, bond.until, &bond.owner), bond.clone()))
        .collect();
    for (at, value, t_addr) in coins {
        let bond = homes.iter().find(|(home, _)| *home == t_addr).map(|(_, bond)| bond.clone());
        if let Some(bond) = bond.filter(|_| !bonds.iter().any(|known| known.at == at)) {
            bonds.push(Bond { height, at, value, channel: false, spent: 0, ..bond });
        }
    }
    let paid = made;
    (Relays { share: money::relay_share(height), pool: after, paid, stakes }, after)
}

/// A block's part in the relays' pay: what it set aside (pay a proved wrong takes back is not new), the pool after
/// it, the coins it paid with the name of each relay paid, and the relays registered as it came, each with its
/// bond's total, how much of it is out in channels, and the height its term ends.
struct Relays {
    share: u64,
    pool: u64,
    paid: Vec<(Made, [u8; 32])>,
    stakes: Vec<([u8; 32], u64, u64, u64)>,
}

/// The block as JSON: what anyone may know of it. A shielded transaction shows how many notes it spends and
/// makes, its fee and its transparent part, and no more is on the chain. Amounts are in the smallest unit; the
/// nonce is text, since it need not fit the numbers of JSON's readers. `bytes` counts each proof as its hash.
/// `merged` says a Monero block carries the work; `protocol` is the one the node it came from runs. `treasury` is
/// the treasury's share of this block, and `treasury_coin` the treasury's coin that vests at it, which every node
/// makes and no transaction carries (`coinbase::vested`), `treasury_vested` that coin's value, and `treasury_to` its
/// address as text. `reward` is the miner's, notes and coins in the open together, and `mined` the coins in the open,
/// which no transaction carries either (`coinbase::public`). A transaction's `pool` is the pool it pays in and
/// `moved` the value of each note it moves to the newest, which the chain shows. A transparent input spent by k of n
/// members' signatures carries `k` and `n`. Each transparent output is its value and address; a relay's registration
/// is the relay's name, which output is its bond, the address the bond returns to and the height it may.
/// A hub's channel registered for its relay also names its `receiver`. `relay_share` is what the block set aside
/// for the relays, `relay_pool` what the pool holds after it, `relay_paid` the coins it paid them, which no
/// transaction carries either, and `relays` the relays registered as it came: each one's bond, how much of it is
/// in channels, and the height its term ends.
fn json(block: &Block, id: &Digest, protocol: u32, relays: &Relays) -> String {
    let Header { version, height, prev, time, difficulty, nonce, aux, .. } = &block.header;
    let merged = !aux.is_empty();
    let share = money::treasury(*height);
    let coin = coinbase::vested(*height).map_or(String::new(), |((id, _), _)| hex(&id));
    let public = coinbase::public(&block.coinbase);
    let reward: u64 = block.coinbase.rewards.iter().map(|reward| reward.value).sum::<u64>()
        + public.iter().map(|(_, out)| out.value).sum::<u64>();
    let vested = coinbase::vested(*height).map_or(0, |(_, out)| out.value);
    let fees: u64 = block.txs.iter().map(|tx| tx.fee).sum();
    let mut out = format!(
        "{{\"height\":{height},\"id\":\"{}\",\"prev\":\"{}\",\"time\":{time},\"difficulty\":{difficulty},\
         \"nonce\":\"{nonce}\",\"version\":{version},\"bytes\":{},\"reward\":{reward},\"fees\":{fees},\
         \"merged\":{merged},\"protocol\":{protocol},\"treasury\":{share},\"treasury_coin\":\"{coin}\",\
         \"treasury_vested\":{vested},\"treasury_to\":\"{}\",\"mined\":[{}],\"relay_share\":{},\
         \"relay_pool\":{},\"relay_paid\":[{}],\"relays\":[{}],\"txs\":[",
        hex(id),
        hex(prev),
        block.encode().len(),
        t_text(&coinbase::TREASURY),
        public
            .iter()
            .map(|((coin, _), out)| format!(
                "{{\"coin\":\"{}\",\"value\":{},\"to\":\"{}\"}}",
                hex(coin),
                out.value,
                t_text(&out.t_addr)
            ))
            .collect::<Vec<_>>()
            .join(","),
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
        relays
            .stakes
            .iter()
            .map(|(name, bond, channels, until)| format!(
                "{{\"name\":\"{}\",\"bond\":{bond},\"channels\":{channels},\"until\":{until}}}",
                hex(name)
            ))
            .collect::<Vec<_>>()
            .join(","),
    );
    for (at, tx) in block.txs.iter().enumerate() {
        let spent: Vec<String> = tx
            .t_inputs
            .iter()
            .map(|input| {
                let multi = input
                    .multi
                    .as_ref()
                    .map_or(String::new(), |multi| format!(",\"k\":{},\"n\":{}", multi.k, multi.members.len()));
                format!("{{\"tx\":\"{}\",\"index\":{}{multi}}}", hex(&input.tx), input.index)
            })
            .collect();
        let made: Vec<String> = tx
            .t_outputs
            .iter()
            .map(|output| format!("{{\"value\":{},\"to\":\"{}\"}}", output.value, t_text(&output.t_addr)))
            .collect();
        let relay = tx.relay.map_or("null".to_string(), |relay| {
            format!(
                "{{\"name\":\"{}\",\"bond\":{},\"owner\":\"{}\",\"until\":{},\"receiver\":{}}}",
                hex(&relay.name),
                relay.bond,
                t_text(&relay.owner),
                relay.until,
                relay.receiver.map_or("null".to_string(), |receiver| format!("\"{}\"", t_text(&receiver)))
            )
        });
        let _ = write!(
            out,
            "{}{{\"id\":\"{}\",\"inputs\":{},\"outputs\":{},\"pool\":{},\"moved\":[{}],\"fee\":{},\
             \"t_in\":[{}],\"t_out\":[{}],\"relay\":{relay}}}",
            if at == 0 { "" } else { "," },
            hex(&tx.id()),
            tx.nullifiers.len(),
            tx.outputs.len(),
            tx.pool,
            tx.moves.iter().map(|moved| moved.value.to_string()).collect::<Vec<_>>().join(","),
            tx.fee,
            spent.join(","),
            made.join(","),
        );
    }
    out + "]}\n"
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    })
}

/// The files of the chain's end in `to`: `end`, a height, an ID, the relays' pool, the bond and the checks after it a
/// line, oldest first; `relays`, a registered output a line.
fn keep(to: &Path, known: &[End], bonds: &[Bond]) -> io::Result<()> {
    let end = known.iter().fold(String::new(), |mut lines, (height, id, pool, bond, checks)| {
        let _ = writeln!(lines, "{height} {} {pool} {bond} {}", hex(id), hex(&checks.encode()));
        lines
    });
    let relays = bonds.iter().fold(String::new(), |mut lines, bond| {
        let Bond { height, at: (tx, index), until, name, owner, value, channel, spent, term, posted } = bond;
        let (tx, name, owner, channel) = (hex(tx), hex(name), hex(owner), u8::from(*channel));
        let _ =
            writeln!(lines, "{height} {tx} {index} {until} {name} {owner} {value} {channel} {spent} {term} {posted}");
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
        [height, id, pool, bond, checks] => {
            let checks = coinbase::Checks::decode(&mut &bytes(checks)?[..])?;
            Some((height.parse().ok()?, bytes(id)?.try_into().ok()?, pool.parse().ok()?, bond.parse().ok()?, checks))
        }
        _ => None,
    };
    let bond = |line: &str| match line.split(' ').collect::<Vec<_>>()[..] {
        [height, tx, index, until, name, owner, value, channel, spent, term, posted] => Some(Bond {
            height: height.parse().ok()?,
            at: (bytes(tx)?.try_into().ok()?, index.parse().ok()?),
            until: until.parse().ok()?,
            name: bytes(name)?.try_into().ok()?,
            owner: bytes(owner)?.try_into().ok()?,
            value: value.parse().ok()?,
            channel: channel == "1",
            spent: spent.parse().ok()?,
            term: term.parse().ok()?,
            posted: posted.parse().ok()?,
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

    fn header(height: u64, prev: Digest) -> Header {
        Header { version: 1, height, prev, time: 0, difficulty: 1, tree: [0; 64], txs: [0; 64], nonce: 0, aux: vec![] }
    }

    #[test]
    fn a_header_keeps_the_blocks_up_to_the_one_it_follows() {
        let none = coinbase::Checks::default;
        let known = [(1, [1; 64], 0, 1, none()), (2, [2; 64], 0, 1, none()), (3, [3; 64], 0, 1, none())];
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
        let none = coinbase::Checks::default;
        let known = vec![(7, [0xab; 64], 0, 1, none()), (8, [0x01; 64], 1_234, 5, none())];
        let bonds = vec![Bond {
            height: 5,
            at: ([3; 64], 1),
            until: 900,
            name: [4; 32],
            owner: [5; keys::T_ADDR],
            value: 10,
            channel: true,
            spent: 7,
            term: 400,
            posted: 20,
        }];
        keep(&to, &known, &bonds).unwrap();
        assert_eq!(kept(&to), (known, bonds));
        std::fs::remove_dir_all(&to).unwrap();
    }
}

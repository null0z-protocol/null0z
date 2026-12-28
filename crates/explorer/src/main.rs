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

use calls::Done;
use calls::apart::ended;
use chain::Header;
use coinbase::bonds::Return;
use coinbase::registry::Registry;
use hash::Digest;
use link::{Open, Seal};
use peer::Message;
use state::Block;
use tx::address::t_text;
use tx::{Asset, Bond, Entry, To, Token, Tx};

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
    let mut known = kept(to);
    loop {
        if let Err(error) = follow(node, to, &mut known) {
            eprintln!("{node}: {error}");
        }
        std::thread::sleep(PAUSE);
    }
}

/// A block at the chain's end: its height, its ID, and the relays' part of the state after it.
type End = (u64, Digest, Registry);

/// Asks the node at `node` for its chain after `known`, for as long as the link holds, and writes each block
/// into `to` under its height: a block that replaces another takes its file.
fn follow(node: &str, to: &Path, known: &mut Vec<End>) -> io::Result<()> {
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
            let mut registry = known.last().map_or_default(|(.., registry)| registry.clone());
            let relays = relays(&block, &mut registry).ok_or(ErrorKind::InvalidData)?;
            let file = to.join(format!("{}.json", header.height));
            std::fs::write(file.with_extension("new"), json(&block, &id, link.protocol, &relays))?;
            std::fs::rename(file.with_extension("new"), file)?;
            known.push((header.height, id, registry));
            let past = known.len().saturating_sub(KEPT);
            known.drain(..past);
            keep(to, known)?;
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

/// Takes `block` into the `registry` as every node does: no transaction carries what becomes of it. Returns the block's
/// part in it, or `None` if the block is no chain's.
fn relays(block: &Block, registry: &mut Registry) -> Option<Relays> {
    let held = registry.bonds.registered();
    let stakes = held.iter().map(|(at, held)| (*at, held.name, held.value, held.end)).collect();
    let (height, id) = (block.header.height, block.header.id());
    let paid = registry.next((height, &id), &block.txs, &block.reports, &block.wrongs)?.paid;
    let returned = registry.returned.clone();
    Some(Relays { share: money::relay_share(height), pool: registry.pool, paid, stakes, returned })
}

/// A block's part in the relays' registry: what it set aside (what a proved wrong takes is not new), the pool
/// after it, each bond it paid with the name that earned it, the bonds registered as it came, each with its relay's
/// name, what it holds and the height it ends, and the returns it minted.
struct Relays {
    share: u64,
    pool: u64,
    paid: Vec<(Entry, [u8; 32], u64)>,
    stakes: Vec<(Entry, [u8; 32], u64, u64)>,
    returned: Vec<Return>,
}

/// The block as JSON: what anyone may know of it. A shielded transaction shows how many notes it spends and
/// makes, its fee and its transparent part, and no more is on the chain. Amounts are in the smallest unit; the
/// nonce is text, since it need not fit the numbers of JSON's readers. `bytes` counts each proof as its hash.
/// `protocol` is the one the node it came from runs. `treasury` is
/// the treasury's share of this block, and `treasury_coin` the treasury's coins that vest at it, which every node
/// makes and no transaction carries (`coinbase::vested`), each as `id:index:value`, joined by commas,
/// `treasury_vested` their sum, and `treasury_to` their address as text. `reward` is the miner's, notes and coins in
/// the open together, and `mined` the coins in the open, which no transaction carries either (`coinbase::public`).
/// A transaction's `pool` is the pool it pays in and `moved` the value of each note it moves to the newest, which the
/// chain shows. A transparent input spent by k of n members' signatures carries `k` and `n`. Each transparent output
/// is its value and address, those that come out of a call to a full contract after the transaction's own; `call` says
/// which contract, whether it was put there, `by` whom where the inputs show it, its words, the coins it was given, the
/// address for what comes `back`, the `least` coins of it and what it `asks` back beside them, the last block and the
/// most steps it allowed, how it ended, how many of the outputs `came` out of it, and which tokens and objects contracts
/// `made` or destroyed in it, a token's amount in its smallest parts with the decimal `places` it is shown with. A
/// transaction's `bond` is the posting of a relay's bond, with the relay's name, the bond's value and its owner's address, or a change of one, `of` the bond by the transaction that posted it.
/// `relay_share` is what the block set aside for the relays, `relay_pool` what the pool holds after it, `relay_paid`
/// the pay it put into bonds, `relays` the bonds registered as it came, each with its relay's name, what it holds and
/// the height it ends, and `returned` the bonds' returns it minted, each a note of that value in that pool from the
/// next block. No transaction carries any of these.
fn json(block: &Block, id: &Digest, protocol: u32, relays: &Relays) -> String {
    let Header { version, height, prev, time, difficulty, nonce, .. } = &block.header;
    let share = money::treasury(*height);
    let vesting = coinbase::vested(*height);
    let coin: Vec<String> =
        vesting.iter().map(|((id, index), out)| format!("{}:{index}:{}", hex(id), out.value)).collect();
    let coin = coin.join(",");
    let public = coinbase::public(&block.coinbase);
    let reward: u64 = block.coinbase.rewards.iter().map(|reward| reward.value).sum::<u64>()
        + public.iter().map(|(_, out)| out.value).sum::<u64>();
    let vested: u64 = vesting.iter().map(|(_, out)| out.value).sum();
    let fees: u64 = block.txs.iter().map(|tx| tx.fee).sum();
    let mut out = format!(
        "{{\"height\":{height},\"id\":\"{}\",\"prev\":\"{}\",\"time\":{time},\"difficulty\":{difficulty},\
         \"nonce\":\"{nonce}\",\"version\":{version},\"bytes\":{},\"reward\":{reward},\"fees\":{fees},\
         \"protocol\":{protocol},\"treasury\":{share},\"treasury_coin\":\"{coin}\",\
         \"treasury_vested\":{vested},\"treasury_to\":\"{}\",\"mined\":[{}],\"relay_share\":{},\
         \"relay_pool\":{},\"relay_paid\":[{}],\"relays\":[{}],\"returned\":[{}],\"txs\":[",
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
        joined(&relays.paid, |(at, name, value)| format!(
            "{{\"bond\":\"{}\",\"name\":\"{}\",\"value\":{value}}}",
            hex(at),
            hex(name)
        )),
        joined(&relays.stakes, |(at, name, value, end)| format!(
            "{{\"bond\":\"{}\",\"name\":\"{}\",\"value\":{value},\"end\":{end}}}",
            hex(at),
            hex(name)
        )),
        joined(&relays.returned, |ret| format!(
            "{{\"bond\":\"{}\",\"value\":{},\"pool\":{}}}",
            hex(&ret.entry),
            ret.value,
            ret.pool
        )),
    );
    let mut calls = ended(&block.results).unwrap_or_default().into_iter();
    for (at, tx) in block.txs.iter().enumerate() {
        let done = tx.full.as_ref().and_then(|_| calls.next());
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
        let came = done.iter().flat_map(|done| &done.outs).map(|out| (out.coins, out.to));
        let made = tx.t_outputs.iter().map(|out| (out.value, out.t_addr)).chain(came);
        let made: Vec<String> =
            made.map(|(value, to)| format!("{{\"value\":{value},\"to\":\"{}\"}}", t_text(&to))).collect();
        let bond = tx.bond.as_ref().map_or("null".to_string(), bond);
        let call = done.and_then(|done| call(tx, &done)).unwrap_or("null".to_string());
        let _ = write!(
            out,
            "{}{{\"id\":\"{}\",\"inputs\":{},\"outputs\":{},\"pool\":{},\"moved\":[{}],\"fee\":{},\
             \"t_in\":[{}],\"t_out\":[{}],\"bond\":{bond},\"call\":{call}}}",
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

/// `items` as the inside of a JSON list.
fn joined<T>(items: &[T], one: impl Fn(&T) -> String) -> String {
    items.iter().map(one).collect::<Vec<_>>().join(",")
}

/// What a transaction's call to a full contract asks and came to, as JSON.
fn call(tx: &Tx, done: &Done) -> Option<String> {
    let full = tx.full.as_ref()?;
    // The chain goes by the address of the first coin. A locked one's is not the address of the key that signs for it.
    let by = tx.t_inputs.first().filter(|input| input.locked.is_none() && !input.bare());
    let by = by.map_or(String::new(), |input| format!("\"by\":\"{}\",", t_text(&input.signer())));
    let made = joined(&done.made, |(made, one)| format!("{{\"destroyed\":{},{}}}", !made, asset(one)));
    let asks = joined(&full.least.1, |one| format!("{{{}}}", asset(one)));
    Some(format!(
        "{{\"contract\":\"{}\",\"new\":{},{by}\"words\":\"{}\",\"coins\":{},\"back\":\"{}\",\"least\":{},\"asks\":[{asks}],\
         \"until\":{},\"most\":{},\"yes\":{},\"steps\":{},\"came\":{},\"made\":[{made}]}}",
        t_text(&tx.contract()?),
        matches!(full.to, To::New(_)),
        hex(&full.words),
        full.coins,
        t_text(&full.back),
        full.least.0,
        full.until,
        full.most,
        done.yes,
        done.steps,
        done.outs.len()
    ))
}

/// The fields of a token and its amount, or of an object.
fn asset(asset: &Asset) -> String {
    match asset {
        Asset::Token(Token { issuer, name, places, .. }, amount) => format!(
            "\"issuer\":\"{}\",\"name\":\"{}\",\"amount\":{amount},\"places\":{places}",
            t_text(issuer),
            hex(name)
        ),
        Asset::Object { issuer, .. } => format!("\"issuer\":\"{}\",\"object\":true", t_text(issuer)),
    }
}

/// A bond's posting or change as JSON.
fn bond(bond: &Bond) -> String {
    let of = |kind: &str, at: &Entry| format!("{{\"kind\":\"{kind}\",\"of\":\"{}\"}}", hex(at));
    match bond {
        Bond::Post { claim, .. } => format!(
            "{{\"kind\":\"post\",\"name\":\"{}\",\"value\":{},\"owner\":\"{}\"}}",
            hex(&claim.name()),
            bond.posts(),
            bond.owner().map_or_else(String::new, |owner| t_text(&owner))
        ),
        Bond::Leave(at) => of("leave", at),
        Bond::Revoke(at) => of("revoke", at),
        Bond::Rename(at, claim) => {
            format!("{{\"kind\":\"rename\",\"of\":\"{}\",\"name\":\"{}\"}}", hex(at), hex(&claim.name()))
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    })
}

/// The file of the chain's end in `to`, a block a line, oldest first: its height, its ID and the registry after it.
fn keep(to: &Path, known: &[End]) -> io::Result<()> {
    let end = known.iter().fold(String::new(), |mut lines, (height, id, registry)| {
        let _ = writeln!(lines, "{height} {} {}", hex(id), hex(&registry.encode()));
        lines
    });
    std::fs::write(to.join("end.new"), end)?;
    std::fs::rename(to.join("end.new"), to.join("end"))
}

/// What [`keep`] wrote, or nothing if the file is not there or not its: the chain is then read from its first block.
fn kept(to: &Path) -> Vec<End> {
    let end = |line: &str| match line.split(' ').collect::<Vec<_>>()[..] {
        [height, id, registry] => {
            let registry = Registry::decode(&mut &bytes(registry)?[..])?;
            Some((height.parse().ok()?, bytes(id)?.try_into().ok()?, registry))
        }
        _ => None,
    };
    let text = std::fs::read_to_string(to.join("end")).ok();
    text.and_then(|text| text.lines().map(end).collect()).unwrap_or_default()
}

/// The bytes `text` gives in hex, or `None` if it is not hex.
fn bytes(text: &str) -> Option<Vec<u8>> {
    (0..text.len() / 2).map(|at| u8::from_str_radix(text.get(2 * at..2 * at + 2)?, 16).ok()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use calls::apart::results;
    use calls::{Contracts, Out};
    use std::collections::BTreeMap;
    use tx::{Full, TOutput};

    fn header(height: u64, prev: Digest) -> Header {
        Header {
            version: 1,
            height,
            prev,
            time: 0,
            difficulty: 1,
            tree: [0; 64],
            state: [0; 64],
            last: [0; 64],
            txs: [0; 64],
            nonce: 0,
        }
    }

    fn registry(pool: u64) -> Registry {
        Registry { pool, ..Registry::default() }
    }

    #[test]
    fn a_header_keeps_the_blocks_up_to_the_one_it_follows() {
        let known = [1, 2, 3].map(|height: u8| (u64::from(height), [height; 64], registry(0)));
        assert_eq!(place(&known, &header(4, [3; 64])), Some(3));
        assert_eq!(place(&known, &header(3, [2; 64])), Some(2), "another third block replaces the third");
        assert_eq!(place(&known, &header(0, [0; 64])), Some(0), "a chain read from its first block");
        assert_eq!(place(&known, &header(9, [8; 64])), None, "a header that follows nothing known");
        assert_eq!(place(&[], &header(9, [8; 64])), Some(0));
    }

    /// The JSON of a block with one transaction that pays 5 in the open, and this call.
    fn paying(full: Option<Full>, results: Vec<u8>) -> String {
        let tx = Tx {
            version: tx::VERSION,
            anchor: [0; 64],
            not_before: 0,
            reveal: [0; 32],
            pool: 0,
            nullifiers: vec![],
            outputs: vec![],
            moves: vec![],
            t_inputs: vec![],
            t_outputs: vec![TOutput { value: 5, t_addr: [2; 48] }],
            fee: 0,
            proof: vec![],
            bond: None,
            carried: vec![],
            calls: vec![],
            full,
            seals: vec![],
        };
        let coinbase = coinbase::pay(1, &[], [0; 32]);
        let (reports, wrongs, merge) = (vec![], vec![], vec![]);
        let block =
            Block { header: header(1, [0; 64]), coinbase, reports, wrongs, txs: vec![tx], merge, results, link: None };
        json(&block, &[0; 64], 1, &Relays { share: 0, pool: 0, paid: vec![], stakes: vec![], returned: vec![] })
    }

    #[test]
    fn what_comes_out_of_a_call_stands_after_the_transactions_own() {
        let (to, gives, names) = (To::At([3; 48]), vec![], BTreeMap::new());
        let token = Token { issuer: [3; 48], name: [5; 16], marks: 0, places: 2 };
        let least = (4, vec![Asset::Token(token, 7)]);
        let full =
            Full { to, words: vec![0, 171], coins: 9, lays: 0, gives, back: [2; 48], least, until: 9, most: 1, names };
        let outs = vec![Out { to: [4; 48], coins: 6, carries: None }];
        let object = Asset::Object { issuer: [3; 48], marks: 0, data: vec![6] };
        let made = vec![(true, Asset::Token(token, 8)), (false, object)];
        let ended = results(&[Done { yes: true, steps: 7, outs, made }], &Contracts::new());
        let text = paying(Some(full), ended);
        let [own, contract, came] = [[2; 48], [3; 48], [4; 48]].map(|at| t_text(&at));
        let outs = format!(r#""t_out":[{{"value":5,"to":"{own}"}},{{"value":6,"to":"{came}"}}]"#);
        let made = format!(
            r#"{{"destroyed":false,"issuer":"{contract}","name":"{}","amount":8,"places":2}},{{"destroyed":true,"issuer":"{contract}","object":true}}"#,
            "05".repeat(16)
        );
        let asks = format!(r#"{{"issuer":"{contract}","name":"{}","amount":7,"places":2}}"#, "05".repeat(16));
        // Who calls is not said: the transaction spends nothing here.
        let call = format!(
            r#""call":{{"contract":"{contract}","new":false,"words":"00ab","coins":9,"back":"{own}","least":4,"asks":[{asks}],"until":9,"most":1,"yes":true,"steps":7,"came":1,"made":[{made}]}}"#
        );
        assert!(text.contains(&outs) && text.contains(&call), "{text}");
        assert!(paying(None, vec![]).contains(r#""call":null"#));
    }

    #[test]
    fn the_end_of_the_chain_is_read_back_as_written() {
        let to = std::env::temp_dir().join(format!("coin-explorer-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&to);
        std::fs::create_dir_all(&to).unwrap();
        assert_eq!(kept(&to), vec![]);
        let known = vec![(7, [0xab; 64], registry(0)), (8, [0x01; 64], registry(1_234))];
        keep(&to, &known).unwrap();
        assert_eq!(kept(&to), known);
        std::fs::remove_dir_all(&to).unwrap();
    }
}

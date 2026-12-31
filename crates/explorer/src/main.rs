//! The explorer's reader: follows one node's chain over the encrypted link and writes each block as a file of
//! JSON, for a database that shows the chain to people. It asks what a wallet asks (`wallet::Node`), as a peer with
//! no chain to give (spec: "Network"), and is no part of the protocol.
//!
//! It checks that headers follow each other and that a block is its header's. The work it does not check, nor the
//! votes that make a block final: it asks a node its operator runs, which has. Once relays make the blocks (spec:
//! "Relays make the blocks") it reads the final ones, so none it wrote is replaced.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::{self, ErrorKind, Read, Write};
use std::net::TcpStream;
use std::ops::Range;
use std::path::Path;
use std::time::Duration;

use calls::Done;
use calls::apart::ended;
use chain::Header;
use coinbase::bonds::{Return, Step};
use coinbase::registry::{Registry, Votes};
use hash::Digest;
use peer::Message;
use state::Block;
use turns::{Anchor, Course};
use tx::address::t_text;
use tx::{Asset, Bond, Entry, To, Token, Tx};
use wallet::{Node, Stand};

/// How long the node may take to answer.
const WAIT: Duration = Duration::from_secs(60);
/// Between two questions about a chain that has not grown.
const PAUSE: Duration = Duration::from_secs(10);
/// Blocks at the chain's end whose IDs are kept, to find where another chain leaves this one: what one
/// question for headers can name.
const KEPT: usize = 64;
/// The file of the steps ([`add`]).
const STEPS: &str = "steps";

/// Of a transaction's public inputs, and of its outputs, those always written each by itself, the most that are, and
/// the number in a block from which on no more than the first are. The others are written as one list.
const FIRST: usize = 16;
const MOST: usize = 1_000;
const TOGETHER: usize = 10_000;

#[cfg(all(test, feature = "relay-blocks"))]
mod relayed;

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

/// A block at the chain's end, and what the next needs.
#[derive(Clone, PartialEq, Eq, Debug)]
struct End {
    /// Which block it is, the first being 0: its height, until relays make the blocks.
    number: u64,
    id: Digest,
    /// The relays' part of the state after it.
    registry: Registry,
    /// The rest, if relays make the blocks after it.
    ran: Option<Ran>,
}

/// What follows from a block for the next once relays make them.
#[derive(Clone, PartialEq, Eq, Debug)]
struct Ran {
    /// The block's time.
    time: u64,
    /// The mined chain's difficulty: that of the last block whose reward came in.
    difficulty: u64,
    course: Course,
}

/// Follows the chain of the node at `node` after `known`, for as long as the link holds.
fn follow(node: &str, to: &Path, known: &mut Vec<End>) -> io::Result<()> {
    let stream = TcpStream::connect(node)?;
    stream.set_read_timeout(Some(WAIT))?;
    stream.set_write_timeout(Some(WAIT))?;
    let mut randomness = [0; 64];
    getrandom::fill(&mut randomness).map_err(|_| ErrorKind::Other)?;
    let mut link = Node::connect(stream, randomness)?;
    loop {
        if !reads(&mut link, to, known)? {
            std::thread::sleep(PAUSE);
        }
    }
}

/// Asks the node for its chain after `known` and writes each block into `to` under its number: a block that replaces
/// another takes its file. Returns whether the node has more.
fn reads<S: Read + Write>(link: &mut Node<S>, to: &Path, known: &mut Vec<End>) -> io::Result<bool> {
    // The last block before the relays' own may be replaced until one of those is final.
    let more = known.last().is_none_or(|end| !money::relays_make(end.number)) && mined(link, to, known)?;
    relayed(link, to, known)?;
    Ok(more)
}

/// [`reads`] while each height has one block, a mined one.
fn mined<S: Read + Write>(link: &mut Node<S>, to: &Path, known: &mut Vec<End>) -> io::Result<bool> {
    let recent = known.iter().rev().map(|end| end.id).collect();
    let Message::Headers(mut headers) = link.answer(Message::GetHeaders(recent))? else {
        return Err(ErrorKind::InvalidData.into());
    };
    headers.truncate(headers.partition_point(|header| !money::relays_make(header.height)));
    let more = headers.len() == peer::BATCH;
    let last = if headers.is_empty() { None } else { newest(link)? };
    for header in headers {
        known.truncate(place(known, &header).ok_or(ErrorKind::InvalidData)?);
        let block = light(link, header.id())?;
        let registry = known.last().map_or_default(|end| end.registry.clone());
        let mut end = End { number: header.height, id: header.id(), registry, ran: None };
        let part = end.takes(&block).ok_or(ErrorKind::InvalidData)?;
        write(to, &format!("{}.json", end.number), &json(&block, &part, link.protocol(), last.as_ref()))?;
        known.push(end);
        let gone = known.len().saturating_sub(KEPT);
        known.drain(..gone);
        keep(to, known)?;
    }
    Ok(more)
}

/// [`reads`] once relays make the blocks, up to the newest final one: of those before it nothing is kept.
fn relayed<S: Read + Write>(link: &mut Node<S>, to: &Path, known: &mut Vec<End>) -> io::Result<()> {
    let Some((end, ran)) = known.last().and_then(|end| Some((end, end.ran.as_ref()?))) else { return Ok(()) };
    let way = link.leads(&Stand { id: end.id, time: ran.time, number: end.number + 1, course: &ran.course })?;
    let mut end = end.clone();
    for (id, mined) in way {
        let mined = mined.into_iter().map(|id| light(link, id)).collect::<io::Result<Vec<_>>>()?;
        let block = light(link, id)?;
        let part = end.runs(&block, &mined).ok_or(ErrorKind::InvalidData)?;
        write(to, &format!("{}.json", end.number), &json(&block, &part, link.protocol(), None))?;
        *known = vec![end.clone()];
        keep(to, known)?;
    }
    Ok(())
}

/// The newest block the node knows to be final, which it has checked the relays' votes for, if there is one.
fn newest<S: Read + Write>(link: &mut Node<S>) -> io::Result<Option<Digest>> {
    match link.answer(Message::GetNewest)? {
        Message::Final(proof) => Ok(Some(proof.block)),
        Message::Missing(_) => Ok(None),
        _ => Err(ErrorKind::InvalidData.into()),
    }
}

/// The node's block `id`, each proof as its hash.
fn light<S: Read + Write>(link: &mut Node<S>, id: Digest) -> io::Result<Block> {
    match link.answer(Message::GetLight(id))? {
        Message::Light(block) if block.header.id() == id && block.rooted() => Ok(*block),
        _ => Err(ErrorKind::InvalidData.into()),
    }
}

/// Writes `text` as the file `name` in `to`, which is never there in part.
fn write(to: &Path, name: &str, text: &str) -> io::Result<()> {
    std::fs::write(to.join("new"), text)?;
    std::fs::rename(to.join("new"), to.join(name))
}

/// How many of `known`, the end of the chain read so far, stay under `header`: those up to the block it
/// follows, or none if it is the chain's first block. `None` if it follows nothing known.
fn place(known: &[End], header: &Header) -> Option<usize> {
    let after = known.iter().position(|end| end.id == header.prev).map(|at| at + 1);
    after.or((header.height == 0 || known.is_empty()).then_some(0))
}

impl End {
    /// Takes the mined `block` of this end's number into its registry, that of the block before, as every node does: no
    /// transaction carries what becomes of it. `None` if the block is no chain's.
    fn takes<'a>(&mut self, block: &'a Block) -> Option<Part<'a>> {
        let Header { height, prev, time, difficulty, .. } = block.header;
        let stakes = stakes(&self.registry);
        let paid = self.registry.next((height, &self.id), &block.txs, &block.reports, &block.wrongs)?.paid;
        let (pool, returned) = (self.registry.pool, self.registry.returned.clone());
        if money::relays_make(height + 1) {
            let course = state::begins(Anchor { height, time }, self.id, &mut self.registry.bonds);
            self.ran = Some(Ran { time, difficulty, course });
        }
        let (number, steps, brought) = (height, height..height + 1, vec![block]);
        let (step, by, drawn, fees) = (height, None, vec![], 0);
        Some(Part { number, step, prev, steps, by, brought, drawn, difficulty, fees, pool, paid, stakes, returned })
    }

    /// Takes the next `block` once relays make them, as every node does (`state::State::relayed`), with the `mined`
    /// ones before it whose rewards come in with it. `None` if it does not follow.
    fn runs<'a>(&mut self, block: &'a Block, mined: &'a [Block]) -> Option<Part<'a>> {
        let (h, number, prev, stakes) = (&block.header, self.number + 1, self.id, stakes(&self.registry));
        let ran = self.ran.as_mut()?;
        let by = state::maker(&ran.course, self.number, block);
        let itself = (h.difficulty > 0 && mined.len() < turns::TAKEN).then_some(block);
        let brought: Vec<&Block> = mined.iter().chain(itself).collect();
        let came = state::brings(&ran.course, block, &brought).ok()?;
        let step = ran.course.step(h.time);
        let steps = ran.course.step(0) + 1..step + 1;
        let (mut paid, mut returned) = (vec![], vec![]);
        for height in steps.clone() {
            ran.course.pass(number);
            paid.extend(self.registry.next((height, ran.course.draw().value()), &[], &[], &[])?.paid);
            returned.extend(self.registry.returned.iter().cloned());
        }
        let fees = block.txs.iter().try_fold(0u64, |sum, tx| sum.checked_add(tx.fee))?;
        let of = |named| if named < number { ran.course.of(named) } else { step };
        self.registry.within((step, fees), &block.txs, &block.reports, &block.wrongs, of)?;
        let (mut before, mut changed) = (ran.course.before(), Step::default());
        let relays = (&mut ran.course, &mut self.registry);
        let (read, _) = state::follows(relays, (block, step), came, &mut before, &mut changed);
        let drawn = read.map(|step| (step, *ran.course.draw().value())).collect();
        let difficulty = brought.last().map_or(ran.difficulty, |last| last.header.difficulty);
        (ran.time, ran.difficulty, self.number, self.id) = (h.time, difficulty, number, h.id());
        let pool = self.registry.pool + self.registry.votes.pot;
        Some(Part { number, step, prev, steps, by, brought, drawn, difficulty, fees, pool, paid, stakes, returned })
    }
}

/// A block's part in the chain, beside what it holds itself.
struct Part<'a> {
    number: u64,
    /// The height it is of, which is a step of time once relays make the blocks.
    step: u64,
    /// The block before it that ran code.
    prev: Digest,
    /// The heights that passed with it: its own, or once relays make the blocks each since the last block's.
    steps: Range<u64>,
    /// The relay that made it.
    by: Option<[u8; 32]>,
    /// The mined blocks whose rewards came in with it, itself the last if it is one.
    brought: Vec<&'a Block>,
    /// The steps whose chance code reads from this block on, each with it.
    drawn: Vec<(u64, Digest)>,
    /// The mined chain's difficulty.
    difficulty: u64,
    /// What its transactions pay the relays: nothing while a miner makes the blocks.
    fees: u64,
    /// What is set aside for the relays after it and not yet paid.
    pool: u64,
    /// Each bond it paid, with the name that earned it.
    paid: Vec<(Entry, [u8; 32], u64)>,
    stakes: Vec<Stake>,
    /// The returns it minted.
    returned: Vec<Return>,
}

/// A bond registered as a block came, with its relay's name, what it holds and the height it ends.
type Stake = (Entry, [u8; 32], u64, u64);

fn stakes(registry: &Registry) -> Vec<Stake> {
    let held = registry.bonds.registered();
    held.iter().map(|(at, held)| (*at, held.name, held.value, held.end)).collect()
}

/// The block as JSON: what anyone may know of it. A shielded transaction shows how many notes it spends and makes, its
/// fee and its transparent part, and no more is on the chain. Amounts are in the smallest unit; the nonce is text,
/// since it need not fit the numbers of JSON's readers. `bytes` counts each proof as its hash. `protocol` is the one
/// the node it came from runs. `final` is the newest block that node knew to be final as this mined one was read, not
/// what a header names (`Header::last`): empty if none is, and of every block since relays make them, for each of those
/// is final itself.
///
/// `height` is which block it is, the first being 0, and `prev` the one with the number before. Once relays make the
/// blocks a height of the chain's is a step of time: `step` is that, which several blocks may have or none. `relayed`
/// says whether a relay made the block, and `by` is that relay's name, empty for a mined one: whose turn the round was
/// that the block names, though another relay may have proposed it again. `difficulty` is the mined chain's, that of
/// the last block it brought in, since a relay's block has none. `brought` are the mined blocks whose rewards came in
/// with it, the oldest first and itself the last if it is one, each by its height on the mined chain: none before
/// relays make the blocks, where a block brings in its own. `drawn` are the steps whose chance the draw gave with this
/// block, the oldest first, each with the `value` a contract reads for it from then on (`state::State::shown`): none
/// before relays make the blocks, where a block's chance follows from its ID.
///
/// `treasury` is the treasury's share of the heights that passed with this block, and `treasury_coin` the treasury's
/// coins that vest at them, which every node makes and no transaction carries (`coinbase::vested`), each as
/// `id:index:value`, joined by commas, `treasury_vested` their sum, and `treasury_to` their address as text. `reward`
/// is the miners', notes and coins in the open together, and `mined` the coins in the open, which no transaction
/// carries either (`coinbase::public`). The fees are in it until relays make the blocks, and in `relay_share` from then
/// on: so `reward`, `treasury` and `relay_share` less `fees` are always the coins that are new.
///
/// A transaction's `pool` is the pool it pays in and `moved` the value of each note it moves to the newest, which the
/// chain shows. A transparent input spent by k of n members' signatures carries `k` and `n`. Each transparent output is
/// its value and address, those that come out of a call to a full contract after the transaction's own; `call` says
/// which contract, whether it was put there, `by` whom where the inputs show it, its words, the coins it was given, the
/// address for what comes `back`, the `least` coins of it and what it `asks` back beside them, the last block and the
/// most steps it allowed, how it ended, how many of the outputs `came` out of it, and which tokens and objects contracts
/// `made` or destroyed in it, a token's amount in its smallest parts with the decimal `places` it is shown with. A
/// transaction's `bond` is the posting of a relay's bond, with the relay's name, the bond's value and its owner's
/// address, or a change of one, `of` the bond by the transaction that posted it.
///
/// Where a transaction has more transparent inputs than are written each by itself ([`alone`]), `ins` is their number
/// and `spends` has all of them: each transaction they spend from, with the places of its outputs. Where it has more
/// outputs than that, `outs` is their number and `rest` the others, each as `value:address`.
///
/// `relay_share` is what came to be set aside for the relays, `relay_pool` what is after it and not yet paid,
/// `relay_paid` the pay it put into bonds, `relays` the bonds registered as it came, each with its relay's name, what
/// it holds and the height it ends, and `returned` the bonds' returns it minted, each a note of that value in that pool
/// from the next block. No transaction carries any of these.
fn json(block: &Block, part: &Part, protocol: u32, last: Option<&Digest>) -> String {
    let Header { version, time, nonce, .. } = &block.header;
    let Part { number, step, difficulty, .. } = part;
    let vesting: Vec<_> = part.steps.clone().flat_map(coinbase::vested).collect();
    let coin: Vec<String> =
        vesting.iter().map(|((id, index), out)| format!("{}:{index}:{}", hex(id), out.value)).collect();
    let coin = coin.join(",");
    let public: Vec<_> = part.brought.iter().flat_map(|mined| coinbase::public(&mined.coinbase)).collect();
    let ran = money::relays_make(*number);
    let brought = if ran { &part.brought[..] } else { &[] };
    let mut out = format!(
        "{{\"height\":{number},\"step\":{step},\"id\":\"{}\",\"prev\":\"{}\",\"time\":{time},\"relayed\":{},\
         \"by\":\"{}\",\"difficulty\":{difficulty},\"brought\":[{}],\"drawn\":[{}],\"nonce\":\"{nonce}\",\
         \"version\":{version},\"bytes\":{},\"reward\":{},\"fees\":{},\"protocol\":{protocol},\"final\":\"{}\",\
         \"treasury\":{},\"treasury_coin\":\"{coin}\",\"treasury_vested\":{},\"treasury_to\":\"{}\",\"mined\":[{}],\
         \"relay_share\":{},\"relay_pool\":{},\"relay_paid\":[{}],\"relays\":[{}],\"returned\":[{}],\"txs\":[",
        hex(&block.header.id()),
        hex(&part.prev),
        ran && block.header.difficulty == 0,
        part.by.map_or(String::new(), |by| hex(&by)),
        joined(brought, |mined| format!(
            "{{\"height\":{},\"id\":\"{}\",\"time\":{},\"difficulty\":{},\"reward\":{}}}",
            mined.header.height,
            hex(&mined.header.id()),
            mined.header.time,
            mined.header.difficulty,
            reward(mined)
        )),
        joined(&part.drawn, |(step, value)| format!("{{\"step\":{step},\"value\":\"{}\"}}", hex(value))),
        block.encode().len(),
        part.brought.iter().copied().map(reward).sum::<u64>(),
        block.txs.iter().map(|tx| tx.fee).sum::<u64>(),
        last.map_or(String::new(), |last| hex(last)),
        part.steps.clone().map(money::treasury).sum::<u64>(),
        vesting.iter().map(|(_, out)| out.value).sum::<u64>(),
        t_text(&coinbase::TREASURY),
        joined(&public, |((coin, _), out)| format!(
            "{{\"coin\":\"{}\",\"value\":{},\"to\":\"{}\"}}",
            hex(coin),
            out.value,
            t_text(&out.t_addr)
        )),
        part.steps.clone().map(money::relay_share).sum::<u64>() + part.fees,
        part.pool,
        joined(&part.paid, |(at, name, value)| format!(
            "{{\"bond\":\"{}\",\"name\":\"{}\",\"value\":{value}}}",
            hex(at),
            hex(name)
        )),
        joined(&part.stakes, |(at, name, value, end)| format!(
            "{{\"bond\":\"{}\",\"name\":\"{}\",\"value\":{value},\"end\":{end}}}",
            hex(at),
            hex(name)
        )),
        joined(&part.returned, |ret| format!(
            "{{\"bond\":\"{}\",\"value\":{},\"pool\":{}}}",
            hex(&ret.entry),
            ret.value,
            ret.pool
        )),
    );
    let (mut calls, mut before) = (ended(&block.results).unwrap_or_default().into_iter(), [0; 2]);
    for (at, tx) in block.txs.iter().enumerate() {
        let done = tx.full.as_ref().and_then(|_| calls.next());
        let [spent, made, more] = coins(tx, done.as_ref(), &mut before);
        let bond = tx.bond.as_ref().map_or("null".to_string(), bond);
        let call = done.and_then(|done| call(tx, &done)).unwrap_or("null".to_string());
        let _ = write!(
            out,
            "{}{{\"id\":\"{}\",\"inputs\":{},\"outputs\":{},\"pool\":{},\"moved\":[{}],\"fee\":{},\
             \"t_in\":[{spent}],\"t_out\":[{made}],\"bond\":{bond},\"call\":{call}{more}}}",
            if at == 0 { "" } else { "," },
            hex(&tx.id()),
            tx.nullifiers.len(),
            tx.outputs.len(),
            tx.pool,
            tx.moves.iter().map(|moved| moved.value.to_string()).collect::<Vec<_>>().join(","),
            tx.fee,
        );
    }
    out + "]}\n"
}

/// The public inputs of `tx`, and its outputs with those out of its call, each written by itself, and what stands for
/// the others at the transaction's end. `before` counts the block's so far, inputs and outputs, and then these too.
fn coins(tx: &Tx, done: Option<&Done>, before: &mut [usize; 2]) -> [String; 3] {
    let came = done.into_iter().flat_map(|done| &done.outs).map(|out| (out.coins, out.to));
    let made = tx.t_outputs.iter().map(|out| (out.value, out.t_addr)).chain(came);
    let made: Vec<(u64, String)> = made.map(|(value, to)| (value, t_text(&to))).collect();
    let (ins, outs) = (alone(tx.t_inputs.len(), before[0]), alone(made.len(), before[1]));
    *before = [before[0] + ins, before[1] + outs];
    let mut more = String::new();
    if ins < tx.t_inputs.len() {
        let mut all = BTreeMap::<&Digest, Vec<u32>>::new();
        tx.t_inputs.iter().for_each(|input| all.entry(&input.tx).or_default().push(input.index));
        let all: Vec<_> = all.into_iter().collect();
        let all = joined(&all, |(of, places)| format!("[\"{}\",{places:?}]", hex(&of[..])));
        let _ = write!(more, ",\"ins\":{},\"spends\":[{all}]", tx.t_inputs.len());
    }
    if outs < made.len() {
        let rest = joined(&made[outs..], |(value, to)| format!("\"{value}:{to}\""));
        let _ = write!(more, ",\"outs\":{},\"rest\":[{rest}]", made.len());
    }
    let spent = joined(&tx.t_inputs[..ins], |input| {
        let multi = input.multi.as_ref();
        let multi = multi.map_or(String::new(), |multi| format!(",\"k\":{},\"n\":{}", multi.k, multi.members.len()));
        format!("{{\"tx\":\"{}\",\"index\":{}{multi}}}", hex(&input.tx), input.index)
    });
    [spent, joined(&made[..outs], |(value, to)| format!("{{\"value\":{value},\"to\":\"{to}\"}}")), more]
}

/// How many of a transaction's `all` public inputs, or outputs, are written each by itself, `before` being written of
/// the block's: the first `FIRST` always, and up to `MOST` until the block has `TOGETHER`.
fn alone(all: usize, before: usize) -> usize {
    all.min(MOST).min(FIRST.max(TOGETHER.saturating_sub(before)))
}

/// What a mined block pays its miner, notes and coins in the open together.
fn reward(mined: &Block) -> u64 {
    let (notes, public) = (&mined.coinbase.rewards, &mined.coinbase.public);
    notes.iter().map(|reward| reward.value).chain(public.iter().map(|out| out.value)).sum()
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

/// The file of the chain's end in `to`, a block a line, oldest first: its number, its ID and the registry after it, and
/// once relays make the blocks the rest of what the next needs: but for the steps, eight bytes each and thousands of
/// them, which are added to a file of their own, for this one is written whole at every block. It says how many bytes
/// of that file the course has let go.
fn keep(to: &Path, known: &[End]) -> io::Result<()> {
    let mut lines = String::new();
    for End { number, id, registry, ran } in known {
        let _ = write!(lines, "{number} {} {}", hex(id), hex(&registry.encode()));
        if let Some(Ran { time, difficulty, course }) = ran {
            let (bytes, passed) = (course.encode(), course.step(0) - course.anchor().height);
            let (course, steps) = bytes.split_at(course.committed().len() + size_of::<u64>());
            let gone = passed * 8 - steps.len() as u64;
            add(to, gone, steps)?;
            let _ = write!(lines, " {time} {difficulty} {} {} {gone}", hex(&registry.votes.encode()), hex(course));
        }
        lines.push('\n');
    }
    write(to, "end", &lines)
}

/// Adds to the file of the steps in `to` what is new in `steps`, which come after the bytes that are `gone`. It may
/// have more than the chain's end knows of, if the program ended between the two: that of final blocks, which stay as
/// they are. With no step yet it begins anew.
fn add(to: &Path, gone: u64, steps: &[u8]) -> io::Result<()> {
    let path = to.join(STEPS);
    if steps.is_empty() {
        return std::fs::write(path, steps);
    }
    let mut file = std::fs::OpenOptions::new().append(true).create(true).open(path)?;
    let there = file.metadata()?.len();
    // Of steps that passed and were let go with one block there is nothing to add, but each has its place.
    io::copy(&mut io::repeat(0).take(gone.saturating_sub(there)), &mut file)?;
    let new = usize::try_from(there.saturating_sub(gone)).unwrap_or(usize::MAX);
    file.write_all(steps.get(new..).unwrap_or_default())
}

/// What [`keep`] wrote, or nothing if the file is not there or not its: the chain is then read from its first block.
fn kept(to: &Path) -> Vec<End> {
    let end = |line: &str| {
        let parts: Vec<&str> = line.split(' ').collect();
        let ([number, id, registry], rest) = parts.split_first_chunk::<3>()?;
        let mut registry = Registry::decode(&mut &bytes(registry)?[..])?;
        let ran = match rest {
            [] => None,
            [time, difficulty, votes, course, gone] => {
                registry.votes = Votes::decode(&mut &bytes(votes)?[..])?;
                registry.bonds.steps(true);
                // One whose steps are there in part gives none.
                let steps = std::fs::read(to.join(STEPS)).unwrap_or_default();
                let whole = [&bytes(course)?[..], steps.get(gone.parse::<usize>().ok()?..)?].concat();
                let course = Course::decode(&mut &whole[..])?;
                Some(Ran { time: time.parse().ok()?, difficulty: difficulty.parse().ok()?, course })
            }
            _ => return None,
        };
        Some(End { number: number.parse().ok()?, id: bytes(id)?.try_into().ok()?, registry, ran })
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
    use tx::{Full, TInput, TOutput};

    #[test]
    fn what_grows_with_the_steps_is_only_added_to() {
        let dir = std::env::temp_dir().join(format!("coin-explorer-steps-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let long = |name: &str| std::fs::metadata(dir.join(name)).unwrap().len();
        let mut registry = Registry::default();
        let course = state::begins(Anchor { height: 5, time: 0 }, [1; 64], &mut registry.bonds);
        let mut end = End { number: 5, id: [1; 64], registry, ran: Some(Ran { time: 0, difficulty: 1, course }) };
        std::fs::write(dir.join(STEPS), [9; 20]).unwrap(); // another chain's
        keep(&dir, std::slice::from_ref(&end)).unwrap();
        let first = long("end");
        let after = |course: &mut Course, number: u64, steps: u64| {
            let mut before = course.before();
            (0..steps).for_each(|_| course.pass(number));
            course.take((Some(number), course.mined()), turns::Settling::closed(), vec![], &mut before);
        };
        let mut passes = |number: u64, steps: u64| {
            after(&mut end.ran.as_mut().unwrap().course, number, steps);
            keep(&dir, std::slice::from_ref(&end)).unwrap();
            assert!(kept(&dir) == [end.clone()], "after {number}");
        };
        (6..206).for_each(|number| passes(number, 1));
        assert_eq!((long("end"), long(STEPS)), (first, 200 * 8), "the one is as long as it was");

        // The program ends between the two files, once with a part of the new step in its own.
        let (before, had) = (std::fs::read(dir.join("end")).unwrap(), std::fs::read(dir.join(STEPS)).unwrap());
        passes(206, 1);
        let steps = std::fs::read(dir.join(STEPS)).unwrap();
        for there in [had.len(), had.len() + 3, steps.len()] {
            std::fs::write(dir.join("end"), &before).unwrap();
            std::fs::write(dir.join(STEPS), &steps[..there]).unwrap();
            let mut known = kept(&dir);
            after(&mut known[0].ran.as_mut().unwrap().course, 206, 1);
            keep(&dir, &known).unwrap();
            assert!(kept(&dir) == known && std::fs::read(dir.join(STEPS)).unwrap() == steps, "with {there}");
        }
        std::fs::write(dir.join(STEPS), &had).unwrap();
        assert!(kept(&dir).is_empty(), "with one missing it is read anew");
        std::fs::write(dir.join(STEPS), &steps).unwrap();

        // Once the course lets steps go, first one with each block and then more with one than it keeps.
        let full = money::HOLD + 1;
        for (number, steps) in [(207, full - 201), (208, 1), (209, 1), (210, 2 * full), (211, 0), (212, 1)] {
            passes(number, steps);
        }
        assert!(long("end") < first + 10, "the count of those let go has more digits");
        assert_eq!(long(STEPS), (3 * full + 3) * 8);
        std::fs::remove_dir_all(&dir).unwrap();
    }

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

    fn end(number: u64, id: Digest, pool: u64) -> End {
        End { number, id, registry: Registry { pool, ..Registry::default() }, ran: None }
    }

    #[test]
    fn a_header_keeps_the_blocks_up_to_the_one_it_follows() {
        let known = [1, 2, 3].map(|height: u8| end(u64::from(height), [height; 64], 0));
        assert_eq!(place(&known, &header(4, [3; 64])), Some(3));
        assert_eq!(place(&known, &header(3, [2; 64])), Some(2), "another third block replaces the third");
        assert_eq!(place(&known, &header(0, [0; 64])), Some(0), "a chain read from its first block");
        assert_eq!(place(&known, &header(9, [8; 64])), None, "a header that follows nothing known");
        assert_eq!(place(&[], &header(9, [8; 64])), Some(0));
    }

    /// The JSON of a block with one transaction that pays 5 in the open, and this call, read as `last` was final.
    fn paying(last: Option<&Digest>, full: Option<Full>, results: Vec<u8>) -> String {
        written(last, vec![payment(full)], results)
    }

    fn payment(full: Option<Full>) -> Tx {
        Tx {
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
        }
    }

    fn written(last: Option<&Digest>, txs: Vec<Tx>, results: Vec<u8>) -> String {
        let coinbase = coinbase::pay(1, &[], [0; 32]);
        let (reports, wrongs, merge) = (vec![], vec![], vec![]);
        let block =
            Block { header: header(1, [0; 64]), coinbase, reports, wrongs, txs, merge, results, link: None, round: 0 };
        json(&block, &end(1, block.header.id(), 0).takes(&block).unwrap(), 1, last)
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
        let text = paying(None, Some(full), ended);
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
        assert!(paying(None, None, vec![]).contains(r#""call":null"#));
    }

    #[test]
    fn a_large_payment_writes_its_first_coins_each_by_itself_and_the_rest_as_one_list() {
        assert_eq!([alone(5, 0), alone(1_001, 0), alone(65_535, 9_400), alone(40, 10_000)], [5, 1_000, 600, 16]);
        assert_eq!(alone(9, 99_999), 9, "an ordinary payment is written whole however full its block is");
        let input = |index: u32| TInput {
            tx: [u8::try_from(index % 2).unwrap(); 64],
            index,
            key: [0; _].into(),
            other: [0; 48],
            signature: [0; _].into(),
            locked: None,
            fallback: None,
            multi: None,
            unsigned: None,
        };
        let large = |ins: u32, outs: u64| Tx {
            t_inputs: (0..ins).map(input).collect(),
            t_outputs: (0..outs).map(|value| TOutput { value, t_addr: [2; 48] }).collect(),
            ..payment(None)
        };
        let counts = |text: &str| ["\"index\":", "\"value\":"].map(|name| text.matches(name).count());
        let text = written(None, vec![large(1_003, 1_002), payment(None)], vec![]);
        let to = t_text(&[2; 48]);
        assert_eq!(counts(&text), [1_000, 1_001]);
        assert!(text.contains(&format!(r#","outs":1002,"rest":["1000:{to}","1001:{to}"]}}"#)));
        let last = format!(r#", 998, 1000, 1002]],["{}",[1, 3, 5, "#, "01".repeat(64));
        assert!(text.contains(r#","ins":1003,"spends":[["00"#) && text.contains(&last));
        let end = format!(r#""t_out":[{{"value":5,"to":"{to}"}}],"bond":null,"call":null}}]}}"#);
        assert!(text.trim_end().ends_with(&end));

        // The block's are counted over all of its payments.
        let many = (0..10).map(|_| large(1_000, 900)).chain([large(20, 1_000), large(20, 20)]).collect();
        let text = written(None, many, vec![]);
        assert_eq!(counts(&text), [10_032, 10_016]);
        assert_eq!([r#""ins":20,"#, r#""outs":20,"#].map(|cut| text.matches(cut).count()), [2, 1]);
    }

    #[test]
    fn a_block_says_which_one_was_final_as_it_was_read() {
        let of = format!("\"final\":\"{}\",", "ab".repeat(64));
        assert!(paying(Some(&[0xab; 64]), None, vec![]).contains(&of));
        assert!(paying(None, None, vec![]).contains(r#""final":"","#));
    }

    #[test]
    fn the_end_of_the_chain_is_read_back_as_written() {
        let to = std::env::temp_dir().join(format!("coin-explorer-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&to);
        std::fs::create_dir_all(&to).unwrap();
        assert_eq!(kept(&to), vec![]);
        let known = vec![end(7, [0xab; 64], 0), end(8, [0x01; 64], 1_234)];
        keep(&to, &known).unwrap();
        assert_eq!(kept(&to), known);
        std::fs::remove_dir_all(&to).unwrap();
    }
}

//! Paying through a hub over the encrypted link (`docs/channels.md`, "Through a hub"): the hub (`wallet hub`),
//! the payer's `hub-open` and `hub-pay`, and `hub-receive` of the one paid. The rules are `channel::hub`'s; this
//! is the links, the files and the chain.
//!
//! Each end writes what it would need on the chain before it sends what gives the other end something: the
//! hold before the secret, the secret before the plain payment. So whoever is left without an answer closes
//! and claims with `wallet channel-close` and `channel-claim` on the files it has. The hub does so itself: it
//! follows the chain and sends what `Hub::due` says it owes.

use super::{
    ADDRESSES, FRESH, Followed, bond_key, chain, channel_in, coins, connect, follow, own, payment_in, payment_out,
    random, seed, units, usage,
};
use channel::hub::{Act, GRACE, HOLD, Hub, Id, LEAST, Message, Payment, Proof, Refused, Side};
use channel::public::{Channel, Held, lock};
use hash::Digest;
use keys::{Seed, Spend, TAddr};
use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::io::{self, Error, ErrorKind};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tx::{TInput, TOutput, Tx};
use wallet::{Ledger, SETTLED, Viewer};
use zeroize::Zeroizing;

/// How long an end waits for the other's answer: a hub reads the chain before it gives one.
const ANSWER: Duration = Duration::from_secs(600);

/// How long a hub waits on a silent link: an end waiting for an answer gives up after `ANSWER` (audit #88).
const IDLE: Duration = Duration::from_mins(11);

/// The most links a hub holds at once, each a thread (audit #88). Provisional.
const LINKS: usize = 64;

/// How often the hub looks at the chain for what it owes it.
const LOOK: Duration = Duration::from_secs(10);

/// The fewest blocks a channel the hub opens on request must have before its bond's term ends. Provisional.
const LEEWAY: u64 = 10;

/// One end of a link to a hub or from it, to send on.
type Line = Arc<Mutex<(link::Seal, TcpStream)>>;

/// What the hub's threads share.
struct Shared {
    seed: Zeroizing<Seed>,
    dir: PathBuf,
    node: String,
    hub: Mutex<Hub>,
    /// The chain as far as the hub has followed it, watching the addresses its holds would be put at. Locked
    /// before `hub` when both are.
    chain: Mutex<Ledger>,
    /// That view at a height, to be kept on disk once the chain is `SETTLED` blocks past it. Locked after `chain`.
    settling: Mutex<Option<(u64, Zeroizing<Vec<u8>>)>>,
    /// The link of each one listening for payments, by its channel from the hub.
    listening: Mutex<HashMap<Id, Line>>,
    /// The link of the payer of each hold passed on, by the hold's lock.
    paying: Mutex<HashMap<[u8; 32], Line>>,
    /// The hub's own coins put into channels it opened and not yet seen spent. Locked after `hub`.
    spent: Mutex<Vec<Id>>,
    /// The hub's transparent addresses and their indices, made once: deriving them costs SLH-DSA key generations.
    mine: HashMap<TAddr, u32>,
    /// RandomX, one machine for the hub's every reading of the chain.
    work: Box<Work>,
    /// Held while a payer's channel is read from the chain's first block, one at a time.
    opening: Mutex<()>,
    /// The links open now.
    links: AtomicUsize,
}

/// RandomX's work hash of a key and a header's bytes.
type Work = dyn Fn(&[u8; 32], &[u8]) -> [u8; 32] + Send + Sync;

impl Shared {
    /// The keys of `t_addr`, one of the hub's addresses.
    fn own(&self, t_addr: &TAddr) -> io::Result<Spend> {
        let index = self.mine.get(t_addr).ok_or_else(|| Error::other("the channel is not this wallet's"))?;
        Ok(keys::transparent(&self.seed, *index))
    }
}

/// Runs the command `command`, one of this file's, on the arguments after it.
pub fn command(command: &str, rest: &[&str]) -> io::Result<()> {
    match (command, rest) {
        ("hub", [dir, at, node, fee]) => serve(dir, at, node, units(fee)?),
        ("hub-open", [at, channel]) => open(at, channel),
        ("hub-want", [store, at, node, amount, channel]) => want(Path::new(store), at, node, units(amount)?, channel),
        ("hub-receive", [store, at, node, channel, payment, amount, invoice]) => {
            receive(Path::new(store), at, node, &[channel, payment, amount, invoice])
        }
        ("hub-pay", [store, at, node, channel, payment, invoice]) => {
            pay(Path::new(store), at, node, &[channel, payment, invoice])
        }
        _ => usage(),
    }
}

/// Runs a hub: `dir` holds its channels and what was last paid in each, `at` is where it listens, `node` whose
/// chain it follows, `fee` what it keeps of a payment.
fn serve(dir: &str, at: &str, node: &str, fee: u64) -> io::Result<()> {
    let (seed, dir) = (seed()?, PathBuf::from(dir));
    std::fs::create_dir_all(&dir)?;
    let mut hub = Hub { fee, ..Hub::default() };
    for (kind, sides) in [("in", &mut hub.ins), ("out", &mut hub.outs)] {
        for file in std::fs::read_dir(&dir)?.filter_map(Result::ok).map(|entry| entry.path()) {
            let named = file.file_name().and_then(|name| name.to_str()).is_some_and(|name| name.starts_with(kind));
            if named && file.extension().is_some_and(|ext| ext == "channel") {
                let side = kept(&file)?;
                sides.insert((side.channel.tx, side.channel.index), side);
            }
        }
    }
    for line in std::fs::read_to_string(dir.join("passing")).unwrap_or_default().lines() {
        let named = |sides: &HashMap<Id, Side>, kind, file| sides.keys().copied().find(|id| name(kind, id) == file);
        let mut parts = line.split(' ');
        let key = parts.next().and_then(|key| wallet::lock_parse('k', key));
        let from = parts.next().and_then(|file| named(&hub.ins, "in", file));
        if let (Some(key), Some(from), Some(to)) =
            (key, from, parts.next().and_then(|file| named(&hub.outs, "out", file)))
        {
            hub.passing.insert(key, (from, to));
        }
    }
    println!("{} channels pay this hub and it pays in {}; the fee is {}", hub.ins.len(), hub.outs.len(), coins(fee));
    // The chain as the hub saw it a little before the end it last followed, if it kept that: it reads on from
    // there. A hold not watched then was made after that end, so nothing was paid to it below.
    let kept =
        std::fs::read(dir.join("chain")).ok().and_then(|sealed| wallet::stored(&wallet::store_key(&seed), &sealed));
    let kept = kept.and_then(|view| Ledger::decode(Viewer::new(&[0; 32], 0), &view));
    let mut chain = kept.unwrap_or_else(|| Ledger::new(Viewer::new(&[0; 32], 0)));
    // What comes back to the hub: at its bonds' owners, and where payers pay it.
    let owners = wallet::BONDS.map(|index| keys::t_address(&keys::transparent(&seed, index)));
    let receivers = hub.ins.values().map(|side| side.channel.receiver);
    for at in hub.ins.values().chain(hub.outs.values()).flat_map(holdings).chain(owners).chain(receivers) {
        if !chain.t_addrs.contains(&at) {
            chain.t_addrs.push(at);
        }
    }
    println!("the chain is known to block {}", chain.end.height);
    let (listening, paying, settling, node) = (Mutex::default(), Mutex::default(), Mutex::default(), node.to_string());
    let (hub, chain) = (Mutex::new(hub), Mutex::new(chain));
    let spent = Mutex::default();
    let indices = (0..ADDRESSES + FRESH).chain(wallet::BONDS);
    let mine = indices.map(|index| (keys::t_address(&keys::transparent(&seed, index)), index)).collect();
    let (work, opening, links) = (Box::new(randomx::work()), Mutex::new(()), AtomicUsize::new(0));
    let shared = Shared { seed, dir, node, hub, chain, settling, listening, paying, spent, mine, work, opening, links };
    let shared = Arc::new(shared);
    // A chain that left the one kept is read from its first block, at the second look.
    look(&shared).or_else(|_| look(&shared))?;
    let watcher = Arc::clone(&shared);
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(LOOK);
            if let Err(error) = look(&watcher) {
                println!("the chain could not be read: {error}");
            }
        }
    });
    for stream in TcpListener::bind(at)?.incoming().filter_map(Result::ok) {
        if shared.links.fetch_add(1, Ordering::SeqCst) >= LINKS {
            shared.links.fetch_sub(1, Ordering::SeqCst);
            continue;
        }
        let shared = Arc::clone(&shared);
        std::thread::spawn(move || {
            let ended = talk(&shared, stream);
            shared.links.fetch_sub(1, Ordering::SeqCst);
            // A link that is closed is the ordinary end of a conversation.
            if let Some(error) = ended.err().filter(|error| error.kind() != ErrorKind::UnexpectedEof) {
                println!("a link ended: {error}");
            }
        });
    }
    Ok(())
}

/// Follows the chain and sends it what the hub owes: closes, claims and its own holds taken back. A closed
/// channel the chain holds nothing more of for the hub is forgotten.
fn look(shared: &Shared) -> io::Result<()> {
    let mut chain = held(&shared.chain);
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |since| since.as_secs());
    match connect(&shared.node)?.follow(&mut chain, now, &*shared.work) {
        Ok(settled) => {
            // On disk goes what a long reading gave as settled, or the view taken that many blocks ago.
            let mut waiting = held(&shared.settling);
            let due = waiting.take_if(|(at, _)| *at + SETTLED as u64 <= chain.end.height).map(|(_, view)| view);
            if let Some(view) = settled.or(due) {
                super::save(&wallet::store_key(&shared.seed), &shared.dir.join("chain"), &view)?;
                *waiting = None;
            }
            waiting.get_or_insert_with(|| (chain.end.height, chain.encode()));
        }
        Err(error) => {
            // The node's chain left the one followed: read it again from the first block.
            *chain = std::mem::replace(&mut *chain, Ledger::new(Viewer::new(&[0; 32], 0))).again();
            return Err(error);
        }
    }
    let (shown, height) = (std::mem::take(&mut chain.shown), chain.end.height);
    let unspent = |id: &Id| {
        chain.public.iter().any(|coin| (coin.tx, coin.index) == *id) || chain.relays.iter().any(|bond| bond.at == *id)
    };
    held(&shared.spent).retain(unspent);
    let place = |at: &TAddr| {
        let watched = (0u32..).zip(&chain.t_addrs).find(|(_, watched)| *watched == at)?.0;
        chain.public.iter().find(|coin| coin.address == watched).map(|coin| (coin.tx, coin.index))
    };
    let mut hub = held(&shared.hub);
    for secret in shown {
        if let Some(to) = hub.learn(secret) {
            println!("the chain shows a secret: {} was closed by the one paid", name("out", &to));
        }
    }
    for (from, to) in hub.expire(height) {
        println!("a hold from {} for {} ran out with no secret", name("in", &from), name("out", &to));
    }
    let acts = hub.due(height, |at| place(at).is_some());
    for (paying, id) in hub.done(height, |at| place(at).is_some()) {
        let kind = if paying { "in" } else { "out" };
        println!("{} is closed and the chain holds nothing more of it for this wallet", name(kind, &id));
        retire(&shared.dir, kind, &id);
        hub.retire(paying, id);
    }
    save(&shared.dir, &hub)?;
    let own = |t_addr: TAddr| shared.own(&t_addr);
    for act in acts {
        let (what, file, tx) = match act {
            Act::Close(id) => {
                let Some(Side { channel, last: Some(last), .. }) = hub.ins.get(&id) else { continue };
                let keys = own(channel.receiver)?;
                let tx = channel.closed(last.total, &last.held, *last.signature, &keys, *random()?);
                ("the close of", name("in", &id), tx)
            }
            Act::Claim(id, on) => {
                let Some((side, at)) = hub.ins.get(&id).zip(place(&hub.ins[&id].channel.holding(&on))) else {
                    continue;
                };
                let Some(secret) = side.secret(&on) else { continue };
                let tx = side.channel.claim(at, &on, secret, &own(side.channel.receiver)?, *random()?);
                ("the claim of what is held in", name("in", &id), tx)
            }
            Act::Back(id, on) => {
                let Some((side, at)) = hub.outs.get(&id).zip(place(&hub.outs[&id].channel.holding(&on))) else {
                    continue;
                };
                let tx = side.channel.back(at, &on, &own(side.channel.payer())?, *random()?);
                ("the taking back of what was held in", name("out", &id), tx)
            }
        };
        println!("sending the chain {what} {file} at block {height}");
        // A node closes the link on one it has already: it is sent again at the next look if still owed.
        let _ = own_tx(&shared.node, tx.ok_or(ErrorKind::InvalidInput)?, *random()?);
    }
    for (channel, home) in unclosed(&chain, hub.outs.values().map(|side| &side.channel)) {
        let tx = channel.refund(&own(channel.payer())?, home, *random()?).ok_or(ErrorKind::InvalidInput)?;
        let out = name("out", &(channel.tx, channel.index));
        println!("taking {out} back into the bond at block {height}: its receiver did not close it");
        let _ = own_tx(&shared.node, tx, *random()?);
    }
    let receivers: Vec<TAddr> = hub.ins.values().map(|side| side.channel.receiver).collect();
    drop(hub);
    sweep(shared, &chain, &receivers)
}

/// The channels the hub opened out of its bond that the chain still holds at their height, where the hub alone
/// may take them back, each with the bond's address it takes them back to: so what a receiver never closed comes
/// back to the bond too, before `relay-end` takes the whole of it.
fn unclosed<'a>(chain: &Ledger, outs: impl Iterator<Item = &'a Channel>) -> Vec<(&'a Channel, TAddr)> {
    let open = |channel: &&Channel| chain.relays.iter().find(|bond| bond.at == (channel.tx, channel.index));
    let due = outs.filter(|channel| chain.end.height >= channel.height);
    due.filter_map(|channel| open(&channel).map(|bond| (channel, coinbase::home(&bond.name, bond.until, &bond.owner))))
        .collect()
}

/// Puts what came back to the hub into its relay's bond (the owner's decision, 2026-12-12): what its channels
/// held when closed or taken back, at the bond's owner, and what payers paid it, at the addresses it is paid at.
/// Once it is worth ten fees.
fn sweep(shared: &Shared, chain: &Ledger, receivers: &[TAddr]) -> io::Result<()> {
    let mut spent = held(&shared.spent);
    let Some((home, until, each)) = swept(&shared.seed, chain, &spent, receivers) else { return Ok(()) };
    let fee = tx::fee_floor(2);
    for (at, from, value) in each {
        let keys = shared.own(&chain.t_addrs[at as usize])?;
        let tx = signed(&keys, &from, None, vec![TOutput { value, t_addr: home }], fee, None, chain.end.height)?;
        println!("{} came back to the hub: into the bond, to block {until}", coins(value));
        let _ = own_tx(&shared.node, tx, *random()?);
        spent.extend(from);
    }
    Ok(())
}

/// What [`sweep`] sends back to the bond while its term runs: the bond's address and term, and for each address
/// the coins are at (the bond owner's, or a channel's fresh receiver in `receivers`), the coins and what reaches
/// the bond after the fee. Nothing while the coins come to less than ten fees, which would mostly go in fees.
fn swept(seed: &Seed, chain: &Ledger, spent: &[Id], receivers: &[TAddr]) -> Option<(TAddr, u64, Vec<Sweep>)> {
    let ((named, until, owner), _) = bond(seed, chain, spent)?;
    let back = |coin: &&wallet::Public| {
        let at = chain.t_addrs.get(coin.address as usize);
        at.is_some_and(|at| *at == owner || receivers.contains(at)) && !spent.contains(&(coin.tx, coin.index))
    };
    let back_coins: Vec<&wallet::Public> = chain.public.iter().filter(back).collect();
    let (fee, sum) = (tx::fee_floor(2), back_coins.iter().map(|coin| coin.value).sum::<u64>());
    if back_coins.is_empty() || sum < 10 * fee {
        return None;
    }
    // One transaction for each address the coins are at, each signed by its own key.
    let each = back_coins.iter().map(|coin| coin.address).collect::<std::collections::BTreeSet<u32>>().into_iter();
    let each = each.filter_map(|at| {
        let from: Vec<Id> =
            back_coins.iter().filter(|coin| coin.address == at).map(|coin| (coin.tx, coin.index)).collect();
        let value = back_coins.iter().filter(|coin| coin.address == at).map(|coin| coin.value).sum::<u64>();
        Some((at, from, value.checked_sub(fee).filter(|value| *value > 0)?))
    });
    Some((coinbase::home(&named, until, &owner), until, each.collect()))
}

/// One transaction of [`sweep`]'s: the wallet's address the coins are at, the coins, and what reaches the bond.
type Sweep = (u32, Vec<Id>, u64);

/// The addresses a close would put a channel's holds at: those of the last word and those that ran out.
fn holdings(side: &Side) -> impl Iterator<Item = TAddr> {
    side.held().iter().chain(&side.stale).map(|held| side.channel.holding(held))
}

/// Sets aside the files of a channel that is closed.
fn retire(dir: &Path, kind: &str, id: &Id) {
    let file = dir.join(name(kind, id));
    for ext in ["channel", "pay", "secret", "stale", "closed"] {
        let _ = std::fs::rename(
            file.with_extension(ext),
            dir.join(format!("closed-{}", name(kind, id))).with_extension(ext),
        );
    }
}

/// The conversation with one who connected, until the link ends.
fn talk(shared: &Shared, mut stream: TcpStream) -> io::Result<()> {
    stream.set_read_timeout(Some(IDLE))?;
    stream.set_write_timeout(Some(IDLE))?;
    let (seal, mut open) = link::accept(&mut stream, *random()?)?;
    let named = *seal.name();
    let line: Line = Arc::new(Mutex::new((seal, stream.try_clone()?)));
    let mut listens = None;
    let ended = loop {
        let message = match open.receive(&mut stream) {
            Ok(bytes) => Message::decode(&bytes).ok_or(ErrorKind::InvalidData)?,
            Err(error) => break error,
        };
        let reply = match message {
            Message::Terms => Message::Fee(held(&shared.hub).fee),
            Message::Open(channel) => opened(shared, *channel)?,
            Message::Want(receiver, value) => charge(shared, receiver, value),
            Message::Charged(receiver, value, paid) => wanted(shared, receiver, value, &paid)?,
            // Only for the hub's side of a channel it holds: the operator's other addresses stay unlinked to the
            // hub (audit #23).
            // The channel is looked for first: an unknown address costs no key (audit #88).
            Message::Prove(t_addr) => match in_channel(&held(&shared.hub), &t_addr).then(|| shared.own(&t_addr)) {
                Some(Ok(keys)) => Message::Am(Box::new(Proof::new(&keys, &named, *random()?))),
                _ => Message::Refused(Refused::Unknown),
            },
            Message::Listen(to, proof) => match paid_in(shared, to, &proof, &named) {
                Ok(()) => {
                    held(&shared.listening).insert(to, Arc::clone(&line));
                    listens = Some(to);
                    Message::Done
                }
                Err(why) => Message::Refused(why),
            },
            Message::Pay(from, to, payment) => match pass(shared, from, to, payment, &line)? {
                Ok(()) => continue, // the answer is the secret, when the one paid shows it
                Err(why) => Message::Refused(why),
            },
            Message::Secret(secret) => match listens.map(|to| settle(shared, to, secret)) {
                Some(Ok(plain)) => plain,
                Some(Err(error)) => break error,
                None => Message::Refused(Refused::Unknown),
            },
            Message::Paid(from, payment) => {
                let height = held(&shared.chain).end.height;
                let mut hub = held(&shared.hub);
                if hub.paid(from, payment, height) {
                    save(&shared.dir, &hub)?;
                    println!(
                        "paid in full in {}, which stands at {}",
                        name("in", &from),
                        coins(hub.ins[&from].total())
                    );
                    Message::Done
                } else {
                    Message::Refused(Refused::Payment)
                }
            }
            _ => break ErrorKind::InvalidData.into(),
        };
        say(&line, &reply)?;
    };
    if let Some(to) = listens {
        held(&shared.listening).remove(&to);
    }
    Err(ended)
}

/// Takes a payer's channel if it pays this hub and the chain holds it, settled.
/// The receiver is looked at first; the chain is read by one payer at a time, with the hub's one machine (audit
/// #88).
fn opened(shared: &Shared, channel: Channel) -> io::Result<Message> {
    if !shared.mine.contains_key(&channel.receiver) {
        return Ok(Message::Refused(Refused::Unknown));
    }
    let mut ledger = Ledger::new(Viewer::new(&[0; 32], 0));
    ledger.t_addrs = vec![channel.address()];
    let reading = held(&shared.opening);
    let (ledger, _, settled): Followed = follow(None, ledger, false, &shared.node, &*shared.work)?;
    drop(reading);
    let holds = |ledger: &Ledger| {
        ledger.public.iter().any(|coin| (coin.tx, coin.index, coin.value) == (channel.tx, channel.index, channel.value))
    };
    let settled = settled.and_then(|settled| Ledger::decode(Viewer::new(&[0; 32], 0), &settled));
    if !holds(&ledger) || !settled.as_ref().is_some_and(holds) {
        return Ok(Message::Refused(Refused::Unknown));
    }
    // What the payer pays comes to the hub at the receiver's address, and from there into the bond.
    let mut chain = held(&shared.chain);
    if !chain.t_addrs.contains(&channel.receiver) {
        chain.t_addrs.push(channel.receiver);
    }
    let (id, mut hub) = ((channel.tx, channel.index), held(&shared.hub));
    if let Entry::Vacant(new) = hub.ins.entry(id) {
        std::fs::write(shared.dir.join(name("in", &id)), wallet::channel_text(&channel))?;
        println!("{} pays this hub: {} to block {}", name("in", &id), coins(channel.value), channel.height);
        new.insert(Side::new(channel));
    }
    Ok(Message::Done)
}

/// Whether `t_addr` is the hub's side of a channel it holds: the address paid in a channel that pays it, or the
/// one that pays in a channel it pays in.
fn in_channel(hub: &Hub, t_addr: &TAddr) -> bool {
    hub.ins.values().any(|side| side.channel.receiver == *t_addr)
        || hub.outs.values().any(|side| side.channel.payer() == *t_addr)
}

/// Opens a channel of `value` from the hub to `receiver`, split off its relay's bond (the owner's decision,
/// 2026-12-12: a relay has one bond, which the hub's channels come out of and go back into): the channel and
/// the bond's rest are both locked to the bond's term, so the relay's stake stays whole but for the chain's fee,
/// which the hub's fee on the first payment covers (both 0.00001, provisional). One channel to each address, none
/// past what the bond holds or for a term about to end.
fn wanted(shared: &Shared, receiver: TAddr, value: u64, paid: &Digest) -> io::Result<Message> {
    let chain = held(&shared.chain);
    let mut hub = held(&shared.hub);
    if hub.outs.values().any(|side| side.channel.receiver == receiver) {
        return Ok(Message::Refused(Refused::Busy));
    }
    let mut spent = held(&shared.spent);
    let Some((relay, coins_free)) = bond(&shared.seed, &chain, &spent) else {
        return Ok(Message::Refused(Refused::Amount));
    };
    let used = std::fs::read(shared.dir.join("charged")).unwrap_or_default();
    if !charged(&chain, &relay, paid, &used) {
        return Ok(Message::Refused(Refused::Unknown));
    }
    let (named, until, owner) = relay;
    let (fee, mut sum, mut picked) = (tx::fee_floor(2), 0u64, vec![]);
    for coin in coins_free {
        if sum >= value + fee {
            break;
        }
        sum += coin.value;
        picked.push(coin.at);
    }
    if value == 0 || sum < value + fee || until < chain.end.height + LEEWAY {
        return Ok(Message::Refused(Refused::Amount));
    }
    let keys = bond_key(&shared.seed, &owner).map(|index| keys::transparent(&shared.seed, index));
    let keys = keys.ok_or(ErrorKind::InvalidData)?;
    let mut t_outputs = vec![TOutput { value, t_addr: keys::t_shared(&owner, &receiver, until) }];
    let home = coinbase::home(&named, until, &owner);
    t_outputs.extend((sum > value + fee).then(|| TOutput { value: sum - value - fee, t_addr: home }));
    let relay = tx::Relay { bond: 0, name: named, owner, until, receiver: Some(receiver) };
    let tx = signed(&keys, &picked, Some((until, named)), t_outputs, fee, Some(relay), chain.end.height)?;
    let id = tx.id();
    own_tx(&shared.node, tx, *random()?)?;
    let mut used = std::fs::OpenOptions::new().create(true).append(true).open(shared.dir.join("charged"))?;
    std::io::Write::write_all(&mut used, paid)?;
    spent.extend(picked);
    let (key, other) = (*keys.ml_dsa.verification_key.as_ref(), keys::t_other(&keys));
    let channel = Channel { tx: id, index: 0, value, key, other, receiver, height: until, home };
    std::fs::write(shared.dir.join(name("out", &(id, 0))), wallet::channel_text(&channel))?;
    println!("{} opened on request from the bond: {} to block {until}", name("out", &(id, 0)), coins(value));
    let answer = Message::Open(Box::new(Channel::decode(&channel.encode()).ok_or(ErrorKind::InvalidData)?));
    hub.outs.insert((id, 0), Side::new(channel));
    save(&shared.dir, &hub)?;
    Ok(answer)
}

/// What a channel out of the bond costs the one who wants it, and where to pay it: its fees, at the bond's
/// own address, where it counts with the bond (the owner's rule, 2026-12-12: the bond pays no fee for a channel).
fn charge(shared: &Shared, receiver: TAddr, value: u64) -> Message {
    let chain = held(&shared.chain);
    let busy = held(&shared.hub).outs.values().any(|side| side.channel.receiver == receiver);
    let spent = held(&shared.spent);
    match bond(&shared.seed, &chain, &spent) {
        _ if busy => Message::Refused(Refused::Busy),
        Some(((named, until, owner), coins))
            if value > 0 && coins.iter().map(|coin| coin.value).sum::<u64>() >= value =>
        {
            Message::Charge(coinbase::home(&named, until, &owner), charge_fee())
        }
        _ => Message::Refused(Refused::Amount),
    }
}

/// Whether the transaction `paid` paid the charge for a channel of `relay`: a coin of it the chain counts with the
/// relay's bond, at least the split's fee, and not named for a channel before (`used`, the IDs one after another).
fn charged(chain: &Ledger, relay: &Relay, paid: &Digest, used: &[u8]) -> bool {
    let fresh = used.as_chunks::<64>().0.iter().all(|id| id != paid);
    let ours =
        |bond: &&wallet::Bond| bond.at.0 == *paid && !bond.channel && (bond.name, bond.until, bond.owner) == *relay;
    fresh && chain.relays.iter().filter(ours).any(|bond| bond.value >= charge_fee())
}

/// The chain's fees a channel out of the bond costs it: the split that opens it, and the close or refund that
/// brings its rest back, straight into the bond (`Channel::home`).
fn charge_fee() -> u64 {
    2 * tx::fee_floor(2)
}

/// The relay this wallet's bonds hold most for, by its name, term and owner, with its bond's coins not yet spent,
/// largest first: what the hub's channels come out of and go back into.
fn bond<'a>(seed: &Seed, chain: &'a Ledger, spent: &[Id]) -> Option<(Relay, Vec<&'a wallet::Bond>)> {
    let height = chain.end.height;
    let mine = |bond: &&wallet::Bond| bond.until > height && !bond.channel && bond_key(seed, &bond.owner).is_some();
    let mut relays: HashMap<Relay, Vec<&wallet::Bond>> = HashMap::new();
    for bond in chain.relays.iter().filter(mine) {
        relays.entry((bond.name, bond.until, bond.owner)).or_default().push(bond);
    }
    let (relay, mut coins) = relays.into_iter().max_by_key(|(_, coins)| coins.iter().map(|c| c.value).sum::<u64>())?;
    coins.retain(|coin| !spent.contains(&coin.at));
    coins.sort_by_key(|coin| std::cmp::Reverse(coin.value));
    Some((relay, coins))
}

/// A relay as its bond names it: its name, the height its term ends and its owner.
type Relay = ([u8; 32], u64, TAddr);

/// A transparent transaction from the coins `from`, all at the address of `keys` (a bond's, shared to `bond`'s
/// term and relay name, when given), signed by them.
fn signed(
    keys: &Spend,
    from: &[Id],
    bond: Option<(u64, [u8; 32])>,
    t_outputs: Vec<TOutput>,
    fee: u64,
    relay: Option<tx::Relay>,
    height: u64,
) -> io::Result<Tx> {
    let (key, other) = (*keys.ml_dsa.verification_key.as_ref(), keys::t_other(keys));
    let input = |&(tx, index): &Id| {
        let shared =
            bond.map(|(until, name)| tx::Shared { height: until, receiver: keys::relay_receiver(&name), second: None });
        let signature = [0; keys::T_SIGNATURE];
        TInput { tx, index, key, other, signature, shared, locked: None, fallback: None, multi: None }
    };
    let (anchor, reveal, proof, nullifiers, outputs) = ([0; 64], [0; 32], vec![], vec![], vec![]);
    let t_inputs = from.iter().map(input).collect();
    let version = tx::VERSION;
    let mut tx = Tx {
        version,
        anchor,
        not_before: height,
        reveal,
        pool: 0,
        nullifiers,
        outputs,
        moves: vec![],
        t_inputs,
        t_outputs,
        fee,
        proof,
        relay,
    };
    let id = tx.id();
    for input in &mut tx.t_inputs {
        input.signature = keys::t_sign(keys, &id, *random()?);
    }
    // One key signs every input: its SLH-DSA leave is carried by the first alone.
    if let Some(first) = tx.t_inputs.first_mut() {
        first.fallback = Some(tx::Fallback::sign(keys, &id, *random()?));
    }
    Ok(tx)
}

/// Whether the hub pays in the channel `to`, one it knows or one whose file was put in its directory since,
/// and `proof` shows that the one it pays is at the other end of the link named `named`.
fn paid_in(shared: &Shared, to: Id, proof: &Proof, named: &Digest) -> Result<(), Refused> {
    let mut hub = held(&shared.hub);
    if let Entry::Vacant(new) = hub.outs.entry(to) {
        new.insert(kept(&shared.dir.join(name("out", &to))).map_err(|_| Refused::Unknown)?);
    }
    if proof.holds(&hub.outs[&to].channel.receiver, named) { Ok(()) } else { Err(Refused::Unknown) }
}

/// Passes a payer's hold on to the one listening on `to`, and keeps the payer's link for the secret.
fn pass(shared: &Shared, from: Id, to: Id, payment: Payment, payer: &Line) -> io::Result<Result<(), Refused>> {
    let Some(listener) = held(&shared.listening).get(&to).cloned() else { return Ok(Err(Refused::Absent)) };
    // Watched from now on: a close that puts either hold on the chain comes in a later block.
    let mut chain = held(&shared.chain);
    let mut hub = held(&shared.hub);
    let Some(keys) = hub.outs.get(&to).and_then(|side| shared.own(&side.channel.payer()).ok()) else {
        return Ok(Err(Refused::Unknown));
    };
    let on = match hub.pass((from, to), payment, chain.end.height, &keys, *random()?) {
        Ok(on) => on,
        Err(why) => return Ok(Err(why)),
    };
    for at in [&hub.ins[&from], &hub.outs[&to]].into_iter().flat_map(holdings) {
        if !chain.t_addrs.contains(&at) {
            chain.t_addrs.push(at);
        }
    }
    drop(chain);
    save(&shared.dir, &hub)?;
    let Some(passed) = on.held.last().copied() else { return Ok(Err(Refused::Payment)) };
    held(&shared.paying).insert(passed.lock, Arc::clone(payer));
    println!(
        "holding {} from {} for {}, {} held in it now",
        coins(passed.amount),
        name("in", &from),
        name("out", &to),
        on.held.len()
    );
    say(&listener, &Message::Held(on))?;
    Ok(Ok(()))
}

/// Takes the secret from the one paid in `to`: gives it the word the hold earned and the payer the secret.
fn settle(shared: &Shared, to: Id, secret: [u8; 32]) -> io::Result<Message> {
    let height = held(&shared.chain).end.height;
    let mut hub = held(&shared.hub);
    let Some(keys) = hub.outs.get(&to).and_then(|side| shared.own(&side.channel.payer()).ok()) else {
        return Ok(Message::Refused(Refused::Unknown));
    };
    let Some((word, from)) = hub.settle(to, secret, height, &keys, *random()?) else {
        return Ok(Message::Refused(Refused::Payment));
    };
    save(&shared.dir, &hub)?;
    println!("a secret came: {} is owed and has {GRACE} blocks to pay before it is closed", name("in", &from));
    if let Some(payer) = held(&shared.paying).remove(&lock(&secret)) {
        let _ = say(&payer, &Message::Secret(secret));
    }
    Ok(Message::Paid(to, word))
}

/// Tells the hub at `hub` of the payer's channel in `channel`.
fn open(hub: &str, channel: &str) -> io::Result<()> {
    let (mut line, channel) = (Link::to(hub)?, channel_in(channel)?);
    match line.ask(&Message::Open(Box::new(channel)))? {
        Message::Done => println!("the hub has the channel"),
        other => println!("the hub does not take it: {}", why(&other)),
    }
    Ok(())
}

/// The index of the next public address the wallet has never shown, past the `issued` that `wallet rpc` gave out
/// on the same store too: each channel a hub opens to it goes to its own, so no two channels, and no channel and
/// a depositor, are linked by address (audit #96).
fn fresh(ledger: &Ledger, issued: usize) -> Option<u32> {
    u32::try_from(ledger.t_addrs.len().max(issued)).ok().filter(|index| *index < super::ADDRESSES + super::FRESH)
}

/// Asks the hub at `hub` for a channel of `amount` to a fresh public address of this wallet's and writes it to
/// `file`. The store keeps the address watched, so what the channel pays is found.
fn want(store: &Path, hub: &str, node: &str, amount: u64, file: &str) -> io::Result<()> {
    let seed = seed()?;
    let reader = super::Reader::new(&seed, store);
    let (mut ledger, ..) = chain(&reader, store, node, &[])?;
    let issued = std::fs::read_to_string(super::rpc::beside(store, "issued")).ok().and_then(|n| n.trim().parse().ok());
    let index = fresh(&ledger, issued.unwrap_or(0));
    let index = index.ok_or_else(|| Error::other("the wallet's fresh public addresses are used up"))?;
    let receiver = keys::t_address(&keys::transparent(&seed, index));
    ledger.t_addrs.push(receiver);
    super::save(&reader.key, store, &ledger.encode())?;
    let (home, fee) = match Link::to(hub)?.ask(&Message::Want(receiver, amount))? {
        // No more than a channel's fee could ever be: the hub sets the charge, the one who pays it checks it.
        Message::Charge(home, fee) if fee <= 16 * tx::fee_floor(2) => (home, fee),
        other => return Err(Error::other(format!("the hub opens no channel: {}", why(&other)))),
    };
    println!("the channel's fee, {}, is paid first, to the hub's bond", coins(fee));
    let followed = chain(&reader, store, node, &[])?;
    let paid = super::send("unshield", &[&wallet::t_text(&home), &coins(fee)], &seed, &reader, store, followed)?;
    println!("waiting for it to be mined, for the hub to open the channel");
    for _ in 0..super::LOOKS {
        std::thread::sleep(std::time::Duration::from_secs(10));
        match Link::to(hub)?.ask(&Message::Charged(receiver, amount, paid))? {
            Message::Open(channel) if channel.receiver == receiver && channel.value == amount => {
                std::fs::write(file, wallet::channel_text(&channel))?;
                let height = channel.height;
                println!("the hub opened a channel of {} to block {height}; it pays in it once mined", coins(amount));
                return Ok(());
            }
            Message::Refused(Refused::Unknown) => {}
            other => return Err(Error::other(format!("the hub opens no channel: {}", why(&other)))),
        }
    }
    Err(Error::other("the fee is not mined yet: ask again once it is"))
}

/// Waits at the hub at `hub` for a payment of `amount` in the channel in `channel`, whose last payment is in
/// `payment` if there was one, and writes the invoice to give the payer in `invoice`. The chain is followed
/// from the wallet's view in `store`.
fn receive(store: &Path, hub: &str, node: &str, [channel, payment, amount, invoice]: &[&str; 4]) -> io::Result<()> {
    let (seed, channel, amount, secret) = (seed()?, channel_in(channel)?, units(amount)?, random::<32>()?);
    let (to, (total, ..), keys) = ((channel.tx, channel.index), last(payment)?, own(&seed, &channel.receiver)?);
    let kept = format!("{payment}.secret");
    std::fs::write(&kept, wallet::lock_text('s', &secret))?;
    let mut line = Link::to(hub)?;
    line.hub(&channel.payer())?;
    let proof = Box::new(Proof::new(&keys, line.seal.name(), *random()?));
    if !matches!(line.ask(&Message::Listen(to, proof))?, Message::Done) {
        return Err(Error::other("the hub does not pay in this channel"));
    }
    std::fs::write(invoice, wallet::invoice_text(&lock(&secret), &to, amount))?;
    println!("give the payer the invoice; waiting for {}", coins(amount));
    // Holds of others' payments in the channel come too: they are passed over, not taken for a payment that
    // failed (audit #13). The wait ends with the link's own, `ANSWER` without a word.
    let offer = loop {
        let Message::Held(offer) = line.hear()? else { return Err(ErrorKind::InvalidData.into()) };
        if offer.held.iter().any(|held| held.lock == lock(&secret)) {
            break offer;
        }
    };
    let (ledger, ..) = chain(&super::Reader::new(&seed, store), store, node, &[])?;
    let height = ledger.end.height;
    let held = offer.held.iter().copied().find(|held| held.lock == lock(&secret) && held.amount >= amount);
    let held = held.filter(|held| held.height >= height + LEAST && offer.total == total && offer.good(&channel));
    let Some(held) = held else {
        return Err(Error::other("what the hub holds is not this payment: nothing was shown"));
    };
    // The secret is worth the hold only while the channel's output is there to close, and the hold ends before
    // the hub may take the channel back alone. The wallet's own view does not watch that output: one that
    // does is read from the first block.
    let mut watch = Ledger::new(Viewer::new(&[0; 32], 0));
    watch.t_addrs = vec![channel.address()];
    let (watch, ..) = follow(None, watch, false, node, randomx::work())?;
    if !stands(&channel, &held, &watch) {
        return Err(Error::other("the channel is spent or ends before the hold does: nothing was shown"));
    }
    std::fs::write(payment, payment_out(offer.total, &offer.held, &offer.signature))?;
    let word = match line.ask(&Message::Secret(*secret)) {
        Ok(Message::Paid(_, word)) if !word.held.contains(&held) && word.total == total + held.amount => word,
        _ => return taken(node, ledger, &channel, (&offer, &held), *secret, &keys),
    };
    if !word.good(&channel) {
        println!("the hub's payment is not its word");
        return taken(node, ledger, &channel, (&offer, &held), *secret, &keys);
    }
    std::fs::write(payment, payment_out(word.total, &word.held, &word.signature))?;
    std::fs::remove_file(&kept)?;
    let (paid, stands) = (coins(held.amount), coins(word.total));
    println!("paid {paid}; the channel stands at {stands}, this wallet's if closed before block {}", channel.height);
    Ok(())
}

/// Whether the hold `held` in `channel` can still be taken on the chain `watch` followed with the channel's
/// address watched: the channel's output is unspent there, and the hold ends before the channel does.
fn stands(channel: &Channel, held: &Held, watch: &Ledger) -> bool {
    let output = (channel.tx, channel.index, channel.value);
    held.height < channel.height && watch.public.iter().any(|coin| (coin.tx, coin.index, coin.value) == output)
}

/// Takes on the chain what a hub shown the secret did not pay: closes the channel with the hub's word `offer`,
/// and claims the hold `on` once the close is in a block. Both must be mined below the hold's height. `ledger`
/// is the chain as far as it was followed, which the close can only come after.
fn taken(
    node: &str,
    mut ledger: Ledger,
    channel: &Channel,
    (offer, on): (&Payment, &Held),
    secret: [u8; 32],
    keys: &Spend,
) -> io::Result<()> {
    println!("the hub did not pay after the secret: closing the channel and claiming before block {}", on.height);
    let close = channel.closed(offer.total, &offer.held, *offer.signature, keys, *random()?);
    let (close, watched) = (close.ok_or(ErrorKind::InvalidInput)?, u32::try_from(ledger.t_addrs.len()).ok());
    ledger.t_addrs.push(channel.holding(on));
    let (mut closed, mut claimed) = (false, false);
    loop {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |since| since.as_secs());
        connect(node)?.follow(&mut ledger, now, randomx::work())?;
        let there = ledger.public.iter().find(|coin| Some(coin.address) == watched).map(|coin| (coin.tx, coin.index));
        let height = ledger.end.height;
        if claimed && there.is_none() {
            println!("claimed at block {height}: {} is this wallet's in the open", coins(on.put() - on.fee()));
            return Ok(());
        }
        if height >= on.height {
            return Err(Error::other("the hold ran out before the claim was mined: the coins are the hub's again"));
        }
        // A node closes the link on a transaction it has already: each is sent again until the chain shows it.
        if let Some(at) = there {
            (closed, claimed) = (true, true);
            let claim = channel.claim(at, on, secret, keys, *random()?).ok_or(ErrorKind::InvalidInput)?;
            let _ = connect(node)?.send(claim, *random()?);
        } else if !closed {
            let _ = connect(node)?.send(Tx::decode(&close.encode()).ok_or(ErrorKind::InvalidData)?, *random()?);
        }
        std::thread::sleep(LOOK);
    }
}

/// Pays the invoice in `invoice` through the hub at `hub`, in the payer's channel to it in `channel`. `payment`
/// is the file of the last payment in the channel, if there was one: it is written anew, with what is held.
/// The chain is followed from the wallet's view in `store`.
fn pay(store: &Path, hub: &str, node: &str, [channel, payment, invoice]: &[&str; 3]) -> io::Result<()> {
    let (seed, channel) = (seed()?, channel_in(channel)?);
    let (key, to, amount) =
        wallet::invoice_parse(std::fs::read_to_string(invoice)?.trim()).ok_or(ErrorKind::InvalidInput)?;
    let (keys, from, before) =
        (own(&seed, &channel.payer())?, (channel.tx, channel.index), std::fs::read(payment).ok());
    let (total, mut holds, _) = last(payment)?;
    let mut line = Link::to(hub)?;
    line.hub(&channel.receiver)?;
    let Message::Fee(fee) = line.ask(&Message::Terms)? else { return Err(ErrorKind::InvalidData.into()) };
    // The fee is the hub's to name, at the moment of paying: one past the bound is not signed for.
    if fee > dearest(amount) {
        return Err(Error::other(format!("the hub asks a fee of {}: too much, not paid", coins(fee))));
    }
    let height = chain(&super::Reader::new(&seed, store), store, node, &[])?.0.end.height;
    let held =
        Held { amount: amount.checked_add(fee).ok_or(ErrorKind::InvalidInput)?, lock: key, height: height + HOLD };
    if held.height >= channel.height {
        return Err(Error::other("the channel ends too soon to hold a payment"));
    }
    // Holds that ran out are left out of the word: the chain gives them to no one but this wallet.
    holds.retain(|held| held.height > height);
    holds.push(held);
    let signed = channel.pay(&keys, total, &holds, *random()?);
    let signed =
        signed.ok_or_else(|| Error::other("more than the channel holds or can hold, or too little to claim"))?;
    // Kept until the next word replaces it: with it the coins come back if the hub closes and nobody claims.
    std::fs::write(payment, payment_out(total, &holds, &signed))?;
    println!("holding {} and the hub's fee of {} to block {}", coins(amount), coins(fee), held.height);
    let offer = Payment { total, held: holds.clone(), signature: Box::new(signed) };
    match line.ask(&Message::Pay(from, to, offer))? {
        Message::Secret(secret) if lock(&secret) == key => {}
        refused @ Message::Refused(_) => {
            // The hub says it took nothing, and the channel stands as it did. But it has the signature: the
            // word with the hold is kept apart, for `channel-back` if the hub closes with it after all.
            std::fs::copy(payment, format!("{payment}.refused"))?;
            println!("the word the hub refused is in {payment}.refused: keep it until block {}", held.height);
            match before {
                Some(before) => std::fs::write(payment, before)?,
                None => std::fs::remove_file(payment)?,
            }
            println!("not paid: {}", why(&refused));
            return Err(Error::other("not paid"));
        }
        other => {
            println!("not paid: {}. The hold is in {payment} until block {}", why(&other), held.height);
            return Err(Error::other("not paid"));
        }
    }
    holds.pop();
    let total = total + held.amount;
    let signed = channel.pay(&keys, total, &holds, *random()?).ok_or(ErrorKind::InvalidInput)?;
    std::fs::write(payment, payment_out(total, &holds, &signed))?;
    let word = Payment { total, held: holds, signature: Box::new(signed) };
    let taken = matches!(line.ask(&Message::Paid(from, word))?, Message::Done);
    println!("paid {} and a fee of {}; the channel stands at {}", coins(amount), coins(fee), coins(total));
    if taken { Ok(()) } else { Err(Error::other("the hub did not take the payment that followed the secret")) }
}

/// The most a payer signs for as a hub's fee on `amount`: a fiftieth, or a transaction's own fee if that is
/// more. Provisional.
fn dearest(amount: u64) -> u64 {
    (amount / 50).max(tx::fee_floor(0))
}

/// A client's link to a hub.
struct Link {
    stream: TcpStream,
    seal: link::Seal,
    open: link::Open,
}

impl Link {
    fn to(hub: &str) -> io::Result<Link> {
        let mut stream = TcpStream::connect(hub)?;
        stream.set_read_timeout(Some(ANSWER))?;
        let (seal, open) = link::connect(&mut stream, *random()?)?;
        Ok(Link { stream, seal, open })
    }

    /// Has the other end show that it holds `t_addr`, the hub's address in a channel: one in the middle of the
    /// link cannot.
    fn hub(&mut self, t_addr: &TAddr) -> io::Result<()> {
        match self.ask(&Message::Prove(*t_addr))? {
            Message::Am(proof) if proof.holds(t_addr, self.seal.name()) => Ok(()),
            _ => Err(Error::other("the one that answers is not the hub of this channel")),
        }
    }

    fn ask(&mut self, message: &Message) -> io::Result<Message> {
        self.seal.send(&mut self.stream, &message.encode())?;
        self.hear()
    }

    fn hear(&mut self) -> io::Result<Message> {
        Ok(Message::decode(&self.open.receive(&mut self.stream)?).ok_or(ErrorKind::InvalidData)?)
    }
}

/// The last payment of the channel in the file `payment`: nothing paid or held if there is no such file.
fn last(payment: &str) -> io::Result<(u64, Vec<Held>, [u8; keys::T_SIGNATURE])> {
    if Path::new(payment).exists() { payment_in(payment) } else { Ok((0, vec![], [0; keys::T_SIGNATURE])) }
}

/// A refusal in words.
fn why(answer: &Message) -> &'static str {
    match answer {
        Message::Refused(Refused::Unknown) => "it does not know the channel, or the chain does not hold it settled",
        Message::Refused(Refused::Busy) => "a channel holds as many payments as it may",
        Message::Refused(Refused::Payment) => "the payment is not at the total the channel stands at",
        Message::Refused(Refused::Amount) => "too little to pass on, or more than the next channel has",
        Message::Refused(Refused::Height) => "a channel ends too soon",
        Message::Refused(Refused::Absent) => "the one to be paid is not waiting at the hub",
        _ => "it answered something else",
    }
}

/// The file name of a channel: whether it pays the hub or the hub pays in it, and the output it is.
fn name(kind: &str, (tx, index): &Id) -> String {
    let first = u64::from_be_bytes(*tx.first_chunk().unwrap_or(&[0; 8]));
    format!("{kind}-{first:016x}-{index}.channel")
}

/// The channel in `file` with what the files beside it say was last paid and held, shown, and ran out.
fn kept(file: &Path) -> io::Result<Side> {
    let read = |kind: &str| std::fs::read_to_string(file.with_extension(kind)).ok();
    let last = payment_in(&file.with_extension("pay").to_string_lossy()).ok();
    let secrets = read("secret").unwrap_or_default();
    Ok(Side {
        channel: channel_in(&file.to_string_lossy())?,
        last: last.map(|(total, held, signed)| Payment { total, held, signature: Box::new(signed) }),
        secrets: secrets.lines().filter_map(|line| wallet::lock_parse('s', line.trim())).collect(),
        stale: read("stale").and_then(|text| wallet::held_parse(text.trim())).map_or(vec![], |(_, stale, _)| stale),
        closed: file.with_extension("closed").exists(),
    })
}

/// Writes beside each channel's file what was last paid and held in it, in the form `wallet channel-close` and
/// `channel-claim` read, the secrets shown and the holds that ran out; and which holds are on their way.
fn save(dir: &Path, hub: &Hub) -> io::Result<()> {
    for (kind, side) in hub.ins.values().map(|side| ("in", side)).chain(hub.outs.values().map(|side| ("out", side))) {
        let file = dir.join(name(kind, &(side.channel.tx, side.channel.index)));
        let put = |ext: &str, text: Option<String>| match text {
            Some(text) => std::fs::write(file.with_extension(ext), text),
            None => std::fs::remove_file(file.with_extension(ext)).or(Ok(())),
        };
        put("pay", side.last.as_ref().map(|last| payment_out(last.total, &last.held, &last.signature)))?;
        let secrets: Vec<String> = side.secrets.iter().map(|secret| wallet::lock_text('s', secret)).collect();
        put("secret", (!secrets.is_empty()).then(|| secrets.join("\n")))?;
        let stale = wallet::held_text(0, &side.stale, &[0; keys::T_SIGNATURE]);
        put("stale", (!side.stale.is_empty()).then_some(stale))?;
        put("closed", side.closed.then(String::new))?;
    }
    let passing = hub
        .passing
        .iter()
        .map(|(key, (from, to))| format!("{} {} {}\n", wallet::lock_text('k', key), name("in", from), name("out", to)));
    std::fs::write(dir.join("passing"), passing.collect::<String>())
}

fn say(line: &Line, message: &Message) -> io::Result<()> {
    let mut line = held(line);
    let (seal, stream) = &mut *line;
    seal.send(stream, &message.encode())
}

/// A lock, whether or not a thread died holding it.
fn held<T>(of: &Mutex<T>) -> MutexGuard<'_, T> {
    of.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Sends one of the hub's own transactions to its node as it is: a hub is a relay whose address the chain names
/// already, so a path of relays hides nothing (audit #86).
fn own_tx(node: &str, tx: Tx, randomness: [u8; 32]) -> io::Result<()> {
    let mut node = connect(node)?;
    node.direct = true;
    node.send(tx, randomness)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_secret_is_shown_only_for_a_hold_the_chain_still_gives() {
        let (key, other, receiver) = ([1; keys::T_KEY], [2; keys::T_ADDR], [3; keys::T_ADDR]);
        let channel = Channel { tx: [4; 64], index: 1, value: 900, key, other, receiver, height: 500, home: other };
        let held = Held { amount: 70, lock: [5; 32], height: 400 };
        let mut watch = Ledger::new(Viewer::new(&[0; 32], 0));
        assert!(!stands(&channel, &held, &watch), "the hub has taken the channel back, or never made it");
        watch.public.push(wallet::Public { tx: [4; 64], index: 1, address: 0, value: 900, bond: None });
        assert!(stands(&channel, &held, &watch));
        assert!(!stands(&channel, &Held { height: 500, ..held }, &watch), "the hub alone spends from that height");
        assert!(!stands(&Channel { value: 901, ..channel }, &held, &watch), "not the coins the channel names");
    }

    /// A relay's bond at `owner`, 200 NLZ to block 100, in the view of a hub at block `height`.
    fn bonded(seed: &Seed, height: u64) -> (Ledger, TAddr, TAddr) {
        let owner = keys::t_address(&keys::transparent(seed, wallet::BONDS.start));
        let receiver = keys::t_address(&keys::transparent(seed, 5));
        let mut chain = Ledger::new(Viewer::new(seed, 0));
        chain.end.height = height;
        let bond =
            wallet::Bond { at: ([1; 64], 0), name: [7; 32], owner, until: 100, value: 200, channel: false, term: 100 };
        chain.relays.push(bond);
        chain.t_addrs = vec![owner, receiver];
        (chain, owner, receiver)
    }

    #[test]
    fn relay_design_4_what_channels_bring_back_goes_to_the_bond_by_itself() {
        let seed = [3; 32];
        let fee = tx::fee_floor(2);
        let (mut chain, owner, receiver) = bonded(&seed, 50);
        let coin = |tx, address, value| wallet::Public { tx: [tx; 64], index: 0, address, value, bond: None };
        // A close's rest at the bond owner's address, and what a payer paid at a channel's fresh receiver.
        chain.public = vec![coin(2, 0, 20 * fee), coin(3, 1, 5 * fee), coin(4, 1, 7 * fee)];
        let (home, until, each) = swept(&seed, &chain, &[([4; 64], 0)], &[receiver]).unwrap();
        assert_eq!((home, until), (coinbase::home(&[7; 32], 100, &owner), 100), "to the bond's own address");
        assert_eq!(each, [(0, vec![([2; 64], 0)], 19 * fee), (1, vec![([3; 64], 0)], 4 * fee)], "a coin spent stays");
        chain.public.truncate(1);
        chain.public[0].value = 9 * fee;
        assert!(swept(&seed, &chain, &[], &[receiver]).is_none(), "less than ten fees waits for more");
        let (mut ended, ..) = bonded(&seed, 100);
        ended.public = vec![coin(2, 0, 20 * fee)];
        assert!(swept(&seed, &ended, &[], &[receiver]).is_none(), "the term is out: relay-end takes it");
    }

    #[test]
    fn relay_design_5_a_channel_its_receiver_never_closed_comes_back_into_the_bond() {
        let seed = [3; 32];
        let (mut chain, owner, receiver) = bonded(&seed, 99);
        let key = *keys::transparent(&seed, wallet::BONDS.start).ml_dsa.verification_key.as_ref();
        let other = keys::t_other(&keys::transparent(&seed, wallet::BONDS.start));
        let channel = Channel { tx: [5; 64], index: 0, value: 90, key, other, receiver, height: 100, home: owner };
        let open =
            wallet::Bond { at: ([5; 64], 0), name: [7; 32], owner, until: 100, value: 90, channel: true, term: 100 };
        chain.relays.push(open);
        assert!(unclosed(&chain, [&channel].into_iter()).is_empty(), "before its height the receiver may close it");
        chain.end.height = 100;
        let home = coinbase::home(&[7; 32], 100, &owner);
        let back: Vec<(Id, TAddr)> =
            unclosed(&chain, [&channel].into_iter()).iter().map(|(c, to)| ((c.tx, c.index), *to)).collect();
        assert_eq!(back, [(([5; 64], 0), home)], "into the bond's address");
        chain.relays.pop();
        assert!(unclosed(&chain, [&channel].into_iter()).is_empty(), "closed: nothing to take back");
    }

    #[test]
    fn relay_design_3_the_one_who_wants_a_channel_pays_its_fee_and_not_the_bond() {
        let seed = [3; 32];
        let (mut chain, owner, _) = bonded(&seed, 50);
        let relay = ([7; 32], 100, owner);
        let fee = charge_fee();
        let paid = |tx, value| wallet::Bond { at: ([tx; 64], 0), value, ..chain.relays[0] };
        chain.relays.extend([paid(8, fee), paid(9, fee - 1)]);
        assert!(charged(&chain, &relay, &[8; 64], &[]), "the fee, counted with the bond");
        assert!(!charged(&chain, &relay, &[9; 64], &[]), "less than the fee");
        assert!(!charged(&chain, &relay, &[6; 64], &[]), "not on the chain yet");
        assert!(!charged(&chain, &relay, &[8; 64], &[[8; 64], [5; 64]].concat()), "named for a channel before");
        assert!(!charged(&chain, &([7; 32], 101, owner), &[8; 64], &[]), "another relay's bond");
    }

    #[test]
    fn relay_design_7_each_channel_goes_to_a_fresh_address() {
        let (mut chain, ..) = bonded(&[3; 32], 50);
        chain.t_addrs = vec![[0; keys::T_ADDR]; 4];
        assert_eq!(fresh(&chain, 0), Some(4), "past the addresses the wallet shows");
        chain.t_addrs.push([1; keys::T_ADDR]);
        assert_eq!(fresh(&chain, 0), Some(5), "never one given before");
        chain.t_addrs.resize((super::super::ADDRESSES + super::super::FRESH) as usize, [2; keys::T_ADDR]);
        assert_eq!(fresh(&chain, 0), None, "used up: refused, not one given twice");
    }

    #[test]
    fn a_hubs_fee_is_bounded_before_the_payer_signs() {
        assert_eq!(dearest(1_000_000_000), 20_000_000);
        assert_eq!(dearest(100), tx::fee_floor(0));
    }
}

//! Paying through a hub over the encrypted link (`docs/channels.md`, "Through a hub"): the hub (`wallet hub`),
//! the payer's `hub-open` and `hub-pay`, and `hub-receive` of the one paid. The rules are `channel::hub`'s; this
//! is the links, the files and the chain.
//!
//! Each end writes what it would need on the chain before it sends what gives the other end something: the
//! hold before the secret, the secret before the plain payment. So whoever is left without an answer closes
//! and claims with `wallet channel-close` and `channel-claim` on the files it has. The hub does so itself: it
//! follows the chain and sends what `Hub::due` says it owes.

use super::{
    Followed, chain, channel_in, coins, connect, follow, own, payment_in, payment_out, random, seed, units, usage,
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
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tx::Tx;
use wallet::{Ledger, SETTLED, Viewer};
use zeroize::Zeroizing;

/// How long an end waits for the other's answer: a hub reads the chain before it gives one.
const ANSWER: Duration = Duration::from_secs(600);

/// How often the hub looks at the chain for what it owes it.
const LOOK: Duration = Duration::from_secs(10);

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
}

/// Runs the command `command`, one of this file's, on the arguments after it.
pub fn command(command: &str, rest: &[&str]) -> io::Result<()> {
    match (command, rest) {
        ("hub", [dir, at, node, fee]) => serve(dir, at, node, units(fee)?),
        ("hub-open", [at, channel]) => open(at, channel),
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
    let kept = std::fs::read(dir.join("chain")).ok().and_then(|sealed| wallet::stored(&seed, &sealed));
    let kept = kept.and_then(|view| Ledger::decode(Viewer::new(&[0; 32], 0), &view));
    let mut chain = kept.unwrap_or_else(|| Ledger::new(Viewer::new(&[0; 32], 0)));
    for at in hub.ins.values().chain(hub.outs.values()).flat_map(holdings) {
        if !chain.t_addrs.contains(&at) {
            chain.t_addrs.push(at);
        }
    }
    println!("the chain is known to block {}", chain.end.height);
    let (listening, paying, settling, node) = (Mutex::default(), Mutex::default(), Mutex::default(), node.to_string());
    let (hub, chain) = (Mutex::new(hub), Mutex::new(chain));
    let shared = Arc::new(Shared { seed, dir, node, hub, chain, settling, listening, paying });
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
        let shared = Arc::clone(&shared);
        std::thread::spawn(move || {
            // A link that is closed is the ordinary end of a conversation.
            if let Some(error) = talk(&shared, stream).err().filter(|error| error.kind() != ErrorKind::UnexpectedEof) {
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
    match connect(&shared.node)?.follow(&mut chain, now, randomx::work()) {
        Ok(settled) => {
            // On disk goes what a long reading gave as settled, or the view taken that many blocks ago.
            let mut waiting = held(&shared.settling);
            let due = waiting.take_if(|(at, _)| *at + SETTLED as u64 <= chain.end.height).map(|(_, view)| view);
            if let Some(view) = settled.or(due) {
                super::save(&shared.seed, &shared.dir.join("chain"), &view)?;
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
    let own = |t_addr: TAddr| own(&shared.seed, &t_addr);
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
        let _ = connect(&shared.node)?.send(tx.ok_or(ErrorKind::InvalidInput)?, *random()?);
    }
    Ok(())
}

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
            Message::Prove(t_addr) => match own(&shared.seed, &t_addr) {
                Ok(keys) => Message::Am(Box::new(Proof::new(&keys, &named, *random()?))),
                Err(_) => Message::Refused(Refused::Unknown),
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
fn opened(shared: &Shared, channel: Channel) -> io::Result<Message> {
    let mut ledger = Ledger::new(Viewer::new(&[0; 32], 0));
    ledger.t_addrs = vec![channel.address()];
    let (ledger, _, settled): Followed = follow(None, ledger, false, &shared.node, randomx::work())?;
    let holds = |ledger: &Ledger| {
        ledger.public.iter().any(|coin| (coin.tx, coin.index, coin.value) == (channel.tx, channel.index, channel.value))
    };
    let settled = settled.and_then(|settled| Ledger::decode(Viewer::new(&[0; 32], 0), &settled));
    if own(&shared.seed, &channel.receiver).is_err() || !holds(&ledger) || !settled.as_ref().is_some_and(holds) {
        return Ok(Message::Refused(Refused::Unknown));
    }
    let (id, mut hub) = ((channel.tx, channel.index), held(&shared.hub));
    if let Entry::Vacant(new) = hub.ins.entry(id) {
        std::fs::write(shared.dir.join(name("in", &id)), wallet::channel_text(&channel))?;
        println!("{} pays this hub: {} to block {}", name("in", &id), coins(channel.value), channel.height);
        new.insert(Side::new(channel));
    }
    Ok(Message::Done)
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
    let Some(keys) = hub.outs.get(&to).and_then(|side| own(&shared.seed, &side.channel.payer()).ok()) else {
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
    let Some(keys) = hub.outs.get(&to).and_then(|side| own(&shared.seed, &side.channel.payer()).ok()) else {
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
    let Message::Held(offer) = line.hear()? else { return Err(ErrorKind::InvalidData.into()) };
    let (ledger, ..) = chain(&seed, store, node)?;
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
            println!("claimed at block {height}: {} is this wallet's in the open", coins(on.amount - on.fee()));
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
    let height = chain(&seed, store, node)?.0.end.height;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_secret_is_shown_only_for_a_hold_the_chain_still_gives() {
        let (key, other, receiver) = ([1; keys::T_KEY], [2; 128], [3; 128]);
        let channel = Channel { tx: [4; 64], index: 1, value: 900, key, other, receiver, height: 500 };
        let held = Held { amount: 70, lock: [5; 32], height: 400 };
        let mut watch = Ledger::new(Viewer::new(&[0; 32], 0));
        assert!(!stands(&channel, &held, &watch), "the hub has taken the channel back, or never made it");
        watch.public.push(wallet::Public { tx: [4; 64], index: 1, address: 0, value: 900, bond: None });
        assert!(stands(&channel, &held, &watch));
        assert!(!stands(&channel, &Held { height: 500, ..held }, &watch), "the hub alone spends from that height");
        assert!(!stands(&Channel { value: 901, ..channel }, &held, &watch), "not the coins the channel names");
    }

    #[test]
    fn a_hubs_fee_is_bounded_before_the_payer_signs() {
        assert_eq!(dearest(1_000_000_000), 20_000_000);
        assert_eq!(dearest(100), tx::fee_floor(0));
    }
}

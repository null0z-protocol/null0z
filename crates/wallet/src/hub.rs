//! Paying through a hub over the encrypted link (`docs/channels.md`, "Through a hub"): the hub (`wallet hub`),
//! the payer's `hub-open` and `hub-pay`, and `hub-receive` of the one paid. The rules are `channel::hub`'s; this
//! is the links, the files and the chain.
//!
//! Each end writes what it would need on the chain before it sends what gives the other end something: the
//! hold before the secret, the secret before the plain payment. So whoever is left without an answer closes
//! and claims with `wallet channel-close` and `channel-claim` on the files it has.

use super::{Followed, channel_in, coins, follow, own, payment_in, random, seed, units, usage};
use channel::hub::{HOLD, Hub, Id, LEAST, Message, Payment, Refused, Side};
use channel::public::{Channel, Held, lock};
use keys::Seed;
use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::io::{self, Error, ErrorKind};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use wallet::{Ledger, Viewer};
use zeroize::Zeroizing;

/// How long an end waits for the other's answer: a hub reads the chain before it gives one.
const ANSWER: Duration = Duration::from_secs(600);

/// One end of a link to a hub or from it, to send on.
type Line = Arc<Mutex<(link::Seal, TcpStream)>>;

/// What the hub's threads share.
struct Shared {
    seed: Zeroizing<Seed>,
    dir: PathBuf,
    node: String,
    hub: Mutex<Hub>,
    /// The link of each one listening for payments, by its channel from the hub.
    listening: Mutex<HashMap<Id, Line>>,
    /// The link of the payer whose hold was passed on in a channel from the hub, by that channel.
    paying: Mutex<HashMap<Id, Line>>,
}

/// Runs the command `command`, one of this file's, on the arguments after it.
pub fn command(command: &str, rest: &[&str]) -> io::Result<()> {
    match (command, rest) {
        ("hub", [dir, at, node, fee]) => serve(dir, at, node, units(fee)?),
        ("hub-open", [at, channel]) => open(at, channel),
        ("hub-receive", [at, node, channel, payment, amount, invoice]) => {
            receive(at, node, channel, payment, amount, invoice)
        }
        ("hub-pay", [at, node, channel, payment, invoice]) => pay(at, node, channel, payment, invoice),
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
    for (from, to) in hub.ins.keys().flat_map(|from| hub.outs.keys().map(move |to| (*from, *to))) {
        if std::fs::read_to_string(dir.join(name("in", &from)).with_extension("to"))
            .is_ok_and(|on| on == name("out", &to))
        {
            hub.passing.insert(from, to);
        }
    }
    println!("{} channels pay this hub and it pays in {}; the fee is {}", hub.ins.len(), hub.outs.len(), coins(fee));
    let (listening, paying) = Default::default();
    let shared = Arc::new(Shared { seed, dir, node: node.to_string(), hub: Mutex::new(hub), listening, paying });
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

/// The conversation with one who connected, until the link ends.
fn talk(shared: &Shared, mut stream: TcpStream) -> io::Result<()> {
    let (seal, mut open) = link::accept(&mut stream, *random()?)?;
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
            Message::Listen(to) => match paid_in(shared, to) {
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
                let mut hub = held(&shared.hub);
                if hub.paid(from, payment) {
                    keep(&shared.dir, "in", &hub.ins[&from], None)?;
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
    let (ledger, _, settled): Followed = follow(ledger, false, &shared.node, randomx::work())?;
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

/// Whether the hub pays in the channel `to`: one it knows, or one whose file was put in its directory since.
fn paid_in(shared: &Shared, to: Id) -> Result<(), Refused> {
    let mut hub = held(&shared.hub);
    if let Entry::Vacant(new) = hub.outs.entry(to) {
        new.insert(kept(&shared.dir.join(name("out", &to))).map_err(|_| Refused::Unknown)?);
    }
    Ok(())
}

/// Passes a payer's hold on to the one listening on `to`, and keeps the payer's link for the secret.
fn pass(shared: &Shared, from: Id, to: Id, payment: Payment, payer: &Line) -> io::Result<Result<(), Refused>> {
    let Some(listener) = held(&shared.listening).get(&to).cloned() else { return Ok(Err(Refused::Absent)) };
    let ledger = Ledger::new(Viewer::new(&[0; 32], 0));
    let height = follow(ledger, false, &shared.node, randomx::work())?.0.end.height;
    let mut hub = held(&shared.hub);
    let Some(keys) = hub.outs.get(&to).and_then(|side| own(&shared.seed, &side.channel.payer()).ok()) else {
        return Ok(Err(Refused::Unknown));
    };
    let on = match hub.pass((from, to), payment, height, &keys, *random()?) {
        Ok(on) => on,
        Err(why) => return Ok(Err(why)),
    };
    keep(&shared.dir, "in", &hub.ins[&from], Some(&name("out", &to)))?;
    keep(&shared.dir, "out", &hub.outs[&to], None)?;
    held(&shared.paying).insert(to, Arc::clone(payer));
    println!(
        "holding {} from {} for {}",
        coins(on.held.map_or(0, |held| held.amount)),
        name("in", &from),
        name("out", &to)
    );
    say(&listener, &Message::Held(on))?;
    Ok(Ok(()))
}

/// Takes the secret from the one paid in `to`: gives it the plain payment and the payer the secret.
fn settle(shared: &Shared, to: Id, secret: [u8; 32]) -> io::Result<Message> {
    let mut hub = held(&shared.hub);
    let Some(keys) = hub.outs.get(&to).and_then(|side| own(&shared.seed, &side.channel.payer()).ok()) else {
        return Ok(Message::Refused(Refused::Unknown));
    };
    let Some((plain, from)) = hub.settle(to, secret, &keys, *random()?) else {
        return Ok(Message::Refused(Refused::Payment));
    };
    keep(&shared.dir, "in", &hub.ins[&from], Some(&name("out", &to)))?;
    keep(&shared.dir, "out", &hub.outs[&to], None)?;
    let ends = hub.ins[&from].waits.as_ref().and_then(|waits| waits.held).map_or(0, |held| held.height);
    println!("the secret came: {} is owed; without it, close and claim before block {ends}", name("in", &from));
    if let Some(payer) = held(&shared.paying).remove(&to) {
        let _ = say(&payer, &Message::Secret(secret));
    }
    Ok(Message::Paid(to, plain))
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

/// Waits at `hub` for a payment of `amount` in the channel from it in `channel`, and takes it. `payment` is the
/// file of the last payment in the channel, if there was one; `invoice` is written for the payer.
fn receive(hub: &str, node: &str, channel: &str, payment: &str, amount: &str, invoice: &str) -> io::Result<()> {
    let (channel, amount, secret) = (channel_in(channel)?, units(amount)?, random::<32>()?);
    let (to, total) = ((channel.tx, channel.index), total(payment)?);
    let beside = |kind: &str| format!("{payment}.{kind}");
    std::fs::write(beside("secret"), wallet::lock_text('s', &secret))?;
    let mut line = Link::to(hub)?;
    if !matches!(line.ask(&Message::Listen(to))?, Message::Done) {
        return Err(Error::other("the hub does not pay in this channel"));
    }
    std::fs::write(invoice, wallet::invoice_text(&lock(&secret), &to, amount))?;
    println!("give the payer the invoice; waiting for {}", coins(amount));
    let Message::Held(offer) = line.hear()? else { return Err(ErrorKind::InvalidData.into()) };
    let height = follow(Ledger::new(Viewer::new(&[0; 32], 0)), false, node, randomx::work())?.0.end.height;
    let held = offer.held.filter(|held| held.lock == lock(&secret) && held.amount >= amount);
    let held = held.filter(|held| held.height >= height + LEAST && offer.total == total && offer.good(&channel));
    let Some(held) = held else {
        return Err(Error::other("what the hub holds is not this payment: nothing was shown"));
    };
    std::fs::write(beside("held"), wallet::held_text(offer.total, &held, &offer.signature))?;
    let plain = match line.ask(&Message::Secret(*secret)) {
        Ok(Message::Paid(_, plain)) if plain.held.is_none() && plain.total == total + held.amount => plain,
        _ => {
            println!("the hub did not pay after the secret: before block {}, run", held.height);
            println!(
                "wallet channel-close <node> <channel file> {0} and channel-claim with {0} and {1}",
                beside("held"),
                beside("secret")
            );
            return Err(Error::other("not paid"));
        }
    };
    if !plain.good(&channel) {
        return Err(Error::other("the hub's payment is not its word: close and claim with the held payment"));
    }
    std::fs::write(payment, wallet::payment_text(plain.total, &plain.signature))?;
    std::fs::remove_file(beside("held"))?;
    std::fs::remove_file(beside("secret"))?;
    println!("paid {}; the channel stands at {}", coins(held.amount), coins(plain.total));
    Ok(())
}

/// Pays the invoice in `invoice` through the hub at `hub`, in the payer's channel to it in `channel`. `payment`
/// is the file of the last payment in the channel, if there was one.
fn pay(hub: &str, node: &str, channel: &str, payment: &str, invoice: &str) -> io::Result<()> {
    let (seed, channel) = (seed()?, channel_in(channel)?);
    let (key, to, amount) =
        wallet::invoice_parse(std::fs::read_to_string(invoice)?.trim()).ok_or(ErrorKind::InvalidInput)?;
    let (keys, total, from) = (own(&seed, &channel.payer())?, total(payment)?, (channel.tx, channel.index));
    let mut line = Link::to(hub)?;
    let Message::Fee(fee) = line.ask(&Message::Terms)? else { return Err(ErrorKind::InvalidData.into()) };
    let height = follow(Ledger::new(Viewer::new(&[0; 32], 0)), false, node, randomx::work())?.0.end.height;
    let held =
        Held { amount: amount.checked_add(fee).ok_or(ErrorKind::InvalidInput)?, lock: key, height: height + HOLD };
    if held.height >= channel.height {
        return Err(Error::other("the channel ends too soon to hold a payment"));
    }
    let signed = channel.pay(&keys, total, Some(&held), *random()?);
    let signed = signed.ok_or_else(|| Error::other("more than the channel holds, or too little to claim"))?;
    // Kept until the plain payment replaces it: with it the coins come back if the hub closes and nobody claims.
    let beside = format!("{payment}.held");
    std::fs::write(&beside, wallet::held_text(total, &held, &signed))?;
    println!("holding {} and the hub's fee of {} to block {}", coins(amount), coins(fee), held.height);
    let offer = Payment { total, held: Some(held), signature: Box::new(signed) };
    match line.ask(&Message::Pay(from, to, offer))? {
        Message::Secret(secret) if lock(&secret) == key => {}
        other => {
            println!("not paid: {}. The hold is in {beside} until block {}", why(&other), held.height);
            return Err(Error::other("not paid"));
        }
    }
    let total = total + held.amount;
    let signed = channel.pay(&keys, total, None, *random()?).ok_or(ErrorKind::InvalidInput)?;
    std::fs::write(payment, wallet::payment_text(total, &signed))?;
    std::fs::remove_file(&beside)?;
    let plain = Payment { total, held: None, signature: Box::new(signed) };
    let taken = matches!(line.ask(&Message::Paid(from, plain))?, Message::Done);
    println!("paid {} and a fee of {}; the channel stands at {}", coins(amount), coins(fee), coins(total));
    if taken { Ok(()) } else { Err(Error::other("the hub did not take the plain payment")) }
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

    fn ask(&mut self, message: &Message) -> io::Result<Message> {
        self.seal.send(&mut self.stream, &message.encode())?;
        self.hear()
    }

    fn hear(&mut self) -> io::Result<Message> {
        Ok(Message::decode(&self.open.receive(&mut self.stream)?).ok_or(ErrorKind::InvalidData)?)
    }
}

/// What the channel whose last payment is in `payment` stands at: nothing if there is no such file.
fn total(payment: &str) -> io::Result<u64> {
    if Path::new(payment).exists() { Ok(payment_in(payment)?.0) } else { Ok(0) }
}

/// A refusal in words.
fn why(answer: &Message) -> &'static str {
    match answer {
        Message::Refused(Refused::Unknown) => "it does not know the channel, or the chain does not hold it settled",
        Message::Refused(Refused::Busy) => "a payment in the channel still waits",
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

/// The channel in `file` with what the files beside it say was last paid, held and shown.
fn kept(file: &Path) -> io::Result<Side> {
    let read = |kind: &str| std::fs::read_to_string(file.with_extension(kind)).ok();
    let plain = read("pay").and_then(|text| wallet::payment_parse(text.trim()));
    let hold = read("held").and_then(|text| wallet::held_parse(text.trim()));
    Ok(Side {
        channel: channel_in(&file.to_string_lossy())?,
        last: plain.map(|(total, signed)| Payment { total, held: None, signature: Box::new(signed) }),
        waits: hold.map(|(total, held, signed)| Payment { total, held: Some(held), signature: Box::new(signed) }),
        secret: read("secret").and_then(|text| wallet::lock_parse('s', text.trim())),
    })
}

/// Writes beside a channel's file what was last paid, held and shown in it, in the forms `wallet channel-close`
/// and `channel-claim` read; `on` is the channel a hold was passed on in.
fn keep(dir: &Path, kind: &str, side: &Side, on: Option<&str>) -> io::Result<()> {
    let file = dir.join(name(kind, &(side.channel.tx, side.channel.index)));
    let put = |ext: &str, text: Option<String>| match text {
        Some(text) => std::fs::write(file.with_extension(ext), text),
        None => std::fs::remove_file(file.with_extension(ext)).or(Ok(())),
    };
    put("pay", side.last.as_ref().map(|last| wallet::payment_text(last.total, &last.signature)))?;
    let hold =
        side.waits.as_ref().and_then(|waits| Some(wallet::held_text(waits.total, &waits.held?, &waits.signature)));
    put("to", on.filter(|_| hold.is_some()).map(str::to_string))?;
    put("held", hold)?;
    put("secret", side.secret.map(|secret| wallet::lock_text('s', &secret)))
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

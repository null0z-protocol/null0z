//! Paying through a relay over the encrypted link (`docs/channels.md`, "Through a relay"): what a relay runs to
//! pass payments, `relay-serve`, which `node --relay` starts on a wallet whose seed comes from the node's identity
//! (`node::passing`) and which is no command for a person; the payer's `relay-open` and `relay-pay`; `relay-want`
//! and `relay-receive` of the one paid. The rules are `channel::hub`'s; this is the links, the files and the chain.
//!
//! A payer links to the relay's own place, as a peer does, and says `peer::PAY` first. The node passes what it opens
//! there to `relay-serve` on this machine, whose link from the node starts with their token and the payer's link's
//! name: the name the relay's proofs sign, so a payer checks them against its own link.
//!
//! Each end writes what it would need on the chain before it sends what gives the other end something: the
//! hold before the secret, the secret before the plain payment. So whoever is left without an answer closes
//! and claims with `wallet channel-close` and `channel-claim` on the files it has. The relay does so itself: it
//! follows the chain and sends what `Hub::due` says it owes.
//!
//! The relay's wallet keeps the relay's bond too (`tend`): it posts one of what its address 0 holds, renews it
//! before its term ends, and at the term's end pays it all to the address in the node's file `return`, if there is
//! one (the owner's rule that a relay and the one that passes its payments are one thing; release 9, provisional).

use super::{
    ADDRESSES, FRESH, Followed, bond_key, chain, channel_in, coins, connect, follow, own, payment_in, payment_out,
    random, seed, units, usage,
};
use channel::hub::{Act, GRACE, HOLD, Hub, Id, LEAST, Message, Payment, Proof, Refused, Side};
use channel::public::{Channel, Held, lock};
use hash::Digest;
use keys::{Seed, Spend, TAddr};
use std::collections::BTreeMap;
use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::io::{self, Error, ErrorKind};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use tx::{TInput, TOutput, Tx};
use wallet::{Ledger, SETTLED, Viewer};
use zeroize::Zeroizing;

/// How long an end waits for the other's answer: a relay reads the chain before it gives one.
const ANSWER: Duration = Duration::from_secs(600);

/// How long a relay waits on a silent link: an end waiting for an answer gives up after `ANSWER` (audit #88).
const IDLE: Duration = Duration::from_mins(11);

/// The most links a relay holds at once, each a thread (audit #88). Provisional.
const LINKS: usize = 64;

/// How often the relay looks at the chain for what it owes it.
const LOOK: Duration = Duration::from_secs(10);

/// How old the last good look may be when the relay signs a payment on or settles one: past it the deadlines it
/// judges by may have run out on the chain (audit #186).
const STALE: Duration = Duration::from_mins(1);

/// The fewest blocks a channel the relay opens on request must have before its bond's term ends. Provisional.
const LEEWAY: u64 = 10;

/// The commands of this file.
pub const OWN: [&str; 7] =
    ["relay-serve", "relay-open", "relay-want", "relay-receive", "relay-pay", "relay-revoke", "relay-rekey"];

/// Blocks before its term ends that the relay renews its bond: time to post it again if the first is lost. Provisional.
const RENEW: u64 = 2 * wallet::PENDING;

/// What a relay keeps of a payment it passes, in ten floors of the chain's fee: 0.0001, what the public test
/// network's relays ran with before it was built in. Provisional.
const FEES: u64 = 10;

/// One end of a link to a relay or from it, to send on.
type Line = Arc<Mutex<(link::Seal, TcpStream)>>;

/// What the relay's threads share.
struct Shared {
    seed: Zeroizing<Seed>,
    /// The relay's name, which its bond names.
    name: [u8; 32],
    /// The relay's address 0: where its bond is paid in, and the bond's owner.
    float: TAddr,
    /// The node's directory, where the file `return` is looked for.
    home: PathBuf,
    /// Where the channels' files are: `hub` in the node's directory.
    dir: PathBuf,
    node: String,
    hub: Mutex<Hub>,
    /// The chain as far as the relay has followed it, watching the addresses its holds would be put at. Locked
    /// before `hub` when both are.
    chain: Mutex<Ledger>,
    /// That view at a height, to be kept on disk once the chain is `SETTLED` blocks past it. Locked after `chain`.
    settling: Mutex<Option<(u64, Zeroizing<Vec<u8>>)>>,
    /// The link of each one listening for payments, by its channel from the relay.
    listening: Mutex<HashMap<Id, Line>>,
    /// The link of the payer of each hold passed on, by the hold's lock.
    paying: Mutex<HashMap<[u8; 32], Line>>,
    /// The relay's own coins put into transactions and not yet seen spent, each with the height it was sent at.
    /// Locked after `hub`.
    spent: Mutex<HashMap<Id, u64>>,
    /// The relay's transparent addresses and their indices, made once: deriving them costs SLH-DSA key generations.
    mine: Mine,
    /// RandomX, one machine for the relay's every reading of the chain.
    work: Box<Work>,
    /// Held while a payer's channel is read from the chain's first block, one at a time.
    opening: Mutex<()>,
    /// The links open now.
    links: AtomicUsize,
    /// When the chain was last read whole.
    looked: Mutex<Instant>,
    /// What the node opens each link it passes on with, from the second line of standard input.
    token: Zeroizing<[u8; 32]>,
}

/// A relay's transparent addresses and their indices.
type Mine = HashMap<TAddr, u32>;

/// RandomX's work hash of a key and a header's bytes.
type Work = dyn Fn(&[u8; 32], &[u8]) -> [u8; 32] + Send + Sync;

impl Shared {
    /// The keys of `t_addr`, one of the relay's addresses.
    fn own(&self, t_addr: &TAddr) -> io::Result<Spend> {
        let index = self.mine.get(t_addr).ok_or_else(|| Error::other("the channel is not this wallet's"))?;
        Ok(keys::transparent(&self.seed, *index))
    }
}

/// Runs the command `command`, one of this file's, on the arguments after it.
pub fn command(command: &str, rest: &[&str]) -> io::Result<()> {
    match (command, rest) {
        ("relay-serve", [home, at, node, name]) => {
            serve(Path::new(home), at, node, super::unhex(name).ok_or(ErrorKind::InvalidInput)?)
        }
        ("relay-open", [at, channel]) => open(at, channel),
        ("relay-want", [store, at, node, amount, channel]) => want(Path::new(store), at, node, units(amount)?, channel),
        ("relay-receive", [store, at, node, channel, payment, amount, invoice]) => {
            receive(Path::new(store), at, node, &[channel, payment, amount, invoice])
        }
        ("relay-pay", [store, at, node, channel, payment, invoice]) => {
            pay(Path::new(store), at, node, &[channel, payment, invoice])
        }
        ("relay-revoke", [store, node, name]) => rekey(Path::new(store), node, name, None),
        ("relay-rekey", [store, node, name, new]) => rekey(Path::new(store), node, name, Some(new)),
        _ => usage(),
    }
}

/// Moves the live bond of the relay `name`, owned by this wallet, to the relay `new`, or with none to the name no
/// key holds (`coinbase::revoked`): from the block after it is mined the old name is no relay, wherever its key is
/// (`docs/network.md`, section 19). The bond keeps its term and its coins, less the fee.
fn rekey(store: &Path, node: &str, name: &str, new: Option<&str>) -> io::Result<()> {
    let hex = |text: &str| super::unhex(text).ok_or_else(|| Error::other("a relay's name is 64 hex digits"));
    let (seed, name, new) = (seed()?, hex(name)?, new.map(hex).transpose()?);
    let reader = super::Reader::new(&seed, store);
    let (chain, ..) = chain(&reader, store, node, &[])?;
    let (index, from, bond, relay) = rekeyed(&chain, &name, new, |owner| bond_key(&seed, owner))?;
    let tx =
        signed(&keys::transparent(&seed, index), &from, vec![bond], tx::fee_floor(2), Some(relay), chain.end.height)?;
    own_tx(node, tx, *random()?)?;
    let to = if new.is_some() { "moved to the relay" } else { "revoked: it lies under the name" };
    println!(
        "the bond of {} is {to} {}, to block {}",
        super::release::hex(&name),
        super::release::hex(&relay.name),
        relay.until
    );
    Ok(())
}

/// The rekey of the bond of the relay `name` in `chain` to `new`, or to its revoked name: the index of the key that
/// owns it (`key` gives it, for an address of the wallet's), the coins at its address, all of them, and the bond and
/// registration they go to. The coins are under one term, or the state would refuse the rekey for those left behind.
fn rekeyed(
    chain: &Ledger,
    name: &[u8; 32],
    new: Option<[u8; 32]>,
    key: impl Fn(&TAddr) -> Option<u32>,
) -> io::Result<(u32, Vec<Coin>, TOutput, tx::Relay)> {
    let height = chain.end.height;
    let live = |bond: &&wallet::Bond| bond.name == *name && !bond.channel && bond.until > height;
    let mut bonds: Vec<&wallet::Bond> = chain.relays.iter().filter(live).collect();
    bonds.sort_by_key(|bond| bond.at);
    let first = **bonds.first().ok_or_else(|| Error::other("no bond of that relay is live"))?;
    let index = key(&first.owner).ok_or_else(|| Error::other("the relay's bond is another wallet's"))?;
    if bonds.iter().any(|bond| (bond.until, bond.owner) != (first.until, first.owner)) {
        return Err(Error::other("the relay's bond lies under two terms: let it renew into one first"));
    }
    let new = new.unwrap_or_else(|| coinbase::revoked(&first.at));
    let sum = bonds.iter().map(|bond| bond.value).sum::<u64>();
    let value =
        sum.checked_sub(tx::fee_floor(2)).filter(|value| *value > 0).ok_or_else(|| Error::other("too little"))?;
    let (owner, until) = (first.owner, first.until);
    let bond = TOutput { value, t_addr: coinbase::home(&new, until, &owner) };
    let from = bonds.iter().map(|bond| (bond.at, Some((until, *name)))).collect();
    Ok((index, from, bond, tx::Relay { bond: 0, name: new, owner, until, receiver: None }))
}

/// Passes payments for the relay named `relay` whose node keeps `home`: the directory `hub` in it holds the
/// channels and what was last paid in each, `at` is where it takes the links the node passes on, on this machine,
/// `node` whose chain it follows.
fn serve(home: &Path, at: &str, node: &str, relay: [u8; 32]) -> io::Result<()> {
    let ((seed, token), dir, fee) = (fed()?, home.join("hub"), FEES * tx::fee_floor(2));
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
    println!("{} channels pay this relay and it pays in {}; the fee is {}", hub.ins.len(), hub.outs.len(), coins(fee));
    // The chain as the relay saw it a little before the end it last followed, if it kept that: it reads on from
    // there. A hold not watched then was made after that end, so nothing was paid to it below.
    let mut chain = viewed(&seed, &dir).unwrap_or_else(|| Ledger::new(Viewer::new(&[0; 32], 0)));
    // What comes back to the relay: at its bonds' owners, and where payers pay it.
    let owners = wallet::BONDS.map(|index| keys::t_address(&keys::transparent(&seed, index)));
    let receivers = hub.ins.values().map(|side| side.channel.receiver);
    let float = keys::t_address(&keys::transparent(&seed, 0));
    let addresses = hub.ins.values().chain(hub.outs.values()).flat_map(holdings).chain(owners).chain(receivers);
    for at in addresses.chain([float]) {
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
    let home = home.to_path_buf();
    let shared = Shared {
        seed,
        name: relay,
        float,
        home,
        dir,
        node,
        hub,
        chain,
        settling,
        listening,
        paying,
        spent,
        mine,
        work,
        opening,
        links,
        token,
        looked: Mutex::new(Instant::now()),
    };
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
    let listener = TcpListener::bind(at)?;
    if !listener.local_addr()?.ip().is_loopback() {
        return Err(Error::other("relay-serve takes links from the node on this machine alone"));
    }
    for stream in listener.incoming().filter_map(Result::ok) {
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

/// The view of the chain the relay saved in `dir`, if it saved one.
fn viewed(seed: &Seed, dir: &Path) -> Option<Ledger> {
    let view = wallet::stored(&wallet::store_key(seed), &std::fs::read(dir.join("chain")).ok()?)?;
    Ledger::decode(Viewer::new(&[0; 32], 0), &view)
}

/// What to read on from once the node's chain left `left`: the view `kept`, or the first block if `left` was that
/// view and got no further. The two in turn, as a node that prunes no longer has its first block to give.
fn back(left: Ledger, kept: Option<Ledger>) -> Ledger {
    let tried = |kept: &Ledger| (kept.end.height..=kept.end.height + 1).contains(&left.end.height);
    let Some(mut kept) = kept.filter(|kept| !tried(kept)) else { return left.again(None) };
    for at in left.t_addrs {
        if !kept.t_addrs.contains(&at) {
            kept.t_addrs.push(at);
        }
    }
    kept
}

/// Follows the chain and sends it what the relay owes: closes, claims and its own holds taken back. A closed
/// channel the chain holds nothing more of for the relay is forgotten.
fn look(shared: &Shared) -> io::Result<()> {
    let mut chain = held(&shared.chain);
    match connect(&shared.node)?.follow(&mut chain, wallet::clock, &*shared.work) {
        Ok(settled) => {
            // On disk goes what a long reading gave as settled, or the view taken that many blocks ago.
            let mut waiting = held(&shared.settling);
            let due = waiting.take_if(|(at, _)| *at + SETTLED as u64 <= chain.end.height).map(|(_, view)| view);
            if let Some(view) = settled.or(due) {
                super::save(&wallet::store_key(&shared.seed), &shared.dir.join("chain"), &view)?;
                *waiting = None;
            }
            waiting.get_or_insert_with(|| (chain.end.height, chain.encode()));
            *held(&shared.looked) = Instant::now();
        }
        Err(error) => {
            // Any other failure left the view at the last block it took whole, to read on from.
            if error.kind() == ErrorKind::InvalidData {
                let left = std::mem::replace(&mut *chain, Ledger::new(Viewer::new(&[0; 32], 0)));
                *chain = back(left, viewed(&shared.seed, &shared.dir));
                // The view waiting to be saved may be of the chain that was left.
                *held(&shared.settling) = None;
            }
            return Err(error);
        }
    }
    let (shown, height) = (std::mem::take(&mut chain.shown), chain.end.height);
    frees(&mut held(&shared.spent), &chain);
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
    sweep(shared, &chain, &receivers)?;
    tend(shared, &chain)
}

/// The channels the relay opened out of its bond that the chain still holds at their height, where the relay alone
/// may take them back, each with the bond's address it takes them back to: so what a receiver never closed comes
/// back to the bond too, before `relay-end` takes the whole of it.
fn unclosed<'a>(chain: &Ledger, outs: impl Iterator<Item = &'a Channel>) -> Vec<(&'a Channel, TAddr)> {
    let open = |channel: &&Channel| chain.relays.iter().find(|bond| bond.at == (channel.tx, channel.index));
    let due = outs.filter(|channel| chain.end.height >= channel.height);
    due.filter_map(|channel| open(&channel).map(|bond| (channel, coinbase::home(&bond.name, bond.until, &bond.owner))))
        .collect()
}

/// Puts what came back to the relay into its bond (the owner's decision, 2026-12-12): what its channels
/// held when closed or taken back, at the bond's owner, and what payers paid it, at the addresses it is paid at.
/// Once it is worth ten fees.
fn sweep(shared: &Shared, chain: &Ledger, receivers: &[TAddr]) -> io::Result<()> {
    let mut spent = held(&shared.spent);
    let Some((home, until, each)) = swept(&shared.mine, chain, &spent, receivers) else { return Ok(()) };
    let fee = tx::fee_floor(2);
    for (at, from, value) in each {
        let keys = shared.own(&chain.t_addrs[at as usize])?;
        let inputs: Vec<Coin> = from.iter().map(|id| (*id, None)).collect();
        let tx = signed(&keys, &inputs, vec![TOutput { value, t_addr: home }], fee, None, chain.end.height)?;
        println!("{} came back to the relay: into the bond, to block {until}", coins(value));
        let _ = own_tx(&shared.node, tx, *random()?);
        spent.extend(from.into_iter().map(|id| (id, chain.end.height)));
    }
    Ok(())
}

/// What [`sweep`] sends back to the bond while its term runs: the bond's address and term, and for each address
/// the coins are at (the bond owner's, or a channel's fresh receiver in `receivers`), the coins and what reaches
/// the bond after the fee. Nothing while the coins come to less than ten fees, which would mostly go in fees.
fn swept(
    mine: &Mine,
    chain: &Ledger,
    spent: &HashMap<Id, u64>,
    receivers: &[TAddr],
) -> Option<(TAddr, u64, Vec<Sweep>)> {
    let ((named, until, owner), _) = bond(mine, chain, spent)?;
    let back = |coin: &&wallet::Public| {
        let at = chain.t_addrs.get(coin.address as usize);
        at.is_some_and(|at| *at == owner || receivers.contains(at)) && !spent.contains_key(&(coin.tx, coin.index))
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

/// Lets go of the coins set aside that `chain` shows spent, and of those it has not for `wallet::PENDING` blocks: their
/// transaction is taken for lost, as at a node that stopped before it told others, and they are sent anew.
fn frees(spent: &mut HashMap<Id, u64>, chain: &Ledger) {
    let unspent = |id: &Id| {
        chain.public.iter().any(|coin| (coin.tx, coin.index) == *id) || chain.relays.iter().any(|bond| bond.at == *id)
    };
    spent.retain(|id, sent| unspent(id) && chain.end.height < *sent + wallet::PENDING);
}

/// Keeps the relay's own bond at each look, as [`steps`] says. What is sent is set aside until the chain shows it
/// spent, or for `wallet::PENDING` blocks. A file `return` that holds no address stops the renewing and returns nothing.
fn tend(shared: &Shared, chain: &Ledger) -> io::Result<()> {
    let to = std::fs::read_to_string(shared.home.join("return")).ok();
    let mut spent = held(&shared.spent);
    let mine = |t_addr: &TAddr| shared.mine.contains_key(t_addr);
    for (signer, from, t_outputs, relay, what) in
        steps(chain, (&shared.float, &shared.name), &spent, to.as_deref(), mine)
    {
        let tx = signed(&shared.own(&signer)?, &from, t_outputs, tx::fee_floor(2), relay, chain.end.height)?;
        match own_tx(&shared.node, tx, *random()?) {
            Ok(()) => {
                println!("{what}");
                spent.extend(from.iter().map(|(id, _)| (*id, chain.end.height)));
            }
            Err(error) => println!("the node did not take it ({what}): {error}"),
        }
    }
    Ok(())
}

/// One transaction of the relay's own: the address whose key signs it, its coins, what it pays, the bond it posts,
/// and what the log says of it.
type Step = (TAddr, Vec<Coin>, Vec<TOutput>, Option<tx::Relay>, String);

/// The relay's own transactions at the end of `chain`, for the relay whose bond `float` owns and names `name`, with
/// the coins `spent` set aside. With no file `return` (`to`, its text, is `None`): a bond of all that is at `float`, its pay
/// released and its bonds whose term is out, once that is the period's bond and a fee and no bond of `name` is live;
/// and the renewal of the bond `RENEW` blocks before its term ends. With the file, once the term is out and no
/// channel is out of the bond: all that is at the relay's addresses (`mine`), paid to the address the file holds.
fn steps(
    chain: &Ledger,
    (float, name): (&TAddr, &[u8; 32]),
    spent: &HashMap<Id, u64>,
    to: Option<&str>,
    mine: impl Fn(&TAddr) -> bool,
) -> Vec<Step> {
    let height = chain.end.height;
    let ours = |bond: &&wallet::Bond| bond.name == *name && bond.owner == *float && !spent.contains_key(&bond.at);
    let bonds: Vec<&wallet::Bond> = chain.relays.iter().filter(ours).collect();
    let at = |coin: &wallet::Public| chain.t_addrs.get(coin.address as usize).copied();
    let free = |coin: &&wallet::Public| !spent.contains_key(&(coin.tx, coin.index));
    let released = |coin: &&wallet::Public| coin.bond.is_some_and(|(release, _)| release <= height);
    let entry = |coin: &wallet::Public| (((coin.tx, coin.index), coin.bond), coin.value);
    // What `float`'s key spends: the coins at it, its pay released, and its bonds whose term is out.
    let held = chain.held.iter().filter(released);
    let mut own: Vec<(Coin, u64)> =
        chain.public.iter().chain(held).filter(free).filter(|c| at(c) == Some(*float)).map(entry).collect();
    let ended = bonds.iter().filter(|bond| !bond.channel && bond.until <= height);
    own.extend(ended.map(|bond| ((bond.at, Some((bond.until, *name))), bond.value)));
    let live: Vec<&&wallet::Bond> = bonds.iter().filter(|bond| !bond.channel && bond.until > height).collect();
    let to = to.map(|text| wallet::t_parse(text.trim()));
    match (live.iter().map(|bond| bond.until).min(), to) {
        (Some(term), None) if term <= height + RENEW => {
            let renewed = live.iter().filter(|bond| bond.until == term);
            own.extend(renewed.map(|bond| ((bond.at, Some((term, *name))), bond.value)));
            bonded(chain, float, name, own)
        }
        (None, None) if !chain.relays.iter().any(|bond| bond.name == *name && bond.until > height) => {
            bonded(chain, float, name, own)
        }
        (None, Some(Some(to))) if !bonds.iter().any(|bond| bond.channel) => {
            // One transaction for each address, each signed by its own key.
            let mut each: BTreeMap<TAddr, Vec<(Coin, u64)>> = BTreeMap::from([(*float, own)]);
            for (t_addr, coin) in chain.public.iter().filter(free).filter_map(|c| Some((at(c)?, entry(c)))) {
                if t_addr != *float && mine(&t_addr) {
                    each.entry(t_addr).or_default().push(coin);
                }
            }
            let paid = each.into_iter().filter_map(|(signer, own)| {
                let sum = own.iter().map(|(_, value)| value).sum::<u64>();
                let value = sum.checked_sub(tx::fee_floor(2)).filter(|value| *value > 0)?;
                let what = format!("returns {} to {}", coins(value), wallet::t_text(&to));
                Some((
                    signer,
                    own.into_iter().map(|(c, _)| c).collect(),
                    vec![TOutput { value, t_addr: to }],
                    None,
                    what,
                ))
            });
            paid.collect()
        }
        _ => vec![],
    }
}

/// A bond for the relay `name` of all of `own` but the fee, owned by `float`, for `money::TERM` blocks from when it
/// is mined; none while that is less than the period's bond. A renewal is posted as a new bond.
fn bonded(chain: &Ledger, float: &TAddr, name: &[u8; 32], own: Vec<(Coin, u64)>) -> Vec<Step> {
    let (fee, sum) = (tx::fee_floor(2), own.iter().map(|(_, value)| value).sum::<u64>());
    if sum < chain.bond.saturating_add(fee) {
        return vec![];
    }
    let until = chain.end.height + money::TERM + wallet::PENDING;
    let relay = tx::Relay { bond: 0, name: *name, owner: *float, until, receiver: None };
    let bond = TOutput { value: sum - fee, t_addr: coinbase::home(name, until, float) };
    // The node's log carries it, and setup scripts read it: the wording stays.
    let what = format!("posted a bond of {} NLZ for {}, to block {until}", coins(sum - fee), super::release::hex(name));
    vec![(*float, own.into_iter().map(|(coin, _)| coin).collect(), vec![bond], Some(relay), what)]
}

/// The seed on the first line of standard input and the token on the second, which the node keeps open while it
/// runs: the program ends when the input closes, so it never outlives the node.
fn fed() -> io::Result<(Zeroizing<Seed>, Zeroizing<[u8; 32]>)> {
    let (mut line, mut token) = (Zeroizing::new(String::new()), Zeroizing::new(String::new()));
    io::stdin().read_line(&mut line)?;
    io::stdin().read_line(&mut token)?;
    let seed = wallet::seed(&line).ok_or(ErrorKind::InvalidInput)?;
    let token = Zeroizing::new(super::unhex(token.trim()).ok_or(ErrorKind::InvalidInput)?);
    std::thread::spawn(|| {
        let _ = io::copy(&mut io::stdin(), &mut io::sink());
        std::process::exit(0);
    });
    Ok((seed, token))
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

/// The conversation with one who connected, until the link ends: the node, passing a payer's link on. Its first
/// message is the token and the name of the payer's link.
fn talk(shared: &Shared, mut stream: TcpStream) -> io::Result<()> {
    stream.set_read_timeout(Some(IDLE))?;
    stream.set_write_timeout(Some(IDLE))?;
    let (seal, mut open) = link::accept(&mut stream, *random()?)?;
    let first = Zeroizing::new(open.receive(&mut stream)?);
    let (token, named) = first.split_at_checked(32).ok_or(ErrorKind::PermissionDenied)?;
    // Compared in constant time: the token is the node's secret.
    let differs = token.iter().zip(shared.token.iter()).fold(0, |differs, (a, b)| differs | (a ^ b));
    let named: Digest = named.try_into().map_err(|_| ErrorKind::PermissionDenied)?;
    if differs != 0 {
        return Err(ErrorKind::PermissionDenied.into());
    }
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
            // Only for the relay's side of a channel it holds: the operator's other addresses stay unlinked to the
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
            // On a stale view of the chain a hold's deadline may have run out: neither is answered (audit #186).
            Message::Pay(..) | Message::Secret(_) if held(&shared.looked).elapsed() > STALE => {
                Message::Refused(Refused::Height)
            }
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

/// Takes a payer's channel if it pays this relay and the chain holds it, settled.
/// The receiver is looked at first; the chain is read by one payer at a time, with the relay's one machine (audit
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
    // What the payer pays comes to the relay at the receiver's address, and from there into the bond.
    let mut chain = held(&shared.chain);
    if !chain.t_addrs.contains(&channel.receiver) {
        chain.t_addrs.push(channel.receiver);
    }
    let (id, mut hub) = ((channel.tx, channel.index), held(&shared.hub));
    if let Entry::Vacant(new) = hub.ins.entry(id) {
        std::fs::write(shared.dir.join(name("in", &id)), wallet::channel_text(&channel))?;
        println!("{} pays this relay: {} to block {}", name("in", &id), coins(channel.value), channel.height);
        new.insert(Side::new(channel));
    }
    Ok(Message::Done)
}

/// Whether `t_addr` is the relay's side of a channel it holds: the address paid in a channel that pays it, or the
/// one that pays in a channel it pays in.
fn in_channel(hub: &Hub, t_addr: &TAddr) -> bool {
    hub.ins.values().any(|side| side.channel.receiver == *t_addr)
        || hub.outs.values().any(|side| side.channel.payer() == *t_addr)
}

/// Opens a channel of `value` from the relay to `receiver`, split off its bond (the owner's decision,
/// 2026-12-12: a relay has one bond, which the relay's channels come out of and go back into): the channel and
/// the bond's rest are both locked to the bond's term, so the relay's stake stays whole but for the chain's fee,
/// which the relay's fee on the first payment covers (both 0.00001, provisional). One channel to each address, none
/// past what the bond holds or for a term about to end.
fn wanted(shared: &Shared, receiver: TAddr, value: u64, paid: &Digest) -> io::Result<Message> {
    let chain = held(&shared.chain);
    let mut hub = held(&shared.hub);
    if hub.outs.values().any(|side| side.channel.receiver == receiver) {
        return Ok(Message::Refused(Refused::Busy));
    }
    let mut spent = held(&shared.spent);
    let Some((relay, coins_free)) = bond(&shared.mine, &chain, &spent) else {
        return Ok(Message::Refused(Refused::Amount));
    };
    let used = std::fs::read(shared.dir.join("charged")).unwrap_or_default();
    if !charged(&chain, &relay, paid, &used) {
        return Ok(Message::Refused(Refused::Unknown));
    }
    let (named, until, owner) = relay;
    // Checked: a payer's value of u64::MAX panicked the link's thread before the charge was marked used (#187).
    let (fee, mut sum, mut picked) = (tx::fee_floor(2), 0u64, vec![]);
    let Some(need) = value.checked_add(fee) else { return Ok(Message::Refused(Refused::Amount)) };
    for coin in coins_free {
        if sum >= need {
            break;
        }
        sum = sum.saturating_add(coin.value);
        picked.push(coin.at);
    }
    if value == 0 || sum < need || until < chain.end.height.saturating_add(LEEWAY) {
        return Ok(Message::Refused(Refused::Amount));
    }
    let keys = shared.own(&owner)?;
    let mut t_outputs = vec![TOutput { value, t_addr: keys::t_shared(&owner, &receiver, until) }];
    let home = coinbase::home(&named, until, &owner);
    t_outputs.extend((sum > need).then(|| TOutput { value: sum - need, t_addr: home }));
    let relay = tx::Relay { bond: 0, name: named, owner, until, receiver: Some(receiver) };
    let inputs: Vec<Coin> = picked.iter().map(|id| (*id, Some((until, named)))).collect();
    let tx = signed(&keys, &inputs, t_outputs, fee, Some(relay), chain.end.height)?;
    let id = tx.id();
    own_tx(&shared.node, tx, *random()?)?;
    let mut used = std::fs::OpenOptions::new().create(true).append(true).open(shared.dir.join("charged"))?;
    std::io::Write::write_all(&mut used, paid)?;
    spent.extend(picked.into_iter().map(|id| (id, chain.end.height)));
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
    match bond(&shared.mine, &chain, &spent) {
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
/// largest first: what the relay's channels come out of and go back into.
fn bond<'a>(mine: &Mine, chain: &'a Ledger, spent: &HashMap<Id, u64>) -> Option<(Relay, Vec<&'a wallet::Bond>)> {
    let height = chain.end.height;
    // Looked up, not derived as `bond_key` does: this is asked of every relay's bond at each look at the chain.
    let owner = |at: &TAddr| mine.get(at).is_some_and(|index| *index == 0 || wallet::BONDS.contains(index));
    let mine = |bond: &&wallet::Bond| bond.until > height && !bond.channel && owner(&bond.owner);
    let mut relays: HashMap<Relay, Vec<&wallet::Bond>> = HashMap::new();
    for bond in chain.relays.iter().filter(mine) {
        relays.entry((bond.name, bond.until, bond.owner)).or_default().push(bond);
    }
    let (relay, mut coins) = relays.into_iter().max_by_key(|(_, coins)| coins.iter().map(|c| c.value).sum::<u64>())?;
    coins.retain(|coin| !spent.contains_key(&coin.at));
    coins.sort_by_key(|coin| std::cmp::Reverse(coin.value));
    Some((relay, coins))
}

/// A relay as its bond names it: its name, the height its term ends and its owner.
type Relay = ([u8; 32], u64, TAddr);

/// A coin of the relay's and, when it is at a bond's or a relay pay's address, that address's height and relay name.
type Coin = (Id, Option<(u64, [u8; 32])>);

/// A transparent transaction from the coins `from`, each at the address of `keys` or at a bond's or pay's address
/// it owns, signed by them.
fn signed(
    keys: &Spend,
    from: &[Coin],
    t_outputs: Vec<TOutput>,
    fee: u64,
    relay: Option<tx::Relay>,
    height: u64,
) -> io::Result<Tx> {
    let (key, other) = (*keys.ml_dsa.verification_key.as_ref(), keys::t_other(keys));
    let input = |&((tx, index), bond): &Coin| {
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

/// Whether the relay pays in the channel `to`, one it knows or one whose file was put in its directory since,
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

/// Tells the relay at `hub` of the payer's channel in `channel`.
fn open(hub: &str, channel: &str) -> io::Result<()> {
    let (mut line, channel) = (Link::to(hub)?, channel_in(channel)?);
    match line.ask(&Message::Open(Box::new(channel)))? {
        Message::Done => println!("the relay has the channel"),
        other => println!("the relay does not take it: {}", why(&other)),
    }
    Ok(())
}

/// The index of the next public address the wallet has never shown, past the `issued` that `wallet rpc` gave out
/// on the same store too: each channel a relay opens to it goes to its own, so no two channels, and no channel and
/// a depositor, are linked by address (audit #96).
fn fresh(ledger: &Ledger, issued: usize) -> Option<u32> {
    u32::try_from(ledger.t_addrs.len().max(issued)).ok().filter(|index| *index < super::ADDRESSES + super::FRESH)
}

/// Asks the relay at `hub` for a channel of `amount` to a fresh public address of this wallet's and writes it to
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
        // No more than a channel's fee could ever be: the relay sets the charge, the one who pays it checks it.
        Message::Charge(home, fee) if fee <= 16 * tx::fee_floor(2) => (home, fee),
        other => return Err(Error::other(format!("the relay opens no channel: {}", why(&other)))),
    };
    println!("the channel's fee, {}, is paid first, to the relay's bond", coins(fee));
    let followed = chain(&reader, store, node, &[])?;
    let paid = super::send("unshield", &[&wallet::t_text(&home), &coins(fee)], &seed, &reader, store, followed)?;
    println!("waiting for it to be mined, for the relay to open the channel");
    for _ in 0..super::LOOKS {
        std::thread::sleep(std::time::Duration::from_secs(10));
        match Link::to(hub)?.ask(&Message::Charged(receiver, amount, paid))? {
            Message::Open(channel) if channel.receiver == receiver && channel.value == amount => {
                std::fs::write(file, wallet::channel_text(&channel))?;
                let height = channel.height;
                println!("the relay opened a channel of {} to block {height}; it pays in it once mined", coins(amount));
                return Ok(());
            }
            Message::Refused(Refused::Unknown) => {}
            other => return Err(Error::other(format!("the relay opens no channel: {}", why(&other)))),
        }
    }
    Err(Error::other("the fee is not mined yet: ask again once it is"))
}

/// Waits at the relay at `hub` for a payment of `amount` in the channel in `channel`, whose last payment is in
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
        return Err(Error::other("the relay does not pay in this channel"));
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
        return Err(Error::other("what the relay holds is not this payment: nothing was shown"));
    };
    // The secret is worth the hold only while the channel's output is there to close, and the hold ends before
    // the relay may take the channel back alone. The wallet's own view does not watch that output: one that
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
        println!("the relay's payment is not its word");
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

/// Takes on the chain what a relay shown the secret did not pay: closes the channel with the relay's word `offer`,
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
    println!("the relay did not pay after the secret: closing the channel and claiming before block {}", on.height);
    let close = channel.closed(offer.total, &offer.held, *offer.signature, keys, *random()?);
    let (close, watched) = (close.ok_or(ErrorKind::InvalidInput)?, u32::try_from(ledger.t_addrs.len()).ok());
    ledger.t_addrs.push(channel.holding(on));
    let (mut closed, mut claimed) = (false, false);
    loop {
        // The link that followed the chain sends: it holds the registrations a path of relays is drawn from, and
        // a fresh one has none, so the close and claim were never sent (audit #142).
        let mut link = connect(node)?;
        link.follow(&mut ledger, wallet::clock, randomx::work())?;
        let there = ledger.public.iter().find(|coin| Some(coin.address) == watched).map(|coin| (coin.tx, coin.index));
        let height = ledger.end.height;
        if claimed && there.is_none() {
            println!("claimed at block {height}: {} is this wallet's in the open", coins(on.put() - on.fee()));
            return Ok(());
        }
        if height >= on.height {
            return Err(Error::other("the hold ran out before the claim was mined: the coins are the relay's again"));
        }
        // A node closes the link on a transaction it has already: each is sent again until the chain shows it.
        if let Some(at) = there {
            (closed, claimed) = (true, true);
            let claim = channel.claim(at, on, secret, keys, *random()?).ok_or(ErrorKind::InvalidInput)?;
            if let Err(e) = link.send(claim, *random()?) {
                println!("the claim was not sent: {e}");
            }
        } else if !closed {
            let close = Tx::decode(&close.encode()).ok_or(ErrorKind::InvalidData)?;
            if let Err(e) = link.send(close, *random()?) {
                println!("the close was not sent: {e}");
            }
        }
        std::thread::sleep(LOOK);
    }
}

/// Pays the invoice in `invoice` through the relay at `hub`, in the payer's channel to it in `channel`. `payment`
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
    // The fee is the relay's to name, at the moment of paying: one past the bound is not signed for.
    if fee > dearest(amount) {
        return Err(Error::other(format!("the relay asks a fee of {}: too much, not paid", coins(fee))));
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
    // Kept until the next word replaces it: with it the coins come back if the relay closes and nobody claims.
    std::fs::write(payment, payment_out(total, &holds, &signed))?;
    println!("holding {} and the relay's fee of {} to block {}", coins(amount), coins(fee), held.height);
    let offer = Payment { total, held: holds.clone(), signature: Box::new(signed) };
    match line.ask(&Message::Pay(from, to, offer))? {
        Message::Secret(secret) if lock(&secret) == key => {}
        refused @ Message::Refused(_) => {
            // The relay says it took nothing, and the channel stands as it did. But it has the signature: the
            // word with the hold is kept apart, for `channel-back` if the relay closes with it after all.
            std::fs::copy(payment, format!("{payment}.refused"))?;
            println!("the word the relay refused is in {payment}.refused: keep it until block {}", held.height);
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
    if taken { Ok(()) } else { Err(Error::other("the relay did not take the payment that followed the secret")) }
}

/// The most a payer signs for as a relay's fee on `amount`: a fiftieth, or a transaction's own fee if that is
/// more. Provisional.
fn dearest(amount: u64) -> u64 {
    (amount / 50).max(tx::fee_floor(0))
}

/// A client's link to a relay.
struct Link {
    stream: TcpStream,
    seal: link::Seal,
    open: link::Open,
}

impl Link {
    fn to(hub: &str) -> io::Result<Link> {
        let mut stream = crate::reach(hub)?;
        stream.set_read_timeout(Some(ANSWER))?;
        let (mut seal, mut open) = link::connect(&mut stream, *random()?)?;
        // Said first, inside the link, so the relay's node passes it on; the node's own first word, who it is, is
        // not the relay's to prove: its proofs over this link's name do that.
        seal.send(&mut stream, peer::PAY)?;
        open.receive(&mut stream)?;
        Ok(Link { stream, seal, open })
    }

    /// Has the other end show that it holds `t_addr`, the relay's address in a channel: one in the middle of the
    /// link cannot.
    fn hub(&mut self, t_addr: &TAddr) -> io::Result<()> {
        match self.ask(&Message::Prove(*t_addr))? {
            Message::Am(proof) if proof.holds(t_addr, self.seal.name()) => Ok(()),
            _ => Err(Error::other("the one that answers is not the relay of this channel")),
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
        Message::Refused(Refused::Absent) => "the one to be paid is not waiting at the relay",
        _ => "it answered something else",
    }
}

/// The file name of a channel: whether it pays the relay or the relay pays in it, and the output it is.
fn name(kind: &str, (tx, index): &Id) -> String {
    // 32 bytes of the ID: 8 met in about 2^32 openings, and two channels then wrote one file (audit #185).
    format!("{kind}-{}-{index}.channel", super::release::hex(&tx[..32]))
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

/// Sends one of the relay's own transactions to its node as it is: a relay is a relay whose address the chain names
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
    fn a_relay_whose_chain_was_left_reads_on_from_the_view_it_kept_not_from_the_first_block() {
        let view = |height, t_addrs: &[TAddr]| {
            let mut view = Ledger::new(Viewer::new(&[0; 32], 0));
            (view.end.height, view.t_addrs) = (height, t_addrs.to_vec());
            view
        };
        let (bond, channel) = ([1; keys::T_ADDR], [2; keys::T_ADDR]);
        let from = |left, kept| back(view(left, &[bond, channel]), kept).end.height;
        let read = back(view(2_283, &[bond, channel]), Some(view(2_261, &[bond])));
        assert_eq!(read.end.height, 2_261);
        assert_eq!(read.t_addrs, [bond, channel], "what it watches since is watched still");
        let kept = || Some(view(2_261, &[bond]));
        assert_eq!((from(2_261, kept()), from(2_262, kept())), (0, 0), "the chain left the kept view too");
        assert_eq!(from(0, kept()), 2_261, "a node that prunes has no first block to give");
        assert_eq!(from(2_283, None), 0);
    }

    #[test]
    fn the_secret_is_shown_only_for_a_hold_the_chain_still_gives() {
        let (key, other, receiver) = ([1; keys::T_KEY], [2; keys::T_ADDR], [3; keys::T_ADDR]);
        let channel = Channel { tx: [4; 64], index: 1, value: 900, key, other, receiver, height: 500, home: other };
        let held = Held { amount: 70, lock: [5; 32], height: 400 };
        let mut watch = Ledger::new(Viewer::new(&[0; 32], 0));
        assert!(!stands(&channel, &held, &watch), "the relay has taken the channel back, or never made it");
        watch.public.push(wallet::Public { tx: [4; 64], index: 1, address: 0, value: 900, bond: None });
        assert!(stands(&channel, &held, &watch));
        assert!(!stands(&channel, &Held { height: 500, ..held }, &watch), "the relay alone spends from that height");
        assert!(!stands(&Channel { value: 901, ..channel }, &held, &watch), "not the coins the channel names");
    }

    /// A relay's bond at `owner`, 200 NLZ to block 100, in the view of a relay at block `height`.
    fn bonded(seed: &Seed, height: u64) -> (Ledger, TAddr, TAddr) {
        let owner = keys::t_address(&keys::transparent(seed, wallet::BONDS.start));
        let receiver = keys::t_address(&keys::transparent(seed, 5));
        let mut chain = Ledger::new(Viewer::new(seed, 0));
        chain.end.height = height;
        let bond = wallet::Bond {
            at: ([1; 64], 0),
            name: [7; 32],
            owner,
            until: 100,
            value: 200,
            channel: false,
            term: 100,
            posted: 200,
        };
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
        let mine = Mine::from([(owner, wallet::BONDS.start), (receiver, 5)]);
        // A larger bond of another relay's, and one at an address no bond of this wallet's comes back to.
        for (tx, owner) in [(8, [9; keys::T_ADDR]), (9, receiver)] {
            chain.relays.push(wallet::Bond { at: ([tx; 64], 0), name: [tx; 32], owner, value: 900, ..chain.relays[0] });
        }
        let unsent = HashMap::new();
        let (home, until, each) = swept(&mine, &chain, &HashMap::from([(([4; 64], 0), 0)]), &[receiver]).unwrap();
        assert_eq!((home, until), (coinbase::home(&[7; 32], 100, &owner), 100), "to the bond's own address");
        assert_eq!(each, [(0, vec![([2; 64], 0)], 19 * fee), (1, vec![([3; 64], 0)], 4 * fee)], "a coin spent stays");
        chain.public.truncate(1);
        chain.public[0].value = 9 * fee;
        assert!(swept(&mine, &chain, &unsent, &[receiver]).is_none(), "less than ten fees waits for more");
        let (mut ended, ..) = bonded(&seed, 100);
        ended.public = vec![coin(2, 0, 20 * fee)];
        assert!(swept(&mine, &ended, &unsent, &[receiver]).is_none(), "the term is out: relay-end takes it");
    }

    #[test]
    fn relay_design_5_a_channel_its_receiver_never_closed_comes_back_into_the_bond() {
        let seed = [3; 32];
        let (mut chain, owner, receiver) = bonded(&seed, 99);
        let key = *keys::transparent(&seed, wallet::BONDS.start).ml_dsa.verification_key.as_ref();
        let other = keys::t_other(&keys::transparent(&seed, wallet::BONDS.start));
        let channel = Channel { tx: [5; 64], index: 0, value: 90, key, other, receiver, height: 100, home: owner };
        let open = wallet::Bond {
            at: ([5; 64], 0),
            name: [7; 32],
            owner,
            until: 100,
            value: 90,
            channel: true,
            term: 100,
            posted: 200,
        };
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
    fn relay_design_h3_a_rekey_moves_every_coin_of_the_bond_and_a_revoke_to_no_key_s_name() {
        let seed = [3; 32];
        let (mut chain, owner, _) = bonded(&seed, 50);
        let key = |t_addr: &TAddr| (*t_addr == owner).then_some(wallet::BONDS.start);
        let gift = wallet::Bond { at: ([2; 64], 0), value: 30_000, ..chain.relays[0] };
        let channel = wallet::Bond { at: ([4; 64], 0), value: 50, channel: true, ..chain.relays[0] };
        chain.relays.extend([gift, channel]);
        let (index, from, bond, relay) = rekeyed(&chain, &[7; 32], Some([8; 32]), key).unwrap();
        assert_eq!(index, wallet::BONDS.start);
        assert_eq!(from, [(([1; 64], 0), Some((100, [7; 32]))), (([2; 64], 0), Some((100, [7; 32])))], "no channel");
        let value = 30_200 - tx::fee_floor(2);
        assert_eq!((bond.value, bond.t_addr), (value, coinbase::home(&[8; 32], 100, &owner)), "the same term");
        assert_eq!(relay, tx::Relay { bond: 0, name: [8; 32], owner, until: 100, receiver: None });
        let (.., revoked) = rekeyed(&chain, &[7; 32], None, key).unwrap();
        assert_eq!(revoked.name, coinbase::revoked(&([1; 64], 0)), "named by the first coin");
        assert!(rekeyed(&chain, &[7; 32], None, |_: &TAddr| None).is_err(), "another wallet's bond");
        assert!(rekeyed(&chain, &[9; 32], None, key).is_err(), "no such relay");
        chain.relays[1].until = 101;
        assert!(rekeyed(&chain, &[7; 32], None, key).is_err(), "under two terms");
        (chain.relays[1].until, chain.end.height) = (100, 100);
        assert!(rekeyed(&chain, &[7; 32], None, key).is_err(), "its term is out");
    }

    #[test]
    fn a_relay_posts_renews_and_returns_its_bond_by_itself() {
        let seed = [3; 32];
        let (float, other) =
            (keys::t_address(&keys::transparent(&seed, 0)), keys::t_address(&keys::transparent(&seed, 9)));
        let (name, fee, none) = ([7; 32], tx::fee_floor(2), |_: &TAddr| false);
        let mut chain = Ledger::new(Viewer::new(&seed, 0));
        (chain.end.height, chain.t_addrs) = (50, vec![float, other]);
        let coin = |tx, address, value| wallet::Public { tx: [tx; 64], index: 0, address, value, bond: None };
        chain.public = vec![coin(1, 0, chain.bond)];
        let unsent = HashMap::new();
        assert!(steps(&chain, (&float, &name), &unsent, None, none).is_empty(), "less than a bond and a fee");
        chain.public.push(coin(2, 0, fee));
        let posted = steps(&chain, (&float, &name), &unsent, None, none);
        let until = 50 + money::TERM + wallet::PENDING;
        let relay = tx::Relay { bond: 0, name, owner: float, until, receiver: None };
        assert_eq!((posted[0].0, posted[0].1.len(), posted[0].3), (float, 2, Some(relay)), "its own key owns it");
        let out = (posted[0].2[0].value, posted[0].2[0].t_addr);
        assert_eq!(out, (chain.bond, coinbase::home(&name, until, &float)), "all but the fee, at its address");
        let (at, mut sent) = (chain.end.height, posted[0].1.iter().map(|(id, _)| (*id, chain.end.height)).collect());
        chain.end.height = at + wallet::PENDING - 1;
        frees(&mut sent, &chain);
        assert!(steps(&chain, (&float, &name), &sent, None, none).is_empty(), "sent: waits for the chain");
        chain.end.height += 1;
        frees(&mut sent, &chain);
        assert_eq!(steps(&chain, (&float, &name), &sent, None, none)[0].1, posted[0].1, "lost: posted again");
        chain.end.height = at;
        // The bond on the chain is renewed `RENEW` blocks before its term ends, and not sooner.
        chain.public.clear();
        let (value, at) = (chain.bond + fee, ([3; 64], 0));
        let bond = wallet::Bond { at, name, owner: float, until: 300, value, channel: false, term: 250, posted: value };
        chain.relays.push(bond);
        assert!(steps(&chain, (&float, &name), &unsent, None, none).is_empty(), "the term runs");
        chain.end.height = 280;
        let renewed = steps(&chain, (&float, &name), &unsent, None, none);
        assert_eq!(renewed[0].1, [(at, Some((300, name)))]);
        assert_eq!(renewed[0].3.map(|relay| relay.until), Some(280 + money::TERM + wallet::PENDING));
        let to = wallet::t_text(&keys::t_address(&keys::transparent(&seed, 20)));
        assert!(
            steps(&chain, (&float, &name), &unsent, Some("no address"), none).is_empty(),
            "a file return: no renewal"
        );
        assert!(steps(&chain, (&float, &name), &unsent, Some(&to), none).is_empty(), "returned at the term's end");
        chain.end.height = 300;
        chain.relays.push(wallet::Bond { at: ([4; 64], 0), channel: true, value: 5, ..bond });
        assert!(steps(&chain, (&float, &name), &unsent, Some(&to), none).is_empty(), "a channel out comes back first");
        chain.relays.pop();
        chain.public = vec![coin(5, 0, 7 * fee), coin(6, 1, 3 * fee)];
        let back = steps(&chain, (&float, &name), &unsent, Some(&to), |t_addr| *t_addr == other);
        let paid: Vec<(TAddr, usize, u64)> = back.iter().map(|step| (step.0, step.1.len(), step.2[0].value)).collect();
        assert_eq!(paid.len(), 2, "one transaction for each key");
        assert!(paid.contains(&(float, 2, value + 6 * fee)) && paid.contains(&(other, 1, 2 * fee)), "bond and coins");
        assert!(back.iter().all(|step| step.3.is_none() && step.2[0].t_addr == wallet::t_parse(&to).unwrap()));
        let again = steps(&chain, (&float, &name), &unsent, None, none);
        assert_eq!(again[0].2[0].value, value + 6 * fee, "with the file gone, all at the address is bonded again");
    }

    #[test]
    fn a_hubs_fee_is_bounded_before_the_payer_signs() {
        assert_eq!(dearest(1_000_000_000), 20_000_000);
        assert_eq!(dearest(100), tx::fee_floor(0));
    }
}

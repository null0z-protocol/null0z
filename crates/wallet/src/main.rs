//! The wallet program (spec: "Keys and addresses", "Wallets", "Transparent pool", "Disclosure"). Each command
//! that needs the 24 words reads them from standard input, not as an argument, so they are not in the list of
//! running programs. Amounts are in coins, as `2.5` is. `wallet --tor <proxy> <command>...` makes every link to a
//! node by the SOCKS5 proxy at that address, Tor's, so the node does not learn where the wallet is.
//!
//! - `wallet new` prints 24 new words.
//! - `wallet lock` prints the words sealed under a passphrase, to keep on a disk in their place: it reads the
//!   passphrase on the first line and the words after it. Every command that reads the words takes a
//!   passphrase line and that sealed text instead.
//! - `wallet address <index>` prints that address as text, and `wallet public-address <index>` that transparent
//!   address.
//! - `wallet balance <store> <node>` follows the chain of the node at that network address and prints what the
//!   wallet holds.
//! - `wallet received <store> <node>` lists the notes it holds, each with its place in the tree.
//! - `wallet sent <store> <node>` lists the payments the wallet sent, and whether each is mined.
//! - `wallet pay <store> <node> <file> <amount> [memo]` pays the address whose text is in the file, with the fee
//!   of the transaction's shape. Proving takes seconds. `wallet pay <store> <node> <list file>` pays several in one
//!   transaction, with one proof: the list has a line for each: the file, the amount and the memo, as after `<node>`.
//! - `wallet unshield <store> <node> <file> <amount>` pays the transparent address in the file, in the open.
//! - `wallet shield <store> <node>` moves every transparent coin paid to the wallet into a note.
//! - `wallet save <store> <node> <file> <amount>` saves that much: the note is the wallet's to take back at any
//!   time, and from the block its lock names the wallet whose address is in the file may take it too. That is
//!   how a holder who loses the 24 words gets the coins back, from a second wallet kept somewhere else.
//! - `wallet take <store> <node> <place>` moves the saved note at that place into a plain one: the saver's own
//!   at any time, one saved for this wallet as the backup once its lock is open.
//! - `wallet renew <store> <node> <file> <place>` saves the wallet's saved note at that place again, with a new
//!   lock. `balance` says when one is due.
//! - `wallet disclose <store> <node> <place>` prints what shows someone else the note at that place, and
//!   `wallet report <store> <node>` the same for every note held, one a line.
//! - `wallet check <node> <file> [address file]` needs no words: it reads the chain for each disclosure in the
//!   file and says whether the chain holds that payment, and whether it paid the address given.
//! - `wallet relay-bond <store> <node> <relay name> <amount> [blocks]` registers the relay of that name (the
//!   `NAME` its node prints) with a bond of that much, locked for at least `money::TERM` blocks, or `blocks`. Each
//!   bond comes back to a transparent address of its own (`wallet::BONDS`), used for nothing else, so bonds name no
//!   address the wallet uses and no two bonds name the same one: `wallet relay-end <store> <node>` takes back
//!   every bond whose term is out straight into a note, and `wallet relays <store> <node>` lists the relays
//!   registered.
//!
//! - `wallet channel-open <store> <node> <file> <amount> <blocks> <channel file>` opens a channel in the
//!   transparent pool to the transparent address in the file: it pays that much, in the open, to an address the
//!   two wallets sign for together, and writes the channel to hand the receiver. After that many blocks the coins
//!   are this wallet's alone again.
//! - `wallet channel-pay <channel file> <total> <payment file>` pays in the channel: it writes the payer's word
//!   that the receiver has `total` of the channel so far. Nothing goes to the chain, so it takes no time.
//! - `wallet channel-check <node> <channel file> [payment file]` is the receiver's: it says whether the chain
//!   holds the channel, unspent and paying this wallet, and whether the payment is good.
//! - `wallet channel-close <node> <channel file> <payment file>` is the receiver's: it sends the chain the last
//!   payment, which pays the receiver its total and the payer the rest. It must be mined before the channel ends.
//! - `wallet channel-refund <node> <channel file>` is the payer's, once the channel has ended with no close.
//!
//! Paying through a hub (`docs/channels.md`, "Through a hub"), each step a file handed on as above:
//! - `wallet channel-secret <secret file> <lock file>` is the one to be paid: it makes a secret to keep and its
//!   lock to give the payer, who gives it to the hub.
//! - `wallet channel-hold <channel file> <total> <amount> <lock file> <height> <payment file>` pays in the
//!   channel with `amount` held under the lock beside `total`: the receiver's with the secret, the payer's again
//!   from that block on. A hub holds the same amount less its fee in its own channel, to a height some blocks
//!   sooner. Shown the secret, each payer pays the plain total with `channel-pay`.
//! - `wallet channel-close` with such a payment closes the channel with the coins held on the chain, and
//!   `wallet channel-claim <node> <channel file> <payment file> <secret file>` then takes them, showing the secret.
//! - `wallet channel-shown <node> <lock file> <secret file>` writes the secret of the lock if the chain shows it:
//!   what a hub refused by its payer closes and claims with.
//! - `wallet channel-back <node> <channel file> <payment file>` is the payer's: the held coins of a channel closed
//!   with them, from the lock's height on.
//!
//! The same over the encrypted link, with a hub that is a program:
//! - `wallet hub <directory> <address to listen on> <node> <fee>` is the hub, with its words. It keeps its
//!   channels in the directory: those that pay it come by `hub-open`; one it pays in is the channel file its
//!   own `channel-open` wrote, put there as `out-<first 16 hex of the transaction>-<index>.channel`.
//! - `wallet hub-open <hub> <channel file>` tells the hub of the payer's channel to it. No words.
//! - `wallet hub-receive <store> <hub> <node> <channel file> <payment file> <amount> <invoice file>` waits at the hub
//!   for a payment and writes the invoice to give the payer. The payment file is the channel's last payment
//!   and is written anew; it need not exist the first time. If the hub takes the secret and does not pay, it
//!   closes the channel and claims what is held, staying until the claim is in a block.
//! - `wallet hub-pay <store> <hub> <node> <channel file> <payment file> <invoice file>` pays the invoice, with the
//!   hub's fee, and takes a few seconds.
//!
//! `<node>` is one network address or several with commas between: each is asked for the chain, and the wallet
//! takes the one with the most work, as a node does. One honest node among them is enough to see the real chain.
//!
//! The store is a file the wallet keeps its view of the chain in, sealed under a key from the words, so it reads
//! only the blocks since. It is made if it is not there, and made again from the first block if the node's chain
//! is not the one it followed. The wallet checks each header's proof of work (which takes 256 MB) and watches
//! addresses 0 to 3 of each kind.

mod hub;
mod release;

use channel::public::{Channel, Held};
use hash::Digest;
use keys::{Seed, TAddr};
use std::io::{self, Error, ErrorKind, Read};
use std::net::TcpStream;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tx::TOutput;
use wallet::{Disclosure, Ledger, Node, PENDING, Paid, Payment, Viewer, coins};
use zeroize::Zeroizing;

/// A view of the chain, the link to the node it came from, and a view to keep in the store.
type Followed = (Ledger, Node<TcpStream>, Option<Zeroizing<Vec<u8>>>);

/// Addresses of each kind the program watches.
const ADDRESSES: u32 = 4;

/// How long the node may take over one message.
const WAIT: Duration = Duration::from_secs(60);
/// Blocks a payment may go unmined before the wallet sends it again: wrapped for a path of nodes, it is lost
/// if one of them drops it, and nothing says so. Provisional.
const AGAIN: u64 = 2;
/// The commands that follow a node's chain with the wallet's words.
const FOLLOWING: [&str; 15] = [
    "balance",
    "received",
    "sent",
    "pay",
    "unshield",
    "shield",
    "save",
    "take",
    "renew",
    "disclose",
    "report",
    "channel-open",
    "relay-bond",
    "relay-end",
    "relays",
];

fn main() -> io::Result<()> {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    // `--tor <proxy>` before the command: every link to a node goes by that SOCKS5 proxy, Tor's.
    if args.first().is_some_and(|flag| flag == "--tor") && args.len() > 1 {
        let _ = TOR.set(args.drain(..2).nth(1).unwrap_or_default());
    }
    match &args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["new"] => println!("{}", *wallet::words(&*random()?)),
        ["lock"] => {
            let given = given()?;
            let (passphrase, words) = given.split_once('\n').ok_or(ErrorKind::InvalidInput)?;
            let seed = wallet::seed(words).filter(|_| !passphrase.trim().is_empty()).ok_or(ErrorKind::InvalidInput)?;
            println!("{}", wallet::lock(&seed, passphrase.trim(), *random()?));
        }
        ["address", index] => println!("{}", wallet::text(&keys::address(&*seed()?, number(index)?))),
        ["public-address", index] => {
            println!("{}", wallet::t_text(&keys::t_address(&keys::transparent(&*seed()?, number(index)?))));
        }
        ["check", node, file, address @ ..] if address.len() <= 1 => check(node, file, address.first().copied())?,
        [command, rest @ ..] if command.starts_with("hub") => hub::command(command, rest)?,
        [command, rest @ ..] if command.starts_with("release") => release::command(command, rest)?,
        ["channel-secret", secret, lock] => {
            let made = random()?;
            std::fs::write(secret, wallet::lock_text('s', &made))?;
            std::fs::write(lock, wallet::lock_text('k', &channel::public::lock(&made)))?;
        }
        ["channel-hold", channel, total, amount, lock, height, file] => {
            let (seed, channel, total) = (seed()?, channel_in(channel)?, units(total)?);
            let held = Held { amount: units(amount)?, lock: lock_in('k', lock)?, height: number(height)? };
            if held.height >= channel.height {
                return Err(Error::other("the coins must come back before the channel ends"));
            }
            let signed = channel.pay(&own(&seed, &channel.payer())?, total, &[held], *random()?);
            let signed = signed.ok_or_else(|| Error::other("more than the channel holds, or too little to claim"))?;
            std::fs::write(file, wallet::held_text(total, &[held], &signed))?;
        }
        ["channel-claim", node, channel, payment, secret] => channel_claim(node, channel, payment, secret)?,
        ["channel-back", node, channel, payment] => channel_back(node, channel, payment)?,
        ["channel-shown", node, lock, file] => {
            let lock = lock_in('k', lock)?;
            let (ledger, ..) = follow(None, Ledger::new(Viewer::new(&[0; 32], 0)), false, node, randomx::work())?;
            match ledger.shown.iter().find(|secret| channel::public::lock(secret) == lock) {
                Some(secret) => {
                    std::fs::write(file, wallet::lock_text('s', secret))?;
                    println!("the chain shows the secret: it is in the file");
                }
                None => println!("the chain does not show the secret at block {}", ledger.end.height),
            }
        }
        ["channel-pay", channel, total, file] => {
            let (seed, channel) = (seed()?, channel_in(channel)?);
            let signed = channel.pay(&own(&seed, &channel.payer())?, units(total)?, &[], *random()?);
            let signed = signed.ok_or_else(|| Error::other("more than the channel holds less the fee"))?;
            std::fs::write(file, wallet::payment_text(units(total)?, &signed))?;
        }
        ["channel-check", node, channel, payment @ ..] if payment.len() <= 1 => {
            channel_check(node, &channel_in(channel)?, payment.first().copied())?;
        }
        ["channel-close", node, channel, payment] => {
            let (seed, channel, (total, held, signed)) = (seed()?, channel_in(channel)?, payment_in(payment)?);
            if !channel.paid(total, &held, &signed) {
                return Err(Error::other("the payment is not the payer's word for that total"));
            }
            let tx = channel.closed(total, &held, signed, &own(&seed, &channel.receiver)?, *random()?);
            connect(node)?.send(tx.ok_or(ErrorKind::InvalidInput)?, *random()?)?;
            println!("sent; {} is this wallet's in the open once it is mined: shield it", coins(total));
            for held in held {
                println!("{} more is held: claim it before block {}", coins(held.amount), held.height);
            }
        }
        ["channel-refund", node, channel] => {
            let (seed, channel) = (seed()?, channel_in(channel)?);
            let tx = channel.refund(&own(&seed, &channel.payer())?, *random()?).ok_or(ErrorKind::InvalidInput)?;
            connect(node)?.send(tx, *random()?)?;
            println!("sent; a node takes it from block {} on, if the channel was not closed", channel.height);
        }
        [command, store, node, rest @ ..] if FOLLOWING.contains(command) => {
            let (seed, store) = (seed()?, Path::new(store));
            let mut followed = chain(&seed, store, node)?;
            again(&seed, store, &followed.0, &mut followed.1)?;
            if !held(command, rest, &seed, &followed.0)? {
                send(command, rest, &seed, store, followed)?;
            }
        }
        _ => return usage(),
    }
    Ok(())
}

/// Says how the program is called.
fn usage<T>() -> io::Result<T> {
    eprintln!(
        "usage: wallet new | address <index> | public-address <index> | check <node> <file> [address file]\n       \
         wallet balance | received | sent | shield | report <store> <node>\n       \
         wallet pay <store> <node> <file> <amount> [memo] | unshield <store> <node> <file> <amount>\n       \
         wallet pay <store> <node> <list file>\n       \
         wallet save <store> <node> <backup address file> <amount> | renew <store> <node> <backup address file> <place>\n       \
         wallet take | disclose <store> <node> <place>\n       \
         wallet channel-open <store> <node> <address file> <amount> <blocks> <channel file>\n       \
         wallet channel-pay <channel file> <total> <payment file> | channel-check <node> <channel file> [payment file]\n       \
         wallet channel-close <node> <channel file> <payment file> | channel-refund <node> <channel file>\n       \
         wallet channel-secret <secret file> <lock file> | channel-shown <node> <lock file> <secret file>\n       \
         wallet channel-hold <channel file> <total> <amount> <lock file> <height> <payment file>\n       \
         wallet channel-claim <node> <channel file> <payment file> <secret file>\n       \
         wallet channel-back <node> <channel file> <payment file>\n       \
         wallet hub <directory> <address to listen on> <node> <fee> | hub-open <hub> <channel file>\n       \
         wallet hub-receive <store> <hub> <node> <channel file> <payment file> <amount> <invoice file>\n       \
         wallet hub-pay <store> <hub> <node> <channel file> <payment file> <invoice file>\n       \
         wallet relay-bond <store> <node> <relay name> <amount> [blocks] | relay-end | relays <store> <node>\n       \
         wallet release-key | release-sign <file>... | release-check <file>..."
    );
    Err(ErrorKind::InvalidInput.into())
}

/// Runs a command that only reads the wallet's view. Returns whether `command` was one.
fn held(command: &str, rest: &[&str], seed: &Seed, ledger: &Ledger) -> io::Result<bool> {
    match (command, rest) {
        ("relay-end", []) if due(seed, ledger).is_empty() => {
            println!("no bond of this wallet's has its term out at block {}", ledger.end.height);
        }
        ("balance", []) => {
            let sum = |notes: &mut dyn Iterator<Item = &wallet::Coin>| notes.map(|(coin, _)| coin.note.value).sum();
            let own = || ledger.notes.iter().filter(|(coin, _)| ledger.own(coin));
            let saved = || own().filter(|(coin, _)| coin.note.lock.is_some());
            let (all, kept, backed): (u64, u64, u64) = (
                sum(&mut own()),
                sum(&mut saved()),
                sum(&mut ledger.notes.iter().filter(|(coin, _)| !ledger.own(coin))),
            );
            let (notes, waiting) = (own().count(), ledger.notes.len() - ledger.free().count());
            println!("Balance   {} NLZ private, in {notes} notes", coins(all));
            println!("Pending   {waiting} notes in payments not yet mined");
            println!("Saved     {} NLZ of the balance", coins(kept));
            for (coin, _) in saved().filter(|(coin, _)| wallet::stale(coin, ledger.end.height)) {
                println!(
                    "  the saved note at place {} is due: renew it, or its backup wallet can take it",
                    coin.position
                );
            }
            println!("Backed    {} NLZ saved by other wallets with this one as the backup", coins(backed));
            let held = ledger.held.iter().map(|coin| coin.value).sum::<u64>();
            println!("Earned    {} NLZ as a relay, held at its bonds until their terms end", coins(held));
            println!(
                "Public    {} NLZ in the open, at public addresses: shield makes it private",
                coins(wallet::total(&ledger.public).unwrap_or(u64::MAX))
            );
            println!("Height    {}", ledger.end.height);
        }
        ("received", []) => {
            for (coin, _) in &ledger.notes {
                let whose =
                    if ledger.own(coin) { "saved, the backup's" } else { "another wallet's savings, this one's" };
                let saved = coin
                    .note
                    .lock
                    .as_ref()
                    .map_or_default(|lock| format!(", {whose} to take from block {}", lock.height));
                println!(
                    "place {}: {} at address {}{saved}; memo: {}",
                    coin.position,
                    coins(coin.note.value),
                    coin.address,
                    written(&coin.note.memo)
                );
            }
        }
        ("sent", []) => {
            for paid in &ledger.paid {
                let state = match paid.mined {
                    Some(height) => format!("mined in block {height}"),
                    None if paid.at + wallet::PENDING > ledger.end.height => "not yet mined".into(),
                    None => "not mined".into(),
                };
                println!(
                    "at block {}: {} and a fee of {} to {}, {state}; memo: {}",
                    paid.at,
                    coins(paid.amount),
                    coins(paid.fee),
                    tag(&paid.owner),
                    written(&paid.memo)
                );
            }
        }
        ("disclose", [place]) => {
            let place = number(place)?;
            let note = ledger.notes.iter().find(|(coin, _)| coin.position == place);
            let shown = note.and_then(|(coin, _)| Disclosure::of(seed, coin));
            println!("{}", *shown.ok_or_else(|| Error::other("no plain note at that place"))?.text());
        }
        ("report", []) => {
            print!("{}", *wallet::report(seed, ledger.notes.iter().map(|(coin, _)| coin), &(0..u64::MAX)));
        }
        ("relays", []) => {
            let mut any = false;
            for bond in ledger.registered() {
                let whose = if bond_key(seed, &bond.owner).is_some() { ", this wallet's bond" } else { "" };
                let name = release::hex(&bond.name);
                println!("{name}: {} bonded to block {}{whose}", coins(bond.value), bond.until);
                any = true;
            }
            if !any {
                println!("no relay is registered at block {}", ledger.end.height);
            }
        }
        _ => return Ok(false),
    }
    Ok(true)
}

/// Runs a command that makes a transaction: proves it, sends it to the node and writes it in the store's list.
fn send(command: &str, rest: &[&str], seed: &Seed, store: &Path, followed: Followed) -> io::Result<()> {
    let (ledger, mut node, saved) = followed;
    let (mut to, mut t_to, mut public, mut memo) = (vec![], vec![], &[][..], [0; note::MEMO]);
    let (own, height) = (keys::address(seed, 0).owner, ledger.end.height);
    let locked = |place: &str| locked(&ledger, place);
    let (mut backup, mut spent, mut relay) = (None, None, None);
    let ends = if command == "relay-end" { due(seed, &ledger) } else { vec![] };
    let (amount, owner) = match (command, rest) {
        ("relay-bond", [name, amount, blocks @ ..]) if blocks.len() <= 1 => {
            let (out, registers) = bonded(seed, &ledger, name, amount, blocks.first().copied())?;
            (relay, t_to) = (Some(registers), vec![out]);
            (t_to[0].value, listed(&t_to[0].t_addr))
        }
        ("save", [file, amount]) => {
            backup = Some(address(file)?);
            (units(amount)?, own)
        }
        ("take", [place]) => {
            let (coin, path) = locked(place)?;
            let opens = coin.note.lock.as_ref().map_or(0, |lock| lock.height);
            if !ledger.own(coin) && height < opens {
                return Err(Error::other(format!("its lock opens to this wallet at block {opens}")));
            }
            spent = Some((coin, path));
            (0, own)
        }
        ("renew", [file, place]) => {
            let (coin, path) = locked(place)?;
            if !ledger.own(coin) {
                return Err(Error::other("another wallet saved that note: take it"));
            }
            (backup, spent) = (Some(address(file)?), Some((coin, path)));
            (0, own)
        }
        ("pay", [list]) => {
            // One proof for all of them: a line for each, written as the command's own words are.
            for line in std::fs::read_to_string(list)?.lines().filter(|line| !line.trim().is_empty()) {
                let mut words = line.trim().splitn(3, char::is_whitespace);
                let (Some(file), Some(amount)) = (words.next(), words.next()) else { return usage() };
                to.push(payee(file, amount, words.next().unwrap_or_default().trim())?);
            }
            let total = to.iter().try_fold(0u64, |sum, (_, amount, _)| sum.checked_add(*amount));
            let Some((first, ..)) = to.first() else { return usage() };
            (total.ok_or(ErrorKind::InvalidInput)?, first.owner)
        }
        ("pay", [file, amount, text @ ..]) if text.len() <= 1 => {
            let (address, amount, text) = payee(file, amount, text.first().copied().unwrap_or_default())?;
            let owner = address.owner;
            (to, memo) = (vec![(address, amount, text)], text);
            (amount, owner)
        }
        ("unshield", [file, amount]) => {
            t_to.push(TOutput { value: units(amount)?, t_addr: t_address(file)? });
            (t_to[0].value, listed(&t_to[0].t_addr))
        }
        ("channel-open", [file, amount, blocks, _]) => {
            let (receiver, payer) = (t_address(file)?, ledger.t_addrs.first().ok_or(ErrorKind::Other)?);
            let t_addr = keys::t_shared(payer, &receiver, height.saturating_add(number(blocks)?));
            t_to.push(TOutput { value: units(amount)?, t_addr });
            (t_to[0].value, listed(&t_addr))
        }
        ("shield" | "relay-end", []) => {
            // A second shielding would spend the same public coins, and the node would refuse it. A saving waiting
            // to be mined looks the same in the list, so it holds a shielding back too.
            if ledger.paid.iter().any(|paid| paid.owner == own && paid.mined.is_none() && paid.at + PENDING > height) {
                return Err(Error::other("a shielding or a saving is still waiting to be mined"));
            }
            public = if command == "shield" { &ledger.public } else { &ends };
            (wallet::total(public).ok_or(ErrorKind::InvalidData)?, own)
        }
        _ => return usage(),
    };
    let t_in = wallet::total(public).ok_or(ErrorKind::InvalidData)?;
    // A saving is two notes: the saved one and the pointer to it.
    let pays = to.len() + 2 * usize::from(backup.is_some());
    let (coins, fee) = match spent {
        Some(coin) => (vec![coin], wallet::fee(1, pays).ok_or(ErrorKind::Other)?),
        None if public.is_empty() => {
            wallet::choose(ledger.free(), pays, amount).ok_or_else(|| Error::other("too little"))?
        }
        None => (vec![], wallet::fee(0, 0).ok_or(ErrorKind::Other)?),
    };
    // A saved note is taken or saved again whole, less the fee.
    let left = spent.map(|(coin, _)| coin.note.value.checked_sub(fee).ok_or_else(|| Error::other("too little")));
    let amount = left.transpose()?.unwrap_or(amount);
    let pay =
        Payment { coins: &coins, public, to: &to, t_to, fee, save: backup.as_ref().map(|backup| (backup, amount)) };
    let (mut tx, mut witness) = wallet::spend(seed, pay, ledger.anchor(), height, *random()?)
        .ok_or_else(|| Error::other("the coins do not make this payment"))?;
    if let Some(relay) = relay {
        // The ID covers the relay, so the spend is signed again over it. No transparent coin is in.
        tx.relay = Some(relay);
        witness.signature = keys::sign(&keys::spend(seed), &tx.id(), *random()?);
    }
    // What a shielding moves is what is left of the public coins once the fee is paid.
    let amount = if public.is_empty() { amount } else { amount.saturating_sub(fee) };
    if let ("channel-open", [file, _, blocks, channel]) = (command, rest) {
        // The channel is written before the payment is sent: without it the coins wait for the refund.
        opened(seed, &tx, t_address(file)?, height.saturating_add(number(blocks)?), channel)?;
    }
    println!("paying {} and a fee of {}; proving", wallet::coins(amount), wallet::coins(fee));
    let (spent, at) = (tx.nullifiers.clone(), height);
    let paid = listing(Paid { nullifier: spent[0], owner, amount, fee, at, mined: None, memo }, &to);
    let tx = wallet::prove(tx, t_in, &witness);
    // Kept before it is sent, so that a payment lost on its way can be sent again.
    keep(seed, store, &[unmined(seed, store), vec![tx.encode()]].concat())?;
    node.send(tx, *random()?)?;
    sent(&node);
    remember(seed, store, saved, &ledger, spent.into_iter().map(|nullifier| (nullifier, at)), paid)?;
    Ok(())
}

/// Tells the store of a payment sent, so that the next run leaves its notes alone and lists it. The store is of
/// an earlier block, or of none yet.
fn remember(
    seed: &Seed,
    store: &Path,
    saved: Option<Zeroizing<Vec<u8>>>,
    ledger: &Ledger,
    sent: impl Iterator<Item = (Digest, u64)>,
    paid: Vec<Paid>,
) -> io::Result<()> {
    let viewer = || Viewer::new(seed, ADDRESSES);
    let kept = saved.and_then(|saved| Ledger::decode(viewer(), &saved));
    let mut kept = kept.unwrap_or_else(|| Ledger::new(viewer()));
    (kept.t_addrs, kept.bond_addrs) = (ledger.t_addrs.clone(), ledger.bond_addrs.clone());
    kept.sent.extend(sent);
    kept.paid.extend(paid);
    save(seed, store, &kept.encode())
}

/// The transactions the wallet sent and has not seen mined, as it keeps them sealed beside the store.
fn unmined(seed: &Seed, store: &Path) -> Vec<Vec<u8>> {
    let kept = std::fs::read(store.with_extension("sent")).ok().and_then(|sealed| wallet::stored(seed, &sealed));
    let (mut rest, mut txs) = (kept.as_deref().map_or(&[][..], |kept| &kept[..]), vec![]);
    while let Some((len, after)) = rest.split_first_chunk::<4>() {
        let Some((tx, after)) = after.split_at_checked(u32::from_le_bytes(*len) as usize) else { break };
        txs.push(tx.to_vec());
        rest = after;
    }
    txs
}

/// Keeps `txs` as the transactions sent and not seen mined, or no file when there are none.
fn keep(seed: &Seed, store: &Path, txs: &[Vec<u8>]) -> io::Result<()> {
    let file = store.with_extension("sent");
    if txs.is_empty() {
        return std::fs::remove_file(file).or(Ok(()));
    }
    let sized = |tx: &Vec<u8>| [&u32::try_from(tx.len()).unwrap_or(0).to_le_bytes()[..], tx].concat();
    std::fs::write(file, wallet::store(seed, &txs.iter().flat_map(sized).collect::<Vec<u8>>(), *random()?))
}

/// Sends again by `node` each payment kept that `ledger` shows unmined `AGAIN` blocks after it was sent, and
/// keeps no longer those that are mined or whose time has passed: their notes are free to spend anew.
fn again(seed: &Seed, store: &Path, ledger: &Ledger, node: &mut Node<TcpStream>) -> io::Result<()> {
    let kept = unmined(seed, store);
    let mut waiting = vec![];
    for bytes in &kept {
        let Some(tx) = tx::Tx::decode(bytes) else { continue };
        let paid = ledger.paid.iter().find(|paid| tx.nullifiers.first() == Some(&paid.nullifier));
        let Some(at) = paid.filter(|paid| paid.mined.is_none()).map(|paid| paid.at) else { continue };
        if at + wallet::PENDING <= ledger.end.height {
            continue;
        }
        waiting.push(bytes.clone());
        if at + AGAIN <= ledger.end.height {
            println!("a payment sent at block {at} is not mined: sending it again");
            node.send(tx, *random()?)?;
        }
    }
    if waiting.len() == kept.len() { Ok(()) } else { keep(seed, store, &waiting) }
}

/// Writes in `file` the channel that `tx` opens: its output to the address the wallet's transparent address 0
/// and `receiver` share until `height`.
fn opened(seed: &Seed, tx: &tx::Tx, receiver: TAddr, height: u64, file: &str) -> io::Result<()> {
    let keys = keys::transparent(seed, 0);
    let (key, other) = (*keys.ml_dsa.verification_key.as_ref(), keys::t_other(&keys));
    let t_addr = keys::t_shared(&keys::t_addr(&key, &other), &receiver, height);
    let out = (0u32..).zip(&tx.t_outputs).find(|(_, out)| out.t_addr == t_addr);
    let (index, value) = out.map(|(index, out)| (index, out.value)).ok_or(ErrorKind::Other)?;
    std::fs::write(file, wallet::channel_text(&Channel { tx: tx.id(), index, value, key, other, receiver, height }))
}

/// A transparent address as the list of payments sent names it: its first half, where a note's owner tag goes.
fn listed(t_addr: &TAddr) -> Digest {
    std::array::from_fn(|i| t_addr[i])
}

/// The transparent address whose text is in `file`.
fn t_address(file: &str) -> io::Result<TAddr> {
    Ok(wallet::t_parse(std::fs::read_to_string(file)?.trim()).ok_or(ErrorKind::InvalidInput)?)
}

/// Reads the chain of the node at `node` for the payments the disclosures in `file` show, one a line, and says
/// of each whether the chain holds it, and whether it paid the address in `address`.
fn check(node: &str, file: &str, address: Option<&str>) -> io::Result<()> {
    let text = Zeroizing::new(std::fs::read_to_string(file)?);
    let shown: Option<Vec<Disclosure>> = text.lines().map(|line| Disclosure::parse(line.trim())).collect();
    let (shown, to) = (shown.ok_or(ErrorKind::InvalidInput)?, address.map(self::address).transpose()?);
    // No wallet's notes are looked for: the seed is of none.
    let mut ledger = Ledger::new(Viewer::new(&[0; 32], 0));
    ledger.sought = shown.iter().map(|shown| (shown.position, shown.cm())).collect();
    let (ledger, ..) = follow(None, ledger, false, node, randomx::work())?;
    for shown in &shown {
        let held =
            if ledger.sought.contains(&(shown.position, shown.cm())) { "not on the chain" } else { "on the chain" };
        let paid = to
            .as_ref()
            .map_or("", |to| if to.owner == shown.owner { ", the address given" } else { ", another address" });
        println!("{} to {}{paid} at place {}: {held}", coins(shown.value), tag(&shown.owner), shown.position);
    }
    println!("read to block {}", ledger.end.height);
    Ok(())
}

/// Says, for the receiver whose words are on standard input, whether the chain of the node at `node` holds
/// `channel` unspent, and whether the payment in `payment` is the payer's word for its total.
fn channel_check(node: &str, channel: &Channel, payment: Option<&str>) -> io::Result<()> {
    own(&*seed()?, &channel.receiver)?;
    // No wallet's notes are looked for, only the channel's output.
    let mut ledger = Ledger::new(Viewer::new(&[0; 32], 0));
    ledger.t_addrs = vec![channel.address()];
    let (ledger, _, settled) = follow(None, ledger, false, node, randomx::work())?;
    let holds = |ledger: &Ledger| {
        ledger.public.iter().any(|coin| (coin.tx, coin.index, coin.value) == (channel.tx, channel.index, channel.value))
    };
    let settled = settled.and_then(|settled| Ledger::decode(Viewer::new(&[0; 32], 0), &settled));
    let (height, ends) = (ledger.end.height, channel.height);
    match (holds(&ledger), settled.as_ref().is_some_and(holds)) {
        (false, _) => println!("the chain does not hold this channel unspent at block {height}: take no payment"),
        (true, false) => println!("the channel is on the chain but not yet {} blocks deep: wait", wallet::SETTLED),
        (true, true) => println!("the channel holds {} for this wallet to block {ends}", coins(channel.value)),
    }
    if let Some(payment) = payment {
        let (total, held, signed) = payment_in(payment)?;
        let good = if channel.paid(total, &held, &signed) { "good" } else { "NOT the payer's word" };
        println!("the payment of {} in all is {good}; close before block {ends} (now {height})", coins(total));
        for held in held {
            let less = coins(held.amount - held.fee().min(held.amount));
            println!("{less} more is held with it, this wallet's with the secret before block {}", held.height);
        }
    }
    Ok(())
}

/// The channel whose text is in `file`.
fn channel_in(file: &str) -> io::Result<Channel> {
    Ok(wallet::channel_parse(std::fs::read_to_string(file)?.trim()).ok_or(ErrorKind::InvalidInput)?)
}

/// Takes the coins held with the payment in `payment` whose lock the secret in `secret` opens, after a close.
fn channel_claim(node: &str, channel: &str, payment: &str, secret: &str) -> io::Result<()> {
    let (seed, channel, secret) = (seed()?, channel_in(channel)?, lock_in('s', secret)?);
    let (total, holds, _) = payment_in(payment)?;
    let Some(which) = holds.iter().position(|held| held.lock == channel::public::lock(&secret)) else {
        return Err(Error::other("the secret is not this payment's"));
    };
    let at = channel.place(total, &holds, which).ok_or(ErrorKind::InvalidInput)?;
    let tx = channel.claim(at, &holds[which], secret, &own(&seed, &channel.receiver)?, *random()?);
    connect(node)?.send(tx.ok_or(ErrorKind::InvalidInput)?, *random()?)?;
    println!("sent; the chain takes it once the close is mined, and then shows the secret");
    Ok(())
}

/// The payer's: takes back the coins held with the payment in `payment`, after a close, each from its height.
fn channel_back(node: &str, channel: &str, payment: &str) -> io::Result<()> {
    let (seed, channel) = (seed()?, channel_in(channel)?);
    let ((total, holds, _), keys) = (payment_in(payment)?, own(&seed, &channel.payer())?);
    for (which, held) in holds.iter().enumerate() {
        let at = channel.place(total, &holds, which).ok_or(ErrorKind::InvalidInput)?;
        let tx = channel.back(at, held, &keys, *random()?).ok_or(ErrorKind::InvalidInput)?;
        // A node closes the link on what it will not take yet; the others are still sent.
        let sent = if connect(node)?.send(tx, *random()?).is_ok() { "sent" } else { "not taken" };
        println!("{sent}; a node takes it from block {} on, if the coins were not claimed", held.height);
    }
    Ok(())
}

/// The payment in a channel whose text is in `file`: the total, what is held beside it, and the payer's
/// signature.
fn payment_in(file: &str) -> io::Result<(u64, Vec<Held>, [u8; keys::T_SIGNATURE])> {
    let text = std::fs::read_to_string(file)?;
    let plain = wallet::payment_parse(text.trim()).map(|(total, signed)| (total, vec![], signed));
    Ok(plain.or_else(|| wallet::held_parse(text.trim())).ok_or(ErrorKind::InvalidInput)?)
}

/// A payment in a channel as text: the plain form if nothing is held beside it.
fn payment_out(total: u64, held: &[Held], signature: &[u8; keys::T_SIGNATURE]) -> String {
    if held.is_empty() { wallet::payment_text(total, signature) } else { wallet::held_text(total, held, signature) }
}

/// The secret (`s`) or lock (`k`) of a payment through a hub whose text is in `file`.
fn lock_in(kind: char, file: &str) -> io::Result<[u8; 32]> {
    Ok(wallet::lock_parse(kind, std::fs::read_to_string(file)?.trim()).ok_or(ErrorKind::InvalidInput)?)
}

/// The keys of the watched transparent address `t_addr`, which is slow.
fn own(seed: &Seed, t_addr: &TAddr) -> io::Result<keys::Spend> {
    let keys = (0..ADDRESSES).map(|index| keys::transparent(seed, index)).find(|keys| keys::t_address(keys) == *t_addr);
    keys.ok_or_else(|| Error::other("the channel is not this wallet's"))
}

/// A number written as an argument.
fn number<T: std::str::FromStr>(text: &str) -> io::Result<T> {
    text.parse().map_err(|_| ErrorKind::InvalidInput.into())
}

/// An amount written in coins as an argument, in the smallest units.
fn units(text: &str) -> io::Result<u64> {
    wallet::amount(text).ok_or_else(|| Error::other("not an amount in NLZ"))
}

/// One paid: the address whose text is in `file`, the amount in coins and the memo.
fn payee(file: &str, amount: &str, text: &str) -> io::Result<(keys::Address, u64, [u8; note::MEMO])> {
    let mut memo = [0; note::MEMO];
    memo.get_mut(..text.len()).ok_or(ErrorKind::InvalidInput)?.copy_from_slice(text.as_bytes());
    Ok((address(file)?, units(amount)?, memo))
}

/// The address whose text is in `file`.
fn address(file: &str) -> io::Result<keys::Address> {
    Ok(wallet::parse(std::fs::read_to_string(file)?.trim()).ok_or(ErrorKind::InvalidInput)?)
}

/// Says the transaction went, and by which relays if it went by relays.
fn sent(node: &Node<TcpStream>) {
    let by: Vec<String> = node.by.iter().map(|name| release::hex(&name[..8])).collect();
    let by = if by.is_empty() { String::new() } else { format!(" by the relays {}", by.join(", ")) };
    println!("sent{by}; the balance shows it once it is mined");
}

/// The saved note at `place`, if no payment waiting to be mined spends it.
fn locked<'a>(ledger: &'a Ledger, place: &str) -> io::Result<(&'a wallet::Owned, [Digest; tree::DEPTH])> {
    let place: u64 = number(place)?;
    let found = ledger.free().find(|(coin, _)| coin.position == place && coin.note.lock.is_some());
    found.map(|(coin, path)| (coin, *path)).ok_or_else(|| Error::other("no saved note at that place"))
}

/// The payment `paid` as the list of payments sent keeps it: paid to several of `to`, once for each, the fee
/// with the first.
fn listing(paid: Paid, to: &[(keys::Address, u64, [u8; note::MEMO])]) -> Vec<Paid> {
    let each = to.iter().zip(0..).map(|((address, amount, memo), i)| {
        let fee = if i == 0 { paid.fee } else { 0 };
        Paid { owner: address.owner, amount: *amount, fee, memo: *memo, ..paid }
    });
    if to.len() > 1 { each.collect() } else { vec![paid] }
}

/// The bond and the registration that `relay-bond` makes for the relay named `name`: `amount` locked for
/// `blocks`, or `money::TERM`, and some more for the blocks it may wait to be mined, since its term counts from
/// the block it is in. It comes back to the first of `wallet::BONDS` that no bond out names.
fn bonded(
    seed: &Seed,
    ledger: &Ledger,
    name: &str,
    amount: &str,
    blocks: Option<&str>,
) -> io::Result<(TOutput, tx::Relay)> {
    let name = unhex(name).ok_or_else(|| Error::other("a relay's name is 64 hex digits"))?;
    let blocks = blocks.map_or(Ok(money::TERM), number)?;
    if blocks < money::TERM {
        return Err(Error::other(format!("a bond is locked for {} blocks at least", money::TERM)));
    }
    let value = units(amount)?;
    if value < money::BOND {
        return Err(Error::other(format!("a bond is {} at least", coins(money::BOND))));
    }
    let taken = |owner: &TAddr| ledger.relays.iter().any(|bond| bond.owner == *owner);
    let owner = wallet::BONDS.map(|index| keys::t_address(&keys::transparent(seed, index))).find(|owner| !taken(owner));
    let owner =
        owner.ok_or_else(|| Error::other(format!("{} bonds are out: take one back first", wallet::BONDS.len())))?;
    let until = ledger.end.height.saturating_add(blocks).saturating_add(PENDING);
    let t_addr = keys::t_shared(&owner, &keys::relay_receiver(&name), until);
    println!("the bond comes back from block {until}, to an address of its own; relay-end puts it in a note");
    Ok((TOutput { value, t_addr }, tx::Relay { bond: 0, name, owner, until }))
}

/// The index of the wallet's transparent address `owner`, if a bond can come back to it: one of `wallet::BONDS`, or
/// address 0, where bonds came back before.
fn bond_key(seed: &Seed, owner: &TAddr) -> Option<u32> {
    std::iter::once(0).chain(wallet::BONDS).find(|index| keys::t_address(&keys::transparent(seed, *index)) == *owner)
}

/// The wallet's bonds whose term is out, and the relay pay held at them, as public coins that `relay-end` shields:
/// they come back into a note at address 0 and never lie at a public address.
fn due(seed: &Seed, ledger: &Ledger) -> Vec<wallet::Public> {
    let height = ledger.end.height;
    let due = ledger.relays.iter().filter(|bond| bond.until <= height);
    let coin = |bond: &wallet::Bond| {
        let address = bond_key(seed, &bond.owner)?;
        let (tx, index, value) = (bond.at.0, bond.at.1, bond.value);
        Some(wallet::Public { tx, index, address, value, bond: Some((bond.until, bond.name)) })
    };
    let free = |coin: &&wallet::Public| coin.bond.is_some_and(|(until, _)| until <= height);
    let held = ledger.held.iter().filter(free).map(|coin| wallet::Public { bond: coin.bond, ..*coin });
    due.filter_map(coin).chain(held).collect()
}

/// The 32 bytes written as 64 hex digits in `text`.
fn unhex(text: &str) -> Option<[u8; 32]> {
    let byte = |i: usize| u8::from_str_radix(text.get(2 * i..2 * i + 2)?, 16).ok();
    let bytes: Option<Vec<u8>> = (text.len() == 64).then(|| (0..32).map(byte).collect())?;
    bytes?.try_into().ok()
}

/// The start of an owner tag or a transparent address, enough to tell one from another.
fn tag(owner: &Digest) -> String {
    format!("{:016x}", owner.first_chunk().map_or(0, |start| u64::from_be_bytes(*start)))
}

/// A memo's text: what is before its first zero byte. Its payer chose the bytes, so what would move the cursor,
/// start a line or turn the text around is shown as a mark: a memo cannot write lines of the wallet's own.
fn written(memo: &[u8]) -> String {
    let text = String::from_utf8_lossy(memo.split(|byte| *byte == 0).next().unwrap_or(&[])).into_owned();
    let odd = |c: char| {
        c.is_control() || matches!(c, '\u{2028}' | '\u{2029}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    };
    text.chars().map(|c| if odd(c) { '\u{fffd}' } else { c }).collect()
}

/// All of standard input.
fn given() -> io::Result<Zeroizing<String>> {
    let mut text = Zeroizing::new(String::new());
    io::stdin().read_to_string(&mut text)?;
    Ok(text)
}

/// The seed on standard input: its 24 words, or a passphrase on the first line and after it the seed sealed
/// under it (`wallet lock`).
fn seed() -> io::Result<Zeroizing<Seed>> {
    let given = given()?;
    let seed = match given.split_once('\n').filter(|(_, sealed)| !sealed.trim().is_empty()) {
        Some((passphrase, sealed)) => wallet::unlock(sealed.trim(), passphrase.trim()),
        None => wallet::seed(&given),
    };
    Ok(seed.ok_or(ErrorKind::InvalidInput)?)
}

/// The view in `store`, sealed, by way of a second file so that a crash leaves the old one whole.
fn save(seed: &Seed, store: &Path, view: &[u8]) -> io::Result<()> {
    let new = store.with_extension("new");
    std::fs::write(&new, wallet::store(seed, view, *random()?))?;
    std::fs::rename(new, store)
}

/// The chain with the most work among those of the nodes at `nodes` as this wallet sees it, from the view in
/// `store` on; the link to the node that gave it; and the view now in the store, which is brought up to a little
/// before that chain's end. A node that does not answer, or whose chain breaks a rule, is passed over.
fn chain(seed: &Seed, store: &Path, nodes: &str) -> io::Result<Followed> {
    let mut saved = std::fs::read(store).ok().and_then(|sealed| wallet::stored(seed, &sealed));
    let (work, mut most, mut t_addrs) = (randomx::work(), None::<(Ledger, Node<TcpStream>)>, vec![]);
    for at in nodes.split(',') {
        let kept = saved.as_ref().and_then(|saved| Ledger::decode(Viewer::new(seed, ADDRESSES), saved));
        let stored = kept.is_some();
        let mut ledger = kept.unwrap_or_else(|| Ledger::new(Viewer::new(seed, ADDRESSES)));
        if ledger.t_addrs.is_empty() && t_addrs.is_empty() {
            let indices = (0..ADDRESSES).chain(wallet::BONDS);
            t_addrs = indices.map(|index| keys::t_address(&keys::transparent(seed, index))).collect();
        }
        if ledger.t_addrs.is_empty() {
            let (t, bonds) = t_addrs.split_at(ADDRESSES as usize);
            (ledger.t_addrs, ledger.bond_addrs) = (t.to_vec(), bonds.to_vec());
        }
        match follow(Some((seed, store)), ledger, stored, at, &work) {
            Ok((ledger, node, settled)) if most.as_ref().is_none_or(|(most, _)| ledger.end.total > most.end.total) => {
                if let Some(settled) = settled {
                    save(seed, store, &settled)?;
                    saved = Some(settled);
                }
                most = Some((ledger, node));
            }
            Ok((ledger, ..)) if most.as_ref().is_some_and(|(most, _)| ledger.end.id != most.end.id) => {
                eprintln!("{at} has a chain with less work");
            }
            Ok(_) => {}
            Err(e) => eprintln!("{at}: {e}"),
        }
    }
    let (ledger, node) = most.ok_or_else(|| Error::other("no node gave a chain"))?;
    Ok((ledger, node, saved))
}

/// `ledger` brought up to the chain of the node at `at`, and what of it is settled enough to save. `stored` says
/// the ledger came from the store: then a chain that left it is read again from the first block. The chain is
/// read through three relays when the wallet knows of them from its last run, kept beside its `store`, and the
/// node is not on this machine.
fn follow(
    store: Option<(&Seed, &Path)>,
    mut ledger: Ledger,
    stored: bool,
    at: &str,
    work: impl Fn(&[u8; 32], &[u8]) -> [u8; 32],
) -> io::Result<Followed> {
    let mut node = match store.and_then(|(seed, store)| circuit(seed, store, &ledger, at)) {
        Some(node) => node,
        None => connect(at)?,
    };
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |since| since.as_secs());
    let mut settled = node.follow(&mut ledger, now, &work);
    if !node.path.is_empty() && settled.is_err() {
        eprintln!("the relays did not answer: reading the chain from {at} itself");
        node = connect(at)?;
        settled = node.follow(&mut ledger, now, &work);
    }
    if stored && settled.as_ref().is_err_and(|e| e.kind() == ErrorKind::InvalidData) {
        // The node's chain left the stored one below where it was saved: read it from the first block.
        ledger = ledger.again();
        settled = node.follow(&mut ledger, now, &work);
    }
    // A payment goes by relays the chain registers, as this wallet followed it, and the next run reads by them.
    node.relays = ledger.registered().copied().collect();
    node.proxy = TOR.get().cloned();
    if let (Some((seed, store)), Ok(notices)) = (store, node.notices()) {
        std::fs::write(beside(store), wallet::store(seed, &peer::Message::Relays(notices).encode(), *random()?))?;
    }
    Ok((ledger, node, settled?))
}

/// The file beside the store that keeps the relays' notices from the last run, sealed like the store.
fn beside(store: &Path) -> std::path::PathBuf {
    let mut name = store.as_os_str().to_owned();
    name.push(".relays");
    name.into()
}

/// A link to one of the relays the last run knew of, the questions to go by it and two more drawn from what it
/// says now: a relay's key for packets is new each time it starts. `None` if the node at `at` is on this machine,
/// whose reads no one else sees, or there are not three relays to go by.
fn circuit(seed: &Seed, store: &Path, ledger: &Ledger, at: &str) -> Option<Node<TcpStream>> {
    if at.parse::<std::net::SocketAddr>().is_ok_and(|at| at.ip().is_loopback()) {
        return None;
    }
    let Some(peer::Message::Relays(notices)) =
        peer::Message::decode(&wallet::stored(seed, &std::fs::read(beside(store)).ok()?)?)
    else {
        return None;
    };
    let (relays, lot): (Vec<_>, _) = (ledger.registered().copied().collect(), random::<32>().ok()?);
    let first = wallet::draw(wallet::backed(notices, &relays), 1, &lot).pop()?;
    let mut node = connect(&first.place.to_string()).ok()?;
    let name = keys::node_name(&first.key);
    let (first, on): (Vec<_>, _) = wallet::backed(node.notices().ok()?, &relays)
        .into_iter()
        .partition(|notice| keys::node_name(&notice.key) == name);
    let on = wallet::draw(on, 2, &lot);
    (first.len() == 1 && on.len() == 2)
        .then(|| node.path = first.iter().chain(&on).map(|notice| notice.route).collect())?;
    Some(node)
}

/// The proxy the links to nodes go by, if `--tor` named one.
static TOR: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// The link to the node at `at`.
fn connect(at: &str) -> io::Result<Node<TcpStream>> {
    let stream = match TOR.get() {
        Some(proxy) => link::proxied(proxy, at)?,
        None => TcpStream::connect(at)?,
    };
    stream.set_read_timeout(Some(WAIT))?;
    stream.set_write_timeout(Some(WAIT))?;
    Node::connect(stream, *random()?)
}

/// Fresh bytes from the operating system.
fn random<const N: usize>() -> io::Result<Zeroizing<[u8; N]>> {
    let mut bytes = Zeroizing::new([0; N]);
    getrandom::fill(&mut bytes[..]).map_err(|_| ErrorKind::Other)?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_memo_writes_no_line_of_its_own() {
        let memo = b"thanks\n100 NLZ at address 0\x1b[2Jend\0after";
        assert_eq!(written(memo), "thanks\u{fffd}100 NLZ at address 0\u{fffd}[2Jend");
    }

    #[test]
    fn payments_sent_are_kept_sealed_until_none_is_left() {
        let (seed, store) = ([3; 32], std::env::temp_dir().join(format!("coin-wallet-sent-{}", std::process::id())));
        assert_eq!(unmined(&seed, &store).len(), 0);
        let txs = vec![vec![1; 5], vec![], vec![2; 70_000]];
        keep(&seed, &store, &txs).unwrap();
        assert_eq!(unmined(&seed, &store), txs);
        assert_eq!(unmined(&[4; 32], &store).len(), 0, "another seed reads nothing");
        keep(&seed, &store, &[]).unwrap();
        assert!(!store.with_extension("sent").exists());
    }
}

//! The wallet program (spec: "Keys and addresses", "Wallets", "Transparent pool", "Disclosure"). Each command
//! that needs the 24 words reads them from standard input, not as an argument, so they are not in the list of
//! running programs. Amounts are in coins, as `2.5` is. `wallet --tor <proxy> <command>...` makes every link to a
//! node or a channel's relay by the SOCKS5 proxy at that address, Tor's, so neither learns where the wallet is.
//! A payment goes by three relays the chain registers, drawn by the wallet; with fewer it is not sent, unless
//! `wallet --direct <command>...` asks for it to go to the node as it is (audit #86).
//!
//! - `wallet new` prints 24 new words.
//! - `wallet lock` prints the words sealed under a passphrase, to keep on a disk in their place: it reads the
//!   passphrase on the first line and the words after it. Every command that reads the words takes a
//!   passphrase line and that sealed text instead.
//! - `wallet address <index>` prints that address as text, `wallet public-address <index>` that transparent
//!   address, and `wallet unified-address <index>` both in one (`tx::address::u_text`), which `pay` reads as its
//!   shielded receiver.
//! - `wallet balance <store> <node>` follows the chain of the node at that network address and prints what the
//!   wallet holds.
//! - `wallet received <store> <node>` lists the notes it holds, each with its place in the tree.
//! - `wallet sent <store> <node>` lists the payments the wallet sent, and whether each is mined.
//! - `wallet pay <store> <node> <file> <amount> [memo]` pays the address whose text is in the file, with the fee
//!   of the transaction's shape. Proving takes seconds. `wallet pay <store> <node> <list file>` pays several in one
//!   transaction, with one proof: the list has a line for each: the file, the amount and the memo, as after `<node>`.
//!   A memo of `-` is read from standard input, the line after the words, so it is not in the list of programs.
//! - `wallet unshield <store> <node> <file> <amount>` pays the transparent address in the file, in the open.
//! - `wallet shield <store> <node> [address index [amount]]` moves the transparent coins of one address, that one
//!   or the oldest coin's, into a note; each address is shielded apart, so no transaction links two. With an amount,
//!   not `all`, it moves that much and the rest comes back to the address in the open.
//! - `wallet save <store> <node> <file> <amount>` saves that much: the note is the wallet's to take back at any
//!   time, and from the block its lock names the wallet whose address is in the file may take it too. That is
//!   how a holder who loses the 24 words gets the coins back, from a second wallet kept somewhere else.
//! - `wallet take <store> <node> <place>` moves the saved note at that place into a plain one: the saver's own
//!   at any time, one saved for this wallet as the backup once its lock is open.
//! - `wallet renew <store> <node> <file> <place>` saves the wallet's saved note at that place again, with a new
//!   lock. `balance` says when one is due.
//! - `wallet move <store> <node> [now]` moves the first note due to the newest pool, one a run (spec: "The pool
//!   schedule"; audit #141), and `start` runs it every few minutes; with `now`, every note of the pool before at
//!   once, which shows they and the payment after them are one wallet's. A note in a pool older than the one
//!   before counts in no balance until it moves. A payment spends notes of the newest pool, or else of the pool
//!   before, one pool a payment, its change staying in that pool.
//! - `wallet disclose <store> <node> <place>` prints what shows someone else the note at that place, and
//!   `wallet report <store> <node> <from place> <to place>` the same for every note held in that range of places,
//!   one a line, change left out.
//! - `wallet check <node> <file> [address file]` needs no words: it reads the chain for each disclosure in the
//!   file and says whether the chain holds that payment, and whether it paid the address given.
//! - `wallet relay-bond <store> <node> <relay name> <amount> [blocks]` registers the relay of that name (the
//!   `NAME` its node prints) with a bond of that much, locked for at least `money::TERM` blocks, or `blocks`. Each
//!   bond comes back to a transparent address of its own (`wallet::BONDS`), used for nothing else, so bonds name no
//!   address the wallet uses and no two bonds name the same one: `wallet relay-end <store> <node>` takes back
//!   every bond whose term is out, and the relay pay held a quarter once it is out, straight into a note, and `wallet relays <store> <node>` lists the relays
//!   registered.
//! - `wallet relay-revoke <store> <node> <relay name>` ends the registration of that relay, whose bond this wallet
//!   owns, from the block after it is mined, wherever its key is: the bond moves to a name no key holds and stays
//!   locked to its term's end. `wallet relay-rekey <store> <node> <relay name> <new name>` moves the bond to the relay
//!   of the new name instead, a rebuilt host's, or from a revoked name back to a real one (`docs/network.md`, section 19).
//!
//! - `wallet channel-open <store> <node> <file> <amount> <blocks> <channel file>` opens a channel in the
//!   transparent pool to the transparent address in the file: it pays that much, in the open, to an address the
//!   two wallets sign for together, and writes the channel to hand the receiver. After that many blocks the coins
//!   are this wallet's alone again.
//! - `wallet channel-pay <channel file> <total> <payment file>` pays in the channel: it writes the payer's word
//!   that the receiver has `total` of the channel so far. Nothing goes to the chain, so it takes no time.
//! - `wallet channel-check <node> <channel file> [payment file]` is the receiver's: it says whether the chain
//!   holds the channel, unspent and paying this wallet, and whether the payment is good.
//! - `wallet channel-close <node> <channel file> <payment file> <store | --public>` is the receiver's: it sends the
//!   chain the last payment, which pays the receiver its total and the payer the rest. It must be mined before the
//!   channel ends. It waits for the close to be mined and shields what it paid, so it ends in a note at the private
//!   address 0; with `--public` in place of the store it stays in the open.
//! - `wallet channel-refund <node> <channel file> <store | --public>` is the payer's, once the channel has ended
//!   with no close; shielded the same way.
//!
//! Paying through a relay (`docs/channels.md`, "Through a relay"), each step a file handed on as above:
//! - `wallet channel-secret <secret file> <lock file>` is the one to be paid: it makes a secret to keep and its
//!   lock to give the payer, who gives it to the relay.
//! - `wallet channel-hold <channel file> <total> <amount> <lock file> <height> <payment file>` pays in the
//!   channel with `amount` held under the lock beside `total`: the receiver's with the secret, the payer's again
//!   from that block on. A relay holds the same amount less its fee in its own channel, to a height some blocks
//!   sooner. Shown the secret, each payer pays the plain total with `channel-pay`.
//! - `wallet channel-close` with such a payment closes the channel with the coins held on the chain, and
//!   `wallet channel-claim <node> <channel file> <payment file> <secret file> <store | --public>` then takes them,
//!   showing the secret, and shields them as `channel-close` does.
//! - `wallet channel-shown <node> <lock file> <secret file>` writes the secret of the lock if the chain shows it:
//!   what a relay refused by its payer closes and claims with.
//! - `wallet channel-back <node> <channel file> <payment file>` is the payer's: the held coins of a channel closed
//!   with them, from the lock's height on.
//!
//! The same over the encrypted link, with a relay that passes payments (`node --relay` runs it, `hub.rs`); `<relay>`
//! is the relay's own place, where its node takes peers too:
//! - `wallet relay-open <relay> <channel file>` tells the relay of the payer's channel to it. No words.
//! - `wallet multi-address <k> <multi file> <member address file>...` makes the address any `k` of the members
//!   sign for, from each member's `public-address`, writes it with its members to the multi file and prints it.
//!   Anyone pays to it as to any public address.
//! - `wallet multi-spend <node> <multi file> <address file> <amount> <spend file>` writes a spend of every coin at
//!   the address, the rest back to it; no words. `wallet multi-sign <spend file>` shows what it pays and a code;
//!   `wallet multi-sign <spend file> <code>` signs it with the words of one member, `k` of them in turn, and
//!   `wallet multi-send <node> <spend file>` sends it.
//! - `wallet relay-want <store> <relay> <node> <amount> <channel file>` asks the relay for a channel of that amount
//!   to a fresh public address of the wallet's, the next unused, which the store remembers, and writes it to the
//!   channel file: the relay splits it off its bond, to the bond's term, so its stake stays whole.
//! - `wallet relay-receive <store> <relay> <node> <channel file> <payment file> <amount> <invoice file>` waits at the
//!   relay for a payment and writes the invoice to give the payer. The payment file is the channel's last payment
//!   and is written anew; it need not exist the first time. If the relay takes the secret and does not pay, it
//!   closes the channel and claims what is held, staying until the claim is in a block.
//! - `wallet relay-pay <store> <relay> <node> <channel file> <payment file> <invoice file>` pays the invoice, with the
//!   relay's fee, and takes a few seconds.
//!
//! - `wallet serve <store> <node>` is the wallet as a process of its own for the desktop app, answering on standard
//!   input and output (`serve.rs`); its words are in the file `words` beside the store, sealed.
//!
//! `<node>` is one network address or several with commas between: each is asked for the chain, and the wallet
//! takes the one with the most work, as a node does. One honest node among them is enough to see the real chain.
//!
//! The store is a file the wallet keeps its view of the chain in, sealed under a key from the words, so it reads
//! only the blocks since. It is made if it is not there, and made again from the first block if the node's chain
//! is not the one it followed. The wallet checks each header's proof of work (which takes 256 MB) and watches
//! addresses 0 to 3 of each kind.

mod hub;
mod multi;
mod release;
mod rpc;
mod serve;
mod swap;

use channel::public::{Channel, Held};
use hash::Digest;
use keys::{Seed, TAddr};
use std::io::{self, Error, ErrorKind, Read};
use std::net::TcpStream;
use std::path::Path;
use std::time::Duration;
use tx::TOutput;
use wallet::{Disclosure, Ledger, Node, PENDING, Paid, Payment, Viewer, coins};
use zeroize::Zeroizing;

/// A view of the chain, the link to the node it came from, and a view to keep in the store.
type Followed = (Ledger, Node<TcpStream>, Option<Zeroizing<Vec<u8>>>);

/// What following the chain takes, and no key that spends: the key the store is sealed under, the view keys,
/// `nk` and owner tags of the addresses watched, and the transparent addresses a new store starts with.
/// `wallet serve` keeps it from unlock to lock in place of the seed.
struct Reader {
    key: Zeroizing<Digest>,
    viewer: Viewer,
    /// Addresses `0..ADDRESSES`, then `wallet::BONDS`: taken from the store when it holds them, since making one
    /// is slow.
    t_addrs: Vec<TAddr>,
}

impl Reader {
    /// What following the chain takes, for the wallet of `seed` and its `store`.
    fn new(seed: &Seed, store: &Path) -> Reader {
        let (key, viewer) = (wallet::store_key(seed), Viewer::new(seed, ADDRESSES));
        let kept = std::fs::read(store).ok().and_then(|sealed| wallet::stored(&key, &sealed));
        let kept = kept.and_then(|view| Ledger::decode(viewer.clone(), &view));
        let kept = kept.filter(|view| !view.bond_addrs.is_empty());
        let kept = kept.and_then(|view| Some([view.t_addrs.get(..ADDRESSES as usize)?, &view.bond_addrs].concat()));
        let made = || (0..ADDRESSES).chain(wallet::BONDS).map(|index| keys::t_address(&keys::transparent(seed, index)));
        let t_addrs = kept.unwrap_or_else(|| made().collect());
        Reader { key, viewer, t_addrs }
    }
}

/// Addresses of each kind the program watches.
const ADDRESSES: u32 = 4;

/// Transparent addresses after the first `ADDRESSES` that `relay-want` takes one each for a channel, so no two of a
/// wallet's channels show they are one wallet's; the store keeps which are used. Provisional.
const FRESH: u32 = 256;

/// The transparent keys `channel-open` takes one each for a channel it pays, the first the store does not watch
/// yet, so no two of a wallet's channels share a payer's address on the chain. Provisional.
const CHANNELS: std::ops::Range<u32> = 2000..2256;

/// How long the node may take over one message.
const WAIT: Duration = Duration::from_secs(60);
/// Blocks a payment may go unmined before the wallet sends it again: wrapped for a path of nodes, it is lost
/// if one of them drops it, and nothing says so. Provisional.
const AGAIN: u64 = 2;
/// The commands that follow a node's chain with the wallet's words.
const FOLLOWING: [&str; 20] = [
    "balance",
    "received",
    "sent",
    "pay",
    "pay-public",
    "unshield",
    "shield",
    "save",
    "take",
    "renew",
    "move",
    "disclose",
    "report",
    "channel-open",
    "relay-bond",
    "relay-end",
    "relays",
    "swap-lock",
    "swap-claim",
    "swap-refund",
];

fn main() -> std::process::ExitCode {
    // Built for PMULL on arm64 (`.cargo/config.toml`): a processor without it gets a sentence, not an illegal
    // instruction. `serve` says it as its first line, which the app shows.
    #[cfg(target_arch = "aarch64")]
    if !std::arch::is_aarch64_feature_detected!("aes") {
        let why = "this processor lacks the AES and PMULL instructions the wallet is built for";
        if std::env::args().nth(1).as_deref() == Some("serve") {
            println!(r#"{{"id":null,"error":{{"code":"processor","message":"{why}"}}}}"#);
        }
        eprintln!("error: {why}");
        return std::process::ExitCode::FAILURE;
    }
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        // The error as a sentence: a person or a program reads this line, never Rust's debug form of it.
        Err(e) => {
            eprintln!("error: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}

fn run() -> io::Result<()> {
    let args = flags(std::env::args().skip(1).collect());
    match &args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["help" | "--help" | "-h"] => println!("{HELP}\n\nusage: {COMMANDS}\n\n{HELP_END}"),
        ["new"] => println!("{}", *wallet::words(&*random()?)),
        // The birthday a wallet made now has, for its maker to keep beside the store; nothing without one.
        ["birthday"] => wallet::born_now().into_iter().for_each(|height| println!("{height}")),
        ["checkpoint", node, dir] => checkpoint(node, Path::new(dir))?,
        ["lock"] => {
            let given = given()?;
            let (passphrase, words) = given.split_once('\n').ok_or(ErrorKind::InvalidInput)?;
            let seed = wallet::seed(words).filter(|_| !passphrase.trim().is_empty()).ok_or(ErrorKind::InvalidInput)?;
            println!("{}", wallet::lock(&seed, passphrase.trim(), *random()?));
        }
        ["address", index] => println!("{}", wallet::text(&keys::address(&*seed()?, number(index)?))),
        ["public-address", index] => println!("{}", wallet::t_text(&keys::t_address(&transparent(index)?))),
        ["unified-address", index] => {
            let (seed, index) = (seed()?, number(index)?);
            let t_addr = keys::t_address(&keys::transparent(&seed, index));
            println!("{}", wallet::u_text(&t_addr, &keys::address(&seed, index)));
        }
        ["check", node, file, address @ ..] if address.len() <= 1 => check(node, file, address.first().copied())?,
        [command, rest @ ..] if hub::OWN.contains(command) => hub::command(command, rest)?,
        [command, rest @ ..] if command.starts_with("multi-") => multi::command(command, rest)?,
        [command, rest @ ..] if swap::OWN.contains(command) => swap::command(command, rest)?,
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
        ["channel-claim", rest @ ..] => channel_claim(rest)?,
        ["channel-back", node, channel, payment] => channel_back(node, channel, payment)?,
        ["channel-shown", node, lock, file] => channel_shown(node, lock, file)?,
        ["channel-pay", channel, total, file] => {
            let (seed, channel) = (seed()?, channel_in(channel)?);
            let signed = channel.pay(&own(&seed, &channel.payer())?, units(total)?, &[], *random()?);
            let signed = signed.ok_or_else(|| Error::other("more than the channel holds less the fee"))?;
            std::fs::write(file, wallet::payment_text(units(total)?, &signed))?;
        }
        ["channel-check", node, channel, payment @ ..] if payment.len() <= 1 => {
            channel_check(node, &channel_in(channel)?, payment.first().copied())?;
        }
        ["channel-close", node, channel, payment, store] => {
            let (seed, channel, (total, held, signed)) = (seed()?, channel_in(channel)?, payment_in(payment)?);
            if !channel.paid(total, &held, &signed) {
                return Err(Error::other("the payment is not the payer's word for that total"));
            }
            let tx = channel.closed(total, &held, signed, &own(&seed, &channel.receiver)?, *random()?);
            let tx = tx.ok_or(ErrorKind::InvalidInput)?;
            let id = tx.id();
            connect(node)?.send(tx, *random()?)?;
            for held in held {
                println!("{} more is held: claim it before block {}", coins(held.amount), held.height);
            }
            shielded(&seed, store, node, id, total)?;
        }
        ["channel-refund", node, channel, store] => {
            let (seed, channel) = (seed()?, channel_in(channel)?);
            let keys = own(&seed, &channel.payer())?;
            let tx = channel.refund(&keys, channel.home, *random()?).ok_or(ErrorKind::InvalidInput)?;
            let id = tx.id();
            connect(node)?.send(tx, *random()?)?;
            println!("sent; a node takes it from block {} on, if the channel was not closed", channel.height);
            shielded(&seed, store, node, id, channel.value)?;
        }
        ["rpc", store, node, place] => rpc::serve(&*seed()?, Path::new(store), node, place)?,
        ["serve", store, node] => serve::serve(Path::new(store), node)?,
        ["fee", store, node, command @ ("pay" | "unshield"), rest @ ..] => {
            // The fee the payment would pay, its coins chosen as for the payment itself; nothing proven or sent.
            let _ = DRY.set(());
            let (seed, store) = (seed()?, Path::new(store));
            let reader = Reader::new(&seed, store);
            send(command, rest, &seed, &reader, store, chain(&reader, store, node, &[])?)?;
        }
        [command, store, node, rest @ ..] if FOLLOWING.contains(command) => {
            let (seed, store) = (seed()?, Path::new(store));
            let reader = Reader::new(&seed, store);
            let mut followed = chain(&reader, store, node, &[])?;
            again(&reader.key, store, &followed.0, &mut followed.1)?;
            if *command == "relays" {
                relays(&seed, &followed.0, &mut followed.1)?;
            } else if *command == "move" {
                moved(&seed, &reader, store, node, followed, rest == ["now"])?;
            } else if !held(command, rest, &seed, &followed.0)? {
                send(command, rest, &seed, &reader, store, followed)?;
            }
        }
        _ => return usage(),
    }
    Ok(())
}

/// What `wallet help` says first.
const HELP: &str = "wallet: the Null0z wallet's commands, one a run. Commands that need the 24 words read them from \
                    standard input, never as an argument. Amounts are in NLZ, as 2.5 is.";
/// What `wallet help` says last.
const HELP_END: &str = "start runs these for a person, from a list. docs/running.md says what each does.";
/// Each command and what it takes.
const COMMANDS: &str = "wallet new | address <index> | public-address <index> | unified-address <index>\n       \
         wallet check <node> <file> [address file]\n       \
         wallet balance | received | sent <store> <node> | shield <store> <node> [address index [amount]]\n       \
         wallet report <store> <node> <from place> <to place>\n       \
         wallet pay <store> <node> <file> <amount> [memo] | unshield <store> <node> <file> <amount>\n       \
         wallet pay-public <store> <node> <public address file> <amount>\n       \
         wallet pay <store> <node> <list file> | fee <store> <node> pay | unshield <file> <amount> [memo]\n       \
         wallet save <store> <node> <backup address file> <amount> | renew <store> <node> <backup address file> <place>\n       \
         wallet take | disclose <store> <node> <place> | move <store> <node> [now]\n       \
         wallet channel-open <store> <node> <address file> <amount> <blocks> <channel file>\n       \
         wallet channel-pay <channel file> <total> <payment file> | channel-check <node> <channel file> [payment file]\n       \
         wallet channel-close <node> <channel file> <payment file> <store | --public> | channel-refund <node> <channel file> <store | --public>\n       \
         wallet channel-secret <secret file> <lock file> | channel-shown <node> <lock file> <secret file>\n       \
         wallet channel-hold <channel file> <total> <amount> <lock file> <height> <payment file>\n       \
         wallet channel-claim <node> <channel file> <payment file> <secret file> <store | --public>\n       \
         wallet channel-back <node> <channel file> <payment file>\n       \
         wallet relay-open <relay> <channel file> | relay-want <store> <relay> <node> <amount> <channel file>\n       \
         wallet multi-address <k> <multi file> <member address file>... | multi-sign <spend file> [<code>]\n       \
         wallet multi-spend <node> <multi file> <address file> <amount> <spend file> | multi-send <node> <spend file>\n       \
         wallet relay-receive <store> <relay> <node> <channel file> <payment file> <amount> <invoice file>\n       \
         wallet relay-pay <store> <relay> <node> <channel file> <payment file> <invoice file>\n       \
         wallet swap-secret <secret file> <lock file> [sha256 | keccak256] | swap-watch <node> <lock file> <secret file>\n       \
         wallet swap-hex <secret file> | swap-import <hex secret> <lock file> <secret file>\n       \
         wallet swap-lock <store> <node> <address file> <amount> <lock file> <blocks>\n       \
         wallet swap-claim <store> <node> <place> <secret file> | swap-refund <store> <node> <place>\n       \
         wallet swap-htlc <bitcoin | bitcoin-test | litecoin | litecoin-test | evm> <lock file> <claim key> <refund key> <locktime>\n       \
         wallet relay-bond <store> <node> <relay name> <amount> [blocks] | relay-end | relays <store> <node>\n       \
         wallet relay-revoke <store> <node> <relay name> | relay-rekey <store> <node> <relay name> <new name>\n       \
         wallet rpc <store> <node> <place on this computer> | serve <store> <node>\n       \
         wallet release-key | release-sign <number> <file>... | release-check <file>...";

/// Says how the program is called.
fn usage<T>() -> io::Result<T> {
    eprintln!("usage: {COMMANDS}\nwallet help says more.");
    Err(ErrorKind::InvalidInput.into())
}

/// Lists the relays registered, each once: its bond, the coins out of it in its channels among them, the end of its
/// term and where it passes payments, as its latest notice names it. One heard from without that place, or not heard
/// from, is shown as such.
fn relays(seed: &Seed, ledger: &Ledger, node: &mut Node<TcpStream>) -> io::Result<()> {
    let notices = wallet::backed(node.notices()?, &ledger.registered().copied().collect::<Vec<_>>());
    let each = grouped(seed, ledger);
    for (name, (total, out, until, ours)) in &each {
        let whose = if *ours { ", this wallet's" } else { "" };
        let notice = notices.iter().find(|notice| keys::node_name(&notice.key) == *name);
        let hub = notice
            .filter(|notice| notice.hub != 0)
            .map_or("not heard from".into(), |n| format!("passes payments at {}", n.hub()));
        let (name, total, out) = (release::hex(name), coins(*total), coins(*out));
        println!("{name}: bond {total}, {out} of it in channels, to block {until}{whose}, {hub}");
    }
    if each.is_empty() {
        println!("no relay is registered at block {}", ledger.end.height);
    }
    Ok(())
}

/// Each relay registered, once, by name: its bond with all that came to it and its channels, how much of
/// that is out in channels, the height its term ends, and whether it is this wallet's.
fn grouped(seed: &Seed, ledger: &Ledger) -> std::collections::BTreeMap<[u8; 32], (u64, u64, u64, bool)> {
    let mut each: std::collections::BTreeMap<[u8; 32], (u64, u64, u64, bool)> = std::collections::BTreeMap::new();
    for bond in ledger.registered() {
        let (total, out, until, ours) = each.entry(bond.name).or_default();
        *total += bond.value;
        *out += if bond.channel { bond.value } else { 0 };
        *until = (*until).max(bond.until);
        *ours |= bond_key(seed, &bond.owner).is_some();
    }
    each
}

/// Runs a command that only reads the wallet's view. Returns whether `command` was one.
fn held(command: &str, rest: &[&str], seed: &Seed, ledger: &Ledger) -> io::Result<bool> {
    match (command, rest) {
        ("relay-end", []) if out(seed, ledger) > 0 => {
            let out = coins(out(seed, ledger));
            println!("{out} is still out in channels of the relay: the relay takes each back into the bond at its");
            println!("height, or its receiver closes it; then relay-end takes the whole of it as one note");
        }
        ("relay-end", []) if due(seed, ledger).is_empty() => {
            println!(
                "no bond of this wallet's has its term out, nor relay pay its quarter, at block {}",
                ledger.end.height
            );
        }
        ("balance", []) => balance(ledger),
        ("received", []) => received(ledger),
        ("sent", []) => paid(ledger),
        ("disclose", [place]) => {
            let place = number(place)?;
            let note = ledger.notes.iter().find(|(coin, _)| coin.position == place);
            let shown = note.and_then(|(coin, _)| Disclosure::of(seed, coin));
            println!("{}", *shown.ok_or_else(|| Error::other("no plain note at that place"))?.text());
        }
        // The places as `received` shows them, the last left out; change was not received (audit #22).
        ("report", [from, to]) => {
            let received = ledger.notes.iter().map(|(coin, _)| coin).filter(|coin| !ledger.change(coin));
            print!("{}", *wallet::report(seed, received, &(number(from)?..number(to)?)));
        }
        _ => return Ok(false),
    }
    Ok(true)
}

/// The notes the wallet holds, rewards named by the block that found them, and the rewards not yet spendable.
fn received(ledger: &Ledger) {
    // A reward is shown from the block that found it, and says when it can be spent until it can.
    for (value, matures_at) in ledger.ripening() {
        let found = matures_at.saturating_sub(money::MATURITY);
        println!("Mining reward, block {found}: {} NLZ, found, spendable at block {}", coins(value), matures_at + 1);
    }
    for (coin, _) in &ledger.notes {
        if wallet::mined(coin) {
            println!("Mining reward, block {}: {} NLZ", coin.height, coins(coin.note.value));
            continue;
        }
        let whose = if ledger.own(coin) { "locked, the other wallet's" } else { "locked to another, this one's" };
        let saved =
            coin.note.lock.as_ref().map_or_default(|lock| format!(", {whose} to take from block {}", lock.height));
        // Change is marked, so a list of what came in can leave it out, as `report` does.
        let change = if ledger.change(coin) { ", change" } else { "" };
        println!(
            "place {}: {} at address {}{saved}{change}; memo: {}",
            coin.position,
            coins(coin.note.value),
            coin.address,
            written(&coin.note.memo)
        );
    }
}

/// What the wallet paid, a public payment by its address.
fn paid(ledger: &Ledger) {
    for paid in &ledger.paid {
        let state = match paid.mined {
            Some(height) => format!("mined in block {height}"),
            None if ledger.waits(paid) => "not yet mined".into(),
            None => "not mined, and can be no longer".into(),
        };
        // A public payment keeps its address in the owner tag's place, the rest of it zero.
        let t_addr = paid.owner[keys::T_ADDR..].iter().all(|byte| *byte == 0).then(|| &paid.owner[..keys::T_ADDR]);
        let to = match t_addr.and_then(|t_addr| TAddr::try_from(t_addr).ok()) {
            Some(t_addr) => format!("{} (public)", wallet::t_text(&t_addr)),
            None => tag(&paid.owner),
        };
        println!(
            "at block {}: {} and a fee of {} to {to}, {state}; memo: {}",
            paid.at,
            coins(paid.amount),
            coins(paid.fee),
            written(&paid.memo)
        );
    }
}

/// Runs a command that makes a transaction: proves it, sends it to the node and writes it in the store's list.
/// Returns its ID.
/// The channel's secret, if a claim on the chain has shown it.
fn channel_shown(node: &str, lock: &str, file: &str) -> io::Result<()> {
    let lock = lock_in('k', lock)?;
    let (ledger, ..) = follow(None, Ledger::new(Viewer::new(&[0; 32], 0)), false, node, randomx::work())?;
    match ledger.shown.iter().find(|secret| channel::public::lock(secret) == lock) {
        Some(secret) => {
            std::fs::write(file, wallet::lock_text('s', secret))?;
            println!("the chain shows the secret: it is in the file");
        }
        None => println!("the chain does not show the secret at block {}", ledger.end.height),
    }
    Ok(())
}

/// A list's payees, one proof for all of them: a line for each, written as the command's own words are.
fn payees(list: &str) -> io::Result<Vec<(keys::Address, u64, [u8; note::MEMO])>> {
    let mut to = vec![];
    for line in std::fs::read_to_string(list)?.lines().filter(|line| !line.trim().is_empty()) {
        let mut words = line.trim().splitn(3, char::is_whitespace);
        let (Some(file), Some(amount)) = (words.next(), words.next()) else { return usage() };
        to.push(payee(file, amount, words.next().unwrap_or_default().trim())?);
    }
    Ok(to)
}

/// What `balance` prints: the notes by kind, what waits, what is held and what is public.
fn balance(ledger: &Ledger) {
    let sum = |notes: &mut dyn Iterator<Item = &wallet::Coin>| notes.map(|(coin, _)| coin.note.value).sum();
    // A note in a pool older than the one before is not received until it moves (spec: "The pool schedule").
    let current = |coin: &wallet::Owned| coin.pool + 1 >= ledger.newest();
    let aged = || ledger.notes.iter().filter(|(coin, _)| !current(coin) && ledger.own(coin));
    let own = || ledger.notes.iter().filter(|(coin, _)| current(coin) && ledger.own(coin) && !ledger.swapped(coin));
    let swapped = sum(&mut ledger.notes.iter().filter(|(coin, _)| ledger.swapped(coin)));
    let saved = || own().filter(|(coin, _)| coin.note.lock.is_some());
    let (all, kept, backed): (u64, u64, u64) =
        (sum(&mut own()), sum(&mut saved()), sum(&mut ledger.notes.iter().filter(|(coin, _)| !ledger.own(coin))));
    let sent = |coin: &wallet::Owned| !ledger.unsent(&coin.nullifier);
    let (notes, waiting) = (own().count(), own().filter(|(coin, _)| sent(coin)).count());
    println!("Balance   {} NLZ private, in {notes} notes", coins(all));
    // A reward is not in the balance until it matures, so a miner sees it here from the block that found it.
    for (value, matures_at) in ledger.ripening() {
        let found = matures_at.saturating_sub(money::MATURITY);
        println!("Mining    {} NLZ from block {found}, spendable at block {}", coins(value), matures_at + 1);
    }
    // A row of nothing is left out: a new wallet sees its balance and no list of features at 0.
    let shown = |value: u64, line: String| {
        if value > 0 {
            println!("{line}");
        }
    };
    shown(waiting as u64, format!("Pending   {waiting} notes in payments not yet mined"));
    let moving = sum(&mut aged());
    shown(
        moving,
        format!(
            "Moving    {} NLZ in {} notes of an old pool, moved to the newest one at a time over the coming hours",
            coins(moving),
            aged().count()
        ),
    );
    shown(kept, format!("Saved     {} NLZ of the balance", coins(kept)));
    for (coin, _) in saved().filter(|(coin, _)| wallet::stale(coin, ledger.end.height)) {
        println!("  the saved note at place {} is due: renew it, or its backup wallet can take it", coin.position);
    }
    shown(swapped, format!("Swapped   {} NLZ locked to this wallet in swaps, taken with the secret", coins(swapped)));
    shown(backed, format!("Backed    {} NLZ locked to other wallets that come back to this one", coins(backed)));
    let held = ledger.held.iter().map(|coin| coin.value).sum::<u64>();
    shown(held, format!("Earned    {} NLZ as a relay, each pay held a quarter", coins(held)));
    println!(
        "Public    {} NLZ in the open, at public addresses",
        coins(wallet::total(&ledger.public).unwrap_or(u64::MAX))
    );
    println!("Height    {}", ledger.end.height);
}

/// The notes a payment spends and its fee: the one note given, the wallet's free notes that hold `amount` and the
/// fee for `pays` payments, or none when public coins pay.
fn chosen<'a>(
    ledger: &'a Ledger,
    spent: Option<&wallet::Spent<'a>>,
    public: &[wallet::Public],
    pays: usize,
    asked: (&str, &[&str]),
    amount: u64,
) -> io::Result<(Vec<wallet::Spent<'a>>, u64)> {
    if asked == ("move", &["rewards"][..]) {
        return renoting(ledger);
    }
    let (scale, too_little) = (ledger.scale(), || Error::other("too little"));
    let chose = match spent {
        Some(coin) => (vec![*coin], wallet::fee_at(1, pays, scale).ok_or_else(too_little)?),
        None if public.is_empty() => {
            // A payment spends the two newest pools' notes, one pool a transaction, and never moves one first: a note
            // moved just before it would be tied to it.
            wallet::choose(ledger.free(), pays, amount, scale).ok_or_else(|| waiting(ledger))?
        }
        // A shielding's coins are the chain's to see: its note is written in common values, a note a digit.
        None if let ("shield", [_, part]) = asked
            && *part != "all" =>
        {
            (vec![], wallet::shield_fee(units(part)?, scale).ok_or_else(too_little)?)
        }
        None => (vec![], wallet::spread(0, amount, scale).ok_or_else(too_little)?),
    };
    Ok(chose)
}

/// The rewards a re-noting spends and its fee: every one due, paid to the wallet itself as change in common values.
fn renoting(ledger: &Ledger) -> io::Result<(Vec<wallet::Spent<'_>>, u64)> {
    let coins: Vec<wallet::Spent<'_>> = ledger.renotable().into_iter().map(|(coin, path)| (coin, *path)).collect();
    let sum: u64 = coins.iter().map(|(coin, _)| coin.note.value).sum();
    let fee = wallet::spread(coins.len(), sum, ledger.scale()).filter(|fee| *fee < sum);
    Ok((coins, fee.ok_or_else(|| Error::other("no reward is due to re-note"))?))
}

/// Why the transparent coins do not cover a payment: too little, or the coins a payment sent spends, and its change,
/// wait for it to be mined.
fn short(ledger: &Ledger) -> Error {
    let held = |mark: &Digest| ledger.public.iter().any(|coin| coin.mark() == *mark);
    match ledger.sent.iter().filter(|sent| sent.spends.iter().any(held)).map(|sent| sent.at).max() {
        Some(at) => Error::other(format!(
            "too little until your last public payment, sent at block {at}, is mined: its change can be spent from \
             the block after"
        )),
        None => Error::other("too little"),
    }
}

/// Why a payment the two newest pools' notes do not cover is not made: too little, or what waits to move.
fn waiting(ledger: &Ledger) -> Error {
    let older = ledger.movable().filter(|(coin, _)| coin.pool + 1 < ledger.newest());
    let older: u64 = older.map(|(coin, _)| coin.note.value).sum();
    // The balance counts a payment's notes until it is mined, and its change is spendable only then.
    let note = |mark: &Digest| ledger.notes.iter().any(|(coin, _)| coin.nullifier == *mark);
    let sent = ledger.sent.iter().filter(|sent| sent.spends.iter().any(note)).map(|sent| sent.at).max();
    if let Some(at) = sent.filter(|_| older == 0) {
        return Error::other(format!(
            "too little until your last payment, sent at block {at}, is mined: its change can be spent from the \
             block after"
        ));
    }
    if older == 0 {
        return Error::other("too little");
    }
    Error::other(format!(
        "too little until older notes move: {} NLZ waits to move from a pool older than the one before, one note \
         at a time. `wallet move <store> <node> now` moves it at once, which shows the moved notes and this \
         payment are one wallet's",
        coins(older)
    ))
}

/// Moves the first note due (`Ledger::due`), or re-notes the rewards due where they press (`Ledger::pressing`) or no
/// note is due to move: one transaction a run, so a wallet's moves never go out together (#141); with
/// `now`, every note of the pool before, the largest first, each in a transaction of its own, following the chain
/// again after each. Returns the chain as it then stands.
fn moved(
    seed: &Seed,
    reader: &Reader,
    store: &Path,
    node: &str,
    followed: Followed,
    now: bool,
) -> io::Result<Followed> {
    let older = |ledger: &Ledger| ledger.movable().count();
    let mut followed = followed;
    // Rewards that would miss their pool go before a move, which can wait (`Ledger::pressing`).
    let runs =
        if now { older(&followed.0) } else { usize::from(!followed.0.pressing() && !followed.0.due().is_empty()) };
    for _ in 0..runs {
        send("move", if now { &["largest"] } else { &[] }, seed, reader, store, followed)?;
        followed = chain(reader, store, node, &[])?;
    }
    // A run that moved nothing re-notes the rewards due (audit #147): a payment to the wallet itself, in common values.
    if runs == 0 && !followed.0.renotable().is_empty() {
        send("move", &["rewards"], seed, reader, store, followed)?;
        followed = chain(reader, store, node, &[])?;
    }
    Ok(followed)
}

/// The note a move spends: one alone, the first due, so a wallet's moves do not go together (`Ledger::due`); or
/// for `move now`, the largest in the pool before the newest.
fn moving(ledger: &Ledger, largest: bool) -> io::Result<wallet::Spent<'_>> {
    // Every pool before the newest, however old: `free` holds the two newest alone, so a note two pools old was out
    // of every command's reach.
    let older = ledger.movable();
    let found = if largest { older.max_by_key(|(coin, _)| coin.note.value) } else { ledger.due().first().copied() };
    found.map(|(coin, path)| (coin, *path)).ok_or_else(|| Error::other("no note is left to move"))
}

fn send(
    command: &str,
    rest: &[&str],
    seed: &Seed,
    reader: &Reader,
    store: &Path,
    followed: Followed,
) -> io::Result<Digest> {
    let (ledger, mut node, saved) = followed;
    let (mut to, mut t_to, mut public, mut memo) = (vec![], vec![], &[][..], [0; note::MEMO]);
    let (own, height) = (keys::address(seed, 0).owner, ledger.end.height);
    let (mut backup, mut spent, mut relay, mut swap, mut channel_key) = (None, None, None, None, None);
    let ends = if command == "relay-end" { due(seed, &ledger) } else { vec![] };
    let (one, change) = if command == "shield" { shielding(seed, &ledger, rest)? } else { (vec![], None) };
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
        ("swap-lock" | "swap-claim" | "swap-refund" | "take", _) => {
            (to, spent, swap) = swap::made(command, rest, &ledger)?;
            to.first().map_or((0, own), |(address, amount, _)| (*amount, address.owner))
        }
        ("move", [] | ["largest" | "rewards"]) => {
            spent = (rest != ["rewards"]).then(|| moving(&ledger, !rest.is_empty())).transpose()?;
            (0, own)
        }
        ("renew", [file, place]) => {
            let (coin, path) = locked(&ledger, place)?;
            if !ledger.own(coin) {
                return Err(Error::other("another wallet saved that note: take it"));
            }
            (backup, spent) = (Some(address(file)?), Some((coin, path)));
            (0, own)
        }
        ("pay", [list]) => {
            to = payees(list)?;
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
        ("pay-public", [file, amount]) => return public_pay(seed, reader, store, (ledger, node, saved), file, amount),
        ("unshield", [file, amount]) => {
            t_to.push(TOutput { value: units(amount)?, t_addr: t_address(file)? });
            (t_to[0].value, listed(&t_to[0].t_addr))
        }
        ("channel-open", [file, amount, blocks, _]) => {
            let payer = channel_key.insert(paying(seed, &ledger)?);
            let t_addr = keys::t_shared(payer, &t_address(file)?, height.saturating_add(number(blocks)?));
            t_to.push(TOutput { value: units(amount)?, t_addr });
            (t_to[0].value, listed(&t_addr))
        }
        ("shield" | "relay-end", rest) if rest.len() <= 2 * usize::from(command == "shield") => {
            public = if command == "shield" { &one } else { &ends };
            t_to.extend(change);
            let back = t_to.iter().map(|out| out.value).sum();
            (wallet::total(public).and_then(|total| total.checked_sub(back)).ok_or(ErrorKind::InvalidData)?, own)
        }
        _ => return usage(),
    };
    let t_in = wallet::total(public).ok_or(ErrorKind::InvalidData)?;
    // A saving is two notes: the saved one and the pointer to it. A swap's lock has a pointer too.
    let pointers = usize::from(backup.is_some()) + usize::from(matches!(swap, Some(wallet::Swap::Lock { .. })));
    let pays = to.len() + usize::from(backup.is_some()) + pointers;
    let (coins, fee) = chosen(&ledger, spent.as_ref(), public, pays, (command, rest), amount)?;
    if DRY.get().is_some() {
        println!("{}", wallet::coins(fee));
        return Ok([0; 64]);
    }
    // A saved note is taken or saved again whole, less the fee.
    let left = spent.map(|(coin, _)| coin.note.value.checked_sub(fee).ok_or_else(|| Error::other("too little")));
    let amount = left.transpose()?.unwrap_or(amount);
    let save = backup.as_ref().map(|backup| (backup, amount));
    let pay = Payment { coins: &coins, public, to: &to, t_to, fee, swap, save };
    let anchor = ledger.anchor_of(coins.first().map_or(ledger.newest(), |(coin, _)| coin.pool));
    let (mut tx, mut witness) = wallet::spend(seed, pay, anchor, height, *random()?)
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
    say(&format!("paying {} and a fee of {}; proving", wallet::coins(amount), wallet::coins(fee)));
    let paid = Paid { public: !public.is_empty(), ..Paid::sent(tx.nullifiers[0], owner, (amount, fee, height), memo) };
    let paid = listing(paid, &to);
    let lot = random()?;
    let tx = proven(&mut node, &lot, tx, t_in, &witness)?;
    let t_addrs = ledger.t_addrs.iter().copied().chain(channel_key).collect();
    handed(reader, store, (saved, t_addrs, ledger.bond_addrs), (&mut node, tx, *lot), height, paid)
}

/// `tx` with its proof. The relays `lot` draws are drawn before it, and again as they were to send it, so a payment no
/// relays can take is refused before the wait and not at its end.
fn proven(
    node: &mut Node<TcpStream>,
    lot: &[u8; 32],
    tx: tx::Tx,
    t_in: u64,
    witness: &spend::Witness,
) -> io::Result<tx::Tx> {
    if !node.direct {
        node.drawn(lot)?;
    }
    let tx = wallet::prove(tx, t_in, witness);
    say("proven; stamping and sending");
    serve::step("sending");
    Ok(tx)
}

/// Keeps `tx`, made at `height` with the payments `paid`, and sends it: its ID. Kept first, so one
/// lost on its way, or cut off as it left, is sent again and its notes pay for no other. Whatever the answer once it has
/// left, they wait: a retry with other notes could pay twice (audit #163). Only a path not drawn means nothing left,
/// and then it is as if it had not been made. The store is `saved` as it was read, and watches the addresses given.
/// `lot` draws the relays it goes by.
fn handed(
    reader: &Reader,
    store: &Path,
    (saved, t_addrs, bond_addrs): (Option<Zeroizing<Vec<u8>>>, Vec<TAddr>, Vec<TAddr>),
    (node, tx, lot): (&mut Node<TcpStream>, tx::Tx, [u8; 32]),
    height: u64,
    paid: Vec<Paid>,
) -> io::Result<Digest> {
    let (id, sending) = (tx.id(), wallet::Sent::of(&tx, height));
    let key = sending.key;
    let viewer = || reader.viewer.clone();
    let kept = saved.and_then(|saved| Ledger::decode(viewer(), &saved));
    // The store is of an earlier block, or of none yet.
    let mut kept = kept.unwrap_or_else(|| Ledger::new(viewer()));
    (kept.t_addrs, kept.bond_addrs) = (t_addrs, bond_addrs);
    kept.sent.push(sending);
    kept.paid.extend(paid);
    let before = unmined(&reader.key, store);
    keep(&reader.key, store, &[&before[..], &[tx.encode()]].concat())?;
    save(&reader.key, store, &kept.encode())?;
    match node.send(tx, lot) {
        Ok(()) => sent(node),
        Err(e) => {
            if e.to_string().starts_with("relays:") {
                kept.sent.retain(|sent| sent.key != key);
                kept.paid.retain(|paid| paid.nullifier != key);
                save(&reader.key, store, &kept.encode())?;
                keep(&reader.key, store, &before)?;
            }
            return Err(e);
        }
    }
    Ok(id)
}

/// The transactions the wallet sent and has not seen mined, as it keeps them sealed beside the store.
fn unmined(key: &Digest, store: &Path) -> Vec<Vec<u8>> {
    let kept = std::fs::read(store.with_extension("sent")).ok().and_then(|sealed| wallet::stored(key, &sealed));
    let (mut rest, mut txs) = (kept.as_deref().map_or(&[][..], |kept| &kept[..]), vec![]);
    while let Some((len, after)) = rest.split_first_chunk::<4>() {
        let Some((tx, after)) = after.split_at_checked(u32::from_le_bytes(*len) as usize) else { break };
        txs.push(tx.to_vec());
        rest = after;
    }
    txs
}

/// Keeps `txs` as the transactions sent and not seen mined, or no file when there are none.
fn keep(key: &Digest, store: &Path, txs: &[Vec<u8>]) -> io::Result<()> {
    let file = store.with_extension("sent");
    if txs.is_empty() {
        return std::fs::remove_file(file).or(Ok(()));
    }
    let sized = |tx: &Vec<u8>| [&u32::try_from(tx.len()).unwrap_or(0).to_le_bytes()[..], tx].concat();
    let sealed = wallet::store(key, &txs.iter().flat_map(sized).collect::<Vec<u8>>(), *random()?);
    replace(store, &file, &sealed)
}

/// The payments this run sent again, each by its key with the height it was sent again at.
static RESENT: std::sync::Mutex<Vec<(Digest, u64)>> = std::sync::Mutex::new(vec![]);

/// Sends again by `node` each payment kept that `ledger` shows waiting `AGAIN` blocks after it was sent, then at
/// waits that grow by half of its age, and keeps no longer those that are mined or can be no longer. One not sent
/// again is told and stops nothing: it waits as before.
fn again(key: &Digest, store: &Path, ledger: &Ledger, node: &mut Node<TcpStream>) -> io::Result<()> {
    let kept = unmined(key, store);
    let mut waiting = vec![];
    for bytes in &kept {
        let Some(tx) = tx::Tx::decode(bytes) else { continue };
        let key = tx.nullifiers.first().copied().unwrap_or_else(|| tx.id());
        let Some(at) = ledger.sent.iter().find(|sent| sent.key == key).map(|sent| sent.at) else { continue };
        waiting.push(bytes.clone());
        // A payment asked for goes before one sent again, which the next following sends.
        if NEXT.load(std::sync::atomic::Ordering::Relaxed) {
            continue;
        }
        let height = ledger.end.height;
        let mut resent = RESENT.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let last = resent.iter().rev().find(|(of, _)| *of == key).map_or(at, |(_, last)| *last);
        if last + AGAIN.max(last.saturating_sub(at) / 2) <= height {
            resent.retain(|(of, _)| *of != key);
            resent.push((key, height));
            drop(resent);
            say(&format!("a payment sent at block {at} is not mined: sending it again"));
            if let Err(e) = node.send(tx, *random()?) {
                say(&format!("not sent again: {e}"));
            }
        }
    }
    if waiting.len() == kept.len() { Ok(()) } else { keep(key, store, &waiting) }
}

/// The public address a channel the wallet opens pays from: its own key (`CHANNELS`), the first the store does not
/// watch yet, so a wallet's channels are not one address's on the chain.
fn paying(seed: &Seed, ledger: &Ledger) -> io::Result<TAddr> {
    let fresh = CHANNELS.map(|index| keys::t_address(&keys::transparent(seed, index)));
    fresh
        .into_iter()
        .find(|t_addr| !ledger.t_addrs.contains(t_addr))
        .ok_or_else(|| Error::other("the wallet's channel keys are used up"))
}

/// Writes in `file` the channel that `tx` opens: its output to the address one of the wallet's channel keys
/// (`CHANNELS`) and `receiver` share until `height`.
fn opened(seed: &Seed, tx: &tx::Tx, receiver: TAddr, height: u64, file: &str) -> io::Result<()> {
    let shares = |keys: &keys::Spend| {
        tx.t_outputs.iter().any(|out| out.t_addr == keys::t_shared(&keys::t_address(keys), &receiver, height))
    };
    let keys = CHANNELS.map(|index| keys::transparent(seed, index)).find(shares).ok_or(ErrorKind::Other)?;
    let (key, other) = (*keys.ml_dsa.verification_key.as_ref(), keys::t_other(&keys));
    let t_addr = keys::t_shared(&keys::t_addr(&key, &other), &receiver, height);
    let out = (0u32..).zip(&tx.t_outputs).find(|(_, out)| out.t_addr == t_addr);
    let (index, value) = out.map(|(index, out)| (index, out.value)).ok_or(ErrorKind::Other)?;
    let home = keys::t_addr(&key, &other);
    let channel = Channel { tx: tx.id(), index, value, key, other, receiver, height, home };
    std::fs::write(file, wallet::channel_text(&channel))
}

/// A transparent address as the list of payments sent names it, where a note's owner tag goes: its bytes, then
/// zeros.
fn listed(t_addr: &TAddr) -> Digest {
    std::array::from_fn(|i| t_addr.get(i).copied().unwrap_or(0))
}

/// The transparent address `given`, or whose text is in the file `given` names.
fn t_address(given: &str) -> io::Result<TAddr> {
    let text = if wallet::t_parse(given).is_some() { given.into() } else { std::fs::read_to_string(given)? };
    Ok(wallet::t_parse(text.trim()).ok_or(ErrorKind::InvalidInput)?)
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
fn channel_claim(given: &[&str]) -> io::Result<()> {
    let &[node, channel, payment, secret, store] = given else { return usage() };
    let (seed, channel, secret) = (seed()?, channel_in(channel)?, lock_in('s', secret)?);
    let (total, holds, _) = payment_in(payment)?;
    let Some(which) = holds.iter().position(|held| held.lock == channel::public::lock(&secret)) else {
        return Err(Error::other("the secret is not this payment's"));
    };
    let at = channel.place(total, &holds, which).ok_or(ErrorKind::InvalidInput)?;
    let tx = channel.claim(at, &holds[which], secret, &own(&seed, &channel.receiver)?, *random()?);
    let tx = tx.ok_or(ErrorKind::InvalidInput)?;
    let (id, value) = (tx.id(), tx.t_out());
    connect(node)?.send(tx, *random()?)?;
    println!("the chain takes the claim once the close is mined, and then shows the secret");
    shielded(&seed, store, node, id, value)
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

/// The secret (`s`) or lock (`k`) of a payment through a relay whose text is in `file`.
fn lock_in(kind: char, file: &str) -> io::Result<[u8; 32]> {
    Ok(wallet::lock_parse(kind, std::fs::read_to_string(file)?.trim()).ok_or(ErrorKind::InvalidInput)?)
}

/// The keys of the watched transparent address `t_addr`, which is slow.
fn own(seed: &Seed, t_addr: &TAddr) -> io::Result<keys::Spend> {
    let indices = (0..ADDRESSES + FRESH).chain(wallet::BONDS).chain(CHANNELS);
    let keys = indices.map(|index| keys::transparent(seed, index)).find(|keys| keys::t_address(keys) == *t_addr);
    keys.ok_or_else(|| Error::other("the channel is not this wallet's"))
}

/// The public coins of one transparent address, `index` or else the oldest coin's: a shielding that moved every
/// address's coins at once showed them all to be one wallet's (audit #21).
/// The public coins `shield` moves, all of one address (`rest`'s first, or the oldest coin's), and the change that
/// goes back to that address in the open: with an amount after it, not `all`, the fewest coins, largest first, that
/// make the amount and its fee (`wallet::shield_fee`).
fn shielding(seed: &Seed, ledger: &Ledger, rest: &[&str]) -> io::Result<(Vec<wallet::Public>, Option<TOutput>)> {
    let one = keyed(seed, ledger, one_address(ledger, rest.first())?);
    if one.is_empty() {
        return Err(short(ledger));
    }
    let Some(amount) = rest.get(1).filter(|amount| **amount != "all") else { return Ok((one, None)) };
    let amount = units(amount)?;
    let fee = wallet::shield_fee(amount, ledger.scale()).ok_or(ErrorKind::InvalidData)?;
    largest(ledger, one, amount.checked_add(fee).ok_or(ErrorKind::InvalidInput)?)
}

/// Of `coins`, the largest first until they hold `want`, and what is left over as an output back to the address of
/// the largest. The coins are public, so that address is already seen with them.
fn largest(
    ledger: &Ledger,
    mut coins: Vec<wallet::Public>,
    want: u64,
) -> io::Result<(Vec<wallet::Public>, Option<TOutput>)> {
    coins.sort_by_key(|coin| std::cmp::Reverse(coin.value));
    let (mut taken, mut sum) = (vec![], 0u64);
    for coin in coins {
        if sum >= want {
            break;
        }
        sum = sum.checked_add(coin.value).ok_or(ErrorKind::InvalidData)?;
        taken.push(coin);
    }
    let rest = sum.checked_sub(want).ok_or_else(|| short(ledger))?;
    let t_addr = taken.first().and_then(|coin| ledger.t_addrs.get(usize::try_from(coin.address).ok()?));
    let change =
        Some(rest).filter(|rest| *rest > 0).zip(t_addr).map(|(value, t_addr)| TOutput { value, t_addr: *t_addr });
    Ok((taken, change))
}

/// Pays `amount` to the public address in `file` from the wallet's public coins, in the open, each coin signed under
/// both its keys (`wallet::pay`), and lists it under that ID, which it returns. Bonds are left alone.
fn public_pay(
    seed: &Seed,
    reader: &Reader,
    store: &Path,
    followed: Followed,
    file: &str,
    amount: &str,
) -> io::Result<Digest> {
    let (ledger, mut node, saved) = followed;
    let ledger = &ledger;
    let (to, amount) = (t_address(file)?, units(amount)?);
    let fee = wallet::fee_at(0, 0, ledger.scale()).ok_or(ErrorKind::InvalidData)?;
    let unbonded = ledger.loose().filter(|coin| coin.bond.is_none()).cloned().collect();
    let (coins, change) = largest(ledger, unbonded, amount.checked_add(fee).ok_or(ErrorKind::InvalidInput)?)?;
    let outputs = [TOutput { value: amount, t_addr: to }].into_iter().chain(change).collect();
    let coins = keyed(seed, ledger, coins);
    let tx = wallet::pay(seed, &coins, outputs, fee, ledger.end.height, *random()?)
        .ok_or_else(|| Error::other("the coins do not make this payment"))?;
    say(&format!("paying {} and a fee of {} in the open", wallet::coins(amount), wallet::coins(fee)));
    let (key, at, owner, memo) = (tx.id(), ledger.end.height, listed(&to), [0; note::MEMO]);
    let paid = Paid { open: true, ..Paid::sent(key, owner, (amount, fee, at), memo) };
    let watched = (saved, ledger.t_addrs.clone(), ledger.bond_addrs.clone());
    serve::step("sending");
    handed(reader, store, watched, (&mut node, tx, *random()?), at, vec![paid])
}

/// The coins `public` with each one's key as `wallet::funded` signs with it: a coin at a channel's address, which
/// the store watches at the next free place (`paying`, `remember`), is its key's in `CHANNELS`, not that place's
/// (audit #160). Making the keys is slow, so only such coins are looked up.
fn keyed(seed: &Seed, ledger: &Ledger, public: Vec<wallet::Public>) -> Vec<wallet::Public> {
    let channel = |at: &TAddr| CHANNELS.into_iter().find(|i| keys::t_address(&keys::transparent(seed, *i)) == *at);
    // Only a coin past the wallet's own addresses can be a channel's: each key tried costs about 90 ms, and trying
    // all 256 for every coin made a public payment of two coins take 45 s.
    let found = |coin: &wallet::Public| {
        let at = ledger.t_addrs.get(usize::try_from(coin.address).ok()?).filter(|_| coin.address >= ADDRESSES)?;
        channel(at)
    };
    let key = |coin: wallet::Public| match found(&coin) {
        Some(address) => wallet::Public { address, ..coin },
        None => coin,
    };
    public.into_iter().map(key).collect()
}

fn one_address(ledger: &Ledger, index: Option<&&str>) -> io::Result<Vec<wallet::Public>> {
    let address = match index {
        Some(index) => number(index)?,
        None => ledger.loose().next().map_or(0, |coin| coin.address),
    };
    Ok(ledger.loose().filter(|coin| coin.address == address).cloned().collect())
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
    let text = if text == "-" { MEMO.get().map_or("", String::as_str) } else { text };
    let mut memo = [0; note::MEMO];
    memo.get_mut(..text.len()).ok_or(ErrorKind::InvalidInput)?.copy_from_slice(text.as_bytes());
    Ok((address(file)?, units(amount)?, memo))
}

/// The address `given`, or whose text is in the file `given` names: a payee need not be written to a disk.
fn address(given: &str) -> io::Result<keys::Address> {
    let text = if wallet::parse(given).is_some() { given.into() } else { std::fs::read_to_string(given)? };
    Ok(wallet::parse(text.trim()).ok_or(ErrorKind::InvalidInput)?)
}

/// Says the transaction went, and by which relays if it went by relays.
fn sent(node: &Node<TcpStream>) {
    let by: Vec<String> = node.by.iter().map(|name| release::hex(&name[..8])).collect();
    let by = if by.is_empty() { String::new() } else { format!(" by the relays {}", by.join(", ")) };
    say(&format!("sent{by}; the balance shows it once it is mined"));
}

/// A line for the one running the command: on standard output, or under `wallet serve`, whose standard output
/// is its answers, on standard error.
fn say(line: &str) {
    if SERVING.get().is_some() {
        eprintln!("{line}");
    } else {
        println!("{line}");
    }
}

/// With the wallet's `store`, waits for the transaction `id` that pays this wallet `value` in the open to be mined,
/// then shields it, so a channel's close or refund ends in a note at the private address 0 (the owner's wish,
/// 2026-12-12). Without, or if it is not mined within `LOOKS` looks, it says to shield it.
fn shielded(seed: &Seed, store: &str, node: &str, id: Digest, value: u64) -> io::Result<()> {
    if store == "--public" {
        println!("sent; {} is this wallet's in the open once it is mined", coins(value));
        return Ok(());
    }
    let store = Path::new(store);
    println!("sent; waiting for it to be mined, to shield it");
    let reader = Reader::new(seed, store);
    for _ in 0..LOOKS {
        let followed = chain(&reader, store, node, &[])?;
        if let Some(coin) = followed.0.public.iter().find(|coin| coin.tx == id) {
            let address = coin.address.to_string();
            return send("shield", &[&address], seed, &reader, store, followed).map(drop);
        }
        std::thread::sleep(Duration::from_secs(10));
    }
    println!("not mined yet: shield it once it is");
    Ok(())
}

/// How many times `shielded` looks for its transaction, ten seconds apart.
const LOOKS: u32 = 90;

/// The saved note at `place`, if no payment waiting to be mined spends it.
fn locked<'a>(ledger: &'a Ledger, place: &str) -> io::Result<(&'a wallet::Owned, [Digest; tree::DEPTH])> {
    let place: u64 = number(place)?;
    let found = ledger.free().find(|(coin, _)| coin.position == place && coin.note.lock.is_some());
    found.map(|(coin, path)| (coin, *path)).ok_or_else(|| Error::other("no locked note at that place"))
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
    // The bond is all a relay puts up: its channels come out of it (`wallet relay-want`). The chain sets the least
    // each period (`state::State::bond`); a period's end may raise it before the bond is mined.
    if value < ledger.bond {
        return Err(Error::other(format!("a bond is {} at least this period", coins(ledger.bond))));
    }
    let taken = |owner: &TAddr| ledger.relays.iter().any(|bond| bond.owner == *owner);
    let owner = wallet::BONDS.map(|index| keys::t_address(&keys::transparent(seed, index))).find(|owner| !taken(owner));
    let owner =
        owner.ok_or_else(|| Error::other(format!("{} bonds are out: take one back first", wallet::BONDS.len())))?;
    let until = ledger.end.height.saturating_add(blocks).saturating_add(PENDING);
    let t_addr = keys::t_shared(&owner, &keys::relay_receiver(&name), until);
    println!("the bond comes back from block {until}, to an address of its own; relay-end puts it in a note");
    Ok((TOutput { value, t_addr }, tx::Relay { bond: 0, name, owner, until, receiver: None }))
}

/// The index of the wallet's transparent address `owner`, if a bond can come back to it: one of `wallet::BONDS`, or
/// address 0, where bonds came back before.
fn bond_key(seed: &Seed, owner: &TAddr) -> Option<u32> {
    std::iter::once(0).chain(wallet::BONDS).find(|index| keys::t_address(&keys::transparent(seed, *index)) == *owner)
}

/// The wallet's bonds whose term is out, with what came to them (what the relay's channels brought back), and its
/// relay pay whose quarter is out, as public coins that `relay-end` shields: they come back into a note at address
/// 0 and never lie at a public address.
fn due(seed: &Seed, ledger: &Ledger) -> Vec<wallet::Public> {
    let height = ledger.end.height;
    let released = ledger.held.iter().filter(|coin| coin.bond.is_some_and(|(release, _)| release <= height));
    let due = ledger.relays.iter().filter(|bond| bond.until <= height && !bond.channel);
    let coin = |bond: &wallet::Bond| {
        let address = bond_key(seed, &bond.owner)?;
        let (tx, index, value) = (bond.at.0, bond.at.1, bond.value);
        Some(wallet::Public { tx, index, address, value, bond: Some((bond.until, bond.name)) })
    };
    let unsent = |coin: &wallet::Public| ledger.unsent(&coin.mark());
    due.filter_map(coin).chain(released.cloned()).filter(unsent).collect()
}

/// What is still out in channels the relay opened out of this wallet's bonds whose term is out: `relay-end` waits
/// for it to come back to the bond, so the bond's address is not left holding coins after the bond is gone.
fn out(seed: &Seed, ledger: &Ledger) -> u64 {
    let height = ledger.end.height;
    let open = ledger.relays.iter().filter(|bond| bond.channel && bond.until <= height);
    open.filter(|bond| bond_key(seed, &bond.owner).is_some()).map(|bond| bond.value).sum()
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

/// The transparent keys of address `index` of the wallet whose words are on standard input.
fn transparent(index: &str) -> io::Result<keys::Spend> {
    Ok(keys::transparent(&*seed()?, number(index)?))
}

/// All of standard input.
fn given() -> io::Result<Zeroizing<String>> {
    let mut text = Zeroizing::new(String::new());
    io::stdin().read_to_string(&mut text)?;
    Ok(text)
}

/// The command's words, with the flags before it taken: `--tor <proxy>`, every link to a node by that SOCKS5
/// proxy, Tor's; `--direct`, a transaction to the node as it is, not by relays. And whether
/// `pay`'s memo is `-`, to be read after the words.
fn flags(mut args: Vec<String>) -> Vec<String> {
    if args.first().is_some_and(|flag| flag == "--tor") && args.len() > 1 {
        let _ = TOR.set(args.drain(..2).nth(1).unwrap_or_default());
    }
    if args.first().is_some_and(|flag| flag == "--direct") {
        let _ = DIRECT.set(args.remove(0));
    }
    // `pay <store> <node> <file> <amount> -`, or the same priced: `fee <store> <node> pay <file> <amount> -`.
    let pay = if args.first().is_some_and(|command| command == "fee") { 3 } else { 0 };
    if args.get(pay).is_some_and(|command| command == "pay") && args.get(pay + 5).is_some_and(|memo| memo == "-") {
        let _ = ASKED.set(());
    }
    args
}

/// The seed on standard input: its 24 words, or a passphrase on the first line and after it the seed sealed
/// under it (`wallet lock`).
fn seed() -> io::Result<Zeroizing<Seed>> {
    let mut given = given()?;
    // `pay <file> <amount> -`: the memo is the last line, after the words, so it is not in the list of running
    // programs either.
    if ASKED.get().is_some() {
        let (rest, memo) = given.trim_end().rsplit_once('\n').ok_or(ErrorKind::InvalidInput)?;
        let _ = MEMO.set(memo.trim_end_matches('\r').to_string());
        given = Zeroizing::new(rest.to_string());
    }
    let seed = match given.split_once('\n').filter(|(_, sealed)| !sealed.trim().is_empty()) {
        Some((passphrase, sealed)) => wallet::unlock(sealed.trim(), passphrase.trim()),
        None => wallet::seed(&given),
    };
    Ok(seed.ok_or(ErrorKind::InvalidInput)?)
}

/// The view in `store`, sealed.
fn save(key: &Digest, store: &Path, view: &[u8]) -> io::Result<()> {
    replace(store, store, &wallet::store(key, view, *random()?))
}

/// Puts `sealed` in `file`, the store or one beside it, by way of a second file so that a crash leaves the old one
/// whole, and on the disk before this returns: a payment is sent only once it is kept.
fn replace(store: &Path, file: &Path, sealed: &[u8]) -> io::Result<()> {
    let new = store.with_extension("new");
    let mut written = std::fs::File::create(&new)?;
    io::Write::write_all(&mut written, sealed)?;
    written.sync_all()?;
    drop(written);
    std::fs::rename(new, file)?;
    // Here the new name is on the disk only once its folder is. One that cannot be synced is no error: the file is in
    // its place, and a payment told as not sent would be sent from it later.
    #[cfg(unix)]
    {
        let dir = file.parent().filter(|dir| !dir.as_os_str().is_empty()).unwrap_or(Path::new("."));
        let _ = std::fs::File::open(dir).and_then(|dir| dir.sync_all());
    }
    Ok(())
}

/// The chain with the most work among those of the nodes at `nodes` as this wallet sees it, from the view in
/// `store` on; the link to the node that gave it; and the view now in the store, which is brought up to a little
/// before that chain's end. A node that does not answer, or whose chain breaks a rule, is passed over.
/// The transparent addresses watched are at least the first of `t_addrs`, all of them if the program gave more out.
fn chain(reader: &Reader, store: &Path, nodes: &str, t_addrs_out: &[TAddr]) -> io::Result<Followed> {
    let mut saved = std::fs::read(store).ok().and_then(|sealed| wallet::stored(&reader.key, &sealed));
    let (work, mut most, mut behind) = (randomx::work(), None::<(Ledger, Node<TcpStream>)>, false);
    for at in nodes.split(',') {
        if halted() {
            return Err(Error::new(ErrorKind::Interrupted, "the wallet locked"));
        }
        let kept = saved.as_ref().and_then(|saved| Ledger::decode(reader.viewer.clone(), saved));
        let stored = kept.is_some();
        let mut ledger = kept.unwrap_or_else(|| Ledger::born(reader.viewer.clone(), wallet::birthday(store)));
        if ledger.t_addrs.is_empty() {
            let (t, bonds) = reader.t_addrs.split_at_checked(ADDRESSES as usize).ok_or(ErrorKind::InvalidData)?;
            (ledger.t_addrs, ledger.bond_addrs) = (t.to_vec(), bonds.to_vec());
        }
        // A store that lost its bonds' addresses when its chain was read again passed over what came to them since.
        if ledger.bond_addrs.is_empty() {
            ledger.bond_addrs = reader.t_addrs.get(ADDRESSES as usize..).ok_or(ErrorKind::InvalidData)?.to_vec();
            ledger = ledger.again(wallet::birthday(store));
        }
        if let Some(more) = t_addrs_out.get(ledger.t_addrs.len()..) {
            ledger.t_addrs.extend_from_slice(more);
        }
        let best = most.as_ref().map_or(0, |(most, _)| most.end.total);
        match follow(Some((&reader.key, store, best)), ledger, stored, at, &work) {
            Ok((ledger, node, settled)) if most.as_ref().is_none_or(|(most, _)| ledger.end.total > most.end.total) => {
                if let Some(settled) = settled {
                    save(&reader.key, store, &settled)?;
                    saved = Some(settled);
                }
                most = Some((ledger, node));
            }
            Ok((ledger, ..)) if most.as_ref().is_some_and(|(most, _)| ledger.end.id != most.end.id) => {
                eprintln!("{at} has a chain with less work");
            }
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::Interrupted => return Err(e),
            Err(e) => {
                behind |= e.kind() == ErrorKind::WouldBlock;
                eprintln!("{at}: {e}");
            }
        }
    }
    // Every node behind the store is waited for: the store stays as it is, and the next reading asks again.
    let failed = if behind {
        Error::new(ErrorKind::WouldBlock, "every node is behind this wallet")
    } else {
        Error::other("no node gave a chain")
    };
    let (ledger, node) = most.ok_or(failed)?;
    Ok((ledger, node, saved))
}

/// `ledger` brought up to the chain of the node at `at`, and what of it is settled enough to save. `stored` says
/// the ledger came from the store: then a chain that left it is read again from the first block. The chain is
/// read through three relays when the wallet knows of them from its last run, kept beside its `store`, and the
/// node is not on this machine. With a store the reading is saved as it goes (`Node::part`), but no part with no
/// more work than the view it began from or than the store's third part, the work of a chain another node gave.
fn follow(
    store: Option<(&Digest, &Path, u128)>,
    mut ledger: Ledger,
    stored: bool,
    at: &str,
    work: impl Fn(&[u8; 32], &[u8]) -> [u8; 32],
) -> io::Result<Followed> {
    // No part of a reading is saved that has less work than the view it began from, or than `least`.
    let floor = store.map_or(0, |(.., least)| least).max(ledger.end.total);
    let store = store.map(|(key, store, _)| (key, store));
    // Halted before a path is built, whose relays are each a network wait.
    if halted() {
        return Err(Error::new(ErrorKind::Interrupted, "the wallet locked"));
    }
    // Every link this reading goes by stops when the wallet locks, the one made when the relays do not answer too.
    let heeding = |mut node: Node<TcpStream>| {
        node.halt = SERVING.get().map(|()| halted as fn() -> bool);
        node.reached = SERVING.get().map(|()| &REACHED);
        node.end = SERVING.get().map(|()| &END);
        // A long reading is saved as it goes: one stopped by a lock, or with the program, goes on from there.
        node.floor = floor;
        node.part = store.map(|(key, store)| {
            let (key, store) = (Zeroizing::new(*key), store.to_path_buf());
            Box::new(move |view: &[u8]| drop(save(&key, &store, view))) as wallet::Keep
        });
        node
    };
    let mut node = heeding(match store.and_then(|(key, store)| circuit(key, store, &ledger, at)) {
        Some(node) => node,
        None => connect(at)?,
    });
    let birthday = store.and_then(|(_, store)| wallet::birthday(store));
    let mut settled = node.follow(&mut ledger, wallet::clock, &work);
    if settled.as_ref().is_err_and(|e| e.kind() == ErrorKind::Interrupted) {
        return Err(Error::new(ErrorKind::Interrupted, "the wallet locked"));
    }
    // A node behind the store is left as it is: no reading again, by no other way.
    if let Err(e) = &settled
        && e.kind() == ErrorKind::WouldBlock
    {
        return Err(Error::new(ErrorKind::WouldBlock, e.to_string()));
    }
    if !node.path.is_empty() && settled.is_err() {
        eprintln!("the relays did not answer: reading the chain from {at} itself");
        // A block the ledger refused may have half changed it: it is read again from the first block (audit #94).
        // Any other failure left it at the last block it took whole.
        if settled.as_ref().is_err_and(|e| e.kind() == ErrorKind::InvalidData) {
            ledger = ledger.again(birthday);
        }
        node = heeding(connect(at)?);
        settled = node.follow(&mut ledger, wallet::clock, &work);
    }
    if stored && settled.as_ref().is_err_and(|e| e.kind() == ErrorKind::InvalidData) {
        // The node's chain left the stored one below where it was saved, or a node answered what the ledger refused:
        // read it from the first block. The list of payments stays, each unmined until a block of this chain holds
        // it: the 24 words do not bring it back, and dropping it lost a wallet's history to one bad answer.
        // What the store and the node hold at the store's last block, so the log alone tells why.
        let (height, id) = (ledger.end.height.saturating_sub(1), ledger.end.id);
        let theirs = node.at_height(height).map(|id| id.map_or("no block".into(), |id| release::hex(&id)));
        eprintln!(
            "the chain left this wallet's store: at block {height} the store has {} and {at} {}; read again from the \
             first block",
            release::hex(&id),
            theirs.unwrap_or_else(|e| format!("did not say ({e})"))
        );
        ledger = ledger.again(birthday);
        settled = node.follow(&mut ledger, wallet::clock, &work);
    }
    // A payment goes by relays the chain registers, as this wallet followed it, and the next run reads by them.
    node.relays = ledger.registered().copied().collect();
    node.time = ledger.end.earliest();
    node.proxy = TOR.get().cloned();
    node.notices = node.notices().unwrap_or_default();
    if let Some((key, store)) = store.filter(|_| !node.notices.is_empty()) {
        let notices = peer::Message::Relays(node.notices.clone()).encode();
        std::fs::write(beside(store), wallet::store(key, &notices, *random()?))?;
    }
    Ok((ledger, node, settled?))
}

/// A view to pay by without the chain being read from the store on, and a link to the node at `at` (spec: "Wallets"),
/// or `None` to read first. With `open`, the view the last reading left, that one and the blocks since, if they are
/// few and the node's chain holds its last. Without, the one in `store`, as it is: unless it was saved at a block of
/// a step (`wallet::rounded`), whose root many wallets name; the relays the last run knew of give a path, or the node
/// is on this machine; and the node's chain is few enough blocks past it that its root stays an anchor until the
/// payment is mined. Nothing goes directly for want of a path.
fn kept(reader: &Reader, store: &Path, at: &str, open: Option<Ledger>) -> io::Result<Option<Followed>> {
    let saved = std::fs::read(store).ok().and_then(|sealed| wallet::stored(&reader.key, &sealed));
    let Some(stored) = saved.as_ref().and_then(|saved| Ledger::decode(reader.viewer.clone(), saved)) else {
        return Ok(None);
    };
    let (mut ledger, read) = match open {
        Some(mut open) => {
            // Another program may have paid from this store since.
            open.sent_since(&stored);
            (open, true)
        }
        None if wallet::rounded(&stored) => (stored, false),
        None => return Ok(None),
    };
    let mut node = match circuit(&reader.key, store, &ledger, at) {
        Some(node) => node,
        None if local(at) => connect(at)?,
        None => return Ok(None),
    };
    let room = if read { wallet::SETTLED } else { state::ANCHORS - 2 * wallet::SETTLED };
    let Some(behind) = node.behind(&ledger)?.filter(|behind| *behind <= room) else { return Ok(None) };
    if read && behind > 0 {
        node.halt = SERVING.get().map(|()| halted as fn() -> bool);
        node.follow(&mut ledger, wallet::clock, randomx::work())?;
    }
    node.relays = ledger.registered().copied().collect();
    node.time = ledger.end.earliest();
    node.proxy = TOR.get().cloned();
    node.notices = node.notices().unwrap_or_default();
    Ok(Some((ledger, node, saved)))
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
fn circuit(key: &Digest, store: &Path, ledger: &Ledger, at: &str) -> Option<Node<TcpStream>> {
    if local(at) {
        return None;
    }
    let Some(peer::Message::Relays(notices)) =
        peer::Message::decode(&wallet::stored(key, &std::fs::read(beside(store)).ok()?)?)
    else {
        return None;
    };
    let (relays, lot): (Vec<_>, _) = (ledger.registered().copied().collect(), random::<32>().ok()?);
    // The first relay sees this computer's address: a launch guard while the launch rule holds by the chain's time.
    let first = wallet::launched(wallet::backed(notices, &relays), &lot, ledger.end.earliest()).into_iter().next()?;
    let mut node = connect(&first.place.to_string()).ok()?;
    let name = keys::node_name(&first.key);
    let (own, on): (Vec<_>, Vec<_>) = wallet::backed(node.notices().ok()?, &relays)
        .into_iter()
        .partition(|notice| keys::node_name(&notice.key) == name);
    let on = wallet::draw(on.into_iter().filter(|notice| peer::apart(notice, &first)).collect(), 2, &lot);
    (own.len() == 1 && on.len() == 2).then(|| {
        node.path = own.iter().chain(&on).map(|notice| (keys::node_name(&notice.key), notice.route)).collect();
    })?;
    Some(node)
}

/// Whether the node at `at`, `<address>` or `<address>=<name>`, is on this machine.
fn local(at: &str) -> bool {
    let address = at.split('=').next().unwrap_or(at).trim();
    address.parse::<std::net::SocketAddr>().is_ok_and(|at| at.ip().is_loopback())
}

/// Set by `wallet fee`: a paying command stops once it knows its fee.
static DRY: std::sync::OnceLock<()> = std::sync::OnceLock::new();
/// Set by `wallet serve`, whose standard output is its answers alone.
static SERVING: std::sync::OnceLock<()> = std::sync::OnceLock::new();
/// Set by `wallet serve` when it locks: a chain being followed stops at its next block (audit #112).
static HALT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// Set by `wallet serve` while a payment waits for a reading under way to stop: it is made from a view at hand, and
/// the reading starts again after it.
static PAUSE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Set by `wallet serve` while a payment waits for a following under way.
static NEXT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Whether a reading under way stops at its next block: the wallet locked, or a payment goes first.
fn halted() -> bool {
    HALT.load(std::sync::atomic::Ordering::Relaxed) || PAUSE.load(std::sync::atomic::Ordering::Relaxed)
}
/// The height `wallet serve`'s reading of the chain has reached, which it tells the app while it catches up.
static REACHED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
/// The height of the last header the node gave that reading, or 0 while it is not known.
static END: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The proxy the links to nodes go by, if `--tor` named one.
static TOR: std::sync::OnceLock<String> = std::sync::OnceLock::new();
/// Set when `pay`'s memo is `-`, to be read after the words.
static ASKED: std::sync::OnceLock<()> = std::sync::OnceLock::new();
/// `pay`'s memo read from standard input.
static MEMO: std::sync::OnceLock<String> = std::sync::OnceLock::new();
/// Set by `--direct` (audit #86).
static DIRECT: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// Makes a release's checkpoint from the node at `at`, as `wallet::checkpoint` does: writes the state to `dir/state`
/// and prints the parts of `chain::CHECKPOINT` in hex, or writes nothing.
fn checkpoint(at: &str, dir: &Path) -> io::Result<()> {
    let viewer = wallet::Viewer::new(&[0; 32], ADDRESSES);
    let (there, state) = wallet::checkpoint(|| connect(at), &viewer, wallet::clock, randomx::work())?;
    std::fs::write(dir.join("state"), &*state)?;
    let (id, seen) = (release::hex(&there.end.id), release::hex(&there.end.monero().encode()));
    let height = there.end.height - 1;
    println!("height {height}\nid {id}\nseen {seen}\nstate {}", release::hex(&hash::hash(hash::Tag::State, &[&state])));
    Ok(())
}

/// A stream to `at`, by the proxy if `--tor` named one: every link this program makes starts here.
fn reach(at: &str) -> io::Result<TcpStream> {
    match TOR.get() {
        Some(proxy) => link::proxied(proxy, at),
        None => TcpStream::connect(at),
    }
}

/// The link to the node at `at`.
fn connect(at: &str) -> io::Result<Node<TcpStream>> {
    // A node named as `<address>=<name>` must be that node (audit #56).
    let (at, name) = match at.split_once('=') {
        Some((at, name)) => (at, Some(release::name(name).ok_or_else(|| Error::other("not a node's name"))?)),
        None => (at, None),
    };
    let stream = reach(at)?;
    stream.set_read_timeout(Some(WAIT))?;
    stream.set_write_timeout(Some(WAIT))?;
    let mut node = Node::connect(stream, *random()?)?;
    node.direct = DIRECT.get().is_some();
    match name {
        Some(name) => node.pinned(&name),
        None => Ok(node),
    }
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

    /// A relay's bond of `money::BOND` to block 100 at the wallet's first bond address, with 30 coins of relay pay
    /// held at it and a channel of 40 its relay opened, in the wallet's view at block `height`.
    fn relay(seed: &Seed, height: u64) -> Ledger {
        let owner = keys::t_address(&keys::transparent(seed, wallet::BONDS.start));
        let mut ledger = Ledger::new(wallet::Viewer::new(seed, 0));
        ledger.end.height = height;
        let bond = wallet::Bond {
            at: ([1; 64], 0),
            name: [7; 32],
            owner,
            until: 100,
            value: money::BOND,
            channel: false,
            term: 100,
            posted: money::BOND,
        };
        let pay = wallet::Bond { at: ([2; 64], 0), value: 30, ..bond };
        let channel = wallet::Bond { at: ([3; 64], 0), value: 40, channel: true, ..bond };
        ledger.relays = vec![bond, pay, channel];
        ledger
    }

    #[test]
    fn relay_design_5_at_the_terms_end_the_bond_and_all_it_earned_come_back_together() {
        let seed = [3; 32];
        assert!(due(&seed, &relay(&seed, 99)).is_empty(), "not before the term is out");
        let ends = due(&seed, &relay(&seed, 100));
        let taken: Vec<(Digest, u64)> = ends.iter().map(|coin| (coin.tx, coin.value)).collect();
        assert_eq!(taken, [([1; 64], money::BOND), ([2; 64], 30)], "the bond and its pay; a channel comes back closed");
        assert!(ends.iter().all(|coin| coin.address == wallet::BONDS.start && coin.bond == Some((100, [7; 32]))));
        assert!(due(&[4; 32], &relay(&seed, 100)).is_empty(), "another wallet's relay");
        let mut ended = relay(&seed, 100);
        assert_eq!(out(&seed, &ended), 40, "relay-end waits for the channel still out");
        ended.relays.pop();
        assert_eq!(out(&seed, &ended), 0, "back: relay-end takes the whole");
    }

    #[test]
    fn audit_160_a_channels_coin_is_signed_with_the_channels_key() {
        let seed = [3; 32];
        let mut ledger = Ledger::new(wallet::Viewer::new(&seed, 0));
        ledger.t_addrs = (0..ADDRESSES).map(|i| keys::t_address(&keys::transparent(&seed, i))).collect();
        // `paying` gives the first channel key not watched; `remember` watches it at the next free place.
        let channel = paying(&seed, &ledger).unwrap();
        ledger.t_addrs.push(channel);
        let at = |address| wallet::Public { tx: [1; 64], index: 0, address, value: 9, bond: None };
        let keyed = keyed(&seed, &ledger, vec![at(1), at(ADDRESSES)]);
        assert_eq!(keyed.iter().map(|coin| coin.address).collect::<Vec<_>>(), [1, CHANNELS.start]);
        assert_eq!(keys::t_address(&keys::transparent(&seed, keyed[1].address)), channel, "the key that signs for it");
    }

    #[test]
    fn relay_design_6_a_relay_shows_as_one_thing() {
        let seed = [3; 32];
        let each = grouped(&seed, &relay(&seed, 50));
        let one: Vec<_> = each.into_iter().collect();
        assert_eq!(one, [([7; 32], (money::BOND + 70, 40, 100, true))], "bond, pay and channel, once");
        assert!(grouped(&seed, &relay(&seed, 100)).is_empty(), "its term is out");
    }

    #[test]
    fn payments_sent_are_kept_sealed_until_none_is_left() {
        let store = std::env::temp_dir().join(format!("coin-wallet-sent-{}", std::process::id()));
        let key = wallet::store_key(&[3; 32]);
        assert_eq!(unmined(&key, &store).len(), 0);
        let txs = vec![vec![1; 5], vec![], vec![2; 70_000]];
        keep(&key, &store, &txs).unwrap();
        assert_eq!(unmined(&key, &store), txs);
        assert_eq!(unmined(&wallet::store_key(&[4; 32]), &store).len(), 0, "another seed reads nothing");
        keep(&key, &store, &[]).unwrap();
        assert!(!store.with_extension("sent").exists());
    }
}

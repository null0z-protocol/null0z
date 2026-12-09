//! The wallet program (spec: "Keys and addresses", "Wallets", "Transparent pool", "Disclosure"). Each command
//! that needs the 24 words reads them from standard input, not as an argument, so they are not in the list of
//! running programs. Amounts are in coins, as `2.5` is.
//!
//! - `wallet new` prints 24 new words.
//! - `wallet address <index>` prints that address as text, and `wallet public-address <index>` that transparent
//!   address.
//! - `wallet balance <store> <node>` follows the chain of the node at that network address and prints what the
//!   wallet holds.
//! - `wallet received <store> <node>` lists the notes it holds, each with its place in the tree.
//! - `wallet sent <store> <node>` lists the payments the wallet sent, and whether each is mined.
//! - `wallet pay <store> <node> <file> <amount> [memo]` pays the address whose text is in the file, with the fee
//!   of the transaction's shape. Proving takes seconds. `wallet pay <store> <node> <list file>` pays several in one
//!   transaction, with one proof: the list has a line for each, written as those words are.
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
//!
//! `<node>` is one network address or several with commas between: each is asked for the chain, and the wallet
//! takes the one with the most work, as a node does. One honest node among them is enough to see the real chain.
//!
//! The store is a file the wallet keeps its view of the chain in, sealed under a key from the words, so it reads
//! only the blocks since. It is made if it is not there, and made again from the first block if the node's chain
//! is not the one it followed. The wallet checks each header's proof of work (which takes 256 MB) and watches
//! addresses 0 to 3 of each kind.

use hash::Digest;
use keys::Seed;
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
/// The commands that follow a node's chain with the wallet's words.
const FOLLOWING: [&str; 11] =
    ["balance", "received", "sent", "pay", "unshield", "shield", "save", "take", "renew", "disclose", "report"];

fn main() -> io::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match &args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["new"] => println!("{}", *wallet::words(&*random()?)),
        ["address", index] => println!("{}", wallet::text(&keys::address(&*seed()?, number(index)?))),
        ["public-address", index] => {
            println!("{}", wallet::t_text(&keys::t_address(&keys::transparent(&*seed()?, number(index)?))));
        }
        ["check", node, file, address @ ..] if address.len() <= 1 => check(node, file, address.first().copied())?,
        [command, store, node, rest @ ..] if FOLLOWING.contains(command) => {
            let (seed, store) = (seed()?, Path::new(store));
            let followed = chain(&seed, store, node)?;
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
         wallet take | disclose <store> <node> <place>"
    );
    Err(ErrorKind::InvalidInput.into())
}

/// Runs a command that only reads the wallet's view. Returns whether `command` was one.
fn held(command: &str, rest: &[&str], seed: &Seed, ledger: &Ledger) -> io::Result<bool> {
    match (command, rest) {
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
            println!("{} in {notes} notes, {waiting} notes in payments not yet mined", coins(all));
            println!("{} of it saved", coins(kept));
            for (coin, _) in saved().filter(|(coin, _)| wallet::stale(coin, ledger.end.height)) {
                println!(
                    "  the saved note at place {} is due: renew it, or its backup wallet can take it",
                    coin.position
                );
            }
            println!("{} saved by other wallets with this one as the backup", coins(backed));
            println!("{} public, to be shielded", coins(wallet::total(&ledger.public).unwrap_or(u64::MAX)));
            println!("at block {}", ledger.end.height);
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
        _ => return Ok(false),
    }
    Ok(true)
}

/// Runs a command that makes a transaction: proves it, sends it to the node and writes it in the store's list.
fn send(command: &str, rest: &[&str], seed: &Seed, store: &Path, followed: Followed) -> io::Result<()> {
    let (ledger, mut node, saved) = followed;
    let (mut to, mut t_to, mut public, mut memo) = (vec![], vec![], &[][..], [0; note::MEMO]);
    let (own, height) = (keys::address(seed, 0).owner, ledger.end.height);
    // The saved note a command names by its place, if no payment waiting to be mined spends it.
    let locked = |place: &str| {
        let place: u64 = number(place)?;
        let found = ledger.free().find(|(coin, _)| coin.position == place && coin.note.lock.is_some());
        found.map(|(coin, path)| (coin, *path)).ok_or_else(|| Error::other("no saved note at that place"))
    };
    let (mut backup, mut spent) = (None, None);
    let (amount, owner) = match (command, rest) {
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
            let t_addr = wallet::t_parse(std::fs::read_to_string(file)?.trim()).ok_or(ErrorKind::InvalidInput)?;
            let amount = units(amount)?;
            t_to.push(TOutput { value: amount, t_addr });
            (amount, t_addr)
        }
        ("shield", []) => {
            // A second shielding would spend the same public coins, and the node would refuse it. A saving waiting
            // to be mined looks the same in the list, so it holds a shielding back too.
            if ledger.paid.iter().any(|paid| paid.owner == own && paid.mined.is_none() && paid.at + PENDING > height) {
                return Err(Error::other("a shielding or a saving is still waiting to be mined"));
            }
            public = &ledger.public;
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
    let (tx, witness) = wallet::spend(seed, pay, ledger.anchor(), height, *random()?)
        .ok_or_else(|| Error::other("the coins do not make this payment"))?;
    // What a shielding moves is what is left of the public coins once the fee is paid.
    let amount = if public.is_empty() { amount } else { amount.saturating_sub(fee) };
    println!("paying {} and a fee of {}; proving", wallet::coins(amount), wallet::coins(fee));
    let (spent, at) = (tx.nullifiers.clone(), height);
    let paid = Paid { nullifier: spent[0], owner, amount, fee, at, mined: None, memo };
    // Paid to several, it is listed once for each, the fee with the first.
    let each = to.iter().zip(0..).map(|((address, amount, memo), i)| {
        let fee = if i == 0 { fee } else { 0 };
        Paid { owner: address.owner, amount: *amount, fee, memo: *memo, ..paid }
    });
    let paid: Vec<Paid> = if to.len() > 1 { each.collect() } else { vec![paid] };
    node.send(wallet::prove(tx, t_in, &witness))?;
    // The store is of an earlier block, or of none yet; it learns of the payment so the next run leaves
    // these notes alone and lists it.
    let viewer = || Viewer::new(seed, ADDRESSES);
    let kept = saved.and_then(|saved| Ledger::decode(viewer(), &saved));
    let mut kept = kept.unwrap_or_else(|| Ledger::new(viewer()));
    kept.t_addrs.clone_from(&ledger.t_addrs);
    kept.sent.extend(spent.into_iter().map(|nullifier| (nullifier, at)));
    kept.paid.extend(paid);
    save(seed, store, &kept.encode())?;
    println!("sent; the balance shows it once it is mined");
    Ok(())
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
    let (ledger, ..) = follow(ledger, false, node, randomx::work())?;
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

/// A number written as an argument.
fn number<T: std::str::FromStr>(text: &str) -> io::Result<T> {
    text.parse().map_err(|_| ErrorKind::InvalidInput.into())
}

/// An amount written in coins as an argument, in the smallest units.
fn units(text: &str) -> io::Result<u64> {
    wallet::amount(text).ok_or_else(|| Error::other("not an amount in coins"))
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

/// The start of an owner tag or a transparent address, enough to tell one from another.
fn tag(owner: &Digest) -> String {
    format!("{:016x}", owner.first_chunk().map_or(0, |start| u64::from_be_bytes(*start)))
}

/// A memo's text: what is before its first zero byte.
fn written(memo: &[u8]) -> String {
    String::from_utf8_lossy(memo.split(|byte| *byte == 0).next().unwrap_or(&[])).into_owned()
}

/// The seed of the 24 words on standard input.
fn seed() -> io::Result<Zeroizing<Seed>> {
    let mut words = Zeroizing::new(String::new());
    io::stdin().read_to_string(&mut words)?;
    Ok(wallet::seed(&words).ok_or(ErrorKind::InvalidInput)?)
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
            t_addrs = (0..ADDRESSES).map(|index| keys::t_address(&keys::transparent(seed, index))).collect();
        }
        if ledger.t_addrs.is_empty() {
            ledger.t_addrs.clone_from(&t_addrs);
        }
        match follow(ledger, stored, at, &work) {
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
/// the ledger came from the store: then a chain that left it is read again from the first block.
fn follow(
    mut ledger: Ledger,
    stored: bool,
    at: &str,
    work: impl Fn(&[u8; 32], &[u8]) -> [u8; 32],
) -> io::Result<Followed> {
    let stream = TcpStream::connect(at)?;
    stream.set_read_timeout(Some(WAIT))?;
    stream.set_write_timeout(Some(WAIT))?;
    let mut node = Node::connect(stream, *random()?)?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |since| since.as_secs());
    let mut settled = node.follow(&mut ledger, now, &work);
    if stored && settled.as_ref().is_err_and(|e| e.kind() == ErrorKind::InvalidData) {
        // The node's chain left the stored one below where it was saved: read it from the first block.
        ledger = ledger.again();
        settled = node.follow(&mut ledger, now, &work);
    }
    Ok((ledger, node, settled?))
}

/// Fresh bytes from the operating system.
fn random<const N: usize>() -> io::Result<Zeroizing<[u8; N]>> {
    let mut bytes = Zeroizing::new([0; N]);
    getrandom::fill(&mut bytes[..]).map_err(|_| ErrorKind::Other)?;
    Ok(bytes)
}

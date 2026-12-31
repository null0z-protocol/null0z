//! The wallet program (spec: "Keys and addresses", "Wallets", "Transparent pool", "Disclosure"). Each command
//! that needs the 24 words reads them from standard input, not as an argument, so they are not in the list of
//! running programs. Amounts are in coins, as `2.5` is. `wallet --tor <proxy> <command>...` makes every link to a
//! node by the SOCKS5 proxy at that address, Tor's, so it never learns where the wallet is.
//! A payment goes by three relays the chain registers, drawn by the wallet, and so does the reading it is made from
//! when the node is not on this computer; with fewer it is not sent, unless `wallet --direct <command>...` asks for
//! both to go to the node as it is.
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
//!   or the one that holds most, into a note; each address is shielded apart, so no transaction links two. With an
//!   amount, not `all`, it moves that much and the rest comes back in the open, to an address never used.
//! - `wallet shield-to <store> <node> <file> <amount> [memo]` pays the private address in the file from the
//!   transparent coins, in one transaction: the amount is a note to that address, the coins and their change, to an
//!   address never used, are in the open. `wallet shield-to <store> <node> <list file>` pays up to 15 in one, the
//!   list as `pay` takes it.
//! - `wallet save <store> <node> <file> <amount>` saves that much: the note is the wallet's to take back at any
//!   time, and from the block its lock names the wallet whose address is in the file may take it too. That is
//!   how a holder who loses the 24 words gets the coins back, from a second wallet kept somewhere else.
//! - `wallet take <store> <node> <place>` moves the saved note at that place into a plain one: the saver's own
//!   at any time, one saved for this wallet as the backup once its lock is open.
//! - `wallet renew <store> <node> <file> <place>` saves the wallet's saved note at that place again, with a new
//!   lock. `balance` says when one is due.
//! - `wallet move <store> <node> [now]` moves the first note due to the newest pool, one a run (spec: "The pool
//!   schedule"), and `start` runs it every few minutes; with `now`, every note of the pool before at
//!   once, which shows they and the payment after them are one wallet's. A note in a pool older than the one
//!   before counts in no balance until it moves. A payment spends notes of the newest pool, or else of the pool
//!   before, one pool a payment, its change staying in that pool.
//! - `wallet disclose <store> <node> <place>` prints what shows someone else the note at that place, and
//!   `wallet report <store> <node> <from place> <to place>` the same for every note held in that range of places,
//!   one a line, change left out.
//! - `wallet check <node> <file> [address file]` needs no words: it reads the chain for each disclosure in the
//!   file and says whether the chain holds that payment, and whether it paid the address given.
//! - `wallet relay-owners <store> <node>` lists the addresses of this wallet's free to hold a relay's bond, one for each
//!   relay; `node --word <folder> <owner address>` at the relay then prints its word that this owner may, for a file.
//! - `wallet relay-bond <store> <node> <relay's word> <amount>` registers the relay whose word is in that file with a bond
//!   of that much out of the private balance. The chain holds the bond for a term (`coinbase::bonds::term`),
//!   then renews it for as long again until its owner ends it, and the relay's pay is added to it. It comes back by
//!   itself in two notes at the private address 0: the bond at the end, and the pay of its last quarter a quarter
//!   later. The wallet that posts it is its owner, and the relay's node holds no coins.
//! - `wallet relay-end <store> <node> <relay name>` has the chain not renew that relay's bond at its term's end.
//! - `wallet relay-revoke <store> <node> <relay name>` ends the registration of that relay from the block after it is
//!   mined, wherever its key is; the bond stays locked to its term's end. `wallet relay-rekey <store> <node>
//!   <relay name> <new relay's word>` moves the bond to another relay instead, a rebuilt host's, which named the
//!   address the bond is held at (`wallet relays` shows it); also from a revoked one (`docs/network.md`, section 7).
//!   With a later word of the same relay the bond stays that one's and takes what the word brings: a new chain of
//!   checks, and the end of the relay's links once they count.
//! - `wallet relays <store> <node>` lists the relays registered and this wallet's bonds.
//!
//! - `wallet multi-address <k> <multi file> <member address file>...` makes the address any `k` of the members
//!   sign for, from each member's `public-address`, writes it with its members to the multi file and prints it.
//!   Anyone pays to it as to any public address.
//! - `wallet multi-spend <node> <multi file> <address file> <amount> <spend file>` writes a spend of every coin at
//!   the address, the rest back to it; no words. `wallet multi-sign <node> <spend file>` shows what it pays, each
//!   coin it spends that is no plain coin of the address, and a code; `wallet multi-sign <node> <spend file> <code>`
//!   signs it with the words of one member, `k` of them in turn (with `--carried` where such a coin is spent), and
//!   `wallet multi-send <node> <spend file>` sends it.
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

mod contracts;
mod draft;
mod items;
mod multi;
mod nfts;
mod offers;
mod release;
mod rpc;
mod rules;
mod sales;
mod serve;
mod site;
mod swap;
mod word;

use hash::Digest;
use items::Traded;
use keys::{Seed, TAddr};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Error, ErrorKind, Read};
use std::net::TcpStream;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tx::TOutput;
use wallet::deed::Deed;
use wallet::{AGAIN, Disclosure, Ledger, Node, Paid, Payment, Sites, Viewer, coins};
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
    /// The addresses of the wallet's change, from `wallet::CHANGE` on, and how many were given out: more are made as
    /// they are used, which takes the seed.
    change: Mutex<(Vec<TAddr>, u32)>,
    /// The addresses made for sites ([`Reader::watch`]), shared with every view of the chain read.
    sites: Sites,
}

/// The addresses for change that a wallet read back from its words looks for at first.
const SOUGHT: usize = 4 * wallet::AHEAD;

/// The transparent addresses `indices` of `seed`, made on every core: one is slow.
fn made(seed: &Seed, indices: &[u32]) -> Vec<TAddr> {
    let cores = std::thread::available_parallelism().map_or(1, usize::from);
    let address = |index: &u32| keys::t_address(&keys::transparent(seed, *index));
    std::thread::scope(|scope| {
        let parts = indices.chunks(indices.len().div_ceil(cores).max(1));
        let parts: Vec<_> =
            parts.map(|part| scope.spawn(move || part.iter().map(address).collect::<Vec<_>>())).collect();
        parts.into_iter().flat_map(|part| part.join().expect("making a key does not panic")).collect()
    })
}

impl Reader {
    /// What following the chain takes, for the wallet of `seed` and its `store`.
    fn new(seed: &Seed, store: &Path) -> Reader {
        let (key, viewer) = (wallet::store_key(seed), Viewer::new(seed, ADDRESSES));
        let kept = std::fs::read(store).ok().and_then(|sealed| wallet::stored(&key, wallet::Kept::View, &sealed));
        let kept = kept.and_then(|view| Ledger::decode(viewer.clone(), &view));
        let kept = kept.filter(|view| !view.bond_addrs.is_empty());
        let (mut change, given) = kept.as_ref().map_or((vec![], 0), |view| (view.change_addrs.clone(), view.given));
        let least = match &kept {
            Some(view) if view.worn() => (2 * change.len()).max(SOUGHT),
            Some(_) => 0,
            // A wallet made here was paid nothing before: one from its words may have been.
            None if wallet::birthday(store).is_some() => wallet::AHEAD,
            None => SOUGHT,
        };
        let t_addrs = kept.and_then(|view| Some([view.t_addrs.get(..ADDRESSES as usize)?, &view.bond_addrs].concat()));
        let t_addrs = t_addrs.unwrap_or_else(|| made(seed, &(0..ADDRESSES).chain(wallet::BONDS).collect::<Vec<_>>()));
        widened(&mut change, seed, least);
        Reader { key, viewer, t_addrs, change: Mutex::new((change, given)), sites: Sites::default() }
    }

    /// The address the change of a public payment made now goes to: one never given before, so no key shown holds
    /// coins. [`remember`] writes that it was given.
    fn fresh(&self, seed: &Seed, ledger: &Ledger) -> io::Result<TAddr> {
        let mut change = rpc::lock(&self.change);
        let next = ledger.next(change.1);
        widened(&mut change.0, seed, next + 1 + wallet::AHEAD);
        change.1 = u32::try_from(next + 1).map_err(Error::other)?;
        Ok(change.0[next])
    }
}

/// Makes `change` at least `least` addresses long.
fn widened(change: &mut Vec<TAddr>, seed: &Seed, least: usize) {
    let index = |at: usize| wallet::CHANGE + u32::try_from(at).expect("fewer addresses than blocks");
    change.extend(made(seed, &(change.len()..least).map(index).collect::<Vec<_>>()));
}

/// The following commands that only read: every other one sends something once it has read.
const READING: [&str; 14] = [
    "balance",
    "received",
    "sent",
    "disclose",
    "report",
    "relay-owners",
    "relays",
    "escrow-list",
    "item-list",
    "sale-file",
    "rule-new",
    "rule-join",
    "rule-list",
    "rule-file",
];

/// Why a payment was not sent: another program on this wallet's store paid from the same notes while it was made.
const TAKEN: &str = "another payment from this wallet spent the same coins while this one was made: nothing was sent, \
                     and the next payment chooses again";

/// Why a payment waits: no path of relays stands to read the chain by, and the node is not on this computer. It starts
/// `relays:`, as `wallet::UNWRAPPED` does: `--direct` reads and sends by the node as it is.
const NO_PATH: &str = "relays: no path of relays answered to read the chain by before paying, and the node is not on \
                       this computer";

/// Addresses of each kind the program watches.
const ADDRESSES: u32 = 4;

/// How long the node may take over one message.
const WAIT: Duration = Duration::from_secs(if cfg!(test) { 5 } else { 60 });
/// The commands that follow a node's chain with the wallet's words.
const FOLLOWING: [&str; 56] = [
    "balance",
    "received",
    "sent",
    "pay",
    "pay-public",
    "cancel",
    "shield-to",
    "unshield",
    "shield",
    "save",
    "take",
    "renew",
    "move",
    "disclose",
    "report",
    "relay-bond",
    "relay-end",
    "relay-rekey",
    "relay-revoke",
    "relay-owners",
    "relays",
    "swap-lock",
    "swap-claim",
    "swap-refund",
    "escrow-pay",
    "escrow-release",
    "escrow-claim",
    "escrow-refund",
    "escrow-list",
    "item-buy",
    "item-sell",
    "item-claim",
    "item-take",
    "item-refund",
    "item-give",
    "item-list",
    "item-shield",
    "item-pay",
    "item-unshield",
    "nft-make",
    "offer-make",
    "offer-buy",
    "offer-cancel",
    "sale-make",
    "sale-file",
    "sale-buy",
    "sale-cancel",
    "contract-put",
    "contract-call",
    "rule-new",
    "rule-join",
    "rule-list",
    "rule-file",
    "rule-pay",
    "rule-call",
    "rule-back",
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
            let sealed = wallet::lock(&seed, passphrase, *random()?);
            println!("{}", sealed.ok_or_else(|| Error::new(ErrorKind::InvalidInput, ASCII))?);
        }
        ["address", index] => println!("{}", wallet::text(&keys::address(&*seed()?, watched(index)?))),
        ["public-address", index] => println!("{}", wallet::t_text(&keys::t_address(&transparent(index)?))),
        ["unified-address", index] => {
            let (seed, index) = (seed()?, watched(index)?);
            let t_addr = keys::t_address(&keys::transparent(&seed, index));
            println!("{}", wallet::u_text(&t_addr, &keys::address(&seed, index)));
        }
        ["check", node, file, address @ ..] if address.len() <= 1 => check(node, file, address.first().copied())?,
        [command, rest @ ..] if command.starts_with("multi-") => multi::command(command, rest)?,
        [command, rest @ ..] if swap::OWN.contains(command) => swap::command(command, rest)?,
        ["contract-word", rest @ ..] => word::command(rest)?,
        ["contract-show", node, at, keys @ ..] => contracts::show(node, at, keys)?,
        ["nft-file", folder, files @ ..] if !files.is_empty() => nfts::put(folder, files)?,
        ["offer-show", file] => offers::show(file)?,
        ["sale-show", file] => sales::show(file)?,
        ["rule-show", file] => rules::show(file)?,
        ["login", rest @ ..] => site::command(rest)?,
        ["approve", rest @ ..] => site::approve(rest)?,
        ["call-pay", rest @ ..] => site::pays(rest)?,
        [command, rest @ ..] if command.starts_with("release") => release::command(command, rest)?,
        ["rpc", store, node, place] => rpc::serve(&*seed()?, Path::new(store), node, place)?,
        ["serve", store, node] => serve::serve(Path::new(store), node)?,
        ["fee", store, node, command @ ("pay" | "shield-to" | "unshield"), rest @ ..] => {
            // The fee the payment would pay, its coins chosen as for the payment itself; nothing proven or sent.
            let _ = DRY.set(());
            let (seed, store) = (seed()?, Path::new(store));
            let reader = Reader::new(&seed, store);
            send(command, rest, &seed, &reader, store, chain(&reader, store, node, &[], true)?)?;
        }
        [command, store, node, rest @ ..] if FOLLOWING.contains(command) => {
            let (seed, store) = (seed()?, Path::new(store));
            let reader = Reader::new(&seed, store);
            if let ("rule-join", [file]) = (*command, rest) {
                rules::join(&seed, &reader.key, store, &Zeroizing::new(std::fs::read_to_string(file)?))?;
            }
            let mut followed = whole(&seed, &reader, store, node, !READING.contains(command))?;
            // A payment to be cancelled is not sent once more first: one lost on its way would be mined after all.
            if *command != "cancel" {
                again(&reader.key, store, &followed.0, (&mut followed.1, node))?;
            }
            if *command == "relays" {
                relays(&followed.0, &mut followed.1)?;
            } else if *command == "relay-owners" {
                let waiting = sent_bonds(&reader.key, store);
                let owners: Vec<String> = owners(&followed.0, &waiting).iter().map(wallet::t_text).collect();
                println!("{}", owners.join("\n"));
            } else if *command == "move" {
                moved(&seed, &reader, store, node, followed, rest == ["now"])?;
            } else if let ("rule-new", [rule, file]) = (*command, rest) {
                let rule = std::fs::read_to_string(rule)?;
                let text = rules::new(&seed, &reader.key, store, &followed.0, &rule)?;
                io::Write::write_all(&mut std::fs::File::create_new(file)?, text.as_bytes())?;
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
         wallet pay-public <store> <node> <public address file> <amount> | cancel <store> <node> <payment's ID>\n       \
         wallet shield-to <store> <node> <file> <amount> [memo] | shield-to <store> <node> <list file>\n       \
         wallet pay <store> <node> <list file> | fee <store> <node> pay | shield-to | unshield <file> <amount> [memo]\n       \
         wallet save <store> <node> <backup address file> <amount> | renew <store> <node> <backup address file> <place>\n       \
         wallet take | disclose <store> <node> <place> | move <store> <node> [now]\n       \
         wallet multi-address <k> <multi file> <member address file>... | multi-sign <node> <spend file> [<code> [--carried]]\n       \
         wallet multi-spend <node> <multi file> <address file> <amount> <spend file> | multi-send <node> <spend file>\n       \
         wallet swap-secret <secret file> <lock file> [sha256 | keccak256] | swap-watch <node> <lock file> <secret file>\n       \
         wallet swap-hex <secret file> | swap-import <hex secret> <lock file> <secret file>\n       \
         wallet swap-lock <store> <node> <address file> <amount> <lock file> <blocks>\n       \
         wallet swap-claim <store> <node> <place> <secret file> | swap-refund <store> <node> <place>\n       \
         wallet swap-htlc <bitcoin | bitcoin-test | litecoin | litecoin-test | evm> <lock file> <claim key> <refund key> <locktime>\n       \
         wallet escrow-pay <store> <node> <seller's address file> <amount> <arbiter's address file> <blocks> [memo]\n       \
         wallet escrow-release <store> <node> <place> <seller's address file> | escrow-list <store> <node>\n       \
         wallet escrow-claim | escrow-refund <store> <node> <place>\n       \
         wallet item-buy <store> <node> <seller's address file> <seller's public address file> <amount> <blocks>\n       \
         wallet item-sell <store> <node> <place> <item> | item-give <store> <node> <item> <public address file>\n       \
         wallet item-claim | item-take | item-refund <store> <node> <place> | item-list <store> <node>\n       \
         wallet item-shield <store> <node> <item>\n       \
         wallet item-pay <store> <node> <place> <address file> [amount [memo]]\n       \
         wallet item-unshield <store> <node> <place> <public address file> [amount]\n       \
         wallet nft-file <folder> <file>... | nft-make <store> <node> <folder> <card's name> <number> [address]\n       \
         wallet offer-make <store> <node> <item> <price> <offer file> [buyer's public address file] | offer-show <offer file>\n       \
         wallet offer-buy <store> <node> <offer file> | offer-cancel <store> <node> <item>\n       \
         wallet sale-make <store> <node> <place> <price> [amount] | sale-file <store> <node> <place> <offer file>\n       \
         wallet sale-buy <store> <node> <offer file> | sale-cancel <store> <node> <place> | sale-show <offer file>\n       \
         wallet rule-show <rule or contract file> | rule-new <store> <node> <rule file> <contract file>\n       \
         wallet rule-join <store> <node> <contract file> | rule-list <store> <node> | rule-file <store> <node> <number> <contract file>\n       \
         wallet rule-pay <store> <node> <number> <coins> <block> [item=<place>[:<amount>]] [<name>=<value>]...\n       \
         wallet rule-call <store> <node> <number> [stays=<coins>] [amount=<amount>] [ends] [to=<address file>:<coins>]\n         \
           [gives=<amount>] [item=<place>[:<amount>]] [<name>=<value>]... | rule-back <store> <node> <place>\n       \
         wallet relay-owners <store> <node> | relay-bond <store> <node> <relay's word> <amount> | relays <store> <node>\n       \
         wallet relay-end | relay-revoke <store> <node> <relay name> | relay-rekey <store> <node> <relay name> <new relay's word>\n       \
         wallet login <link> | login <store> <link> <site> [address index]\n       \
         wallet approve <link> [site]\n       \
         wallet call-pay <site> <link> <file>\n       \
         wallet contract-word <file> | contract-word <file> <call> <address index> <code>\n       \
         wallet contract-put <store> <node> <program file> <coins> <words in hex | -> [<item>[=<amount>]]...\n       \
         wallet contract-call <store> <node> <contract> <coins> <words in hex | -> [<item>[=<amount>]]...\n       \
         wallet contract-show <node> <contract> [<key in hex>]...\n       \
         wallet rpc <store> <node> <place on this computer> | serve <store> <node>\n       \
         wallet release-key | release-sign <number> <file>... | release-check <file>...";

/// Says how the program is called.
fn usage<T>() -> io::Result<T> {
    eprintln!("usage: {COMMANDS}\nwallet help says more.");
    Err(ErrorKind::InvalidInput.into())
}

/// Lists the relays registered and this wallet's bonds: what each holds, the block its term ends at and what it does
/// then, and where the relay takes connections, as its latest notice says. One not heard from is shown as such.
fn relays(ledger: &Ledger, node: &mut Node<TcpStream>) -> io::Result<()> {
    let bonds = &ledger.relays.bonds;
    let notices = wallet::backed(node.notices()?, bonds);
    let own: Vec<&tx::Entry> = ledger.bonds().map(|(at, _)| at).collect();
    let shown: Vec<_> = bonds.iter().filter(|(at, bond)| bond.live() || own.contains(at)).collect();
    for (at, bond) in &shown {
        let ends = match bond {
            bond if bond.returning => "returned but for its last quarter's pay, which comes",
            bond if bond.revoked => "revoked, returned",
            bond if bond.leaving => "ends",
            _ => "renewed",
        };
        let held = || format!(", this wallet's at {}", wallet::t_text(&bond.owner));
        let whose = if own.contains(at) { held() } else { String::new() };
        let notice = notices.iter().find(|notice| notice.bond == **at);
        let place = notice.map_or("not heard from".into(), |notice| format!("at {}", notice.place));
        let (name, value) = (release::hex(&bond.name), coins(bond.value));
        println!("{name}: bond {value}, {ends} at block {}{whose}, {place}", bond.end);
    }
    if shown.is_empty() {
        println!("no relay is registered at block {}", ledger.end.height);
    }
    Ok(())
}

/// Runs a command that only reads the wallet's view. Returns whether `command` was one.
fn held(command: &str, rest: &[&str], seed: &Seed, ledger: &Ledger) -> io::Result<bool> {
    match (command, rest) {
        ("balance", []) => balance(ledger),
        ("received", []) => received(ledger),
        ("sent", []) => paid(ledger),
        ("escrow-list", []) => swap::listed(ledger),
        ("item-list", []) => items::list(ledger),
        ("sale-file", [place, file]) => sales::write(ledger, place, file)?,
        ("disclose", [place]) => {
            let place = number(place)?;
            let note = ledger.notes.iter().find(|(coin, _)| coin.position == place);
            let shown = note.and_then(|(coin, _)| Disclosure::of(seed, coin));
            println!("{}", *shown.ok_or_else(|| Error::other("no plain note at that place"))?.text());
        }
        // The places as `received` shows them, the last left out; change was not received.
        ("report", [from, to]) => {
            let received = ledger.notes.iter().map(|(coin, _)| coin).filter(|coin| !ledger.change(coin));
            print!("{}", *wallet::report(seed, received, &(number(from)?..number(to)?)));
        }
        _ => return rules::held(command, rest, ledger),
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
        let saved = coin.note.swap().map_or_default(|lock| format!(", {whose} to take from block {}", lock.height));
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
            None if ledger.cancelled(&paid.nullifier) => "not yet mined, being cancelled".into(),
            None if ledger.cancels(&paid.nullifier).is_some() => {
                format!("not yet mined, can be cancelled, ID {}", release::hex(&paid.nullifier))
            }
            None if ledger.waits(paid) => "not yet mined".into(),
            None if ledger.unsure(paid) => "made of a note another payment also used".into(),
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

/// Several payees, one proof for all of them: from the app the address, the amount and the memo of each, one after the
/// other, or a list's file with a line for each, written as the command's own words are.
fn payees(rest: &[&str]) -> io::Result<Vec<(keys::Address, u64, [u8; note::MEMO])>> {
    let [list] = rest else {
        let (each, []) = rest.as_chunks::<3>() else { return usage() };
        return each.iter().map(|[address, amount, text]| payee(address, amount, text)).collect();
    };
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
    // A note in a sealed pool is not received until it moves (spec: "The pool schedule").
    let current = |coin: &wallet::Owned| !money::sealed(coin.pool, ledger.end.height);
    let aged = || ledger.notes.iter().filter(|(coin, _)| !current(coin) && ledger.own(coin));
    let own = || ledger.notes.iter().filter(|(coin, _)| current(coin) && ledger.own(coin) && !ledger.swapped(coin));
    let swapped = sum(&mut ledger.notes.iter().filter(|(coin, _)| ledger.swapped(coin)));
    let saved = || own().filter(|(coin, _)| coin.note.swap().is_some());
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
    let bonded = ledger.bonds().map(|(_, bond)| bond.value).sum::<u64>();
    shown(bonded, format!("Bonded    {} NLZ in relays' bonds, their pay included", coins(bonded)));
    println!(
        "Public    {} NLZ in the open, at public addresses",
        coins(wallet::total(&ledger.public).unwrap_or(u64::MAX))
    );
    println!("Height    {}", ledger.end.height);
}

/// A transaction's notes, its fee, what it pays and to which payee, or `None` for every one ([`chosen`]).
type Chosen<'a> = (Vec<wallet::Spent<'a>>, u64, u64, Option<usize>);

/// The notes of each transaction of a payment of `amounts`, one to a payee, its fee, what it pays and to which
/// payee, or `None` for all: the one note given, or the wallet's free notes that hold the amounts and the fee for
/// `pays` payments and `open` public bytes in one transaction, or `parted`, each payee's in as many as they take
/// ([`wallet::parts`]), no note in two.
fn chosen<'a>(
    ledger: &'a Ledger,
    spent: Option<&wallet::Spent<'a>>,
    (pays, open): (usize, usize),
    amounts: &[u64],
    parted: bool,
) -> io::Result<Vec<Chosen<'a>>> {
    let scale = ledger.scale();
    let amount =
        amounts.iter().try_fold(0u64, |sum, amount| sum.checked_add(*amount)).ok_or(ErrorKind::InvalidInput)?;
    if let Some(coin) = spent {
        let fee = wallet::fee_alone(coin.0, pays, open, ledger.newest(), scale);
        return Ok(vec![(vec![*coin], fee.ok_or_else(|| Error::other("too little"))?, amount, None)]);
    }
    // A payment spends the two newest pools' notes, one pool a transaction, and never moves one first: a note moved
    // just before it would be tied to it.
    if let Some((coins, fee)) = wallet::choose(ledger.free(), pays, amount, open, scale) {
        return Ok(vec![(coins, fee, amount, None)]);
    }
    if !parted {
        return Err(waiting(ledger));
    }
    let (mut used, mut all) = (BTreeSet::new(), vec![]);
    for (payee, amount) in amounts.iter().enumerate() {
        let free = ledger.free().filter(|(coin, _)| !used.contains(&coin.nullifier));
        let parts = wallet::parts(free, pays.min(1), *amount, open, scale).ok_or_else(|| waiting(ledger))?;
        used.extend(parts.iter().flat_map(|(coins, ..)| coins.iter().map(|(coin, _)| coin.nullifier)));
        all.extend(parts.into_iter().map(|(coins, fee, paid)| (coins, fee, paid, Some(payee))));
    }
    Ok(all)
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
    let older = ledger.movable().filter(|(coin, _)| money::sealed(coin.pool, ledger.end.height));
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

/// Moves the first note due (`Ledger::due`): one transaction a run, so a wallet's moves never go out together; with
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
    let runs = if now { older(&followed.0) } else { usize::from(!followed.0.due().is_empty()) };
    for _ in 0..runs {
        send("move", if now { &["largest"] } else { &[] }, seed, reader, store, followed)?;
        followed = chain(reader, store, node, &[], true)?;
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

/// The saved note at `place`, which `renew` saves again: one of this wallet's own.
fn renewing<'a>(ledger: &'a Ledger, place: &str) -> io::Result<wallet::Spent<'a>> {
    let (coin, path) = locked(ledger, place)?;
    if ledger.own(coin) { Ok((coin, path)) } else { Err(Error::other("another wallet saved that note: take it")) }
}

/// The sum of `amounts`.
fn total(mut amounts: impl Iterator<Item = u64>) -> io::Result<u64> {
    amounts.try_fold(0u64, u64::checked_add).ok_or_else(|| ErrorKind::InvalidInput.into())
}

/// Runs a command that makes a transaction: proves it, sends it to the node and writes it in the store's list.
/// Returns its ID.
fn send(
    command: &str,
    rest: &[&str],
    seed: &Seed,
    reader: &Reader,
    store: &Path,
    followed: Followed,
) -> io::Result<Vec<Digest>> {
    let (ledger, mut node, saved) = followed;
    let (mut to, mut t_to, mut memo) = (vec![], vec![], [0; note::MEMO]);
    let (own, height) = (keys::address(seed, 0).owner, ledger.end.height);
    let (mut backup, mut spent, mut bond, mut swap) = (None, None, None, None);
    let (amount, owner) = match (command, rest) {
        ("relay-bond", [word, amount]) => {
            let (posting, owner) = bonded(&ledger, &sent_bonds(&reader.key, store), word, amount)?;
            t_to.push(TOutput { value: SIGNS, t_addr: owner });
            (bond.insert(posting).value.checked_add(SIGNS).ok_or(ErrorKind::InvalidInput)?, listed(&owner))
        }
        ("relay-end" | "relay-revoke", [_]) | ("relay-rekey", [_, _]) => {
            return changed(seed, reader, store, (ledger, node, saved), command, rest).map(|id| vec![id]);
        }
        ("save", [file, amount]) => {
            backup = Some(address(file)?);
            (units(amount)?, own)
        }
        ("move", [] | ["largest"]) => {
            spent = Some(moving(&ledger, !rest.is_empty())?);
            (0, own)
        }
        ("renew", [file, place]) => {
            (backup, spent) = (Some(address(file)?), Some(renewing(&ledger, place)?));
            (0, own)
        }
        ("pay" | "shield-to", [_] | [_, _, _, _, ..]) => {
            to = payees(rest)?;
            let Some((first, ..)) = to.first() else { return usage() };
            (total(to.iter().map(|(_, amount, _)| *amount))?, first.owner)
        }
        ("pay" | "shield-to", [file, amount, text @ ..]) if text.len() <= 1 => {
            let (address, amount, text) = payee(file, amount, text.first().copied().unwrap_or_default())?;
            let owner = address.owner;
            (to, memo) = (vec![(address, amount, text)], text);
            (amount, owner)
        }
        ("pay-public", [file, amount]) => {
            return public_pay(seed, reader, store, (ledger, node, saved), file, amount);
        }
        ("cancel", [id]) => return cancel(seed, reader, store, (ledger, node, saved), id).map(|id| vec![id]),
        ("unshield", [file, amount]) => {
            t_to.push(TOutput { value: open_units(amount)?, t_addr: t_address(file)? });
            (t_to[0].value, listed(&t_to[0].t_addr))
        }
        ("shield", rest) if rest.len() <= 2 => (0, own),
        ("contract-put" | "contract-call", rest) => {
            let made = contracts::made(command, rest, seed, &ledger, &mut node)?;
            return public_sent(reader, store, (&ledger, &mut node, saved), vec![made]);
        }
        (_, rest) if rules::COMMANDS.contains(&command) => {
            return rules::made(command, rest, (seed, reader, store), (ledger, node, saved)).map(|id| vec![id]);
        }
        // A swap, an escrow, a trade, a sale, an NFT or an offer; any other command is refused there.
        _ => {
            match items::made(command, rest, seed, (reader, store), &ledger)? {
                Traded::Note(made) => (to, spent, swap) = *made,
                Traded::Thing(made) => return pass((seed, reader, store), (&ledger, &mut node, saved), *made),
                Traded::Bought(offer) => return sales::buy(seed, reader, store, (&ledger, &mut node, saved), &offer),
                Traded::Open(made) => return public_sent(reader, store, (&ledger, &mut node, saved), made),
            }
            to.first().map_or((0, own), |(address, amount, _)| (*amount, address.owner))
        }
    };
    // A saving is two notes: the saved one and the pointer to it. A swap's lock has a pointer too.
    let locks = swap.is_some_and(|swap| !matches!(swap, wallet::Swap::Claim(_)));
    let pays = to.len() + 2 * usize::from(backup.is_some()) + usize::from(locks);
    let open = tx::open_bytes(0, 0, t_to.len(), height) + bond.as_ref().map_or(0, |_| tx::POST);
    let room = if command == "pay" { ledger.room(pays, amount) } else { pays };
    // A payment goes in as many transactions as its notes need; one that does more than pay goes in one.
    let parted = matches!(command, "pay" | "unshield");
    let amounts: Vec<u64> = if to.len() > 1 { to.iter().map(|(_, amount, _)| *amount).collect() } else { vec![amount] };
    // Room is made beside one payee alone, whose payment then goes in one part: what fills it is no payee.
    to.resize(to.len() + room - pays, (keys::address(seed, 0), 0, [0; note::MEMO]));
    let mut parts = if matches!(command, "shield" | "shield-to") {
        shielding(seed, reader, &ledger, rest, &to)?
    } else {
        let chosen = chosen(&ledger, spent.as_ref(), (room, open), &amounts, parted)?;
        chosen.into_iter().map(|of| Part::new(of, &to, &t_to)).collect()
    };
    if DRY.get().is_some() {
        println!("{}", wallet::coins(total(parts.iter().map(|part| part.fee))?));
        return Ok(vec![]);
    }
    // A saved note is taken or saved again whole, less the fee.
    if let (Some((coin, _)), [part]) = (spent, &mut parts[..]) {
        part.amount = coin.note.value.checked_sub(part.fee).ok_or_else(|| Error::other("too little"))?;
    }
    let mut once = Some((swap, backup.as_ref().map(|backup| (backup, parts[0].amount)), bond, None));
    each(
        parts,
        |part| part.amount,
        |part| {
            // Of several paid in parts, each part pays one: it is that one's in the list of payments.
            let (owner, memo) = match &part.to[..] {
                [(address, _, memo)] if amounts.len() > 1 => (address.owner, *memo),
                _ => (owner, memo),
            };
            let carried = once.take().unwrap_or_default();
            paying((seed, reader, store), (&ledger, &mut node, saved.clone()), part, carried, (owner, memo))
        },
    )
}

/// Sends each transaction of a payment by `send`, `paid` what each pays, saying which of how many: their IDs. One
/// that fails after others went, or that may have left with others still to go, is [`Partly`].
fn each<T>(
    parts: Vec<T>,
    paid: impl Fn(&T) -> u64,
    mut send: impl FnMut(T) -> io::Result<Digest>,
) -> io::Result<Vec<Digest>> {
    let (count, mut ids) = (parts.len(), vec![]);
    let left: Vec<u64> = parts.iter().map(paid).collect();
    for part in parts {
        if count > 1 {
            say(&format!("payment {} of {count}", ids.len() + 1));
            // The app counts the parts by this.
            if !ids.is_empty() {
                serve::step("proving");
            }
        }
        match send(part) {
            Ok(id) => ids.push(id),
            Err(e) => {
                let gone = matches!(e.get_ref(), Some(inner) if inner.is::<Waits>());
                if count == 1 || ids.is_empty() && !gone {
                    return Err(e);
                }
                let (at, why) = (ids.len(), e.to_string());
                let waits = if gone { left[at] } else { 0 };
                let left = left[at + usize::from(gone)..].iter().sum();
                return Err(Error::new(e.kind(), Partly { ids, count, waits, left, why }));
            }
        }
    }
    Ok(ids)
}

/// Why the sending of a payment ended where the payment may have left all the same: the wallet keeps it and may send it
/// again, so it is not to be paid anew ([`handed`]).
#[derive(Debug)]
struct Waits(String);

impl std::fmt::Display for Waits {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Waits {}

/// A payment of several transactions that stopped part way: those sent stand, and what is left was not paid.
#[derive(Debug)]
pub(crate) struct Partly {
    /// The IDs of those sent.
    pub(crate) ids: Vec<Digest>,
    /// How many there were to send.
    pub(crate) count: usize,
    /// What the one that failed pays, if it may have left ([`Waits`]).
    pub(crate) waits: u64,
    /// What the rest would have paid: the last of those to be paid, for they are paid in the order given.
    pub(crate) left: u64,
    /// Why the next failed.
    pub(crate) why: String,
}

impl std::fmt::Display for Partly {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (sent, count, left, why) = (self.ids.len(), self.count, wallet::coins(self.left), &self.why);
        write!(f, "{sent} of {count} payments sent, and they stand; ")?;
        if self.waits > 0 {
            write!(f, "{} NLZ may have been sent and is not to be paid again yet; ", wallet::coins(self.waits))?;
        }
        write!(f, "{left} NLZ not sent: {why}")
    }
}

impl std::error::Error for Partly {}

/// One transaction of a payment ([`send`]): its notes, the public coins it shields, whom it pays, its fee and what it
/// pays.
struct Part<'a> {
    /// The notes spent.
    coins: Vec<wallet::Spent<'a>>,
    /// The public coins shielded.
    public: Vec<wallet::Public>,
    /// The addresses paid, each with what it is paid and its memo.
    to: Vec<(keys::Address, u64, [u8; note::MEMO])>,
    /// What is paid in the open.
    t_to: Vec<TOutput>,
    /// The fee.
    fee: u64,
    /// What it pays: a shielding's coins less their change and the fee.
    amount: u64,
}

impl<'a> Part<'a> {
    /// The transaction of the notes `chosen`, of a payment to `to` and in the open to `t_to`. One for a single payee pays
    /// it what the part holds.
    fn new(
        (coins, fee, amount, payee): Chosen<'a>,
        to: &[(keys::Address, u64, [u8; note::MEMO])],
        t_to: &[TOutput],
    ) -> Self {
        let paid = |value: u64| if payee.is_some() { amount } else { value };
        let to = match payee {
            Some(at) => to.get(at).map(|(address, _, memo)| (address.clone(), amount, *memo)).into_iter().collect(),
            None => to.to_vec(),
        };
        let t_to = t_to.iter().map(|out| TOutput { value: paid(out.value), t_addr: out.t_addr }).collect();
        Part { coins, public: vec![], to, t_to, fee, amount }
    }
}

/// What a payment does beside paying: a swap, a saving, a bond posted, a token or an object passed on.
type Beside<'a> =
    (Option<wallet::Swap>, Option<(&'a keys::Address, u64)>, Option<wallet::Posting>, Option<wallet::Passing>);

/// Sends the transaction that passes a token or an object on, or puts it up for sale, as `items` made it: its ID.
fn pass(
    from: (&Seed, &Reader, &Path),
    followed: (&Ledger, &mut Node<TcpStream>, Option<Zeroizing<Vec<u8>>>),
    (part, (swap, passing), memo): items::Moved<'_>,
) -> io::Result<Vec<Digest>> {
    let owner = part.to.first().map_or_else(|| keys::address(from.0, 0).owner, |(address, ..)| address.owner);
    if let wallet::Passing::Entering(asset) = &passing {
        know(&from.1.key, from.2, vec![asset.clone()])?;
    }
    Ok(vec![paying(from, followed, part, (swap, None, None, Some(passing)), (owner, memo))?])
}

/// Makes `part` of a payment to `owner` from `ledger`, with what it does [`Beside`], proves it, keeps it in the store
/// `saved` was read from and sends it by `node`: its ID.
fn paying(
    (seed, reader, store): (&Seed, &Reader, &Path),
    (ledger, node, saved): (&Ledger, &mut Node<TcpStream>, Option<Zeroizing<Vec<u8>>>),
    part: Part<'_>,
    (swap, save, bond, passing): Beside<'_>,
    (owner, memo): (Digest, [u8; note::MEMO]),
) -> io::Result<Digest> {
    let Part { coins, public, to, t_to, fee, amount } = part;
    let (height, t_in) = (ledger.end.height, wallet::total(&public).ok_or(ErrorKind::InvalidData)?);
    let pay = Payment { coins: &coins, public: &public, to: &to, t_to, fee, swap, save, bond, passing };
    let anchor = ledger.anchor_of(coins.first().map_or(ledger.newest(), |(coin, _)| coin.pool));
    let deed = Deed::of(ledger, &pay);
    let (tx, witness) = wallet::spend(seed, pay, anchor, height, *random()?)
        .ok_or_else(|| Error::other("the coins do not make this payment"))?;
    if matches!(swap, Some(wallet::Swap::Claim(_))) {
        swap::admitted(&tx, height, ledger.scale())?;
    }
    say(&format!("paying {} and a fee of {}; proving", wallet::coins(amount), wallet::coins(fee)));
    let paid = Paid::sent(tx.nullifiers[0], owner, (amount, fee, height), memo);
    let paid = listing(Paid { id: Some(tx.id()), public: !public.is_empty(), deed, ..paid }, &to);
    let lot = random()?;
    let tx = proven(node, &lot, tx, t_in, &witness)?;
    let nonce = stamp(&tx);
    let watched = (saved, ledger.t_addrs.clone(), ledger.bond_addrs.clone());
    handed(reader, store, watched, (node, tx, nonce, *lot), height, paid)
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
    if tx.proof.is_empty() {
        return Err(Error::other("the proof did not come out right: nothing was sent, and it can be paid again"));
    }
    say("proven; stamping and sending");
    if SERVING.get().is_some() {
        eprintln!("proven; stamping and sending");
    }
    serve::step("sending");
    Ok(tx)
}

/// Keeps `tx`, made at `height` with the payments `paid`, and sends it under the stamp `nonce`: its ID. Kept first, so one
/// lost on its way, or cut off as it left, is sent again and its notes pay for no other. Whatever the answer once it has
/// left, they wait: a retry with other notes could pay twice. Only a path not drawn, or a payment no packet holds,
/// means nothing left, and then it is as if it had not been made. One the store lists already, which a site brought a
/// second time, stays as the first sending left it. The store is `saved` as it was read, and watches the addresses
/// given. `lot` draws the relays it goes by.
fn handed(
    reader: &Reader,
    store: &Path,
    (saved, t_addrs, bond_addrs): (Option<Zeroizing<Vec<u8>>>, Vec<TAddr>, Vec<TAddr>),
    (node, tx, nonce, lot): (&mut Node<TcpStream>, tx::Tx, u64, [u8; 32]),
    height: u64,
    paid: Vec<Paid>,
) -> io::Result<Digest> {
    let (id, sending) = (tx.id(), wallet::Sent::of(&tx, height));
    let viewer = || reader.viewer.clone();
    let kept = saved.and_then(|saved| Ledger::decode(viewer(), &saved));
    // The store is of an earlier block, or of none yet.
    let mut kept = kept.unwrap_or_else(|| Ledger::new(viewer()));
    (kept.t_addrs, kept.bond_addrs) = (t_addrs, bond_addrs);
    (kept.change_addrs, kept.given) = rpc::lock(&reader.change).clone();
    // By its ID: one made anew from the note of one that ran out has that one's key, and the store may list it yet.
    let first = kept.sent.iter().all(|sent| sent.id != Some(id));
    if first {
        kept.sent.push(sending.clone());
        kept.paid.extend(paid);
    }
    let bytes = tx.encode();
    save(&reader.key, store, &kept.encode(), Saving::Sent(&sending))?;
    alone(store, || {
        // Approved again it is signed anew: the same by its ID, not by its bytes.
        let other = |kept: &Vec<u8>| tx::Tx::decode(kept).is_none_or(|kept| kept.id() != id);
        let others = unmined(&reader.key, store).into_iter().filter(other);
        keep(&reader.key, store, &others.chain([bytes.clone()]).collect::<Vec<_>>())
    })?;
    match node.stamped(tx, nonce, lot) {
        Ok(()) => sent(node),
        Err(e) => {
            if !(first && e.to_string().starts_with("relays:")) {
                return Err(Error::new(e.kind(), Waits(e.to_string())));
            }
            kept.unsend(&sending);
            save(&reader.key, store, &kept.encode(), Saving::Back(&sending))?;
            alone(store, || {
                let left: Vec<_> = unmined(&reader.key, store).into_iter().filter(|kept| *kept != bytes).collect();
                keep(&reader.key, store, &left)
            })?;
            return Err(e);
        }
    }
    Ok(id)
}

/// The transactions the wallet sent and has not seen mined, as it keeps them sealed beside the store.
fn unmined(key: &Digest, store: &Path) -> Vec<Vec<u8>> {
    let kept = std::fs::read(store.with_extension("sent"))
        .ok()
        .and_then(|sealed| wallet::stored(key, wallet::Kept::Sent, &sealed));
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
    let sealed = wallet::store(key, wallet::Kept::Sent, &txs.iter().flat_map(sized).collect::<Vec<u8>>(), *random()?);
    replace(store, &file, &sealed)
}

/// The payments this run sent again, each by its key with the height it was sent again at.
static RESENT: std::sync::Mutex<Vec<(Digest, u64)>> = std::sync::Mutex::new(vec![]);

/// The stamp of `tx` ([`mempool::stamp`]), with the time it took told where times are asked for.
pub(crate) fn stamp(tx: &tx::Tx) -> u64 {
    #[cfg(feature = "ask-times")]
    let began = wallet::unix();
    let nonce = mempool::stamp(tx);
    #[cfg(feature = "ask-times")]
    eprintln!("ASKTIMES stamp {began:.3} {:.3}", wallet::unix());
    nonce
}

/// Sends again by `node`, which read from one of the nodes at `at`, each payment kept that `ledger` shows waiting
/// `AGAIN` blocks after it was sent, or the blocks of `route::HELD` for a private one, then at waits that grow by half of its age, and keeps no longer those that are
/// mined or can be no longer. One not sent again is told and stops nothing: it waits as before. One being cancelled
/// is not sent again: its cancel is.
fn again(key: &Digest, store: &Path, ledger: &Ledger, (node, at): (&mut Node<TcpStream>, &str)) -> io::Result<()> {
    // Not after a reading that went straight to a node away from this computer, which would see a payment follow it:
    // the next reading by a path sends it.
    if node.path.is_empty() && !at.split(',').all(local) && DIRECT.get().is_none() {
        return Ok(());
    }
    let kept = unmined(key, store);
    let mut waiting = vec![];
    for bytes in &kept {
        let Some(tx) = tx::Tx::decode(bytes) else { continue };
        let key = tx.nullifiers.first().copied().unwrap_or_else(|| tx.id());
        // By its ID where one was kept: another made of the same note has its key.
        let id = tx.id();
        let is = |sent: &&wallet::Sent| sent.id.map_or(sent.key == key, |of| of == id);
        let Some(at) = ledger.sent.iter().find(is).map(|sent| sent.at) else { continue };
        waiting.push(bytes.clone());
        // A payment asked for goes before one sent again, which the next following sends.
        if NEXT.load(std::sync::atomic::Ordering::Relaxed) || ledger.cancelled(&key) {
            continue;
        }
        let height = ledger.end.height;
        let mut resent = RESENT.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let before = resent.iter().rev().find(|(of, _)| *of == key).map(|(_, last)| *last);
        let last = before.unwrap_or(at);
        // A private payment may be held by its three relays for up to `route::HELD` seconds: sent again before that, a
        // second copy would go by other relays while the first still waits, and show its sender to another first relay.
        let wait = if tx.shielded() { AGAIN.max(u64::from(route::HELD).div_ceil(chain::TARGET) + 1) } else { AGAIN };
        if last + wait.max(last.saturating_sub(at) / 2) <= height {
            resent.retain(|(of, _)| *of != key);
            resent.push((key, height));
            drop(resent);
            say(&format!("a payment sent at block {at} is not mined: sending it again"));
            // From its second sending again on it goes by the reserve, the first kept relay being maybe what drops it;
            // never by none kept, which would draw a fourth.
            let (lot, firsts) = (random()?, node.firsts.clone());
            let reserve = before.is_some() && firsts.len() > 1;
            if reserve {
                node.firsts.remove(0);
            }
            let mut sent = node.send(tx, *lot);
            node.firsts = firsts;
            // With the reserves down it goes by the first once more, which saw it from here already: it shows it
            // nothing new, and the payment is not held up for as long as they are down.
            // Its own randomness: a packet wrapped twice from one seed would repeat the first's inner layers.
            if reserve
                && sent.is_err()
                && let (Some(tx), Ok(lot)) = (tx::Tx::decode(bytes), random::<32>())
            {
                sent = node.send(tx, *lot);
            }
            if let Err(e) = sent {
                say(&format!("not sent again, and it still waits and may yet be mined: {e}"));
            }
        }
    }
    if waiting.len() == kept.len() {
        return Ok(());
    }
    // Read again under the lock: what another program sent since, or lists as sent, is not this view's to drop.
    alone(store, || {
        let listed = std::fs::read(store).ok().and_then(|sealed| wallet::stored(key, wallet::Kept::View, &sealed));
        let listed = listed.and_then(|stored| Ledger::sent_keys(&stored)).unwrap_or_default();
        let held = |bytes: &Vec<u8>| {
            let key = tx::Tx::decode(bytes).map(|tx| tx.nullifiers.first().copied().unwrap_or_else(|| tx.id()));
            waiting.contains(bytes) || !kept.contains(bytes) || key.is_some_and(|key| listed.contains(&key))
        };
        let left: Vec<_> = unmined(key, store).into_iter().filter(held).collect();
        keep(key, store, &left)
    })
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
    let (ledger, mut node, _) = follow(None, ledger, false, (node, false), randomx::work_on(wallet::checkers()))?;
    let mut forms = BTreeMap::new();
    for shown in &shown {
        let thing = &shown.thing;
        let mut form = |id| forms.entry(id).or_insert_with(|| node.asset(&id).ok().flatten()).clone();
        let with = if thing.amount == 0 { "" } else { &format!(" with {}", items::noted(thing, form(thing.asset))) };
        let held =
            if ledger.sought.contains(&(shown.position, shown.cm())) { "not on the chain" } else { "on the chain" };
        let paid = to
            .as_ref()
            .map_or("", |to| if to.owner == shown.owner { ", the address given" } else { ", another address" });
        println!("{}{with} to {}{paid} at place {}: {held}", coins(shown.value), tag(&shown.owner), shown.position);
    }
    println!("read to block {}", ledger.end.height);
    Ok(())
}

/// The secret (`s`) or lock (`k`) of a payment through a relay whose text is in `file`.
fn lock_in(kind: char, file: &str) -> io::Result<[u8; 32]> {
    Ok(wallet::lock_parse(kind, std::fs::read_to_string(file)?.trim()).ok_or(ErrorKind::InvalidInput)?)
}

/// The shieldings `shield` makes ([`wallet::shieldings`]), or with `to` the one `shield-to` makes ([`shielded`]):
/// with no amount, or `all`, the coins of one address
/// (`rest`'s first, or the one that holds most) that one transaction takes; with an amount, that address's coins and
/// then those of the others that hold most, each transaction of one address, the change of the last left in the open
/// at an address of its own. Coins a payment sent still spends are left.
fn shielding<'a>(
    seed: &Seed,
    reader: &Reader,
    ledger: &Ledger,
    rest: &[&str],
    to: &[(keys::Address, u64, [u8; note::MEMO])],
) -> io::Result<Vec<Part<'a>>> {
    if !to.is_empty() {
        return Ok(vec![shielded(seed, reader, ledger, to.to_vec())?]);
    }
    let (loose, scale) = (ledger.loose().cloned().collect::<Vec<wallet::Public>>(), ledger.scale());
    let address = match rest.first() {
        Some(index) => number(index)?,
        None => wallet::fullest(&loose, scale).ok_or_else(|| short(ledger))?,
    };
    let amount = rest.get(1).filter(|amount| **amount != "all").map(|amount| units(amount)).transpose()?;
    let parts = wallet::shieldings(&loose, address, amount, ledger.end.height, scale).ok_or_else(|| short(ledger))?;
    let part = |(public, fee, value): (Vec<wallet::Public>, u64, u64)| {
        let t_to = if value > 0 { vec![TOutput { value, t_addr: reader.fresh(seed, ledger)? }] } else { vec![] };
        let held = wallet::total(&public).and_then(|held| held.checked_sub(value)?.checked_sub(fee));
        let amount = held.ok_or(ErrorKind::InvalidData)?;
        Ok(Part { coins: vec![], public, to: vec![], t_to, fee, amount })
    };
    parts.into_iter().map(part).collect()
}

/// The one transaction `shield-to` makes: the public coins [`wallet::gather`] takes pay each of `to` its note, their
/// change in the open at an address never used.
fn shielded<'a>(
    seed: &Seed,
    reader: &Reader,
    ledger: &Ledger,
    to: Vec<(keys::Address, u64, [u8; note::MEMO])>,
) -> io::Result<Part<'a>> {
    let amount =
        to.iter().try_fold(0u64, |sum, (_, amount, _)| sum.checked_add(*amount)).ok_or(ErrorKind::InvalidInput)?;
    let loose: Vec<wallet::Public> = ledger.loose().cloned().collect();
    let gathered = wallet::gather(&loose, amount, to.len(), ledger.end.height, ledger.scale());
    // Enough in all, and too little in the coins of one transaction, which is all the notes of `to` go in.
    let (height, scale) = (ledger.end.height, ledger.scale());
    let short = || match wallet::public_parts(&loose, amount, height, scale) {
        Some(_) => Error::other(format!(
            "too little in as many public coins as one payment takes, which send {} NLZ at most now: shield them first \
             to send more",
            coins(wallet::at_most(&loose, to.len(), height, scale))
        )),
        None => short(ledger),
    };
    let (public, fee) = gathered.ok_or_else(short)?;
    let change = wallet::total(&public).and_then(|held| held.checked_sub(amount)?.checked_sub(fee));
    let change = change.ok_or(ErrorKind::InvalidData)?;
    let t_to = if change > 0 { vec![TOutput { value: change, t_addr: reader.fresh(seed, ledger)? }] } else { vec![] };
    Ok(Part { coins: vec![], public, to, t_to, fee, amount })
}

/// Pays `amount` to the public address in `file` from the wallet's public coins, in the open, the change to
/// an address never used, and lists it under that ID, which it returns.
fn public_pay(
    seed: &Seed,
    reader: &Reader,
    store: &Path,
    followed: Followed,
    file: &str,
    amount: &str,
) -> io::Result<Vec<Digest>> {
    let (ledger, mut node, saved) = followed;
    let made = public_made(seed, reader, &ledger, file, amount)?;
    serve::step("sending");
    public_sent(reader, store, (&ledger, &mut node, saved), made)
}

/// The payment [`public_pay`] makes from `ledger`, signed and stamped, with what lists it: all that needs no store,
/// so a payment can be made while a following under way ends. One that one transaction cannot hold goes in several
/// ([`wallet::public_parts`]).
pub(crate) fn public_made(
    seed: &Seed,
    reader: &Reader,
    ledger: &Ledger,
    file: &str,
    amount: &str,
) -> io::Result<Vec<(tx::Tx, u64, Paid)>> {
    let (to, amount) = (t_address(file)?, open_units(amount)?);
    let loose: Vec<wallet::Public> = ledger.loose().cloned().collect();
    let parts = wallet::public_parts(&loose, amount, ledger.end.height, ledger.scale()).ok_or_else(|| short(ledger))?;
    let made = |(coins, fee, amount): (Vec<wallet::Public>, u64, u64)| {
        let change = wallet::total(&coins).ok_or(ErrorKind::InvalidData)? - amount - fee;
        let mut outputs = vec![TOutput { value: amount, t_addr: to }];
        if change > 0 {
            outputs.push(TOutput { value: change, t_addr: reader.fresh(seed, ledger)? });
        }
        let tx = wallet::pay(seed, &coins, outputs, None, fee, ledger.end.height, *random()?)
            .ok_or_else(|| Error::other("the coins do not make this payment"))?;
        say(&format!("paying {} and a fee of {} in the open", wallet::coins(amount), wallet::coins(fee)));
        let (key, at, owner, memo) = (tx.id(), ledger.end.height, listed(&to), [0; note::MEMO]);
        let paid = Paid { open: true, ..Paid::sent(key, owner, (amount, fee, at), memo) };
        let nonce = stamp(&tx);
        Ok((tx, nonce, paid))
    };
    parts.into_iter().map(made).collect()
}

/// Keeps and sends the payments [`public_made`] made from `ledger`, whose store was `saved`: their IDs.
pub(crate) fn public_sent(
    reader: &Reader,
    store: &Path,
    (ledger, node, saved): (&Ledger, &mut Node<TcpStream>, Option<Zeroizing<Vec<u8>>>),
    made: Vec<(tx::Tx, u64, Paid)>,
) -> io::Result<Vec<Digest>> {
    each(
        made,
        |(_, _, paid)| paid.amount,
        |(tx, nonce, paid)| {
            let watched = (saved.clone(), ledger.t_addrs.clone(), ledger.bond_addrs.clone());
            handed(reader, store, watched, (&mut *node, tx, nonce, *random()?), ledger.end.height, vec![paid])
        },
    )
}

/// Cancels the payment in the open whose ID is `id` in hex: pays one of its coins back to the wallet
/// ([`Ledger::cancels`]), at an address never used. The payment waits on until that is mined. Returns the ID of what
/// it sent.
fn cancel(seed: &Seed, reader: &Reader, store: &Path, followed: Followed, id: &str) -> io::Result<Digest> {
    let (ledger, mut node, saved) = followed;
    let key = ledger.sent.iter().map(|sent| sent.key).find(|key| release::hex(key) == id);
    let (coin, fee) = key
        .and_then(|key| ledger.cancels(&key))
        .ok_or_else(|| Error::other("no payment of that ID can be cancelled: `sent` lists those that can"))?;
    let back = TOutput { value: coin.value - fee, t_addr: reader.fresh(seed, &ledger)? };
    let tx = wallet::pay(seed, &[coin], vec![back], None, fee, ledger.end.height, *random()?)
        .ok_or_else(|| Error::other("the coin does not make this payment"))?;
    say(&format!("cancelling for a fee of {}", coins(fee)));
    let nonce = stamp(&tx);
    serve::step("sending");
    let watched = (saved, ledger.t_addrs.clone(), ledger.bond_addrs.clone());
    handed(reader, store, watched, (&mut node, tx, nonce, *random()?), ledger.end.height, vec![])
}

/// A number written as an argument.
fn number<T: std::str::FromStr>(text: &str) -> io::Result<T> {
    text.parse().map_err(|_| ErrorKind::InvalidInput.into())
}

/// An amount written in coins as an argument, in the smallest units.
fn units(text: &str) -> io::Result<u64> {
    wallet::amount(text).ok_or_else(|| Error::other("not an amount in NLZ"))
}

/// The amount `text` gives of a payment in the open, which is what an output holds at least.
fn open_units(text: &str) -> io::Result<u64> {
    let least = || Error::other(format!("a public payment is {} NLZ at least", coins(tx::LEAST)));
    units(text).and_then(|units| if units < tx::LEAST { Err(least()) } else { Ok(units) })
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

/// A line for the one running the command, on standard output. Nothing under `wallet serve`: its standard output is its
/// answers, and what it writes on standard error an app keeps in a plain file, where no item, amount or address of the
/// wallet's may stand.
fn say(line: &str) {
    if SERVING.get().is_none() {
        println!("{line}");
    }
}

/// The saved note at `place`, if no payment waiting to be mined spends it.
fn locked<'a>(ledger: &'a Ledger, place: &str) -> io::Result<(&'a wallet::Owned, [Digest; tree::DEPTH])> {
    let place: u64 = number(place)?;
    let found = ledger.free().find(|(coin, _)| coin.position == place && coin.note.swap().is_some());
    found.map(|(coin, path)| (coin, *path)).ok_or_else(|| Error::other("no locked note at that place"))
}

/// The payment `paid` as the list of payments sent keeps it: paid to several of `to`, once for each, the fee
/// with the first. What only fills a payment's room is no payment.
fn listing(paid: Paid, to: &[(keys::Address, u64, [u8; note::MEMO])]) -> Vec<Paid> {
    let paid_to: Vec<_> = to.iter().filter(|(_, amount, _)| *amount > 0).collect();
    let each = paid_to.iter().zip(0..).map(|((address, amount, memo), i)| {
        let fee = if i == 0 { paid.fee } else { 0 };
        Paid { owner: address.owner, amount: *amount, fee, memo: *memo, ..paid }
    });
    if paid_to.len() > 1 { each.collect() } else { vec![paid] }
}

/// The addresses a bond's changes may be signed at: those of `wallet::BONDS` that no bond names, one never used before
/// first, so nothing ties two bonds.
fn owners(ledger: &Ledger, waiting: &[tx::Bond]) -> Vec<TAddr> {
    let bonds = &ledger.relays.bonds;
    let held = |owner: &TAddr| {
        bonds.iter().any(|(_, bond)| bond.owner == *owner) || waiting.iter().any(|bond| bond.owner() == Some(*owner))
    };
    let free = ledger.bond_addrs.iter().filter(|owner| !held(owner));
    let used = |owner: &TAddr| ledger.signs.iter().any(|coin| ledger.signer(coin) == Some(owner));
    let mut free: Vec<TAddr> = free.copied().collect();
    free.sort_by_key(used);
    free
}

/// The bonds this wallet's transactions post or change that were sent and not seen mined: an address one of them names
/// is held, and a relay one posts for has its bond, as much as if it were mined.
fn sent_bonds(key: &Digest, store: &Path) -> Vec<tx::Bond> {
    unmined(key, store).iter().filter_map(|tx| tx::Tx::decode(tx)?.bond).collect()
}

/// The word of a relay (`node --word`) in the file `word`, or `word` itself, which an app hands over as it got it, for
/// the block at `height`.
fn claimed(word: &str, height: u64) -> io::Result<tx::Claim> {
    let found = wallet::claim_parse(word).or_else(|| wallet::claim_parse(std::fs::read_to_string(word).ok()?.trim()));
    let claim = found.ok_or_else(|| Error::other(format!("{word} holds no relay's word: node --word prints it")))?;
    if claim.end.is_some() && !(LINKS_FROM..).contains(&height) {
        return Err(Error::other("that word carries the relay's links, which no block takes yet"));
    }
    Ok(claim)
}

/// The height from which a word may carry the end of a relay's links: any in the tests.
const LINKS_FROM: u64 = if cfg!(test) { 1 } else { money::LINKS_FROM };

/// The bond `relay-bond` posts for the relay whose word is `word`: `amount`, whose changes the address signs that the
/// relay named, one of [`owners`], given beside it.
fn bonded(ledger: &Ledger, waiting: &[tx::Bond], word: &str, amount: &str) -> io::Result<(wallet::Posting, TAddr)> {
    let (claim, value) = (claimed(word, ledger.end.height)?, units(amount)?);
    let (bonds, least) = (&ledger.relays.bonds, ledger.relays.bond);
    // The chain sets the least each period; a period's end may raise it before the bond is mined.
    if value < least {
        return Err(Error::other(format!("a bond is {} at least this period", coins(least))));
    }
    if bonds.registered().iter().any(|(_, bond)| bond.name == claim.name()) {
        return Err(Error::other("that relay has a bond already"));
    }
    // One sent may be mined yet though the answer to its sending was lost: a second would be a second bond.
    if waiting.iter().any(|bond| bond.name() == Some(claim.name())) {
        return Err(Error::other("a bond for that relay was sent and waits for a block"));
    }
    let free = owners(ledger, waiting);
    if free.is_empty() {
        return Err(Error::other(format!("{} bonds are out: wait for one to end", wallet::BONDS.len())));
    }
    let owner = free.into_iter().find(|owner| claim.holds(owner));
    let owner = owner.ok_or_else(|| Error::other("the relay named no address of wallet relay-owners"))?;
    // A bond under the least at its end is returned in place of renewed, but where terms are short. The least of the
    // launch year is known ahead.
    let next = ledger.end.height.saturating_add(1);
    let end = next.saturating_add(coinbase::bonds::term(next)).next_multiple_of(money::WEEK);
    let then = money::bond_paused(end);
    if end < money::SHORT_FROM && end / money::WEEK < money::LAUNCH && value < then {
        say(&format!(
            "the least bond is {} now and {} when this one's term ends, at about block {end}: under that, with the \
             pay it earned, it is returned then and not renewed",
            coins(least),
            coins(then)
        ));
    }
    let place = (wallet::BONDS.start..).zip(&ledger.bond_addrs).find(|(_, held)| **held == owner);
    let (address, _) = place.ok_or(ErrorKind::InvalidData)?;
    Ok((wallet::Posting { claim, address, value }, owner))
}

/// What a posting puts beside its bond at the address that signs the bond's changes: a change is a transaction of its
/// own and pays its fee out of this, 64 times at the floor. Provisional.
const SIGNS: u64 = 64 * tx::STEP;

/// Changes this wallet's bond of a relay, in the open: `relay-end`, `relay-revoke` or `relay-rekey` with the relay's
/// name and the new relay's word. The bond's own address signs it and gets back what the fee leaves. Returns its ID.
fn changed(
    seed: &Seed,
    reader: &Reader,
    store: &Path,
    followed: Followed,
    command: &str,
    rest: &[&str],
) -> io::Result<Digest> {
    let (ledger, mut node, saved) = followed;
    let (change, owner, coin, fee) = change(&ledger, command, rest)?;
    let back = vec![TOutput { value: coin.value - fee, t_addr: owner }];
    let back = back.into_iter().filter(|out| out.value > 0).collect();
    let tx = wallet::pay(seed, &[coin], back, Some(change), fee, ledger.end.height, *random()?)
        .ok_or_else(|| Error::other("the coins do not make this payment"))?;
    say(&format!("changing the bond of {}, with a fee of {}", rest[0], coins(fee)));
    let at = ledger.end.height;
    let paid = Paid { open: true, ..Paid::sent(tx.id(), listed(&owner), (0, fee, at), [0; note::MEMO]) };
    let nonce = stamp(&tx);
    handed(
        reader,
        store,
        (saved, ledger.t_addrs, ledger.bond_addrs),
        (&mut node, tx, nonce, *random()?),
        at,
        vec![paid],
    )
}

/// The change `command` makes to this wallet's bond of the relay named first in `rest`, the address that signs it and
/// the coin there that pays its fee, which is last.
fn change(ledger: &Ledger, command: &str, rest: &[&str]) -> io::Result<(tx::Bond, TAddr, wallet::Public, u64)> {
    let name = relay_name(rest[0])?;
    // Two may bear one name once one of them is revoked: the live one is meant.
    let own = ledger.bonds().filter(|(_, bond)| bond.name == name && !bond.returning);
    let (at, bond) = own
        .max_by_key(|(_, bond)| bond.live())
        .ok_or_else(|| Error::other("this wallet holds no bond of that relay"))?;
    let change = match rest {
        _ if command == "relay-end" && (bond.leaving || bond.revoked) => {
            return Err(Error::other(format!("that bond ends already, at block {}", bond.end)));
        }
        _ if command == "relay-revoke" && bond.revoked => return Err(Error::other("that relay is revoked already")),
        _ if command == "relay-end" => tx::Bond::Leave(*at),
        [_, new] => {
            let claim = claimed(new, ledger.end.height)?;
            let its_own = bond.live() && claim.name() == bond.name;
            if !its_own && ledger.relays.bonds.registered().iter().any(|(_, bond)| bond.name == claim.name()) {
                return Err(Error::other("the new relay has a bond already"));
            }
            if its_own && (claim.until <= bond.top.1 || claim.end.is_none() && bond.links.is_some()) {
                return Err(Error::other("this bond has that word or a later one: node --word prints another"));
            }
            if !claim.holds(&bond.owner) {
                let owner = wallet::t_text(&bond.owner);
                return Err(Error::other(format!("the new relay must name {owner}, where this bond is held")));
            }
            tx::Bond::Rename(*at, claim)
        }
        _ => tx::Bond::Revoke(*at),
    };
    let waits = |paid: &Paid| paid.open && ledger.waits(paid) && paid.owner == listed(&bond.owner);
    if ledger.paid.iter().any(waits) {
        return Err(Error::other("a change of that bond is still waiting to be mined"));
    }
    let open = tx::open_bytes(1, 1, 1, ledger.end.height) + change.encode().len();
    let fee = wallet::fee_at(0, 0, open, ledger.scale()).ok_or(ErrorKind::InvalidData)?;
    // One coin, the largest: anyone can pay the address, so its coins may be many and small.
    let signs = ledger.signs.iter().filter(|coin| ledger.signer(coin) == Some(&bond.owner));
    let coin = signs.max_by_key(|coin| coin.value).filter(|coin| coin.value >= fee).cloned();
    let short = || {
        let (owner, fee) = (wallet::t_text(&bond.owner), coins(fee));
        Error::other(format!("too little to sign with: a coin of {fee} or more at {owner} pays the fee"))
    };
    let coin = coin.ok_or_else(short)?;
    let fee = fee + wallet::crumbs(coin.value - fee);
    Ok((change, bond.owner, coin, fee))
}

/// The relay's name `text` gives.
fn relay_name(text: &str) -> io::Result<[u8; 32]> {
    unhex(text).ok_or_else(|| Error::other("a relay's name is 64 hex digits"))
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
    Ok(keys::transparent(&*seed()?, watched(index)?))
}

/// The address `index`, if it is one the wallet looks for its coins at: what is paid to another is never seen.
fn watched(index: &str) -> io::Result<u32> {
    let index = number(index)?;
    if index >= ADDRESSES {
        let last = ADDRESSES - 1;
        return Err(Error::new(ErrorKind::InvalidInput, format!("the wallet reads addresses 0 to {last}")));
    }
    Ok(index)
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
    if args.get(pay).is_some_and(|command| command == "pay" || command == "shield-to")
        && args.get(pay + 5).is_some_and(|memo| memo == "-")
    {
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
    match given.split_once('\n').filter(|(_, sealed)| !sealed.trim().is_empty()) {
        Some((passphrase, sealed)) => wallet::unlock(sealed.trim(), passphrase)
            .map_err(|why| Error::new(ErrorKind::InvalidInput, why.to_string())),
        None => wallet::seed(&given).ok_or_else(|| ErrorKind::InvalidInput.into()),
    }
}

/// The view in `store`, sealed.
/// What a save is for, besides keeping what the store lists as sent and the view does not.
#[derive(Clone, Copy)]
enum Saving<'a> {
    /// A view read from the chain.
    View,
    /// A payment about to leave: refused if another program sent one from the same notes since its view was read.
    Sent(&'a wallet::Sent),
    /// A payment taken back, which nothing sent: it leaves the list.
    Back(&'a wallet::Sent),
}

/// Saves `view` as the store, with what the store lists as sent now and it does not ([`Ledger::merged`]), as `saving`
/// says. A store of this wallet's that cannot be read, as a newer program leaves one, is put aside first, as `unread`:
/// the payments it lists are nowhere else.
fn save(key: &Digest, store: &Path, view: &[u8], saving: Saving<'_>) -> io::Result<()> {
    alone(store, || {
        let stored = std::fs::read(store).ok().and_then(|sealed| wallet::stored(key, wallet::Kept::View, &sealed));
        if let (Saving::Sent(sent), Some(stored)) = (saving, &stored)
            && Ledger::spent_twice(view, stored, sent)
        {
            return Err(Error::other(TAKEN));
        }
        let gone = if let Saving::Back(sent) = saving { Some(sent) } else { None };
        let merged = stored.as_ref().and_then(|stored| Ledger::merged(view, stored, gone));
        if stored.is_some() && merged.is_none() {
            let aside = store.with_extension("unread");
            std::fs::copy(store, &aside)?;
            say(&format!(
                "the store is of a newer program: its list of payments sent is kept in {}, and one sent a short while \
                 ago may still be mined",
                aside.display()
            ));
        }
        replace(
            store,
            store,
            &wallet::store(key, wallet::Kept::View, merged.as_deref().map_or(view, |merged| &merged[..]), *random()?),
        )
    })
}

/// `then`, done while no other program, nor thread of this one, writes `store` or the files beside it: the app, the
/// program `start`'s moves and a command may all hold one wallet's store open at once.
fn alone<T>(store: &Path, then: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
    let lock =
        std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(store.with_extension("lock"))?;
    lock.lock()?;
    then()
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

/// [`chain`], read again with more addresses for change while there may be coins at some it did not look for, as of a
/// wallet read back from its words.
fn whole(seed: &Seed, reader: &Reader, store: &Path, nodes: &str, paying: bool) -> io::Result<Followed> {
    let mut followed = chain(reader, store, nodes, &[], paying)?;
    while followed.0.worn() {
        widened(&mut rpc::lock(&reader.change).0, seed, 2 * followed.0.change_addrs.len());
        followed = chain(reader, store, nodes, &[], paying)?;
    }
    Ok(followed)
}

/// Steps the view of a reading is to be past the store's to be saved, once relays make the blocks. Provisional.
const NEWER: u64 = 10;

/// The chain with the most work among those of the nodes at `nodes` as this wallet sees it, from the view in
/// `store` on; the link to the node that gave it; and the view now in the store, which is brought up to a little
/// before that chain's end. A node that does not answer, or whose chain breaks a rule, is passed over.
/// The transparent addresses watched are at least the first of `t_addrs`, all of them if the program gave more out.
fn chain(reader: &Reader, store: &Path, nodes: &str, t_addrs_out: &[TAddr], paying: bool) -> io::Result<Followed> {
    let mut saved =
        std::fs::read(store).ok().and_then(|sealed| wallet::stored(&reader.key, wallet::Kept::View, &sealed));
    // An address used at a site for the first time here may have been paid before: the store begins again.
    if reader.watch(store)? {
        let view = saved.as_ref().and_then(|saved| Ledger::decode(reader.viewer.clone(), saved));
        if let Some(view) = view {
            let view = view.again(wallet::birthday(store)).encode();
            save(&reader.key, store, &view, Saving::View)?;
            saved = Some(view);
        }
        site::looked(&reader.key, store)?;
    }
    let (work, mut most) = (randomx::work_on(wallet::checkers()), None::<(Ledger, Node<TcpStream>)>);
    let (mut behind, mut short, mut away) = (false, false, false);
    // The relays' own blocks have no work: of two chains with as much the one with more of them goes further.
    let far = |view: &Ledger| (view.end.total, view.ran.as_ref().map_or(0, |ran| ran.number));
    for at in nodes.split(',') {
        if halted() {
            return Err(Error::new(ErrorKind::Interrupted, "the wallet locked"));
        }
        let kept = saved.as_ref().and_then(|saved| Ledger::decode(reader.viewer.clone(), saved));
        let stored = kept.is_some();
        let mut ledger = kept.unwrap_or_else(|| Ledger::born(reader.viewer.clone(), wallet::birthday(store)));
        ledger = ledger.following(rules::kept(&reader.key, store)?, wallet::birthday(store));
        ledger.sites = Arc::clone(&reader.sites);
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
        let change = rpc::lock(&reader.change).0.clone();
        if change.len() > ledger.change_addrs.len() {
            // The last address known was paid, so what was read may have passed over coins at the ones after it.
            if ledger.worn() {
                ledger = ledger.again(wallet::birthday(store));
            }
            ledger.change_addrs = change;
        }
        // Once relays make the blocks each reading brings a view to save: one little newer than the store's is not
        // written, for a program that reads on every few seconds would write the store as often.
        let near = |view: &Ledger, from: u64| money::relays_make(from) && view.end.height < from + NEWER;
        let from = if stored { ledger.end.height } else { 0 };
        // Nothing below the release's work is saved, nor below a chain another node gave.
        let best = most.as_ref().map_or(RELEASE.1, |(most, _)| most.end.total);
        match follow(Some((&reader.key, store, best)), ledger, stored, (at, paying), &work) {
            Ok((ledger, node, settled)) if most.as_ref().is_none_or(|(most, _)| far(&ledger) > far(most)) => {
                if let Some(settled) = settled.filter(|_| !near(&ledger, from)) {
                    save(&reader.key, store, &settled, Saving::View)?;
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
                behind |= is_behind(&e);
                short |= e.to_string() == SHORT;
                away |= e.to_string() == wallet::AWAY;
                eprintln!("{at}: {e}");
            }
        }
    }
    // Every node behind the store is waited for: the store stays as it is, and the next reading asks again.
    let failed = if away {
        Error::other(wallet::AWAY)
    } else if behind {
        Error::new(ErrorKind::WouldBlock, "every node is behind this wallet")
    } else if short {
        Error::other(format!("every node that answered has {SHORT}"))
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
    (at, paying): (&str, bool),
    work: impl Fn(&[u8; 32], &[u8]) -> [u8; 32] + Sync,
) -> io::Result<Followed> {
    // No part of a reading is saved that has less work than the view it began from, or than `least`.
    let floor = store.map_or(0, |(.., least)| least).max(ledger.end.total);
    let store = store.map(|(key, store, _)| (key, store));
    // Halted before a path is built, whose relays are each a network wait.
    let halt = SERVING.get().map(|()| halted as fn() -> bool);
    if halt.is_some_and(|halted| halted()) {
        return Err(Error::new(ErrorKind::Interrupted, "the wallet locked"));
    }
    // Every link this reading goes by stops when the wallet locks, the one made when the relays do not answer too.
    let heeding = |mut node: Node<TcpStream>| {
        (node.checkpoint, node.halt, node.floor) = (RELEASE.0, halt, floor);
        node.reached = SERVING.get().map(|()| &REACHED);
        node.end = SERVING.get().map(|()| &END);
        // A phone's slower machine alone: 97 s of it for 1,900 blocks, reckoned.
        let phone = store.filter(|_| cfg!(target_os = "android"));
        node.sparing = phone.map(|(_, store)| store.with_extension("unworked"));
        // A long reading is saved as it goes: one stopped by a lock, or with the program, goes on from there.
        node.part = store.map(|(key, store)| {
            let (key, store) = (Zeroizing::new(*key), store.to_path_buf());
            Box::new(move |view: &[u8]| drop(save(&key, &store, view, Saving::View))) as wallet::Keep
        });
        node
    };
    // The relays as the view knew them when the reading began: one read again from the first block knows of none.
    let (relays, mut round) = (Registered::of(&ledger), Round::new(ledger.end.height));
    let by = |failed: &[[u8; 32]]| {
        let mut node = store.and_then(|(key, store)| by_relays(key, store, &relays, at, failed)).map(heeding)?;
        // A payment's reading goes round once, and gives the last of them its whole time.
        node.next = !paying || failed.len() + 1 < wallet::FIRSTS;
        Some(node)
    };
    // Past those it keeps, a reading goes by one drawn for it alone before it goes to the node; a payment's waits.
    let mut spares = vec![];
    let mut further = || {
        let (key, store) = store.filter(|_| !paying)?;
        spare(key, store, &relays, at, &mut spares).map(heeding)
    };
    let halted = || halt.is_some_and(|halted| halted());
    // Relays that restart together, as at an update, are back within a rest: a wallet that knows of any tries them once
    // more before it goes to the node.
    let mut linked = by(&[]);
    if linked.is_none() && !paying && store.is_some_and(|(key, store)| !named(key, store, &relays.0, at).is_empty()) {
        rest(halted)?;
        linked = by(&[]);
    }
    let mut node = linked.or_else(&mut further).map_or_else(|| straight(at, paying).map(heeding), Ok)?;
    let birthday = store.and_then(|(_, store)| wallet::birthday(store));
    let mut settled = loop {
        let settled = node.follow(&mut ledger, clock, &work);
        let Err(e) = &settled else { break settled };
        if e.kind() == ErrorKind::Interrupted {
            return Err(Error::new(ErrorKind::Interrupted, "the wallet locked"));
        }
        // A node behind the store is left as it is: no reading again, by no other way. Nor does one help a wallet that
        // was away for too long.
        if is_behind(e) || e.to_string() == wallet::AWAY {
            return Err(Error::new(e.kind(), e.to_string()));
        }
        let Some((first, _)) = node.path.first() else { break settled };
        eprintln!("the relays did not answer: {e}");
        // A block the ledger refused may have half changed it: it is read again from the first block.
        // Any other failure left it at the last block it took whole.
        let refused = e.kind() == ErrorKind::InvalidData;
        if refused {
            ledger = ledger.again(birthday);
        }
        round.fails(*first, ledger.end.height, refused);
        drop(node); // its link closed before the next is opened
        let most = if paying { std::time::Duration::ZERO } else { ROUND };
        let next = round.onward(by, most, halted)?.or_else(&mut further);
        node = next.map_or_else(|| straight(at, paying).map(heeding), Ok)?;
    };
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
        settled = node.follow(&mut ledger, clock, &work);
    }
    if settled.is_ok() {
        enough(&ledger, RELEASE.1)?;
    }
    // A payment goes by relays the chain registers, as this wallet followed it, and the next run reads by them.
    node.relays = ledger.relays.bonds.clone();
    (node.since, node.height, node.proxy) = (ledger.since(), ledger.end.height, TOR.get().cloned());
    match node.notices() {
        Ok(said) => node.hold(said),
        // Its first alone would else say which relays a payment goes by: it can keep the last's answer back.
        Err(_) => node.notices.clear(),
    }
    if let Some((key, store)) = store {
        node.firsts = remembered(key, store, &node)?;
        let unseen = !node.path.is_empty() || local(at);
        learn(key, store, &mut ledger, unseen.then_some(&mut node))?;
    }
    Ok((ledger, node, settled?))
}

/// The most tokens and objects a reading of the chain asks what they are: each question is a round trip, and anyone
/// may pay a wallet things it never heard of.
const LEARNT: usize = 4;

/// Gives `ledger` what the tokens and objects in its notes are: from the file beside the store, and from `node` those
/// not in it. `node` is `None` for a reading in the open: anyone can pay an address an object that is nowhere else,
/// and a node asked what it is would see the address of the computer the wallet is on. One not answered is asked for
/// again at the next reading, and so are those after it: each may take a quarter of a minute to fail.
fn learn(key: &Digest, store: &Path, ledger: &mut Ledger, node: Option<&mut Node<TcpStream>>) -> io::Result<()> {
    ledger.forms = forms(key, store);
    let Some(node) = node else { return Ok(()) };
    let contracts = ledger.contracts.iter().flat_map(|known| known.held.iter().map(|(_, coin)| coin));
    let held = ledger.notes.iter().chain(&ledger.backs).chain(contracts).map(|(coin, _)| &coin.note.thing);
    let known = |asset: &Digest| ledger.forms.iter().any(|form| form.id() == *asset);
    let unknown = held.filter(|thing| thing.amount > 0).map(|thing| thing.asset).filter(|asset| !known(asset));
    let unknown: BTreeSet<Digest> = unknown.collect();
    let learnt: Vec<_> = unknown.iter().take(LEARNT).map_while(|id| node.asset(id).ok()).flatten().collect();
    know(key, store, learnt)?;
    ledger.forms = forms(key, store);
    Ok(())
}

/// The tokens and objects the wallet knows, from the file beside `store`.
fn forms(key: &Digest, store: &Path) -> Vec<tx::Asset> {
    let sealed = std::fs::read(store.with_extension("forms")).ok();
    let kept = sealed.and_then(|sealed| wallet::stored(key, wallet::Kept::Forms, &sealed));
    kept.and_then(|kept| wallet::forms(&kept)).unwrap_or_default()
}

/// Keeps `new` with the tokens and objects the wallet knows: one it takes into a note itself is asked of nobody.
fn know(key: &Digest, store: &Path, new: Vec<tx::Asset>) -> io::Result<()> {
    let mut known = forms(key, store);
    let before = known.len();
    for asset in new {
        if known.iter().all(|form| form.id() != asset.id()) {
            known.push(asset);
        }
    }
    if known.len() == before {
        return Ok(());
    }
    let known: Vec<u8> = known.iter().flat_map(tx::Asset::encode).collect();
    std::fs::write(store.with_extension("forms"), wallet::store(key, wallet::Kept::Forms, &known, *random()?))
}

/// How long a reading that takes no block goes round the first relays the wallet keeps before it goes on by a spare
/// ([`SPARES`]) or from the node itself: longer than the minute a relay counts an address's questions for. Provisional.
const ROUND: std::time::Duration = std::time::Duration::from_secs(if cfg!(test) { 2 } else { 90 });

/// How long it rests between two rounds. Provisional.
const REST: std::time::Duration = std::time::Duration::from_millis(if cfg!(test) { 10 } else { 5_000 });

/// The first relays of a reading as they fail, whichever way: each is passed over until the others have failed too, and
/// then they are gone round again. A line that is down for a moment, or relays that have no room for this address's
/// questions, must not show the node who reads.
struct Round {
    failed: Vec<[u8; 32]>,
    /// Those by which a refused block came, whichever relay of the path made it: passed over in the round a taken block
    /// begins too.
    faulty: Vec<[u8; 32]>,
    /// Where the reading stood when the last one failed.
    height: u64,
    /// Since when it took no block, as far as its failures tell.
    since: std::time::Instant,
}

impl Round {
    /// Of a reading that begins at `height`.
    fn new(height: u64) -> Self {
        Self { failed: vec![], faulty: vec![], height, since: std::time::Instant::now() }
    }

    /// Notes that the reading failed by `first` and goes on from `height`. One that took a block begins its round and
    /// its time anew. One whose block was `refused` begins its time anew the first time alone: such blocks would keep
    /// it going for ever.
    fn fails(&mut self, first: [u8; 32], height: u64, refused: bool) {
        if refused {
            if self.faulty.is_empty() {
                self.since = std::time::Instant::now();
            }
            self.faulty.retain(|name| *name != first);
            self.faulty.push(first);
        } else if height > self.height {
            (self.failed, self.since) = (self.faulty.clone(), std::time::Instant::now());
        }
        self.height = height;
        if !self.failed.contains(&first) {
            self.failed.push(first);
        }
    }

    /// The link `by` gives to one of them past those that failed, or `None`, for a spare or the node itself, once the
    /// last round ended with no block taken for `most`.
    fn onward<N>(
        &mut self,
        by: impl Fn(&[[u8; 32]]) -> Option<N>,
        most: std::time::Duration,
        halted: impl Fn() -> bool,
    ) -> io::Result<Option<N>> {
        loop {
            if let Some(node) = by(&self.failed) {
                return Ok(Some(node));
            }
            if self.since.elapsed() >= most {
                return Ok(None);
            }
            rest(&halted)?;
            self.failed.clear();
        }
    }
}

/// Rests for [`REST`], or until the reading is `halted`.
fn rest(halted: impl Fn() -> bool) -> io::Result<()> {
    let began = std::time::Instant::now();
    while began.elapsed() < REST {
        if halted() {
            return Err(Error::new(ErrorKind::Interrupted, "the wallet locked"));
        }
        std::thread::sleep(REST / 50);
    }
    Ok(())
}

/// Why a passphrase is refused for a new seal.
const ASCII: &str = "a passphrase of letters, digits and signs on an English keyboard only";

/// Whether a following failed because the node is behind the wallet ([`Node::follow`]). A link's wait that ran out is
/// `WouldBlock` too on Linux and Android, but the system's own error.
fn is_behind(e: &Error) -> bool {
    e.kind() == ErrorKind::WouldBlock && e.raw_os_error().is_none()
}

/// The time a reading goes by: the clock's, and in tests no earlier than block 0's, which a release sets ahead of the
/// day it is built.
fn clock() -> u64 {
    if cfg!(test) { wallet::clock().max(chain::GENESIS_TIME) } else { wallet::clock() }
}

/// The checkpoint this release reads to and the least work it believes; none in tests, whose chains no release has seen.
const RELEASE: (Option<wallet::Checkpoint>, u128) =
    if cfg!(test) { (None, 0) } else { (chain::CHECKPOINT, chain::WORK) };

/// What a node's chain below the release's work is said to have.
const SHORT: &str = "a chain with less work than this release saw";

/// Refuses a chain with less total work than `least`, the release's (`chain::WORK`): forged after the checkpoint,
/// however well it reads, and none of it is believed, its relays included.
fn enough(ledger: &Ledger, least: u128) -> io::Result<()> {
    if ledger.end.total < least {
        return Err(Error::new(ErrorKind::InvalidData, SHORT));
    }
    Ok(())
}

/// Writes beside `store` what the next reading knows the relays by: the notices `node` holds, if any, the relays the
/// wallet knows (`wallet::known`) and the first ones it keeps, whose names it gives.
fn remembered(key: &Digest, store: &Path, node: &Node<TcpStream>) -> io::Result<Vec<[u8; 32]>> {
    let (now, read) = (wallet::clock(), firsts(key, store));
    let bytes = |relays: &[([u8; 32], u64)]| {
        relays.iter().flat_map(|(name, at)| [&name[..], &at.to_le_bytes()].concat()).collect::<Vec<u8>>()
    };
    if !node.notices.is_empty() {
        let notices = peer::Message::Relays(node.notices.clone()).encode();
        std::fs::write(beside(store), wallet::store(key, wallet::Kept::Relays, &notices, *random()?))?;
        let known = wallet::known(timed(key, store, "known", wallet::Kept::Known), &node.notices, &node.since, now);
        let sealed = wallet::store(key, wallet::Kept::Known, &bytes(&known), *random()?);
        replaced(store, "known", &sealed)?;
    }
    let kept = wallet::kept_firsts(read.clone(), &node.notices, &node.since, node.height, now, &*random::<32>()?);
    // Written only when they change, about once in 60 days.
    if kept != read {
        replaced(store, "firsts", &wallet::store(key, wallet::Kept::Firsts, &bytes(&kept), *random()?))?;
    }
    Ok(kept.into_iter().map(|(name, _)| name).collect())
}

/// Writes `bytes` as the file `<store>.<name>`, whole or not at all: one of the first relays left empty would draw
/// three new ones, which only the chain may cause, and one of those known would forget them.
fn replaced(store: &Path, name: &str, bytes: &[u8]) -> io::Result<()> {
    let (file, new) = (rpc::beside(store, name), rpc::beside(store, &format!("{name}.new")));
    let mut written = std::fs::File::create(&new)?;
    io::Write::write_all(&mut written, bytes)?;
    written.sync_all()?;
    drop(written);
    std::fs::rename(new, file)
}

/// The first relays the wallet keeps (`wallet::kept_firsts`), sealed beside `store`: none if there are none yet, as for a
/// wallet read back from its words.
fn firsts(key: &Digest, store: &Path) -> Vec<([u8; 32], u64)> {
    timed(key, store, "firsts", wallet::Kept::Firsts)
}

/// The names in the file `<store>.<file>`, sealed as `kind`, each with its time.
fn timed(key: &Digest, store: &Path, file: &str, kind: wallet::Kept) -> Vec<([u8; 32], u64)> {
    let file = std::fs::read(rpc::beside(store, file)).ok();
    let bytes = file.and_then(|sealed| wallet::stored(key, kind, &sealed)).unwrap_or_default();
    let one = |kept: &[u8; 40]| {
        (std::array::from_fn(|at| kept[at]), u64::from_le_bytes(std::array::from_fn(|at| kept[32 + at])))
    };
    bytes.as_chunks::<40>().0.iter().map(one).collect()
}

/// A view to pay by without the chain being read from the store on, and a link to the node at `at` (spec: "Wallets"),
/// or `None` to read first. With `open`, the view the last reading left, that one and the blocks since, if they are
/// few and the node's chain holds its last. Without, the one in `store`, as it is: unless it was saved at a block of
/// a step (`wallet::rounded`), whose root many wallets name; the relays the last run knew of give a path, or the node
/// is on this machine; and the node's chain is few enough blocks past it that its root stays an anchor until the
/// payment is mined. Nothing goes directly for want of a path.
fn kept(reader: &Reader, store: &Path, at: &str, open: Option<Ledger>) -> io::Result<Option<Followed>> {
    let saved = std::fs::read(store).ok().and_then(|sealed| wallet::stored(&reader.key, wallet::Kept::View, &sealed));
    let Some(stored) = saved.as_ref().and_then(|saved| Ledger::decode(reader.viewer.clone(), saved)) else {
        return Ok(None);
    };
    // The store begins again (`chain`) before anything is paid from it.
    if reader.watch(store)? {
        return Ok(None);
    }
    let (mut ledger, read) = match open {
        Some(mut open) => {
            // Another program may have paid from this store since.
            open.sent_since(&stored);
            (open, true)
        }
        None if wallet::rounded(&stored) => (stored, false),
        None => return Ok(None),
    };
    ledger.sites = Arc::clone(&reader.sites);
    // Each part's time on standard error, which the app may time: where a payment's wait goes is measured.
    let started = std::time::Instant::now();
    let mut node = match by_relays(&reader.key, store, &Registered::of(&ledger), at, &[]) {
        Some(node) => node,
        None if local(at) => connect(at)?,
        None => return Ok(None),
    };
    eprintln!("linked in {:.2} s", started.elapsed().as_secs_f64());
    let (asked, room) =
        (std::time::Instant::now(), if read { wallet::SETTLED } else { state::ANCHORS - 2 * wallet::SETTLED });
    let behind = node.behind(&ledger)?;
    eprintln!("the chain's end and the relays asked in {:.2} s", asked.elapsed().as_secs_f64());
    let Some(behind) = behind.filter(|behind| *behind <= room) else { return Ok(None) };
    if read && behind > 0 {
        let followed = std::time::Instant::now();
        node.halt = SERVING.get().map(|()| halted as fn() -> bool);
        node.follow(&mut ledger, wallet::clock, randomx::work_on(wallet::checkers()))?;
        eprintln!("{behind} blocks followed in {:.2} s", followed.elapsed().as_secs_f64());
    }
    // A store an earlier release saved holds no floor of this one's.
    enough(&ledger, RELEASE.1)?;
    node.relays = ledger.relays.bonds.clone();
    (node.since, node.height) = (ledger.since(), ledger.end.height);
    node.proxy = TOR.get().cloned();
    Ok(Some((ledger, node, saved)))
}

/// The file beside the store that keeps the relays' notices from the last run, sealed like the store.
fn beside(store: &Path) -> std::path::PathBuf {
    let mut name = store.as_os_str().to_owned();
    name.push(".relays");
    name.into()
}

/// The relays registered on a chain: their bonds, each one's name, owner and height (`Ledger::since`), and the height
/// they are read at.
struct Registered(coinbase::Bonds, Vec<([u8; 32], TAddr, u64)>, u64);

impl Registered {
    /// Those of the chain `ledger` read, as far as it did.
    fn of(ledger: &Ledger) -> Self {
        Self(ledger.relays.bonds.clone(), ledger.since(), ledger.end.height)
    }
}

/// A link to one of the relays the last run knew of, the questions to go by it and two more drawn from what it
/// says now: a relay's key for packets is new each time it starts. One that has not two thirds of the relays the wallet
/// knows ([`wallet::left_out`]) is passed over for the next; if none has, the one that has the most is gone by.
/// `None` if there are not three relays to go by ([`named`]). The first is none of `failed`.
fn by_relays(
    key: &Digest,
    store: &Path,
    Registered(relays, registered, height): &Registered,
    at: &str,
    failed: &[[u8; 32]],
) -> Option<Node<TcpStream>> {
    let (mut open, mut fewest) = (named(key, store, relays, at), None);
    let mut held: Vec<_> = timed(key, store, "known", wallet::Kept::Known).into_iter().map(|(name, _)| name).collect();
    held.retain(|name| registered.iter().any(|(of, ..)| of == name));
    if held.is_empty() {
        held = open.iter().map(|notice| keys::node_name(&notice.key)).collect();
    }
    let lot = random::<32>().ok()?;
    // The first relay sees this computer's address: one aged on the chain (`wallet::first`).
    let kept: Vec<_> = firsts(key, store).iter().map(|(name, _)| *name).collect();
    // The next kept relay only when one is not reached or gives no path, as a payment's.
    open.retain(|notice| !failed.contains(&keys::node_name(&notice.key)));
    // A spare that failed is none of those kept, and takes none of their turns.
    let tried = failed.iter().filter(|name| kept.is_empty() || kept.contains(name)).count();
    for _ in tried..wallet::FIRSTS {
        let Some(first) = wallet::first(open.clone(), &kept, registered, *height, &lot).into_iter().next() else {
            break;
        };
        match entered(&first, relays, registered, &lot, &held) {
            Some((node, None)) => return Some(node),
            Some((node, Some(out))) if fewest.as_ref().is_none_or(|(_, least)| out < *least) => {
                fewest = Some((node, out));
            }
            _ => {}
        }
        open.retain(|notice| notice.key != first.key);
    }
    fewest.map(|(node, _)| node)
}

/// The most first relays a reading draws past those the wallet keeps, once none of them answers. Provisional.
const SPARES: usize = 2;

/// A link to a first relay the wallet does not keep, for a reading by none of those it keeps: the node itself would see
/// who reads. It is apart from them and from `spares`, those this reading drew before, and joins these. The same ones
/// are drawn while the wallet keeps the same three, as far as they stand, so whoever cuts its line to the three again
/// and again does not make it draw again and again. `None` past [`SPARES`], or if no other is reached.
fn spare(
    key: &Digest,
    store: &Path,
    relays: &Registered,
    at: &str,
    spares: &mut Vec<[u8; 32]>,
) -> Option<Node<TcpStream>> {
    let Registered(bonds, registered, height) = relays;
    let open = named(key, store, bonds, at);
    let kept: Vec<_> = firsts(key, store).iter().map(|(name, _)| *name).collect();
    let lot = hash::hash(hash::Tag::Route, &[key, b"spare", &kept.concat()]);
    let lot = lot.first_chunk()?;
    while spares.len() < SPARES {
        let first = wallet::another(&[&kept[..], spares].concat(), &open, registered, *height, lot)?;
        spares.push(keys::node_name(&first.key));
        eprintln!("none of the relays this wallet keeps answers: reading by another");
        if let Some((mut node, _)) = random::<32>().ok().and_then(|lot| entered(&first, bonds, registered, &lot, &[])) {
            node.next = true;
            return Some(node);
        }
    }
    None
}

/// The notices of the last run that `relays` still stand behind: none if the node at `at` is on this machine, whose
/// reads no one else sees.
fn named(key: &Digest, store: &Path, relays: &coinbase::Bonds, at: &str) -> Vec<peer::Notice> {
    // A payment that goes to the node as it is (`--direct`) is read for there too: a link by relays ends at the first.
    if local(at) || DIRECT.get().is_some() {
        return vec![];
    }
    let kept = std::fs::read(beside(store)).ok().and_then(|bytes| wallet::stored(key, wallet::Kept::Relays, &bytes));
    match kept.and_then(|kept| peer::Message::decode(&kept)) {
        Some(peer::Message::Relays(notices)) => wallet::backed(notices, relays),
        _ => vec![],
    }
}

/// A link to the relay `first`, as a client's where it has no place for one more peer, the questions to go by it and
/// two more `relays` stand behind, drawn by `lot` from those it says now, apart by who owns them (`registered`). `None`
/// if it is not reached, ends both links, or says no such two. With it, what it leaves out of `held`.
fn entered(
    first: &peer::Notice,
    relays: &coinbase::Bonds,
    registered: &[([u8; 32], TAddr, u64)],
    lot: &[u8; 32],
    held: &[[u8; 32]],
) -> Option<(Node<TcpStream>, Option<usize>)> {
    let name = keys::node_name(&first.key);
    let link = || connect(&first.place.to_string()).and_then(|node| node.pinned(&name)).ok();
    let mut node = link()?;
    // A peer first, which hears the relays' words on payments (`Node::listen`): a client is told none.
    let said = node.notices().or_else(|e| {
        // One with no place for a peer ends the link: one that says nothing is not waited for twice.
        if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) {
            return Err(e);
        }
        node = link().ok_or(ErrorKind::NotConnected)?;
        node.client()?;
        node.notices()
    });
    #[cfg(feature = "ask-times")]
    let stood = wallet::unix();
    let said = wallet::backed(said.ok()?, relays);
    let out = wallet::left_out(&said, held);
    node.notices.clone_from(&said);
    let (own, on): (Vec<_>, Vec<_>) = said.into_iter().partition(|notice| keys::node_name(&notice.key) == name);
    let others: Vec<_> = on.into_iter().filter(|notice| wallet::apart(notice, first, registered)).collect();
    let on = wallet::draw(others.clone(), 2, registered, lot);
    if own.len() != 1 || on.len() != 2 {
        return None;
    }
    node.path = own.iter().chain(&on).map(|notice| (keys::node_name(&notice.key), notice.route)).collect();
    // A question the path is slow to answer goes once more by the same first relay and two of these.
    (node.others, node.since) = (others, registered.to_vec());
    node.arrives = Some(wallet::arrives);
    #[cfg(feature = "ask-times")]
    {
        node.stood = (stood, wallet::unix());
    }
    Some((node, out))
}

/// The link to the node at `at` itself, which it says on standard error unless that is this computer's. A reading a
/// payment goes out on never goes straight to a node away from this computer, unless the payment goes so too
/// (`--direct`): the node would see when this wallet pays. It goes by three relays, as `kept` does, or the payment
/// waits.
fn straight(at: &str, paying: bool) -> io::Result<Node<TcpStream>> {
    if paying && !local(at) && DIRECT.get().is_none() {
        return Err(Error::new(ErrorKind::NotConnected, NO_PATH));
    }
    if !local(at) {
        eprintln!("reading the chain from {at} itself");
    }
    connect(at)
}

/// The link a payment goes to the node by as it is: `node`, or, where that asks by relays and so ends at the first of
/// them, one to the first of `nodes` that answers.
fn itself(node: Node<TcpStream>, nodes: &str) -> io::Result<Node<TcpStream>> {
    let mut node = if node.path.is_empty() {
        node
    } else {
        let linked = nodes.split(',').find_map(|at| connect(at).ok());
        linked.ok_or_else(|| Error::new(ErrorKind::NotConnected, "no node answers"))?
    };
    node.direct = true;
    Ok(node)
}

/// Whether the node at `at`, `<address>` or `<address>=<name>`, is on this machine.
fn local(at: &str) -> bool {
    let address = at.split('=').next().unwrap_or(at).trim();
    let named = address.rsplit_once(':').is_some_and(|(host, _)| host.eq_ignore_ascii_case("localhost"));
    named || address.parse::<std::net::SocketAddr>().is_ok_and(|at| at.ip().is_loopback())
}

/// Set by `wallet fee`: a paying command stops once it knows its fee.
static DRY: std::sync::OnceLock<()> = std::sync::OnceLock::new();
/// Set by `wallet serve`, whose standard output is its answers alone.
static SERVING: std::sync::OnceLock<()> = std::sync::OnceLock::new();
/// Set by `wallet serve` when it locks: a chain being followed stops at its next block.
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
/// Set by `--direct`.
static DIRECT: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// Makes a release's checkpoint from the node at `at`, as `wallet::checkpoint` does: writes the state to `dir/state`
/// and prints the parts of `chain::CHECKPOINT` in hex and the work at the chain's last block (`chain::WORK`), or
/// writes nothing.
fn checkpoint(at: &str, dir: &Path) -> io::Result<()> {
    let viewer = wallet::Viewer::new(&[0; 32], ADDRESSES);
    let (there, work, state) =
        wallet::checkpoint(|| connect(at), &viewer, wallet::clock, randomx::work_on(wallet::checkers()))?;
    std::fs::write(dir.join("state"), &*state)?;
    let (height, id) = (there.last_height(), release::hex(&there.end.id));
    let state = release::hex(&hash::hash(hash::Tag::Checkpoint, &[&state]));
    println!("height {height}\nid {id}\nstate {state}\nwork {work}");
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
    // A node named as `<address>=<name>` must be that node.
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

    /// An empty folder for the test that names it. A test that fails leaves its own, which a later run by the same
    /// process number would begin with.
    pub fn folder(name: &str) -> std::path::PathBuf {
        let folder = std::env::temp_dir().join(format!("{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(&folder).unwrap();
        folder
    }

    /// The store is in its place whole and no second file is left, also where its folder cannot be synced: a payment
    /// told as not kept would be sent from it later. On Unix root can sync any folder, and is refused.
    #[test]
    fn a_store_is_replaced_whole_whether_or_not_its_folder_can_be_synced() {
        let folder = folder("replaced");
        let store = folder.join("store");
        for sealed in [&b"first"[..], b"2"] {
            replace(&store, &store, sealed).unwrap();
            assert_eq!(std::fs::read(&store).unwrap(), sealed);
        }
        #[cfg(unix)]
        {
            let mode =
                |mode| std::fs::set_permissions(&folder, std::os::unix::fs::PermissionsExt::from_mode(mode)).unwrap();
            mode(0o300);
            assert!(std::fs::File::open(&folder).is_err(), "as root this shows nothing: run it as another user");
            replace(&store, &store, b"third").unwrap();
            mode(0o700);
            assert_eq!(std::fs::read(&store).unwrap(), b"third");
        }
        assert!(!store.with_extension("new").exists());
        std::fs::remove_dir_all(folder).unwrap();
    }

    /// A chain with less work than the release saw is refused, whatever else it holds; one with as much is taken.
    #[test]
    fn a_chain_below_the_release_s_work_is_not_believed() {
        let mut ledger = Ledger::new(wallet::Viewer::new(&[0; 32], 1));
        ledger.end.total = 1_000;
        let refused = enough(&ledger, 1_001).unwrap_err();
        assert_eq!((refused.kind(), refused.to_string()), (ErrorKind::InvalidData, SHORT.into()));
        assert!(enough(&ledger, 1_000).is_ok() && enough(&ledger, 999).is_ok());
    }

    /// A payment to one, with room to spare, is listed as one payment, and one to two as two.
    #[test]
    fn what_fills_a_payments_room_is_listed_as_no_payment() {
        let listed = |amounts: &[u64]| {
            let to: Vec<_> =
                amounts.iter().map(|amount| (keys::address(&[6; 32], 0), *amount, [0; note::MEMO])).collect();
            listing(Paid::sent([1; 64], to[0].0.owner, (50, 3, 9), [0; note::MEMO]), &to).len()
        };
        assert_eq!([listed(&[50, 0]), listed(&[20, 30])], [1, 2]);
    }

    /// A part of a payment to several pays its own payee alone, with that one's memo, whatever fills the payment's room; a
    /// payment in one part keeps what fills it.
    #[test]
    fn a_part_pays_its_own_payee_and_none_of_what_fills_the_room() {
        let address = |seed: u8| keys::address(&[seed; 32], 0);
        let to =
            [(address(6), 20, [6; note::MEMO]), (address(7), 30, [7; note::MEMO]), (address(8), 0, [0; note::MEMO])];
        let paid = |payee| {
            let part = Part::new((vec![], 1, 5, payee), &to, &[]);
            part.to.iter().map(|(address, amount, memo)| (address.owner, *amount, memo[0])).collect::<Vec<_>>()
        };
        assert_eq!(paid(Some(1)), [(address(7).owner, 5, 7)]);
        assert_eq!(paid(None), [(address(6).owner, 20, 6), (address(7).owner, 30, 7), (address(8).owner, 0, 0)]);
    }

    /// Refused before any link is made: no relays file stands, and the node is away from this computer.
    #[test]
    fn a_reading_for_a_payment_never_goes_straight_to_a_remote_node() {
        let refused = straight("192.0.2.1:18555", true).err().unwrap();
        assert!(local("localhost:18555") && local("LOCALHOST:18555=ab") && local("[::1]:18555"));
        assert!(!local("localhost.example:18555") && !local("192.0.2.1:18555"));
        assert_eq!((refused.kind(), refused.to_string()), (ErrorKind::NotConnected, NO_PATH.into()));
    }

    #[test]
    fn a_memo_writes_no_line_of_its_own() {
        let memo = b"thanks\n100 NLZ at address 0\x1b[2Jend\0after";
        assert_eq!(written(memo), "thanks\u{fffd}100 NLZ at address 0\u{fffd}[2Jend");
    }

    /// `relay`'s word that `owner` may hold its bond, as `node --word` prints it.
    fn word(relay: &keys::Identity, owner: &TAddr) -> String {
        release::hex(&tx::Claim::new(relay, owner, chain::GENESIS_TIME + tx::Claim::LASTS / 2, [1; 32]).encode())
    }

    /// A view of `seed`'s wallet with its two first bond addresses and no bond.
    fn unbonded(seed: &Seed) -> Ledger {
        let mut ledger = Ledger::new(wallet::Viewer::new(seed, 1));
        ledger.bond_addrs =
            (0..2).map(|i| keys::t_address(&keys::transparent(seed, wallet::BONDS.start + i))).collect();
        ledger
    }

    /// A view of `seed`'s wallet in which it holds `relay`'s bond of `value`, posted at block 1.
    fn bond(seed: &Seed, relay: &keys::Identity, value: u64) -> Ledger {
        let mut ledger = unbonded(seed);
        let (posting, owner) = bonded(&ledger, &[], &word(relay, &ledger.bond_addrs[0]), &coins(value)).unwrap();
        assert_eq!((posting.address, owner), (wallet::BONDS.start, ledger.bond_addrs[0]), "the one the relay named");
        let tx = posted(seed, posting, owner);
        let Some(tx::Bond::Post { returns, .. }) = &tx.bond else { panic!("no posting") };
        for (index, ret) in (0..).zip(returns.iter()) {
            let found = wallet::Viewer::new(seed, 1).scan([(0, &ret.output)]).remove(0);
            ledger.returns.push((tx.id(), index, found));
        }
        ledger.signs.push(wallet::Public { tx: tx.id(), index: 0, address: wallet::BONDS.start, value: SIGNS });
        ledger.relays.next((1, &[0; 64]), &[tx], &[], &[]).unwrap();
        ledger
    }

    /// The transaction that posts `posting`, owned by `owner`, from a public coin.
    fn posted(seed: &Seed, posting: wallet::Posting, owner: TAddr) -> tx::Tx {
        let value = posting.value;
        let coin = wallet::Public { tx: [1; 64], index: 0, address: 0, value: value + SIGNS + 4 };
        let t_to = vec![TOutput { value: SIGNS, t_addr: owner }];
        let (coins, no_coins) = ([coin], []);
        let pay = Payment {
            coins: &no_coins,
            public: &coins,
            to: &[],
            t_to,
            fee: 4,
            swap: None,
            save: None,
            bond: Some(posting),
            passing: None,
        };
        wallet::spend(seed, pay, unbonded(seed).anchor(), 1, [2; 32]).unwrap().0
    }

    #[test]
    fn a_bond_sent_and_not_mined_holds_its_relay_and_its_address() {
        let (seed, relay) = ([3; 32], keys::Identity::new([7; 32]));
        let ledger = unbonded(&seed);
        let (posting, owner) = bonded(&ledger, &[], &word(&relay, &ledger.bond_addrs[0]), "1").unwrap();
        let waiting = [posted(&seed, posting, owner).bond.unwrap()];
        assert_eq!(owners(&ledger, &waiting), [ledger.bond_addrs[1]], "its address is held");
        let again = bonded(&ledger, &waiting, &word(&relay, &ledger.bond_addrs[1]), "1").map(|_| ());
        assert_eq!(again.unwrap_err().to_string(), "a bond for that relay was sent and waits for a block");
    }

    #[test]
    fn a_bond_is_changed_by_its_owner_alone_and_once() {
        let (seed, relay, other) = ([3; 32], keys::Identity::new([7; 32]), keys::Identity::new([8; 32]));
        let mut ledger = bond(&seed, &relay, money::BOND);
        let name = release::hex(&keys::node_name(relay.key()));
        let held = ledger.bond_addrs[0];
        let (new, spare) = (word(&other, &held), word(&other, &ledger.bond_addrs[1]));
        assert_eq!(owners(&ledger, &[]), [ledger.bond_addrs[1]], "an address holds one bond");
        assert!(bonded(&ledger, &[], &word(&relay, &ledger.bond_addrs[1]), "1").is_err(), "one bond a relay");
        assert!(bonded(&ledger, &[], &spare, "0.5").is_err(), "under the least");
        assert!(bonded(&ledger, &[], &new, "1").is_err(), "the relay named an address that holds a bond");
        assert_eq!(bonded(&ledger, &[], &spare, "1").unwrap().1, ledger.bond_addrs[1]);
        let (leave, owner, coin, fee) = change(&ledger, "relay-end", &[&name]).unwrap();
        assert!(matches!(leave, tx::Bond::Leave(_)) && owner == ledger.bond_addrs[0]);
        assert_eq!((coin.value, coin.address, fee), (SIGNS, wallet::BONDS.start, tx::STEP));
        assert!(matches!(change(&ledger, "relay-revoke", &[&name]).unwrap().0, tx::Bond::Revoke(_)));
        let (renamed, .., fee) = change(&ledger, "relay-rekey", &[&name, &new]).unwrap();
        assert_eq!(fee, 2 * tx::STEP, "the new relay's word is as large as a spend");
        assert_eq!(renamed.name(), Some(keys::node_name(other.key())));
        assert!(change(&ledger, "relay-rekey", &[&name, &spare]).is_err(), "the new relay named another address");
        assert!(change(&ledger, "relay-rekey", &[&name, &word(&relay, &held)]).is_err(), "a relay registered");
        assert!(change(&ledger, "relay-end", &[&"ab".repeat(32)]).is_err(), "no bond of that name");
        ledger.signs[0].value = tx::STEP - 1;
        assert!(change(&ledger, "relay-end", &[&name]).is_err(), "the fee is more than the coin");
        ledger.signs[0].value = SIGNS;
        let waiting = Paid { open: true, ..Paid::sent([6; 64], listed(&owner), (0, 5, 0), [0; note::MEMO]) };
        ledger.paid.push(waiting);
        ledger.sent.push(wallet::Sent {
            key: [6; 64],
            at: 0,
            pool: None,
            ends: None,
            aged: None,
            id: None,
            spends: vec![],
        });
        assert!(change(&ledger, "relay-end", &[&name]).is_err(), "one change at a time");
    }

    #[test]
    fn a_bond_takes_a_later_word_of_its_own_relay_and_then_none_without_links() {
        let (seed, relay) = ([3; 32], keys::Identity::new([7; 32]));
        let (mut new, mut ledger) = (unbonded(&seed), bond(&seed, &relay, money::BOND));
        let (name, held) = (release::hex(&keys::node_name(relay.key())), ledger.bond_addrs[0]);
        let word = |later: u64, end: Option<Digest>| {
            let until = chain::GENESIS_TIME + tx::Claim::LASTS / 2 + later;
            release::hex(&tx::Claim::linked(&relay, &held, until, end, [1; 32]).encode())
        };
        assert!(bonded(&new, &[], &word(0, Some([5; 64])), "1").is_err(), "the next block takes no such word yet");
        (new.end.height, ledger.end.height) = (LINKS_FROM, LINKS_FROM);
        let (posting, _) = bonded(&new, &[], &word(0, Some([5; 64])), "1").unwrap();
        assert_eq!(posting.claim.end.as_deref(), Some(&[5; 64]), "a new bond has them at once");

        let rekey = |ledger: &Ledger, word: &str| change(ledger, "relay-rekey", &[&name, word]);
        assert!(rekey(&ledger, &word(0, Some([5; 64]))).is_err(), "it is no later than the one it was posted with");
        assert!(rekey(&ledger, &word(1, None)).is_ok(), "for a new chain of checks");
        let (renamed, owner, coin, fee) = rekey(&ledger, &word(1, Some([5; 64]))).unwrap();
        let back = vec![TOutput { value: coin.value - fee, t_addr: owner }];
        let tx = wallet::pay(&seed, &[coin], back, Some(renamed), fee, 2, [2; 32]).unwrap();
        ledger.relays.next((2, &[0; 64]), &[tx], &[], &[]).unwrap();
        let (_, now) = ledger.bonds().next().unwrap();
        assert!(now.live() && now.name == keys::node_name(relay.key()) && now.links == Some([5; 64]));
        assert!(rekey(&ledger, &word(2, None)).is_err(), "the chain takes none without links any more");
        assert!(rekey(&ledger, &word(1, Some([6; 64]))).is_err());
        assert!(rekey(&ledger, &word(2, Some([6; 64]))).is_ok());
    }

    /// The notices of a relay at each of `places`, and the bonds that stand behind them.
    fn registered(places: &[std::net::SocketAddr]) -> (Vec<peer::Notice>, coinbase::Bonds) {
        let (mut notices, mut bonds) = (vec![], (places.len() as u64).to_le_bytes().to_vec());
        for (i, place) in (1..).zip(places) {
            let identity = keys::Identity::new([i; 32]);
            let mut notice = peer::Notice {
                key: Box::new(*identity.key()),
                bond: [i; 64],
                place: *place,
                route: route::Keys::new([i; 64], [i; 32]).public(),
                time: 0,
                signature: Box::new([0; peer::AM_SIGNATURE]),
            };
            *notice.signature = identity.notice(&notice.signed(), [i; 32]);
            let (name, owner) = (keys::node_name(&notice.key), [i; keys::T_ADDR]);
            // The entry as the state is saved: no flag, no check's top, six numbers, no name before, no cut and what its
            // two returns are made with.
            bonds.extend([&notice.bond[..], &name, &owner, &[0], &[0; 32 + 6 * 8 + 8 + 1 + 6 * 64]].concat());
            notices.push(notice);
        }
        (notices, coinbase::Bonds::decode(&mut &bonds[..]).unwrap())
    }

    /// Writes beside `store` what a wallet knows the relays by: `notices`, the first three of them those it keeps.
    fn keeps(store: &Path, key: &Digest, notices: Vec<peer::Notice>) {
        let sealed = |kind, bytes: &[u8]| wallet::store(key, kind, bytes, *random().unwrap());
        let drawn = wallet::clock().to_le_bytes();
        let firsts = notices[..3].iter().flat_map(|notice| [&keys::node_name(&notice.key)[..], &drawn].concat());
        let firsts: Vec<u8> = firsts.collect();
        std::fs::write(beside(store), sealed(wallet::Kept::Relays, &peer::Message::Relays(notices).encode())).unwrap();
        std::fs::write(rpc::beside(store, "firsts"), sealed(wallet::Kept::Firsts, &firsts)).unwrap();
    }

    /// A kept relay says nothing and the next takes the link and is gone: the wallet reads by the one after, and as a
    /// client, whose place no peer takes, where that one has no place for one more peer. Asked of its chain, as a relay
    /// asks every link that opens, a client says nothing: the relay would end its link.
    #[test]
    fn a_reading_goes_by_the_next_kept_relay_when_one_ends_the_link() {
        let folder = folder("coin-wallet-next");
        let (store, key) = (folder.join("store"), wallet::store_key(&[3; 32]));
        let listeners = [0; 3].map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap());
        let away = std::net::SocketAddr::from(([127, 0, 0, 1], 1));
        let [silent, ends, serves] = listeners.each_ref().map(|listener| listener.local_addr().unwrap());
        let (notices, bonds) = registered(&[silent, ends, serves, away]);
        let said = notices.clone();
        let relays = std::thread::spawn(move || {
            let linked = |listener: &std::net::TcpListener, i: u8| {
                let mut stream = listener.accept().unwrap().0;
                let (mut seal, open) = link::accept(&mut stream, [i; 32]).unwrap();
                let identity = keys::Identity::new([i; 32]);
                let signature = Box::new(identity.sign(seal.name(), [i; 32]));
                let am = peer::Message::Am(Box::new(*identity.key()), signature, peer::PROTOCOL);
                seal.send(&mut stream, &am.encode()).unwrap();
                seal.send(&mut stream, &peer::Message::GetHeaders(vec![]).encode()).unwrap();
                (stream, seal, open)
            };
            let [silent, ends, serves] = listeners;
            let _quiet = linked(&silent, 1);
            drop((linked(&ends, 2), ends));
            silent.set_nonblocking(true).unwrap();
            assert!(silent.accept().is_err(), "one that says nothing is not waited for twice");
            let (mut stream, _seal, mut open) = linked(&serves, 3);
            assert!(matches!(
                peer::Message::decode(&open.receive(&mut stream).unwrap()),
                Some(peer::Message::GetRelays)
            ));
            drop(stream);
            let (mut stream, mut seal, mut open) = linked(&serves, 3);
            let mut next = || peer::Message::decode(&open.receive(&mut stream).unwrap());
            assert!(matches!(next(), Some(peer::Message::Client)));
            assert!(matches!(next(), Some(peer::Message::GetRelays)));
            seal.send(&mut stream, &peer::Message::Relays(said).encode()).unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
            assert!(open.receive(&mut stream).is_err(), "it says nothing of a chain");
        });
        let named: Vec<_> = notices.iter().map(|notice| keys::node_name(&notice.key)).collect();
        keeps(&store, &key, notices);
        let mut ledger = Ledger::new(Viewer::new(&[3; 32], 1));
        ledger.relays.bonds = bonds;
        // One not kept failed before, which takes none of the three's turns.
        let failed = [named[3]];
        let node =
            by_relays(&key, &store, &Registered::of(&ledger), "192.0.2.1:18555", &failed).expect("a path by the third");
        relays.join().unwrap();
        assert_eq!((node.path.len(), node.path[0].0, node.others.len()), (3, named[2], 3));
        std::fs::remove_dir_all(&folder).unwrap();
    }

    /// The first kept relay names itself and two more of the six there are, all apart: the wallet reads by the next, which
    /// names all. Where each of the three names no more than those, it reads by one of them.
    #[test]
    fn a_relay_that_leaves_most_others_out_is_passed_over() {
        for all_do in [false, true] {
            let folder = folder("coin-wallet-left-out");
            let (store, key) = (folder.join("store"), wallet::store_key(&[3; 32]));
            let listeners = [0; 3].map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap());
            let mut places: Vec<_> = listeners.iter().map(|listener| listener.local_addr().unwrap()).collect();
            places.extend([4, 5, 6].map(|i| std::net::SocketAddr::from(([127, 0, 0, i], 1))));
            let (notices, bonds) = registered(&places);
            let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            for (i, listener) in (1..).zip(listeners) {
                let (few, all, asked) = (notices[..3].to_vec(), notices.clone(), asked.clone());
                std::thread::spawn(move || {
                    let mut stream = listener.accept().unwrap().0;
                    let (mut seal, mut open) = link::accept(&mut stream, [i; 32]).unwrap();
                    let identity = keys::Identity::new([i; 32]);
                    let signature = Box::new(identity.sign(seal.name(), [i; 32]));
                    let am = peer::Message::Am(Box::new(*identity.key()), signature, peer::PROTOCOL);
                    seal.send(&mut stream, &am.encode()).unwrap();
                    seal.send(&mut stream, &peer::Message::GetHeaders(vec![]).encode()).unwrap();
                    while !matches!(
                        peer::Message::decode(&open.receive(&mut stream).unwrap()),
                        Some(peer::Message::GetRelays)
                    ) {}
                    let first = asked.fetch_add(1, std::sync::atomic::Ordering::Relaxed) == 0;
                    let said = if first || all_do { few } else { all };
                    seal.send(&mut stream, &peer::Message::Relays(said).encode()).unwrap();
                    let _ = open.receive(&mut stream);
                });
            }
            keeps(&store, &key, notices);
            let mut ledger = Ledger::new(Viewer::new(&[3; 32], 1));
            ledger.relays.bonds = bonds;
            let node = by_relays(&key, &store, &Registered::of(&ledger), "192.0.2.1:18555", &[]).expect("a path");
            let asked = asked.load(std::sync::atomic::Ordering::Relaxed);
            assert_eq!((node.others.len(), asked), if all_do { (2, 3) } else { (5, 2) });
            assert_eq!(node.notices.len(), node.others.len() + 1, "the first's own notice is held too");
            drop(node);
            std::fs::remove_dir_all(&folder).unwrap();
        }
    }

    /// The one kept relay that has a notice names itself and two more of the six the wallet knows: with no other to
    /// go to, the wallet reads by it.
    #[test]
    fn a_relay_that_leaves_others_out_is_gone_by_where_no_other_kept_one_has_a_notice() {
        let folder = folder("coin-wallet-left-one");
        let (store, key) = (folder.join("store"), wallet::store_key(&[3; 32]));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let away = [2, 3, 4, 5, 6].map(|i| std::net::SocketAddr::from(([127, 0, 0, i], 1)));
        let (notices, bonds) = registered(&[&[listener.local_addr().unwrap()][..], &away].concat());
        let few = [0, 3, 4].map(|at| notices[at].clone()).to_vec();
        keeps(&store, &key, notices.clone());
        let known: Vec<u8> = notices.iter().flat_map(|n| [&keys::node_name(&n.key)[..], &[9; 8]].concat()).collect();
        let sealed = |kind, bytes: &[u8]| wallet::store(&key, kind, bytes, *random().unwrap());
        std::fs::write(rpc::beside(&store, "known"), sealed(wallet::Kept::Known, &known)).unwrap();
        let last = peer::Message::Relays(few.clone()).encode();
        std::fs::write(beside(&store), sealed(wallet::Kept::Relays, &last)).unwrap();
        let relay = std::thread::spawn(move || {
            let mut stream = listener.accept().unwrap().0;
            let (mut seal, mut open) = link::accept(&mut stream, [1; 32]).unwrap();
            let identity = keys::Identity::new([1; 32]);
            let signature = Box::new(identity.sign(seal.name(), [1; 32]));
            let am = peer::Message::Am(Box::new(*identity.key()), signature, peer::PROTOCOL);
            seal.send(&mut stream, &am.encode()).unwrap();
            seal.send(&mut stream, &peer::Message::GetHeaders(vec![]).encode()).unwrap();
            while !matches!(peer::Message::decode(&open.receive(&mut stream).unwrap()), Some(peer::Message::GetRelays))
            {
            }
            seal.send(&mut stream, &peer::Message::Relays(few).encode()).unwrap();
            let _ = open.receive(&mut stream);
        });
        let mut ledger = Ledger::new(Viewer::new(&[3; 32], 1));
        ledger.relays.bonds = bonds;
        let node = by_relays(&key, &store, &Registered::of(&ledger), "192.0.2.1:18555", &[]).expect("a path by it");
        assert_eq!((node.path[0].0, node.others.len()), (keys::node_name(&notices[0].key), 2));
        drop(node);
        relay.join().unwrap();
        std::fs::remove_dir_all(&folder).unwrap();
    }

    /// A payment sent to the node as it is leaves the link its reading went by relays on, which ends at a relay, and
    /// stays on one to the node itself.
    #[test]
    fn a_payment_sent_as_it_is_goes_to_the_node_and_not_to_the_first_relay() {
        let listeners = [0; 2].map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap());
        let [relay, at] = listeners.each_ref().map(|listener| listener.local_addr().unwrap().to_string());
        let ends = std::thread::spawn(move || {
            listeners.map(|listener| {
                let mut stream = listener.accept().unwrap().0;
                link::accept(&mut stream, [1; 32]).unwrap();
                listener.set_nonblocking(true).unwrap();
                (stream, listener)
            })
        });
        let mut node = connect(&relay).unwrap();
        node.path = vec![([1; 32], route::Keys::new([1; 64], [1; 32]).public())];
        let nodes = format!("127.0.0.1:1,{at}");
        let node = itself(node, &nodes).unwrap();
        assert!(node.direct && node.path.is_empty(), "by a link of its own, or the node waits for one below");
        let ends = ends.join().unwrap();
        let node = itself(node, "127.0.0.1:1").unwrap();
        assert!(node.direct && ends[1].1.accept().is_err(), "a link to the node stays");
    }

    /// The relays a round tries, each with whether it takes questions now: the first that does and has not failed.
    fn takes(open: [bool; 3]) -> impl Fn(&[[u8; 32]]) -> Option<u8> {
        move |failed| (0..3).find(|at| open[usize::from(*at)] && !failed.contains(&[*at; 32]))
    }

    #[test]
    fn a_reading_goes_round_its_relays_and_asks_the_node_only_when_no_block_came_for_long() {
        let (long, never) = (Duration::from_secs(600), || false);
        let mut round = Round::new(5);
        (0..3).for_each(|at| round.fails([at; 32], 5, false));
        // All three failed, and one has room again a few rounds later.
        let rounds = std::cell::Cell::new(0);
        let later = |failed: &[[u8; 32]]| {
            rounds.set(rounds.get() + 1);
            takes([false, rounds.get() > 4, false])(failed)
        };
        assert_eq!(round.onward(later, long, never).unwrap(), Some(1), "and not the node");
        // None has: the node once the time is over, each relay tried before it.
        let (mut round, short) = (Round::new(5), Duration::from_millis(200));
        let tried = std::cell::Cell::new(0);
        let away = |_: &[[u8; 32]]| -> Option<u8> {
            tried.set(tried.get() + 1);
            None
        };
        let started = std::time::Instant::now();
        assert_eq!(round.onward(away, short, never).unwrap(), None);
        assert!(started.elapsed() >= short.saturating_sub(REST) && tried.get() > 1, "not before");
        // A payment's goes round once, and a lock ends the rest between two rounds.
        tried.set(0);
        assert_eq!((round.onward(away, Duration::ZERO, never).unwrap(), tried.get()), (None, 1));
        assert_eq!(round.onward(away, long, || tried.get() > 3).unwrap_err().kind(), ErrorKind::Interrupted);
        assert_eq!(tried.get(), 4);
    }

    #[test]
    fn a_block_begins_the_round_of_relays_anew_but_for_those_by_which_a_refused_one_came() {
        let (long, never) = (Duration::from_secs(600), || false);
        let mut round = Round::new(5);
        let began = round.since;
        round.fails([0; 32], 5, false);
        round.fails([1; 32], 5, false);
        assert_eq!(round.onward(takes([true; 3]), long, never).unwrap(), Some(2));
        round.fails([2; 32], 6, false);
        assert!(round.since > began);
        assert_eq!(round.onward(takes([true; 3]), long, never).unwrap(), Some(0), "the first again, not the node");
        // Its block is refused, and the reading begins again: the next takes blocks and fails, and it is passed over.
        round.fails([0; 32], 0, true);
        assert_eq!(round.onward(takes([true, true, false]), long, never).unwrap(), Some(1));
        round.fails([1; 32], 3, false);
        assert_eq!(round.onward(takes([true, true, true]), long, never).unwrap(), Some(2));
        round.fails([2; 32], 3, false);
        assert_eq!(round.onward(takes([true, true, true]), long, never).unwrap(), Some(0), "until all have failed");
        let since = round.since;
        round.fails([0; 32], 0, true);
        assert_eq!(round.since, since, "a second refused block does not begin the time anew");
    }

    #[test]
    fn a_first_refused_block_after_long_leads_round_the_relays_and_not_to_the_node() {
        let (most, tried) = (Duration::from_millis(400), std::cell::Cell::new(0));
        let mut round = Round::new(5);
        std::thread::sleep(most);
        round.fails([0; 32], 0, true);
        // The others are away just then, and the first is asked again with them.
        let away = |failed: &[[u8; 32]]| {
            tried.set(tried.get() + 1);
            takes([true, false, false])(failed)
        };
        assert_eq!((round.onward(away, most, || false).unwrap(), tried.get()), (Some(0), 2));
    }

    #[test]
    fn a_reading_whose_relay_goes_away_half_way_goes_on_by_the_next_kept_one() {
        half_way(false);
    }

    #[test]
    fn a_reading_that_reaches_no_relay_at_first_tries_them_once_more() {
        let (first, [asked, none, nor, _]) = read_by(false, true, [(9, false), (0, false), (0, false), (0, false)]);
        assert!(first == 0 && asked.len() >= 2 && none.is_empty() && nor.is_empty(), "by the first, and not the node");
    }

    #[test]
    fn a_reading_none_of_the_kept_relays_answers_goes_by_another_and_not_by_the_node() {
        // None from the start.
        let (last, [.., spare]) = read_by(false, false, [(0, false), (0, false), (0, false), (9, false)]);
        assert!(last == 3 && spare.len() >= 2);
        // The first goes away half way, with the others gone.
        let (last, [first, .., spare]) = read_by(false, false, [(1, false), (0, false), (0, false), (9, false)]);
        assert!(last == 3 && first.len() == 1 && spare[0] == first[0], "it takes the reading up");
    }

    /// None of nine relays is there: a reading tries two past the three it keeps, never one of these, and no more. The
    /// next reading tries the same two, and a payment's none.
    #[test]
    fn a_reading_draws_two_relays_past_those_kept_and_the_next_one_the_same() {
        let folder = folder("coin-wallet-spares");
        let (store, key) = (folder.join("store"), wallet::store_key(&[3; 32]));
        let away = std::net::SocketAddr::from(([127, 0, 0, 1], 1));
        let others = [0; 6].map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap());
        let places = others.each_ref().map(|other| {
            other.set_nonblocking(true).unwrap();
            other.local_addr().unwrap()
        });
        let (notices, bonds) = registered(&[&[away; 3][..], &places].concat());
        let named: Vec<_> = notices.iter().map(|notice| keys::node_name(&notice.key)).collect();
        keeps(&store, &key, notices);
        let mut ledger = Ledger::new(Viewer::new(&[3; 32], 1));
        ledger.relays.bonds = bonds;
        let relays = Registered::of(&ledger);
        let paid = follow(Some((&key, &store, 0)), ledger, false, ("192.0.2.1:18555", true), |_, _| [0; 32]);
        assert_eq!(paid.err().map(|e| e.to_string()), Some(NO_PATH.into()));
        assert!(others.iter().all(|other| other.accept().is_err()), "a payment waits for one of the three");
        drop(others);
        let tried = |at: &str| {
            let mut spares = vec![];
            for _ in 0..3 {
                assert!(spare(&key, &store, &relays, at, &mut spares).is_none());
            }
            spares
        };
        let drawn = tried("192.0.2.1:18555");
        assert!(drawn.len() == SPARES && drawn[0] != drawn[1] && drawn.iter().all(|name| named[3..].contains(name)));
        assert_eq!(tried("192.0.2.1:18555"), drawn, "as long as it keeps the same three");
        assert!(tried("127.0.0.1:18555").is_empty(), "none for a node on this computer");
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn a_reading_shown_a_block_that_is_not_its_headers_goes_on_by_the_next_kept_one() {
        half_way(true);
    }

    /// The first relay goes away in the middle of a reading and the second spoils its answers, or, if it `lies`, hands
    /// over a block that is not its header's, which has the view read again from the first block: the third kept one
    /// takes it on.
    fn half_way(lies: bool) {
        let (third, [first, second, last, _]) = read_by(lies, false, [(1, false), (1, true), (9, false), (0, false)]);
        assert!(third == 2 && first.len() == 1 && second.len() >= 2 && last.len() >= 2, "each took the reading up");
        assert!(second[0] == first[0] && last[0] == first[0], "from its first question on");
    }

    /// Ends every link to `listener` till all is `over`, and a minute at most: a wallet that never comes to the relay
    /// that ends it fails.
    fn ends(listener: &std::net::TcpListener, over: &std::sync::atomic::AtomicBool) {
        let began = std::time::Instant::now();
        listener.set_nonblocking(true).unwrap();
        while !over.load(std::sync::atomic::Ordering::Relaxed) && began.elapsed().as_secs() < 60 {
            if listener.accept().is_err() {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }

    /// A reading by three kept relays and a fourth, each with how many questions it answers and whether it spoils those
    /// after them, or, if it `lies`, hands over a block that is not its header's; the three end their first link if they are `away`
    /// at first, and every link after their questions if the fourth has any. Gives which was the last it went by and
    /// what each was asked. The node, at a place nothing answers from, is not asked.
    fn read_by(lies: bool, away: bool, does: [(usize, bool); 4]) -> (usize, [Vec<u8>; 4]) {
        let folder = folder(&format!("coin-wallet-half-{lies}-{away}-{}", does[0].0 + 10 * does[3].0));
        std::fs::create_dir_all(&folder).unwrap();
        let (store, key) = (folder.join("store"), wallet::store_key(&[3; 32]));
        let listeners = [0; 4].map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap());
        let (notices, bonds) = registered(&listeners.each_ref().map(|listener| listener.local_addr().unwrap()));
        let named: Vec<_> = notices.iter().map(|notice| keys::node_name(&notice.key)).collect();
        let nodes: Vec<_> = (1..).zip(&named).map(|(i, name)| route::Keys::new([i; 64], *name)).collect();
        let said = notices.clone();
        let relays = std::thread::spawn(move || {
            // Takes a wallet's link and answers `count` of its questions as the relays of every path at once. Those after
            // it spoils, or ends the link at the first.
            let reads = |listener: &std::net::TcpListener, i: u8, count: usize, spoils: bool| {
                let mut stream = listener.accept().unwrap().0;
                let (mut seal, mut open) = link::accept(&mut stream, [i; 32]).unwrap();
                let identity = keys::Identity::new([i; 32]);
                let signature = Box::new(identity.sign(seal.name(), [i; 32]));
                let am = peer::Message::Am(Box::new(*identity.key()), signature, peer::PROTOCOL);
                seal.send(&mut stream, &am.encode()).unwrap();
                let mut asked = vec![];
                while let Ok(bytes) = open.receive(&mut stream) {
                    let (id, mut packet) = match peer::Message::decode(&bytes).unwrap() {
                        peer::Message::Ask(id, packet) if spoils || asked.len() < count => (id, packet),
                        peer::Message::Ask(..) => break,
                        peer::Message::GetRelays => {
                            seal.send(&mut stream, &peer::Message::Relays(said.clone()).encode()).unwrap();
                            continue;
                        }
                        _ => continue,
                    };
                    let (late, mut backs) = (asked.len() >= count, vec![]);
                    let chunks = loop {
                        let opened = nodes.iter().find_map(|node| node.peel(&packet, route::Kind::Ask));
                        match opened.expect("a layer of one of them") {
                            (route::Peeled::Next(_, on), back, _) => (packet, ()) = (on, backs.push(back)),
                            (route::Peeled::Last(bytes), back, _) => {
                                let (from, asks) = peer::asked(&bytes).unwrap();
                                let answers: Vec<_> = asks
                                    .iter()
                                    .map(|ask| match ask {
                                        peer::Message::GetHeaders(_) => {
                                            peer::Message::Headers(vec![state::genesis().header])
                                        }
                                        peer::Message::GetBody(_) => {
                                            let mut block = state::genesis();
                                            block.coinbase.height += u64::from(late && lies);
                                            peer::Message::Body(Box::new(block))
                                        }
                                        _ => peer::Message::Relays(said.clone()),
                                    })
                                    .collect();
                                asked.push(asks[0].encode()[0]);
                                break route::answer(&back, &peer::part(&peer::joined(&answers), from)).unwrap();
                            }
                        }
                    };
                    for (n, mut chunk) in (0..).zip(chunks) {
                        backs.iter().rev().for_each(|back| back.cover(n, &mut chunk));
                        chunk[5] ^= u8::from(late && !lies);
                        seal.send(&mut stream, &peer::Message::Back(id, n, chunk).encode()).unwrap();
                    }
                }
                asked
            };
            let part = |at: usize| match does[at] {
                (0, _) => vec![],
                (count, spoils) => reads(&listeners[at], u8::try_from(at + 1).unwrap(), count, spoils),
            };
            if away {
                for listener in &listeners[..3] {
                    drop(listener.accept().unwrap());
                }
            }
            let [first, second, third] = [0, 1, 2].map(part);
            let over = std::sync::atomic::AtomicBool::new(does[3].0 == 0);
            let fourth = std::thread::scope(|scope| {
                for listener in &listeners[..3] {
                    scope.spawn(|| ends(listener, &over));
                }
                let fourth = part(3);
                over.store(true, std::sync::atomic::Ordering::Relaxed);
                fourth
            });
            [first, second, third, fourth]
        });
        keeps(&store, &key, notices);
        let mut ledger = Ledger::new(Viewer::new(&[3; 32], 1));
        ledger.relays.bonds = bonds;
        let read = follow(Some((&key, &store, 0)), ledger, false, ("192.0.2.1:18555", false), |_, _| [0; 32]);
        let (ledger, node, _) = read.expect("read by one of them");
        assert_eq!((ledger.end.height, node.path.len()), (1, 3));
        assert!(node.next, "a question left unanswered goes on by another way");
        let last = named.iter().position(|name| *name == node.path[0].0).unwrap();
        drop(node);
        std::fs::remove_dir_all(&folder).unwrap();
        (last, relays.join().unwrap())
    }

    /// A relay that says nothing more is no node behind the wallet, on Linux and Android either.
    #[test]
    fn a_link_that_waited_too_long_is_not_taken_for_a_node_behind() {
        let waited = Error::from_raw_os_error(if cfg!(windows) { 10_035 } else { 11 });
        assert_eq!(waited.kind(), ErrorKind::WouldBlock);
        assert!(!is_behind(&waited) && !is_behind(&ErrorKind::TimedOut.into()));
        assert!(is_behind(&Error::new(ErrorKind::WouldBlock, "the node is behind this wallet's view of the chain")));
    }

    /// An answer stops after its first chunk, as one does when a relay on its way drops the rest: the question goes
    /// once more, by another middle, and that answer is read.
    #[test]
    fn an_answer_by_relays_that_stops_half_way_or_is_spoilt_is_asked_for_again_by_another_path() {
        asked_again(|_| (), |chunks| chunks.truncate(1));
        asked_again(|_| (), |chunks| chunks[1][5] ^= 1);
        asked_again(|part| part[..8].fill(0xff), |_| ()); // longer than any answer
    }

    /// Asks for a header by three relays whose last spoils the part, and then its chunks, the first time it is asked.
    fn asked_again(part_of: fn(&mut Vec<u8>), chunks_of: fn(&mut Vec<Vec<u8>>)) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let at = listener.local_addr().unwrap();
        let (notices, bonds) = registered(&[at; 4]);
        let hops: Vec<route::Hop> = notices.iter().map(|notice| (keys::node_name(&notice.key), notice.route)).collect();
        let nodes: Vec<_> = (1..).zip(&hops).map(|(i, (name, _))| route::Keys::new([i; 64], *name)).collect();
        // Longer than one chunk.
        let headers = vec![state::genesis().header; route::CHUNK / chain::HEADER + 1];
        let id = headers[0].id();
        // The relays of every path at once.
        let relays = std::thread::spawn(move || {
            let mut stream = listener.accept().unwrap().0;
            let (mut seal, mut open) = link::accept(&mut stream, [1; 32]).unwrap();
            let answer = peer::joined(&[peer::Message::Headers(headers)]);
            for spoilt in [true, false] {
                let (id, mut packet) = loop {
                    let said = peer::Message::decode(&open.receive(&mut stream).unwrap());
                    if let Some(peer::Message::Ask(id, packet)) = said {
                        break (id, packet);
                    }
                };
                let mut backs = vec![];
                let mut chunks = loop {
                    let opened = nodes.iter().find_map(|node| node.peel(&packet, route::Kind::Ask));
                    match opened.expect("a layer of one of them") {
                        (route::Peeled::Next(_, on), back, _) => (packet, ()) = (on, backs.push(back)),
                        (route::Peeled::Last(bytes), back, _) => {
                            let (from, _) = peer::asked(&bytes).unwrap();
                            let mut part = peer::part(&answer, from);
                            if spoilt {
                                part_of(&mut part);
                            }
                            break route::answer(&back, &part).unwrap();
                        }
                    }
                };
                assert_eq!(chunks.len(), 2);
                if spoilt {
                    chunks_of(&mut chunks);
                }
                for (n, mut chunk) in (0..).zip(chunks) {
                    backs.iter().rev().for_each(|back| back.cover(n, &mut chunk));
                    seal.send(&mut stream, &peer::Message::Back(id, n, chunk).encode()).unwrap();
                }
            }
        });
        let stream = TcpStream::connect(at).unwrap();
        // So that a wallet that does not ask again fails here and does not hang.
        stream.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        let mut node = Node::connect(stream, [5; 64]).unwrap();
        (node.path, node.others) = (hops[..3].to_vec(), notices[1..].to_vec());
        node.since = bonds.registered().iter().map(|(_, bond)| (bond.name, bond.owner, 0)).collect();
        node.arrives = Some(wallet::arrives);
        assert_eq!(node.at_height(0).unwrap(), Some(id));
        relays.join().unwrap();
        assert!(node.path[0] == hops[0] && node.path[1] != hops[1], "the same first, another middle");
    }

    /// Three relays stand, and none is reached: the packet is not made, and the payment is as if it had not been.
    #[test]
    fn a_payment_no_packet_holds_is_not_kept_as_sent_and_its_coins_are_free() {
        let folder = folder("coin-wallet-large");
        let (store, seed) = (folder.join("store"), [3; 32]);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let at = listener.local_addr().unwrap();
        let other = std::thread::spawn(move || {
            link::accept(&mut listener.accept().unwrap().0, [3; 32]).unwrap();
        });
        let mut node = Node::connect(TcpStream::connect(at).unwrap(), [5; 64]).unwrap();
        other.join().unwrap();
        (node.notices, node.relays) = registered(&[std::net::SocketAddr::from(([127, 0, 0, 1], 1)); 3]);
        node.since = node.relays.registered().iter().map(|(_, bond)| (bond.name, bond.owner, 0)).collect();
        let coin = wallet::Public { tx: [1; 64], index: 0, address: 0, value: 50_000 };
        let out = TOutput { value: 49_000, t_addr: [2; keys::T_ADDR] };
        let mut tx = wallet::pay(&seed, &[coin], vec![out], None, 1_000, 5, [1; 32]).unwrap();
        tx.proof = vec![0; route::MOST];
        let reader = Reader {
            key: wallet::store_key(&seed),
            viewer: Viewer::new(&seed, 1),
            t_addrs: vec![],
            change: Mutex::new((vec![], 0)),
            sites: Sites::default(),
        };
        let paid = Paid::sent(tx.id(), [0; 64], (49_000, 1_000, 5), [0; note::MEMO]);
        let sent = handed(&reader, &store, (None, vec![], vec![]), (&mut node, tx, 0, [1; 32]), 5, vec![paid]);
        let sent = sent.unwrap_err();
        assert_eq!(sent.to_string(), wallet::TOO_LARGE);
        assert!(!sent.get_ref().unwrap().is::<Waits>(), "it can be paid again");
        let stored = wallet::stored(&reader.key, wallet::Kept::View, &std::fs::read(&store).unwrap()).unwrap();
        let kept = Ledger::decode(reader.viewer.clone(), &stored).unwrap();
        assert!(kept.sent.is_empty() && kept.paid.is_empty() && unmined(&reader.key, &store).is_empty());
        std::fs::remove_dir_all(&folder).unwrap();
    }

    /// The store is of an earlier block than the view a payment is made from, so it lists what that one saw run out.
    #[test]
    fn a_payment_made_anew_from_the_note_of_one_that_ran_out_is_listed() {
        let folder = folder("coin-wallet-anew");
        let (store, seed, nullifier) = (folder.join("store"), [3; 32], [7; 64]);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let at = listener.local_addr().unwrap();
        let other = std::thread::spawn(move || {
            link::accept(&mut listener.accept().unwrap().0, [3; 32]).unwrap();
        });
        let mut node = Node::connect(TcpStream::connect(at).unwrap(), [5; 64]).unwrap();
        other.join().unwrap();
        // Sent to the node itself, which is gone: it may have left.
        node.direct = true;
        let coin = wallet::Public { tx: [1; 64], index: 0, address: 0, value: 50_000 };
        let out = TOutput { value: 49_000, t_addr: [2; keys::T_ADDR] };
        let mut tx = wallet::pay(&seed, &[coin], vec![out], None, 1_000, 900, [1; 32]).unwrap();
        tx.nullifiers = vec![nullifier, [8; 64]];
        let reader = Reader {
            key: wallet::store_key(&seed),
            viewer: Viewer::new(&seed, 1),
            t_addrs: vec![],
            change: Mutex::new((vec![], 0)),
            sites: Sites::default(),
        };
        let (new, mut old) = (tx.id(), Ledger::new(reader.viewer.clone()));
        let ran_out = wallet::Sent { at: 5, id: Some([9; 64]), ..wallet::Sent::of(&tx, 5) };
        old.sent.push(ran_out);
        let paid = Paid::sent(nullifier, [0; 64], (49_000, 1_000, 900), [0; note::MEMO]);
        let sent =
            handed(&reader, &store, (Some(old.encode()), vec![], vec![]), (&mut node, tx, 0, [1; 32]), 900, vec![paid]);
        let sent = sent.unwrap_err();
        assert!(sent.get_ref().unwrap().is::<Waits>() && !sent.to_string().starts_with("relays:"));
        let stored = wallet::stored(&reader.key, wallet::Kept::View, &std::fs::read(&store).unwrap()).unwrap();
        let kept = Ledger::decode(reader.viewer.clone(), &stored).unwrap();
        assert!(kept.sent.iter().any(|sent| sent.id == Some(new) && sent.at == 900), "its notes pay for no other");
        assert_eq!(kept.paid.len(), 1, "and it is told as sent");
        // A store of a newer program's, which this one cannot read, is put aside whole before another is saved.
        let newer = wallet::store(&reader.key, wallet::Kept::View, &[&stored[..], &[1]].concat(), [1; 12]);
        let aside = || std::fs::read(store.with_extension("unread")).ok();
        assert!(aside().is_none(), "one that can be read is not");
        std::fs::write(&store, &newer).unwrap();
        save(&reader.key, &store, &stored, Saving::View).unwrap();
        assert!(aside() == Some(newer) && std::fs::read(&store).ok() != aside());
        std::fs::remove_dir_all(&folder).unwrap();
    }

    /// A claim whose fee is not that of its shape is refused before it is proven, and nothing is written or sent.
    #[test]
    fn a_claim_that_pays_too_small_a_fee_does_not_leave() {
        let (seed, folder) = ([8; 32], folder("coin-wallet-claim"));
        let (ledger, place) = swap::tests::claimable(&seed, [9; 32]);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let at = listener.local_addr().unwrap();
        let other = std::thread::spawn(move || {
            let mut stream = listener.accept().unwrap().0;
            let (_, mut open) = link::accept(&mut stream, [1; 32]).unwrap();
            open.receive(&mut stream).is_ok()
        });
        let mut node = Node::connect(TcpStream::connect(at).unwrap(), [5; 64]).unwrap();
        let key = Zeroizing::new([1; 64]);
        let (change, sites) = (Mutex::new((vec![], 0)), Sites::default());
        let reader = Reader { key, viewer: Viewer::new(&seed, 1), t_addrs: vec![], change, sites };
        let store = folder.join("store");
        let (coin, path) = locked(&ledger, &place).unwrap();
        let (coins, fee) = (vec![(coin, path)], tx::STEP);
        let part = Part { coins, public: vec![], to: vec![], t_to: vec![], fee, amount: coin.note.value - fee };
        let claim = (Some(wallet::Swap::Claim([9; 32])), None, None, None);
        let to = ([0; 64], [0; note::MEMO]);
        let refused = paying((&seed, &reader, &store), (&ledger, &mut node, None), part, claim, to).unwrap_err();
        assert_eq!(refused.to_string(), swap::CHEAP);
        drop(node);
        assert!(!other.join().unwrap() && !store.exists(), "nothing sent, nothing kept");
        std::fs::remove_dir_all(&folder).unwrap();
    }

    /// What a note holds is asked for once and kept, and not asked at all where the wallet put it there.
    #[test]
    fn what_a_note_holds_is_asked_for_once_and_not_if_the_wallet_knows_it() {
        let folder = folder("coin-wallet-learn");
        let store = folder.join("store");
        let boat = tx::Asset::Object { issuer: [8; 48], marks: 0, data: vec![1, 2] };
        let (id, answer) = (boat.id(), peer::Message::Asset(Box::new(boat.clone())));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let at = listener.local_addr().unwrap();
        let other = std::thread::spawn(move || {
            let mut stream = listener.accept().unwrap().0;
            let (mut seal, mut open) = link::accept(&mut stream, [1; 32]).unwrap();
            let mut asked = 0;
            while let Ok(said) = open.receive(&mut stream) {
                if matches!(peer::Message::decode(&said), Some(peer::Message::GetAsset(asked)) if asked == id) {
                    asked += 1;
                    seal.send(&mut stream, &answer.encode()).unwrap();
                }
            }
            asked
        });
        let mut node = Node::connect(TcpStream::connect(at).unwrap(), [5; 64]).unwrap();
        let mut ledger = Ledger::new(Viewer::new(&[3; 32], 1));
        let coin = wallet::Owned {
            pool: 0,
            position: 1,
            height: 1,
            address: 0,
            owner: [0; 64],
            note: note::Note {
                value: 0,
                thing: note::Thing { amount: 1, asset: id },
                rho: [1; 64],
                memo: [0; note::MEMO],
                lock: None,
            },
            r: [0; 64].into(),
            cm2: [0; 64],
            nullifier: [1; 64],
            returned: false,
        };
        ledger.notes.push((coin, [[0; 64]; tree::DEPTH]));
        learn(&[1; 64], &store, &mut ledger, None).unwrap();
        assert!(ledger.forms.is_empty(), "not known, and nobody asked");
        for _ in 0..2 {
            learn(&[1; 64], &store, &mut ledger, Some(&mut node)).unwrap();
            assert_eq!(ledger.forms, std::slice::from_ref(&boat));
        }
        let own = folder.join("own");
        for _ in 0..2 {
            know(&[1; 64], &own, vec![boat.clone()]).unwrap();
            learn(&[1; 64], &own, &mut ledger, Some(&mut node)).unwrap();
            assert_eq!(ledger.forms, std::slice::from_ref(&boat), "one the wallet took into the note itself");
        }
        drop(node);
        assert_eq!(other.join().unwrap(), 1, "asked once in all");
        std::fs::remove_dir_all(&folder).unwrap();
    }

    /// Whoever is unpaid when a payment stops is then the end of the list, by which the apps offer to pay the rest.
    #[test]
    fn several_people_paid_in_parts_are_paid_in_the_order_given() {
        let mut ledger = Ledger::new(Viewer::new(&[3; 32], 1));
        let coin = |n: u8| wallet::Owned {
            pool: 0,
            position: u64::from(n),
            height: 1,
            address: 0,
            owner: [0; 64],
            note: note::Note {
                value: 10 * tx::STEP,
                thing: note::Thing::NONE,
                rho: [n; 64],
                memo: [0; note::MEMO],
                lock: None,
            },
            r: Zeroizing::new([n; 64]),
            cm2: [n; 64],
            nullifier: [n; 64],
            returned: false,
        };
        ledger.notes = (1..=50).map(|n| (coin(n), [[0; 64]; tree::DEPTH])).collect();
        // The one in the middle is owed the most, more than one transaction's notes hold.
        let amounts = [60, 250, 100].map(|steps| steps * tx::STEP);
        let parts = chosen(&ledger, None, (3, 0), &amounts, true).unwrap();
        assert_eq!(parts.iter().map(|part| part.3).collect::<Vec<_>>(), [Some(0), Some(1), Some(1), Some(2)]);
        for (payee, amount) in amounts.iter().enumerate() {
            let paid = parts.iter().filter(|part| part.3 == Some(payee)).map(|part| part.2).sum::<u64>();
            assert_eq!(paid, *amount, "payee {payee}");
        }
    }

    /// Parts of 1, 2, 4 and 8: whichever fails, what is not paid leaves out one that may have left.
    #[test]
    fn a_part_that_may_have_left_is_not_told_as_unpaid() {
        let stops = |at: usize, gone: bool| {
            let mut sent = 0;
            let ended = each(vec![1, 2, 4, 8], u64::clone, |_| {
                if sent == at {
                    let why = || "why".to_string();
                    return Err(if gone { Error::other(Waits(why())) } else { Error::other(why()) });
                }
                sent += 1;
                Ok([0; 64])
            });
            let e = ended.unwrap_err();
            e.get_ref().unwrap().downcast_ref::<Partly>().map(|of| (of.ids.len(), of.waits, of.left))
        };
        assert_eq!([0, 1, 3].map(|at| stops(at, true)), [Some((0, 1, 14)), Some((1, 2, 12)), Some((3, 8, 0))]);
        assert_eq!([0, 1, 3].map(|at| stops(at, false)), [None, Some((1, 0, 14)), Some((3, 0, 8))]);
        let one = each(vec![5], u64::clone, |_| Err(Error::other(Waits("why".into())))).unwrap_err();
        assert!(one.get_ref().unwrap().is::<Waits>(), "a payment in one part is told as it was");
    }

    #[test]
    fn payments_sent_are_kept_sealed_until_none_is_left() {
        let folder = folder("coin-wallet-sent");
        let (store, key) = (folder.join("store"), wallet::store_key(&[3; 32]));
        assert_eq!(unmined(&key, &store).len(), 0);
        let txs = vec![vec![1; 5], vec![], vec![2; 70_000]];
        keep(&key, &store, &txs).unwrap();
        assert_eq!(unmined(&key, &store), txs);
        assert_eq!(unmined(&wallet::store_key(&[4; 32]), &store).len(), 0, "another seed reads nothing");
        keep(&key, &store, &[]).unwrap();
        assert!(!store.with_extension("sent").exists());
        std::fs::remove_dir_all(&folder).unwrap();
    }

    /// As `start`'s moves and a payment did, at once: each program saves the view it read, which lists only its own.
    #[test]
    fn a_view_saved_over_the_store_keeps_what_another_program_sent() {
        let folder = folder("coin-wallet-alone");
        let (store, key) = (folder.join("store"), wallet::store_key(&[3; 32]));
        let mut read = Ledger::new(wallet::Viewer::new(&[3; 32], 1));
        read.end.height = 100;
        let sent = |n: u8| wallet::Sent {
            key: [n; 64],
            at: 100,
            pool: Some(0),
            ends: None,
            aged: None,
            id: None,
            spends: vec![[n; 64]],
        };
        let sending = |n: u8| {
            let mut view = read.copied().unwrap();
            view.sent.push(sent(n));
            view.encode()
        };
        std::thread::scope(|scope| {
            for n in 1..=8 {
                let (store, key, view) = (&store, &key, sending(n));
                scope.spawn(move || save(key, store, &view, Saving::View).unwrap());
            }
        });
        save(&key, &store, &read.encode(), Saving::View).unwrap();
        let kept = |gone| {
            let stored = wallet::stored(&key, wallet::Kept::View, &std::fs::read(&store).unwrap()).unwrap();
            let kept = Ledger::decode(wallet::Viewer::new(&[3; 32], 1), &stored).unwrap();
            (1..=8u8).filter(|n| !kept.unsent(&[*n; 64])).count() == gone
        };
        assert!(kept(8), "every payment sent, though each view saved lists one and the last none");
        save(&key, &store, &read.encode(), Saving::Back(&sent(4))).unwrap();
        assert!(kept(7), "one taken back is gone");
        std::fs::remove_dir_all(&folder).unwrap();
    }

    /// Two payments made at once from one read of the store choose the same note: the second to be saved is not sent.
    #[test]
    fn a_payment_from_notes_another_program_just_spent_is_refused() {
        let folder = folder("coin-wallet-taken");
        let (store, key) = (folder.join("store"), wallet::store_key(&[3; 32]));
        let mut read = Ledger::new(wallet::Viewer::new(&[3; 32], 1));
        read.end.height = 100;
        let sent = |key: u8, spends: u8| wallet::Sent {
            key: [key; 64],
            at: 100,
            pool: Some(0),
            ends: None,
            aged: None,
            id: None,
            spends: vec![[spends; 64]],
        };
        let sending = |sent: &wallet::Sent| {
            let mut view = read.copied().unwrap();
            view.sent.push(sent.clone());
            view.encode()
        };
        let (first, second, other) = (sent(1, 7), sent(2, 7), sent(3, 8));
        save(&key, &store, &sending(&first), Saving::Sent(&first)).unwrap();
        let refused = save(&key, &store, &sending(&second), Saving::Sent(&second)).unwrap_err();
        assert_eq!(refused.to_string(), TAKEN);
        // Nor one of the same first note, which has the first's key and not its ID.
        let twin = wallet::Sent { id: Some([9; 64]), ..first.clone() };
        let refused = save(&key, &store, &sending(&twin), Saving::Sent(&twin)).unwrap_err();
        assert_eq!(refused.to_string(), TAKEN);
        save(&key, &store, &sending(&first), Saving::Sent(&first)).unwrap();
        save(&key, &store, &sending(&other), Saving::Sent(&other)).unwrap();
        let stored = wallet::stored(&key, wallet::Kept::View, &std::fs::read(&store).unwrap()).unwrap();
        let kept = Ledger::decode(wallet::Viewer::new(&[3; 32], 1), &stored).unwrap();
        let listed: Vec<u8> = kept.sent.iter().map(|sent| sent.key[0]).collect();
        assert_eq!(listed, [3, 1], "the first stays listed, the second never was, one from other notes goes");
        std::fs::remove_dir_all(&folder).unwrap();
    }
}

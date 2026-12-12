//! The node program (spec: "Network", "Consensus"):
//! `node <directory> <address to listen on> [--tor <proxy>] [--relay <place>] [--p2pool <place>] [--archive] [--merge [--mergers <address>,...]] [--mine <file> [--threads <number>]] [peer]...`.
//!
//! It keeps the chain in the directory, takes connections at the address and connects to each peer named, again
//! whenever that link ends. With `--mine` it mines too, paying the address whose text is in the file (`wallet address`
//! writes it): on one thread unless `--threads` asks for more, each after the first with 256 MB more than the 256 MB a
//! node checks work with. What it prints is a log, each line with the time (UTC) and what the line is about, and every
//! ten seconds a mining node says how fast it mines and where the chain is. With `--archive` it keeps every block for
//! good. With `--merge` a mining node also merges the waiting payments, for its blocks to carry one proof in place of
//! theirs (`docs/block.md`): every core for about 16 seconds a payment, and gigabytes of memory; and a node that keeps
//! every block merges the old ones and deletes their proofs. With `--tor` every link it makes goes by the SOCKS5 proxy
//! at that address, Tor's, and a peer may be named by an onion address. With `--mergers` the merging is done by the
//! machines at those addresses, each running `merger`, a job each at a time. With `--relay` it is a relay at that
//! place, its address on the internet: once a bond for its name is on the chain (`wallet relay-bond`), it says so
//! to the network every ten minutes and links to every other relay, and wallets send payments by it. A shielded transaction is taken if its
//! spend proof checks (`proof::checks`): the whole spend, its signature included.

use keys::Address;
use node::Node;
use std::fs;
use std::io::{self, ErrorKind, IsTerminal, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Condvar, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tx::Proved;

fn main() -> io::Result<()> {
    let mut args = std::env::args().skip(1);
    if std::env::args().nth(1).as_deref() == Some("--version") {
        return version();
    }
    let (Some(dir), Some(at)) = (args.next(), args.next()) else {
        eprintln!(
            "usage: node <directory> <address to listen on> [--tor <proxy>] [--relay <place>] [--p2pool <place>] [--archive] [--merge [--mergers <address>,...]] [--mine <file> [--threads <number>]] [peer]..."
        );
        return Err(ErrorKind::InvalidInput.into());
    };
    let mut rest: Vec<String> = args.collect();
    // Tor's proxy, if every link is to go by it.
    let tor = rest.first().is_some_and(|flag| flag == "--tor").then(|| rest.drain(..2).nth(1)).flatten();
    let relay = rest.first().is_some_and(|flag| flag == "--relay").then(|| rest.drain(..2).nth(1)).flatten();
    let relay: Option<std::net::SocketAddr> =
        relay.map(|place| place.parse().map_err(|_| ErrorKind::InvalidInput)).transpose()?;
    // Where P2Pool asks for blocks to merge-mine with Monero.
    let p2pool = rest.first().is_some_and(|flag| flag == "--p2pool").then(|| rest.drain(..2).nth(1)).flatten();
    let p2pool = p2pool.map(TcpListener::bind).transpose()?;
    let mut flag = |flag: &str| rest.first().is_some_and(|first| first == flag).then(|| rest.remove(0)).is_some();
    let (archive, merging) = (flag("--archive"), flag("--merge"));
    // The machines that merge for this one, if any: each does one job at a time.
    let mergers = rest.first().is_some_and(|flag| flag == "--mergers").then(|| rest.drain(..2).nth(1)).flatten();
    let mergers: Vec<String> = mergers.iter().flat_map(|list| list.split(',')).map(String::from).collect();
    let (file, threads, peers) = match &rest[..] {
        [mine, file, flag, threads, peers @ ..] if mine == "--mine" && flag == "--threads" => {
            (Some(file), threads.parse().map_err(|_| ErrorKind::InvalidInput)?, peers)
        }
        [mine, file, peers @ ..] if mine == "--mine" => (Some(file), 1, peers),
        peers => (None, 0, peers),
    };
    // A flag out of its place would be taken for a peer's address and quietly do nothing.
    if let Some(flag) = peers.iter().find(|peer| peer.starts_with("--")) {
        eprintln!("{flag} is out of place: the flags come in the order the usage line gives them");
        return Err(ErrorKind::InvalidInput.into());
    }
    let miner = match file {
        Some(file) => Some(wallet::parse(fs::read_to_string(file)?.trim()).ok_or(ErrorKind::InvalidInput)?),
        None => None,
    };
    let work = randomx::work();
    let node = Node::open(Path::new(&dir), archive, &work, proof::proves)?.through(tor.clone()).relaying(relay);
    let (free, freed, me) = (Mutex::new(mergers.clone()), Condvar::new(), node::identity(Path::new(&dir))?);
    let ask = |job: &[u8]| ask(&free, &freed, &me, job);
    let merge = |paid: &[tx::Paid<'_>]| {
        if mergers.is_empty() { proof::merge::merged(paid) } else { proof::merge::merged_by(paid, &ask) }
    };
    let listener = TcpListener::bind(&at)?;
    if io::stdout().is_terminal() {
        // The window's name, and the coin's.
        print!("\x1b]0;Null0z node{}\x07", if file.is_some() { " and miner" } else { "" });
        logo("node and miner");
    }
    about("ABOUT", &format!("Null0z node {}{NOTICE}", env!("CARGO_PKG_VERSION")));
    about("NETWORK", &String::from_utf8_lossy(tx::NETWORK));
    about("CHAIN", &format!("{} blocks", node.height()));
    about("LISTEN", &tor.map_or_else(|| at.clone(), |tor| format!("{at}, every link by the proxy at {tor}")));
    about("NAME", &node.name());
    about("", "a peer named as <address>=<name> must be this node");
    if let Some(place) = relay {
        about("RELAY", &format!("at {place}, once a bond for the name is on the chain"));
    }
    if let Some(p2pool) = &p2pool {
        about("P2POOL", &format!("merge mining with Monero: P2Pool's --merge-mine http://{}", p2pool.local_addr()?));
    }
    for peer in peers {
        about("PEER", peer);
    }
    if let Some(file) = file {
        about("MINER", &format!("{threads} thread(s), RandomX in light mode, 256 MB for each after the first"));
        about("PAYS TO", &format!("the address in {file}"));
    }
    about("LOG", "times are UTC; speed is in hashes a second over 10 seconds, a minute and 15 minutes");
    let (tried, found, named) = (AtomicU64::new(0), AtomicU64::new(0), !peers.is_empty());
    thread::scope(|scope| {
        // Not when the first merged block comes: that block would wait most of a minute to be checked.
        scope.spawn(proof::merge::ready);
        for peer in peers {
            let node = &node;
            scope.spawn(move || stay(node, peer));
        }
        if let Some(p2pool) = &p2pool {
            let node = &node;
            scope.spawn(move || say("p2pool", &node::p2pool::serve(node, p2pool).to_string()));
        }
        if merging {
            let (node, mining) = (&node, miner.is_some());
            scope.spawn(move || merges(node, mining, archive, merge));
        }
        if let Some(miner) = &miner {
            for thread in 0..threads {
                let (node, work, tried) = (&node, &work, (&tried, &found));
                // The first asks the machine the node checks with, so mining on one thread takes no memory of its
                // own: a check waits for one try at most.
                scope.spawn(move || match thread {
                    0 => mine(node, miner, tried, work, named),
                    _ => mine(node, miner, tried, randomx::work(), named),
                });
            }
            scope.spawn(|| report(&node, &tried, &found, named));
        } else {
            scope.spawn(|| quiet(&node));
        }
        node.listen(&listener);
    });
    Ok(())
}

/// How long after a link to a peer named ends it is tried again.
const AGAIN: Duration = Duration::from_secs(30);
/// How often a mining node says how fast it mines.
const RATE: Duration = Duration::from_secs(10);
/// Said of the chain on a test network.
const NOTICE: &str =
    if cfg!(any(feature = "test-network", feature = "public-test-network")) { ", testnet" } else { "" };
/// The colour each kind of line has on a terminal, as the number of its escape sequence.
#[rustfmt::skip]
const COLOURS: [(&str, u8); 4] = [
    ("chain", 36),
    ("net",   34),
    ("miner", 35),
    ("block", 32),
];

/// Keeps a link to `peer`, a peer named on the command line, which is one to stay with: when the link ends it is
/// tried again.
fn stay(node: &Node<impl Fn(&[u8; 32], &[u8]) -> [u8; 32] + Sync, impl Fn(Proved<'_>) -> bool + Sync>, peer: &str) {
    loop {
        // The place without the node's name, which is as long as the line.
        let place = peer.split('=').next().unwrap_or(peer);
        let end = node.connect(peer);
        // Linked already, by way of the places the node joins by itself: nothing to say.
        if end.kind() != ErrorKind::AlreadyExists {
            say("net", &format!("{place}: {end}"));
        }
        thread::sleep(AGAIN);
    }
}

/// Merges for ever: what waits for the next block first, if the node mines; then, if it keeps every block, the
/// old blocks.
fn merges<W: Fn(&[u8; 32], &[u8]) -> [u8; 32] + Sync, P: Fn(Proved<'_>) -> bool + Sync>(
    node: &Node<W, P>,
    mining: bool,
    archive: bool,
    merge: impl Fn(&[tx::Paid<'_>]) -> Option<Vec<u8>> + Copy,
) {
    loop {
        let waiting = if mining { node.merge(merge) } else { 0 };
        let old = if waiting == 0 && archive { node.merge_old(merge) } else { Ok(None) };
        match (waiting, old) {
            (0, Ok(None)) => thread::sleep(RATE),
            (0, Ok(Some(height))) => say("merge", &format!("block {height}: a merge stands for its proofs")),
            (0, Err(e)) => {
                say("merge", &format!("the disk failed: {e}"));
                thread::sleep(RATE);
            }
            (merged, _) => say("miner", &format!("merged {merged} payments for the next block")),
        }
    }
}

/// Takes a job to the first of the mergers `free` that has none, waiting for one, and brings its part back.
fn ask(free: &Mutex<Vec<String>>, freed: &Condvar, me: &keys::Identity, job: &[u8]) -> Option<Vec<u8>> {
    let mut waiting = free.lock().unwrap_or_else(PoisonError::into_inner);
    let merger = loop {
        match waiting.pop() {
            Some(merger) => break merger,
            None => waiting = freed.wait(waiting).unwrap_or_else(PoisonError::into_inner),
        }
    };
    drop(waiting);
    let part = asked(&merger, me, job);
    if let Err(e) = &part {
        say("merge", &format!("{merger}: {e}"));
    }
    free.lock().unwrap_or_else(PoisonError::into_inner).push(merger);
    freed.notify_one();
    part.ok()
}

/// Sends a merger its job and takes the part it answers with, over an encrypted link on which each end has
/// shown who it is. A merger named as `<address>=<name>` must be that one.
fn asked(merger: &str, me: &keys::Identity, job: &[u8]) -> io::Result<Vec<u8>> {
    let (at, name) = merger.split_once('=').map_or((merger, None), |(at, name)| (at, Some(name)));
    let mut stream = TcpStream::connect(at)?;
    stream.set_read_timeout(Some(MERGED))?;
    let (mut seal, mut open, shown) = node::met(&mut stream, me, true)?;
    if name.is_some_and(|name| name != shown) {
        return Err(ErrorKind::PermissionDenied.into());
    }
    seal.send(&mut stream, job)?;
    let part = open.receive(&mut stream)?;
    if part.is_empty() || part.len() > PART { Err(ErrorKind::InvalidData.into()) } else { Ok(part) }
}

/// How long a merger has for a job: minutes on a slow machine.
const MERGED: Duration = Duration::from_secs(600);
/// The longest part taken from a merger: a proof of half a megabyte and what it carries, with room.
const PART: usize = 1 << 25;

/// Prints one line of the log: the time of day (UTC), what it is about and the text. On a terminal the line
/// goes above the status line, which stays the last.
fn say(about: &str, text: &str) {
    let day = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |now| now.as_secs() % 86_400);
    let time = format!("[{:02}:{:02}:{:02}]", day / 3_600, day / 60 % 60, day % 60);
    let status = STATUS.lock().unwrap_or_else(PoisonError::into_inner);
    if !io::stdout().is_terminal() {
        return println!("{time} {about:<5}  {text}");
    }
    let colour = COLOURS.iter().find(|(name, _)| *name == about).map_or(0, |(_, colour)| *colour);
    // A block found is the line a miner waits for: all of it in its colour.
    let lit = if about == "block" { format!("\x1b[1;{colour}m") } else { String::new() };
    print!("\r\x1b[2K\x1b[90m{time}\x1b[0m \x1b[{colour}m{about:<5}\x1b[0m  {lit}{text}\x1b[0m\n{status}");
    let _ = io::stdout().flush();
}

/// Puts `text` in place of the status line: the last line of a terminal, written over as it changes.
fn status(text: String) {
    let mut status = STATUS.lock().unwrap_or_else(PoisonError::into_inner);
    if io::stdout().is_terminal() {
        print!("\r\x1b[2K{text}");
        let _ = io::stdout().flush();
        *status = text;
    }
}

/// The status line as it was last written.
static STATUS: Mutex<String> = Mutex::new(String::new());

/// A bar of `CELLS` cells, as many of them full as `percent` says.
fn bar(percent: u64) -> String {
    let full = usize::try_from(percent.saturating_mul(CELLS as u64) / 100).map_or(CELLS, |full| full.min(CELLS));
    format!("\x1b[32m{}\x1b[90m{}\x1b[0m", "\u{2588}".repeat(full), "\u{2591}".repeat(CELLS - full))
}

/// The cells of a bar.
const CELLS: usize = 16;

/// The coin's name in letters, a line each: `null` and then `0z`, which is drawn in the coin's colour.
#[rustfmt::skip]
const LOGO: [(&str, &str); 5] = [
    ("                     _  _ ", "  ___             "),
    ("       _ __   _   _ | || |", " / _ \\  ____      "),
    ("      | '_ \\ | | | || || |", "| | | ||_  /      "),
    ("      | | | || |_| || || |", "| |_| | / /       "),
    ("      |_| |_| \\__,_||_||_|", " \\___/ /___|      "),
];
/// The frame's top and bottom lines.
const FRAME: [&str; 2] =
    ["+============================================+", "+-- private . post-quantum . proof of work --+"];
/// Draws the coin's name in its frame, and `under` it what the program is.
fn logo(under: &str) {
    let (grey, white, green, off) = ("\x1b[90m", "\x1b[1;97m", "\x1b[1;38;5;48m", "\x1b[0m");
    println!("\n {grey}{}{off}", FRAME[0]);
    for (null, rest) in LOGO {
        println!(" {grey}|{white}{null}{green}{rest}{grey}|{off}");
    }
    println!(" {grey}{}{off}\n   {white}{under}{off}\n", FRAME[1]);
}

/// Tries at one block before the next is made, so each is tried on the newest chain.
const TRIES: u64 = 100;

/// One line of what the node is, as it starts: a name in a column and what goes with it.
fn about(name: &str, text: &str) {
    let star = if name.is_empty() { ' ' } else { '*' };
    if io::stdout().is_terminal() {
        println!(" \x1b[32m{star}\x1b[0m \x1b[1;37m{name:<9}\x1b[0m \x1b[36m{text}\x1b[0m");
    } else {
        println!(" {star} {name:<9} {text}");
    }
}

/// Says where the chain is each time it has a new last block, and once a minute how fast the node mines: over
/// the last ten seconds, the minute and the quarter of an hour (none before that long has passed), and the most
/// it reached. On a terminal the last line is the status, written each second: the speed, the chain, and the
/// chance that the tries since the last block would have found one. Finding a block is luck, so a share of the
/// average work would pass 100% on every slow block; the chance, `1 - e^(-tries / difficulty)`, never does.
fn report(
    node: &Node<impl Fn(&[u8; 32], &[u8]) -> [u8; 32] + Sync, impl Fn(Proved<'_>) -> bool + Sync>,
    tried: &AtomicU64,
    found: &AtomicU64,
    named: bool,
) {
    let (mut past, mut most, mut last, mut paused) = (std::collections::VecDeque::new(), 0, node.height(), false);
    let mut stall = Stall::default();
    // The tries of this ten seconds so far, and those since the chain's last block.
    let (mut fresh, mut since) = (0_u64, 0_u64);
    for second in (1..=6 * RATE.as_secs()).cycle() {
        thread::sleep(Duration::from_secs(1));
        let tried = tried.swap(0, Relaxed);
        (fresh, since) = (fresh + tried, since + tried);
        if second.is_multiple_of(RATE.as_secs()) {
            past.push_front(std::mem::take(&mut fresh));
            past.truncate(90);
        }
        let over = |ticks: usize| {
            (past.len() >= ticks).then(|| past.iter().take(ticks).sum::<u64>() / (RATE.as_secs() * ticks as u64))
        };
        let (now, shown) =
            (over(1).unwrap_or(0), |speed: Option<u64>| speed.map_or("n/a".to_owned(), |s| s.to_string()));
        most = most.max(now);
        let ((difficulty, waiting, peers), height) = (node.status(), node.height());
        let moved = std::mem::replace(&mut last, height) != height;
        stall.tick(moved, || {
            let alone = difficulty.checked_div(over(6).unwrap_or(now));
            why(
                node,
                paused,
                &alone.map_or_else(String::new, |s| format!("; this node alone finds one in about {s} s")),
            )
        });
        if moved {
            since = 0;
            let alone = difficulty
                .checked_div(over(6).unwrap_or(now))
                .map_or_else(String::new, |s| format!(" (about {s} s a block alone)"));
            say(
                "chain",
                &format!("height {height}, difficulty {difficulty}{alone}, {waiting} tx waiting, {peers} peers"),
            );
        }
        // In whole percent, 99 at the most: the chance is never certain.
        let blocks = u32::try_from(since.saturating_mul(1_000) / difficulty.max(1)).unwrap_or(u32::MAX);
        let chance = 100.0 * (1.0 - (-f64::from(blocks) / 1_000.0).exp());
        let odds = (1..=99_u32).take_while(|percent| f64::from(*percent) <= chance).count() as u64;
        status(format!(
            " \x1b[1;35m{now} H/s\x1b[0m | height {height} | difficulty {difficulty} | odds {} {}% | {peers} peers | \
             {waiting} tx | {} found{}",
            bar(odds),
            odds,
            found.load(Relaxed),
            watch(node, named, &mut paused),
        ));
        if second == RATE.as_secs() {
            say(
                "miner",
                &format!(
                    "speed 10s/60s/15m {now} {} {} H/s, max {most} H/s, {} blocks found",
                    shown(over(6)),
                    shown(over(90)),
                    found.load(Relaxed)
                ),
            );
        }
    }
}

/// What a node that does not mine says: where the chain is and how many peers it has when either changes, and
/// what [`watch`] says.
fn quiet(node: &Node<impl Fn(&[u8; 32], &[u8]) -> [u8; 32] + Sync, impl Fn(Proved<'_>) -> bool + Sync>) {
    let (mut last, mut stall) = ((0, 0), Stall::default());
    loop {
        thread::sleep(RATE);
        let outdated = watch(node, false, &mut false);
        let now = (node.height(), node.status().2);
        stall.tick(now.0 != last.0, || why(node, false, ""));
        if std::mem::replace(&mut last, now) != now {
            say("chain", &format!("height {}, {} peers{outdated}", now.0, now.1));
        }
    }
}

/// Says what this build is: the network, the protocol, the commit the release script stamped, and that the
/// verifier it checks payments with refuses a payment with no proof, checked as it runs.
fn version() -> io::Result<()> {
    let network = String::from_utf8_lossy(tx::NETWORK);
    let commit = option_env!("NULL0Z_COMMIT").unwrap_or("none: not built by tools/release.sh");
    let unproven = tx::Tx {
        version: tx::VERSION,
        anchor: [0; 64],
        not_before: 0,
        reveal: [0; 32],
        nullifiers: vec![[1; 64], [2; 64]],
        outputs: vec![],
        t_inputs: vec![],
        t_outputs: vec![],
        fee: 0,
        proof: vec![],
        relay: None,
    };
    let refused = !proof::proves(Proved::Tx(&unproven, 0));
    println!("node of {network}, protocol {}, commit {commit}", peer::PROTOCOL);
    println!("proofs checked: {}", if refused { "yes, a payment with no proof is refused" } else { "NO" });
    if refused { Ok(()) } else { Err(ErrorKind::Other.into()) }
}

/// How long the chain's last block has stood, in ticks of the report: past `STALLED` the node says why, and again
/// each `STALLED` after.
#[derive(Default)]
struct Stall(u64);

/// Seconds the last block may stand before the node says why: six blocks' time.
const STALLED: u64 = chain::WAIT;

impl Stall {
    /// Counts a tick, `moved` if the chain has a new last block since the one before; says why it has not when due.
    fn tick(&mut self, moved: bool, why: impl FnOnce() -> String) {
        self.0 = if moved { 0 } else { self.0 + 1 };
        if self.0 > 0 && (self.0 * RATE.as_secs()).is_multiple_of(STALLED) {
            say("chain", &format!("no new block for {} minutes: {}", self.0 * RATE.as_secs() / 60, why()));
        }
    }
}

/// Why the chain's last block stands, as far as this node can tell; `mining` says what its own mining adds.
fn why(
    node: &Node<impl Fn(&[u8; 32], &[u8]) -> [u8; 32] + Sync, impl Fn(Proved<'_>) -> bool + Sync>,
    paused: bool,
    mining: &str,
) -> String {
    let peers = node.status().2;
    if node.outdated() {
        "a peer runs a newer protocol: this node may not take its blocks; update it".to_owned()
    } else if peers == 0 {
        "no peer, so no block can reach this node".to_owned()
    } else if paused {
        "mining waits for a peer".to_owned()
    } else {
        format!("{peers} peers and none has a newer block: the network has not found one at this difficulty{mining}")
    }
}

/// Says once each peer that runs another protocol, and when mining pauses or goes on, and gives what the status
/// line adds: that the node is out of date, or that mining waits for a peer.
fn watch(
    node: &Node<impl Fn(&[u8; 32], &[u8]) -> [u8; 32] + Sync, impl Fn(Proved<'_>) -> bool + Sync>,
    named: bool,
    paused: &mut bool,
) -> String {
    let ours = peer::PROTOCOL;
    for (at, theirs) in node.other_protocols() {
        let older = if theirs < ours { "that node" } else { "this node" };
        say("net", &format!("peer {at} runs protocol {theirs}, this node runs {ours}: {older} must be updated"));
    }
    if waits(node, named) != std::mem::replace(paused, waits(node, named)) {
        say(
            "miner",
            if *paused {
                "paused: no peer for a while, and a chain mined alone is one the network would not take"
            } else {
                "going on: a peer is back"
            },
        );
    }
    let mut more = String::new();
    if node.outdated() {
        more += " | \x1b[1;31mout of date: update\x1b[0m";
    }
    if *paused {
        more += " | paused: no peer";
    }
    more
}

/// Whether mining waits: the node was told of peers and has had none for `ALONE` seconds. The first node of a
/// network, told of none, mines alone.
fn waits(
    node: &Node<impl Fn(&[u8; 32], &[u8]) -> [u8; 32] + Sync, impl Fn(Proved<'_>) -> bool + Sync>,
    named: bool,
) -> bool {
    named && node.alone() >= ALONE
}

/// Seconds without a peer after which a node told of peers stops mining until one is back (provisional).
const ALONE: u64 = if cfg!(feature = "test-network") { 30 } else { 600 };

/// Mines on this thread for as long as the program runs and counts the tries that found nothing in `tried`. It
/// waits while [`waits`] says so.
fn mine(
    node: &Node<impl Fn(&[u8; 32], &[u8]) -> [u8; 32] + Sync, impl Fn(Proved<'_>) -> bool + Sync>,
    to: &Address,
    (tried, found): (&AtomicU64, &AtomicU64),
    work: impl Fn(&[u8; 32], &[u8]) -> [u8; 32],
    named: bool,
) {
    loop {
        if waits(node, named) {
            thread::sleep(Duration::from_secs(1));
            continue;
        }
        match node.mine(to, TRIES, &work) {
            // A block is found half way through its tries on average.
            Ok(true) => {
                tried.fetch_add(TRIES / 2, Relaxed);
                let found = found.fetch_add(1, Relaxed) + 1;
                say(
                    "block",
                    &format!("found block {}, the reward to this wallet ({found} since the start)", node.height()),
                );
            }
            Ok(false) => _ = tried.fetch_add(TRIES, Relaxed),
            Err(e) => return say("miner", &format!("stopped: {e}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The real work function, start to end: a block mined under RandomX is one the node's own check takes.
    #[test]
    fn a_block_is_mined_under_randomx() {
        let dir = std::env::temp_dir().join(format!("coin-node-{}-randomx", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let node = Node::open(&dir, false, randomx::work(), |_| false).unwrap();
        let mined = node.mine(&keys::address(&[9; 32], 0), 100, randomx::work()).unwrap();
        assert!(mined, "the first block's difficulty is 1");
        assert_eq!(node.height(), 1);
        drop(node);
        let again = Node::open(&dir, false, |_: &[u8; 32], _: &[u8]| [0xff; 32], |_| false).unwrap();
        assert_eq!(again.height(), 1, "and it is read back from the disk");
    }
}

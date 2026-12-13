//! The node program (spec: "Network", "Consensus"). `node --name <directory>` prints the node's name, what peers
//! pin and a relay is registered by, from the identity in the directory (made the first time), for scripts to
//! read; the start-up lines are for people and may change. Otherwise
//! `node <directory> <address to listen on> [--tor <proxy>] [--unlisted] [--relay <place> [--hub <port>]] [--p2pool <place>] [--archive] [--merge [--mergers <address>,...]] [--mine <file> [--threads <number>] [--fast]] [peer]...`.
//!
//! It keeps the chain in the directory, takes connections at the address and connects to each peer named, again
//! whenever that link ends. With `--mine` it mines too, paying the address whose text is in the file (`wallet address`
//! writes it): on one thread unless `--threads` asks for more, each after the first with 256 MB more than the 256 MB a
//! node checks work with. With `--fast` each mining thread hashes in RandomX's fast mode, several times faster, over
//! one 2 GB dataset they share, and 2 MB each (built in about half a minute, again when the key changes): for a machine with the
//! memory to spare. What it prints is a log, each line with the time (UTC) and what the line is about, and every
//! ten seconds a mining node says how fast it mines and where the chain is. With `--archive` it keeps every block for
//! good. With `--merge` a mining node also merges the waiting payments, for its blocks to carry one proof in place of
//! theirs (`docs/block.md`): every core for about 16 seconds a payment, and gigabytes of memory; and a node that keeps
//! every block merges the old ones and deletes their proofs. With `--unlisted` it tells no peer where it listens, so no node passes its address on: for a computer at home. With `--tor` every link it makes goes by the SOCKS5 proxy
//! at that address, Tor's, and a peer may be named by an onion address. With `--mergers` the merging is done by the
//! machines at those addresses, each running `merger`, a job each at a time. With `--relay` it is a relay at that
//! place, its address on the internet, and names its hub, which it always runs, at `--hub` or the next port: once a bond for its name is on the chain (`wallet relay-bond`), it says so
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
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tx::Proved;

/// The place `--relay <place>` names and its hub's port, `--hub <port>` or the port after the relay's.
fn relaying(rest: &mut Vec<String>) -> io::Result<Option<(std::net::SocketAddr, u16)>> {
    let (relay, hub) = (valued(rest, "--relay"), valued(rest, "--hub"));
    let Some(place) = relay else { return Ok(None) };
    let place: std::net::SocketAddr = place.parse().map_err(|_| ErrorKind::InvalidInput)?;
    let hub = hub.map_or(Ok(place.port().wrapping_add(1)), |port| port.parse().map_err(|_| ErrorKind::InvalidInput));
    Ok(Some((place, hub?)))
}

/// The value after `flag` at the front of `rest`, both taken off. A flag with nothing after it is left, to be
/// refused as out of place.
fn valued(rest: &mut Vec<String>, flag: &str) -> Option<String> {
    (rest.len() > 1 && rest[0] == flag).then(|| rest.drain(..2).nth(1)).flatten()
}

/// Where the node takes connections: `at`, or for an unlisted node the same port on this computer alone, so no
/// outside node can link to it and learn its address from the link (audit #71). Its own wallets reach it there.
fn listening(at: &str, unlisted: bool) -> io::Result<std::net::SocketAddr> {
    let at: std::net::SocketAddr = at.parse().map_err(|_| ErrorKind::InvalidInput)?;
    let loopback =
        if at.is_ipv4() { std::net::Ipv4Addr::LOCALHOST.into() } else { std::net::Ipv6Addr::LOCALHOST.into() };
    Ok(if unlisted { std::net::SocketAddr::new(loopback, at.port()) } else { at })
}

/// Where the node listens, as its log says it.
fn heard_at(at: std::net::SocketAddr, tor: Option<&str>, unlisted: bool) -> String {
    match tor {
        Some(tor) => format!("{at}, by Tor at {tor}"),
        None if unlisted => format!("{at}, unlisted: this computer alone"),
        None => at.to_string(),
    }
}

/// What `--mine <file> [--threads <number>] [--fast]` asks for, at the front of `rest`: the file, the threads (0
/// for none), fast mode, and the peers after.
fn mining(rest: &[String]) -> io::Result<(Option<&String>, usize, bool, &[String])> {
    let (file, threads, peers) = match rest {
        [mine, file, flag, threads, peers @ ..] if mine == "--mine" && flag == "--threads" => {
            (Some(file), threads.parse().map_err(|_| ErrorKind::InvalidInput)?, peers)
        }
        [mine, file, peers @ ..] if mine == "--mine" => (Some(file), 1, peers),
        peers => (None, 0, peers),
    };
    let fast = file.is_some() && peers.first().is_some_and(|flag| flag == "--fast");
    Ok((file, threads, fast, &peers[usize::from(fast)..]))
}

fn main() -> io::Result<()> {
    let mut args = std::env::args().skip(1);
    match (std::env::args().nth(1).as_deref(), std::env::args().nth(2)) {
        (Some("--version"), _) => return version(),
        (Some("--name"), Some(dir)) => return writeln!(io::stdout(), "{}", node::name(Path::new(&dir))?),
        _ => {}
    }
    let (Some(dir), Some(at)) = (args.next(), args.next()) else {
        eprintln!(
            "usage: node <directory> <address to listen on> [--tor <proxy>] [--unlisted] [--relay <place> [--hub <port>]] [--p2pool <place>] [--archive] [--merge [--mergers <address>,...]] [--mine <file> [--threads <number>] [--fast]] [peer]..."
        );
        return Err(ErrorKind::InvalidInput.into());
    };
    let mut rest: Vec<String> = args.collect();
    // A computer at home keeps its place to itself: it tells no peer where it listens, so none passes it on. Taken
    // wherever it stands among the arguments, since updaters already out in the world put it after the others.
    let unlisted = rest.iter().position(|flag| flag == "--unlisted").map(|at| rest.remove(at)).is_some();
    // Tor's proxy, if every link is to go by it.
    let tor = valued(&mut rest, "--tor");
    let relay = relaying(&mut rest)?;
    // Where P2Pool asks for blocks to merge-mine with Monero.
    let p2pool = valued(&mut rest, "--p2pool");
    let p2pool = p2pool.map(TcpListener::bind).transpose()?;
    let mut flag = |flag: &str| rest.first().is_some_and(|first| first == flag).then(|| rest.remove(0)).is_some();
    let (archive, merging) = (flag("--archive"), flag("--merge"));
    // The machines that merge for this one, if any: each does one job at a time.
    let mergers = valued(&mut rest, "--mergers");
    let mergers: Vec<String> = mergers.iter().flat_map(|list| list.split(',')).map(String::from).collect();
    let (file, threads, fast, peers) = mining(&rest)?;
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
    let node = Node::open(Path::new(&dir), archive, &work, proof::proves)?
        .through(tor.clone())
        .unlisted(unlisted)
        .relaying(relay);
    let (free, freed, me) = (Mutex::new(mergers.clone()), Condvar::new(), node::identity(Path::new(&dir))?);
    let ask = |job: &[u8]| ask(&free, &freed, &me, job);
    let merge = |paid: &[tx::Paid<'_>]| {
        if mergers.is_empty() { proof::merge::merged(paid) } else { proof::merge::merged_by(paid, &ask) }
    };
    let listener = TcpListener::bind(listening(&at, unlisted)?)?;
    if io::stdout().is_terminal() {
        // The window's name, and the coin's.
        print!("\x1b]0;Null0z node{}\x07", if file.is_some() { " and miner" } else { "" });
        logo(if file.is_some() { "node and miner" } else { "node" });
    }
    about("VERSION", &format!("{}, protocol {}", env!("CARGO_PKG_VERSION"), peer::PROTOCOL));
    about("NETWORK", &String::from_utf8_lossy(tx::NETWORK));
    about("HEIGHT", &node.height().to_string());
    about("LISTENING", &heard_at(listener.local_addr()?, tor.as_deref(), unlisted));
    about("NODE ID", &node.name());
    if let Some((place, hub)) = relay {
        about("RELAY", &format!("{place}, its hub at port {hub}"));
    }
    if let Some(p2pool) = &p2pool {
        about("P2POOL", &format!("http://{}", p2pool.local_addr()?));
    }
    for peer in peers {
        about("PEER", peer.split('=').next().unwrap_or(peer));
    }
    if let Some(miner) = &miner {
        let mode = if fast { ", fast mode, 2 GB shared" } else { "" };
        about("MINING", &format!("{threads} {}{mode}", if threads == 1 { "thread" } else { "threads" }));
        about("RANDOMX", &randomx::flags());
        let text = wallet::text(miner);
        about("REWARDS TO", &format!("{}...{}", &text[..16], &text[text.len() - 8..]));
    }
    about("TIMES", "UTC");
    let (tried, found, named) = (AtomicU64::new(0), AtomicU64::new(0), !peers.is_empty());
    let dataset = randomx::Dataset::default(); // fast mode's, one for every mining thread
    thread::scope(|scope| {
        // Others make the mergers, 2 GB, when a merged block first comes; it then waits a minute to be checked.
        merging.then(|| scope.spawn(proof::merge::ready));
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
                let (node, work, tried, dataset) = (&node, &work, (&tried, &found), &dataset);
                // The first asks the machine the node checks with, so mining on one thread takes no memory of its
                // own: a check waits for one try at most.
                scope.spawn(move || match thread {
                    _ if fast => mine(node, miner, tried, fasten(work, dataset), named),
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
    let mut closed = 0;
    loop {
        // The place without the node's name, which is as long as the line.
        let place = peer.split('=').next().unwrap_or(peer);
        let end = node.connect(peer);
        // A link the other end closes again and again is one it refuses.
        closed = if matches!(end.kind(), ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted) {
            closed + 1
        } else {
            0
        };
        if closed == 3 {
            // It cannot say which: it holds as many links from this address's part of the network as it takes (other
            // nodes behind the same address count), or another node at this address uses the same port.
            let why = "it may hold as many links from this network as it takes, or another node here uses this port";
            say("net", &format!("{place} refuses this node: {why}; a node at home can be named as a peer instead"));
        }
        // Linked already, by way of the places the node joins by itself: nothing to say.
        if end.kind() != ErrorKind::AlreadyExists && closed < 3 {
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
        println!(" \x1b[32m{star}\x1b[0m \x1b[1;37m{name:<10}\x1b[0m \x1b[36m{text}\x1b[0m");
    } else {
        println!(" {star} {name:<10} {text}");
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
    let mut reported = 0;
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
        checked(node, &mut reported);
        let moved = std::mem::replace(&mut last, height) != height;
        stall.tick(moved, || wrong(node, paused));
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

/// Says a relay's report when it makes a new one: the stretch, the relays it checked and how many answered, and
/// its own count of the period as the chain has it (`coinbase::checks`).
fn checked(
    node: &Node<impl Fn(&[u8; 32], &[u8]) -> [u8; 32] + Sync, impl Fn(Proved<'_>) -> bool + Sync>,
    last: &mut u64,
) {
    let ((stretch, checked, answered), (done, due)) = node.checked();
    if checked > 0 && std::mem::replace(last, stretch) != stretch {
        let count = format!("this relay's count of the period {done} of {due}");
        say("relay", &format!("checked {checked} in stretch {stretch}, {answered} answered; {count}"));
    }
}

/// What a node that does not mine says: where the chain is and how many peers it has when either changes, and
/// what [`watch`] says.
fn quiet(node: &Node<impl Fn(&[u8; 32], &[u8]) -> [u8; 32] + Sync, impl Fn(Proved<'_>) -> bool + Sync>) {
    let (mut last, mut stall, mut reported) = ((0, 0), Stall::default(), 0);
    loop {
        thread::sleep(RATE);
        let outdated = watch(node, false, &mut false);
        let now = (node.height(), node.status().2);
        checked(node, &mut reported);
        stall.tick(now.0 != last.0, || wrong(node, false));
        if std::mem::replace(&mut last, now) != now {
            say("chain", &format!("height {}, {} peers{outdated}", now.0, now.1));
        }
    }
}

/// Says what this build is: the network, the protocol, the commit the release script stamped, and that the
/// verifier it checks payments with refuses a payment with no proof, checked as it runs.
fn version() -> io::Result<()> {
    let network = String::from_utf8_lossy(tx::NETWORK);
    let commit = option_env!("NULL0Z_COMMIT").unwrap_or("none: not built by release/make.cmd");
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

/// When the chain's last block came, and when the node last said what is wrong: past `STALLED` without a block
/// it says so, and again each `STALLED` after, but only if something is wrong. A long wait alone is luck.
struct Stall(Instant, Instant);

impl Default for Stall {
    fn default() -> Self {
        Stall(Instant::now(), Instant::now())
    }
}

/// Seconds the last block may stand before the node looks for what is wrong: six blocks' time.
const STALLED: u64 = chain::WAIT;

impl Stall {
    /// Notes a look at the chain, `moved` if it has a new last block since the one before; says what is wrong
    /// when due.
    fn tick(&mut self, moved: bool, wrong: impl FnOnce() -> Option<String>) {
        let stalled = Duration::from_secs(STALLED);
        if moved {
            self.0 = Instant::now();
        } else if self.0.elapsed() >= stalled && self.1.elapsed() >= stalled {
            self.1 = Instant::now();
            if let Some(wrong) = wrong() {
                say("chain", &wrong);
            }
        }
    }
}

/// What keeps new blocks from this node, if anything does, in a few words.
fn wrong(
    node: &Node<impl Fn(&[u8; 32], &[u8]) -> [u8; 32] + Sync, impl Fn(Proved<'_>) -> bool + Sync>,
    paused: bool,
) -> Option<String> {
    if node.outdated() {
        Some(format!("a peer runs protocol {}: update", node.newest()))
    } else if node.status().2 == 0 {
        Some("no peers".to_owned())
    } else if paused {
        Some("mining paused: no peer".to_owned())
    } else if node.best() > node.height().saturating_sub(1) {
        Some(format!("behind: a peer is at block {}", node.best()))
    } else {
        None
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

/// A mining thread's work in fast mode, its own machine's over the one `dataset`; a dataset that cannot be had leaves
/// it on `light`.
fn fasten<'a>(
    light: impl Fn(&[u8; 32], &[u8]) -> [u8; 32] + 'a,
    dataset: &'a randomx::Dataset,
) -> impl Fn(&[u8; 32], &[u8]) -> [u8; 32] + 'a {
    let fast = randomx::Fast::new(dataset);
    move |key, bytes| fast.hash(key, bytes).unwrap_or_else(|| light(key, bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The real work function, start to end: a block mined under RandomX is one the node's own check takes.
    #[test]
    fn an_unlisted_node_listens_on_this_computer_alone_and_a_flag_without_its_value_is_refused() {
        assert_eq!(listening("0.0.0.0:18445", true).unwrap().to_string(), "127.0.0.1:18445");
        assert_eq!(listening("[::]:18445", true).unwrap().to_string(), "[::1]:18445");
        assert_eq!(listening("0.0.0.0:18445", false).unwrap().to_string(), "0.0.0.0:18445");
        let mut rest = vec!["--tor".to_owned()];
        assert_eq!(valued(&mut rest, "--tor"), None);
        assert_eq!(rest, ["--tor"], "left, to be refused as out of place");
    }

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

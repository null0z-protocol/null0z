//! The node program (spec: "Network", "Consensus"):
//! `node <directory> <address to listen on> [--tor <proxy>] [--archive] [--merge [--mergers <address>,...]] [--mine <file> [--threads <number>]] [peer]...`.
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
//! machines at those addresses, each running `merger`, a job each at a time. A shielded transaction is taken if its
//! spend proof checks (`proof::checks`): the whole spend, its signature included.

use keys::Address;
use node::Node;
use std::fs;
use std::io::{self, ErrorKind, IsTerminal};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Condvar, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tx::Proved;

fn main() -> io::Result<()> {
    let mut args = std::env::args().skip(1);
    let (Some(dir), Some(at)) = (args.next(), args.next()) else {
        eprintln!(
            "usage: node <directory> <address to listen on> [--tor <proxy>] [--archive] [--merge [--mergers <address>,...]] [--mine <file> [--threads <number>]] [peer]..."
        );
        return Err(ErrorKind::InvalidInput.into());
    };
    let mut rest: Vec<String> = args.collect();
    // Tor's proxy, if every link is to go by it.
    let tor = rest.first().is_some_and(|flag| flag == "--tor").then(|| rest.drain(..2).nth(1)).flatten();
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
    let miner = match file {
        Some(file) => Some(wallet::parse(fs::read_to_string(file)?.trim()).ok_or(ErrorKind::InvalidInput)?),
        None => None,
    };
    let work = randomx::work();
    let node = Node::open(Path::new(&dir), archive, &work, proof::proves)?.through(tor.clone());
    let (free, freed, me) = (Mutex::new(mergers.clone()), Condvar::new(), node::identity(Path::new(&dir))?);
    let ask = |job: &[u8]| ask(&free, &freed, &me, job);
    let merge = |paid: &[tx::Paid<'_>]| {
        if mergers.is_empty() { proof::merge::merged(paid) } else { proof::merge::merged_by(paid, &ask) }
    };
    let listener = TcpListener::bind(&at)?;
    say("chain", &format!("{} blocks in {dir}{NOTICE}", node.height()));
    say(
        "net",
        &format!(
            "listening on {at}{}",
            tor.map_or_else(String::new, |tor| format!(", every link by the proxy at {tor}"))
        ),
    );
    say("net", &format!("this node is {0}: a peer named as <address>={0} must be this one", node.name()));
    if file.is_some() {
        say("miner", &format!("threads: {threads}, RandomX in light mode, 256 MB for each after the first"));
    }
    let (tried, found) = (AtomicU64::new(0), AtomicU64::new(0));
    thread::scope(|scope| {
        // Not when the first merged block comes: that block would wait most of a minute to be checked.
        scope.spawn(proof::merge::ready);
        for peer in peers {
            let node = &node;
            // A peer named is one to stay with: when the link ends it is tried again.
            scope.spawn(move || {
                loop {
                    say("net", &format!("{peer}: {}", node.connect(peer)));
                    thread::sleep(AGAIN);
                }
            });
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
                    0 => mine(node, miner, tried, work),
                    _ => mine(node, miner, tried, randomx::work()),
                });
            }
            scope.spawn(|| report(&node, &tried, &found));
        } else {
            // A node that does not mine says where the chain is and how many peers it has when either changes.
            scope.spawn(|| {
                let mut last = (0, 0);
                loop {
                    thread::sleep(RATE);
                    let now = (node.height(), node.status().2);
                    if std::mem::replace(&mut last, now) != now {
                        say("chain", &format!("height {}, {} peers", now.0, now.1));
                    }
                }
            });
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
const NOTICE: &str = if cfg!(any(feature = "test-network", feature = "public-test-network")) {
    "; this is the Null0z test network, its coins are worth nothing; times are UTC"
} else {
    ""
};
/// The colour each kind of line has on a terminal, as the number of its escape sequence.
#[rustfmt::skip]
const COLOURS: [(&str, u8); 4] = [
    ("chain", 36),
    ("net",   34),
    ("miner", 35),
    ("block", 32),
];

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

/// Prints one line of the log: the time of day (UTC), what it is about and the text.
fn say(about: &str, text: &str) {
    let day = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |now| now.as_secs() % 86_400);
    let colour = COLOURS.iter().find(|(name, _)| *name == about).filter(|_| io::stdout().is_terminal());
    let (on, off) = colour.map_or_else(Default::default, |(_, colour)| (format!("[{colour}m"), "[0m"));
    println!("[{:02}:{:02}:{:02}] {on}{about:<5}{off}  {text}", day / 3_600, day / 60 % 60, day % 60);
}
/// Tries at one block before the next is made, so each is tried on the newest chain.
const TRIES: u64 = 100;

/// Says once a minute, and ten seconds after the start, how fast the node mines (over the last ten seconds, the
/// minute and the quarter of an hour), where the chain is, how long this miner alone takes for a block at the
/// minute's speed, and how many it has found.
fn report(
    node: &Node<impl Fn(&[u8; 32], &[u8]) -> [u8; 32] + Sync, impl Fn(Proved<'_>) -> bool + Sync>,
    tried: &AtomicU64,
    found: &AtomicU64,
) {
    let (mut past, mut ticks) = (std::collections::VecDeque::new(), 0);
    loop {
        thread::sleep(RATE);
        past.push_front(tried.swap(0, Relaxed));
        let first = past.len() == 1;
        past.truncate(90);
        ticks = (ticks + 1) % 6;
        if !first && ticks != 0 {
            continue;
        }
        let over = |ticks: usize| {
            let ticks = ticks.min(past.len());
            past.iter().take(ticks).sum::<u64>() / (RATE.as_secs() * ticks as u64)
        };
        let ((difficulty, waiting, peers), height) = (node.status(), node.height());
        let alone =
            difficulty.checked_div(over(6)).map_or_else(String::new, |s| format!(", a block in about {s} s alone"));
        say(
            "miner",
            &format!(
                "{} H/s (a minute {}, 15 minutes {}), height {height}, difficulty {difficulty}{alone}, {} found, \
                 {waiting} tx waiting, {peers} peers",
                over(1),
                over(6),
                over(90),
                found.load(Relaxed),
            ),
        );
    }
}

/// Mines on this thread for as long as the program runs and counts the tries that found nothing in `tried`.
fn mine(
    node: &Node<impl Fn(&[u8; 32], &[u8]) -> [u8; 32] + Sync, impl Fn(Proved<'_>) -> bool + Sync>,
    to: &Address,
    (tried, found): (&AtomicU64, &AtomicU64),
    work: impl Fn(&[u8; 32], &[u8]) -> [u8; 32],
) {
    loop {
        match node.mine(to, TRIES, &work) {
            // A block is found half way through its tries on average.
            Ok(true) => {
                tried.fetch_add(TRIES / 2, Relaxed);
                let found = found.fetch_add(1, Relaxed) + 1;
                say(
                    "block",
                    &format!("mined block {}, the reward to this wallet ({found} since the start)", node.height()),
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

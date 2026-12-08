//! The node program (spec: "Network", "Consensus"):
//! `node <directory> <address to listen on> [--mine <file> [--threads <number>]] [peer]...`.
//!
//! It keeps the chain in the directory, takes connections at the address and connects to each peer named. With
//! `--mine` it mines too, paying the address whose text is in the file (`wallet address` writes it): on one thread
//! unless `--threads` asks for more, each with 256 MB, and it says once a minute how fast. A shielded
//! transaction is taken if its spend proof checks (`proof::checks`), which so far proves no signature.

use keys::Address;
use node::Node;
use std::fs;
use std::io::{self, ErrorKind};
use std::net::TcpListener;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::thread;
use std::time::Duration;
use tx::Tx;

fn main() -> io::Result<()> {
    let mut args = std::env::args().skip(1);
    let (Some(dir), Some(at)) = (args.next(), args.next()) else {
        eprintln!("usage: node <directory> <address to listen on> [--mine <file> [--threads <number>]] [peer]...");
        return Err(ErrorKind::InvalidInput.into());
    };
    let rest: Vec<String> = args.collect();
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
    let node = Node::open(Path::new(&dir), randomx::work(), proof::checks)?;
    let listener = TcpListener::bind(&at)?;
    println!("{} blocks; listening on {at}", node.height());
    let tried = AtomicU64::new(0);
    thread::scope(|scope| {
        for peer in peers {
            let node = &node;
            scope.spawn(move || println!("{peer}: {}", node.connect(peer)));
        }
        if let Some(miner) = &miner {
            for _ in 0..threads {
                scope.spawn(|| mine(&node, miner, &tried));
            }
            scope.spawn(|| {
                loop {
                    thread::sleep(RATE);
                    println!("mining at about {} hashes a second", tried.swap(0, Relaxed) / RATE.as_secs());
                }
            });
        }
        node.listen(&listener);
    });
    Ok(())
}

/// How often a mining node says how fast it mines.
const RATE: Duration = Duration::from_secs(60);
/// Tries at one block before the next is made, so each is tried on the newest chain.
const TRIES: u64 = 100;

/// Mines on this thread for as long as the program runs, with a RandomX machine of its own, and counts the
/// tries that found nothing in `tried`.
fn mine(
    node: &Node<impl Fn(&[u8; 32], &[u8]) -> [u8; 32] + Sync, impl Fn(&Tx, u64) -> bool + Sync>,
    to: &Address,
    tried: &AtomicU64,
) {
    let work = randomx::work();
    loop {
        match node.mine(to, TRIES, &work) {
            Ok(true) => println!("mined block {}", node.height()),
            Ok(false) => _ = tried.fetch_add(TRIES, Relaxed),
            Err(e) => return eprintln!("mining stopped: {e}"),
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
        let node = Node::open(&dir, randomx::work(), |_, _| false).unwrap();
        let mined = node.mine(&keys::address(&[9; 32], 0), 100, randomx::work()).unwrap();
        assert!(mined, "the first block's difficulty is 1");
        assert_eq!(node.height(), 1);
        drop(node);
        let again = Node::open(&dir, |_: &[u8; 32], _: &[u8]| [0xff; 32], |_, _| false).unwrap();
        assert_eq!(again.height(), 1, "and it is read back from the disk");
    }
}

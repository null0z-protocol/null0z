//! The node program (spec: "Network", "Consensus"):
//! `node <directory> <address to listen on> [--mine <file>] [peer]...`.
//!
//! It keeps the chain in the directory, takes connections at the address and connects to each peer named. With
//! `--mine` it mines too, paying the address whose text is in the file (`wallet address` writes it). A shielded
//! transaction is taken if its spend proof checks (`proof::checks`), which so far proves no signature.

use keys::Address;
use node::Node;
use std::fs;
use std::io::{self, ErrorKind};
use std::net::TcpListener;
use std::path::Path;
use std::thread;
use tx::Tx;

fn main() -> io::Result<()> {
    let mut args = std::env::args().skip(1);
    let (Some(dir), Some(at)) = (args.next(), args.next()) else {
        eprintln!("usage: node <directory> <address to listen on> [--mine <file>] [peer]...");
        return Err(ErrorKind::InvalidInput.into());
    };
    let rest: Vec<String> = args.collect();
    let (miner, peers) = match &rest[..] {
        [flag, file, peers @ ..] if flag == "--mine" => {
            (Some(wallet::parse(fs::read_to_string(file)?.trim()).ok_or(ErrorKind::InvalidInput)?), peers)
        }
        peers => (None, peers),
    };
    let node = Node::open(Path::new(&dir), randomx::work(), proof::checks)?;
    let listener = TcpListener::bind(&at)?;
    println!("{} blocks; listening on {at}", node.height());
    thread::scope(|threads| {
        for peer in peers {
            let node = &node;
            threads.spawn(move || println!("{peer}: {}", node.connect(peer)));
        }
        if let Some(miner) = &miner {
            threads.spawn(|| mine(&node, miner));
        }
        node.listen(&listener);
    });
    Ok(())
}

/// Mines for as long as the program runs, a hundred tries at a time so each block is tried on the newest chain.
fn mine(node: &Node<impl Fn(&[u8; 32], &[u8]) -> [u8; 32] + Sync, impl Fn(&Tx, u64) -> bool + Sync>, to: &Address) {
    loop {
        match node.mine(to, 100) {
            Ok(true) => println!("mined block {}", node.height()),
            Ok(false) => {}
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
        assert!(node.mine(&keys::address(&[9; 32], 0), 100).unwrap(), "the first block's difficulty is 1");
        assert_eq!(node.height(), 1);
        drop(node);
        let again = Node::open(&dir, |_: &[u8; 32], _: &[u8]| [0xff; 32], |_, _| false).unwrap();
        assert_eq!(again.height(), 1, "and it is read back from the disk");
    }
}

//! The node program (spec: "Network", "Consensus"): `node <directory> <address to listen on> [peer]...`.
//!
//! It keeps the chain in the directory, takes connections at the address and connects to each peer named. Until
//! the spend proof is wired in it refuses every shielded transaction, so it follows a chain of mined blocks and
//! transparent payments only.

use node::Node;
use randomx::RandomX;
use std::io::{self, ErrorKind};
use std::net::TcpListener;
use std::path::Path;
use std::sync::mpsc::{self, Sender};
use std::thread;

fn main() -> io::Result<()> {
    let mut args = std::env::args().skip(1);
    let (Some(dir), Some(at)) = (args.next(), args.next()) else {
        eprintln!("usage: node <directory> <address to listen on> [peer]...");
        return Err(ErrorKind::InvalidInput.into());
    };
    let node = Node::open(Path::new(&dir), work(), |_, _| false)?;
    let listener = TcpListener::bind(&at)?;
    println!("{} blocks; listening on {at}", node.height());
    thread::scope(|peers| {
        for peer in args {
            let node = &node;
            peers.spawn(move || println!("{peer}: {}", node.connect(&peer)));
        }
        node.listen(&listener);
    });
    Ok(())
}

/// RandomX as a function of key and header bytes. A machine cannot move between threads, so one thread owns
/// them and is asked: it keeps a machine for each of the two keys last used, which are the two a chain's newest
/// blocks are mined under. Making one takes about a second and 256 MB.
fn work() -> impl Fn(&[u8; 32], &[u8]) -> [u8; 32] + Sync {
    let (ask, asked) = mpsc::channel::<([u8; 32], Vec<u8>, Sender<[u8; 32]>)>();
    thread::spawn(move || {
        let mut machines: Vec<([u8; 32], RandomX)> = vec![];
        for (key, bytes, answer) in asked {
            if machines.iter().all(|(of, _)| *of != key) {
                machines.truncate(1);
                machines.insert(0, (key, RandomX::new(&key).expect("RandomX needs 256 MB of memory")));
            }
            let machine = machines.iter().find(|(of, _)| *of == key).map(|(_, machine)| machine);
            let hash = machine.and_then(|machine| machine.hash(&bytes)).expect("header bytes are never empty");
            let _ = answer.send(hash);
        }
    });
    move |key, bytes| {
        let (answer, answered) = mpsc::channel();
        ask.send((*key, bytes.to_vec(), answer)).expect("the RandomX thread runs as long as the program");
        answered.recv().expect("the RandomX thread answers every question")
    }
}

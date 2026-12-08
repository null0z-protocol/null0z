//! A node on the network (spec: "Network"): it takes connections and makes them, opens the encrypted link of
//! `crates/link` on each, and holds the conversation of `crates/peer` with every peer over one chain. When a
//! peer's blocks give the chain a new last block, every other peer is told.
//!
//! It can mine too: an empty block on its chain, the reward to one address, in the light mode a node checks work
//! with. That is slow, and enough for a test network.
//!
//! Each peer has a thread, and the chain is behind one lock, so blocks are checked one at a time. Not here yet:
//! choosing peers and finding them, the verification budget, a wait limit on a silent peer, relaying
//! transactions and mining them, and a pruned node fetching a deep fork from an archive node.

use chain::Header;
use forks::{Forks, Refused};
use keys::Address;
use link::{Open, Seal};
use peer::{Message, Peer, Stopped};
use state::Block;
use std::io::{self, ErrorKind};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tx::Tx;
use zeroize::Zeroizing;

/// The most peers at once.
pub const PEERS: usize = 32;
/// How long a peer may take over the key exchange, or to take what is sent to it.
const WAIT: Duration = Duration::from_secs(30);

/// A node: its chain and the peers it is talking to. `W` is RandomX and `P` verifies a transaction's proof, both
/// as for [`Forks::add`].
pub struct Node<W, P> {
    forks: Mutex<Forks>,
    peers: Mutex<Vec<(SocketAddr, Seal, TcpStream)>>,
    work: W,
    proof_ok: P,
}

impl<W: Fn(&[u8; 32], &[u8]) -> [u8; 32] + Sync, P: Fn(&Tx, u64) -> bool + Sync> Node<W, P> {
    /// A node keeping its chain in `dir`, with no peers yet.
    ///
    /// # Errors
    /// As for [`Forks::open`].
    pub fn open(dir: &Path, work: W, proof_ok: P) -> io::Result<Self> {
        let forks = Mutex::new(Forks::open(dir, false, now(), &proof_ok)?);
        Ok(Node { forks, peers: Mutex::default(), work, proof_ok })
    }

    /// The number of blocks in the active chain.
    pub fn height(&self) -> u64 {
        lock(&self.forks).state().height()
    }

    /// Takes connections for as long as the listener lives, talking to each peer on a thread of its own.
    pub fn listen(&self, listener: &TcpListener) {
        thread::scope(|peers| {
            for stream in listener.incoming().flatten() {
                peers.spawn(move || self.talk(stream, false));
            }
        });
    }

    /// Connects to the node at `to` and talks to it until the link ends. Returns why it ended.
    pub fn connect(&self, to: impl ToSocketAddrs) -> io::Error {
        TcpStream::connect(to).map_or_else(|e| e, |stream| self.talk(stream, true))
    }

    /// Tries `tries` nonces for the next block of the active chain, its reward paid to `to`. If one meets the
    /// difficulty the block joins the chain and every peer is told. Returns whether one did.
    ///
    /// # Errors
    /// If the operating system gives no randomness or the disk fails.
    pub fn mine(&self, to: &Address, tries: u64) -> io::Result<bool> {
        let forks = lock(&self.forks);
        let (state, height) = (forks.state(), forks.state().height());
        let (Some(end), Some(tree)) = (forks.end(&state.tip()), state.tree_after(&[])) else { return Ok(false) };
        let (version, prev, difficulty) = (state::VERSION, state.tip(), state.next_difficulty());
        drop(forks);
        let header = Header { version, height, prev, time: now(), difficulty, tree, txs: [0; 64], nonce: 0 };
        let coinbase = coinbase::pay(height, &[(to.clone(), money::subsidy(height))], *random()?);
        let mut block = Block { header, coinbase, txs: vec![] };
        block.header.txs = block.txs_root();
        for nonce in 0..tries {
            block.header.nonce = nonce;
            let work = (self.work)(&end.key(), &block.header.encode());
            if chain::meets(&work, difficulty) {
                let mut forks = lock(&self.forks);
                return match forks.add(&block, |_, _| work, now(), &self.proof_ok) {
                    Ok(true) => {
                        let tip = peer::tip(&forks);
                        drop(forks);
                        if let Some(tip) = tip {
                            self.send(|_| true, &tip);
                        }
                        Ok(true)
                    }
                    Err(Refused::Disk(kind)) => Err(kind.into()),
                    _ => Ok(false), // the chain moved on while this block was mined
                };
            }
        }
        Ok(false)
    }

    /// Talks to one peer until the link ends, and returns why it ended.
    fn talk(&self, mut stream: TcpStream, connected: bool) -> io::Error {
        let (at, mut peer, mut open) = match self.meet(&mut stream, connected) {
            Ok(met) => met,
            Err(e) => return e,
        };
        let end = loop {
            if let Err(e) = self.heard(at, &mut peer, &mut open, &mut stream) {
                break e;
            }
        };
        lock(&self.peers).retain(|(peer, ..)| *peer != at);
        end
    }

    /// Opens the link, lists the peer and asks it for its chain.
    fn meet(&self, stream: &mut TcpStream, connected: bool) -> io::Result<(SocketAddr, Peer, Open)> {
        let at = stream.peer_addr()?;
        stream.set_read_timeout(Some(WAIT))?;
        stream.set_write_timeout(Some(WAIT))?;
        let randomness = random::<64>()?;
        let (seal, open) = if connected {
            link::connect(stream, *randomness)?
        } else {
            link::accept(stream, std::array::from_fn(|i| randomness[i]))?
        };
        stream.set_read_timeout(None)?;
        let (peer, ask) = Peer::new(&lock(&self.forks));
        let mut peers = lock(&self.peers);
        if peers.len() >= PEERS {
            return Err(ErrorKind::ConnectionRefused.into());
        }
        peers.push((at, seal, stream.try_clone()?));
        drop(peers);
        self.send(|to| *to == at, &ask);
        Ok((at, peer, open))
    }

    /// Waits for the peer's next message, answers it, and tells the other peers if the chain has a new last block.
    fn heard(&self, at: SocketAddr, peer: &mut Peer, open: &mut Open, stream: &mut TcpStream) -> io::Result<()> {
        let message = Message::decode(&open.receive(stream)?).ok_or(ErrorKind::InvalidData)?;
        let mut forks = lock(&self.forks);
        let before = forks.state().tip();
        let reply = peer.receive(message, &mut forks, now(), &self.work, &self.proof_ok);
        let tip = if forks.state().tip() == before { None } else { peer::tip(&forks) };
        drop(forks);
        match reply {
            Ok(Some(reply)) => self.send(|to| *to == at, &reply),
            // A fork too deep for this node is not the peer's fault, and it may still ask this node for blocks.
            Ok(None) | Err(Stopped::Deep) => {}
            Err(Stopped::Bad) => return Err(ErrorKind::InvalidData.into()),
            Err(Stopped::Disk(kind)) => return Err(kind.into()),
        }
        if let Some(tip) = tip {
            self.send(|to| *to != at, &tip);
        }
        Ok(())
    }

    /// Sends `message` to the peers at the addresses `to` picks.
    fn send(&self, to: impl Fn(&SocketAddr) -> bool, message: &Message) {
        let bytes = message.encode();
        for (_, seal, stream) in lock(&self.peers).iter_mut().filter(|(at, ..)| to(at)) {
            // A peer that cannot be written to is dropped: shutting the stream ends the thread reading from it.
            if seal.send(stream, &bytes).is_err() {
                let _ = stream.shutdown(Shutdown::Both);
            }
        }
    }
}

/// A lock, whether or not a thread died holding it: what it guards is changed only by calls that leave it whole.
fn lock<T>(of: &Mutex<T>) -> MutexGuard<'_, T> {
    of.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Fresh bytes from the operating system.
fn random<const N: usize>() -> io::Result<Zeroizing<[u8; N]>> {
    let mut bytes = Zeroizing::new([0; N]);
    getrandom::fill(&mut bytes[..]).map_err(|_| ErrorKind::Other)?;
    Ok(bytes)
}

/// This node's clock, in seconds.
fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |since| since.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;
    use state::State;
    use std::sync::{Arc, LazyLock};
    use std::time::Instant;

    type Work = fn(&[u8; 32], &[u8]) -> [u8; 32];
    type ProofOk = fn(&Tx, u64) -> bool;
    type Test = Node<Work, ProofOk>;

    static MINER: LazyLock<keys::Address> = LazyLock::new(|| keys::address(&[9; 32], 0));

    /// A listening node that holds `blocks`, and where it listens.
    fn node(name: &str, blocks: &[Block]) -> (Arc<Test>, SocketAddr) {
        let dir = std::env::temp_dir().join(format!("coin-node-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (work, proof_ok): (Work, ProofOk) = (|_, _| [0; 32], |_, _| true);
        let node = Arc::new(Node::open(&dir, work, proof_ok).unwrap());
        for b in blocks {
            lock(&node.forks).add(b, |_, _| [0; 32], now(), |_, _| true).unwrap();
        }
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let (at, listening) = (listener.local_addr().unwrap(), node.clone());
        thread::spawn(move || listening.listen(&listener));
        (node, at)
    }

    fn mine(blocks: usize) -> Vec<Block> {
        let mut state = State::default();
        let mined = (0..blocks).map(|_| {
            let height = state.height();
            let header = Header {
                version: state::VERSION,
                height,
                prev: state.tip(),
                time: 1_000_000 + height * chain::TARGET,
                difficulty: state.next_difficulty(),
                tree: state.tree_after(&[]).unwrap(),
                txs: [0; 64],
                nonce: 0,
            };
            let coinbase = coinbase::pay(height, &[(MINER.clone(), money::subsidy(height))], [1; 32]);
            let mut b = Block { header, coinbase, txs: vec![] };
            b.header.txs = b.txs_root();
            state.apply(&b, &[0; 32], now(), |_, _| true).unwrap();
            b
        });
        mined.collect()
    }

    /// Has `from` connect to the node at `to`, and waits until `node` holds `height` blocks.
    fn joined(from: &Arc<Test>, to: SocketAddr, node: &Test, height: u64) {
        let from = from.clone();
        thread::spawn(move || from.connect(to));
        let start = Instant::now();
        while node.height() != height {
            assert!(start.elapsed() < Duration::from_secs(30), "at {} of {height}", node.height());
            thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn a_chain_and_then_a_new_block_reach_every_node() {
        let blocks = mine(6);
        let ((a, a_at), (b, b_at), (c, _), (d, _)) =
            (node("a", &blocks[..5]), node("b", &[]), node("c", &[]), node("d", &blocks));
        joined(&b, a_at, &b, 5);
        joined(&c, b_at, &c, 5);
        // The node with one block more connects to the first, which tells the second, which tells the third.
        joined(&d, a_at, &c, 6);
        assert_eq!((a.height(), b.height()), (6, 6));
    }

    #[test]
    fn a_mined_block_reaches_a_peer() {
        let ((a, a_at), (b, _)) = (node("miner", &[]), node("hears", &[]));
        joined(&b, a_at, &b, 0);
        while a.peers.lock().unwrap().is_empty() {
            thread::sleep(Duration::from_millis(10));
        }
        assert!(a.mine(&MINER, 1).unwrap());
        joined(&b, a_at, &b, 1);
    }

    #[test]
    fn a_peer_that_talks_nonsense_is_dropped() {
        let (node, at) = node("nonsense", &[]);
        let mut stream = TcpStream::connect(at).unwrap();
        let (mut seal, mut open) = link::connect(&mut stream, [7; 64]).unwrap();
        assert_eq!(open.receive(&mut stream).unwrap()[0], 0, "it asks for headers");
        seal.send(&mut stream, &[9]).unwrap();
        assert!(open.receive(&mut stream).is_err());
        assert_eq!(node.height(), 0);
    }
}

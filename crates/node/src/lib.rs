//! A node on the network (spec: "Network"): it takes connections and makes them, opens the encrypted link of
//! `crates/link` on each, and holds the conversation of `crates/peer` with every peer over one chain. When a
//! peer's blocks give the chain a new last block, every other peer is told.
//!
//! A transaction a peer sends is checked by the relay rules of `crates/mempool`; one that passes waits there for a
//! block and is sent on to every other peer.
//!
//! It can mine too: a block of the waiting transactions that pay most, the reward and their fees to one address,
//! in the light mode a node checks work with. That is slow, and enough for a test network.
//!
//! Each peer has a thread, and the chain is behind one lock, so blocks and transactions are checked one at a
//! time. A peer that says nothing for `SILENT` is dropped, or for `HUSHED` on a padded link, so each node says it is
//! there every `QUIET`.
//!
//! Nodes find each other (provisional): a node that connects says where it takes connections itself, every node
//! passes on each such place it had not heard of, and a node with fewer than `WANT` peers joins one it knows of.
//! Nothing checks that a place named is a node until it is tried. What a node knows is kept in the file `peers` of
//! its directory, one place a line, so it finds the network again without being told. Not
//! here yet: a pruned node fetching a deep fork from an archive
//! node.

mod check;
#[cfg(feature = "circuits")]
mod circuits;
mod locks;
mod mix;
mod onion;
#[cfg(feature = "circuits")]
pub use circuits::{Limits, notice};
pub mod p2pool;
pub mod rpc;

use chain::Header;
use coinbase::Miner;
use forks::{Forks, Refused};
use hash::Digest;
use link::{Open, Seal};
use locks::{Coin, Locks, Payment};
use mempool::Refused::{Clash, Fee, Invalid, Stamp};
use mempool::{Mempool, Room};
use peer::{Lock, Message, Notice, Peer, Stopped};
use state::{Block, Reject, Report, State, Wrong};
use std::collections::VecDeque;
use std::io::{self, ErrorKind};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{
    AtomicBool, AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering::AcqRel, Ordering::Acquire, Ordering::Relaxed,
};
use std::sync::mpsc::{Receiver, SyncSender};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tx::{Paid, Proved, Tx};
use zeroize::Zeroizing;

/// The most peers at once.
pub const PEERS: usize = 32;
/// A node with fewer peers than this joins nodes it has heard of. Provisional.
const WANT: usize = 8;
/// The most clients a relay takes at once (`--clients`): links that say `Message::Client` first, NLZ Router's to its
/// guard, held apart from the peers' so they take none of their places. Provisional.
pub const CLIENTS: usize = 1024;
/// The most nodes that came to a node from one part of the network (`group`): who holds one part cannot fill a
/// node's places from it, and a home with a few miners behind one address still reaches it (2 was too few for
/// three). Links that never show themselves nodes, wallets', count apart, up to `GROUP` more, so a home's wallets
/// take no node's place. Provisional.
const GROUP: usize = 4;
/// Seconds a node with peers waits for one to say its last block before it takes the chain to be new and mines.
const UNTOLD: u64 = if cfg!(test) { 1 } else { 60 };
/// The most nodes a node remembers hearing of. Provisional.
const KNOWN: usize = 1_024;

/// A proof checked: its transaction's ID, the proof's hash and the `t_in` it was checked at.
type Checked = ([u8; 64], [u8; 64], u64);

/// A hold of the chain's lock worth a line in the log.
const LONG_HOLD: Duration = Duration::from_secs(1);
/// The fewest seconds between two tellings of this node's ways (audit #48). Never 0: two threads would tell them at
/// once, and the older list could come last and stay.
const WAYS_EVERY: u64 = if cfg!(test) { 1 } else { 10 };
/// How many packets a transaction refused from a packet counts as (audit #4).
const SPOILED: u32 = 10;
/// Seconds a transaction refused after its proof was checked is not checked again (audit #44).
const REFUSED: u64 = 600;
/// The most handshakes at once with peers that came (audit #6).
const MEETING: usize = 64;
/// The most of them from one part of the network (`group`), so one address cannot hold them all and keep every
/// other peer out for the cost of its sockets (audit #118).
const MEETING_EACH: usize = 8;
/// How often a node with fewer than `WANT` peers tries one more.
const DIAL: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 10 });
/// How long a peer may take over the key exchange, or to take what is sent to it.
const WAIT: Duration = Duration::from_secs(30);
/// How long a peer may say nothing before it is dropped. Provisional.
const SILENT: Duration = Duration::from_secs(if cfg!(test) { 5 } else { 1_200 });
/// The same of a peer on a padded link. It covers the link each second with odds of one in about ten (`COVER`), so one
/// that is there is this quiet by chance less than once in 30 years, and a link whose path is gone, which nothing
/// ends, holds the chain up for minutes and not for `SILENT`. Provisional.
const HUSHED: Duration = Duration::from_secs(if cfg!(test) { 3 } else { 180 });
/// Seconds before a transaction asked of one peer is asked of another. Provisional.
const ASK: u64 = 60;
/// The most payments a miner merges for one block: about two minutes of a desktop, of the five between blocks.
/// Provisional.
const MERGED: usize = 8;

/// How many bytes of a peer's messages its link's reader may hold ahead of their handling, before it reads more:
/// one message more than this at most. Provisional.
const AHEAD: usize = 1 << 20;
/// How many of a peer's messages its link's reader may hold ahead. Provisional.
const AHEAD_MESSAGES: usize = 1_024;
/// How many work hashes a node remembers, about a megabyte: more than two batches of headers. Provisional.
const REMEMBERED: usize = 8_192;
/// How long a stop waits for the chain to save it. Provisional.
const STOPPING: Duration = Duration::from_secs(5);
/// How many headers to measure make a line in the log: a batch's work is a RandomX hash a header, in light mode
/// about a sixth of a second each, so a fresh node's first batch takes minutes.
const TOLD: usize = 100;
/// How long a peer may take to take in one message written to it, before its link is ended whole. Writing is a
/// link's own thread's (`Line`), so a peer that reads slowly holds up no one else. Provisional.
const WRITE: Duration = Duration::from_secs(if cfg!(test) { 3 } else { 30 });
/// The slowest a peer may take in a long message, in bytes a second, beyond `WRITE`: a block of 60 MB has about 15
/// minutes. Provisional.
const FLOOR: u64 = 65_536;
/// One peer's part of the transactions waiting to be asked for, and of those asked for and not yet come: an
/// eighth. Provisional.
const SHARE: usize = 8;
/// What is written to a peer, and what waits to be.
type Link = Arc<Line>;
/// The most transactions asked for and not yet come. Provisional.
const ASKED: usize = 1_024;
/// Seconds a node keeps one part in the first leg of transactions (Dandelion++): for each it either hands them
/// on or tells everyone, and hands them to the same peer. Provisional.
const EPOCH: u64 = if cfg!(test) { u64::MAX } else { 600 };
/// One epoch in this many a node tells everyone of the transactions handed to it. Provisional.
const FLUFF: u64 = 5;
/// Seconds a node waits to hear from others of a transaction it handed on, before it tells everyone itself: this
/// many and up to as many again, so the wait does not say how far along the transaction was. Provisional.
const EMBARGO: u64 = if cfg!(test) { 1 } else { 30 };
/// The most transactions handed on and not yet heard of. Provisional.
const STEMMED: usize = 1_024;
/// The most proofs a node checks for relay in a minute, whoever sends them: the one verification budget (spec:
/// "Network"). A block holds some 98 payments and comes every five minutes, so this is nine times what the
/// chain can take, and all of one core (a check is a third of a second). A payment past it is not lost: it is
/// asked for when the minute is over ([`Node::ask`]). Peers that came to this node have half of it between them,
/// so that those it chose, whom an attacker cannot be at will, are still heard when the others spend theirs.
/// Provisional.
const PROOFS: u32 = 180;
/// The most packets a node opens for one peer in a minute; the rest are dropped. Provisional: a packet costs
/// its sender nothing a node on its way can see, so this is all that bounds the work a peer can ask for.
const PACKETS: u32 = 60;
/// How long a node keeps the way back of a packet that asks for an answer, and the most it keeps for one peer
/// and in all: an answer comes within seconds, and a peer cannot fill the node with ways. Provisional.
const BACK: u64 = 120;
const BACKS: usize = 64;
const WAYS_BACK: usize = 4_096;
/// Points against an address for what no honest node sends: a transaction with a proof or signature that does
/// not hold, or no stamp; a block or answer that breaks the chain's rules. At `BAN` its links are refused for
/// `BANNED` seconds (an hour on the public test network, where a home's nodes share an address and are updated at
/// different times); below it, `FORGIVEN` points a minute fall away. Provisional.
const FORGED: u64 = 100;
/// Seconds between two times a peer is sent every relay's word held here.
const WORDS: u64 = 30;
/// How long a node waits for a connection to a peer's own address that the peer asked it to make (`Message::Reach`).
const REACHED: Duration = Duration::from_secs(5);
const BROKEN: u64 = 50;
const BAN: u64 = 100;
const BANNED: u64 = if cfg!(feature = "public-test-network") { 3_600 } else { 86_400 };
const FORGIVEN: u64 = 10;
/// How long a peer that brought a new block or transaction is kept from being made room for. Provisional.
const KEPT: u64 = 1_800;
/// How often a node tells its peers it is still there.
const QUIET: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 300 });
/// How often a padded link may be covered: each second, with odds of one in `COVER`, about 50 bytes a second for
/// each link (provisional).
const TICK: Duration = Duration::from_secs(1);
/// The odds against covering a link at each `TICK`.
const COVER: u8 = 10;
/// How often a relay signs a new notice. One more than three times as old is no longer passed on: its relay is
/// down, or no longer has that key. Provisional.
const NOTICE: u64 = if cfg!(test) { 2 } else { 600 };
/// Seconds a block handed out to be merge-mined is given again while the chain stays: fees that came since wait
/// at most this long to be in one.
const JOB: u64 = 30;
/// Blocks handed out to be merge-mined that are kept, so a solution for one handed out a little earlier is taken.
const JOBS: usize = 16;

/// A relay's name and its lasting key.
type Known = ([u8; 32], Box<[u8; keys::T_KEY]>);

/// A node: its chain and the peers it is talking to. `W` is RandomX and `P` verifies a transaction's proof, both
/// as for [`Forks::add`].
pub struct Node<W, P> {
    forks: Mutex<Forks>,
    /// Locked only after `forks`, or alone.
    pool: Mutex<Mempool>,
    /// Each peer's link behind a lock of its own, so that writing to one that does not read holds up no other.
    peers: Mutex<Vec<(SocketAddr, Link)>>,
    /// The clients' links, a relay's alone and at most `most_clients`: told nothing of the chain. Locked last.
    clients: Mutex<Vec<(SocketAddr, Link)>>,
    most_clients: usize,
    /// Locked alone.
    book: Mutex<Book>,
    /// Transactions asked of a peer and when, at most `ASKED`. Locked alone.
    asked: Mutex<Vec<([u8; 64], u64, SocketAddr)>>,
    /// Transactions a peer holds that wait to be asked for, at most `ASKED`: heard of, or come and let go, while
    /// the minute's proofs were spent. Locked alone.
    later: Mutex<VecDeque<([u8; 64], SocketAddr)>>,
    /// The port it takes connections at, or 0 while it takes none.
    port: AtomicU16,
    /// Its own number for as long as it runs, by which it knows a link to itself.
    id: u64,
    work: W,
    /// The work hashes `work` gave a peer's headers and blocks, by key and bytes: each header comes from every peer
    /// that is measured, and again with its block, and each costs a RandomX hash in light mode. Locked last.
    worked: Mutex<std::collections::HashMap<Vec<u8>, [u8; 32]>>,
    /// The threads a peer's headers' work is checked on.
    checkers: usize,
    proof_ok: P,
    /// Payments merged for a block to come, each as a block carries it, and their merge (`docs/block.md`).
    /// Locked last, or alone.
    merged: Mutex<Option<(Vec<Tx>, Vec<u8>)>>,
    /// The height below which the old blocks have been looked at for merging; lowered by a reorganization.
    old: AtomicUsize,
    /// The SOCKS5 proxy every link it makes goes by, Tor's, if it hides where it is.
    tor: Option<String>,
    /// Whether it keeps its place to itself: it tells no peer where it takes connections, so no node passes its
    /// address on or keeps it in its `peers` file. For a computer at home that only dials out.
    unlisted: AtomicBool,
    /// Transactions handed on to one peer and not yet heard of from another, and when each is told to all
    /// regardless. Locked alone.
    stem: Mutex<Vec<([u8; 64], u64)>>,
    /// Transactions refused, and when: sent again, each would cost a check again. One the chain refuses goes by the
    /// hash of all its bytes (`whole`), any other by its ID. Locked alone.
    refused: Mutex<VecDeque<([u8; 64], u64)>>,
    /// Payments whose own proof failed, each its ID and its proof's hash, at most `KNOWN`: what a block's merge must
    /// not pass. Locked alone.
    false_proofs: Mutex<VecDeque<([u8; 64], [u8; 64])>>,
    /// Proofs checked with the chain let go, at most `KNOWN`: each its transaction's ID, the proof's hash and the
    /// `t_in` it was checked at, and whether it held. What `proven` and `admit` ask under the chain's lock is
    /// answered from here when it was checked beforehand. Locked alone.
    checked: Mutex<VecDeque<(Checked, bool)>>,
    /// What decides its part in each epoch and the peer it hands on to: random, and told to no one.
    seed: u64,
    /// Its keys for the layers of packets wrapped for it (`crates/route`), and what they opened. New each time it starts
    /// and each day. Locked alone.
    onion: Mutex<onion::Onion>,
    /// The circuits through it (`crates/circuit`), under the same onion key as `onion`'s newest. Locked before `notices`
    /// and `who`, or alone.
    #[cfg(feature = "circuits")]
    circuits: Mutex<circuit::relay::Relay<SocketAddr>>,
    /// Each link's queue of cells, where circuits ending here may open streams, and the streams open
    /// (`circuits.rs`).
    #[cfg(feature = "circuits")]
    exits: circuits::Exits,
    /// The services' sealed descriptors it keeps as a directory (`crates/service`). Locked after `circuits`.
    #[cfg(feature = "circuits")]
    directory: Mutex<circuits::Directory>,
    /// Each peer's such key, once it has said it, and the keys of the peers it says it can hand on to. Locked
    /// alone.
    routes: Mutex<Vec<Way>>,
    /// Each peer's packets in the minute that began at the time beside the count. Locked alone.
    packets: Mutex<Vec<(std::net::IpAddr, u64, u32)>>,
    /// When this node last told its peers its ways (`Message::Routes`), and whether it has more to tell since:
    /// at most once in `WAYS_EVERY`, however often a peer's key changes (audit #48).
    ways_at: AtomicU64,
    ways_wanted: AtomicBool,
    /// The packets and payments held for the time their senders drew. Locked alone.
    mix: Mutex<mix::Mix<mix::Held>>,
    /// The ways back of the packets handed on that ask for an answer. Locked alone.
    backs: Mutex<Vec<WayBack>>,
    /// When each peer last brought a block or transaction new to this node. Locked alone.
    brought: Mutex<Vec<(SocketAddr, u64)>>,
    /// The peers that have shown themselves nodes, by sending headers or a last block: a wallet sends neither.
    /// Locked alone.
    nodes: Mutex<Vec<SocketAddr>>,
    /// The points against each address that broke the rules, and when they were last counted. Locked alone.
    blamed: Mutex<Vec<(std::net::IpAddr, u64, u64)>>,
    /// The places each address has named that this node took into its book, counted: by address, not by place,
    /// and kept when its link ends, so one sender's share holds over many ports and links (audit #7). Locked alone.
    named: Mutex<Vec<(std::net::IpAddr, usize)>>,
    /// Handshakes in progress with peers that came, each by the part of the network it came from: each holds a
    /// thread and a key exchange (audit #6). Locked alone.
    meeting: Mutex<Vec<u64>>,
    /// The proofs checked for relay in the minute that began at the first number: all, and those for peers that
    /// came to this node. Locked alone.
    proofs: Mutex<(u64, u32, u32)>,
    /// Who it is to its peers, from the seed in the file `identity` of its directory, made the first time.
    identity: keys::Identity,
    /// The names of the nodes it expects at the places it was told to connect to with one. Locked alone.
    pins: Mutex<Vec<(SocketAddr, [u8; 32])>>,
    /// The peers that are streams circuits opened to this relay's own node, each until its link ends. Locked last.
    streams: Mutex<Vec<SocketAddr>>,
    /// Where it takes connections from anywhere, if it is a relay.
    relay: Option<SocketAddr>,
    /// The latest notice of each registered relay. Locked alone.
    notices: Mutex<Vec<Notice>>,
    /// The relays' words on waiting public payments (`locks.rs`). Locked after `forks` and `pool`, or alone.
    locks: Mutex<Locks>,
    /// The lasting keys of the relays whose notices came, which their words are checked by: kept when a notice is
    /// forgotten, while the relay is registered. Locked alone.
    known: Mutex<Vec<Known>>,
    /// The peers that read such a word (`peer::LOCKS`), each with whether it is to be sent all that are held, as one
    /// just linked is, and when it last was. Locked alone.
    reads: Mutex<Vec<(SocketAddr, bool, u64)>>,
    /// Whether a relay's key came that was not known: words of its may have been dropped before.
    missed: AtomicBool,
    /// The stretch this relay checks in and its checks there. Locked alone.
    checking: Mutex<check::Checking>,
    /// The file that keeps the three guards this relay's checks and cover enter by, and those: each one's name and when
    /// it was drawn. Locked alone.
    guards: (PathBuf, Mutex<Vec<Guard>>),
    /// Relays' reports that may go in the next block, for the blocks this node mines. Locked alone.
    reports: Mutex<Vec<Report>>,
    /// Relays' wrongs seen here, two notices of one key for one time, that may go in the next block. Locked alone.
    wrongs: Mutex<Vec<Wrong>>,
    /// The file that keeps the time of this relay's last notice, and that time: a notice is signed only for a later
    /// one, so a clock set back or a restart within the second never makes two (a wrong, `coinbase::wrong`).
    /// Locked alone.
    signed: (PathBuf, Mutex<u64>),
    /// This relay's last report: its stretch, the relays it checked and how many answered. Locked alone.
    made: Mutex<(u64, usize, usize)>,
    /// Who each peer showed it is. Locked alone, or before `notices` and `gone`.
    who: Mutex<Vec<(SocketAddr, [u8; 32])>>,
    /// The relays whose last link here ended, each with the notice held for it: until it links here again, it is
    /// taken only from a later notice, so a relay that is down is not offered to wallets. Kept until that later
    /// one comes. Locked last.
    gone: Mutex<VecDeque<([u8; 32], Notice)>>,
    /// Whether a notice named a bond this chain does not hold, as every relay's may while the chain is still
    /// behind: the peers are asked for their notices again once its last block is a late one.
    unknown: AtomicBool,
    /// The blocks handed out to be merge-mined with Monero, newest last, each under what a Monero coinbase is to
    /// commit to, with who it pays and when it was made, newest first. Locked alone.
    jobs: Mutex<VecDeque<Job>>,
    /// When its last peer left, or it started: 0 while it has a peer.
    lone: AtomicU64,
    /// The newest protocol a peer has said it runs.
    newest: AtomicU32,
    /// The highest block a pinned peer has said is its last.
    best: AtomicU64,
    /// The highest block any peer has said is its last: believed only to keep a node whose last block is old from
    /// mining, which is all a peer that lies about it can do.
    claimed: AtomicU64,
    /// Whether any peer has said its last block yet: until one has, the node cannot know it is not behind.
    heard: AtomicBool,
    /// When the node started.
    started: u64,
    /// The height and ID of each block this node mined.
    mined: Mutex<Vec<(usize, [u8; 64])>>,
    /// The nodes that run another protocol, each told once, and those not yet told. Locked alone.
    odd: Mutex<Odd>,
}

/// The names of the nodes found to run another protocol, and the places of those not yet told with the protocol
/// each runs.
type Odd = (Vec<[u8; 32]>, Vec<(String, u32)>);

/// A block handed out to be merge-mined: what commits to it, the block, who it pays and when it was made.
type Job = ([u8; 32], Block, String, u64);

/// The way back of a packet handed on: the peer it came from and its number there, the peer it went to and its
/// number there, this node's key for the answer, when it was handed on, and the number of the next chunk to pass.
type WayBack = (SocketAddr, u64, SocketAddr, u64, route::Back, u64, u32);

/// Whether chunk `n` of an answer may pass on a way back whose next chunk is `next`, which then moves on: each
/// number passes once and in order, so no cover covers two chunks under one number, whose difference would show
/// to whoever saw both.
fn passes(next: &mut u32, n: u32) -> bool {
    let due = *next == n;
    *next += u32::from(due);
    due
}

/// The mean seconds between the packets a relay sends of its own as cover (`Node::decoy`).
const SENT: u64 = 60;

/// How many guards this relay's checks and cover enter by, and how long each is kept: a client's three and 60 days.
const GUARDS: usize = 3;
const GUARD: u64 = 60 * 86_400;

/// A relay whose link this relay's checks and cover enter by: its name, and when it was drawn.
type Guard = ([u8; 32], u64);

/// The name of the relay whose notice this is.
fn named(notice: &Notice) -> [u8; 32] {
    keys::node_name(&notice.key)
}

/// A number drawn evenly below `count` from 64 bits, 0 when there is none, or no randomness.
fn draw(count: usize) -> usize {
    let count = u64::try_from(count.max(1)).unwrap_or(1);
    usize::try_from(lot(count)).unwrap_or(0)
}

/// A number of seconds, or anything else, drawn evenly below `span`.
fn lot(span: u64) -> u64 {
    random::<8>().map_or(0, |lot| u64::from_le_bytes(*lot) % span.max(1))
}

/// A peer, its key for packets, and its peers' such keys.
type Way = (SocketAddr, route::Hop, Vec<route::Hop>);

/// The places a node knows nodes take connections at.
#[derive(Default)]
struct Book {
    /// Those it has heard of, at most `KNOWN`.
    known: Vec<SocketAddr>,
    /// Those that turned out to be this node.
    own: Vec<SocketAddr>,
    /// Each peer that named its place or was joined at it, the place, and the node's number for its run once it
    /// says it: these are not joined again. Two nodes behind one address may name the same place; the number
    /// tells them apart.
    linked: Vec<(SocketAddr, SocketAddr, Option<u64>)>,
    /// The peers this node chose and joined: a transaction's first leg goes by these, which an attacker cannot
    /// make itself as it can a peer that joins.
    dialed: Vec<SocketAddr>,
    /// The file `known` is kept in.
    file: PathBuf,
}

impl<W: Fn(&[u8; 32], &[u8]) -> [u8; 32] + Sync, P: Fn(Proved<'_>) -> bool + Sync> Node<W, P> {
    /// A node keeping its chain in `dir`, with no peers yet; every block of it for good if `archive`.
    ///
    /// # Errors
    /// As for [`Forks::open`].
    pub fn open(dir: &Path, archive: bool, work: W, proof_ok: P) -> io::Result<Self> {
        let mut forks = chain_in(dir, archive, &proof_ok)?;
        // The snapshots are written with the chain let go, and each node's first after a random number of blocks,
        // so relays that started together do not all write at one height.
        forks.save_aside(u64::from_le_bytes(*random()?));
        let locks = Locks::open(dir);
        if locks.unread() {
            eprintln!("the file locks cannot be read: as a relay, this node signs no payment for a day of blocks");
        }
        let forks = Mutex::new(forks);
        // A line that names no place is passed over: the file is only a help to find peers sooner.
        let file = dir.join("peers");
        let known = std::fs::read_to_string(&file).unwrap_or_default();
        let known = known.lines().filter_map(|line| line.parse().ok()).take(KNOWN).collect();
        let book = Mutex::new(Book { known, file, ..Book::default() });
        let (port, id) = (AtomicU16::new(0), u64::from_le_bytes(*random()?));
        let (pool, peers, asked, merged, old, stem, routes, packets, proofs) = Default::default();
        let (named, notices, who, gone) = Default::default();
        let later = Mutex::default();
        let (lot, seed) = (u64::from_le_bytes(*random()?), random::<64>()?);
        let tor = None;
        let (identity, pins) = (identity(dir)?, Mutex::default());
        let key = route::Keys::new(*seed, keys::node_name(identity.key()));
        let onion = Mutex::new(onion::Onion::new(key, Instant::now()));
        // One onion key for packets and circuits, the one its notice names; its name is its identity's.
        #[cfg(feature = "circuits")]
        let circuits =
            Mutex::new(circuit::relay::Relay::new(circuit::Keys::new(*seed), keys::node_name(identity.key())));
        Ok(Node {
            identity,
            pins,
            streams: Mutex::default(),
            forks,
            pool,
            peers,
            book,
            asked,
            later,
            port,
            id,
            work,
            worked: Mutex::default(),
            checkers: 1,
            proof_ok,
            merged,
            old,
            tor,
            unlisted: AtomicBool::new(false),
            stem,
            refused: Mutex::default(),
            false_proofs: Mutex::default(),
            checked: Mutex::default(),
            seed: lot,
            onion,
            #[cfg(feature = "circuits")]
            circuits,
            #[cfg(feature = "circuits")]
            exits: circuits::Exits::new(),
            #[cfg(feature = "circuits")]
            directory: Mutex::default(),
            routes,
            packets,
            backs: Mutex::default(),
            blamed: Mutex::default(),
            brought: Mutex::default(),
            nodes: Mutex::default(),
            named,
            proofs,
            relay: None,
            clients: Mutex::default(),
            mix: Mutex::default(),
            most_clients: CLIENTS,
            notices,
            locks: Mutex::new(locks),
            known: Mutex::default(),
            reads: Mutex::default(),
            missed: AtomicBool::new(false),
            checking: Mutex::default(),
            guards: (dir.join("guards"), Mutex::new(guards(dir))),
            reports: Mutex::default(),
            wrongs: Mutex::default(),
            signed: (dir.join("notice-time"), Mutex::new(noticed_at(dir))),
            made: Mutex::default(),
            who,
            gone,
            unknown: AtomicBool::new(false),
            jobs: Mutex::default(),
            lone: AtomicU64::new(now()),
            newest: AtomicU32::new(peer::PROTOCOL),
            best: AtomicU64::new(0),
            claimed: AtomicU64::new(0),
            heard: AtomicBool::new(false),
            started: now(),
            mined: Mutex::default(),
            odd: Mutex::default(),
            meeting: Mutex::new(vec![]),
            ways_at: AtomicU64::new(0),
            ways_wanted: AtomicBool::new(false),
        })
    }

    /// The node as a relay that takes connections at `place`, its address on the internet (spec: "Network",
    /// relays registered on the chain). Once the chain registers a bond for its name, it signs a notice of its
    /// place and its key for packets every `NOTICE` seconds, and keeps a link to every other relay, so a packet
    /// can be handed on to any of them.
    #[must_use]
    pub fn relaying(mut self, place: Option<SocketAddr>) -> Self {
        self.relay = place;
        self
    }

    /// The bond a relay posts in this period, in units, as the chain stands here (`state::State::bond`).
    #[must_use]
    pub fn period_bond(&self) -> u64 {
        self.chain().state().bond()
    }

    /// The relay taking at most `most` clients at once (`CLIENTS` if not told).
    #[must_use]
    pub fn serving(mut self, most: usize) -> Self {
        self.most_clients = most;
        self
    }

    /// The node checking a peer's headers' work on `threads` threads, as many as `work` answers at once.
    #[must_use]
    pub fn checking(mut self, threads: usize) -> Self {
        self.checkers = threads;
        self
    }

    /// The node making every link by the SOCKS5 proxy at `proxy`, Tor's (spec: "Network"). It then tells no
    /// peer where it takes connections, and takes no peer's word for where that peer does: over Tor both are
    /// this machine's own address, or the proxy's.
    #[must_use]
    pub fn through(mut self, proxy: Option<String>) -> Self {
        self.tor = proxy;
        self
    }

    /// The node keeping its place to itself if `unlisted` (2026-12-13, provisional): it sends no `Message::At`, the
    /// message by which another node learns where it takes connections, and no `Message::Peers`, so it passes on
    /// no place it knows either: the unlisted machines of one owner knew each other's homes and told the servers.
    #[must_use]
    pub fn unlisted(self, unlisted: bool) -> Self {
        self.unlisted.store(unlisted, Relaxed);
        self
    }

    /// A stream to the node at `to`, by the proxy if there is one, and what the peer is known by here: its
    /// address, or by a proxy this end's, since every peer's is then the proxy's.
    fn dial(&self, to: &str) -> io::Result<(TcpStream, SocketAddr)> {
        let stream = match (&self.tor, to.parse::<SocketAddr>()) {
            (Some(proxy), _) => link::proxied(proxy, to)?,
            (None, Ok(at)) => link::reached(&at, WAIT)?,
            (None, Err(_)) => TcpStream::connect(to)?,
        };
        let at = if self.tor.is_some() { stream.local_addr()? } else { stream.peer_addr()? };
        Ok((stream, at))
    }

    /// The node's name: what another node's operator puts after a `=` behind this node's address to be sure
    /// its node talks to this one and no other.
    #[must_use]
    pub fn name(&self) -> String {
        hex(&keys::node_name(self.identity.key()))
    }

    /// Whether the active chain, where it reaches the release's checkpoint (`chain::CHECKPOINT`), has the block
    /// built in: a wallet of this release reads no other chain, so a node that holds another says so at start.
    #[must_use]
    pub fn holds_checkpoint(&self) -> bool {
        let at = |height: u64| self.chain().at(usize::try_from(height).ok()?);
        chain::CHECKPOINT.is_none_or(|(height, id, ..)| at(height).is_none_or(|held| held == id))
    }

    /// Saves the chain whole, as before stopping: the number of blocks it holds. A block taken after it is in the
    /// block files, which opening reads on from.
    ///
    /// # Errors
    /// If the disk fails.
    pub fn stop(&self) -> io::Result<u64> {
        // The chain is held while a peer's headers have their work checked, minutes for a fresh node: a stop takes
        // it within `STOPPING` or leaves it unsaved, to open from its blocks, which are on disk as they come.
        let given = std::time::Instant::now();
        let mut forks = loop {
            match self.forks.try_lock() {
                Ok(forks) => break forks,
                Err(std::sync::TryLockError::Poisoned(poisoned)) => break poisoned.into_inner(),
                Err(std::sync::TryLockError::WouldBlock) if given.elapsed() < STOPPING => {
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(std::sync::TryLockError::WouldBlock) => {
                    return Err(io::Error::new(io::ErrorKind::WouldBlock, "a peer's headers are being checked"));
                }
            }
        };
        forks.save()?;
        Ok(forks.state().height())
    }

    /// The number of blocks in the active chain.
    pub fn height(&self) -> u64 {
        self.chain().state().height()
    }

    /// Seconds since it last had a peer: 0 while it has one.
    #[must_use]
    pub fn alone(&self) -> u64 {
        let lone = self.lone.load(Relaxed);
        if lone == 0 || !lock(&self.peers).is_empty() { 0 } else { now().saturating_sub(lone) }
    }

    /// Whether a peer runs a newer protocol than this node: it is out of date and must be updated.
    #[must_use]
    pub fn outdated(&self) -> bool {
        self.newest.load(Relaxed) > peer::PROTOCOL
    }

    /// The newest protocol a peer has said it runs.
    #[must_use]
    pub fn newest(&self) -> u32 {
        self.newest.load(Relaxed)
    }

    /// The highest block a peer has said is its last: above this node's, it is behind.
    #[must_use]
    pub fn best(&self) -> u64 {
        self.best.load(Relaxed)
    }

    /// Whether the node has caught up: a peer has said its last block and no pinned peer's is above this node's,
    /// nor any peer's while this node's last block is older than `chain::WAIT`; or it has had peers for `UNTOLD`
    /// and none has said one, as on a chain started again, where no node has a block to tell of. A node that mines
    /// before then mines on a chain the network's replaces, and every block of it is lost: a node a day behind
    /// mines its next block at the least difficulty, after so long a wait, and finds dozens in seconds.
    #[must_use]
    pub fn synced(&self) -> bool {
        if self.heard.load(Relaxed) {
            let (height, time) = {
                let forks = self.chain();
                let state = forks.state();
                (state.height(), forks.header(&state.tip()).map_or(0, |header| header.time))
            };
            let fresh = now().saturating_sub(time) <= chain::WAIT;
            return self.best() < height && (fresh || self.claimed.load(Relaxed) < height);
        }
        !lock(&self.peers).is_empty() && now().saturating_sub(self.started) >= UNTOLD
    }

    /// The blocks this node mined that are still in the active chain.
    #[must_use]
    pub fn kept(&self) -> usize {
        let forks = self.chain();
        lock(&self.mined).iter().filter(|(height, id)| forks.at(*height) == Some(*id)).count()
    }

    /// The peers found since the last ask to run another protocol, each node once while this one runs.
    pub fn other_protocols(&self) -> Vec<(String, u32)> {
        std::mem::take(&mut lock(&self.odd).1)
    }

    /// Notes the protocol the node named `name` at `at` runs, its signature over the link checked, and says whether
    /// its link may be padded. One older than `OLDEST` is one this node can no longer speak to, and the link ends.
    /// Only a pinned peer moves `newest`, which tells the person running the node to update: any node can say it
    /// runs protocol `u32::MAX`. A peer is told of by its place only if this node dialled it, and otherwise by its
    /// name's first bytes: a computer at home that dials a server leaves its address in no log of the server's.
    fn versioned(&self, at: SocketAddr, name: [u8; 32], protocol: u32) -> io::Result<bool> {
        if protocol != peer::PROTOCOL {
            if lock(&self.pins).iter().any(|(pinned, _)| *pinned == at) {
                self.newest.fetch_max(protocol, Relaxed);
            }
            let who = if lock(&self.book).dialed.contains(&at) || lock(&self.pins).iter().any(|(p, _)| *p == at) {
                at.to_string()
            } else {
                format!("named {}", hex(&name[..4]))
            };
            let mut odd = lock(&self.odd);
            // Once full, no more are noted: a peer may say it is any number of nodes, each with a key made for
            // the saying, and every name past the last kept was new again and a line of the log (audit #119).
            if odd.0.len() < KNOWN && !odd.0.contains(&name) {
                odd.0.push(name);
                odd.1.push((who, protocol));
            }
        }
        if protocol < peer::OLDEST {
            return Err(ErrorKind::Unsupported.into()); // before it is listed below: what lists it goes with its link
        }
        if protocol >= peer::LOCKS {
            lock(&self.reads).push((at, true, 0));
        }
        Ok(protocol >= peer::PADS)
    }

    /// How many circuits the relay has closed since it started because it, or a link, had no room for them.
    #[cfg(feature = "circuits")]
    pub fn evicted(&self) -> u64 {
        lock(&self.circuits).evicted()
    }

    /// What a person watching a relay is shown of the checks (`coinbase::checks`): its last report, by stretch,
    /// relays checked and answers, and its count of the period as the chain has it, done out of due.
    pub fn checked(&self) -> ((u64, usize, usize), (u64, u64)) {
        let me = keys::node_name(self.identity.key());
        let count = self.chain().state().checks().tally(&me);
        (*lock(&self.made), (count.passed + count.made, count.judged + count.owed))
    }

    /// What a person watching the node is shown: the next block's difficulty, the transactions waiting and the
    /// peers.
    pub fn status(&self) -> (u64, usize, usize) {
        let difficulty = self.chain().state().difficulty(now());
        (difficulty, lock(&self.pool).waiting(), lock(&self.peers).len())
    }

    /// Takes connections for as long as the listener lives, talking to each peer on a thread of its own, tells
    /// every peer it is still there every `QUIET`, and while it has fewer than `WANT` peers joins a node it has
    /// heard of every `DIAL`.
    pub fn listen(&self, listener: &TcpListener) {
        self.port.store(listener.local_addr().map_or(0, |at| at.port()), Relaxed);
        thread::scope(|peers| {
            peers.spawn(move || {
                loop {
                    thread::sleep(DIAL);
                    if self.placed().len() >= WANT {
                        continue;
                    }
                    let joined: Vec<SocketAddr> = lock(&self.peers).iter().map(|(at, ..)| *at).collect();
                    let mut book = lock(&self.book);
                    let free = |at: &&SocketAddr| !book.linked.iter().any(|(_, place, _)| place == *at);
                    let free: Vec<SocketAddr> = book.known.iter().filter(free).copied().collect();
                    let lot = random::<8>().map_or(0, |lot| u64::from_le_bytes(*lot));
                    let Some(next) = pick(&free, &joined, lot) else { continue };
                    book.linked.push((next, next, None));
                    drop(book);
                    peers.spawn(move || {
                        // A place that takes no connection is forgotten until a node names it again.
                        match self.dial(&next.to_string()) {
                            Ok((stream, at)) => _ = self.talk(stream, at, true),
                            Err(_) => lock(&self.book).known.retain(|at| *at != next),
                        }
                        lock(&self.book).linked.retain(|(peer, ..)| *peer != next);
                    });
                }
            });
            #[cfg(feature = "circuits")]
            peers.spawn(|| self.padded());
            peers.spawn(|| {
                loop {
                    // A transaction handed on and not heard of since is told to all: the peer may have dropped it.
                    thread::sleep(Duration::from_secs(1));
                    let (now, mut stem) = (now(), lock(&self.stem));
                    let due: Vec<[u8; 64]> = stem.iter().filter(|(_, at)| *at <= now).map(|(id, _)| *id).collect();
                    stem.retain(|(_, at)| *at > now);
                    drop(stem);
                    for id in due.into_iter().filter(|id| lock(&self.pool).held(id).is_some()) {
                        self.tell(None, &Message::Have(id).encode());
                        self.opens(&id);
                    }
                    self.mixed();
                    self.turned();
                    self.ask();
                    self.words();
                    if self.ways_wanted.load(Relaxed) {
                        self.ways();
                    }
                    #[cfg(feature = "circuits")]
                    self.circuited(circuit::relay::Relay::tick);
                    if self.relay.is_some() {
                        self.sign();
                        self.check();
                    }
                }
            });
            peers.spawn(|| {
                loop {
                    thread::sleep(QUIET);
                    self.tell(None, &Message::Quiet.encode());
                }
            });
            peers.spawn(|| self.cover());
            #[cfg(feature = "circuits")]
            if self.exits.any() || self.relay.is_some() {
                peers.spawn(|| self.exit());
            }
            if let Some(place) = self.relay {
                peers.spawn(move || {
                    let (mut said, mut under) = (0, None);
                    loop {
                        // Said again when due, or at once when the bond it stands on is another.
                        let bond = self.bond();
                        if bond.is_some() && (now() >= said + NOTICE || bond != under) && self.announce(place, bond) {
                            (said, under) = (now(), bond);
                        }
                        let notices = lock(&self.notices);
                        let others: Vec<SocketAddr> = notices.iter().map(|n| n.place).filter(|p| *p != place).collect();
                        drop(notices);
                        // A place linked already, or being tried, is refused at once.
                        for other in others {
                            peers.spawn(move || self.connect(&other.to_string()));
                        }
                        thread::sleep(DIAL);
                    }
                });
            }
            for stream in listener.incoming().flatten() {
                peers.spawn(move || match stream.peer_addr() {
                    Ok(at) => self.talk(stream, self.outside(at), false),
                    Err(e) => e,
                });
            }
        });
    }

    /// Where a peer that came from `at` is taken to be: a stream a circuit opened to this relay's own node comes from
    /// this machine, and is taken as from outside, at the relay's address, so nothing trusts it for coming from here.
    #[cfg_attr(
        not(feature = "circuits"),
        expect(clippy::unused_self, reason = "a build without circuits has no streams")
    )]
    fn outside(&self, at: SocketAddr) -> SocketAddr {
        #[cfg(feature = "circuits")]
        if at.ip().is_loopback() && lock(&self.exits.own).iter().any(|(_, port, _)| *port == at.port()) {
            return self.relay.map_or(at, |place| SocketAddr::new(place.ip(), at.port()));
        }
        at
    }

    /// Whether the peer at `at` is a stream a circuit opened to this relay's own node.
    fn owned(&self, at: SocketAddr) -> bool {
        lock(&self.streams).contains(&at)
    }

    /// Notes the peer at `at`, as `outside` took it, if it is a stream a circuit opened to this relay's own node. Noted
    /// as it comes and until its link ends: the circuit forgets a stream first, which would then take a peer's place.
    #[cfg(feature = "circuits")]
    fn mark(&self, at: SocketAddr) {
        let own = self.relay.is_some_and(|place| place.ip() == at.ip())
            && lock(&self.exits.own).iter().any(|(_, port, _)| *port == at.port());
        let mut streams = lock(&self.streams);
        if own && !streams.contains(&at) {
            streams.push(at);
        }
    }

    /// The peers that have one of the `PEERS` places: all but the streams circuits opened to this relay's own node,
    /// which anyone may open unseen and which would keep every other peer out.
    fn placed(&self) -> Vec<SocketAddr> {
        let peers: Vec<SocketAddr> = lock(&self.peers).iter().map(|(at, ..)| *at).collect();
        peers.into_iter().filter(|at| !self.owned(*at)).collect()
    }

    /// Connects to the node at `to` and talks to it until the link ends. Returns why it ended. After the place
    /// may come `=` and the name of the node expected there, in hex: the link ends at once if the node that
    /// answers does not show it is that one.
    pub fn connect(&self, to: &str) -> io::Error {
        let (to, name) = to.split_once('=').map_or((to, None), |(to, name)| (to, Some(name)));
        let Some(name): Option<Option<[u8; 32]>> = name.map_or(Some(None), |name| unhex(name).map(Some)) else {
            return ErrorKind::InvalidInput.into();
        };
        // One link to a place: it is marked before it is tried, as the places this node joins by itself are, so
        // neither is made beside the other.
        let place = to.parse::<SocketAddr>().ok();
        if let Some(place) = place {
            let mut book = lock(&self.book);
            if book.linked.iter().any(|(_, linked, _)| *linked == place) {
                return ErrorKind::AlreadyExists.into();
            }
            book.linked.push((place, place, None));
        }
        let unmark = |at: Option<SocketAddr>| {
            lock(&self.book).linked.retain(|(peer, ..)| Some(*peer) != at && Some(*peer) != place);
        };
        let (stream, at) = match self.dial(to) {
            Ok(joined) => joined,
            Err(e) => {
                unmark(None);
                return e;
            }
        };
        let mut pins = lock(&self.pins);
        pins.retain(|(pinned, _)| *pinned != at);
        pins.extend(name.map(|name| (at, name)));
        drop(pins);
        if Some(at) != place {
            lock(&self.book).linked.push((at, at, None));
        }
        let end = self.talk(stream, at, true);
        unmark(Some(at));
        end
    }

    /// The bond the chain registers for this node's name, if any.
    fn bond(&self) -> Option<tx::Entry> {
        let name = keys::node_name(self.identity.key());
        self.chain().state().bonds().iter().find(|(_, bond)| bond.live() && bond.name == name).map(|(at, _)| *at)
    }

    /// Signs a notice that this relay takes connections at `place`, under `bond`, and tells every peer. Says
    /// whether it did.
    fn announce(&self, place: SocketAddr, bond: Option<tx::Entry>) -> bool {
        let (Some(bond), Ok(lot)) = (bond, random::<32>()) else { return false };
        let (key, route, signature) = (Box::new(*self.identity.key()), self.hop().1, Box::new([0; peer::AM_SIGNATURE]));
        let mut last = lock(&self.signed.1);
        let time = now().max(*last + 1);
        // Kept on disk before signing: a notice is never signed for a time one was signed for before.
        if std::fs::write(&self.signed.0, time.to_le_bytes()).is_err() {
            return false;
        }
        *last = time;
        drop(last);
        let mut notice = Notice { key, bond, place, route, time, signature };
        notice.signature = Box::new(self.identity.notice(&notice.signed(), *lot));
        self.noticed(notice, None)
    }

    /// Whether `notice` is a registered relay's as the chain stands here, and said lately: its bond live
    /// there, the bond's name its key's, the signature its key's.
    fn registered(&self, notice: &Notice, now: u64) -> bool {
        let fresh = notice.time <= now + 600 && notice.time + 3 * NOTICE >= now;
        fresh && self.bonded(notice) && keys::notice_verify(&notice.key, &notice.signed(), &notice.signature)
    }

    /// Whether the bond `notice` names is live as the chain stands here, and its relay the notice's key's.
    fn bonded(&self, notice: &Notice) -> bool {
        let name = keys::node_name(&notice.key);
        self.chain().state().bonds().get(&notice.bond).is_some_and(|bond| bond.live() && bond.name == name)
    }

    /// Whether `notice` of the relay `name` is later than the one held, by a minute or more or under another bond, and
    /// later than one set aside. The first after its link ended may come within the minute: a relay started again has
    /// another key for packets.
    fn later(&self, name: &[u8; 32], notice: &Notice) -> bool {
        let (notices, gone) = (lock(&self.notices), lock(&self.gone));
        let aside = gone.iter().find(|(of, _)| of == name).map(|(_, last)| last.time);
        let held = notices.iter().find(|n| keys::node_name(&n.key) == *name);
        let held = held.map(|n| if aside.is_some() || n.bond != notice.bond { n.time + 1 } else { n.time + 60 });
        aside.is_none_or(|time| notice.time > time) && held.is_none_or(|time| notice.time >= time)
    }

    /// Whether `notice` names another relay's key for packets (`claimed`), one whose notice was set aside with its
    /// last link among them: it keeps its key for as long as that notice would have stood, and no longer, or one that
    /// named another's key and left would keep the other out for good.
    fn copies(&self, notice: &Notice) -> bool {
        let (notices, gone) = (lock(&self.notices), lock(&self.gone));
        let aside = gone.iter().map(|(_, last)| last).filter(|last| last.time + 3 * NOTICE >= now());
        claimed(notices.iter().chain(aside), notice)
    }

    /// Takes a relay's notice, and if it is a registered relay's and a minute or more later than the one held,
    /// or under another bond, keeps it in that one's place and tells every peer but the one at `from`. Says whether it did. What is
    /// cheap to check is checked before the signature.
    fn noticed(&self, notice: Notice, from: Option<SocketAddr>) -> bool {
        let name = keys::node_name(&notice.key);
        // Another notice of the same key for the same time that says something else is a wrong: kept for a block.
        let twin = lock(&self.notices).iter().find(|n| n.key == notice.key && n.time == notice.time).cloned();
        if let Some(twin) = twin.filter(|twin| twin.signed() != notice.signed() && self.registered(&notice, now())) {
            let wrong = Wrong { key: notice.key.clone(), said: [twin.said(), notice.said()], taken: 0 };
            let mut wrongs = lock(&self.wrongs);
            // Those too old to prove are dropped here too, or on a node that mines nothing an old one would keep a
            // name's place for good (audit #117).
            wrongs.retain(|wrong| now().saturating_sub(wrong.time()) <= money::HOLD * chain::TARGET);
            if !wrongs.iter().any(|known| known.name() == name) {
                wrongs.push(wrong);
            }
            return false;
        }
        if !self.later(&name, &notice) || self.copies(&notice) || !self.registered(&notice, now()) {
            let forks = self.chain();
            // Not on a chain that has caught up, where a made-up notice would have every peer asked at each block.
            if !late(&forks) && forks.state().bonds().get(&notice.bond).is_none() {
                self.unknown.store(true, Relaxed);
            }
            return false;
        }
        let mut notices = lock(&self.notices);
        notices.retain(|n| keys::node_name(&n.key) != name);
        notices.push(notice.clone());
        lock(&self.gone).retain(|(of, _)| *of != name);
        drop(notices);
        let registered: Vec<[u8; 32]> = self.chain().state().bonded().iter().map(|(name, _)| *name).collect();
        let mut known = lock(&self.known);
        self.missed.fetch_or(known.iter().all(|(of, _)| *of != name), Relaxed);
        known.retain(|(of, _)| *of != name && registered.contains(of));
        known.push((name, notice.key.clone()));
        drop(known);
        self.tell(from, &Message::Relay(Box::new(notice)).encode());
        true
    }

    /// Makes this relay's checks (`check`): each relay the lot drew for it in this stretch is tried with what wallets
    /// send, at times drawn over the stretch; in the next, once every packet is home that will be, what the tries say
    /// is signed as a report and told to every peer, for a miner to put in a block. Sends cover beside them.
    fn check(&self) {
        let me = keys::node_name(self.identity.key());
        let forks = self.chain();
        let state = forks.state();
        let last = state.height().saturating_sub(1);
        let (stretch, drawn) = (last / money::STRETCH, state.checks().checks(&me));
        drop(forks);
        let (now, mut checking) = (Instant::now(), lock(&self.checking));
        if checking.stretch != stretch {
            let end = (stretch + 1) * money::STRETCH;
            checking.turn(stretch, drawn.into_iter().map(|name| check::Check::new(name, last, end)).collect());
        }
        let (judged, due) = (checking.judged(last), checking.due(last, now));
        drop(checking);
        self.report(stretch.saturating_sub(1), &judged);
        for due in due {
            self.tried(due);
        }
        if lot(SENT) == 0 {
            self.decoy();
        }
    }

    /// Starts the try `due` on a thread of its own, how it ended told there.
    fn tried(&self, due: check::Due) {
        let check::Due { name, kind, but, begun } = due;
        let Some(path) = self.path(Some(&name), &but).filter(|path| path.len() == 3 || kind == check::Kind::Question)
        else {
            lock(&begun).ended = Some(check::Outcome::NoPath);
            return;
        };
        lock(&begun).helpers = path.iter().map(named).filter(|relay| *relay != name).collect();
        let hops: Vec<route::Hop> = path.iter().map(|relay| (named(relay), relay.route)).collect();
        let guard = path[0].clone();
        if kind == check::Kind::Question {
            // The relay checked is the second or the last, as the lot has it.
            let (mut hops, forks) = (hops, lock(&self.forks));
            if lot(2) == 0 {
                hops[1..].reverse();
            }
            // As many of the period's last blocks as a wallet is behind: few often, many seldom.
            let end = usize::try_from(forks.state().height()).unwrap_or(0).saturating_sub(check::DEEP);
            #[expect(clippy::cast_possible_truncation, clippy::cast_sign_loss, clippy::cast_precision_loss)]
            let behind = (money::WEEK as f64).powf(lot(1_001) as f64 / 1_000.0) as usize;
            let first = end.saturating_sub(behind).max(1);
            let Some(from) = forks.at(first - 1) else { return lock(&begun).ended = Some(check::Outcome::NotRun) };
            let deep: Vec<[u8; 64]> = (first..end).take(peer::BATCH).filter_map(|height| forks.at(height)).collect();
            drop(forks);
            let last = hops.last().is_some_and(|(hop, _)| *hop == name);
            thread::spawn(move || {
                let ended = check::question(&guard, &hops, from, &deep, last);
                lock(&begun).ended = Some(ended);
            });
            return;
        }
        let Some((packet, held)) = self.sent(&hops, kind, &lock(&begun).id) else {
            lock(&begun).ended = Some(check::Outcome::NotRun);
            return;
        };
        lock(&begun).by = Some(Instant::now() + held + check::WAIT);
        thread::spawn(move || {
            if check::hand(&guard, packet).is_err() {
                lock(&begun).ended = Some(check::Outcome::NotRun);
            }
        });
    }

    /// A packet of `kind` by the relays `hops` and home to this one, with what it says there, and how long its waits
    /// hold it: to each relay on its way it is a payment's.
    fn sent(&self, hops: &[route::Hop], kind: check::Kind, id: &[u8; 32]) -> Option<(Vec<u8>, Duration)> {
        let seeds = random::<192>().ok()?;
        // `wrap` asks once a layer and once more; the last seed draws the waits.
        let (seeds, _) = seeds.as_chunks::<32>();
        let waits = if kind == check::Kind::Private { route::waits(&seeds[5]) } else { [0; 3] };
        let (path, mut fresh) = ([hops, &[self.hop()]].concat(), seeds[..5].iter().copied());
        let packet =
            route::wrap(&path, &waits, &kind.message(id), route::Kind::Packet, || fresh.next().unwrap_or_default())?;
        Some((packet.0, Duration::from_secs(waits.iter().copied().map(u64::from).sum())))
    }

    /// Sends a packet that nobody but this relay knows is no payment, by its guard, two relays drawn as a wallet draws
    /// them, and home: the payments that pass a relay leave among such packets.
    fn decoy(&self) {
        let Some(path) = self.path(None, &[]).filter(|path| path.len() == 3) else { return };
        let hops: Vec<route::Hop> = path.iter().map(|relay| (named(relay), relay.route)).collect();
        let Some((packet, _)) = self.sent(&hops, check::Kind::Private, &[0; 32]) else { return };
        thread::spawn(move || check::hand(&path[0], packet));
    }

    /// A path as a wallet's: one of this relay's three guards, then the relay `through`, or one drawn, then one drawn;
    /// only the first two where there is no third. No two are near (`peer::apart`), none is this relay, and one of `but`
    /// is there only if there is no other. The guards are kept on disk, so what this relay sends enters by three that
    /// carry clients too, and not by three more each start.
    fn path(&self, through: Option<&[u8; 32]>, but: &[[u8; 32]]) -> Option<Vec<Notice>> {
        let me = keys::node_name(self.identity.key());
        let registered: Vec<[u8; 32]> =
            self.chain().state().bonds().registered().iter().map(|(_, bond)| bond.name).collect();
        let mut relays = lock(&self.notices).clone();
        relays.retain(|relay| named(relay) != me && registered.contains(&named(relay)));
        let open: Vec<[u8; 32]> = relays.iter().map(named).collect();
        let mut guards = lock(&self.guards.1);
        if guarded(&mut guards, &registered, &open) {
            let lines =
                guards.iter().fold(String::new(), |all, (name, drawn)| all + &format!("{} {drawn}\n", hex(name)));
            // If the disk fails they are kept until it stops, and drawn again after. Whole or not there, so a crash
            // leaves no short file.
            let new = self.guards.0.with_extension("new");
            _ = std::fs::write(&new, lines).and_then(|()| std::fs::rename(&new, &self.guards.0));
        }
        let kept = guards.clone();
        drop(guards);
        // One of `from` that is apart from each on the `path`, and not of `but` if there is another.
        let drawn = |from: Vec<&Notice>, path: &[&Notice]| -> Option<Notice> {
            let apart = from.into_iter().filter(|relay| path.iter().all(|on| peer::apart(relay, on)));
            let (spent, new): (Vec<&Notice>, Vec<&Notice>) = apart.partition(|relay| but.contains(&named(relay)));
            let from = if new.is_empty() { spent } else { new };
            from.get(draw(from.len())).map(|relay| (*relay).clone())
        };
        let checked = match through {
            Some(name) => Some(relays.iter().find(|relay| named(relay) == *name)?),
            None => None,
        };
        let usable = relays.iter().filter(|relay| kept.iter().any(|(guard, _)| *guard == named(relay))).collect();
        let guard = drawn(usable, checked.as_slice())?;
        let second = match checked {
            Some(relay) => relay.clone(),
            None => drawn(relays.iter().collect(), &[&guard])?,
        };
        let third = drawn(relays.iter().collect(), &[&guard, &second]);
        Some([guard, second].into_iter().chain(third).collect())
    }

    /// Signs the report of the checks of `stretch` and tells every peer. A relay too few of whose tries were run to judge
    /// is left out, which the chain counts against this relay's reports made and not against it.
    fn report(&self, stretch: u64, checks: &[check::Check]) {
        let now = Instant::now();
        let checked: Vec<([u8; 32], bool)> =
            checks.iter().filter_map(|check| check.verdict(now).map(|passed| (check.name, passed))).collect();
        let Ok(lot) = random::<32>() else { return };
        if checked.is_empty() {
            return;
        }
        let made = (stretch, checked.len(), checked.iter().filter(|(_, passed)| *passed).count());
        let (key, signature) = (Box::new(*self.identity.key()), Box::new([0; keys::T_SIGNATURE]));
        let mut report = Report { key, stretch, checked, signature };
        report.signature = Box::new(self.identity.report(&report.signed(), *lot));
        *lock(&self.made) = made;
        self.reported(report, None);
    }

    /// Takes a relay's report, and if it is new and could go in the next block, holds it for the blocks this node
    /// mines and tells every peer but the one at `from`. Says whether it did. The signature is checked last.
    fn reported(&self, report: Report, from: Option<SocketAddr>) -> bool {
        let (fits, stretch) = {
            let forks = self.chain();
            let height = forks.state().height();
            (forks.state().checks().fits(height, &report), height / money::STRETCH)
        };
        // One report a checker a stretch, as a relay makes: a signature is new each time it is made, so a checker
        // signing one report over and over would have every node hold and send on each copy (audit #116).
        let new = |held: &[Report]| !held.iter().any(|held| held.stretch == report.stretch && held.key == report.key);
        if !new(&lock(&self.reports)) || !fits || !keys::report_verify(&report.key, &report.signed(), &report.signature)
        {
            return false;
        }
        let mut held = lock(&self.reports);
        // Those of stretches past are dropped here too: a node that mines nothing builds no block to drop them in.
        held.retain(|held| held.stretch + 1 >= stretch);
        if !new(&held) {
            return false;
        }
        held.push(report.clone());
        drop(held);
        self.tell(from, &Message::Report(Box::new(report)).encode());
        true
    }

    /// Takes from the peer at `at` a message about relays, or who it is.
    fn relayed(&self, at: SocketAddr, message: Message) {
        match message {
            Message::Am(..) => {
                // Who the peer is: a relay's notice is held only while its link stands.
                let seal = lock(&self.peers).iter().find(|(peer, _)| *peer == at).map(|(_, link)| link.clone());
                let name = seal.and_then(|link| shown(&message.encode(), &lock(&link.seal)));
                if let Some(name) = name {
                    self.showed(at, name);
                }
            }
            Message::Relay(notice) => _ = self.noticed(*notice, Some(at)),
            Message::Relays(notices) => {
                for notice in notices {
                    self.noticed(notice, Some(at));
                }
            }
            Message::GetRelays => self.send(|to| *to == at, &Message::Relays(self.relays()).encode()),
            _ => {}
        }
    }

    /// Notes that the peer at `at` showed it is the node `name`. A relay whose link here ended is back with it, and so
    /// is its notice. Of two links made at once, one may end before the other has shown whose it is.
    fn showed(&self, at: SocketAddr, name: [u8; 32]) {
        let mut who = lock(&self.who);
        if who.iter().any(|(peer, _)| *peer == at) {
            return;
        }
        who.push((at, name));
        let mut notices = lock(&self.notices);
        let aside = lock(&self.gone).iter().find(|(of, _)| *of == name).map(|(_, notice)| notice.clone());
        if let Some(notice) = aside.filter(|notice| !claimed(notices.iter(), notice))
            && notices.iter().all(|n| keys::node_name(&n.key) != name)
        {
            notices.push(notice);
        }
    }

    /// Sets the notice of the relay at `at` aside, if the peer there is one: its last link here ended. Two nodes that
    /// joined each other at once have two links until one is refused, and that one takes nothing with it.
    fn left(&self, at: SocketAddr) {
        let mut who = lock(&self.who);
        let Some(name) = who.iter().find(|(peer, _)| *peer == at).map(|(_, name)| *name) else { return };
        who.retain(|(peer, _)| *peer != at);
        let linked = who.iter().any(|(_, other)| *other == name);
        // A link to itself, which is dropped at once, does not take its own notice with it.
        if linked || name == keys::node_name(self.identity.key()) {
            return;
        }
        let mut notices = lock(&self.notices);
        if let Some(notice) = notices.iter().find(|n| keys::node_name(&n.key) == name) {
            let mut gone = lock(&self.gone);
            gone.retain(|(of, _)| *of != name);
            gone.push_front((name, notice.clone()));
            gone.truncate(4 * peer::RELAYS);
        }
        notices.retain(|n| keys::node_name(&n.key) != name);
    }

    /// The notices of the relays registered now, said lately, at most `peer::RELAYS`.
    fn relays(&self) -> Vec<Notice> {
        let (now, notices) = (now(), lock(&self.notices).clone());
        let live = |n: &&Notice| n.time + 3 * NOTICE >= now && self.bonded(n);
        notices.iter().filter(live).take(peer::RELAYS).cloned().collect()
    }

    /// Remembers the places of `named` it had not heard of and tells every peer but the one at `from` of them.
    fn learn(&self, named: &[SocketAddr], from: SocketAddr) {
        // One address fills a part of the book and no more: places cost nothing to make up. A part of the network
        // holds a part too, and a full book makes room at random, so no sender freezes it with its own (audit #7).
        let mut told = lock(&self.named);
        if !told.iter().any(|(ip, _)| *ip == from.ip()) {
            if told.len() >= KNOWN {
                told.remove(0);
            }
            told.push((from.ip(), 0));
        }
        let at_from = told.iter().position(|(ip, _)| *ip == from.ip()).unwrap_or(0);
        let mut book = lock(&self.book);
        let mut fresh = vec![];
        for at in named {
            let crowded = book.known.iter().filter(|known| group(known) == group(at)).count() >= KNOWN / SHARE / 4;
            if kept(*at, from)
                && told[at_from].1 < KNOWN / SHARE
                && !crowded
                && !book.known.contains(at)
                && !book.own.contains(at)
            {
                if book.known.len() >= KNOWN {
                    let lot = random::<8>().map_or(0, |lot| u64::from_le_bytes(*lot));
                    let gone = usize::try_from(lot % KNOWN as u64).unwrap_or(0);
                    book.known.swap_remove(gone);
                }
                told[at_from].1 += 1;
                book.known.push(*at);
                fresh.push(*at);
            }
        }
        drop(told);
        if !fresh.is_empty() {
            // If the disk fails the node knows them until it stops, which is all it did before.
            let known: Vec<String> = book.known.iter().map(ToString::to_string).collect();
            let _ = std::fs::write(
                &book.file,
                known.join(
                    "
",
                ),
            );
            drop(book);
            if !self.unlisted.load(Relaxed) {
                self.tell(Some(from), &Message::Peers(fresh).encode());
            }
        }
    }

    /// Takes a transaction stamped with `nonce` into the mempool and tells every peer it waits here.
    ///
    /// # Errors
    /// The relay rule it breaks.
    pub fn submit(&self, tx: Tx, nonce: u64) -> Result<(), mempool::Refused> {
        self.stemmed(Message::Stem(Box::new(tx), nonce), None, false)
    }

    /// Tells every peer this node's key for packets and those of its peers, some if they are many: said when
    /// they change, so each peer knows whom this node can hand a packet on to.
    fn ways(&self) {
        let now = now();
        let last = self.ways_at.load(Relaxed);
        // Of two threads here at once one tells them, and the other's news goes with the next telling.
        if now < last + WAYS_EVERY || self.ways_at.compare_exchange(last, now, Relaxed, Relaxed).is_err() {
            self.ways_wanted.store(true, Relaxed);
            return;
        }
        self.ways_wanted.store(false, Relaxed);
        let peers: Vec<_> = lock(&self.routes).iter().map(|(_, hop, _)| *hop).take(peer::ROUTES - 1).collect();
        self.tell(None, &Message::Routes([vec![self.hop()], peers].concat()).encode());
    }

    /// This node on a path: its name and its key for packets.
    fn hop(&self) -> route::Hop {
        lock(&self.onion).hop()
    }

    /// Takes the route's messages from the peer at `at` as they come, each with what it counted `ahead`, until its
    /// link ends: one that is not a message of the route, or panics, ends the link.
    fn route_said(&self, at: SocketAddr, said: Receiver<(Vec<u8>, usize)>, ahead: &AtomicUsize, stream: &TcpStream) {
        for (bytes, counted) in said {
            let taken = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.route_one(at, &bytes)));
            ahead.fetch_sub(counted, Relaxed);
            if !taken.unwrap_or(false) {
                let _ = stream.shutdown(Shutdown::Both);
            }
        }
    }

    /// Takes one message of the route from the peer at `at`: `false` if it is not one. One read before its link ended
    /// is dropped, so nothing of that link, a route above all, is kept after [`Node::forget`].
    fn route_one(&self, at: SocketAddr, bytes: &[u8]) -> bool {
        if self.link(at).is_none() {
            return Message::decode(bytes).is_some();
        }
        match Message::decode(bytes) {
            #[cfg(feature = "circuits")]
            Some(Message::Cell(cell)) => self.celled(at, &cell),
            Some(message) => self.routed(at, message),
            None => return false,
        }
        true
    }

    /// Takes from the peer at `at` what concerns paths (`crates/route`): its key and its peers', a wallet's
    /// question for the ways on from here, or a packet.
    fn routed(&self, at: SocketAddr, message: Message) {
        match message {
            Message::Routes(hops) => {
                // The first is the peer itself, by the name its link proved: packets go on by that name and are
                // sealed under it, so a key another peer names as its own draws nothing (audits #9, #78).
                if !lock(&self.who).iter().any(|(peer, who)| *peer == at && *who == hops[0].0) {
                    return;
                }
                let mut routes = lock(&self.routes);
                let fresh = routes.iter().all(|(peer, hop, _)| *peer != at || *hop != hops[0]);
                routes.retain(|(peer, ..)| *peer != at);
                routes.push((at, hops[0], hops[1..].to_vec()));
                drop(routes);
                if fresh {
                    self.ways();
                }
            }
            Message::GetRoutes => {
                let way = |(_, hop, on): &Way| [&[*hop][..], on].concat();
                let ways: Vec<_> = lock(&self.routes).iter().map(way).take(peer::WAYS - 1).collect();
                self.send(|to| *to == at, &Message::Paths([vec![vec![self.hop()]], ways].concat()).encode());
            }
            Message::Packet(packet) if self.counted(at, 1) => _ = self.packet(at, &packet, false),
            // A packet that asks for an answer: handed on with the way back kept, or answered as the path's last.
            Message::Ask(id, packet) if self.counted(at, 1) => match self.peel(&packet, route::Kind::Ask) {
                Some((route::Peeled::Next(name, packet), back, _)) => {
                    let (Some(next), Ok(on)) = (self.next(&name), random::<8>()) else { return };
                    let on = u64::from_le_bytes(*on);
                    let (now, mut backs) = (now(), lock(&self.backs));
                    backs.retain(|way| way.5 + BACK > now);
                    if backs.len() >= WAYS_BACK || backs.iter().filter(|way| way.0 == at).count() >= BACKS {
                        return;
                    }
                    backs.push((at, id, next, on, back, now, 0));
                    drop(backs);
                    self.send(|to| *to == next, &Message::Ask(on, packet).encode());
                }
                Some((route::Peeled::Last(bytes), back, _)) => {
                    let answers = peer::asked(&bytes).map(|asks| self.served(&asks));
                    for (n, chunk) in
                        (0u32..).zip(answers.and_then(|bytes| route::answer(&back, &bytes)).unwrap_or_default())
                    {
                        written(self.link(at), &Message::Back(id, n, chunk).encode());
                    }
                }
                None => {}
            },
            // A chunk of an answer coming back: covered once more and handed to whom the packet came from.
            Message::Back(id, n, mut chunk) => {
                let mut backs = lock(&self.backs);
                let Some(index) = backs.iter().position(|way| way.2 == at && way.3 == id) else { return };
                let way = &mut backs[index];
                if !passes(&mut way.6, n) {
                    return;
                }
                way.4.cover(n, &mut chunk);
                let (from, id) = (way.0, way.1);
                // No chunk comes after the last an answer may have: the way is done.
                if way.6 >= route::CHUNKS {
                    backs.swap_remove(index);
                }
                drop(backs);
                written(self.link(from), &Message::Back(id, n, chunk).encode());
            }
            _ => {}
        }
    }

    /// Takes a cell of a circuit from the peer at `at`, and sends what it makes this relay send.
    #[cfg(feature = "circuits")]
    fn celled(&self, at: SocketAddr, cell: &[u8; circuit::CELL]) {
        circuit::trace("link", at, "in", 1);
        let (Some(cell), Ok(fresh)) = (circuit::Cell::decode(cell), random::<32>()) else { return };
        // Past the month's amount the relay takes no new circuit (`node --accounting`): it is told at once.
        if cell.command == circuit::Command::Create && self.exits.meter.spent() {
            let refused = circuit::Cell {
                circuit: cell.circuit,
                command: circuit::Command::Destroy,
                body: Box::new([0; circuit::BODY]),
            };
            return self.circuited(|_| vec![(at, refused)]);
        }
        self.circuited(|relay| relay.take(at, &cell, |name| self.onward(name), *fresh));
    }

    /// The peer that is the registered relay named `name`: one whose notice this node holds, by the name it showed
    /// on the link (audit finding #9: never a relay on a peer's word alone). The client hashes the same name into
    /// its handshake, so only that relay can complete it.
    #[cfg(feature = "circuits")]
    fn onward(&self, name: &circuit::Name) -> Option<SocketAddr> {
        lock(&self.notices).iter().any(|notice| keys::node_name(&notice.key) == *name).then_some(())?;
        self.next(name)
    }

    /// The peer whose link proved the name `name`. Of two links, as two nodes that joined each other at once have
    /// for a moment, the one that stays (`at`): the peer's if its number is the smaller, else this node's own. With no
    /// number said on either, the first: a peer that never said its place here is dialed again and again, and refuses
    /// each new link. A circuit passed on over the other ends with it.
    fn next(&self, name: &route::Name) -> Option<SocketAddr> {
        let links: Vec<SocketAddr> = lock(&self.who).iter().filter(|(_, who)| who == name).map(|(at, _)| *at).collect();
        let book = lock(&self.book);
        let number =
            |at: &SocketAddr| book.linked.iter().filter(|(peer, ..)| peer == at).find_map(|(.., number)| *number);
        let smaller = links.iter().find(|at| number(at).is_some_and(|number| number < self.id));
        smaller.or_else(|| links.iter().find(|at| number(at).is_none())).or(links.first()).copied()
    }

    /// The answers to the questions about the chain a wallet asked in a packet, joined as `peer::joined` has them:
    /// all of them, or as many as fit in `peer::ANSWERS` bytes and at least one.
    fn served(&self, asks: &[Message]) -> Vec<u8> {
        let mut answers = vec![];
        for ask in asks {
            let answer = match ask {
                Message::GetRelays => Some(Message::Relays(self.relays())),
                ask => peer::served(ask, &self.chain()),
            };
            let Some(answer) = answer.map(|answer| peer::joined(&[answer])) else { break };
            if answers.len() + answer.len() > peer::ANSWERS && !answers.is_empty() {
                break;
            }
            answers.extend(answer);
        }
        answers
    }

    /// Says whether the proof of the transaction `id` from `from` may be checked, and counts it against `PROOFS`
    /// for this minute if so. One the node holds already costs no check, but one on its first leg here counts as not
    /// held, as elsewhere; its own are always checked. One past
    /// the budget is let go unread and its sender kept: whoever made it sends it again.
    fn budgeted(&self, id: &[u8; 64], from: Option<SocketAddr>) -> bool {
        if lock(&self.pool).held(id).is_some() && !self.stemming().contains(id) {
            return true;
        }
        let came = from.is_some_and(|from| !lock(&self.book).dialed.contains(&from));
        let (now, mut proofs) = (now(), lock(&self.proofs));
        if proofs.0 + 60 <= now {
            *proofs = (now, 0, 0);
        }
        if from.is_some() && (proofs.1 >= PROOFS || came && proofs.2 >= PROOFS / 2) {
            return false;
        }
        proofs.1 += 1;
        proofs.2 += u32::from(came);
        true
    }

    /// Notes that the peer at `from` holds the waiting transaction `id`, to be asked for when a proof may be
    /// checked: so one that comes when the minute's proofs are spent is fetched the next minute, not lost.
    fn wait(&self, id: [u8; 64], from: SocketAddr) {
        if self.refuses(&[id]) {
            return;
        }
        // One peer has a part of the places, those it was asked for and has not answered among them: it cannot
        // fill them with transactions that do not exist (audit #15).
        let asked = lock(&self.asked).iter().filter(|(.., peer)| *peer == from).count();
        let mut later = lock(&self.later);
        let its = asked + later.iter().filter(|(_, peer)| *peer == from).count();
        if later.len() < ASKED && its < ASKED / SHARE && later.iter().all(|(waits, _)| *waits != id) {
            later.push_back((id, from));
        }
    }

    /// Asks for the transactions that wait to be asked for, as many as this minute still has proofs for beyond
    /// those asked for and not yet come. One peer is asked for each. If it does not send, the next to say it
    /// holds the transaction is asked after `ASK`, and a block with it brings its proof.
    fn ask(&self) {
        loop {
            let (now, proofs) = (now(), *lock(&self.proofs));
            let spent = if proofs.0 + 60 > now { proofs.1 } else { 0 };
            let mut asked = lock(&self.asked);
            asked.retain(|(_, at, _)| at + ASK > now);
            let coming = asked.len();
            drop(asked);
            if coming >= ASKED || u32::try_from(coming).map_or(true, |coming| spent + coming >= PROOFS) {
                return;
            }
            let Some((id, from)) = lock(&self.later).pop_front() else { return };
            // One held is not asked for, but one on its first leg here, which this node does not own to (#138).
            let stemming = lock(&self.stem).iter().any(|(stemmed, _)| *stemmed == id);
            if lock(&self.pool).held(&id).is_some() && !stemming {
                continue;
            }
            let mut asked = lock(&self.asked);
            // A peer that does not send what it said it holds is asked for no more until those run out.
            if asked.iter().filter(|(.., peer)| *peer == from).count() >= PROOFS as usize / SHARE {
                continue;
            }
            if asked.iter().all(|(asked, ..)| *asked != id) {
                asked.push((id, now, from));
                drop(asked);
                self.send(|to| *to == from, &Message::GetTx(id).encode());
            }
        }
    }

    /// Opens this node's layer of a packet, once: one caught on the wire and sent again would be handed on again and
    /// show its path, and a question be answered again under the same key and nonce.
    fn peel(&self, packet: &[u8], kind: route::Kind) -> Option<(route::Peeled, route::Back, u16)> {
        let fresh = random().ok()?;
        lock(&self.onion).peel(packet, kind, &fresh)
    }

    /// Draws a new onion key once the one others wrap with is a day old, and tells the peers; the next notice names it.
    /// A circuit asked for under an older notice then fails, and its client reads the new one.
    fn turned(&self) {
        let now = Instant::now();
        if !lock(&self.onion).old(now) {
            return;
        }
        let Ok(seed) = random::<64>() else { return };
        lock(&self.onion).turn(route::Keys::new(*seed, keys::node_name(self.identity.key())), now);
        #[cfg(feature = "circuits")]
        lock(&self.circuits).rekey(circuit::Keys::new(*seed));
        self.ways();
    }

    /// Counts `cost` packets against the address of the peer at `at`, and says whether it is within `PACKETS` for
    /// this minute: by address, and kept when a link ends, so a peer that links again starts no new count (#4).
    fn counted(&self, at: SocketAddr, cost: u32) -> bool {
        let (now, mut packets) = (now(), lock(&self.packets));
        packets.retain(|(_, since, _)| since + 60 > now);
        if let Some((.., count)) = packets.iter_mut().find(|(ip, ..)| *ip == at.ip()) {
            *count = count.saturating_add(cost);
            return *count <= PACKETS;
        }
        packets.push((at.ip(), now, cost));
        cost <= PACKETS
    }

    /// This epoch's number from the node's secret: its part in the first leg, and the peer it hands on to.
    fn part(&self) -> u64 {
        (self.seed ^ (now() / EPOCH)).wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 32
    }

    /// Takes a transaction on its first leg (`Message::Stem`), from the peer at `from` or from this node's own
    /// wallet: into the mempool, then on to this epoch's one peer, or to all if this epoch it tells all, has no
    /// other node for a peer, or holds too many handed on already. `holds` says whether `from` has the
    /// transaction, as a peer that sent it has and one that handed on a packet has not: only a peer that holds
    /// it is left out. A payment in the open that came in a packet goes to all from here: the packet's path has
    /// hidden whose it is, and the relays sign it only once it is told.
    fn stemmed(&self, message: Message, from: Option<SocketAddr>, holds: bool) -> Result<(), mempool::Refused> {
        let bytes = message.encode();
        let Message::Stem(tx, nonce) = message else { return Ok(()) };
        let (id, ends) = (tx.id(), from.is_some() && !holds && tx.nullifiers.is_empty());
        if self.refuses(&[id, whole(&tx)]) || !self.budgeted(&id, from) {
            // Its sender tells all of it when it hears nothing, and it is asked for then.
            return Ok(());
        }
        self.admit(*tx, nonce, false)?;
        let from = from.filter(|_| holds);
        let book = lock(&self.book);
        let mut next: Vec<SocketAddr> = book.dialed.iter().filter(|at| Some(**at) != from).copied().collect();
        drop(book);
        if next.is_empty() {
            // Not a wallet that follows the chain: it would hand it on to no one.
            let nodes = lock(&self.nodes).clone();
            let peers = lock(&self.peers);
            next = peers.iter().map(|(at, ..)| *at).filter(|at| Some(*at) != from && nodes.contains(at)).collect();
        }
        next.sort_unstable();
        let (part, mut stem) = (self.part(), lock(&self.stem));
        let next = next.get(usize::try_from(part / FLUFF).unwrap_or(0) % next.len().max(1)).copied();
        if let Some(next) = next.filter(|_| !ends && part % FLUFF != 0 && stem.len() < STEMMED) {
            let wait = EMBARGO + random::<8>().map_or(0, |more| u64::from_le_bytes(*more) % (EMBARGO + 1));
            stem.push((id, now() + wait));
            drop(stem);
            self.send(|to| *to == next, &bytes);
        } else {
            drop(stem);
            self.tell(from, &Message::Have(id).encode());
            self.opens(&id);
        }
        Ok(())
    }

    /// Takes the transaction of `message` into the mempool and tells every peer but `from` that it waits here: its
    /// ID, not its bytes, which a proof makes megabytes and a peer may hold already.
    fn take(&self, message: Message, from: SocketAddr) -> Result<(), mempool::Refused> {
        let Message::Tx(tx, nonce) = message else { return Ok(()) };
        let id = tx.id();
        lock(&self.asked).retain(|(asked, ..)| *asked != id);
        if self.refuses(&[id, whole(&tx)]) {
            return Ok(());
        }
        if !self.budgeted(&id, Some(from)) {
            self.wait(id, from);
            return Ok(());
        }
        self.admit(*tx, nonce, true)?;
        self.brought(from);
        self.tell(Some(from), &Message::Have(id).encode());
        if self.relay.is_some() {
            self.sign();
        }
        Ok(())
    }

    /// Forgets the waiting transactions and the relays' words that `state`, the new tip, leaves nothing to spend.
    fn settled(&self, state: &State) {
        lock(&self.pool).settle(state);
        let unspent = |coin: &Coin| state.unspent(&coin.0, coin.1).is_some();
        lock(&self.locks).settle(state.height(), &state.bonded(), unspent);
    }

    /// Lets this relay sign the transaction `id`, whose first leg ended here, a moment after it is told to all: were
    /// its word the first and at once, it would show where the leg ended.
    fn opens(&self, id: &Digest) {
        let more = random::<8>().map_or(0, |more| u64::from_le_bytes(*more) % 1_500);
        let mut pool = lock(&self.pool);
        pool.opens(id, Instant::now() + Duration::from_millis(1_500 + more));
        // Held for all to see from here on, so words that name other coins count for nothing (`signed_by`).
        if let Some(coins) = pool.spends(id) {
            lock(&self.locks).corrects(&(*id, coins));
        }
    }

    /// Sends the words held to each peer that is to have them all, at most every `WORDS` seconds, and asks for
    /// theirs when some may have been dropped for a key that came since.
    fn words(&self) {
        let now = now();
        let mut due = vec![];
        for (at, wants, when) in lock(&self.reads).iter_mut().filter(|(_, wants, when)| *wants && *when + WORDS <= now)
        {
            (*wants, *when) = (false, now);
            due.push(*at);
        }
        let all = if due.is_empty() { vec![] } else { lock(&self.locks).all() };
        for word in all {
            self.send(|to| due.contains(to), &Message::Lock(Box::new(Lock::clone(&word))).encode());
        }
        if self.missed.swap(false, Relaxed) {
            self.send(|to| self.reads(to), &Message::GetLocks.encode());
        }
    }

    /// Whether the peer at `at` reads relays' words.
    fn reads(&self, at: &SocketAddr) -> bool {
        lock(&self.reads).iter().any(|(peer, ..)| peer == at)
    }

    /// Signs, as a relay, for the waiting public payments that are the first it sees of their coins, all in one word
    /// and at most one a second (spec: "Network", relay locks). Only once every node may know of a payment
    /// (`Mempool::opens`): a word on one still on its first leg would show where it came in.
    fn sign(&self) {
        if !lock(&self.locks).rested() || !self.reads_back() {
            return;
        }
        let me = keys::node_name(self.identity.key());
        let forks = self.chain();
        let state = forks.state();
        let mut payments: Vec<Payment> = lock(&self.pool).public();
        if payments.is_empty() || state.bonded().iter().all(|(name, _)| *name != me) {
            return;
        }
        let height = state.height();
        let last: Vec<Digest> = (height.saturating_sub(locks::DEEP - 1)..height)
            .filter_map(|h| forks.at(usize::try_from(h).ok()?))
            .collect();
        let txs = |id: &Digest| {
            forks.light(id).map_or_else(Vec::new, |block| block.txs.iter().map(Tx::id).collect::<Vec<_>>())
        };
        let mut locks = lock(&self.locks);
        // Those it has no room for are signed a second later.
        let mut room = peer::COINS;
        payments.retain(|payment| {
            let coins = payment.1.len();
            let signs = coins <= room && locks.free(payment, height) && locks.deep(&payment.1, &last, txs);
            room -= if signs { coins } else { 0 };
            signs
        });
        payments.truncate(peer::PAID);
        let Ok(lot) = random::<32>() else { return };
        // Another thread may have signed since it was asked.
        if payments.is_empty() || !locks.rested() || locks.sign(&payments, height).is_err() {
            return;
        }
        drop(locks);
        drop(forks);
        let mut word = Lock { relay: me, height, payments, signature: Box::new([0; keys::T_SIGNATURE]) };
        word.signature = Box::new(self.identity.lock(&word.signed(), *lot));
        let _ = self.signed_by(word, None);
    }

    /// Whether this relay knows what it signed before. If its file could not be read, the height from which it signs
    /// is set once its last block is a late one: on a chain still being fetched, the end of its words is yet to come.
    fn reads_back(&self) -> bool {
        if !lock(&self.locks).unread() {
            return true;
        }
        let forks = self.chain();
        let last = forks.header(&forks.state().tip()).map_or(0, |last| last.time);
        if last + chain::WAIT >= now() {
            let from = lock(&self.locks).bars(forks.state().height());
            eprintln!("as a relay, this node signs payments from block {from}");
        }
        false
    }

    /// Takes a relay's word, for those of its payments that are new and spend coins unspent here, and tells every
    /// other peer that reads one, if it was said lately. A payment locked and not held here is asked for: what waits
    /// and spends its coins makes way once it has come and passed every rule ([`Mempool::replace`]), never for the
    /// words alone. One held here on its first leg is treated as one that is not, as for `Message::Have`: a relay
    /// further along that leg could else tell who holds it by a word that names other coins. The signature is checked
    /// last.
    ///
    /// # Errors
    /// If the signature is not the relay's: no honest node passes one on.
    fn signed_by(&self, word: Lock, from: Option<SocketAddr>) -> io::Result<()> {
        let hidden = self.stemming();
        let forks = self.chain();
        let (state, bonded) = (forks.state(), forks.state().bonded());
        let unspent = |(_, coins): &&Payment| coins.iter().all(|(tx, index)| state.unspent(tx, *index).is_some());
        // One held here that spends other coins than the word names: no word on it at all, and no fault of the peer's.
        let pool = lock(&self.pool);
        let right =
            |(id, coins): &&Payment| hidden.contains(id) || pool.spends(id).is_none_or(|spends| spends == *coins);
        let live: Vec<Payment> = word.payments.iter().filter(unspent).filter(right).cloned().collect();
        drop(pool);
        let here = state.height();
        let holds = word.holds(here);
        drop(forks);
        let new = !lock(&self.locks).takes(&word.relay, word.height, &live).is_empty();
        if !new || !holds || bonded.iter().all(|(name, _)| *name != word.relay) {
            return Ok(());
        }
        let key = if word.relay == keys::node_name(self.identity.key()) {
            Some(Box::new(*self.identity.key()))
        } else {
            lock(&self.known).iter().find(|(name, _)| *name == word.relay).map(|(_, key)| key.clone())
        };
        let Some(key) = key else { return Ok(()) };
        if !keys::lock_verify(&key, &word.signed(), &word.signature) {
            return from.map_or(Ok(()), |at| Err(self.blame(at, FORGED)));
        }
        let (relay, height, bytes) = (word.relay, word.height, Message::Lock(Box::new(word.clone())).encode());
        // Counted once it is known to be the relay's: forgeries in its name must not use up its share.
        let mut locks = lock(&self.locks);
        let new = if locks.counts(&word.relay, now()) {
            locks.add(&Arc::new(word), &bonded, |payment| live.contains(payment))
        } else {
            vec![]
        };
        let on = !new.is_empty() && locks.goes_on(&relay, height, here);
        drop(locks);
        if new.is_empty() {
            return Ok(()); // It came by another link meanwhile, or all it names was locked: no node needs it.
        }
        for ((tx, _), locked) in new {
            lock(&self.pool).hastens(&tx);
            if locked && (hidden.contains(&tx) || !lock(&self.pool).locks(&tx)) {
                // It may have been refused here for another of its coins, which makes way once this one is checked.
                lock(&self.refused).retain(|(id, _)| *id != tx);
                if let Some(from) = from {
                    self.wait(tx, from);
                }
            }
        }
        self.ask();
        if on {
            self.send(|to| Some(*to) != from && self.reads(to), &bytes);
        }
        Ok(())
    }

    /// Takes a transaction into the mempool, and remembers one the chain, the fee floor or a waiting
    /// transaction refuses for `REFUSED` seconds: a peer that sends it again, or a third that sends it on,
    /// costs no second check (audit #44). `told` says a peer sent it as one every node may know of, which a
    /// relay may then sign. One held here on its first leg then ends it, once the copy that came has passed
    /// what it would at a node that does not hold it: by the time that takes, or by what becomes of a spoiled
    /// copy, no one tells the two apart.
    fn admit(&self, tx: Tx, nonce: u64, told: bool) -> Result<(), mempool::Refused> {
        let (id, light, whole) = (tx.id(), tx.proof_hash(), whole(&tx));
        let leg = told && self.stemming().contains(&id);
        // The proof is checked with the chain let go: a first pass takes every rule before it under the locks, and
        // notes the `t_in` it would be checked at. The pass that takes the payment in finds it checked, unless the
        // chain moved under it and changed what the proof is checked against.
        if tx.shielded()
            && let Some(copy) = Tx::decode(&tx.encode())
        {
            let asked = std::cell::Cell::new(None);
            let noted = |proved: Proved<'_>| {
                if let Proved::Tx(_, t_in) = proved {
                    asked.set(Some(t_in));
                }
                false
            };
            drop(self.offer(&self.chain(), copy, nonce, leg, noted));
            if let Some(t_in) = asked.get() {
                self.check_aside(&[(&tx, t_in)]);
            }
        }
        let forks = self.chain();
        let (added, locked) = self.offer(&forks, tx, nonce, leg, |asked| self.proof_of(asked));
        let mut pool = lock(&self.pool);
        let ends = leg && added.is_ok();
        if told && (ends || !leg) {
            pool.opens(&id, Instant::now());
        }
        if ends && locked.is_some() {
            pool.locks(&id);
        }
        drop(pool);
        if ends {
            lock(&self.stem).retain(|(stemmed, _)| *stemmed != id);
        }
        if let Err(Invalid(Reject::Proof)) = added {
            let mut known = lock(&self.false_proofs);
            if known.len() >= KNOWN {
                known.pop_front();
            }
            known.push_back((id, light));
        }
        let held = lock(&self.pool).held(&id).is_some();
        drop(forks);
        // One refused for its fee, or for spending what another waiting spends, is remembered too: sent again and
        // again it took a proof's place in the minute's budget each time, checked or not (audit #125).
        if matches!(added, Err(Invalid(_) | Fee)) || matches!(added, Err(Clash)) && !held {
            let mut refused = lock(&self.refused);
            if refused.len() >= KNOWN {
                refused.pop_front();
            }
            // The chain may refuse what the ID leaves out, the proof or a signature: by its ID, a copy of a payment
            // with one of those spoiled would have the payment itself passed over.
            refused.push_back((if matches!(added, Err(Invalid(_))) { whole } else { id }, now()));
        }
        added
    }

    /// Takes `tx` into the mempool, or for one on its first `leg` checks that it would be, under `forks`, with
    /// `proof_ok` for its proof. A payment of a coin that relays have locked for another is not taken, and the one
    /// they locked takes the place of what waits, once it has passed every rule itself. Returns what was done and
    /// whether the payment's coins are locked, and for it.
    fn offer(
        &self,
        forks: &Forks,
        tx: Tx,
        nonce: u64,
        leg: bool,
        proof_ok: impl Fn(Proved<'_>) -> bool,
    ) -> (Result<(), mempool::Refused>, Option<bool>) {
        let this: Payment = (tx.id(), tx.t_inputs.iter().map(|input| (input.tx, input.index)).collect());
        let mut locks = lock(&self.locks);
        locks.corrects(&this);
        let locked = locks.locked(&this.1, &forks.state().bonded()).map(|locked| *locked == this);
        drop(locks);
        let mut pool = lock(&self.pool);
        let added = match locked {
            Some(false) => Err(Clash),
            _ if leg => mempool::passes(&tx, nonce, forks.state(), &proof_ok),
            Some(true) => pool.replace(tx, nonce, forks.state(), &proof_ok),
            None => pool.add(tx, nonce, forks.state(), &proof_ok),
        };
        (added, locked)
    }

    /// Checks the proofs `asked`, each of a transaction and the `t_in` it is checked at, on every core and with no
    /// lock held but the list they go into, for [`Node::proof_of`] to answer from.
    fn check_aside(&self, asked: &[(&Tx, u64)]) {
        let (next, cores) = (AtomicUsize::new(0), thread::available_parallelism().map_or(1, usize::from));
        let check = || {
            while let Some(&(tx, t_in)) = asked.get(next.fetch_add(1, Relaxed)) {
                let held = (self.proof_ok)(Proved::Tx(tx, t_in));
                let mut checked = lock(&self.checked);
                if checked.len() >= KNOWN {
                    checked.pop_front();
                }
                checked.push_back(((tx.id(), tx.proof_hash(), t_in), held));
            }
        };
        thread::scope(|scope| {
            for _ in 1..cores.min(asked.len()) {
                scope.spawn(check);
            }
            check();
        });
    }

    /// The chain's lock, taken once the proofs of `block`, if a message brings one, are checked with it let go:
    /// those of the transactions the mempool does not hold, each at the `t_in` the tip gives it. One in a block
    /// that does not follow the tip, or that spends what its own block makes, is checked under the lock as before.
    #[track_caller]
    fn chain_after(&self, block: Option<Block>) -> Chain<'_> {
        let Some(block) = block else { return self.chain() };
        let forks = self.chain();
        if block.header.prev != forks.state().tip() {
            return forks;
        }
        let pool = lock(&self.pool);
        let unheld = |(tx, t_in): &(&Tx, u64)| !pool.holds(tx, *t_in);
        let shielded = block.txs.iter().filter(|tx| tx.shielded() && !tx.pruned());
        let asked: Vec<(&Tx, u64)> =
            shielded.filter_map(|tx| Some((tx, forks.state().still_admits(tx).ok()?))).filter(unheld).collect();
        drop((pool, forks));
        self.check_aside(&asked);
        self.chain()
    }

    /// Whether the proof `asked` holds: from the proofs checked aside when it is one of them, or checked now.
    fn proof_of(&self, asked: Proved<'_>) -> bool {
        if let Proved::Tx(tx, t_in) = asked {
            let key = (tx.id(), tx.proof_hash(), t_in);
            if let Some(&(_, held)) = lock(&self.checked).iter().rev().find(|(of, _)| *of == key) {
                return held;
            }
        }
        (self.proof_ok)(asked)
    }

    /// Writes the snapshot of the chain if one is due: made under the chain's lock, written and synced with it let
    /// go, and the files it leaves needless deleted under it again.
    fn save_due(&self) {
        let mut forks = self.chain();
        if !forks.due() {
            return;
        }
        let snapshot = forks.snapshot();
        drop(forks);
        let saved = snapshot.and_then(|snapshot| {
            snapshot.write()?;
            self.chain().saved(&snapshot)
        });
        if let Err(e) = saved {
            eprintln!("the chain's snapshot was not written: {e}");
        }
    }

    /// The chain's lock, taken here: see [`Chain`].
    #[track_caller]
    fn chain(&self) -> Chain<'_> {
        Chain(lock(&self.forks), Instant::now(), std::panic::Location::caller())
    }

    /// Whether the transaction that goes by one of `names`, its ID or its `whole`, was refused within `REFUSED`
    /// seconds.
    fn refuses(&self, names: &[[u8; 64]]) -> bool {
        let now = now();
        let mut refused = lock(&self.refused);
        refused.retain(|(_, when)| when + REFUSED > now);
        refused.iter().any(|(gone, _)| names.contains(gone))
    }

    /// Merges the waiting payments that pay most, at most [`MERGED`] of them and each shape twice or more, for
    /// [`Node::mine`] to carry in a block in place of their proofs. `merge` is `proof::merge::merged`: seconds of
    /// every core for each payment, so a miner's own choice and on its own thread. Returns how many it merged:
    /// none if fewer than two wait, or the same ones are merged already, or merging is off (`state::MERGES`).
    pub fn merge(&self, merge: impl Fn(&[Paid<'_>]) -> Option<Vec<u8>>) -> usize {
        if !state::MERGES {
            return 0;
        }
        let hidden = self.stemming();
        let (forks, pool) = (self.chain(), lock(&self.pool));
        let shielded = |tx: &&Tx| !tx.nullifiers.is_empty() && !hidden.contains(&tx.id());
        let brings = |tx: &Tx| Some((Tx::decode(&tx.encode())?, forks.state().still_admits(tx).ok()?));
        let best: Vec<&Tx> =
            pool.template(Room::of(forks.state(), 0)).into_iter().filter(shielded).take(MERGED).collect();
        let merges = tx::merges(&best);
        let waiting: Vec<(Tx, u64)> =
            best.into_iter().zip(merges).filter(|(_, merges)| *merges).filter_map(|(tx, _)| brings(tx)).collect();
        drop((forks, pool));
        let light: Vec<Tx> = waiting.iter().filter_map(|(tx, _)| Tx::decode(&tx.light())).collect();
        let same = |held: &(Vec<Tx>, Vec<u8>)| held.0.iter().map(Tx::id).eq(light.iter().map(Tx::id));
        if waiting.len() < 2 || lock(&self.merged).as_ref().is_some_and(same) {
            return 0;
        }
        let paid: Vec<Paid<'_>> = waiting.iter().map(|(tx, t_in)| (tx, *t_in)).collect();
        let Some(bytes) = merge(&paid) else { return 0 };
        *lock(&self.merged) = Some((light, bytes));
        waiting.len()
    }

    /// Makes the merge of the next old block that has payments to merge, to stand in place of their proofs,
    /// and deletes the proofs that merges have made needless (`docs/block.md`): for a node that keeps every
    /// block. `merge` is as for [`Node::merge`], and works without holding the chain. Returns the block's height,
    /// or `None` when no block is left to merge or merging is off (`state::MERGES`).
    ///
    /// # Errors
    /// If the disk fails.
    pub fn merge_old(&self, merge: impl Fn(&[Paid<'_>]) -> Option<Vec<u8>>) -> io::Result<Option<usize>> {
        if !state::MERGES {
            return Ok(None);
        }
        let mut forks = self.chain();
        // A reorganization below where this reached brings blocks to merge there (audit #43).
        let from = forks.reorganized().map_or(self.old.load(Relaxed), |low| low.min(self.old.load(Relaxed)));
        let Some((height, block, of)) = forks.unmerged(from) else {
            // Nothing is left up to the tip: the next look starts there, not at `from` again (audit #53).
            self.old.store(usize::try_from(forks.state().height()).unwrap_or(usize::MAX), Relaxed);
            return Ok(None);
        };
        drop(forks);
        let paid: Vec<Paid<'_>> = of.iter().map(|&at| (&block.txs[at], 0)).collect();
        let bytes = merge(&paid);
        if bytes.is_none() && !paid.is_empty() {
            eprintln!("block {height} not merged: the merge of its {} payments failed", paid.len());
        }
        self.old.store(height + 1, Relaxed);
        if let Some(bytes) = bytes {
            let mut forks = self.chain();
            forks.merged(block, &of, &bytes)?;
            forks.shed()?;
        }
        Ok(Some(height))
    }

    /// Tries `tries` nonces for the next block of the active chain: the waiting transactions that pay most, the
    /// reward and their fees paid to `to`. If one meets the difficulty the block joins the chain and every peer is
    /// told. Returns whether one did. `work` is RandomX again, the caller's own: a machine hashes for one thread
    /// at a time, so each mining thread brings one and the node's stays free to check blocks.
    ///
    /// # Errors
    /// If the operating system gives no randomness or the disk fails.
    pub fn mine(&self, to: &Miner, tries: u64, work: impl Fn(&[u8; 32], &[u8]) -> [u8; 32]) -> io::Result<bool> {
        let Some((mut block, key)) = self.template(to)? else { return Ok(false) };
        for nonce in 0..tries {
            block.header.nonce = nonce;
            let work = work(&key, &chain::blob(&block.header));
            if chain::meets(&work, block.header.difficulty) {
                let joined = self.found(&block, |_, _| work)?;
                if joined {
                    lock(&self.mined)
                        .push((usize::try_from(block.header.height).unwrap_or(usize::MAX), block.header.id()));
                }
                return Ok(joined);
            }
        }
        Ok(false)
    }

    /// A block for Monero miners to commit to (merge mining, spec: "Consensus"): the commitment and header of the
    /// next block of the active chain, paying the address written `to`. The same is given again for `JOB` seconds
    /// while the chain's last block stays, so a miner need not start over at every ask. `None` if the chain changed
    /// while it was made.
    ///
    /// # Errors
    /// If `to` is no address, or the operating system gives no randomness.
    pub fn job(&self, to: &str) -> io::Result<Option<([u8; 32], Header)>> {
        let tip = self.chain().state().tip();
        let fresh = |(_, block, paid, made): &&Job| block.header.prev == tip && paid == to && now() < made + JOB;
        if let Some((commitment, block, ..)) = lock(&self.jobs).iter().find(fresh) {
            return Ok(Some((*commitment, block.header.clone())));
        }
        let miner = miner(to).ok_or(ErrorKind::InvalidInput)?;
        let Some((block, _)) = self.template(&miner)? else { return Ok(None) };
        let (commitment, header) = (chain::monero::commitment(&block.header), block.header.clone());
        let mut jobs = lock(&self.jobs);
        jobs.truncate(JOBS - 1);
        jobs.push_front((commitment, block, to.to_string(), now()));
        Ok(Some((commitment, header)))
    }

    /// Takes a Monero block that commits to job `commitment` as `P2Pool` hands it over ([`chain::monero::Block`]),
    /// and the block of this chain whose work it is joins the chain if the work is enough. Returns whether it did;
    /// a job is taken once.
    ///
    /// # Errors
    /// If the disk fails.
    pub fn solved(&self, commitment: &[u8; 32], blob: &[u8], seed: [u8; 32], aux: Vec<[u8; 32]>) -> io::Result<bool> {
        let Some(monero) = chain::monero::Block::from_blob(blob, seed, aux) else { return Ok(false) };
        let mut jobs = lock(&self.jobs);
        let job = jobs.iter().position(|job| job.0 == *commitment).and_then(|at| jobs.remove(at));
        drop(jobs);
        let Some(mut job) = job else { return Ok(false) };
        job.1.header.aux = monero.encode();
        let joined = self.found(&job.1, &self.work)?;
        if !joined {
            // Not this one's work: the job stays for another.
            job.1.header.aux.clear();
            lock(&self.jobs).push_back(job);
        }
        Ok(joined)
    }

    /// The next block of the active chain with nonce 0, paying `to` its reward and fees, and the RandomX key it is
    /// mined under; `None` if the chain changed while it was made.
    fn template(&self, to: &Miner) -> io::Result<Option<(Block, [u8; 32])>> {
        let hidden = self.stemming();
        let told = |tx: &&Tx| !hidden.contains(&tx.id());
        let forks = self.chain();
        let (state, height) = (forks.state(), forks.state().height());
        let subsidy = money::reward(height);
        let pay = |fees| Ok::<_, io::Error>(coinbase::mined(height, to, fees, *random()?));
        // The reports that count in it, and those of stretches past dropped.
        let (mut checks, mut held) = (state.checks().clone(), lock(&self.reports));
        checks.turn(height, &[0; 64], &[]);
        held.retain(|report| report.stretch + 1 >= height / money::STRETCH);
        let reports: Vec<Report> = held.iter().filter(|report| checks.count(height, report)).cloned().collect();
        drop(held);
        // The wrongs not yet proved on this chain, each taking what its relay has held now; those too old dropped. One
        // with nothing to take, or dated ahead, waits: a block with it is refused, and so would every next one be.
        let mut wrongs = lock(&self.wrongs);
        wrongs.retain(|wrong| now().saturating_sub(wrong.time()) <= money::HOLD * chain::TARGET);
        let wrongs: Vec<Wrong> = wrongs
            .iter()
            .filter(|wrong| !state.wronged(&wrong.name(), wrong.time()) && wrong.time() <= now() + chain::FUTURE_LIMIT)
            .map(|wrong| Wrong { taken: state.bonds().owed(&wrong.name(), height), ..wrong.clone() })
            .filter(|wrong| wrong.taken > 0)
            .take(coinbase::wrong::MOST)
            .collect();
        let reported = (reports.iter().map(Report::encode).chain(wrongs.iter().map(Wrong::encode)))
            .map(|bytes| 4 + bytes.len())
            .sum::<usize>();
        let beside = chain::HEADER + 16 + reported + pay(0)?.encode().len();
        // A reward in the open makes no room for coins to leave.
        let minted = if matches!(to, Miner::Shielded(_)) { subsidy } else { 0 };
        let room = Room { block: tx::BLOCK - beside, ..Room::of(state, minted) };
        let (pool, mut merged) = (lock(&self.pool), lock(&self.merged));
        let again = |tx: &Tx| Tx::decode(&tx.encode());
        let (mut txs, mut merge): (Vec<Tx>, _) =
            (pool.template(room).into_iter().filter(told).filter_map(again).collect(), vec![]);
        // A merge that waits is carried if each of its payments still waits and what they take out of the shielded
        // pools may leave: those first, in the merge's order and without their proofs, then what else fits.
        merged.take_if(|(of, _)| !of.iter().all(|tx| pool.proof(tx).is_some()));
        let leaves = |of: &[Tx]| of.iter().map(|tx| pool.leaves(&tx.id())).fold(0, u64::saturating_add);
        if let Some((of, bytes)) = merged.as_ref().filter(|(of, _)| leaves(of) <= room.leaving) {
            let taken = 64 + of.iter().map(|tx| 4 + tx.encode().len()).sum::<usize>();
            let (ids, proofs): (Vec<_>, _) = (of.iter().map(Tx::id).collect(), tx::PROOFS.saturating_sub(bytes.len()));
            // The merged payments' transparent parts count against the block's room for them (audit #37).
            let transparent = tx::TRANSPARENT.saturating_sub(of.iter().map(Tx::transparent).sum());
            let (block, leaving) = (room.block.saturating_sub(taken), room.leaving - leaves(of));
            let rest = pool.template(Room { block, proofs, transparent, leaving, ..room }).into_iter();
            let rest = rest.filter(told).filter(|tx| !ids.contains(&tx.id()));
            (txs, merge) = (of.iter().chain(rest).filter_map(again).collect(), bytes.clone());
        }
        drop((pool, merged));
        let (Some(end), Some(tree)) = (forks.end(&state.tip()), state.tree_after(&txs)) else { return Ok(None) };
        // A block mined within the second of the one before may need a later time than the clock's.
        let time = now().max(end.earliest());
        let (version, prev, difficulty) = (state::VERSION, state.tip(), state.difficulty(time));
        drop(forks);
        let header = Header { aux: vec![], version, height, prev, time, difficulty, tree, txs: [0; 64], nonce: 0 };
        let coinbase = pay(subsidy + txs.iter().map(|tx| tx.fee).sum::<u64>())?;
        let mut block = Block { header, coinbase, reports, wrongs, txs, merge };
        block.header.txs = block.txs_root();
        Ok(Some((block, end.key())))
    }

    /// The transactions this node holds on their first leg, not yet told to all: a block of its own with one in it
    /// would show that the node had it before the rest, which is to say where it came from. They are mined once
    /// told (Dandelion++'s embargo).
    fn stemming(&self) -> Vec<[u8; 64]> {
        lock(&self.stem).iter().map(|(id, _)| *id).collect()
    }

    /// Adds a block just mined, whose work `work` gives, and tells every peer. Returns whether it joined the chain.
    fn found(&self, block: &Block, work: impl FnOnce(&[u8; 32], &[u8]) -> [u8; 32]) -> io::Result<bool> {
        let mut forks = self.chain();
        let added = forks.add(block, work, now(), |asked| self.proven(asked));
        self.settled(forks.state());
        match added {
            Ok(true) => {
                let tip = peer::tip(&forks);
                drop(forks);
                self.save_due();
                if let Some(tip) = tip {
                    self.tell(None, &tip.encode());
                }
                Ok(true)
            }
            Err(Refused::Disk(kind)) => Err(kind.into()),
            _ => Ok(false), // the chain moved on while it was mined, or the work is not enough
        }
    }

    /// For headers the peer's chain is measured by: their work hashed beforehand, outside the chain's lock, and for
    /// a batch worth a line in the log, its count and when its checking began.
    fn measuring(&self, at: SocketAddr, peer: &Peer, message: &Message) -> Option<(usize, std::time::Instant)> {
        let Message::Headers(headers) = message else { return None };
        if !peer.measuring() {
            return None;
        }
        let asked = peer.work_asked(headers, &self.chain(), now());
        let told = headers.len() >= TOLD;
        if told {
            eprintln!("checking the work of {} headers from {at}", headers.len());
        }
        let began = std::time::Instant::now();
        self.hashed_before(asked);
        told.then_some((headers.len(), began))
    }

    /// Hashes what `asked` lists into the remembered work, on `checkers` threads and outside the chain's lock, so
    /// measuring a peer's headers under it finds each hash made. One key's after another's: merged blocks and this
    /// chain's own are under different keys and take turns, and each change costs a thread a machine. A batch of
    /// more than `peer::REKEYS` keys is left to the measuring. It ends at the first hash that falls short, as the
    /// measuring does, so headers without work cost their sender the link and this node a hash a thread.
    fn hashed_before(&self, mut asked: Vec<peer::Asked>) {
        asked.sort_by_key(|one| one.key);
        if asked.chunk_by(|one, next| one.key == next.key).count() > peer::REKEYS {
            return;
        }
        let (next, short) = (AtomicUsize::new(0), AtomicBool::new(false));
        std::thread::scope(|scope| {
            for _ in 0..self.checkers.max(1) {
                scope.spawn(|| {
                    while let Some(one) = asked.get(next.fetch_add(1, Relaxed)).filter(|_| !short.load(Relaxed)) {
                        if !chain::meets(&self.remembered(&one.key, &one.bytes), one.difficulty) {
                            short.store(true, Relaxed);
                        }
                    }
                });
            }
        });
    }

    /// The work hash of `bytes` under `key`, computed once: the same for every peer that sends the header.
    fn remembered(&self, key: &[u8; 32], bytes: &[u8]) -> [u8; 32] {
        let asked = [&key[..], bytes].concat();
        if let Some(hash) = lock(&self.worked).get(&asked) {
            return *hash;
        }
        let hash = (self.work)(key, bytes);
        let mut worked = lock(&self.worked);
        if worked.len() >= REMEMBERED {
            worked.clear();
        }
        worked.insert(asked, hash);
        hash
    }

    /// Talks to one peer until the link ends, and returns why it ended.
    fn talk(&self, mut stream: TcpStream, at: SocketAddr, connected: bool) -> io::Error {
        #[cfg(feature = "circuits")]
        self.mark(at);
        let (mut peer, open) = match self.meet(&mut stream, at, connected) {
            Ok(met) => met,
            Err(e) => {
                lock(&self.streams).retain(|peer| *peer != at);
                // A pinned peer's name is held once it is shown, before the peer has a place: refused one, no link
                // stands behind the name.
                lock(&self.who).retain(|(peer, _)| *peer != at);
                return e;
            }
        };
        // Once `meet` has set its timeouts, which on Windows a handle made before does not get. With none the link
        // ends below, where the peer's place is given back.
        let reading = stream.try_clone();
        let line = self.link(at);
        let (said, heard) = std::sync::mpsc::sync_channel(AHEAD_MESSAGES);
        let (to_route, routing) = std::sync::mpsc::sync_channel::<(Vec<u8>, usize)>(AHEAD_MESSAGES);
        let (ahead, ended, padded) = (AtomicUsize::new(0), AtomicBool::new(false), AtomicBool::new(false));
        // Messages read but held for the handling below in their order: a name, and the route's messages behind one.
        let behind = AtomicUsize::new(0);
        let peer_said = || !lock(&self.clients).iter().any(|(client, _)| *client == at);
        let (end, client) = std::thread::scope(|scope| {
            // The link is read on a thread of its own, so a message that takes long here, a batch of headers to
            // check, never leaves it unread: a peer drops a link that takes in nothing for `WRITE`. The reader hands
            // a peer's route messages to the route's thread itself, so none waits behind the chain's, unless a name
            // read before them is still to be taken.
            let routes = to_route.clone();
            scope.spawn(|| {
                let routes = routes;
                match reading {
                    Ok(reading) => {
                        read_ahead(open, reading, &said, &routes, &peer_said, (&ahead, &behind, &ended, &padded));
                    }
                    Err(e) => _ = said.send(Err(e)),
                }
            });
            if let Some(line) = &line {
                scope.spawn(|| line.writer());
            }
            // The route's messages are taken on a thread of their own, in the order they came: a packet never waits
            // behind a block being checked, so when a payment goes on tells nothing of when blocks come.
            scope.spawn(|| self.route_said(at, routing, &ahead, &stream));
            let over = loop {
                let client = lock(&self.clients).iter().any(|(client, _)| *client == at);
                // A panic over a peer's message ends its link like any other fault, so what follows gives its
                // place back: unwound past here, the peer stayed counted for good. No lock is poisoned (`lock`).
                let mut held = false;
                let done = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let bytes;
                    (bytes, held) = heard.recv().unwrap_or_else(|_| Err(ErrorKind::BrokenPipe.into()))?;
                    let counted = bytes.len();
                    if !client && Message::routing(&bytes) {
                        return to_route.send((bytes, counted)).map_err(|_| io::Error::from(ErrorKind::BrokenPipe));
                    }
                    ahead.fetch_sub(counted, Relaxed);
                    if client { self.client_said(at, &bytes) } else { self.heard(at, &mut peer, &bytes) }
                }));
                if held {
                    behind.fetch_sub(1, AcqRel);
                }
                if let Err(e) = done.unwrap_or_else(|_| Err(ErrorKind::Other.into())) {
                    break (e, client);
                }
                // Looked up here and not by the reader, which must never wait for a link that is being written to.
                if !padded.load(Relaxed) && line.as_ref().is_some_and(|line| lock(&line.seal).padded()) {
                    padded.store(true, Relaxed);
                }
            };
            ended.store(true, Relaxed);
            if let Some(line) = &line {
                line.finish();
            }
            let _ = stream.shutdown(std::net::Shutdown::Both);
            drop((heard, to_route));
            // Unlisted before the reader is waited for: on Windows a read under way outlasts the stream's shutdown
            // and ends only at its own limit, `SILENT`, so a link this node ended stayed a peer that long.
            self.forget(at);
            over
        });
        if client && end.kind() == ErrorKind::UnexpectedEof {
            eprintln!("a client's link closed");
        } else if client {
            eprintln!("a client's link ended: {end}");
        }
        end
    }

    /// Takes the link at `at`, which has ended, off every list of peers and clients.
    fn forget(&self, at: SocketAddr) {
        let mut peers = lock(&self.peers);
        let had = peers.len();
        peers.retain(|(peer, ..)| *peer != at);
        if peers.is_empty() && peers.len() < had {
            self.lone.store(now(), Relaxed);
        }
        drop(peers);
        lock(&self.streams).retain(|peer| *peer != at);
        lock(&self.clients).retain(|(client, _)| *client != at);
        lock(&self.routes).retain(|(peer, ..)| *peer != at);
        #[cfg(feature = "circuits")]
        self.unlinked(at);
        lock(&self.brought).retain(|(peer, _)| *peer != at);
        lock(&self.reads).retain(|(peer, ..)| *peer != at);
        lock(&self.nodes).retain(|peer| *peer != at);
        self.left(at);
        self.ways();
        let mut book = lock(&self.book);
        book.linked.retain(|(peer, ..)| *peer != at);
        book.dialed.retain(|peer| *peer != at);
    }

    /// Notes that the peer at `at` brought something new.
    fn brought(&self, at: SocketAddr) {
        let mut brought = lock(&self.brought);
        brought.retain(|(peer, _)| *peer != at);
        brought.push((at, now()));
    }

    /// A transaction the peer at `at` handed over, `Tx` or `Stem`: taken, or the peer told why not, and dropped for
    /// a forgery unless `claims` says the chain may have moved under it.
    fn handed_over(&self, at: SocketAddr, message: Message, claims: bool) -> io::Result<()> {
        let (Message::Tx(tx, _) | Message::Stem(tx, _)) = &message else { return Ok(()) };
        let id = tx.id();
        let taken = if matches!(message, Message::Tx(..)) {
            self.take(message, at)
        } else {
            self.stemmed(message, Some(at), true)
        };
        self.refused(at, id, taken.as_ref().err());
        match taken {
            Err(Stamp | Invalid(Reject::Proof | Reject::Signature)) if !claims => Err(self.blame(at, FORGED)),
            _ => Ok(()),
        }
    }

    /// Tells the link at `at` that the transaction `id` it handed over was not taken, and why: a wallet sending its
    /// own payment learns so (the walk of 2026-12-14 lost one it was told was sent).
    fn refused(&self, at: SocketAddr, id: [u8; 64], refused: Option<&mempool::Refused>) {
        // Nothing for a clash: it would tell a peer what the pool holds, a spend of a chosen nullifier or a
        // transaction still on its first leg, before any proof is checked (audit #180, #138).
        let why = match refused {
            None | Some(Clash) => return,
            Some(Stamp) => "its stamp does not show the work".to_string(),
            Some(Fee) => "its fee is below the floor for its shape".to_string(),
            Some(Invalid(reject)) => format!("the next block would refuse it: {reject:?}"),
            Some(mempool::Refused::Window) => "more would leave the private coins than a day ever lets out".to_string(),
            Some(mempool::Refused::Full) => "the pool is full of payments that pay more for their size".to_string(),
        };
        self.send(|to| *to == at, &Message::Refused(id, why).encode());
    }

    /// Notes that the peer at `at` is a node, which a link from a wallet is not; false if its part of the network has
    /// `GROUP` nodes that came already, and the link goes. One this node chose, or on this machine, always is one.
    fn shown(&self, at: SocketAddr) -> bool {
        if self.owned(at) || lock(&self.nodes).contains(&at) {
            return true;
        }
        let dialed = lock(&self.book).dialed.clone();
        let peers: Vec<SocketAddr> = lock(&self.peers).iter().map(|(peer, ..)| *peer).collect();
        let mut nodes = lock(&self.nodes);
        let near = nodes.iter().filter(|peer| group(peer) == group(&at) && !dialed.contains(peer));
        let near = near.filter(|peer| peers.contains(peer)).count();
        if !at.ip().is_loopback() && !dialed.contains(&at) && near >= GROUP {
            return false;
        }
        nodes.push(at);
        true
    }

    /// Makes room for a peer at `at` that came when the places for such are full, if one may be made: the link
    /// ends of a peer that came, from the part of the network with most such, that has brought nothing new for
    /// `KEPT`, the last to come of those. Never for one from that same part, so whoever opens many links from one
    /// part of the network only takes places from itself; and one that brings blocks and payments stays.
    fn make_room(&self, at: SocketAddr, peers: &[SocketAddr], dialed: &[SocketAddr]) -> bool {
        let came: Vec<SocketAddr> = peers.iter().filter(|peer| !dialed.contains(peer)).copied().collect();
        let count = |part: u64| came.iter().filter(|peer| group(peer) == part).count();
        if !at.ip().is_loopback() && count(group(&at)) >= 2 * GROUP {
            return false;
        }
        let Some(most) = came.iter().map(group).max_by_key(|part| count(*part)) else { return false };
        if most == group(&at) {
            return false;
        }
        let now = now();
        let idle = |peer: &&SocketAddr| lock(&self.brought).iter().all(|(by, when)| by != *peer || when + KEPT <= now);
        let Some(gone) = came.iter().rev().filter(|peer| group(peer) == most).find(idle) else { return false };
        let link = lock(&self.peers).iter().find(|(peer, _)| peer == gone).map(|(_, link)| link.clone());
        if let Some(link) = link {
            link.end();
        }
        true
    }

    /// Counts `points` against the address of the peer at `at`, and gives the error its link ends with. Never against
    /// this relay's own address, which streams by circuits come from: one that broke a rule would end them all.
    fn blame(&self, at: SocketAddr, points: u64) -> io::Error {
        if self.relay.is_some_and(|place| place.ip() == at.ip() && !at.ip().is_loopback()) {
            return ErrorKind::InvalidData.into();
        }
        let (now, mut blamed) = (now(), lock(&self.blamed));
        if !blamed.iter().any(|(ip, ..)| *ip == at.ip()) {
            if blamed.len() >= KNOWN {
                blamed.remove(0);
            }
            blamed.push((at.ip(), 0, now));
        }
        if let Some((_, had, since)) = blamed.iter_mut().find(|(ip, ..)| *ip == at.ip()) {
            // A ban that ran out is forgotten whole: kept, one more point banned the peer for a full term again, with
            // no line in the log.
            let left = if *had < BAN {
                had.saturating_sub(now.saturating_sub(*since) / 60 * FORGIVEN)
            } else if *since + BANNED > now {
                *had
            } else {
                0
            };
            if left < BAN && left + points >= BAN {
                eprintln!("{} refused for {BANNED} s: {} points", at.ip(), left + points);
            }
            (*had, *since) = (left + points, now);
        }
        ErrorKind::InvalidData.into()
    }

    /// Whether links with the address of `at` are refused for now.
    fn banned(&self, at: SocketAddr) -> bool {
        let now = now();
        lock(&self.blamed).iter().any(|(ip, points, since)| *ip == at.ip() && *points >= BAN && since + BANNED > now)
    }

    /// Opens the link, lists the peer and asks it for its chain.
    fn meet(&self, stream: &mut TcpStream, at: SocketAddr, connected: bool) -> io::Result<(Peer, Open)> {
        if self.banned(at) {
            return Err(ErrorKind::PermissionDenied.into());
        }
        // Before the key exchange, which costs: a peer that came has a place only among those kept for such.
        let peers = self.placed();
        let dialed = lock(&self.book).dialed.clone();
        // A stream a circuit opened to this relay's own node has a limit of its own, not the places of peers.
        let owned = self.owned(at);
        let full =
            !owned && !room(at, connected, &peers, &dialed) && (connected || !self.make_room(at, &peers, &dialed));
        // A relay that came to the end of them may still have a place for a client, apart from its peers'.
        if full && (connected || self.relay.is_none() || lock(&self.clients).len() >= self.most_clients) {
            return Err(ErrorKind::ConnectionRefused.into());
        }
        // Handshakes with peers that came are few at once, each within `WAIT` as a whole (audit #6).
        let counted = !connected && !owned;
        if counted {
            let (from, mut meeting) = (group(&at), lock(&self.meeting));
            let each = meeting.iter().filter(|group| **group == from).count();
            if meeting.len() >= MEETING || each >= MEETING_EACH {
                return Err(ErrorKind::ConnectionRefused.into());
            }
            meeting.push(from);
        }
        let shaken = self.shake(stream, at, connected);
        if counted {
            let (from, mut meeting) = (group(&at), lock(&self.meeting));
            if let Some(index) = meeting.iter().position(|group| *group == from) {
                meeting.swap_remove(index);
            }
        }
        let (seal, mut open) = shaken?;
        // Again: a stream that came by the relay's own place may have been taken before the circuit noted its port.
        #[cfg(feature = "circuits")]
        self.mark(at);
        let owned = self.owned(at);
        if full {
            // It says it is a client first, or it goes: the places of peers are full.
            stream.set_read_timeout(Some(WAIT))?;
            if !matches!(Message::decode(&open.receive(stream)?), Some(Message::Client)) {
                return Err(ErrorKind::ConnectionRefused.into());
            }
            stream.set_read_timeout(Some(SILENT))?;
            stream.set_write_timeout(Some(WRITE))?;
            self.client(at, Line::new(seal, stream.try_clone()?))?;
            return Ok((Peer::new(&self.chain()).0, open));
        }
        stream.set_read_timeout(Some(SILENT))?;
        let (peer, ask) = Peer::new(&self.chain());
        let mut peers = lock(&self.peers);
        // Many handshakes from one part of the network pass the check before them at once: it is made again
        // here, where they are counted one by one (audit #5).
        let listed: Vec<SocketAddr> = peers.iter().map(|(at, ..)| *at).filter(|at| !self.owned(*at)).collect();
        if !owned && (listed.len() >= PEERS || !connected && !room(at, false, &listed, &dialed)) {
            return Err(ErrorKind::ConnectionRefused.into());
        }
        // What is sent to it from here on must be taken soon: a peer that reads nothing is dropped.
        stream.set_write_timeout(Some(WRITE))?;
        peers.push((at, Line::new(seal, stream.try_clone()?)));
        drop(peers);
        self.lone.store(0, Relaxed);
        self.send(|to| *to == at, &ask.encode());
        self.ways();
        let (port, book) = (self.port.load(Relaxed), lock(&self.book));
        let known: Vec<SocketAddr> =
            book.known.iter().rev().filter(|place| **place != at).take(peer::NAMED).copied().collect();
        drop(book);
        if connected && port != 0 && self.tor.is_none() && !self.unlisted.load(Relaxed) {
            self.send(|to| *to == at, &Message::At(port, self.id).encode());
        }
        if !known.is_empty() && !self.unlisted.load(Relaxed) {
            self.send(|to| *to == at, &Message::Peers(known).encode());
        }
        // The relays the peer knows of: each end asks the other.
        self.send(|to| *to == at, &Message::GetRelays.encode());
        if connected {
            lock(&self.book).dialed.push(at);
            self.single(at);
        }
        if connected && self.tor.is_none() {
            self.learn(&[at], at);
        }
        Ok((peer, open))
    }

    /// Ends the link a node with a larger number made here from the place `at` while this node's own link there was
    /// still being made: `at` refuses one only beside a link that stands. Only links that came are ended, never one this
    /// node chose, whatever a peer says.
    fn single(&self, at: SocketAddr) {
        let came = |(peer, place, id): &&(SocketAddr, SocketAddr, Option<u64>)| {
            *peer != at && *place == at && id.is_some_and(|id| id > self.id)
        };
        let twice: Vec<SocketAddr> = lock(&self.book).linked.iter().filter(came).map(|(peer, ..)| *peer).collect();
        for link in twice.into_iter().filter_map(|peer| self.link(peer)) {
            link.end();
        }
    }

    /// The key exchange and who each end is, all within `WAIT` from its start, however slowly the peer sends.
    fn shake(&self, stream: &mut TcpStream, at: SocketAddr, connected: bool) -> io::Result<(Seal, Open)> {
        // Every message is padded to 512 bytes or more, so Nagle's algorithm saves few packets: it holds the second
        // of two messages for the first's acknowledgement, a round trip more for each circuit handshake, block or
        // reply that takes several (`docs/network.md`, "Speed").
        stream.set_nodelay(true)?;
        stream.set_write_timeout(Some(WAIT))?;
        let mut until = Until(&*stream, std::time::Instant::now() + WAIT);
        let randomness = random::<64>()?;
        let (mut seal, mut open) = if connected {
            link::connect(&mut until, *randomness)?
        } else {
            link::accept(&mut until, std::array::from_fn(|i| randomness[i]))?
        };
        // Each end says who it is before anything else; one whose name was given with its place must be that one.
        say(&self.identity, &mut seal, &mut until)?;
        let pinned = lock(&self.pins).iter().find(|(pinned, _)| *pinned == at).map(|(_, name)| *name);
        if let Some(name) = pinned.filter(|_| connected) {
            let said = open.receive(&mut until)?;
            if shown(&said, &seal) != Some(name) {
                return Err(ErrorKind::PermissionDenied.into());
            }
            if let Some(Message::Am(_, _, protocol)) = Message::decode(&said)
                && self.versioned(at, name, protocol)?
            {
                seal.pad();
                if protocol >= peer::STEPS {
                    seal.steps();
                }
            }
            self.showed(at, name);
        }
        Ok((seal, open))
    }

    /// A peer at `at` says it takes connections at `place` and is the node numbered `id` for its run: kept, unless
    /// it is this node, or a node linked already, whose second link is refused. A node that links by Tor keeps none:
    /// a place its peer is seen at is no use to it.
    fn at(&self, at: SocketAddr, place: SocketAddr, id: u64) -> io::Result<()> {
        if self.tor.is_some() {
            return Ok(());
        }
        if id == self.id {
            let mut book = lock(&self.book);
            book.known.retain(|known| *known != place);
            book.own.push(place);
            return Err(ErrorKind::ConnectionRefused.into());
        }
        let mut book = lock(&self.book);
        for entry in book.linked.iter_mut().filter(|(peer, ..)| *peer == at) {
            entry.2 = Some(id);
        }
        // One entry for each peer's own place: a peer that says `At` again and again does not grow the list (#16). One
        // refused is noted too, so nothing is passed on over it until it ends (`next`).
        book.linked.retain(|(peer, linked, _)| *peer != at || *linked == at);
        book.linked.push((at, place, Some(id)));
        let linked = book.linked.clone();
        drop(book);
        // Two nodes that joined each other at once keep one link: the one the smaller number made. A link
        // this node is only trying to make to that place is none: the place may take no connection. `single` ends
        // this one if that link comes to stand: the peers are read after the entry is made, so one of the two sees
        // the other. A link from another node at the same place, another computer behind the same address, is
        // another node's.
        let peers: Vec<SocketAddr> = lock(&self.peers).iter().map(|(at, ..)| *at).collect();
        let stands = |(peer, linked, who): &(SocketAddr, SocketAddr, Option<u64>)| {
            *linked == place && *peer != at && peers.contains(peer) && who.is_none_or(|who| who == id)
        };
        let refused = id > self.id && linked.iter().any(stands);
        if refused {
            return Err(ErrorKind::ConnectionRefused.into());
        }
        self.learn(&[place], at);
        Ok(())
    }

    /// Tells the peer at `at` whether a connection to its own address at `port` is taken: the check a computer makes
    /// before it serves as a relay at that port. On the peer's own thread, for at most `REACHED`.
    ///
    /// # Errors
    /// `Unsupported` for a node that links by Tor: it makes no connection of its own, and the asker tries another.
    fn dial_back(&self, at: SocketAddr, port: u16) -> io::Result<()> {
        if self.tor.is_some() {
            return Err(ErrorKind::Unsupported.into());
        }
        let place = SocketAddr::new(at.ip(), port);
        let open = TcpStream::connect_timeout(&place, REACHED).is_ok();
        self.send(|to| *to == at, &Message::Reached(place, open).encode());
        Ok(())
    }

    /// Notes the last block the peer at `at` said it has. A height a peer claims is shown as how far behind this
    /// node is only if the peer is pinned, since any peer can claim one (audit #17); any peer's keeps a node whose
    /// last block is old from mining (`synced`).
    fn told(&self, at: SocketAddr, height: u64) {
        self.heard.store(true, Relaxed);
        self.claimed.fetch_max(height, Relaxed);
        if lock(&self.pins).iter().any(|(pinned, _)| *pinned == at) {
            self.best.fetch_max(height, Relaxed);
        }
    }

    /// Waits for the peer's next message, answers it, and tells the other peers if the chain has a new last block.
    /// A transaction goes to the mempool instead, and its sender is dropped only for what no honest node sends:
    /// no stamp, a proof that does not check or a signature that is not its owner's.
    fn heard(&self, at: SocketAddr, peer: &mut Peer, bytes: &[u8]) -> io::Result<()> {
        let message = Message::decode(bytes).ok_or(ErrorKind::InvalidData)?;
        if let Message::Tip(header) = &message {
            self.told(at, header.height);
        }
        // Its protocol is believed once the signature over the link's name is its key's (audit #17).
        let link = matches!(message, Message::Am(..))
            .then(|| lock(&self.peers).iter().find(|(peer, _)| *peer == at).map(|(_, link)| Arc::clone(link)))
            .flatten();
        if let (Message::Am(key, _, protocol), Some(link)) = (&message, link)
            && shown(bytes, &lock(&link.seal)) == Some(keys::node_name(key))
            && self.versioned(at, keys::node_name(key), *protocol)?
        {
            let seal = &mut lock(&link.seal);
            seal.pad();
            if *protocol >= peer::STEPS {
                seal.steps();
            }
        }
        let claims = claims(&message);
        // A wallet answers a node's question with no headers: only headers, or a last block, show a node.
        let node =
            matches!(&message, Message::Headers(headers) if !headers.is_empty()) || matches!(message, Message::Tip(..));
        if node && !self.shown(at) {
            return Err(ErrorKind::ConnectionRefused.into());
        }
        match message {
            Message::Am(..) | Message::Relay(..) | Message::Relays(..) | Message::GetRelays => {
                self.relayed(at, message);
                return Ok(());
            }
            Message::Report(report) => {
                self.reported(*report, Some(at));
                return Ok(());
            }
            Message::Lock(lock) => return self.signed_by(*lock, Some(at)),
            Message::GetLocks => {
                self.reads_words(at);
                return Ok(());
            }
            Message::Client => return self.became(at),
            Message::Tx(..) | Message::Stem(..) => return self.handed_over(at, message, claims),
            Message::Routes(..) | Message::GetRoutes | Message::Packet(..) | Message::Ask(..) | Message::Back(..) => {
                self.routed(at, message);
                return Ok(());
            }
            Message::Have(id) => {
                // One still on its first leg here is asked for like one not held, and told to all only when its own
                // wait ends: a peer further along that leg, saying `Have` to every node, would else know those before
                // it by their telling all at once and asking nothing, and the first of them is where it came in.
                let stemming = lock(&self.stem).iter().any(|(stemmed, _)| *stemmed == id);
                if stemming || lock(&self.pool).held(&id).is_none() {
                    self.wait(id, at);
                    self.ask();
                }
                return Ok(());
            }
            Message::GetTx(id) => {
                self.handed(id, at);
                return Ok(());
            }
            Message::Reach(port) => return self.dial_back(at, port),
            Message::At(port, id) => return self.at(at, SocketAddr::new(at.ip(), port), id),
            Message::Peers(named) => {
                self.learn(&named, at);
                return Ok(());
            }
            #[cfg(feature = "circuits")]
            Message::Cell(cell) => {
                self.celled(at, &cell);
                return Ok(());
            }
            _ => {}
        }
        let checking = self.measuring(at, peer, &message);
        let held = |tx: &Tx| lock(&self.pool).proof(tx);
        let mut forks = self.chain_after(peer.coming(&message, held));
        let before = forks.state().tip();
        let work = |key: &[u8; 32], bytes: &[u8]| self.remembered(key, bytes);
        let reply = peer.receive(message, &mut forks, now(), work, |asked| self.proven(asked), held);
        let tip = if forks.state().tip() == before { None } else { peer::tip(&forks) };
        if tip.is_some() {
            self.settled(forks.state());
        }
        let late = late(&forks);
        drop(forks);
        if let Some((count, began)) = checking {
            let how = if reply.is_ok() { "checked" } else { "refused" };
            eprintln!("{how} the work of {count} headers from {at} in {} s", began.elapsed().as_secs());
        }
        match reply {
            Ok(Some(reply)) => self.send(|to| *to == at, &reply.encode()),
            // A fork too deep for this node is not the peer's fault, and it may still ask this node for blocks.
            Ok(None) | Err(Stopped::Deep) => {}
            Err(Stopped::Bad) => return Err(self.blame(at, BROKEN)),
            Err(Stopped::Apart) => return Err(ErrorKind::InvalidData.into()),
            Err(Stopped::Disk(kind)) => return Err(kind.into()),
        }
        if let Some(tip) = tip {
            self.save_due();
            self.brought(at);
            self.tell(Some(at), &tip.encode());
            if late && self.unknown.swap(false, Relaxed) {
                self.tell(None, &Message::GetRelays.encode());
            }
        }
        Ok(())
    }

    /// Notes that the peer at `at` asked for the relays' words: it is sent new ones from then on too, as a wallet
    /// waiting for a payment asks once.
    fn reads_words(&self, at: SocketAddr) {
        let mut reads = lock(&self.reads);
        match reads.iter_mut().find(|(peer, ..)| *peer == at) {
            Some(reader) => reader.1 = true,
            None => reads.push((at, true, 0)),
        }
    }

    /// Sends the peer at `at` the transaction `id` it asked for, if held and past its first leg: who answers for one
    /// still on it would show who handed it on (audit #8).
    fn handed(&self, id: [u8; 64], at: SocketAddr) {
        let stemming = lock(&self.stem).iter().any(|(stemmed, _)| *stemmed == id);
        let held = lock(&self.pool).held(&id).filter(|_| !stemming);
        if let Some((tx, nonce)) = held {
            let coins: Vec<Coin> = tx.t_inputs.iter().map(|input| (input.tx, input.index)).collect();
            self.send(|to| *to == at, &Message::Tx(Box::new(tx), nonce).encode());
            // A node that has the payment only now did not hold the relays' words on it, or dropped them.
            let words = lock(&self.locks).of(&(id, coins)).to_vec();
            for word in words.into_iter().filter(|_| self.reads(&at)) {
                self.send(|to| *to == at, &Message::Lock(Box::new(Lock::clone(&word))).encode());
            }
        }
    }

    /// Whether a block's transaction has a proof that holds: one checked when the transaction was taken into the
    /// mempool is not checked again.
    fn proven(&self, asked: Proved<'_>) -> bool {
        if let Proved::Merge(paid, _) = asked {
            return self.agreed(paid, (self.proof_ok)(asked));
        }
        matches!(asked, Proved::Tx(tx, t_in) if lock(&self.pool).holds(tx, t_in)) || self.proof_of(asked)
    }

    /// The merge as an added check (spec: "Protection for holders"): a block's merge, which `merged` says holds or not, set
    /// against the payments' own proofs this node checked. A merge that passes a proof that failed here, or fails
    /// where every proof held here, is the alarm: one of the two checks is wrong, and the block is not followed.
    fn agreed(&self, paid: &[(&Tx, u64)], merged: bool) -> bool {
        let known = lock(&self.false_proofs);
        let failed =
            paid.iter().any(|(tx, _)| known.iter().any(|(id, light)| *id == tx.id() && light[..] == tx.proof[..]));
        drop(known);
        let held = !paid.is_empty() && paid.iter().all(|(tx, _)| lock(&self.pool).proves(tx));
        if merged && failed || !merged && held {
            eprintln!(
                "ALARM: a block's merge {} a payment whose own proof {} here; the block is not followed",
                if merged { "passes" } else { "fails" },
                if merged { "failed" } else { "held" }
            );
        }
        merged && !failed
    }

    /// Sends an empty message, padded like any other, on each padded link at random: in each `TICK`, with odds of
    /// one in `COVER`, each link on its own. A watcher sees cells on every link whether or not anything is said.
    fn cover(&self) {
        let quiet = Message::Quiet.encode();
        loop {
            thread::sleep(TICK);
            let peers = lock(&self.peers);
            // Peers alone: a client's link is not padded, and one that is not read would hold up the cover of the rest,
            // each of which is dropped by a peer that hears nothing for `HUSHED`.
            let links: Vec<Link> =
                peers.iter().filter(|(at, _)| !self.owned(*at)).map(|(_, link)| link.clone()).collect();
            drop(peers);
            let mut odds = vec![0; links.len()];
            if getrandom::fill(&mut odds).is_err() {
                continue;
            }
            for (link, odds) in links.iter().zip(odds) {
                if odds < u8::MAX / COVER && lock(&link.seal).padded() {
                    link.cover(&quiet);
                }
            }
        }
    }

    /// Sends a message's bytes to every peer but the one at `from`, and not to the streams circuits opened to this
    /// relay's own node: those ask for what they read, and one that read nothing would hold up every peer after it.
    fn tell(&self, from: Option<SocketAddr>, bytes: &[u8]) {
        self.send(|to| Some(*to) != from && !self.owned(*to), bytes);
    }

    /// Sends a message's bytes to the peers at the addresses `to` picks.
    fn send(&self, to: impl Fn(&SocketAddr) -> bool, bytes: &[u8]) {
        let links: Vec<_> = lock(&self.peers).iter().filter(|(at, _)| to(at)).map(|(_, link)| link.clone()).collect();
        written(links, bytes);
    }

    /// The link to the peer or client at `at`.
    fn link(&self, at: SocketAddr) -> Option<Link> {
        let peer = lock(&self.peers).iter().find(|(peer, _)| *peer == at).map(|(_, link)| link.clone());
        peer.or_else(|| lock(&self.clients).iter().find(|(client, _)| *client == at).map(|(_, link)| link.clone()))
    }

    /// Waits for the next message of the client at `at` and answers it: the relays registered, its circuits' cells,
    /// its quiet. Anything else ends its link.
    fn client_said(&self, at: SocketAddr, said: &[u8]) -> io::Result<()> {
        let Some(message) = Message::decode(said) else {
            return Err(io::Error::new(ErrorKind::InvalidData, "not a message"));
        };
        match message {
            Message::Quiet => {}
            Message::GetRelays => written(self.link(at), &Message::Relays(self.relays()).encode()),
            // A wallet's payment, the first leg's: handed on as from a peer. One past its address's budget, or seen
            // already, is dropped and the link kept, as a peer's is.
            Message::Packet(packet) => {
                if self.counted(at, 1) && !self.packet(at, &packet, true) {
                    // The wallet goes by another relay, rather than wait on a payment that is not on its way.
                    written(self.link(at), &Message::Refused([0; 64], "full".into()).encode());
                }
            }
            // A question about the chain goes on or is answered as a peer's is: wrapped, it shows no one who asks.
            Message::Ask(..) => self.routed(at, message),
            // The wallet's question after a packet, so its link is not closed under it: what it asks in the open, a client
            // is given no blocks.
            Message::GetBlock(id) => written(self.link(at), &Message::Missing(id).encode()),
            #[cfg(feature = "circuits")]
            Message::Cell(cell) => self.celled(at, &cell),
            // The kind, its first byte, says which program spoke out of turn; nothing of the message is logged.
            _ => return Err(io::Error::new(ErrorKind::InvalidData, format!("a client sent kind {}", said[0]))),
        }
        Ok(())
    }

    /// Opens the layer of a packet from the `client` or peer at `at`, and holds what is inside for as long as the layer
    /// asks. One that opens to nothing is dropped: who handed it on did not make it. Says whether there was room.
    fn packet(&self, at: SocketAddr, packet: &[u8], client: bool) -> bool {
        let Some((peeled, _, wait)) = self.peel(packet, route::Kind::Packet) else { return true };
        let due = Instant::now() + Duration::from_secs(wait.into());
        let held = match peeled {
            route::Peeled::Next(name, packet) => mix::Held::Next(name, packet, due + mix::TRIED),
            route::Peeled::Last(bytes) => mix::Held::Last(bytes),
        };
        #[cfg(feature = "circuits")]
        circuit::trace("packet", held.mark(), if client { "client" } else { "in" }, wait.into());
        if wait > 0 {
            return lock(&self.mix).hold(due, at, client, held);
        }
        self.released(at, held, false);
        true
    }

    /// Hands on what was held until now.
    fn mixed(&self) {
        let due = lock(&self.mix).due(Instant::now());
        for (at, held) in due {
            self.released(at, held, true);
        }
    }

    /// Hands on what `at` handed over, its wait out: to the peer its layer names, or, as the path's last, a transaction
    /// to the network. One that `waited` is told to all: its waits did what a first leg is for.
    fn released(&self, at: SocketAddr, held: mix::Held, waited: bool) {
        #[cfg(feature = "circuits")]
        let mark = held.mark();
        match held {
            mix::Held::Next(name, packet, until) => {
                if let Some(next) = self.next(&name) {
                    #[cfg(feature = "circuits")]
                    circuit::trace("packet", mark, "out", packet.len());
                    self.send(|to| *to == next, &Message::Packet(packet).encode());
                } else if waited && Instant::now() < until {
                    // It is its relay's place that waits here, and no client's.
                    lock(&self.mix).hold(Instant::now() + mix::AGAIN, at, false, mix::Held::Next(name, packet, until));
                }
            }
            // This relay's own, come home.
            mix::Held::Last(bytes) if lock(&self.checking).home(&bytes, Instant::now()) => {}
            mix::Held::Last(bytes) => {
                let Some(Message::Stem(tx, nonce)) = Message::decode(&bytes) else { return };
                #[cfg(feature = "circuits")]
                circuit::trace("packet", mark, "told", bytes.len());
                // Who handed the packet on could not read it, so it is told like any other peer, and is not blamed. A
                // refused one counts as `SPOILED` packets against its address, so packets that force proof checks run
                // out the minute soon (audit #4).
                let taken = if waited {
                    self.told_all(*tx, nonce, at)
                } else {
                    self.stemmed(Message::Stem(tx, nonce), Some(at), false)
                };
                if taken.is_err() {
                    self.counted(at, SPOILED);
                }
            }
        }
    }

    /// Takes a transaction that came to its path's last relay, handed over by `at`, and tells every peer of it.
    fn told_all(&self, tx: Tx, nonce: u64, at: SocketAddr) -> Result<(), mempool::Refused> {
        let id = tx.id();
        if !self.refuses(&[id, whole(&tx)]) && self.budgeted(&id, Some(at)) {
            self.admit(tx, nonce, false)?;
            self.tell(None, &Message::Have(id).encode());
        }
        Ok(())
    }

    /// The peer at `at` says it is a client: its link moves from the peers' to the clients', if it came to this
    /// node and this is a relay with room for it.
    fn became(&self, at: SocketAddr) -> io::Result<()> {
        if lock(&self.book).dialed.contains(&at) {
            return Err(ErrorKind::InvalidData.into());
        }
        let mut peers = lock(&self.peers);
        let place = peers.iter().position(|(peer, _)| *peer == at).ok_or(ErrorKind::NotFound)?;
        let (_, link) = peers.remove(place);
        drop(peers);
        self.ways();
        self.client(at, link)
    }

    /// Takes the client at `at` on `link`, if this is a relay with room for one.
    fn client(&self, at: SocketAddr, link: Link) -> io::Result<()> {
        let mut clients = lock(&self.clients);
        // One part of the network has an eighth of the places (eight at the least), or one address, saying
        // `Client` on link after link, took them all with a thread each (audit #133).
        let each = clients.iter().filter(|(client, _)| group(client) == group(&at)).count();
        if self.relay.is_none() || clients.len() >= self.most_clients || each >= (self.most_clients / 8).max(8) {
            return Err(ErrorKind::ConnectionRefused.into());
        }
        clients.push((at, link));
        Ok(())
    }
}

/// Queues a message's bytes for each of `links`: never waits for a peer to read.
fn written(links: impl IntoIterator<Item = Link>, bytes: &[u8]) {
    for link in links {
        link.put(bytes);
    }
}

/// A link to a peer as it is written to: the key it is sealed under, the stream, and the messages waiting for its
/// writer. Handlers only queue, so a next hop that stops reading costs the link that hands to it nothing; the seal's
/// lock is never held while the stream is written, so who reads the seal never waits for the network.
pub(crate) struct Line {
    seal: Mutex<Seal>,
    stream: TcpStream,
    /// Held over one message, sealed and written: two writers, the queue's and the circuits', never interleave.
    turn: Mutex<()>,
    waiting: Mutex<Waiting>,
    ready: std::sync::Condvar,
}

/// The messages a line holds for its writer.
#[derive(Default)]
struct Waiting {
    messages: VecDeque<Vec<u8>>,
    bytes: usize,
    writing: bool,
    closed: bool,
}

impl Line {
    /// A line on `stream` under `seal`, its writer not yet started.
    fn new(seal: Seal, stream: TcpStream) -> Link {
        Arc::new(Line {
            seal: Mutex::new(seal),
            stream,
            turn: Mutex::new(()),
            waiting: Mutex::default(),
            ready: std::sync::Condvar::new(),
        })
    }

    /// Queues a message, or drops it whole when `AHEAD` bytes or `AHEAD_MESSAGES` messages already wait: one message
    /// more than that at most, so a block larger than the limit still goes on an empty line.
    fn put(&self, bytes: &[u8]) {
        let mut waiting = lock(&self.waiting);
        if waiting.closed || waiting.messages.len() >= AHEAD_MESSAGES || waiting.bytes >= AHEAD {
            return;
        }
        waiting.bytes += bytes.len();
        waiting.messages.push_back(bytes.to_vec());
        self.ready.notify_all();
    }

    /// Queues padding, only behind nothing: cover never delays what is said.
    fn cover(&self, bytes: &[u8]) {
        if lock(&self.waiting).messages.is_empty() {
            self.put(bytes);
        }
    }

    /// Seals and writes one message whole, now, within `WRITE` and a second for each `FLOOR` bytes: the socket's
    /// timeout is one call's, and a peer that takes in a byte now and then would hold a long message for days. A
    /// message cut is never taken up again: the caller ends the link.
    pub(crate) fn write(&self, bytes: &[u8]) -> io::Result<()> {
        let _turn = lock(&self.turn);
        let mut sealed = Vec::with_capacity(bytes.len() + 64);
        lock(&self.seal).send(&mut sealed, bytes)?;
        let until = Instant::now() + WRITE + Duration::from_secs(sealed.len() as u64 / FLOOR);
        let mut left = &sealed[..];
        while !left.is_empty() {
            if Instant::now() > until {
                return Err(ErrorKind::TimedOut.into());
            }
            match io::Write::write(&mut &self.stream, left) {
                Ok(0) => return Err(ErrorKind::WriteZero.into()),
                Ok(written) => left = &left[written..],
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Writes what is queued, in order, until the line is ended or a write fails, which ends it: a link's own thread.
    fn writer(&self) {
        loop {
            let next = {
                let mut waiting = lock(&self.waiting);
                loop {
                    if waiting.closed {
                        return;
                    }
                    if let Some(next) = waiting.messages.pop_front() {
                        waiting.bytes -= next.len();
                        waiting.writing = true;
                        break next;
                    }
                    waiting = self.ready.wait(waiting).unwrap_or_else(PoisonError::into_inner);
                }
            };
            if self.write(&next).is_err() {
                self.end();
                return;
            }
            lock(&self.waiting).writing = false;
            self.ready.notify_all();
        }
    }

    /// Ends the line once what waits is written, or after `WRITE`: a link that ends still says what it was told
    /// last, as a wallet's answer before the link closes under it.
    fn finish(&self) {
        let until = Instant::now() + WRITE;
        let mut waiting = lock(&self.waiting);
        while !waiting.closed && (waiting.writing || !waiting.messages.is_empty()) {
            let Some(left) = until.checked_duration_since(Instant::now()) else { break };
            waiting = self.ready.wait_timeout(waiting, left).unwrap_or_else(PoisonError::into_inner).0;
        }
        drop(waiting);
        self.end();
    }

    /// Ends the line: what waits is dropped, nothing more is written, and the stream is shut, which ends the thread
    /// reading it.
    pub(crate) fn end(&self) {
        *lock(&self.waiting) = Waiting { closed: true, ..Waiting::default() };
        self.ready.notify_all();
        let _ = self.stream.shutdown(Shutdown::Both);
    }
}

/// The name of the node whose directory is `dir`, in hex: what peers pin and a relay is registered by. Its
/// identity is made the first time, as the node makes it.
///
/// # Errors
/// If the identity file cannot be read or made.
pub fn name(dir: &Path) -> io::Result<String> {
    Ok(hex(&keys::node_name(identity(dir)?.key())))
}

/// The word of the relay whose directory is `dir` that the address `owner` may hold its bond (`tx::Claim`), in hex: the
/// owner's wallet posts the bond with it. It lasts six days, a day short of the most, so a chain whose last block is up
/// to a day old takes it. `None` if `owner` is no public address of this network.
///
/// # Errors
/// If the identity file cannot be read or made, or there is no randomness.
pub fn word(dir: &Path, owner: &str) -> io::Result<Option<String>> {
    let Some(owner) = tx::address::t_parse(owner) else { return Ok(None) };
    let until = now() + tx::Claim::LASTS - 24 * 60 * 60;
    Ok(Some(hex(&tx::Claim::new(&identity(dir)?, &owner, until, *random()?).encode())))
}

/// Whether the chain's last block is a late one, so that the chain has caught up with the network's.
fn late(forks: &Forks) -> bool {
    forks.header(&forks.state().tip()).map_or(0, |last| last.time) + chain::WAIT >= now()
}

/// The guards the file of `dir` keeps: none if it is not there, and a line that is not a guard is passed over.
fn guards(dir: &Path) -> Vec<Guard> {
    let lines = std::fs::read_to_string(dir.join("guards")).unwrap_or_default();
    let guard = |line: &str| {
        let (name, drawn) = line.split_once(' ')?;
        // One drawn later than now was kept by a clock that ran fast: it is not kept longer for that.
        Some((unhex(name)?, drawn.parse::<u64>().ok()?.min(now())))
    };
    lines.lines().filter_map(guard).take(GUARDS).collect()
}

/// Drops the guards that are over `GUARD` old or no longer `registered`, and draws others from `open` in their place.
/// Says whether it changed them. One whose notice is not here is kept: after a start no notice is, and another drawn
/// for each guard that is away would let whoever can stop them choose the next.
fn guarded(guards: &mut Vec<Guard>, registered: &[[u8; 32]], open: &[[u8; 32]]) -> bool {
    let before = guards.clone();
    guards.retain(|(name, drawn)| registered.contains(name) && now().saturating_sub(*drawn) < GUARD);
    while guards.len() < GUARDS {
        let open: Vec<_> = open.iter().filter(|name| !guards.iter().any(|(guard, _)| guard == *name)).collect();
        let Some(drawn) = open.get(draw(open.len())) else { break };
        guards.push((**drawn, now()));
    }
    *guards != before
}

/// The time of the last notice the relay in `dir` signed: 0 if it never signed one.
fn noticed_at(dir: &Path) -> u64 {
    std::fs::read(dir.join("notice-time")).ok().and_then(|b| b.try_into().ok()).map_or(0, u64::from_le_bytes)
}

/// The identity whose seed is the file `identity` of `dir`, made the first time: a node's, or that of a machine
/// that merges for one.
///
/// # Errors
/// If the file cannot be written or read, or is not a seed.
pub fn identity(dir: &Path) -> io::Result<keys::Identity> {
    let seed = dir.join("identity");
    if !seed.exists() {
        // Readable by its owner alone, and whole or not there: a crash leaves no short seed (audit #58, #60).
        let new = dir.join("identity.new");
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options.open(&new)?;
        std::io::Write::write_all(&mut file, &*random::<32>()?)?;
        file.sync_all()?;
        std::fs::rename(&new, &seed)?;
    }
    let seed = Zeroizing::new(<[u8; 32]>::try_from(std::fs::read(&seed)?).map_err(|_| ErrorKind::InvalidData)?);
    Ok(keys::Identity::new(*seed))
}

/// Opens the encrypted link on `stream`, says who this end is and takes who the other end shows it is: its
/// name in hex, as [`Node::name`] gives a node's. The link between a node and a machine that merges for it.
///
/// # Errors
/// If the stream fails, or the other end does not show who it is.
pub fn met(stream: &mut TcpStream, identity: &keys::Identity, connected: bool) -> io::Result<(Seal, Open, String)> {
    let randomness = random::<64>()?;
    let (mut seal, mut open) = if connected {
        link::connect(stream, *randomness)?
    } else {
        link::accept(stream, std::array::from_fn(|i| randomness[i]))?
    };
    say(identity, &mut seal, stream)?;
    let name = shown(&open.receive(stream)?, &seal).ok_or(ErrorKind::PermissionDenied)?;
    Ok((seal, open, hex(&name)))
}

/// Reads a peer's link into `said`, message by message, while what is held ahead of the handling is under `AHEAD`
/// bytes, until the link fails, `ended` is set or no one hears: the failure is the last thing said. A message of the
/// route from a peer, not a client (`peer`), goes to `routes` with its length instead, while nothing is `behind`: a
/// name, and the route's messages read after it, are said marked held, and wait their turn.
fn read_ahead(
    mut open: Open,
    mut reading: TcpStream,
    said: &SyncSender<io::Result<(Vec<u8>, bool)>>,
    routes: &SyncSender<(Vec<u8>, usize)>,
    peer: &dyn Fn() -> bool,
    (ahead, behind, ended, padded): (&AtomicUsize, &AtomicUsize, &AtomicBool, &AtomicBool),
) {
    let (mut hushed, mut named) = (false, Vec::new());
    while !ended.load(Relaxed) {
        if ahead.load(Relaxed) > AHEAD {
            std::thread::sleep(Duration::from_millis(10));
            continue;
        }
        if !hushed && padded.load(Relaxed) {
            // On the handle that reads: on Windows a limit set on another one does not reach it.
            hushed = reading.set_read_timeout(Some(HUSHED)).is_ok();
        }
        let bytes = match open.receive(&mut reading) {
            Ok(bytes) => bytes,
            Err(e) => {
                let _ = said.send(Err(e));
                return;
            }
        };
        let len = bytes.len();
        ahead.fetch_add(len, Relaxed);
        let routing = Message::routing(&bytes) && peer();
        let heard = if routing && behind.load(Acquire) == 0 {
            routes.send((bytes, len)).is_ok()
        } else {
            // The first `Am` and the first `Client` of a link hold what follows them; a name said again holds nothing
            // back, so a peer that keeps naming itself keeps none of its route's messages on the chain's thread.
            let name = Message::naming(&bytes).then(|| bytes[0]).filter(|tag| !named.contains(tag));
            named.extend(name);
            let held = routing || name.is_some();
            if held {
                behind.fetch_add(1, AcqRel);
            }
            said.send(Ok((bytes, held))).is_ok()
        };
        if !heard {
            return;
        }
    }
}

/// Says who this end of a link is: its identity key and that key's signature over the link's name.
fn say(identity: &keys::Identity, seal: &mut Seal, stream: &mut impl io::Write) -> io::Result<()> {
    let signature = identity.sign(seal.name(), *random()?);
    seal.send(stream, &Message::Am(Box::new(*identity.key()), Box::new(signature), peer::PROTOCOL).encode())
}

/// The hash of all of `tx`, its proof and signatures too, which its ID leaves out.
fn whole(tx: &Tx) -> [u8; 64] {
    hash::hash(hash::Tag::Stamp, &[&tx.encode()])
}

/// The name of the node that said `bytes` on the link, if they say who it is and the signature is its own.
fn shown(bytes: &[u8], seal: &Seal) -> Option<[u8; 32]> {
    let Message::Am(key, signature, _) = Message::decode(bytes)? else { return None };
    keys::node_verify(&key, seal.name(), &signature).then(|| keys::node_name(&key))
}

/// The miner an address written as text names: shielded, the default, or transparent if the text is one.
#[must_use]
pub fn miner(text: &str) -> Option<Miner> {
    wallet::parse(text)
        .map(|address| Miner::Shielded(Box::new(address)))
        .or_else(|| wallet::t_parse(text).map(Miner::Public))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |hex, byte| hex + &format!("{byte:02x}"))
}

/// The name of a node `hex` gives as 64 digits.
fn unhex(hex: &str) -> Option<[u8; 32]> {
    let byte = |i: usize| u8::from_str_radix(hex.get(2 * i..2 * i + 2)?, 16).ok();
    (hex.len() == 64).then(|| (0..32).map(byte).collect::<Option<Vec<u8>>>())??.try_into().ok()
}

/// Whether `message` carries a transaction that claims a locked output with its secret, which holds only below
/// the lock's height: a node a block behind takes one in good faith and sends it on as the lock runs out, so the
/// peer that sent one refused for its signature is not blamed, or honest nodes would ban each other (audit #124).
fn claims(message: &Message) -> bool {
    let (Message::Tx(tx, _) | Message::Stem(tx, _)) = message else { return false };
    tx.t_inputs.iter().any(|input| input.locked.as_ref().is_some_and(|locked| locked.secret.is_ok()))
}

/// The part of the network a place is in: the first half of an IPv4 address, the first quarter of an IPv6 one.
/// One who has many addresses mostly has them in few such parts.
fn group(at: &SocketAddr) -> u64 {
    match at.ip() {
        std::net::IpAddr::V4(ip) => u64::from(u16::from_be_bytes([ip.octets()[0], ip.octets()[1]])),
        std::net::IpAddr::V6(ip) => {
            1 << 40 | u64::from(u32::from_be_bytes(*ip.octets().first_chunk().unwrap_or(&[0; 4])))
        }
    }
}

/// Says whether a node with `peers`, of which it chose `dialed`, has a place for the peer at `at` (spec:
/// "Network"). One it chose itself (`connected`) has any of the `PEERS` places. One that came has only those not
/// kept for the node's own choices, `WANT` of them, and at most `2 * GROUP` from one part of the network: so
/// whoever opens many links cannot take every place, and those that hold theirs longest keep them. Of those,
/// at most `GROUP` show themselves nodes (`Node::shown`, once the link speaks); the rest are wallets', so a home
/// whose nodes fill its part still opens its wallets. The same machine's own links are not counted by part: a
/// node behind Tor is reached from there.
fn room(at: SocketAddr, connected: bool, peers: &[SocketAddr], dialed: &[SocketAddr]) -> bool {
    let came = || peers.iter().filter(|peer| !dialed.contains(peer));
    let fits = came().filter(|peer| group(peer) == group(&at)).count() < 2 * GROUP;
    peers.len() < PEERS && (connected || came().count() < PEERS - WANT && (at.ip().is_loopback() || fits))
}

/// The place to join next of those `free`, by `lot`: one in a part of the network no peer is in, if there is
/// one. Not the first known, which whoever named places first would choose.
fn pick(free: &[SocketAddr], peers: &[SocketAddr], lot: u64) -> Option<SocketAddr> {
    let far: Vec<SocketAddr> =
        free.iter().filter(|at| peers.iter().all(|peer| group(peer) != group(at))).copied().collect();
    let of = if far.is_empty() { free } else { &far[..] };
    of.get(usize::try_from(lot % u64::try_from(of.len().max(1)).unwrap_or(1)).unwrap_or(0)).copied()
}

/// A stream read against one deadline: its read timeout is set to the time left before each read, so a peer that
/// sends a byte at a time keeps no handshake past it.
struct Until<'a>(&'a TcpStream, std::time::Instant);

impl io::Read for Until<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let left = self.1.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            return Err(ErrorKind::TimedOut.into());
        }
        self.0.set_read_timeout(Some(left))?;
        io::Read::read(&mut self.0, bytes)
    }
}

impl io::Write for Until<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        io::Write::write(&mut self.0, bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        io::Write::flush(&mut self.0)
    }
}

/// The chain's lock, held: a hold of over a second is logged on letting go, with where it was taken and how long,
/// so what keeps public payments waiting on a relay shows in its log.
struct Chain<'a>(MutexGuard<'a, Forks>, Instant, &'static std::panic::Location<'static>);

impl std::ops::Deref for Chain<'_> {
    type Target = Forks;

    fn deref(&self) -> &Forks {
        &self.0
    }
}

impl std::ops::DerefMut for Chain<'_> {
    fn deref_mut(&mut self) -> &mut Forks {
        &mut self.0
    }
}

impl Drop for Chain<'_> {
    fn drop(&mut self) {
        let held = self.1.elapsed();
        if held > LONG_HOLD {
            eprintln!(
                "held the chain {:.2} s, taken at line {} of {}",
                held.as_secs_f64(),
                self.2.line(),
                self.2.file()
            );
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

/// The chain in `dir`, as [`Forks::open`] has it.
fn chain_in(dir: &Path, archive: bool, proof_ok: &(impl Fn(Proved<'_>) -> bool + Sync)) -> io::Result<Forks> {
    // A chain this build cannot read is set aside and fetched anew, so an update never leaves a node stopped.
    match Forks::open(dir, archive, proof_ok) {
        Err(e) if e.kind() == io::ErrorKind::InvalidData => {
            let aside = forks::set_aside(dir)?;
            eprintln!("the chain could not be read ({e}); it is set aside in {} and fetched again", aside.display());
            Forks::open(dir, archive, proof_ok)
        }
        forks => forks,
    }
}

/// Whether a place a peer at `from` names is one to remember and join. A place inside a private network, or in no
/// network at all, is kept only when a peer of the same kind names it: from a peer on the internet it would send
/// this node knocking at addresses no one reaches from outside, which a hosting provider takes for a scan of its
/// network and answers with an abuse report.
fn kept(at: SocketAddr, from: SocketAddr) -> bool {
    at.port() != 0 && (public(at.ip()) || !public(from.ip()))
}

/// Whether `ip` is an address of the internet: not private, shared, local to a link or a machine, reserved,
/// for documentation, for many at once or none.
fn public(ip: std::net::IpAddr) -> bool {
    match ip.to_canonical() {
        std::net::IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_multicast()
                || a == 0
                || a >= 240
                || (a == 100 && (64..128).contains(&b)))
        }
        std::net::IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || first & 0xfe00 == 0xfc00
                || first & 0xffc0 == 0xfe80
                || (first == 0x2001 && v6.segments()[1] == 0x0db8))
        }
    }
}

/// Whether another relay's notice already names `notice`'s key for packets. Only its holder can open what is sealed
/// to it, and packets are handed on by that key: a relay naming another's would pass its checks on the other's
/// answers, or, once its notice came first, take the other's packets and drop them. The first to name a key keeps
/// it; a relay's key is new each time it starts, so a copy comes after the notice it copies.
fn claimed<'a>(mut notices: impl Iterator<Item = &'a Notice>, notice: &Notice) -> bool {
    let name = keys::node_name(&notice.key);
    notices.any(|n| n.route == notice.route && keys::node_name(&n.key) != name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use state::State;
    use std::sync::{Arc, LazyLock};
    use std::time::Instant;

    type Work = fn(&[u8; 32], &[u8]) -> [u8; 32];
    type ProofOk = fn(Proved<'_>) -> bool;
    type Test = Node<Work, ProofOk>;

    static MINER: LazyLock<keys::Address> = LazyLock::new(|| keys::address(&[9; 32], 0));

    /// A listening node that holds `blocks`, and where it listens.
    fn node(name: &str, blocks: &[Block]) -> (Arc<Test>, SocketAddr) {
        checking(name, blocks, |_| true)
    }

    /// The same, checking the proofs of the transactions it is sent with `proof_ok`.
    fn checking(name: &str, blocks: &[Block], proof_ok: ProofOk) -> (Arc<Test>, SocketAddr) {
        made(name, blocks, proof_ok, |node| node)
    }

    /// The same, as `make` makes it from the node opened.
    fn made(
        name: &str,
        blocks: &[Block],
        proof_ok: ProofOk,
        make: impl FnOnce(Test) -> Test,
    ) -> (Arc<Test>, SocketAddr) {
        made_on(TcpListener::bind("127.0.0.1:0").unwrap(), name, blocks, proof_ok, make)
    }

    /// The same, listening on `listener`.
    fn made_on(
        listener: TcpListener,
        name: &str,
        blocks: &[Block],
        proof_ok: ProofOk,
        make: impl FnOnce(Test) -> Test,
    ) -> (Arc<Test>, SocketAddr) {
        let dir = std::env::temp_dir().join(format!("coin-node-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let work: Work = |_, _| [0; 32];
        let node = Arc::new(make(Node::open(&dir, false, work, proof_ok).unwrap()));
        for b in blocks {
            lock(&node.forks).add(b, |_, _| [0; 32], now(), |_| true).unwrap();
        }
        let (at, listening) = (listener.local_addr().unwrap(), node.clone());
        thread::spawn(move || listening.listen(&listener));
        (node, at)
    }

    #[test]
    fn a_wrong_of_a_relay_with_no_pay_held_stops_no_miner() {
        use coinbase::wrong::{PLACE, ROUTE, Said};
        let (a, _) = node("wrong-nothing", &mine(2));
        let said = |place: u8| Said {
            bond: [1; 64],
            place: [place; PLACE],
            route: Box::new([4; ROUTE]),
            time: now(),
            signature: Box::new([0; peer::AM_SIGNATURE]),
        };
        lock(&a.wrongs).push(Wrong { key: Box::new([7; peer::AM_KEY]), said: [said(1), said(2)], taken: 0 });
        assert!(a.mine(&Miner::Shielded(Box::new(MINER.clone())), 1, &a.work).unwrap(), "its block is taken");
        assert_eq!(lock(&a.wrongs).len(), 1, "it waits for pay to take");
    }

    #[test]
    fn headers_hashed_beforehand_go_a_key_at_a_time_and_end_at_the_first_without_work() {
        static ASKED: Mutex<Vec<(u8, u8)>> = Mutex::new(vec![]);
        let dir = std::env::temp_dir().join(format!("coin-node-{}-beforehand", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let work: Work = |key, bytes| {
            lock(&ASKED).push((key[0], bytes[0]));
            [if bytes[0] == 9 { 0xff } else { 0 }; 32]
        };
        let proof_ok: ProofOk = |_| true;
        let node: Test = Node::open(&dir, false, work, proof_ok).unwrap();
        let before = |asked: &[(u8, u8)]| {
            lock(&ASKED).clear();
            let asked =
                asked.iter().map(|&(key, byte)| peer::Asked { key: [key; 32], bytes: vec![byte], difficulty: 2 });
            node.hashed_before(asked.collect());
            lock(&ASKED).clone()
        };
        assert_eq!(before(&[(2, 1), (1, 2), (2, 3), (1, 4)]), [(1, 2), (1, 4), (2, 1), (2, 3)]);
        assert_eq!(before(&[(1, 5), (1, 9), (1, 6), (2, 7)]), [(1, 5), (1, 9)]);
        let keys: Vec<(u8, u8)> = (0..=u8::try_from(peer::REKEYS).unwrap()).map(|key| (key, 8)).collect();
        assert!(before(&keys).is_empty(), "more keys than a batch may bring");
        drop(node);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Blocks after which a test chain's first rewards have matured into the pool, so payments can come out of it.
    const FUNDED: u64 = money::MATURITY + 3;

    /// The time of a test chain's block at `height`: a target after the one before once block 0 is old enough, closer
    /// together while the chain is young, so that the longest test chain, `peer::BATCH` and a few, ends before now.
    fn dated(height: u64) -> u64 {
        let step = now().saturating_sub(chain::GENESIS_TIME) / (peer::BATCH as u64 + 100);
        chain::GENESIS_TIME + height * step.clamp(1, chain::TARGET)
    }

    fn mine(blocks: u64) -> Vec<Block> {
        let mut state = State::default();
        let mined = (0..blocks).map(|_| {
            let height = state.height();
            if height == 0 {
                let b = state::genesis(); // every chain's first
                state.apply(&b, &[0; 32], now(), |_| true).unwrap();
                return b;
            }
            let header = Header {
                aux: vec![],
                version: state::VERSION,
                height,
                prev: state.tip(),
                time: dated(height),
                difficulty: state.difficulty(dated(height)),
                tree: state.tree_after(&[]).unwrap(),
                txs: [0; 64],
                nonce: 0,
            };
            let coinbase = coinbase::pay(height, &[(MINER.clone(), money::reward(height))], [1; 32]);
            let mut b = Block { header, coinbase, reports: vec![], wrongs: vec![], txs: vec![], merge: vec![] };
            b.header.txs = b.txs_root();
            state.apply(&b, &[0; 32], now(), |_| true).unwrap();
            b
        });
        mined.collect()
    }

    /// Has `from` connect to the node at `to`, and waits until `node` holds `height` blocks.
    fn joined(from: &Arc<Test>, to: SocketAddr, node: &Test, height: u64) {
        let from = from.clone();
        thread::spawn(move || from.connect(&to.to_string()));
        until(|| node.height() == height);
    }

    /// A SOCKS5 proxy as Tor's is, for links to this machine: where it listens, and the names it was asked for.
    fn proxy() -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
        use std::io::{Read, Write};
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let (at, asked) = (listener.local_addr().unwrap(), Arc::new(Mutex::new(vec![])));
        let names = asked.clone();
        thread::spawn(move || {
            for mut near in listener.incoming().flatten() {
                let (mut hello, mut ask) = ([0; 3], [0; 5]);
                near.read_exact(&mut hello).unwrap();
                near.write_all(&[5, 0]).unwrap();
                near.read_exact(&mut ask).unwrap();
                let mut name = vec![0; usize::from(ask[4]) + 2];
                near.read_exact(&mut name).unwrap();
                let port = u16::from_le_bytes([name.pop().unwrap(), name.pop().unwrap()]);
                let name = String::from_utf8(name).unwrap();
                lock(&names).push(name.clone());
                let far = TcpStream::connect((name.as_str(), port)).unwrap();
                near.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
                let (mut back, mut forth) = (far.try_clone().unwrap(), near.try_clone().unwrap());
                thread::spawn(move || std::io::copy(&mut back, &mut near));
                thread::spawn(move || std::io::copy(&mut forth, &mut { far }));
            }
        });
        (at, asked)
    }

    #[test]
    fn a_node_behind_tor_links_by_the_proxy_and_names_no_place() {
        let (blocks, (proxy, asked)) = (mine(3), proxy());
        let (a, a_at) = node("tor-a", &blocks);
        let dir = std::env::temp_dir().join(format!("coin-node-{}-tor-b", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (work, ok): (Work, ProofOk) = (|_, _| [0; 32], |_| true);
        let b: Arc<Test> = Arc::new(Node::open(&dir, false, work, ok).unwrap().through(Some(proxy.to_string())));
        let (listener, listening) = (TcpListener::bind("127.0.0.1:0").unwrap(), b.clone());
        thread::spawn(move || listening.listen(&listener));
        // The peer is named, not numbered: the proxy looks the name up, as Tor does an onion address.
        let (joining, to) = (b.clone(), format!("localhost:{}", a_at.port()));
        thread::spawn(move || joining.connect(&to));
        until(|| b.height() == 3);
        assert_eq!(*lock(&asked), ["localhost"], "the link went by the proxy");
        // It takes connections, but tells the peer no place, and remembers none for the peer.
        thread::sleep(Duration::from_millis(300));
        assert!(lock(&a.book).known.is_empty() && lock(&b.book).known.is_empty());
        // A proxy that is not there is an error, not a link made without it.
        let alone = Node::open(&dir.with_extension("alone"), false, work, ok).unwrap();
        let alone: Test = alone.through(Some("127.0.0.1:1".into()));
        assert_eq!(lock(&alone.peers).len(), 0);
        let _ = alone.connect(&a_at.to_string());
        assert_eq!(lock(&alone.peers).len(), 0);
    }

    #[track_caller]
    fn until(done: impl Fn() -> bool) {
        let start = Instant::now();
        while !done() {
            assert!(start.elapsed() < Duration::from_secs(30));
            thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn a_peer_that_joined_is_told_of_by_name_and_cannot_say_the_node_is_out_of_date() {
        let (a, at) = node("named", &mine(1));
        let mut stream = TcpStream::connect(at).unwrap();
        let (mut seal, _open) = link::connect(&mut stream, [7; 64]).unwrap();
        let me = keys::Identity::new([5; 32]);
        let signature = me.sign(seal.name(), [1; 32]);
        let am = |signature| Message::Am(Box::new(*me.key()), Box::new(signature), u32::MAX).encode();
        // A false signature is not believed.
        seal.send(&mut stream, &am([0; keys::T_SIGNATURE])).unwrap();
        thread::sleep(Duration::from_millis(300));
        assert_eq!(lock(&a.odd).1, []);
        seal.send(&mut stream, &am(signature)).unwrap();
        until(|| !lock(&a.odd).1.is_empty());
        let told = a.other_protocols();
        assert_eq!(told, [(format!("named {}", hex(&keys::node_name(me.key())[..4])), u32::MAX)], "not its place");
        assert!(!a.outdated(), "only a pinned peer says the node is out of date");
    }

    #[test]
    fn a_peer_on_the_internet_cannot_send_a_node_knocking_inside_private_networks() {
        let place = |text: &str| text.parse::<SocketAddr>().unwrap();
        let (outside, inside) = (place("5.180.151.214:18445"), place("192.168.1.20:18445"));
        assert!(kept(place("203.0.114.9:18445"), outside), "a place on the internet");
        for private in ["10.0.0.5:18445", "192.168.1.9:1", "172.16.4.4:18445", "100.64.0.1:18445", "169.254.1.1:9"] {
            assert!(!kept(place(private), outside), "{private} from a peer on the internet");
            assert!(kept(place(private), inside), "{private} from a peer on the same kind of network");
        }
        for odd in ["[fd00::1]:18445", "[fe80::1]:18445", "0.0.0.0:18445", "224.0.0.1:18445", "127.0.0.1:18445"] {
            assert!(!kept(place(odd), outside), "{odd} from a peer on the internet");
        }
        assert!(kept(place("127.0.0.1:18551"), place("127.0.0.1:18552")), "nodes on one machine, as in tests");
        assert!(!kept(place("203.0.114.9:0"), outside), "no port");
    }

    #[test]
    fn a_chain_and_then_a_new_block_reach_every_node() {
        let blocks = mine(6);
        let ((a, a_at), (b, b_at), (c, _), (d, _)) =
            (node("a", &blocks[..5]), node("b", &[]), node("c", &[]), node("d", &blocks));
        joined(&b, a_at, &b, 5);
        joined(&c, b_at, &c, 5);
        // The node with one block more connects to the first, which tells the second, which tells the third. The
        // third may hear it first from the fourth, whose place it learns, so each is waited for.
        joined(&d, a_at, &c, 6);
        until(|| a.height() == 6 && b.height() == 6);
        // Each has heard a last block and none is ahead of it: caught up, so a miner among them mines.
        until(|| [&a, &b, &c, &d].iter().all(|node| node.synced()));
    }

    #[test]
    fn a_node_whose_last_block_is_old_does_not_mine_below_a_peer_s() {
        // Part of the chain taken, the rest not yet: a peer that is not pinned has said a higher last block. The
        // node's last block is long past, so its next would come at the least difficulty and be thrown away.
        let (behind, _) = node("behind", &mine(6)[..3]);
        behind.heard.store(true, Relaxed);
        behind.claimed.store(5, Relaxed);
        assert!(!behind.synced(), "a peer is ahead and the last block is old");
        // Once it has what the peer said, or when no peer says more, it is caught up and mines.
        behind.claimed.store(2, Relaxed);
        assert!(behind.synced());
    }

    #[test]
    fn a_mined_block_reaches_a_peer() {
        let ((a, a_at), (b, _)) = (node("miner", &[]), node("hears", &[]));
        assert!(!a.synced(), "no peer yet");
        joined(&b, a_at, &b, 1);
        until(|| !lock(&a.peers).is_empty());
        // A chain started again: no node has a block to tell of, so with a peer and nothing said it is caught up.
        until(|| a.synced() && b.synced());
        assert!(a.mine(&Miner::Shielded(Box::new(MINER.clone())), 1, &a.work).unwrap());
        until(|| b.height() == 2);
    }

    #[test]
    fn a_miner_may_take_its_reward_in_the_open() {
        let (a, _) = node("open", &[]);
        let t_addr = keys::t_address(&keys::transparent(&[4; 32], 0));
        let miner = super::miner(&wallet::t_text(&t_addr)).unwrap();
        assert!(matches!(super::miner(&wallet::text(&MINER)), Some(Miner::Shielded(_))), "private by default");
        // Block 0 is the one in the code; each mined after it pays the reward in the open.
        for height in 1..3 {
            assert!(a.mine(&miner, 1, &a.work).unwrap());
            let tip = lock(&a.forks).state().tip();
            let block = lock(&a.forks).light(&tip).unwrap();
            assert!(block.coinbase.rewards.is_empty());
            let public: Vec<_> = block.coinbase.public.iter().map(|out| (out.value, out.t_addr)).collect();
            let paid = Some((money::reward(height), t_addr)).filter(|(value, _)| *value > 0);
            assert_eq!(public, paid.into_iter().collect::<Vec<_>>(), "block {height}");
        }
    }

    /// A payment that fits `node`'s chain, its proof a byte: the tests' nodes check none.
    fn payment(node: &Test) -> Tx {
        let outputs = coinbase::pay(0, &[(MINER.clone(), 1), (MINER.clone(), 2)], [1; 32]).rewards;
        Tx {
            version: tx::VERSION,
            anchor: lock(&node.forks).state().tree().root(),
            not_before: 0,
            reveal: [0; 32],
            pool: 0,
            moves: vec![],
            nullifiers: vec![[1; 64], [2; 64]],
            outputs: outputs.into_iter().map(|reward| reward.output).collect(),
            t_inputs: vec![],
            t_outputs: vec![],
            fee: tx::STEP,
            proof: vec![1],
            bond: None,
        }
    }

    /// `tx` posting the bond of `relay`, which `owner` is to own and signs.
    fn posting(mut tx: Tx, relay: &keys::Identity, owner: &keys::Spend) -> Tx {
        let returns = [0, 1].map(|index| {
            let (value, rho) = (money::BOND, tx::Bond::rho(&tx, index).unwrap());
            let note = note::Note { value, rho, memo: [0; note::MEMO], lock: None };
            let (output, inner, inner2) = note::seal(&note, &MINER, [index; 32]);
            tx::Minted { value, inner, inner2, output }
        });
        let claim = tx::Claim::new(relay, &keys::t_address(owner), chain::GENESIS_TIME + tx::Claim::LASTS / 2, [1; 32]);
        tx.bond = Some(tx::Bond::post(claim, owner, returns));
        // A posting's public bytes are paid for by the step.
        tx.fee = tx.fee.max(tx.floor());
        tx.own(owner, [2; 32]);
        tx
    }

    /// A relay whose chain registers it and three more by equal bonds, those three's identities, and two payments
    /// of one public coin, the only one there is.
    fn locking(name: &str) -> (Arc<Test>, SocketAddr, [keys::Identity; 3], [Tx; 2]) {
        let (a, at) = made(name, &[], |_| true, |node| node.relaying(Some("127.0.0.1:1".parse().unwrap())));
        let others = [11, 12, 13].map(|seed| keys::Identity::new([seed; 32]));
        let payer = keys::transparent(&[4; 32], 0);
        let owner = keys::t_address(&payer);
        let mut state = State::default();
        let mut add = |txs: Vec<Tx>| {
            let height = state.height();
            let b = if height == 0 {
                state::genesis()
            } else {
                let time = dated(height);
                let fees: u64 = txs.iter().map(|tx| tx.fee).sum();
                let header = Header {
                    aux: vec![],
                    version: state::VERSION,
                    height,
                    prev: state.tip(),
                    time,
                    difficulty: state.difficulty(time),
                    tree: state.tree_after(&txs).unwrap(),
                    txs: [0; 64],
                    nonce: 0,
                };
                let coinbase = coinbase::pay(height, &[(MINER.clone(), money::reward(height) + fees)], [1; 32]);
                let mut b = Block { header, coinbase, reports: vec![], wrongs: vec![], txs, merge: vec![] };
                b.header.txs = b.txs_root();
                b
            };
            state.apply(&b, &[0; 32], now(), |_| true).unwrap();
            lock(&a.forks).add(&b, |_, _| [0; 32], now(), |_| true).unwrap();
            (state.height(), state.tree().root())
        };
        let mut tip = (0, [0; 64]);
        for _ in 0..FUNDED {
            tip = add(vec![]);
        }
        let mut posts: Vec<Tx> = (10_u8..)
            .step_by(2)
            .zip(others.iter().chain([&a.identity]))
            .map(|(n, relay)| {
                let nullifiers = vec![[n; 64], [n + 1; 64]];
                posting(Tx { anchor: tip.1, nullifiers, ..payment(&a) }, relay, &payer)
            })
            .collect();
        // A second coin at the payer's address, which neither payment spends.
        let t_outputs =
            vec![tx::TOutput { value: money::COIN, t_addr: owner }, tx::TOutput { value: money::COIN, t_addr: owner }];
        posts.push(Tx { anchor: tip.1, nullifiers: vec![[90; 64], [91; 64]], t_outputs, ..payment(&a) });
        let coin = posts[4].id();
        add(posts);
        for _ in 0..locks::DEEP {
            add(vec![]);
        }
        assert_eq!(lock(&a.forks).state().bonded().len(), 4);
        for other in &others {
            lock(&a.known).push((keys::node_name(other.key()), Box::new(*other.key())));
        }
        let pays = |to: u8| {
            let input = tx::TInput {
                tx: coin,
                index: 0,
                key: *payer.ml_dsa.verification_key.as_ref(),
                other: keys::t_other(&payer),
                signature: [0; keys::T_SIGNATURE],
                locked: None,
                fallback: None,
                multi: None,
            };
            let to = keys::t_address(&keys::transparent(&[to; 32], 0));
            let t_outputs = vec![tx::TOutput { value: money::COIN - tx::STEP, t_addr: to }];
            let (nullifiers, outputs, proof) = (vec![], vec![], vec![]);
            let mut tx = Tx { nullifiers, outputs, proof, t_inputs: vec![input], t_outputs, ..payment(&a) };
            let id = tx.id();
            tx.t_inputs[0].signature = keys::t_sign(&payer, &id, [4; 32]);
            tx
        };
        let both = [pays(5), pays(6)];
        (a, at, others, both)
    }

    /// The word of the relay `by` at `height` on the payment `id` of `coins`.
    fn word(by: &keys::Identity, height: u64, id: [u8; 64], coins: Vec<Coin>) -> Lock {
        let signature = Box::new([0; keys::T_SIGNATURE]);
        let mut word = Lock { relay: keys::node_name(by.key()), height, payments: vec![(id, coins)], signature };
        word.signature = Box::new(by.lock(&word.signed(), [1; 32]));
        word
    }

    fn named(tx: &Tx) -> Payment {
        (tx.id(), tx.t_inputs.iter().map(|input| (input.tx, input.index)).collect())
    }

    #[test]
    fn the_payment_relays_lock_takes_the_place_of_its_rival_once_it_has_come() {
        let (a, _, relays, [first, rival]) = locking("locks");
        let peer: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let sent = |tx: &Tx| {
            let nonce = mempool::stamp(tx);
            a.take(Message::Tx(Box::new(Tx::decode(&tx.encode()).unwrap()), nonce), peer)
        };
        sent(&first).unwrap();
        let words = |tx: &Tx| lock(&a.locks).of(&named(tx)).len();
        assert_eq!(words(&first), 1, "this relay signs the first it sees, at once");
        assert_eq!(sent(&rival), Err(Clash));
        let (height, waits) = (a.height(), |tx: &Tx| lock(&a.pool).held(&tx.id()).is_some());
        let (id, coins) = named(&rival);
        a.signed_by(word(&relays[0], height, id, coins.clone()), None).unwrap();
        a.signed_by(word(&relays[0], height, first.id(), vec![([8; 64], 0)]), None).unwrap();
        a.signed_by(word(&relays[1], height, id, coins.clone()), None).unwrap();
        assert!(a.refuses(&[id]), "sent again it is not looked at");
        lock(&a.refused).clear();
        assert_eq!(sent(&rival), Err(Clash), "two relays of four lock nothing");
        let mut forged = word(&relays[2], height, id, coins.clone());
        forged.height += 1;
        assert!(a.signed_by(forged, Some(peer)).is_err(), "a height changed after signing");
        a.signed_by(word(&relays[2], height, id, coins.clone()), None).unwrap();
        assert_eq!((words(&rival), words(&first)), (3, 1), "a word that names other coins counts for nothing");
        assert!(waits(&first), "the words alone put nothing out");
        assert!(!a.refuses(&[id]), "the third word has it looked at again");
        let mut spoiled = Tx::decode(&rival.encode()).unwrap();
        spoiled.t_inputs[0].signature[9] ^= 1;
        assert!(sent(&spoiled).is_err() && waits(&first), "nor does a copy that breaks a rule");
        lock(&a.refused).clear();
        sent(&rival).unwrap();
        assert!(waits(&rival) && !waits(&first));
        assert_eq!(sent(&first), Err(Clash));
        assert_eq!(words(&rival), 3, "this relay gave its word to the other, and keeps it");
    }

    #[test]
    fn two_payments_of_one_coin_signed_by_two_relays_each_lock_nothing_and_a_block_settles_it() {
        let (a, _, relays, [first, rival]) = locking("tie");
        let blocks: Vec<Block> = (0..a.height())
            .filter_map(|at| {
                let forks = lock(&a.forks);
                forks.block(&forks.at(usize::try_from(at).unwrap())?)
            })
            .collect();
        let (b, _) = node("tie-rival", &blocks);
        assert_eq!(a.height(), b.height());
        let own = (keys::node_name(a.identity.key()), Box::new(*a.identity.key()));
        lock(&b.known).extend(lock(&a.known).iter().cloned().chain([own]));
        let peer: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let words = |node: &Test, tx: &Tx| lock(&node.locks).of(&named(tx)).len();
        let waits = |node: &Test, tx: &Tx| lock(&node.pool).held(&tx.id()).is_some();
        // One node has the one first, which it signs as a relay, and the other the rival.
        for (node, tx) in [(&a, &first), (&b, &rival)] {
            let copy = Tx::decode(&tx.encode()).unwrap();
            node.take(Message::Tx(Box::new(copy), mempool::stamp(tx)), peer).unwrap();
        }
        let word_a = Lock::clone(&lock(&a.locks).of(&named(&first))[0]);
        let said = |relay: usize, tx: &Tx| word(&relays[relay], a.height(), tx.id(), named(tx).1);
        for word in [word_a, said(0, &first), said(1, &rival), said(2, &rival)] {
            a.signed_by(word.clone(), None).unwrap();
            b.signed_by(word, None).unwrap();
        }
        for node in [&a, &b] {
            let bonded = lock(&node.forks).state().bonded();
            assert_eq!((words(node, &first), words(node, &rival)), (2, 2));
            assert!(lock(&node.locks).locked(&named(&first).1, &bonded).is_none());
        }
        assert!(waits(&a, &first) && !waits(&a, &rival) && waits(&b, &rival) && !waits(&b, &first));
        // The node that mines takes the one it has, and the other node the block, though two relays signed the rival.
        assert!(a.mine(&Miner::Shielded(Box::new(MINER.clone())), 1, &a.work).unwrap());
        let block = {
            let forks = lock(&a.forks);
            forks.block(&forks.state().tip()).unwrap()
        };
        assert!(block.txs.iter().map(Tx::id).eq([first.id()]));
        lock(&b.forks).add(&block, |_, _| [0; 32], now(), |_| true).unwrap();
        b.settled(lock(&b.forks).state());
        for node in [&a, &b] {
            assert_eq!((words(node, &first), words(node, &rival)), (0, 0));
            assert!(!waits(node, &first) && !waits(node, &rival));
        }
    }

    #[test]
    fn a_relay_signs_no_payment_on_its_first_leg_and_waits_where_the_leg_ends() {
        let (a, _, relays, [tx, _]) = locking("leg");
        let nonce = mempool::stamp(&tx);
        let words = || lock(&a.locks).of(&named(&tx)).len();
        a.admit(Tx::decode(&tx.encode()).unwrap(), nonce, false).unwrap();
        a.sign();
        assert_eq!(words(), 0, "on its first leg");
        a.opens(&tx.id());
        a.sign();
        assert_eq!(words(), 0, "told to all a moment ago");
        let start = Instant::now();
        until(|| {
            a.sign();
            words() == 1
        });
        assert!(start.elapsed() >= Duration::from_millis(1_400));
        // Another relay's word ends the wait.
        let (a, _, _, [tx, _]) = locking("leg-2");
        a.admit(Tx::decode(&tx.encode()).unwrap(), mempool::stamp(&tx), false).unwrap();
        a.opens(&tx.id());
        let (id, coins) = named(&tx);
        a.signed_by(word(&relays[0], a.height(), id, coins), None).unwrap();
        a.sign();
        assert_eq!(lock(&a.locks).of(&named(&tx)).len(), 2);
    }

    /// Links a peer of `protocol` to the node at `at`: the link, to be kept, and all the peer hears.
    fn hears(at: SocketAddr, protocol: u32, seed: u8) -> (TcpStream, Seal, Arc<Mutex<Vec<Message>>>) {
        let (mut stream, mut seal, mut open) = linked(at);
        let identity = keys::Identity::new([seed; 32]);
        let signature = Box::new(identity.sign(seal.name(), [1; 32]));
        seal.send(&mut stream, &Message::Am(Box::new(*identity.key()), signature, protocol).encode()).unwrap();
        let (heard, mut reading) = (Arc::new(Mutex::new(vec![])), stream.try_clone().unwrap());
        let keeps = heard.clone();
        thread::spawn(move || {
            while let Ok(bytes) = open.receive(&mut reading) {
                lock(&keeps).extend(Message::decode(&bytes));
            }
        });
        (stream, seal, heard)
    }

    #[test]
    fn a_word_tells_no_one_which_nodes_hold_a_payment_on_its_first_leg() {
        let says = |leg: bool| {
            let (a, at, relays, [tx, _]) = locking(if leg { "holds" } else { "holds-not" });
            let (id, coins) = named(&tx);
            if leg {
                a.admit(Tx::decode(&tx.encode()).unwrap(), mempool::stamp(&tx), false).unwrap();
                lock(&a.stem).push((id, u64::MAX));
            }
            let (asked, _seal, first) = hears(at, peer::PROTOCOL, 21);
            let (_stream, _other, second) = hears(at, peer::PROTOCOL, 22);
            until(|| lock(&a.reads).len() == 2);
            lock(&a.reads).iter_mut().for_each(|reader| reader.1 = false);
            // The first names coins the payment does not spend, the others lock it.
            let other = (tx.t_inputs[0].tx, 1);
            let from = Some(asked.local_addr().unwrap());
            a.signed_by(word(&relays[0], a.height(), id, vec![other]), from).unwrap();
            for relay in &relays {
                a.signed_by(word(relay, a.height(), id, coins.clone()), from).unwrap();
            }
            let count = |heard: &Arc<Mutex<Vec<Message>>>| {
                let heard = lock(heard);
                let words = heard.iter().filter(|message| matches!(message, Message::Lock(_))).count();
                (words, heard.iter().filter(|message| matches!(message, Message::GetTx(_))).count())
            };
            let all = || [count(&first), count(&second)];
            until(|| all() == [(0, 1), (4, 0)]);
            // Once it is told to all, the word with other coins is forgotten and no other is taken.
            if leg {
                a.opens(&id);
                assert!(lock(&a.locks).of(&(id, vec![other])).is_empty() && lock(&a.locks).of(&(id, coins)).len() == 3);
            }
        };
        says(false);
        says(true);
    }

    #[test]
    fn a_payment_in_the_open_ends_its_first_leg_where_its_packet_opens() {
        let (a, at, _, [tx, _]) = locking("opens");
        // Stamped before the links are made: a test's node waits less for a silent peer than a stamp can take.
        let (id, nonce) = (tx.id(), mempool::stamp(&tx));
        let (chosen, _seal, first) = hears(at, peer::PROTOCOL, 21);
        let (_stream, _other, second) = hears(at, peer::PROTOCOL, 22);
        until(|| lock(&a.peers).len() == 2);
        // The peer this node would hand it on to, in an epoch in which it hands on.
        lock(&a.book).dialed.push(chosen.local_addr().unwrap());
        let have = |heard: &Mutex<Vec<Message>>| lock(heard).iter().any(|message| matches!(message, Message::Have(_)));
        a.stemmed(Message::Stem(Box::new(tx), nonce), Some("10.0.0.9:1".parse().unwrap()), false).unwrap();
        until(|| have(&first) && have(&second));
        assert!(lock(&a.stem).is_empty() && lock(&a.pool).held(&id).is_some());
    }

    #[test]
    fn a_node_that_asks_for_a_payment_it_holds_on_its_first_leg_then_tells_of_it_as_any_other() {
        let says = |leg: bool| {
            let (a, at, _, [tx, _]) = locking(if leg { "goes-on" } else { "goes-on-not" });
            let (id, nonce) = (tx.id(), mempool::stamp(&tx));
            let copy = || Tx::decode(&tx.encode()).unwrap();
            if leg {
                a.admit(copy(), nonce, false).unwrap();
                lock(&a.stem).push((id, u64::MAX));
            }
            let (mut stream, mut seal, first) = hears(at, peer::PROTOCOL, 21);
            let (_stream, _other, second) = hears(at, peer::PROTOCOL, 22);
            until(|| lock(&a.peers).len() == 2);
            let heard = |by: &Mutex<Vec<Message>>, kind: fn(&Message) -> bool| lock(by).iter().any(kind);
            seal.send(&mut stream, &Message::Have(id).encode()).unwrap();
            until(|| heard(&first, |message| matches!(message, Message::GetTx(_))));
            seal.send(&mut stream, &Message::Tx(Box::new(copy()), nonce).encode()).unwrap();
            until(|| heard(&second, |message| matches!(message, Message::Have(_))));
            assert!(lock(&a.stem).is_empty() && !heard(&first, |message| matches!(message, Message::Have(_))));
            // As a relay it signs at once, and the payment is served to who asks.
            until(|| lock(&a.locks).of(&named(&tx)).len() == 1);
        };
        says(false);
        says(true);
    }

    /// A private payment's proof is checked with the chain let go, a waiting one's and a block's: here a proof
    /// holds only while the chain can be taken.
    #[test]
    fn proofs_are_checked_with_the_chain_let_go() {
        static NODE: std::sync::OnceLock<Arc<Test>> = std::sync::OnceLock::new();
        let proof_ok: ProofOk = |_| NODE.get().is_some_and(|node| node.forks.try_lock().is_ok());
        let (a, _) = checking("aside", &mine(FUNDED), proof_ok);
        assert!(NODE.set(Arc::clone(&a)).is_ok());
        let tx = payment(&a);
        a.admit(Tx::decode(&tx.encode()).unwrap(), mempool::stamp(&tx), false).unwrap();

        // A block with a payment the mempool does not hold.
        let mut tx = payment(&a);
        tx.nullifiers = vec![[3; 64], [4; 64]];
        let state = lock(&a.forks).state().clone();
        let height = state.height();
        let time = dated(height);
        let header = Header {
            aux: vec![],
            version: state::VERSION,
            height,
            prev: state.tip(),
            time,
            difficulty: state.difficulty(time),
            tree: state.tree_after(std::slice::from_ref(&tx)).unwrap(),
            txs: [0; 64],
            nonce: 0,
        };
        let coinbase = coinbase::pay(height, &[(MINER.clone(), money::reward(height) + tx.fee)], [1; 32]);
        let mut b = Block { header, coinbase, reports: vec![], wrongs: vec![], txs: vec![tx], merge: vec![] };
        b.header.txs = b.txs_root();
        let mut forks = a.chain_after(Block::decode(&b.encode()));
        assert_eq!(forks.add(&b, |_, _| [0; 32], now(), |asked| a.proven(asked)), Ok(true));
        // Checked under the lock, the same block's proof fails: at another node, with this one's chain held.
        let (c, _) = checking("aside-under", &mine(FUNDED), proof_ok);
        assert!(c.chain().add(&b, |_, _| [0; 32], now(), |asked| c.proven(asked)).is_err());
        drop(forks);
    }

    #[test]
    fn a_copy_of_a_payment_held_on_its_first_leg_is_checked_as_if_it_were_not_held() {
        static CHECKED: AtomicU64 = AtomicU64::new(0);
        let proof_ok: ProofOk = |proved| {
            CHECKED.fetch_add(1, Relaxed);
            matches!(proved, Proved::Tx(tx, _) if tx.proof == [1])
        };
        let holder = |name: &str| {
            let (a, at) = checking(name, &mine(2), proof_ok);
            let tx = payment(&a);
            a.admit(Tx::decode(&tx.encode()).unwrap(), mempool::stamp(&tx), false).unwrap();
            lock(&a.stem).push((tx.id(), u64::MAX));
            CHECKED.store(0, Relaxed);
            (a, at, tx)
        };
        let from: SocketAddr = "10.0.0.9:1".parse().unwrap();
        // The ID does not cover the proof: a copy with another is no reason to end the leg.
        let (a, _, mut tx) = holder("leg-spoiled");
        tx.proof = vec![2];
        let nonce = mempool::stamp(&tx);
        let id = tx.id();
        assert!(a.handed_over(from, Message::Tx(Box::new(tx), nonce), false).is_err());
        assert!(a.banned(from) && a.stemming() == [id] && lock(&a.pool).held(&id).is_some());
        let (a, at, tx) = holder("leg-whole");
        let nonce = mempool::stamp(&tx);
        let (_stream, _seal, heard) = hears(at, peer::PROTOCOL, 21);
        until(|| lock(&a.peers).len() == 1);
        a.handed_over(from, Message::Tx(Box::new(tx), nonce), false).unwrap();
        until(|| lock(&heard).iter().any(|message| matches!(message, Message::Have(_))));
        assert!(CHECKED.load(Relaxed) == 1 && a.stemming().is_empty());
    }

    #[test]
    fn a_relay_that_cannot_read_what_it_signed_signs_nothing_for_a_day_from_the_end_of_the_chain() {
        let (a, _, _, [tx, _]) = locking("unread");
        a.admit(Tx::decode(&tx.encode()).unwrap(), mempool::stamp(&tx), true).unwrap();
        let dir = std::env::temp_dir().join(format!("coin-node-{}-unread-file", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("locks"), [0; 7]).unwrap();
        *lock(&a.locks) = Locks::open(&dir);
        a.sign();
        assert!(lock(&a.locks).unread(), "its last block is an old one: the chain is still to come");
        assert!(a.mine(&Miner::Shielded(Box::new(MINER.clone())), 1, &a.work).unwrap());
        a.sign();
        a.sign();
        assert!(!lock(&a.locks).unread() && lock(&a.locks).all().is_empty());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_node_of_an_older_protocol_loses_its_link_and_one_of_this_is_sent_a_relay_s_word() {
        let (a, at, relays, [tx, rival]) = locking("versions");
        let (_old, _old_seal, old) = hears(at, peer::OLDEST - 1, 21);
        let (_new, _new_seal, new) = hears(at, peer::PROTOCOL, 22);
        until(|| lock(&a.peers).len() == 1 && lock(&a.reads).len() == 1);
        let (id, coins) = named(&tx);
        a.signed_by(word(&relays[0], a.height(), id, coins), None).unwrap();
        let locks = |heard: &Mutex<Vec<Message>>| {
            lock(heard).iter().filter(|message| matches!(message, Message::Lock(_) | Message::GetLocks)).count()
        };
        until(|| locks(&new) == 1);
        let nonce = mempool::stamp(&rival);
        a.submit(rival, nonce).unwrap();
        let have = |heard: &Mutex<Vec<Message>>| lock(heard).iter().any(|message| matches!(message, Message::Have(_)));
        until(|| have(&new));
        assert_eq!((have(&old), locks(&old), lock(&a.peers).len()), (false, 0, 1));
    }

    #[test]
    fn a_spoiled_copy_of_a_payment_does_not_have_the_payment_passed_over() {
        let good = |proved: Proved<'_>| matches!(proved, Proved::Tx(tx, _) if tx.proof == [1]);
        let (a, _) = made("spoiled", &[], good, |node| node);
        let from = SocketAddr::from(([127, 0, 0, 1], 9));
        let (tx, mut copy) = (payment(&a), payment(&a));
        copy.proof = vec![2];
        assert_eq!(copy.id(), tx.id(), "the ID leaves the proof out");
        let nonce = mempool::stamp(&copy);
        let sent = |tx: &Tx, nonce| a.take(Message::Tx(Box::new(Tx::decode(&tx.encode()).unwrap()), nonce), from);
        assert_eq!(sent(&copy, nonce), Err(Invalid(Reject::Proof)));
        assert!(sent(&copy, nonce).is_ok() && lock(&a.proofs).1 == 1, "sent again, it costs no second check");
        a.wait(tx.id(), from);
        assert_eq!(lock(&a.later).len(), 1, "the payment is asked for");
        assert_eq!(sent(&tx, mempool::stamp(&tx)), Ok(()));
        assert!(lock(&a.pool).held(&tx.id()).is_some(), "and taken");
    }

    #[test]
    fn a_posting_whose_owners_signature_alone_was_changed_does_not_have_the_posting_passed_over() {
        let (a, ..) = locking("posting");
        let from = SocketAddr::from(([127, 0, 0, 1], 9));
        let (relay, owner) = (keys::Identity::new([14; 32]), keys::transparent(&[6; 32], 0));
        let tx = posting(Tx { nullifiers: vec![[70; 64], [71; 64]], ..payment(&a) }, &relay, &owner);
        let mut copy = Tx::decode(&tx.encode()).unwrap();
        let Some(tx::Bond::Post { signature, .. }) = &mut copy.bond else { panic!("a posting") };
        signature[9] ^= 1;
        assert_eq!(copy.id(), tx.id(), "the ID leaves the owner's signature out");
        let nonce = mempool::stamp(&copy);
        let sent = |tx: &Tx, nonce| a.take(Message::Tx(Box::new(Tx::decode(&tx.encode()).unwrap()), nonce), from);
        assert_eq!(sent(&copy, nonce), Err(Invalid(Reject::Signature)));
        let checked = lock(&a.proofs).1;
        assert!(sent(&copy, nonce).is_ok() && lock(&a.proofs).1 == checked, "sent again, it costs no second check");
        assert_eq!(sent(&tx, mempool::stamp(&tx)), Ok(()));
        assert!(lock(&a.pool).held(&tx.id()).is_some(), "the posting itself is taken");
    }

    #[test]
    fn a_merge_is_set_against_the_proofs_checked_here() {
        let (a, _) = node("agreed", &[]);
        let tx = payment(&a);
        let pruned = Tx::decode(&tx.light()).unwrap();
        let paid = [(&pruned, 0)];
        assert!(a.agreed(&paid, true) && !a.agreed(&paid, false), "nothing checked here: the merge decides");
        lock(&a.false_proofs).push_back((tx.id(), tx.proof_hash()));
        assert!(!a.agreed(&paid, true), "a merge that passes a proof that failed here is not followed");
    }

    #[test]
    fn a_transaction_goes_to_one_peer_first_and_to_all_when_that_peer_says_nothing() {
        let dir = std::env::temp_dir().join(format!("coin-node-{}-stem", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (work, ok): (Work, ProofOk) = (|_, _| [0; 32], |_| true);
        let mut a: Test = Node::open(&dir, false, work, ok).unwrap();
        // A node whose part this epoch is to hand transactions on.
        while a.part().is_multiple_of(FLUFF) {
            a.seed += 1;
        }
        let a = Arc::new(a);
        for b in mine(2) {
            lock(&a.forks).add(&b, |_, _| [0; 32], now(), |_| true).unwrap();
        }
        let (listener, listening) = (TcpListener::bind("127.0.0.1:0").unwrap(), a.clone());
        let a_at = listener.local_addr().unwrap();
        thread::spawn(move || listening.listen(&listener));
        // Two peers that only listen: one the node joins, one that joins the node. Each notes what it hears, and
        // says nothing but `Quiet`, as a node does, so it is not dropped as silent however slow the test runs.
        let hears = |mut stream: TcpStream, mut seal: Seal, mut open: Open| {
            let heard = Arc::new(Mutex::new(vec![]));
            let notes = heard.clone();
            let mut out = stream.try_clone().unwrap();
            thread::spawn(move || {
                while seal.send(&mut out, &Message::Quiet.encode()).is_ok() {
                    thread::sleep(QUIET);
                }
            });
            thread::spawn(move || {
                while let Ok(bytes) = open.receive(&mut stream) {
                    lock(&notes).push(bytes);
                }
            });
            heard
        };
        let chosen = TcpListener::bind("127.0.0.1:0").unwrap();
        let (joining, to) = (a.clone(), chosen.local_addr().unwrap().to_string());
        thread::spawn(move || joining.connect(&to));
        let mut stream = chosen.accept().unwrap().0;
        let (seal, open) = link::accept(&mut stream, [3; 32]).unwrap();
        let chosen = hears(stream, seal, open);
        let mut stream = TcpStream::connect(a_at).unwrap();
        let (seal, open) = link::connect(&mut stream, [7; 64]).unwrap();
        let joined = hears(stream, seal, open);
        // As `until`, but a wait that runs out says which it was and what the node and its peers had then.
        let state = || {
            let count = |by: &Mutex<Vec<Vec<u8>>>| lock(by).iter().filter_map(|bytes| Message::decode(bytes)).count();
            let (peers, dialed, stemmed) = (lock(&a.peers).len(), lock(&a.book).dialed.len(), lock(&a.stem).len());
            format!(
                "peers {peers}, dialed {dialed}, stemmed {stemmed}, heard {} and {}",
                count(&chosen),
                count(&joined)
            )
        };
        let wait = |what: &str, done: &dyn Fn() -> bool| {
            let start = Instant::now();
            while !done() {
                assert!(start.elapsed() < Duration::from_secs(30), "waiting for {what}: {}", state());
                thread::sleep(Duration::from_millis(10));
            }
        };
        wait("both peers", &|| lock(&a.peers).len() == 2 && lock(&a.book).dialed.len() == 1);
        let tx = payment(&a);
        let (id, nonce) = (tx.id(), mempool::stamp(&tx));
        let got = |by: &Mutex<Vec<Vec<u8>>>, kind: fn(&Message) -> bool| {
            lock(by).iter().filter_map(|bytes| Message::decode(bytes)).any(|message| kind(&message))
        };
        let stem: fn(&Message) -> bool = |message| matches!(message, Message::Stem(..));
        let have: fn(&Message) -> bool = |message| matches!(message, Message::Have(_));
        a.submit(tx, nonce).unwrap();
        // The peer the node chose is handed it; the peer that joined is told nothing.
        wait("the stem", &|| got(&chosen, stem));
        assert!(!got(&joined, have) && !got(&joined, stem) && !got(&chosen, have));
        // The chosen peer tells no one, so the node tells all itself.
        wait("the fluff", &|| got(&joined, have) && got(&chosen, have));
        assert!(lock(&a.stem).is_empty() && lock(&a.pool).held(&id).is_some());
    }

    #[test]
    fn an_address_that_breaks_the_rules_is_banned_and_small_faults_fall_away() {
        let (a, _) = node("blame", &[]);
        let (bad, slow): (SocketAddr, SocketAddr) = ("10.0.0.1:1".parse().unwrap(), "10.0.0.2:1".parse().unwrap());
        a.blame(bad, BROKEN);
        assert!(!a.banned(bad));
        a.blame("10.0.0.1:2".parse().unwrap(), BROKEN);
        assert!(a.banned(bad), "two broken blocks, whatever the port");
        // Points below the ban fall by `FORGIVEN` a minute; a ban stays its day.
        a.blame(slow, BROKEN);
        lock(&a.blamed).iter_mut().for_each(|blamed| blamed.2 -= 5 * 60);
        a.blame(slow, BROKEN);
        assert!(!a.banned(slow) && a.banned(bad));
        a.blame(slow, FORGED);
        assert!(a.banned(slow));
        // A ban that ran out is forgotten: one more fault does not ban again.
        lock(&a.blamed).iter_mut().for_each(|blamed| blamed.2 -= BANNED);
        assert!(!a.banned(bad));
        a.blame(bad, BROKEN);
        assert!(!a.banned(bad));
    }

    #[test]
    fn a_full_node_makes_room_by_the_most_crowded_part_and_keeps_peers_that_bring_blocks() {
        let (a, _) = node("room", &[]);
        let at = |text: &str| -> SocketAddr { text.parse().unwrap() };
        let (crowded, useful, lone) = (at("10.1.0.1:1"), at("10.1.0.2:1"), at("10.2.0.1:1"));
        let peers = [lone, useful, crowded];
        a.brought(useful);
        assert!(a.make_room(at("10.9.0.1:1"), &peers, &[]), "an idle peer of the most crowded part goes");
        a.brought(crowded);
        assert!(!a.make_room(at("10.9.0.1:1"), &peers, &[]), "none there is idle");
        assert!(!a.make_room(at("10.1.0.9:1"), &[lone, at("10.1.0.3:1")], &[]), "never for its own part");
    }

    #[test]
    fn a_miner_does_not_mine_a_transaction_it_holds_on_its_first_leg() {
        let (a, _) = node("stem-mine", &mine(2));
        let tx = payment(&a);
        let nonce = mempool::stamp(&tx);
        a.submit(Tx::decode(&tx.encode()).unwrap(), nonce).unwrap();
        let mined = |a: &Test| {
            a.template(&Miner::Shielded(Box::new(MINER.clone())))
                .unwrap()
                .unwrap()
                .0
                .txs
                .iter()
                .any(|held| held.id() == tx.id())
        };
        assert!(mined(&a), "told to all, it is mined");
        lock(&a.stem).push((tx.id(), u64::MAX));
        assert!(!mined(&a), "on its first leg, a block of this node's would show where it came from");
    }

    #[test]
    fn each_chunk_of_an_answer_passes_once_and_in_order() {
        let mut next = 0;
        assert!(passes(&mut next, 0) && passes(&mut next, 1));
        assert!(!passes(&mut next, 1), "a number twice");
        assert!(!passes(&mut next, 3), "a number ahead");
        assert!(!passes(&mut next, 0), "a number behind");
        assert!(passes(&mut next, 2) && next == 3);
    }

    /// A wallet's link to the node at `at`, which reads a test chain: no release's checkpoint is on it.
    fn reader(at: SocketAddr) -> wallet::Node<TcpStream> {
        let mut wallet = wallet::Node::connect(TcpStream::connect(at).unwrap(), [7; 64]).unwrap();
        wallet.checkpoint = None;
        wallet
    }

    #[test]
    fn a_wallet_reads_bare_to_the_checkpoint_and_leaves_a_chain_that_misses_it() {
        let blocks = mine(5);
        let (_a, at) = node("bare", &blocks);
        let seen: [u8; 80] = chain::monero::Seen::default().encode().try_into().unwrap();
        // The height read to, and how many headers' work was looked at.
        let read = |(height, id, seen)| {
            let mut wallet = reader(at);
            wallet.checkpoint = Some((height, id, seen, [0; 64]));
            let mut ledger = wallet::Ledger::new(wallet::Viewer::new(&[9; 32], 1));
            let worked = AtomicU64::new(0);
            let work = |_: &[u8; 32], _: &[u8]| {
                worked.fetch_add(1, Relaxed);
                [0; 32]
            };
            wallet.follow(&mut ledger, now, work).map(|_| (ledger.end.height, worked.into_inner()))
        };
        assert_eq!(read((4, blocks[4].header.id(), seen)).unwrap(), (5, 0), "every block to the checkpoint, bare");
        assert_eq!(read((2, blocks[2].header.id(), seen)).unwrap(), (5, 2), "above it each block's work is looked at");
        assert!(read((4, [1; 64], seen)).is_err(), "a chain that does not reach the ID built in");
    }

    #[test]
    fn a_releases_checkpoint_is_made_over_every_headers_work() {
        let blocks = mine(wallet::UNDER + 6);
        let (_a, at) = node("checkpoint-made", &blocks);
        let seen: [u8; 80] = chain::monero::Seen::default().encode().try_into().unwrap();
        // The program that makes it carries a checkpoint of its own, at block 4.
        let link = || {
            let mut wallet = reader(at);
            wallet.checkpoint = Some((4, blocks[4].header.id(), seen, [0; 64]));
            Ok(wallet)
        };
        // A test chain's difficulty is 1, which every hash meets: what is counted is whose work was asked for.
        let (viewer, under) = (wallet::Viewer::new(&[9; 32], 1), chain::blob(&blocks[2].header));
        let (worked, asked) = (AtomicU64::new(0), AtomicU64::new(0));
        let work = |_: &[u8; 32], bytes: &[u8]| {
            worked.fetch_add(1, Relaxed);
            asked.fetch_add(u64::from(bytes == under), Relaxed);
            [0; 32]
        };
        let (there, state) = wallet::checkpoint(link, &viewer, now, work).unwrap();
        assert_eq!(there.end.id, blocks[5].header.id(), "the block 288 under the last");
        assert_eq!(*state, *there.chained().encode());
        assert_eq!(asked.into_inner(), 2, "a block under the program's checkpoint, in the whole reading and the next");
        assert!(worked.into_inner() >= 2 * blocks.len() as u64 - wallet::UNDER - 2);
    }

    #[test]
    fn a_reading_longer_than_a_block_may_be_ahead_takes_the_blocks_mined_meanwhile() {
        let (blocks, batch) = (mine(peer::BATCH as u64 + 2), peer::BATCH as u64);
        let (_a, at) = node("long", &blocks);
        // The clock when the reading starts is at the first answer's last block; its work takes till the chain's end.
        let (time, taken) = (|height: usize| blocks[height].header.time, AtomicU64::new(0));
        let early = time(peer::BATCH + 1) - chain::FUTURE_LIMIT - 1;
        let clock = || if taken.load(Relaxed) < batch - 1 { early } else { time(peer::BATCH + 1) };
        let work = |_: &[u8; 32], _: &[u8]| {
            taken.fetch_add(1, Relaxed);
            [0; 32]
        };
        let mut ledger = wallet::Ledger::new(wallet::Viewer::new(&[9; 32], 1));
        reader(at).follow(&mut ledger, clock, work).unwrap();
        assert_eq!(ledger.end.height, batch + 2);
    }

    #[test]
    fn a_reading_that_is_stopped_goes_on_from_the_part_it_saved() {
        use wallet::{Ledger, PART, Viewer};
        static STOP: AtomicBool = AtomicBool::new(false);
        static END: AtomicU64 = AtomicU64::new(0);
        let blocks = mine(2 * PART + 100);
        let (_a, at) = node("part", &blocks);
        let (saved, taken) = (Arc::new(Mutex::new(vec![])), AtomicU64::new(0));
        let work = |_: &[u8; 32], _: &[u8]| {
            // The wallet locks a little past the second part.
            STOP.store(taken.fetch_add(1, Relaxed) == 2 * PART + 50, Relaxed);
            [0; 32]
        };
        let mut wallet = reader(at);
        wallet.halt = Some(|| STOP.load(Relaxed));
        let keeps = Arc::clone(&saved);
        wallet.part = Some(Box::new(move |view: &[u8]| lock(&keeps).push(view.to_vec())));
        let mut ledger = Ledger::new(Viewer::new(&[9; 32], 1));
        assert_eq!(wallet.follow(&mut ledger, now, work).unwrap_err().kind(), ErrorKind::Interrupted);
        // What it saved last is the chain to the second part, and a reading from it takes the rest alone.
        STOP.store(false, Relaxed);
        let views = std::mem::take(&mut *lock(&saved));
        let mut ledger = Ledger::decode(Viewer::new(&[9; 32], 1), views.last().unwrap()).unwrap();
        assert_eq!((views.len(), ledger.end.height), (2, 2 * PART + 1));
        let before = taken.load(Relaxed);
        let mut onward = reader(at);
        onward.end = Some(&END);
        onward.follow(&mut ledger, now, work).unwrap();
        assert_eq!(ledger.end.height, blocks.len() as u64);
        assert_eq!(taken.load(Relaxed) - before, 99, "none of the blocks read before");
        assert_eq!(END.load(Relaxed), blocks.len() as u64, "the node's last block, told as the reading goes");
        // A reading of a chain with no more work than the store's view holds saves nothing over it.
        let (mut lesser, keeps) = (reader(at), Arc::clone(&saved));
        lesser.part = Some(Box::new(move |view: &[u8]| lock(&keeps).push(view.to_vec())));
        lesser.floor = ledger.end.total;
        lesser.follow(&mut Ledger::new(Viewer::new(&[9; 32], 1)), now, work).unwrap();
        assert!(lock(&saved).is_empty());
    }

    #[test]
    fn a_node_behind_the_wallets_view_is_waited_for_not_read_again_from_the_first_block() {
        use wallet::{Ledger, Viewer};
        let blocks = mine(5);
        let ((_a, a_at), (_b, b_at)) = (node("ahead", &blocks), node("follows", &blocks[..3]));
        let follow = |at, ledger: &mut Ledger| {
            let mut wallet = reader(at);
            wallet.follow(ledger, now, |_, _| [0; 32])
        };
        let mut ledger = Ledger::new(Viewer::new(&[9; 32], 1));
        follow(a_at, &mut ledger).unwrap();
        let end = (ledger.end.id, ledger.end.height);
        assert_eq!(follow(b_at, &mut ledger).unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
        assert_eq!((ledger.end.id, ledger.end.height), end, "nothing taken from it");
        follow(a_at, &mut ledger).unwrap();
        assert_eq!(ledger.end.height, 5, "a node that holds the view's last block reads on as before");
    }

    #[test]
    fn a_wallet_reads_the_chain_through_three_nodes() {
        use wallet::{Ledger, Viewer};
        let blocks = mine(5);
        let ((a, a_at), (b, b_at), (c, _)) =
            (node("circuit-a", &blocks), node("circuit-b", &blocks), node("circuit-c", &[]));
        joined(&b, a_at, &b, 5);
        joined(&c, b_at, &c, 5);
        until(|| lock(&a.routes).iter().any(|(.., on)| on.len() == 2) && lock(&b.routes).len() == 2);
        // The path's last answers from its own chain: the wallet reads all five blocks, and the first two nodes
        // keep a way back each while the answer may come.
        let mut wallet = reader(a_at);
        wallet.path = vec![a.hop(), b.hop(), c.hop()];
        let mut ledger = Ledger::new(Viewer::new(&[9; 32], 1));
        wallet.follow(&mut ledger, now, |_, _| [0; 32]).unwrap();
        assert_eq!((ledger.end.height, c.height()), (5, 5));
        assert!(!lock(&a.backs).is_empty() && !lock(&b.backs).is_empty() && lock(&c.backs).is_empty());
        // A chunk under a number no way back has is dropped, and the link stays.
        let mut stream = TcpStream::connect(a_at).unwrap();
        let (mut seal, mut open) = link::connect(&mut stream, [8; 64]).unwrap();
        seal.send(&mut stream, &Message::Back(1, 0, vec![0; route::CHUNK]).encode()).unwrap();
        seal.send(&mut stream, &Message::GetRoutes.encode()).unwrap();
        while !matches!(Message::decode(&open.receive(&mut stream).unwrap()), Some(Message::Paths(_))) {}
    }

    #[test]
    fn a_question_a_path_does_not_answer_is_asked_again_by_a_new_middle_never_the_stalled_one() {
        use wallet::{Ledger, Viewer};
        let blocks = mine(5);
        let ((a, a_at), (b, b_at), (c, c_at)) =
            (node("again-a", &blocks), node("again-b", &blocks), node("again-c", &blocks));
        joined(&b, a_at, &b, 5);
        joined(&c, b_at, &c, 5);
        joined(&c, a_at, &c, 5);
        let keys = [a.hop(), b.hop(), c.hop()];
        let way = |from: &route::Hop, on: &route::Hop| {
            lock(&a.routes).iter().any(|(_, hop, ways)| hop == from && ways.contains(on))
        };
        until(|| way(&keys[1], &keys[2]) && way(&keys[2], &keys[1]));
        // The first way goes on to a relay the first does not know, which drops the question without a word.
        let mut wallet = reader(a_at);
        let gone = ([3; 32], route::Keys::new([3; 64], [3; 32]).public());
        wallet.path = vec![keys[0], gone, keys[2]];
        let notice = |node: &Test, place: SocketAddr, bond: u8| Notice {
            key: Box::new(*node.identity.key()),
            bond: [bond; 64],
            place,
            route: node.hop().1,
            time: now(),
            signature: Box::new([0; peer::AM_SIGNATURE]),
        };
        wallet.others = vec![notice(&b, b_at, 1), notice(&c, c_at, 2)];
        wallet.arrives = Some(wallet::arrives);
        let (mut ledger, started) = (Ledger::new(Viewer::new(&[9; 32], 1)), Instant::now());
        wallet.follow(&mut ledger, now, |_, _| [0; 32]).unwrap();
        assert_eq!(ledger.end.height, 5, "read by the second way");
        assert!(started.elapsed() >= Duration::from_secs(3), "after the first was given its time");
        // The only path that shares no link with the first and gives no relay both ends: a new middle, the same last.
        assert_eq!(wallet.path, [keys[0], keys[1], keys[2]]);
    }

    #[test]
    fn a_wrapped_transaction_passes_two_nodes_that_cannot_read_it() {
        let blocks = mine(2);
        let ((a, a_at), (b, b_at), (c, _)) =
            (node("wraps-a", &blocks), node("wraps-b", &blocks), node("wraps-c", &blocks));
        // Stamped before the nodes meet: a stamp can take seconds, in which the last would find the first and
        // hand the transaction on to it.
        let tx = payment(&a);
        let nonce = mempool::stamp(&tx);
        joined(&b, a_at, &b, 2);
        joined(&c, b_at, &c, 2);
        // Each node says its key and its peers' keys, so the first knows the way on from the second. The last may join
        // the first too, and the ways are in no order.
        let keys = [a.hop(), b.hop(), c.hop()];
        until(|| lock(&a.routes).iter().any(|(_, hop, on)| *hop == keys[1] && on.contains(&keys[2])));
        // A wallet's part: it asks the node for the ways on, wraps for the three in turn, and sends.
        let mut stream = TcpStream::connect(a_at).unwrap();
        let (mut seal, mut open) = link::connect(&mut stream, [7; 64]).unwrap();
        seal.send(&mut stream, &Message::GetRoutes.encode()).unwrap();
        let ways = loop {
            if let Some(Message::Paths(ways)) = Message::decode(&open.receive(&mut stream).unwrap()) {
                break ways;
            }
        };
        assert_eq!(ways[0], [keys[0]]);
        let on = ways.iter().find(|way| way[0] == keys[1]).expect("the way on from the second");
        assert!(on[1..].contains(&keys[2]), "the second node's peers are named");
        let stem = Message::Stem(Box::new(Tx::decode(&tx.encode()).unwrap()), nonce).encode();
        seal.send(
            &mut stream,
            &Message::Packet(route::wrap(&keys, &[], &stem, route::Kind::Packet, || [5; 32]).unwrap().0).encode(),
        )
        .unwrap();
        // The last reads it and takes it; the two before it handed on what they could not read.
        until(|| lock(&c.pool).held(&tx.id()).is_some());
        // A packet wrapped for no one here is dropped, and the link stays.
        let stray = route::wrap(
            &[([4; 32], route::Keys::new([4; 64], [4; 32]).public())],
            &[],
            &stem,
            route::Kind::Packet,
            || [5; 32],
        )
        .unwrap()
        .0;
        seal.send(&mut stream, &Message::Packet(stray).encode()).unwrap();
        seal.send(&mut stream, &Message::GetRoutes.encode()).unwrap();
        while !matches!(Message::decode(&open.receive(&mut stream).unwrap()), Some(Message::Paths(_))) {}
        let peer = "10.0.0.1:1".parse().unwrap();
        // Proofs are checked up to a count a minute: half of it for peers that came, all of it for those the
        // node chose, and its own always.
        let (came, chosen, id) = (peer, "10.0.0.2:1".parse().unwrap(), [9; 64]);
        lock(&a.book).dialed.push(chosen);
        *lock(&a.proofs) = (now(), 0, 0);
        assert!((0..PROOFS / 2).all(|_| a.budgeted(&id, Some(came))) && !a.budgeted(&id, Some(came)));
        assert!((0..PROOFS / 2).all(|_| a.budgeted(&id, Some(chosen))) && !a.budgeted(&id, Some(chosen)));
        assert!(
            a.budgeted(&id, None) && c.budgeted(&tx.id(), Some(came)),
            "its own, and one held, are not counted out"
        );
        // A peer's packets are opened up to a count a minute, and no further, whatever its port.
        assert!((0..PACKETS).all(|_| a.counted(peer, 1)) && !a.counted(peer, 1));
        assert!(!a.counted(SocketAddr::new(peer.ip(), peer.port() + 1), 1), "a new link starts no new count");
        // A refused transaction from a packet costs `SPOILED`.
        let other: SocketAddr = "10.0.0.9:1".parse().unwrap();
        assert!((0..PACKETS / SPOILED).all(|_| a.counted(other, SPOILED)) && !a.counted(other, 1));
    }

    /// A notice for `node` as a relay, held by `by` as if the chain stood behind it: its keys and nothing else true.
    fn noticed(by: &Test, node: &Test, place: SocketAddr) {
        let key = Box::new(*node.identity.key());
        let (route, signature) = (node.hop().1, Box::new([0; peer::AM_SIGNATURE]));
        let notice = Notice { key, bond: [0; 64], place, route, time: now(), signature };
        lock(&by.notices).push(notice);
    }

    /// A client's end of a circuit, over its link to the first node.
    #[cfg(feature = "circuits")]
    struct Client {
        circuit: circuit::Circuit,
        number: u32,
        seal: Seal,
        open: Open,
        stream: TcpStream,
    }

    #[cfg(feature = "circuits")]
    impl Client {
        /// A client of the node at `at`, its circuits numbered from `number`.
        fn of(at: SocketAddr, number: u32) -> Self {
            let mut stream = TcpStream::connect(at).unwrap();
            let (seal, open) = link::connect(&mut stream, [7; 64]).unwrap();
            Client { circuit: circuit::Circuit::default(), number, seal, open, stream }
        }

        fn send(&mut self, command: circuit::Command, body: Box<[u8; circuit::BODY]>) {
            let cell = circuit::Cell { circuit: self.number, command, body };
            self.seal.send(&mut self.stream, &Message::Cell(Box::new(cell.encode())).encode()).unwrap();
        }

        fn cells(&mut self, count: usize) -> Vec<circuit::Cell> {
            let mut got = vec![];
            while got.len() < count {
                if let Some(Message::Cell(cell)) = Message::decode(&self.open.receive(&mut self.stream).unwrap()) {
                    got.push(circuit::Cell::decode(&cell[..]).unwrap());
                }
            }
            got
        }

        /// Builds a new circuit through `path`: the first by Create, each after by Extend inside the circuit.
        fn build(&mut self, path: &[&Test]) {
            use circuit::Command;
            use circuit::message::{Gather, Kind};
            (self.circuit, self.number) = (circuit::Circuit::default(), self.number + 1);
            let name = |node: &Test| keys::node_name(node.identity.key());
            let (pending, half) = circuit::create(&name(path[0]), &path[0].hop().1, || [11; 32]).unwrap();
            for part in circuit::parts(&half[..]) {
                self.send(Command::Create, part);
            }
            let reply: Vec<u8> =
                self.cells(2).iter().flat_map(|cell| cell.body.to_vec()).take(circuit::REPLY).collect();
            self.circuit.push(pending.finish(&reply.try_into().unwrap()).unwrap());
            for (at, next) in path[1..].iter().enumerate() {
                let (pending, bodies) = self.circuit.extend(&name(next), &next.hop().1, || [12; 32]).unwrap();
                for body in bodies {
                    self.send(Command::Relay, body);
                }
                let mut gather = Gather::default();
                let mut extended = None;
                for cell in self.cells(2) {
                    let mut body = cell.body;
                    assert_eq!(self.circuit.open(&mut body), Some(at), "the answer comes from the hop extended from");
                    extended = gather.take(&body).unwrap();
                }
                let extended = extended.unwrap();
                assert_eq!(extended.kind, Kind::Extended);
                self.circuit.push(pending.finish(&extended.data.try_into().unwrap()).unwrap());
            }
        }

        /// Sends the circuit's last hop a message of `kind`.
        fn last(&mut self, kind: circuit::message::Kind) {
            let message = circuit::message::Message { kind, stream: 1, data: b"x".to_vec() };
            let mut body = message.bodies().unwrap().remove(0);
            self.circuit.seal(self.circuit.len() - 1, &mut body);
            self.send(circuit::Command::Relay, body);
        }
    }

    /// Three nodes linked one after another, each knowing the next as a relay, and where the first listens.
    #[cfg(feature = "circuits")]
    fn three(name: &str) -> ([Arc<Test>; 3], SocketAddr) {
        three_to(name, vec![])
    }

    /// The same, the third opening streams to `exits`.
    #[cfg(feature = "circuits")]
    fn three_to(name: &str, exits: Vec<SocketAddr>) -> ([Arc<Test>; 3], SocketAddr) {
        let blocks = mine(2);
        let ((a, a_at), (b, b_at), (c, c_at)) = (
            made(&format!("{name}-a"), &blocks, |_| true, |node| node.relaying(Some("127.0.0.1:1".parse().unwrap()))),
            node(&format!("{name}-b"), &blocks),
            made(&format!("{name}-c"), &blocks, |_| true, |node| node.exits(exits)),
        );
        joined(&b, a_at, &b, 2);
        joined(&c, b_at, &c, 2);
        // Each relay knows the next by its notice, and the next by the name it showed on the link.
        noticed(&a, &b, b_at);
        noticed(&b, &c, c_at);
        until(|| lock(&a.who).len() == 1 && lock(&b.who).len() == 2);
        ([a, b, c], a_at)
    }

    #[test]
    fn a_relays_notice_goes_with_its_last_link_and_not_with_a_second_one() {
        let blocks = mine(2);
        let ((a, _), (b, b_at)) = (node("second-link-a", &blocks), node("second-link-b", &blocks));
        noticed(&a, &b, b_at);
        let name = keys::node_name(b.identity.key());
        let [first, second] = [1, 2].map(|port| SocketAddr::from(([127, 0, 0, 1], port)));
        lock(&a.who).extend([(first, name), (second, name)]);
        a.left(second);
        assert_eq!(lock(&a.notices).len(), 1, "the first link stands");
        assert!(lock(&a.gone).is_empty() && a.next(&name) == Some(first));
        a.left(first);
        assert!(lock(&a.notices).is_empty() && lock(&a.gone).len() == 1);
    }

    #[test]
    fn a_relay_keeps_its_key_for_packets_while_its_link_is_away() {
        let blocks = mine(2);
        let ((a, _), (b, b_at), (c, _)) = (node("key-a", &blocks), node("key-b", &blocks), node("key-c", &blocks));
        noticed(&a, &b, b_at);
        let link = SocketAddr::from(([127, 0, 0, 1], 1));
        a.showed(link, keys::node_name(b.identity.key()));
        let own = lock(&a.notices)[0].clone();
        let copy = Notice { key: Box::new(*c.identity.key()), ..own.clone() };
        assert!(a.copies(&copy) && !a.copies(&own), "while its link stands");
        a.left(link);
        assert!(lock(&a.notices).is_empty() && a.copies(&copy) && !a.copies(&own), "and while it is away");
        lock(&a.gone)[0].1.time = now() - 3 * NOTICE - 1;
        assert!(!a.copies(&copy), "not for longer than its notice would have stood");
    }

    #[test]
    fn a_relays_notice_comes_back_when_a_link_shows_its_name() {
        let blocks = mine(2);
        let ((a, _), (b, b_at)) = (node("back-a", &blocks), node("back-b", &blocks));
        noticed(&a, &b, b_at);
        let name = keys::node_name(b.identity.key());
        let [first, second, other] = [1, 2, 3].map(|port| SocketAddr::from(([127, 0, 0, 1], port)));
        a.showed(first, name);
        // The second link stands, but has not shown whose it is when the first ends.
        a.left(first);
        a.showed(other, [9; 32]);
        assert!(lock(&a.notices).is_empty(), "another node's link brings nothing back");
        a.showed(second, name);
        assert!(lock(&a.notices).len() == 1 && a.next(&name) == Some(second));
        // A relay started again has a later one, which is taken within the minute, once; no older one is.
        let mut notice = lock(&a.notices)[0].clone();
        assert!(!a.later(&name, &notice));
        (notice.time, notice.route) = (notice.time + 1, a.hop().1);
        assert!(a.later(&name, &notice));
        lock(&a.gone).clear();
        assert!(!a.later(&name, &notice));
        // A later one that came while its link was away stands.
        a.left(second);
        lock(&a.notices).push(notice.clone());
        a.showed(first, name);
        assert_eq!(*lock(&a.notices), [notice.clone()], "with its new key for packets");
        // One whose key for packets another relay names by then stays aside.
        a.left(first);
        noticed(&a, &a, b_at);
        lock(&a.notices)[0].route = notice.route;
        a.showed(second, name);
        assert_eq!(lock(&a.notices).len(), 1);
    }

    #[test]
    fn of_two_links_to_a_node_the_one_that_stays_is_taken() {
        let ((a, _), name, place) = (node("two-links", &mine(1)), [7; 32], SocketAddr::from(([127, 0, 0, 1], 9)));
        let [theirs, ours] = [1, 2].map(|port| SocketAddr::from(([127, 0, 0, 1], port)));
        for links in [[theirs, ours], [ours, theirs]] {
            *lock(&a.who) = links.map(|at| (at, name)).to_vec();
            let taken = |number: Option<u64>| {
                let mut book = lock(&a.book);
                book.dialed = vec![ours];
                book.linked = vec![(ours, ours, None)];
                book.linked.extend(number.map(|number| (theirs, place, Some(number))));
                drop(book);
                a.next(&name)
            };
            assert_eq!(taken(Some(0)), Some(theirs), "the other node refuses the link this one made");
            assert_eq!(taken(None), Some(links[0]), "no number said: the first stands, a later one may be refused");
            assert_eq!(taken(Some(u64::MAX)), Some(ours), "theirs is refused here");
        }
        *lock(&a.who) = vec![(theirs, name)];
        lock(&a.book).dialed.clear();
        assert_eq!(a.next(&name), Some(theirs), "one link is the one");
        lock(&a.book).linked.clear();
        lock(&a.who).push((ours, name));
        assert_eq!(a.next(&name), Some(theirs), "with no number said and neither made here, the first");
        assert_eq!(a.next(&[8; 32]), None);
    }

    #[test]
    fn a_pinned_peer_refused_a_place_after_it_showed_its_name_leaves_none() {
        let ((a, _), (_b, b_at), (c, _)) = (node("no-place-a", &[]), node("no-place-b", &[]), node("no-place-c", &[]));
        let dialing = a.clone();
        thread::spawn(move || dialing.connect(&b_at.to_string()));
        until(|| lock(&a.peers).len() == 1);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let place = format!("{}={}", listener.local_addr().unwrap(), hex(&keys::node_name(c.identity.key())));
        let refused = thread::scope(|scope| {
            let dial = scope.spawn(|| a.connect(&place));
            let (mut stream, _) = listener.accept().unwrap();
            let (mut seal, _) = link::accept(&mut stream, [1; 32]).unwrap();
            // The last places go while the handshake runs: what it was let in by no longer holds at its end.
            let link = lock(&a.peers)[0].1.clone();
            lock(&a.peers).extend((1..=31).map(|port| (SocketAddr::from(([127, 0, 0, 1], port)), link.clone())));
            say(&c.identity, &mut seal, &mut stream).unwrap();
            dial.join().unwrap()
        });
        assert_eq!(refused.kind(), ErrorKind::ConnectionRefused);
        assert_eq!(a.next(&keys::node_name(c.identity.key())), None);
    }

    #[test]
    fn a_relays_guards_last_a_restart_60_days_and_their_notices_being_away() {
        let dir = std::env::temp_dir().join(format!("coin-node-{}-guards", std::process::id()));
        _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let relays: Vec<[u8; 32]> = (1..=5).map(|i| [i; 32]).collect();
        let mut kept = guards(&dir);
        assert!(kept.is_empty(), "no file yet");
        assert!(guarded(&mut kept, &relays, &relays) && kept.len() == GUARDS);
        let first = kept.clone();
        // With no notice here, as after a start, none is dropped, and none drawn for one that is away.
        assert!(!guarded(&mut kept, &relays, &[]) && !guarded(&mut kept, &relays, &relays) && kept == first);
        // One with no bond left is drawn again, and one 60 days old; the others stay.
        let left: Vec<_> = relays.iter().copied().filter(|name| *name != first[0].0).collect();
        assert!(guarded(&mut kept, &left, &left) && kept.len() == GUARDS && kept[..2] == first[1..]);
        kept[0].1 = now() - GUARD;
        let second = kept[1];
        assert!(guarded(&mut kept, &left, &left) && kept.len() == GUARDS && kept[0] == second);
        // The file gives back what was kept, none from a broken line, and none drawn later than now.
        let line = |(name, drawn): &Guard| format!("{} {drawn}\n", hex(name));
        let text = format!("é\n{} x\n{}{} {}\n", hex(&[9; 32]), line(&first[0]), hex(&[8; 32]), u64::MAX);
        std::fs::write(dir.join("guards"), text).unwrap();
        let (work, ok): (Work, ProofOk) = (|_, _| [0; 32], |_| true);
        let node: Test = Node::open(&dir, false, work, ok).unwrap();
        let read = lock(&node.guards.1).clone();
        assert_eq!((read.len(), read[0], read[1].0), (2, first[0], [8; 32]));
        assert!(read[1].1 <= now());
        drop(node);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    #[cfg(feature = "circuits")]
    fn a_client_builds_a_circuit_through_three_nodes_and_each_passes_on_what_it_cannot_read() {
        let (nodes, at) = three("cells");
        let mut client = Client::of(at, 9);
        client.build(&[&nodes[0], &nodes[1], &nodes[2]]);
        assert!(nodes.iter().all(|node| lock(&node.circuits).len() == 1));
        // What a client may not say to the third ends the circuit at every node.
        client.last(circuit::message::Kind::Connected);
        assert_eq!(client.cells(1)[0].command, circuit::Command::Destroy);
        until(|| nodes.iter().all(|node| lock(&node.circuits).is_empty()));
    }

    #[test]
    #[cfg(feature = "circuits")]
    fn a_stream_through_three_nodes_reaches_a_listed_place_and_no_other() {
        use circuit::client::{Client, Event};
        // A place that sends back what it is sent.
        let echo = TcpListener::bind("127.0.0.1:0").unwrap();
        let place = echo.local_addr().unwrap();
        thread::spawn(move || {
            for mut stream in echo.incoming().flatten() {
                thread::spawn(move || std::io::copy(&mut stream.try_clone().unwrap(), &mut stream));
            }
        });
        let (nodes, at) = three_to("stream", vec![place]);
        let mut link = TcpStream::connect(at).unwrap();
        let (mut seal, mut open) = link::connect(&mut link, [7; 64]).unwrap();
        let mut post = |cells: Vec<circuit::Cell>, link: &mut TcpStream| {
            for cell in cells {
                seal.send(link, &Message::Cell(Box::new(cell.encode())).encode()).unwrap();
            }
        };
        let mut next = |link: &mut TcpStream| loop {
            if let Some(Message::Cell(cell)) = Message::decode(&open.receive(link).unwrap()) {
                return circuit::Cell::decode(&cell[..]).unwrap();
            }
        };
        let name = |node: &Test| keys::node_name(node.identity.key());
        let (mut client, cells) = Client::create(1, &name(&nodes[0]), &nodes[0].hop().1, || [11; 32]).unwrap();
        post(cells, &mut link);
        // Takes cells until an event comes, answering as the client must.
        let mut event = |client: &mut Client,
                         link: &mut TcpStream,
                         post: &mut dyn FnMut(Vec<circuit::Cell>, &mut TcpStream)| loop {
            let (out, events) = client.take(&next(link));
            post(out, link);
            if let Some(event) = events.into_iter().next() {
                return event;
            }
        };
        assert_eq!(event(&mut client, &mut link, &mut post), Event::Built);
        for node in &nodes[1..] {
            let cells = client.extend(&name(node), &node.hop().1, || [12; 32]).unwrap();
            post(cells, &mut link);
            assert_eq!(event(&mut client, &mut link, &mut post), Event::Built);
        }
        // A place the third does not list: the stream ends at once.
        let (refused, cells) = client.begin(b"127.0.0.1:9").unwrap();
        post(cells, &mut link);
        assert_eq!(event(&mut client, &mut link, &mut post), Event::End(refused));
        let (stream, cells) = client.begin(place.to_string().as_bytes()).unwrap();
        post(cells, &mut link);
        assert_eq!(event(&mut client, &mut link, &mut post), Event::Connected(stream));
        // More than both windows' worth each way: it goes only as the Sendmes come.
        let data: Vec<u8> = (0..1_000_000u32).map(|i| u8::try_from(i % 251).unwrap()).collect();
        let (mut sent, mut back) = (0, vec![]);
        while back.len() < data.len() {
            if sent < data.len() && client.room(stream) > 0 {
                let (cells, count) = client.send(stream, &data[sent..], || [6; 32]);
                post(cells, &mut link);
                sent += count;
                continue;
            }
            if let Event::Data(_, bytes) = event(&mut client, &mut link, &mut post) {
                back.extend(bytes);
                let sendmes = client.handed(stream, 1);
                post(sendmes, &mut link);
            }
        }
        assert!(back == data, "what came back is what was sent");
        let cells = client.end(stream);
        post(cells, &mut link);
        until(|| lock(&nodes[2].exits.writers).is_empty());
    }

    /// Measures circuits through three nodes in one process (`docs/network.md`, "Speed"): the time to build one, a
    /// cell's round trip, and the cells a second one client's circuit carries. `cargo test --release --features
    /// circuits -p node circuits_measured -- --ignored --nocapture`.
    #[test]
    #[cfg(feature = "circuits")]
    #[ignore = "a measurement, not a check"]
    fn circuits_measured() {
        let (nodes, at) = three("speed");
        let path: [&Test; 3] = [&nodes[0], &nodes[1], &nodes[2]];
        let mut client = Client::of(at, 100);
        let mut builds = vec![];
        let mut trips = vec![];
        for _ in 0..50 {
            let start = Instant::now();
            client.build(&path);
            builds.push(start.elapsed().as_secs_f64() * 1e3);
            // A body the third cannot take: the Destroy that comes back is one round trip through all three.
            let start = Instant::now();
            client.last(circuit::message::Kind::Connected);
            assert_eq!(client.cells(1)[0].command, circuit::Command::Destroy);
            trips.push(start.elapsed().as_secs_f64() * 1e3);
        }
        let median = |times: &mut Vec<f64>| {
            times.sort_by(f64::total_cmp);
            times[times.len() / 2]
        };
        println!(
            "build three hops: median {:.2} ms; round trip of a cell: median {:.3} ms",
            median(&mut builds),
            median(&mut trips)
        );
        // Cells through a whole circuit as fast as one client sends them: each counted at the third.
        client.build(&path);
        let (before, count) = (lock(&nodes[2].circuits).taken(), 50_000u32);
        let drop = circuit::message::Message { kind: circuit::message::Kind::Drop, stream: 0, data: vec![] };
        let start = Instant::now();
        for _ in 0..count {
            let mut body = drop.bodies().unwrap().remove(0);
            client.circuit.seal(2, &mut body);
            client.send(circuit::Command::Relay, body);
        }
        until(|| lock(&nodes[2].circuits).taken() >= before + u64::from(count));
        let seconds = start.elapsed().as_secs_f64();
        println!(
            "{count} cells through three nodes in {seconds:.2} s: {:.0} cells/s, {:.1} MB/s of bodies",
            f64::from(count) / seconds,
            f64::from(count) * f64::from(u32::try_from(circuit::BODY).unwrap()) / seconds / 1e6
        );
        // One link alone: Pad cells, which the first node counts and drops, so no layer is taken off.
        let before = lock(&nodes[0].circuits).taken();
        let start = Instant::now();
        for _ in 0..count {
            client.send(circuit::Command::Pad, Box::new([0; circuit::BODY]));
        }
        until(|| lock(&nodes[0].circuits).taken() >= before + u64::from(count));
        let seconds = start.elapsed().as_secs_f64();
        println!("{count} cells over one link in {seconds:.2} s: {:.0} cells/s", f64::from(count) / seconds);
    }

    /// Privacy test 4's traffic: clients fetch pages of drawn sizes at drawn gaps through three nodes, each from a
    /// place of its own, so `NLZ_TRACE`'s record can be matched to who it was.
    #[test]
    #[cfg(feature = "circuits")]
    #[ignore = "a measurement, not a check"]
    #[expect(clippy::too_many_lines, reason = "one measurement, read top to bottom")]
    fn flows_measured() {
        use circuit::client::{Client, Event};
        use std::io::{Read, Write};
        use std::sync::mpsc;
        let count: usize = std::env::var("T4_CLIENTS").map_or(20, |c| c.parse().expect("a count"));
        let padded = std::env::var_os("T4_PADDED").is_some();
        let servers: Vec<TcpListener> = (0..count).map(|_| TcpListener::bind("127.0.0.1:0").unwrap()).collect();
        let places: Vec<SocketAddr> = servers.iter().map(|s| s.local_addr().unwrap()).collect();
        for server in servers {
            thread::spawn(move || {
                for mut stream in server.incoming().flatten() {
                    thread::spawn(move || {
                        let mut size = [0; 4];
                        while stream.read_exact(&mut size).is_ok() {
                            if stream.write_all(&vec![7; u32::from_le_bytes(size) as usize]).is_err() {
                                break;
                            }
                        }
                    });
                }
            });
        }
        let (nodes, at) = three_to("flows", places.clone());
        let handles: Vec<_> = (0..count)
            .map(|i| {
                let (nodes, place) = (nodes.clone(), places[i]);
                thread::spawn(move || {
                    let mut seed = 0x9E37_79B9_7F4A_7C15u64.wrapping_mul(i as u64 + 1);
                    let mut draw = move || {
                        seed ^= seed << 13;
                        seed ^= seed >> 7;
                        seed ^= seed << 17;
                        seed
                    };
                    let wait = if i < count / 2 { 30 * i as u64 } else { 1_000 + draw() % 15_000 };
                    thread::sleep(Duration::from_millis(wait));
                    let mut link = TcpStream::connect(at).unwrap();
                    let local = link.local_addr().unwrap();
                    let (seal, mut open) = link::connect(&mut link, *random::<64>().unwrap()).unwrap();
                    let mut seal = seal;
                    seal.send(&mut link, &Message::Client.encode()).unwrap();
                    let fresh = || *random::<32>().unwrap();
                    let name = |node: &Test| keys::node_name(node.identity.key());
                    let (client, cells) = Client::create(1, &name(&nodes[0]), &nodes[0].hop().1, fresh).unwrap();
                    let client = Arc::new(Mutex::new(client));
                    let out = Arc::new(Mutex::new((seal, link.try_clone().unwrap())));
                    let post = move |cells: Vec<circuit::Cell>| {
                        let mut out = lock(&out);
                        let (seal, link) = &mut *out;
                        for cell in cells {
                            if seal.send(link, &Message::Cell(Box::new(cell.encode())).encode()).is_err() {
                                return;
                            }
                        }
                    };
                    post(cells);
                    let (events_in, events) = mpsc::channel();
                    {
                        let (client, post) = (client.clone(), post.clone());
                        thread::spawn(move || {
                            while let Ok(bytes) = open.receive(&mut link) {
                                let Some(Message::Cell(cell)) = Message::decode(&bytes) else { continue };
                                let Some(cell) = circuit::Cell::decode(&cell[..]) else { continue };
                                let mut held = lock(&client);
                                let (cells, events) = held.take(&cell);
                                post(cells);
                                drop(held);
                                for event in events {
                                    if events_in.send(event).is_err() {
                                        return;
                                    }
                                }
                            }
                        });
                    }
                    assert_eq!(events.recv().unwrap(), Event::Built);
                    for node in &nodes[1..] {
                        let mut held = lock(&client);
                        let cells = held.extend(&name(node), &node.hop().1, fresh).unwrap();
                        post(cells);
                        drop(held);
                        assert_eq!(events.recv().unwrap(), Event::Built);
                    }
                    if padded {
                        let mut held = lock(&client);
                        let cells = held.machine(Instant::now(), fresh());
                        post(cells);
                        drop(held);
                        let (client, post) = (client.clone(), post.clone());
                        thread::spawn(move || {
                            loop {
                                let Some(at) = lock(&client).padding() else { break };
                                thread::sleep(at.saturating_duration_since(Instant::now()));
                                let mut held = lock(&client);
                                let cells = held.pad(Instant::now());
                                post(cells);
                            }
                        });
                    }
                    let mut held = lock(&client);
                    let (stream, cells) = held.begin(place.to_string().as_bytes()).unwrap();
                    post(cells);
                    drop(held);
                    while events.recv().unwrap() != Event::Connected(stream) {}
                    for _ in 0..5 {
                        let step = f64::from(u32::try_from(draw() % 1000).unwrap()) / 1000.0;
                        #[expect(clippy::cast_possible_truncation, clippy::cast_sign_loss, reason = "20 kB to 1 MB")]
                        let size = (20_000.0 * 50f64.powf(step)) as u32;
                        let mut held = lock(&client);
                        let (cells, _) = held.send(stream, &size.to_le_bytes(), fresh);
                        post(cells);
                        drop(held);
                        let mut got = 0;
                        while got < size as usize {
                            match events.recv().unwrap() {
                                Event::Data(_, bytes) => {
                                    got += bytes.len();
                                    let mut held = lock(&client);
                                    let cells = held.handed(stream, 1);
                                    post(cells);
                                }
                                Event::End(_) | Event::Gone => panic!("the stream ended"),
                                _ => {}
                            }
                        }
                        thread::sleep(Duration::from_millis(1_000 + draw() % 4_000));
                    }
                    let mut held = lock(&client);
                    let cells = held.end(stream);
                    post(cells);
                    format!("MAP {i} {local} {place}")
                })
            })
            .collect();
        for handle in handles {
            println!("{}", handle.join().unwrap());
        }
        thread::sleep(Duration::from_secs(1));
    }

    /// Measures many circuits through the same three nodes (`docs/network.md`, "Speed"): the time to build 100 and then
    /// 900 more, 1,000 in all, as many as one link may hold, and the cells a second when one client's cells go round
    /// all of them. `cargo test --release --features circuits -p node many_circuits_measured -- --ignored --nocapture`.
    #[test]
    #[cfg(feature = "circuits")]
    #[ignore = "a measurement, not a check"]
    fn many_circuits_measured() {
        let (nodes, at) = three("many");
        let path: [&Test; 3] = [&nodes[0], &nodes[1], &nodes[2]];
        let mut client = Client::of(at, 100);
        let mut built = vec![];
        for count in [100, 900] {
            let start = Instant::now();
            for _ in 0..count {
                client.build(&path);
                built.push((client.number, std::mem::take(&mut client.circuit)));
            }
            let seconds = start.elapsed().as_secs_f64();
            assert!(nodes.iter().all(|node| lock(&node.circuits).len() == built.len()));
            let (before, cells) = (lock(&nodes[2].circuits).taken(), 50_000u32);
            let drop = circuit::message::Message { kind: circuit::message::Kind::Drop, stream: 0, data: vec![] };
            let start = Instant::now();
            for at in 0..usize::try_from(cells).unwrap() {
                let (number, circuit) = &mut built[at % count];
                let mut body = drop.bodies().unwrap().remove(0);
                circuit.seal(2, &mut body);
                client.number = *number;
                client.send(circuit::Command::Relay, body);
            }
            until(|| lock(&nodes[2].circuits).taken() >= before + u64::from(cells));
            let sent = start.elapsed().as_secs_f64();
            println!(
                "{count} circuits more, {} held: built in {seconds:.2} s ({:.2} ms each); {cells} cells round them \
                 in {sent:.2} s: {:.0} cells/s",
                built.len(),
                seconds * 1e3 / f64::from(u32::try_from(count).unwrap()),
                f64::from(cells) / sent
            );
        }
    }

    #[test]
    fn a_wrapped_transaction_comes_back_to_the_node_that_handed_it_on() {
        let blocks = mine(2);
        let ((a, a_at), (b, _)) = (node("back-a", &blocks), node("back-b", &blocks));
        let tx = payment(&a);
        let nonce = mempool::stamp(&tx);
        joined(&b, a_at, &b, 2);
        until(|| lock(&a.routes).len() == 1);
        // A wallet at the first of two nodes wraps for both: the second reads the transaction, and its one
        // peer is the node that handed the packet on, which mines and has not seen it.
        let mut stream = TcpStream::connect(a_at).unwrap();
        let (mut seal, _open) = link::connect(&mut stream, [7; 64]).unwrap();
        let stem = Message::Stem(Box::new(Tx::decode(&tx.encode()).unwrap()), nonce).encode();
        let keys = [a.hop(), b.hop()];
        seal.send(
            &mut stream,
            &Message::Packet(route::wrap(&keys, &[], &stem, route::Kind::Packet, || [5; 32]).unwrap().0).encode(),
        )
        .unwrap();
        until(|| lock(&a.pool).held(&tx.id()).is_some());
    }

    #[test]
    fn a_peer_s_routes_after_its_name_wait_for_the_name_behind_the_chain() {
        let (a, a_at) = node("named-a", &mine(2));
        let (mut stream, mut seal, _open) = linked(a_at);
        let identity = keys::Identity::new([9; 32]);
        let hop = (keys::node_name(identity.key()), [3; route::KEY]);
        // The chain's thread is held behind a question of the chain, so the name waits there; the paths sent after
        // it are read by that name, and wait for it.
        let held = a.chain();
        seal.send(&mut stream, &Message::GetHeaders(vec![]).encode()).unwrap();
        let signature = Box::new(identity.sign(seal.name(), [1; 32]));
        seal.send(&mut stream, &Message::Am(Box::new(*identity.key()), signature, peer::PROTOCOL).encode()).unwrap();
        seal.send(&mut stream, &Message::Routes(vec![hop]).encode()).unwrap();
        thread::sleep(Duration::from_millis(500));
        assert!(lock(&a.routes).is_empty(), "taken before the name");
        drop(held);
        until(|| lock(&a.routes).len() == 1);
    }

    #[test]
    fn a_peer_that_names_itself_again_holds_back_none_of_its_route_messages() {
        let (a, a_at) = node("renamed-a", &mine(2));
        let (mut stream, mut seal, _open) = linked(a_at);
        let identity = keys::Identity::new([9; 32]);
        let (name, signature) = (keys::node_name(identity.key()), identity.sign(seal.name(), [1; 32]));
        let am = Message::Am(Box::new(*identity.key()), Box::new(signature), peer::PROTOCOL).encode();
        seal.send(&mut stream, &am).unwrap();
        until(|| lock(&a.who).iter().any(|(_, who)| *who == name));
        let held = a.chain();
        seal.send(&mut stream, &Message::GetHeaders(vec![]).encode()).unwrap();
        for _ in 0..50 {
            seal.send(&mut stream, &am).unwrap();
        }
        seal.send(&mut stream, &Message::Routes(vec![(name, [3; route::KEY])]).encode()).unwrap();
        until(|| lock(&a.routes).len() == 1);
        drop(held);
    }

    #[test]
    fn a_packet_goes_on_while_its_link_waits_for_the_chain() {
        let blocks = mine(2);
        let ((a, a_at), (b, b_at), (c, _)) =
            (node("held-a", &blocks), node("held-b", &blocks), node("held-c", &blocks));
        let tx = payment(&a);
        let nonce = mempool::stamp(&tx);
        joined(&b, a_at, &b, 2);
        joined(&c, b_at, &c, 2);
        let keys = [a.hop(), b.hop(), c.hop()];
        until(|| lock(&a.routes).iter().any(|(_, hop, on)| *hop == keys[1] && on.contains(&keys[2])));
        let mut stream = TcpStream::connect(a_at).unwrap();
        let (mut seal, _open) = link::connect(&mut stream, [7; 64]).unwrap();
        let wallet = stream.local_addr().unwrap();
        until(|| a.link(wallet).is_some());
        // The first node's chain is held, as by a block being checked, and the link's handler is behind it with a
        // question of the chain: the packet that comes after on the same link goes on all the same.
        let held = a.chain();
        seal.send(&mut stream, &Message::GetHeaders(vec![]).encode()).unwrap();
        let stem = Message::Stem(Box::new(Tx::decode(&tx.encode()).unwrap()), nonce).encode();
        let packet = route::wrap(&keys, &[], &stem, route::Kind::Packet, || [5; 32]).unwrap().0;
        let sent = Instant::now();
        seal.send(&mut stream, &Message::Packet(packet).encode()).unwrap();
        until(|| lock(&c.pool).held(&tx.id()).is_some());
        assert!(sent.elapsed() < Duration::from_secs(15), "passed on in {:?}", sent.elapsed());
        drop(held);
    }

    #[test]
    fn a_peer_that_stops_reading_holds_up_no_one_and_its_link_ends() {
        let (a, a_at) = node("stuck", &[]);
        let joined = || {
            let mut stream = TcpStream::connect(a_at).unwrap();
            let link = link::connect(&mut stream, *random::<64>().unwrap()).unwrap();
            let at = stream.local_addr().unwrap();
            until(|| a.link(at).is_some());
            (stream, link, at)
        };
        let (stream, (mut seal, _open), stuck) = joined();
        // It says something now and then, so it is not dropped for silence, and reads nothing.
        let mut talking = stream.try_clone().unwrap();
        thread::spawn(move || {
            while seal.send(&mut talking, &Message::Quiet.encode()).is_ok() {
                thread::sleep(Duration::from_millis(500));
            }
        });
        let (mut other, (mut other_seal, mut other_open), other_at) = joined();
        let (began, mut slowest, big) = (Instant::now(), Duration::ZERO, vec![0; 65_536]);
        // The other peer speaks now and then too, so neither link ends for silence however slow the machine.
        let mut said = Instant::now();
        let mut put = |slowest: &mut Duration, seal: &mut Seal, stream: &mut TcpStream| {
            let put = Instant::now();
            a.send(|to| *to == stuck, &big);
            *slowest = (*slowest).max(put.elapsed());
            if said.elapsed() > SILENT / 5 {
                seal.send(stream, &Message::Quiet.encode()).unwrap();
                said = Instant::now();
            }
        };
        for _ in 0..200 {
            put(&mut slowest, &mut other_seal, &mut other);
        }
        // The other peer's question is answered while the stuck one's line is full.
        other_seal.send(&mut other, &Message::GetRoutes.encode()).unwrap();
        while !matches!(Message::decode(&other_open.receive(&mut other).unwrap()), Some(Message::Paths(_))) {}
        assert!(began.elapsed() < Duration::from_secs(15), "answered after {:?}", began.elapsed());
        while a.link(stuck).is_some() {
            assert!(began.elapsed() < 3 * WRITE, "the stuck link stands after {:?}", began.elapsed());
            put(&mut slowest, &mut other_seal, &mut other);
        }
        assert!(slowest < Duration::from_millis(100), "a handler waited {slowest:?}");
        other_seal.send(&mut other, &Message::Quiet.encode()).unwrap();
        assert!(a.link(other_at).is_some(), "the other link stays");
    }

    #[test]
    fn a_peer_that_reads_a_byte_now_and_then_has_its_link_ended() {
        let (a, a_at) = node("trickle", &[]);
        let mut stream = TcpStream::connect(a_at).unwrap();
        let (mut seal, _open) = link::connect(&mut stream, *random::<64>().unwrap()).unwrap();
        let at = stream.local_addr().unwrap();
        until(|| a.link(at).is_some());
        // It takes in a byte each tenth of a second, under every socket's timeout, and says something now and then.
        let (mut talking, mut reading) = (stream.try_clone().unwrap(), stream.try_clone().unwrap());
        thread::spawn(move || {
            while seal.send(&mut talking, &Message::Quiet.encode()).is_ok() {
                thread::sleep(Duration::from_millis(500));
            }
        });
        thread::spawn(move || {
            while io::Read::read(&mut reading, &mut [0]).is_ok_and(|read| read == 1) {
                thread::sleep(Duration::from_millis(100));
            }
        });
        let (began, big) = (Instant::now(), vec![0; 65_536]);
        while a.link(at).is_some() {
            assert!(began.elapsed() < 6 * WRITE, "the slow link stands after {:?}", began.elapsed());
            a.send(|to| *to == at, &big);
            thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn a_full_line_drops_whole_messages_and_takes_a_large_one_when_empty() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let at = listener.local_addr().unwrap();
        let far = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = link::accept(&mut stream, [8; 32]).unwrap();
            stream
        });
        let mut stream = TcpStream::connect(at).unwrap();
        let (seal, _open) = link::connect(&mut stream, [7; 64]).unwrap();
        let _far = far.join().unwrap();
        let line = Line::new(seal, stream);
        line.put(&vec![1; 2 * AHEAD]);
        line.put(&[1; 16]);
        assert_eq!(lock(&line.waiting).messages.len(), 1, "a message past the limit goes on an empty line, alone");
        lock(&line.waiting).messages.clear();
        lock(&line.waiting).bytes = 0;
        for _ in 0..AHEAD_MESSAGES + 10 {
            line.put(&[1; 16]);
        }
        let waiting = lock(&line.waiting);
        assert_eq!(waiting.messages.len(), AHEAD_MESSAGES);
        assert!(waiting.messages.iter().all(|message| message.len() == 16), "kept whole");
        drop(waiting);
        line.end();
        line.put(&[1; 16]);
        assert!(lock(&line.waiting).messages.is_empty(), "nothing is queued on an ended line");
    }

    #[test]
    fn a_transaction_reaches_a_peer_which_mines_it_with_its_fee() {
        let blocks = mine(FUNDED);
        let ((a, a_at), (b, _)) = (node("pays", &blocks), node("mines", &blocks));
        joined(&b, a_at, &b, FUNDED);
        until(|| !lock(&a.peers).is_empty());
        let tx = payment(&a);
        let nonce = mempool::stamp(&tx);
        assert_eq!(a.submit(Tx::decode(&tx.encode()).unwrap(), nonce.wrapping_add(1)), Err(Stamp));
        assert_eq!(a.submit(tx, nonce), Ok(()));
        let waiting = |node: &Test| lock(&node.pool).waiting();
        until(|| waiting(&b) == 1);
        // Handed it on its first leg, or told of it and asking once: as the node's part this epoch has it.
        assert!(lock(&a.asked).is_empty() && lock(&b.asked).len() <= 1);
        assert!(b.mine(&Miner::Shielded(Box::new(MINER.clone())), 1, &b.work).unwrap());
        until(|| a.height() == FUNDED + 1);
        let forks = lock(&a.forks);
        let block = forks.block(&forks.state().tip()).unwrap();
        assert_eq!((block.txs.len(), block.coinbase.rewards[0].value), (1, money::reward(FUNDED) + tx::STEP));
        assert_eq!((waiting(&a), waiting(&b)), (0, 0), "and it waits no more");
    }

    #[test]
    fn a_miner_merges_nothing_while_merging_is_off_and_mines_the_payments_with_their_proofs() {
        let blocks = mine(FUNDED);
        let ((a, a_at), (b, _)) = (node("merged", &blocks), node("merges", &blocks));
        joined(&b, a_at, &b, FUNDED);
        let pays = |with: u8| {
            let outputs = coinbase::pay(0, &[(MINER.clone(), 1), (MINER.clone(), 2)], [with; 32]).rewards;
            Tx {
                version: tx::VERSION,
                anchor: lock(&b.forks).state().tree().root(),
                not_before: 0,
                reveal: [0; 32],
                pool: 0,
                moves: vec![],
                nullifiers: vec![[with; 64], [with + 100; 64]],
                outputs: outputs.into_iter().map(|reward| reward.output).collect(),
                t_inputs: vec![],
                t_outputs: vec![],
                fee: tx::STEP,
                proof: vec![with],
                bond: None,
            }
        };
        for with in 1..=3 {
            let tx = pays(with);
            let nonce = mempool::stamp(&tx);
            b.submit(tx, nonce).unwrap();
        }
        until(|| lock(&b.stem).is_empty());
        let never = |_: &[Paid<'_>]| unreachable!("merging is off");
        assert_eq!((b.merge(never), b.merge_old(never).unwrap()), (0, None));
        assert!(b.mine(&Miner::Shielded(Box::new(MINER.clone())), 1, &b.work).unwrap());
        until(|| a.height() == FUNDED + 1);
        for node in [&a, &b] {
            let forks = lock(&node.forks);
            let block = forks.block(&forks.state().tip()).unwrap();
            let mut proofs: Vec<&[u8]> = block.txs.iter().map(|tx| &tx.proof[..]).collect();
            proofs.sort_unstable();
            assert_eq!((proofs, block.merge.len()), (vec![&[1][..], &[2], &[3]], 0), "each with its own proof");
        }
    }

    /// The whole way with the real proof: a wallet follows one node's chain, pays, the proof is checked by both
    /// nodes, the second mines it, and the wallet paid finds its note through the second node.
    #[test]
    fn a_wallet_pays_another_through_two_nodes() {
        use wallet::{Ledger, Payment, Viewer};
        let blocks = mine(money::MATURITY + 2);
        let ((a, a_at), (b, b_at)) =
            (checking("wallet-a", &blocks, proof::proves), checking("wallet-b", &blocks, proof::proves));
        joined(&b, a_at, &b, a.height());
        until(|| !lock(&a.peers).is_empty());
        let link = reader;
        let held = |ledger: &Ledger| ledger.notes.iter().map(|(coin, _)| coin.note.value).sum::<u64>();

        // A new link each time: proving is longer than a test's node waits for a silent peer.
        let mut ledger = Ledger::new(Viewer::new(&[9; 32], 1));
        link(a_at).follow(&mut ledger, now, |_, _| [0; 32]).unwrap();
        assert_eq!((ledger.end.height, held(&ledger)), (a.height(), money::reward(1)));
        let (coins, fee) = wallet::choose(&ledger.notes, 1, 7, 0, 1).unwrap();
        let pay = Payment {
            coins: &coins,
            public: &[],
            to: &[(keys::address(&[6; 32], 0), 7, [0; 512])],
            t_to: vec![],
            fee,
            swap: None,
            save: None,
            bond: None,
        };
        let (tx, witness) = wallet::spend(&[9; 32], pay, ledger.anchor(), ledger.end.height, [2; 32]).unwrap();
        let tx = wallet::prove(tx, 0, &witness);
        // Stamped before the link is made: a stamp can take longer than a test's node waits for a silent peer.
        let nonce = mempool::stamp(&tx);
        // No relay is registered here, so the payment goes to the node as it is, as `wallet --direct` sends it.
        let mut payer = link(a_at);
        payer.direct = true;
        payer.stamped(tx, nonce, [8; 32]).unwrap();
        until(|| lock(&b.pool).waiting() == 1 && lock(&b.stem).is_empty());
        assert!(b.mine(&Miner::Shielded(Box::new(MINER.clone())), 1, &b.work).unwrap());

        let (mut theirs, mut paid) = (link(b_at), Ledger::new(Viewer::new(&[6; 32], 1)));
        theirs.follow(&mut paid, now, |_, _| [0; 32]).unwrap();
        assert_eq!(held(&paid), 7);
        until(|| a.height() == b.height());
        link(a_at).follow(&mut ledger, now, |_, _| [0; 32]).unwrap();
        assert_eq!(held(&ledger), money::reward(1) + money::reward(2) - 7 - fee, "from where it had got to");
    }

    /// A real payment, for [`costly`].
    static REAL: std::sync::OnceLock<Tx> = std::sync::OnceLock::new();

    /// Says yes to any proof after doing the work of checking a real one.
    fn costly(_: Proved<'_>) -> bool {
        proof::proves(Proved::Tx(REAL.get().expect("a payment"), 0))
    }

    /// A full block's way between nodes, timed: `FULL` payments (98 unless set, a block's most), each with a proof of a
    /// real one's size that costs a real check. First as it should go: the payments relayed, then the block mined and
    /// taken by a node that holds them. Then the worst: a node that saw none of them takes the block.
    #[test]
    #[ignore = "minutes of work and gigabytes"]
    fn a_full_block_passes_between_nodes() {
        use wallet::{Ledger, Payment, Viewer};
        let count: u16 = std::env::var("FULL").map_or(98, |count| count.parse().expect("a count"));
        let blocks = mine(money::MATURITY + 2);
        let ((a, a_at), (b, b_at), (c, _)) = (
            checking("full-a", &blocks, costly),
            checking("full-b", &blocks, costly),
            checking("full-c", &blocks, costly),
        );
        joined(&b, a_at, &b, a.height());
        until(|| !lock(&a.peers).is_empty());
        let mut ledger = Ledger::new(Viewer::new(&[9; 32], 1));
        let link = reader(a_at);
        { link }.follow(&mut ledger, now, |_, _| [0; 32]).unwrap();
        let (coins, fee) = wallet::choose(&ledger.notes, 1, 7, 0, 1).unwrap();
        let to = [(keys::address(&[6; 32], 0), 7, [0; 512])];
        let pay =
            Payment { coins: &coins, public: &[], to: &to, t_to: vec![], fee, swap: None, save: None, bond: None };
        let (tx, witness) = wallet::spend(&[9; 32], pay, ledger.anchor(), ledger.end.height, [2; 32]).unwrap();
        let real = REAL.get_or_init(|| wallet::prove(tx, 0, &witness));

        // The payments: the real one's bytes, each with nullifiers and a proof of its own.
        let paid = |at: u16| {
            let mut tx = Tx::decode(&real.encode()).unwrap();
            for (which, nf) in (1u8..).zip(&mut tx.nullifiers) {
                nf[..2].copy_from_slice(&at.to_le_bytes());
                nf[2] = which;
            }
            let end = tx.proof.len() - 2;
            tx.proof[end..].copy_from_slice(&at.to_le_bytes());
            tx
        };
        let time = Instant::now();
        let stamped: Vec<(Tx, u64)> = thread::scope(|scope| {
            let made: Vec<_> = (0..16u16)
                .map(|part| {
                    scope.spawn(move || {
                        (part..count).step_by(16).map(|at| (paid(at), mempool::stamp(&paid(at)))).collect::<Vec<_>>()
                    })
                })
                .collect();
            made.into_iter().flat_map(|made| made.join().unwrap()).collect()
        });
        let bytes: usize = stamped.iter().map(|(tx, _)| tx.encode().len()).sum();
        eprintln!("FULL {count} payments, {bytes} bytes, stamped in {:?}", time.elapsed());

        let waiting = |node: &Test| lock(&node.pool).waiting();
        let wait = |what: &str, done: &dyn Fn() -> bool| {
            let time = Instant::now();
            while !done() {
                assert!(time.elapsed() < Duration::from_mins(20), "{what}");
                thread::sleep(Duration::from_millis(5));
            }
        };
        let time = Instant::now();
        for (tx, nonce) in stamped {
            a.submit(tx, nonce).unwrap();
        }
        eprintln!("FULL taken by the first node in {:?}", time.elapsed());
        wait("relayed", &|| waiting(&b) == usize::from(count));
        eprintln!("FULL all waiting at the second node {:?} after the first was given the first", time.elapsed());

        let (height, time) = (b.height(), Instant::now());
        assert!(b.mine(&Miner::Shielded(Box::new(MINER.clone())), 1, &b.work).unwrap());
        let mined = time.elapsed();
        wait("the block", &|| a.height() == height + 1);
        eprintln!(
            "FULL block made in {mined:?}; at a node that held its payments {:?} after it was made",
            time.elapsed().saturating_sub(mined)
        );

        let (from, time) = (c.clone(), Instant::now());
        thread::spawn(move || from.connect(&b_at.to_string()));
        wait("the block, unseen", &|| c.height() == height + 1);
        eprintln!("FULL block at a node that had seen none of its payments in {:?}", time.elapsed());
        let forks = lock(&c.forks);
        assert_eq!(forks.block(&forks.state().tip()).unwrap().txs.len(), usize::from(count));
    }

    #[test]
    fn peers_that_come_cannot_take_every_place_and_the_next_joined_is_far_from_the_rest() {
        let at = |a: u8, b: u8, c: u8| SocketAddr::from(([a, b, c, 1], 1));
        // Four nodes from one part of the network leave places for its wallets, up to as many again; a fifth node
        // is refused once it shows itself one (`Node::shown`).
        let peers = [at(9, 9, 1), at(9, 9, 2), at(9, 9, 4), at(9, 9, 5)];
        assert!(room(at(9, 9, 3), false, &peers, &[]), "a home whose nodes fill its part opens its wallets");
        let home = [&peers[..], &[at(9, 9, 6), at(9, 9, 7), at(9, 9, 8)]].concat();
        assert!(room(at(9, 9, 3), false, &home, &[]) && room(at(9, 8, 3), false, &home, &[]));
        let eight = [&home[..], &[at(9, 9, 3)]].concat();
        assert!(!room(at(9, 9, 9), false, &eight, &[]), "but not more than twice as many links in all");
        assert!(room(at(9, 8, 3), false, &eight, &[]), "one from elsewhere has a place");
        assert!(room(at(9, 9, 9), true, &eight, &[]), "a peer the node chose is not counted so");
        assert!(room(at(9, 9, 9), false, &eight, &eight[..1]), "nor is one it chose counted among those that came");
        assert!(room(at(127, 0, 0), false, &[at(127, 0, 1), at(127, 0, 2)], &[]));
        // Those that came fill all but the places kept for the node's own choices, which stay open to those.
        let came: Vec<SocketAddr> = (0..PEERS - WANT).map(|i| at(10, u8::try_from(i).unwrap(), 0)).collect();
        assert!(!room(at(11, 0, 0), false, &came, &[]) && room(at(11, 0, 0), true, &came, &[]));
        assert!(room(at(11, 0, 0), false, &came[1..], &[]));
        let all: Vec<SocketAddr> = (0..PEERS).map(|i| at(10, u8::try_from(i).unwrap(), 0)).collect();
        assert!(!room(at(11, 0, 0), true, &all, &all));
        // The next joined is drawn by lot from the places in a part no peer is in, or from all if there is none.
        let free = [at(9, 9, 7), at(5, 5, 5), at(6, 6, 6)];
        assert!((0..9).all(|lot| pick(&free, &peers, lot) != Some(free[0])));
        assert_eq!((pick(&free, &peers, 0), pick(&free, &peers, 1)), (Some(free[1]), Some(free[2])));
        assert_eq!((pick(&free[..1], &peers, 5), pick(&[], &peers, 5)), (Some(free[0]), None));
    }

    #[test]
    fn a_silent_peer_is_dropped_and_a_node_is_not_silent() {
        let ((a, a_at), (b, _)) = (node("silent-a", &[]), node("silent-b", &[]));
        joined(&b, a_at, &b, 1);
        let mut stream = TcpStream::connect(a_at).unwrap();
        let _link = link::connect(&mut stream, [7; 64]).unwrap();
        until(|| lock(&a.peers).len() == 2);
        thread::sleep(2 * SILENT);
        assert_eq!((lock(&a.peers).len(), lock(&b.peers).len()), (1, 1), "the node that says it is there stays");
    }

    #[test]
    fn a_padded_link_that_goes_quiet_is_dropped_before_one_that_is_not_padded() {
        let (a, a_at) = node("hushed", &[]);
        let joined = |randomness| {
            let mut stream = TcpStream::connect(a_at).unwrap();
            let link = link::connect(&mut stream, randomness).unwrap();
            let at = stream.local_addr().unwrap();
            until(|| a.link(at).is_some());
            (stream, link, at)
        };
        let (mut stream, (mut seal, _open), padded) = joined([7; 64]);
        say(&keys::Identity::new([7; 32]), &mut seal, &mut stream).unwrap();
        until(|| a.link(padded).is_some_and(|link| lock(&link.seal).padded()));
        // A node goes on to its questions: the shorter limit holds from what it says next.
        let (_other, _link, plain) = joined([8; 64]);
        seal.send(&mut stream, &Message::Quiet.encode()).unwrap();
        until(|| a.link(padded).is_none());
        assert!(a.link(plain).is_some(), "the one that is not padded may be quiet for longer");
        until(|| a.link(plain).is_none());
    }

    #[test]
    fn nodes_that_join_one_node_find_each_other_and_a_node_knows_itself() {
        let ((a, a_at), (b, _), (c, _)) = (node("find-a", &[]), node("find-b", &[]), node("find-c", &[]));
        joined(&b, a_at, &b, 1);
        joined(&c, a_at, &c, 1);
        until(|| [&a, &b, &c].iter().all(|node| lock(&node.peers).len() == 2));
        a.connect(&a_at.to_string());
        until(|| lock(&a.book).own == [a_at] && lock(&a.peers).len() == 2);
        let kept = std::fs::read_to_string(&lock(&b.book).file).unwrap();
        assert!(kept.lines().any(|line| line.parse() == Ok(a_at)), "what a node knows is on disk");
        assert!(!lock(&a.book).known.contains(&a_at));
    }

    #[test]
    fn a_place_is_linked_once_and_a_link_only_tried_refuses_no_peer() {
        let ((a, a_at), (b, b_at)) = (node("once-a", &[]), node("once-b", &[]));
        // The node with the larger number comes; the other is trying its place, which takes no connection
        // from there, as a home computer's does not.
        let (comes, takes, takes_at) = if a.id > b.id { (a, b, b_at) } else { (b, a, a_at) };
        comes.port.store(1, Relaxed);
        let tried = SocketAddr::new(takes_at.ip(), 1);
        lock(&takes.book).linked.push((tried, tried, None));
        let joining = comes.clone();
        thread::spawn(move || joining.connect(&takes_at.to_string()));
        until(|| lock(&takes.book).linked.len() == 2);
        assert_eq!(lock(&takes.peers).len(), 1, "the peer that came stays");
        // A second link to the same place is not made.
        assert_eq!(comes.connect(&takes_at.to_string()).kind(), ErrorKind::AlreadyExists);
        assert_eq!(lock(&comes.peers).len(), 1);
    }

    #[test]
    fn two_nodes_that_dial_each_other_at_once_keep_the_smaller_ones_link() {
        let proof_ok: ProofOk = |_| true;
        for smaller_first in [true, false] {
            let name = |end: &str| format!("single-{smaller_first}-{end}");
            let (small, small_at) = made(&name("small"), &[], proof_ok, |node| Node { id: 1, ..node });
            let (large, large_at) = made(&name("large"), &[], proof_ok, |node| Node { id: 2, ..node });
            until(|| [&small, &large].iter().all(|node| node.port.load(Relaxed) != 0));
            let (one, other) = ((small.clone(), small_at), (large.clone(), large_at));
            let ((first, first_at), (last, last_at)) = if smaller_first { (one, other) } else { (other, one) };
            let number = first.id;
            thread::spawn(move || first.connect(&last_at.to_string()));
            // The last hears the first's place before its own link, dialed meanwhile, has a place among its peers.
            until(|| lock(&last.book).linked.iter().any(|(.., id)| *id == Some(number)));
            let dialed = thread::spawn(move || {
                let (stream, at) = last.dial(&first_at.to_string()).unwrap();
                last.talk(stream, at, true)
            });
            let places = |node: &Test| lock(&node.peers).iter().map(|(at, ..)| *at).collect::<Vec<_>>();
            until(|| {
                let came = places(&large);
                let done = dialed.is_finished() || !smaller_first;
                done && places(&small) == [large_at] && came.len() == 1 && came[0] != small_at
            });
        }
    }

    #[test]
    fn a_link_dialed_beside_one_that_stands_and_refused_is_never_taken() {
        let dir = std::env::temp_dir().join(format!("coin-node-{}-stands-c", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (work, proof_ok): (Work, ProofOk) = (|_, _| [0; 32], |_| true);
        let mut c: Test = Node::open(&dir, false, work, proof_ok).unwrap();
        c.id = 1;
        let (b, b_at) = made("stands-b", &[], proof_ok, |b| Node { id: 2, ..b });
        // c joins before it listens, so it never says where: b does not know c is linked at its place.
        let c = Arc::new(c);
        let joining = c.clone();
        thread::spawn(move || joining.connect(&b_at.to_string()));
        until(|| lock(&c.book).dialed.len() == 1 && lock(&b.who).len() == 1);
        let (first, name) = lock(&b.who)[0];
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let (c_at, listening) = (listener.local_addr().unwrap(), c.clone());
        thread::spawn(move || listening.listen(&listener));
        b.learn(&[c_at], c_at);
        // b dials it every `DIAL`, and c, the smaller number, refuses each such link once b has said its place.
        let (mut beside, mut times, start) = (false, 0, Instant::now());
        while times < 3 || beside {
            let two = lock(&b.who).iter().filter(|(_, of)| *of == name).count() == 2;
            times += u32::from(two && !beside);
            beside = two;
            assert_eq!(b.next(&name), Some(first), "the link that stands, not the one refused");
            assert!(start.elapsed() < Duration::from_secs(60), "{times} links made beside it");
            thread::sleep(Duration::from_micros(200));
        }
    }

    #[test]
    fn two_nodes_behind_one_address_are_two_peers() {
        let mut nodes = [node("nat-a", &[]), node("nat-b", &[]), node("nat-c", &[])];
        nodes.sort_by_key(|(node, _)| node.id);
        let [(server, server_at), (first, _), (second, _)] = nodes;
        // Both name the same place, as two computers behind one router that listen on the same port do.
        for node in [&first, &second] {
            until(|| node.port.load(Relaxed) != 0);
            node.port.store(1, Relaxed);
        }
        for node in [&first, &second] {
            let joining = node.clone();
            thread::spawn(move || joining.connect(&server_at.to_string()));
            until(|| lock(&node.peers).len() == 1);
        }
        until(|| lock(&server.book).linked.iter().filter(|(.., who)| who.is_some()).count() == 2);
        assert_eq!(lock(&server.peers).len(), 2, "the larger numbers both stay linked");
    }

    #[test]
    fn a_node_named_with_its_place_must_be_that_node() {
        let ((a, _), (b, b_at), (c, _)) = (node("pin-a", &[]), node("pin-b", &[]), node("pin-c", &[]));
        assert_ne!(b.name(), c.name());
        // Another node's name: the link ends before anything is said by it.
        let wrong = a.connect(&format!("{b_at}={}", c.name()));
        assert!(wrong.kind() == ErrorKind::PermissionDenied && lock(&a.peers).is_empty());
        assert_eq!(a.connect(&format!("{b_at}=zz")).kind(), ErrorKind::InvalidInput, "not a name");
        let (joining, to) = (a.clone(), format!("{b_at}={}", b.name()));
        thread::spawn(move || joining.connect(&to));
        until(|| lock(&a.peers).len() == 1 && lock(&b.peers).len() == 1);
        // The name is the same when the node starts again: it comes from the seed in its directory.
        let dir = std::env::temp_dir().join(format!("coin-node-{}-pin-b", std::process::id()));
        let (work, proof_ok): (Work, ProofOk) = (|_, _| [0; 32], |_| true);
        let again: Test = Node::open(&dir, false, work, proof_ok).unwrap();
        assert_eq!(again.name(), b.name());
    }

    #[test]
    fn two_ends_that_meet_learn_who_the_other_is() {
        let (one, other) = (keys::Identity::new([1; 32]), keys::Identity::new([2; 32]));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let at = listener.local_addr().unwrap();
        let came = thread::spawn(move || met(&mut listener.accept().unwrap().0, &other, false).unwrap().2);
        let (seal, _open, name) = met(&mut TcpStream::connect(at).unwrap(), &one, true).unwrap();
        assert_eq!(name, hex(&keys::node_name(keys::Identity::new([2; 32]).key())));
        assert_eq!(came.join().unwrap(), hex(&keys::node_name(one.key())));
        // What an end says on one link shows nothing on another.
        let said = Message::Am(Box::new(*one.key()), Box::new(one.sign(&[7; 64], [0; 32])), 1).encode();
        assert!(shown(&said, &seal).is_none());
    }

    #[test]
    fn a_monero_block_that_commits_to_a_job_brings_its_block_into_the_chain() {
        let (node, _) = node("merged-alone", &mine(2));
        let to = wallet::text(&MINER);
        let (commitment, header) = node.job(&to).unwrap().unwrap();
        assert_eq!((header.height, header.prev), (2, node.forks.lock().unwrap().state().tip()));
        assert_eq!(node.job(&to).unwrap().unwrap().0, commitment, "the same job while the chain stays");
        assert!(node.job("no address").is_err());
        // A Monero block of one transaction, its coinbase, whose tag holds the commitment alone.
        let monero = |root: [u8; 32]| {
            let mut blob = [&[16, 0, 1][..], &[8; 32], &[0; 4]].concat();
            blob.extend([2, 60, 1, 0xff, 5, 1, 1, 2]);
            blob.extend([7; 32]);
            blob.extend([35, 3, 33, 0]);
            blob.extend(root);
            blob.extend([0, 0]); // no RingCT, no other transactions
            blob
        };
        assert!(!node.solved(&commitment, &monero([1; 32]), [6; 32], vec![]).unwrap(), "another commitment");
        assert!(node.solved(&commitment, &monero(commitment), [6; 32], vec![]).unwrap());
        let forks = node.forks.lock().unwrap();
        let tip = forks.full(&forks.state().tip()).unwrap();
        assert!(tip.height == 2 && !tip.aux.is_empty());
        drop(forks);
        assert!(!node.solved(&commitment, &monero(commitment), [6; 32], vec![]).unwrap(), "a job is taken once");
    }

    #[test]
    fn p2pool_is_answered_as_its_merge_mining_calls_ask() {
        use std::io::{Read, Write};
        let (node, _) = node("p2pool", &mine(1));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let at = listener.local_addr().unwrap();
        let served = Arc::clone(&node);
        let own = wallet::text(&MINER);
        thread::spawn(move || p2pool::serve(&*served, &listener, Some(&own)));
        let call = |body: String| {
            let mut stream = TcpStream::connect(at).unwrap();
            let head = format!("POST /json_rpc HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n", body.len());
            stream.write_all(format!("{head}{body}").as_bytes()).unwrap();
            let mut reply = String::new();
            stream.read_to_string(&mut reply).unwrap();
            reply.split_once("\r\n\r\n").unwrap().1.to_string()
        };
        let id = call(r#"{"jsonrpc":"2.0","id":"0","method":"merge_mining_get_chain_id"}"#.into());
        let chain = hex(&chain::monero::chain_id());
        assert_eq!(
            id,
            format!(
                r#"{{"jsonrpc":"2.0","id":"0","result":{{"chain_id":"{chain}","ticker":"NLZ","denomination":100000000}}}}"#
            )
        );
        let to = wallet::text(&MINER);
        let ask =
            format!(r#"{{"id":1,"method":"merge_mining_get_aux_block","params":{{"address":"{to}","aux_hash":""}}}}"#);
        let job = call(ask);
        let hash = hex(&node.job(&to).unwrap().unwrap().0);
        assert!(job.contains(&format!(r#""aux_hash":"{hash}""#)) && job.contains(r#""aux_height":1}"#), "{job}");
        let again = format!(
            r#"{{"id":2,"method":"merge_mining_get_aux_block","params":{{"address":"{to}","aux_hash":"{hash}"}}}}"#
        );
        assert_eq!(call(again), r#"{"jsonrpc":"2.0","id":2,"result":{}}"#, "nothing new");
        let submit = |blob: &str| {
            let params = format!(
                r#"{{"aux_blob":"{hash}","aux_hash":"{hash}","blob":"{blob}","merkle_proof":[],"path":0,"seed_hash":"{}"}}"#,
                hex(&[6; 32])
            );
            call(format!(r#"{{"id":3,"method":"merge_mining_submit_solution","params":{params}}}"#))
        };
        assert!(submit("zz").contains(r#""error":"no blob""#), "an error is a plain string");
        // An empty address, as P2Pool sends one that does not fit its buffer: the node's own. A transparent one as
        // given, and one that is no address refused.
        let aux = |to: &str| {
            let ask = format!(r#"{{"id":4,"method":"merge_mining_get_aux_block","params":{{"address":"{to}"}}}}"#);
            call(ask)
        };
        assert!(aux("").contains(&format!(r#""aux_hash":"{hash}""#)), "the job for the node's own address");
        let t_to = wallet::t_text(&keys::t_address(&keys::transparent(&[4; 32], 0)));
        let open = hex(&node.job(&t_to).unwrap().unwrap().0);
        assert!(open != hash && aux(&t_to).contains(&format!(r#""aux_hash":"{open}""#)), "a transparent address");
        assert!(aux("nothing").contains(r#""error":"no block for that address"#));
        let commitment: Vec<u8> = (0..32).map(|i| u8::from_str_radix(&hash[2 * i..2 * i + 2], 16).unwrap()).collect();
        let mut blob =
            [&[16, 0, 1][..], &[8; 32], &[0; 4], &[2, 60, 1, 0xff, 5, 1, 1, 2], &[7; 32], &[35, 3, 33, 0]].concat();
        blob.extend(commitment);
        blob.extend([0, 0]);
        assert!(submit(&hex(&blob)).contains(r#""result":{"status":"accepted"}"#));
        assert_eq!(node.height(), 2);
    }

    #[test]
    fn an_unlisted_node_that_dials_out_is_not_learned_and_passes_on_no_place() {
        let (listed, at) = node("lister", &mine(1));
        let (home, _) = node("home", &mine(1));
        home.unlisted.store(true, Relaxed);
        home.port.store(at.port() + 1, Relaxed); // it listens, and still says nothing of where
        // Nor of another unlisted machine it knows: each of one owner's machines knew the others' homes.
        lock(&home.book).known.push("127.0.0.9:18445".parse().unwrap());
        let dialer = Arc::clone(&home);
        thread::spawn(move || dialer.connect(&at.to_string()));
        until(|| !lock(&listed.peers).is_empty());
        thread::sleep(Duration::from_millis(500));
        assert!(lock(&listed.book).known.is_empty(), "no place learned");
    }

    #[test]
    fn a_relay_that_dials_itself_keeps_its_own_notice() {
        let (node, at) = node("itself", &mine(1));
        let (key, route) = (Box::new(*node.identity.key()), node.hop().1);
        let signature = Box::new([0; peer::AM_SIGNATURE]);
        lock(&node.notices).push(Notice { key, bond: [0; 64], place: at, route, time: now(), signature });
        // The link to itself shows its own name and is dropped; its notice stays.
        let _ = node.connect(&format!("{at}={}", hex(&keys::node_name(node.identity.key()))));
        until(|| lock(&node.peers).is_empty());
        thread::sleep(Duration::from_millis(300));
        assert_eq!(lock(&node.notices).len(), 1);
    }

    #[test]
    fn a_node_behind_the_chain_asks_for_the_relays_again_once_it_is_not() {
        let blocks = mine(3);
        let ((a, a_at), (b, b_at)) = (node("late-a", &blocks[..1]), node("late-b", &blocks));
        let (key, route) = (Box::new(*b.identity.key()), b.hop().1);
        let signature = Box::new([0; peer::AM_SIGNATURE]);
        let notice = Notice { key, bond: [9; 64], place: b_at, route, time: now(), signature };
        assert!(!a.noticed(notice.clone(), None) && a.unknown.load(Relaxed), "its bond is in a block not held yet");
        joined(&b, a_at, &a, 3);
        assert!(a.unknown.load(Relaxed), "its last block is an old one still");
        assert!(b.mine(&Miner::Shielded(Box::new(MINER.clone())), 1, &b.work).unwrap());
        until(|| a.height() == 4 && !a.unknown.load(Relaxed));
        assert!(!a.noticed(notice, None) && !a.unknown.load(Relaxed), "nothing anyone makes up has it ask again");
    }

    #[test]
    fn a_notice_naming_another_relays_key_for_packets_is_refused() {
        let (a, b) = (node("first", &[]).0, node("copier", &[]).0);
        let notice = |node: &Test, route| Notice {
            key: Box::new(*node.identity.key()),
            bond: [0; 64],
            place: "127.0.0.1:1".parse().unwrap(),
            route,
            time: now(),
            signature: Box::new([0; peer::AM_SIGNATURE]),
        };
        let held = [notice(&a, a.hop().1)];
        assert!(claimed(held.iter(), &notice(&b, a.hop().1)), "the other's key");
        assert!(!claimed(held.iter(), &notice(&a, a.hop().1)), "its own again");
        assert!(!claimed(held.iter(), &notice(&b, b.hop().1)), "a key of its own");
    }

    /// An encrypted link to the node at `at`, as a client or a node that came opens one.
    fn linked(at: SocketAddr) -> (TcpStream, Seal, Open) {
        let mut stream = TcpStream::connect(at).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let (seal, open) = link::connect(&mut stream, [7; 64]).unwrap();
        (stream, seal, open)
    }

    /// A relay, where it listens, and links that took every place it keeps for peers that came, if `crowded`.
    fn serving(name: &str, crowded: bool) -> (Arc<Test>, SocketAddr, Vec<(TcpStream, Seal, Open)>) {
        let place = "127.0.0.1:1".parse().unwrap();
        let (relay, at) = made(name, &[], |_| true, |node| node.relaying(Some(place)));
        let came: Vec<_> = (0..if crowded { PEERS - WANT } else { 0 }).map(|_| linked(at)).collect();
        until(|| lock(&relay.peers).len() == came.len());
        (relay, at, came)
    }

    #[test]
    fn a_client_has_a_place_when_the_peers_places_are_full_and_a_node_that_came_has_none() {
        let (relay, at, _came) = serving("clients-full", true);
        let (mut stream, mut seal, _open) = linked(at);
        seal.send(&mut stream, &Message::Client.encode()).unwrap();
        until(|| lock(&relay.clients).len() == 1);
        assert_eq!(lock(&relay.peers).len(), PEERS - WANT, "it took no peer's place");
        // One that says anything else first is let go at once.
        let (mut stream, mut seal, mut open) = linked(at);
        seal.send(&mut stream, &Message::Quiet.encode()).unwrap();
        let start = Instant::now();
        while open.receive(&mut stream).is_ok() {}
        assert!(start.elapsed() < Duration::from_secs(4), "the link ended before the read's wait");
        assert_eq!((lock(&relay.peers).len(), lock(&relay.clients).len()), (PEERS - WANT, 1));
    }

    #[test]
    fn a_peer_is_told_whether_its_own_address_takes_connections_at_a_port() {
        let (_node, at, _) = serving("reach", false);
        let mut wallet = reader(at);
        let listening = TcpListener::bind("127.0.0.1:0").unwrap();
        let place = listening.local_addr().unwrap();
        assert_eq!(wallet.reach(place.port()).unwrap(), (place, true));
        drop(listening);
        assert_eq!(wallet.reach(place.port()).unwrap(), (place, false), "nothing listens there now");
    }

    #[test]
    fn a_client_is_told_nothing_of_the_chain_and_leaves_the_peers_places() {
        let (relay, at, _) = serving("clients-told", false);
        let (mut stream, mut seal, mut open) = linked(at);
        seal.send(&mut stream, &Message::Client.encode()).unwrap();
        until(|| lock(&relay.clients).len() == 1 && lock(&relay.peers).is_empty());
        // What every peer is told now, a new block and a place, the client is not.
        relay.send(|_| true, &Message::Tip(mine(1)[0].header.clone()).encode());
        relay.send(|_| true, &Message::At(1, 2).encode());
        seal.send(&mut stream, &Message::GetRelays.encode()).unwrap();
        loop {
            match Message::decode(&open.receive(&mut stream).unwrap()) {
                Some(Message::Relays(_)) => break,
                Some(Message::Tip(_) | Message::At(..) | Message::Block(_)) => panic!("a client was told of the chain"),
                _ => {}
            }
        }
    }

    #[test]
    fn a_wallet_hands_its_payment_to_a_relay_as_a_client_and_it_reaches_the_last_of_three() {
        let blocks = mine(2);
        let place = "127.0.0.1:1".parse().unwrap();
        let (a, a_at) = made("handed-a", &blocks, |_| true, |node| node.relaying(Some(place)));
        let ((b, b_at), (c, _)) = (node("handed-b", &blocks), node("handed-c", &blocks));
        let tx = payment(&a);
        let nonce = mempool::stamp(&tx);
        joined(&b, a_at, &b, 2);
        joined(&c, b_at, &c, 2);
        until(|| lock(&b.routes).len() == 2);
        let stem = Message::Stem(Box::new(Tx::decode(&tx.encode()).unwrap()), nonce).encode();
        let packet =
            route::wrap(&[a.hop(), b.hop(), c.hop()], &[2, 1, 2], &stem, route::Kind::Packet, || [5; 32]).unwrap().0;
        // The wallet's own handoff: it says it is a client, hands the packet, and waits for the answer it asks.
        let sent = Instant::now();
        wallet::hand(a_at, None, packet, [7; 64]).unwrap();
        until(|| lock(&c.pool).held(&tx.id()).is_some());
        // Each held it as long as its layer asked, and the last told all: none is on its first leg.
        assert!(sent.elapsed() >= Duration::from_secs(5) && lock(&c.stem).is_empty());
    }

    #[test]
    fn a_client_past_its_packet_budget_is_not_heard_but_keeps_its_link() {
        let (relay, at, _) = serving("clients-budget", false);
        let (mut stream, mut seal, mut open) = linked(at);
        seal.send(&mut stream, &Message::Client.encode()).unwrap();
        for _ in 0..=PACKETS {
            seal.send(&mut stream, &Message::Packet(vec![9; route::SIZES[0]]).encode()).unwrap();
        }
        seal.send(&mut stream, &Message::GetBlock([0; 64]).encode()).unwrap();
        // What the relay says first comes before the answer.
        while !matches!(Message::decode(&open.receive(&mut stream).unwrap()), Some(Message::Missing(_))) {}
        assert_eq!(lock(&relay.clients).len(), 1, "the link still holds its place");
    }

    #[test]
    fn a_client_that_sends_a_transaction_is_dropped() {
        let (relay, at, _) = serving("clients-tx", false);
        let (mut stream, mut seal, _open) = linked(at);
        seal.send(&mut stream, &Message::Client.encode()).unwrap();
        until(|| lock(&relay.clients).len() == 1);
        seal.send(&mut stream, &Message::Tx(Box::new(payment(&relay)), 0).encode()).unwrap();
        until(|| lock(&relay.clients).is_empty());
        assert!(lock(&relay.pool).held(&payment(&relay).id()).is_none(), "nor is its transaction taken");
    }

    #[test]
    fn a_relay_no_bond_stands_for_says_nothing_and_its_notice_is_not_kept() {
        let (a, _) = node("unbonded", &mine(2));
        let place: SocketAddr = "127.0.0.1:1".parse().unwrap();
        assert!(a.bond().is_none() && !a.announce(place, None));
        let (key, route) = (Box::new(*a.identity.key()), a.hop().1);
        let mut notice =
            Notice { key, bond: [3; 64], place, route, time: now(), signature: Box::new([0; peer::AM_SIGNATURE]) };
        notice.signature = Box::new(a.identity.notice(&notice.signed(), [1; 32]));
        assert!(!a.noticed(notice, None) && a.relays().is_empty());
    }

    #[test]
    fn a_peer_that_talks_nonsense_is_dropped() {
        let (node, at) = node("nonsense", &[]);
        let mut stream = TcpStream::connect(at).unwrap();
        let (mut seal, mut open) = link::connect(&mut stream, [7; 64]).unwrap();
        assert_eq!(open.receive(&mut stream).unwrap()[0], 22, "it says who it is");
        assert_eq!(open.receive(&mut stream).unwrap()[0], 0, "it asks for headers");
        assert_eq!(open.receive(&mut stream).unwrap()[0], 17, "and says its key for paths");
        assert_eq!(open.receive(&mut stream).unwrap()[0], 24, "and asks for the relays it knows of");
        seal.send(&mut stream, &[9]).unwrap();
        assert!(open.receive(&mut stream).is_err());
        assert_eq!(node.height(), 1, "block 0 alone");
    }
}

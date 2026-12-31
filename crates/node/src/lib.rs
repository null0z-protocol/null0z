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

mod behind;
mod chained;
mod check;
mod clock;
mod finals;
mod line;
mod links;
mod locks;
mod made;
mod mining;
mod mix;
mod onion;
mod ours;
mod packets;
mod peers;
mod relays;
pub mod rpc;
#[cfg(feature = "privacy-tests")]
mod trace;
mod transactions;
mod votes;
mod words;

pub use crate::line::Dropped;
use crate::line::Line;
use crate::packets::{Way, WayBack};
use crate::peers::{pick, say, shown};
use crate::relays::{Guard, guards, noticed_at};
use coinbase::Miner;
use forks::Forks;
use link::{Open, Seal};
use locks::Locks;
use mempool::Mempool;
use peer::{Message, Notice};
pub use state::Machine;
use state::{Report, Wrong};
use std::collections::VecDeque;
use std::fs::File;
use std::io::{self, ErrorKind};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tx::{Proved, Tx};
use votes::Voting;
use zeroize::Zeroizing;

/// The most peers at once.
pub const PEERS: usize = 32;
/// A node with fewer peers than this joins nodes it has heard of. Provisional.
const WANT: usize = 8;
/// The most clients a relay takes at once: links that say `Message::Client` first, wallets' and relay checks', held
/// apart from the peers' so they take none of their places. Provisional.
pub const CLIENTS: usize = 192;
/// The longest message of a client: the longest packet that asks, with its tag and number (`Message::Ask`).
const ASKS: usize = route::SIZES[3] + 9;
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
/// The fewest seconds between two tellings of this node's ways. Never 0: two threads would tell them at
/// once, and the older list could come last and stay.
const WAYS_EVERY: u64 = if cfg!(test) { 1 } else { 10 };
/// How many packets one from which a transaction with a false proof or signature came counts as (`PACKETS`).
const SPOILED: u32 = 10;
/// Seconds a transaction refused after its proof was checked is not checked again.
const REFUSED: u64 = 600;
/// The most handshakes at once with peers that came.
const MEETING: usize = 64;
/// The most of them from one part of the network (`group`), so one address cannot hold them all and keep every
/// other peer out for the cost of its sockets.
const MEETING_EACH: usize = 8;
/// How often a node with fewer than `WANT` peers tries one more.
const DIAL: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 10 });
/// How long a peer may take over the key exchange, or to take what is sent to it.
const WAIT: Duration = Duration::from_secs(30);
/// How long a peer may say nothing before it is dropped. Provisional.
const SILENT: Duration = Duration::from_secs(if cfg!(test) { 15 } else { 1_200 });
/// The same of a peer on a padded link. It covers the link each second with odds of one in about ten (`COVER`), so one
/// that is there is this quiet by chance less than once in 30 years, and a link whose path is gone, which nothing
/// ends, holds the chain up for minutes and not for `SILENT`. Provisional.
const HUSHED: Duration = Duration::from_secs(if cfg!(test) { 9 } else { 180 });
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
// Two answers a relay hands back over one link at once both have room there, however slow the link.
const _: () = assert!(2 * route::CHUNKS as usize * route::CHUNK <= AHEAD);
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
/// The most packets that ask for no answer, payments' above all, a node opens for one peer in a minute; the rest are
/// dropped. Provisional: a packet costs its sender nothing a node on its way can see, so this is all that bounds the
/// work a peer can ask for.
const PACKETS: u32 = 60;
/// The most questions a node opens for one peer in a minute, counted apart: between two relays go the questions of every
/// wallet whose path holds both, and a few that read the whole chain would else leave payments no room. Provisional.
const QUESTIONS: u32 = 600;
/// The most megabytes of blocks a node reads from its disk in a minute for the questions of one peer's address, past
/// which it says it has none: ten full blocks, more than are made in that time. What it reads for one question counts
/// in whole megabytes, so small blocks count for nothing, however many a node that begins asks for. Provisional.
const READS: u32 = 600;
/// How long a node keeps the way back of a packet that asks for an answer, and the most it keeps for one peer, whose
/// oldest goes for a new one, and in all: an answer comes within seconds, and a peer cannot fill the node with ways.
/// Between two relays go the questions of every wallet whose path holds both, eight at once for one that reads on: of 32
/// such wallets none loses the way of an answer still to come. In all it is 64 peers' most, so that a few peers of one
/// person do not take every wallet's room. Provisional.
const BACK: u64 = 120;
const BACKS: usize = 256;
const WAYS_BACK: usize = 64 * BACKS;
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
/// Seconds a node whose last block is old waits for a longer chain that its peers say they have, while nothing of it
/// comes: as long as a peer may leave a question about its chain unanswered. Provisional.
const HOLDS: u64 = 600;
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
/// A relay's name and its lasting key.
type Known = ([u8; 32], Box<[u8; keys::T_KEY]>);
/// How often the votes on final blocks have their turn.
const VOTES: Duration = Duration::from_millis(200);

/// A node: its chain and the peers it is talking to. `W` is RandomX and `P` verifies a transaction's proof, both
/// as for [`Forks::add`].
pub struct Node<W, P> {
    /// This program's hold on its directory.
    _held: File,
    forks: Mutex<Forks>,
    /// Runs the programs of full contracts: the one `forks` has.
    machine: Arc<Machine>,
    /// Locked only after `forks`, or alone.
    pool: Mutex<Mempool>,
    /// Each peer's link behind a lock of its own, so that writing to one that does not read holds up no other.
    peers: Mutex<Vec<(SocketAddr, Link)>>,
    /// The clients' links, a relay's alone and at most `most_clients`: told nothing of the chain. Locked last.
    clients: Mutex<Vec<(SocketAddr, Link)>>,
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
    /// Held while one peer's headers are hashed beforehand (`hashed_before`). Locked before `worked` alone.
    hashing: Mutex<()>,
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
    /// The payments of its own blocks that the program failed on since it started, the newest last, at most as many as
    /// one block holds: they wait here, and its next blocks go without them ([`Node::failed_on`]). Locked last.
    faulty: Mutex<VecDeque<[u8; 64]>>,
    /// Transactions refused, and when: sent again, each would cost a check again. One the chain refuses goes by the
    /// hash of all its bytes (`whole`), any other by its ID. The last says whether the refusal stands whatever the
    /// tip: one that does not is forgotten with the next (`settled`). Locked alone.
    refused: Mutex<VecDeque<([u8; 64], u64, bool)>>,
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
    /// Each peer's such key, once it has said it, and the keys of the peers it says it can hand on to. Locked
    /// alone.
    routes: Mutex<Vec<Way>>,
    /// Each peer's packets in the minute that began at the time beside the count. Locked alone.
    packets: Mutex<Vec<(std::net::IpAddr, u64, u32)>>,
    /// The same of its questions (`QUESTIONS`). Locked alone.
    questions: Mutex<Vec<(std::net::IpAddr, u64, u32)>>,
    /// The same of the relays' blocks each was given of, in megabytes and questions: apart, so that packets others send
    /// by way of a relay cost it no block. Locked alone.
    given: Mutex<Vec<(std::net::IpAddr, u64, u32)>>,
    /// The same of the megabytes of blocks read for its questions (`READS`). Locked alone.
    reads_of: Mutex<Vec<(std::net::IpAddr, u64, u32)>>,
    /// Held while a wrapped question is answered, or a peer's for a block: a whole block may be read for it, and one is
    /// held at a time. Locked before the chain, and never while a link is written to.
    answering: Mutex<()>,
    /// When this node last told its peers its ways (`Message::Routes`), and whether it has more to tell since:
    /// at most once in `WAYS_EVERY`, however often a peer's key changes.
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
    /// and kept when its link ends, so one sender's share holds over many ports and links. Locked alone.
    named: Mutex<Vec<(std::net::IpAddr, usize)>>,
    /// Handshakes in progress with peers that came, each by the part of the network it came from: each holds a
    /// thread and a key exchange. Locked alone.
    meeting: Mutex<Vec<u64>>,
    /// The proofs checked for relay in the minute that began at the first number: all, and those for peers that
    /// came to this node. Locked alone.
    proofs: Mutex<(u64, u32, u32)>,
    /// Who it is to its peers, from the seed in the file `identity` of its directory, made the first time.
    identity: keys::Identity,
    /// The names of the nodes it expects at the places it was told to connect to with one. Locked alone.
    pins: Mutex<Vec<(SocketAddr, [u8; 32])>>,
    /// Where it takes connections from anywhere, if it is a relay.
    relay: Option<SocketAddr>,
    /// The latest notice of each registered relay. Locked alone.
    notices: Mutex<Vec<Notice>>,
    /// The relays' words on waiting public payments (`locks.rs`). Locked after `forks` and `pool`, or alone.
    locks: Mutex<Locks>,
    /// This node's part in the relays' votes on final blocks (`votes`, `finals`). Locked after `forks`, or alone.
    votes: Mutex<Voting>,
    /// The peers that speak of votes (`peer::VOTES`), each with whether it was sent what a peer that arrives is.
    /// Locked alone.
    voting: Mutex<Vec<(SocketAddr, bool)>>,
    /// The relays' blocks of the decision that runs, once relays make them (`made`). Locked after `votes`, or after
    /// `forks` or alone.
    making: Mutex<made::Making>,
    /// What the other relays' proposals show of this computer's clock (`clock`). Locked after `votes`, or alone.
    clocks: Mutex<clock::Clock>,
    /// This relay's own links for the draw. Locked alone, or after `forks`.
    links: links::Chains,
    /// Whom it votes with as a relay, if not with every other (`ours`). Locked after `forks` and `votes`, or alone.
    ours: Mutex<Option<ours::Ours>>,
    /// Of peers whose final blocks are on another chain than this node's: how far back they were followed. By
    /// machine (`peers::host`), and for an hour whether it is still linked. Locked alone.
    parted: Mutex<Vec<(std::net::IpAddr, finals::Walk)>>,
    /// The last block the relays voted final that this node could not mark so: said in its log once. Locked alone.
    unmarked: Mutex<Option<hash::Digest>>,
    /// When this node had no peer. Locked last.
    away: Mutex<behind::Away>,
    /// Whether it said in its log that its chain goes past the release's block without it (`Forks::astray`).
    strayed: AtomicBool,
    /// Whether it said there that no peer leads its chain to that block (`Node::lacks`).
    lacked: AtomicBool,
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
    /// Relays' wrongs seen here (`coinbase::wrong`) that may go in the next block. Locked alone.
    wrongs: Mutex<Vec<Wrong>>,
    /// The last block with payments this node was to mine once relays make the blocks, and whether it could be mined so
    /// ([`Node::holds`]). Locked alone.
    tried: Mutex<Option<(made::Tried, bool)>>,
    /// The file that keeps the time of this relay's last notice, and that time: a notice is signed only for a later
    /// one, so a clock set back or a restart within the second never makes two (a wrong, `coinbase::wrong`).
    /// Locked alone.
    signed: (PathBuf, Mutex<u64>),
    /// This relay's last report: its stretch, the relays it checked and how many answered. Locked alone.
    made: Mutex<(u64, usize, usize)>,
    /// How the tries of its last check ended, in words, until they are asked for ([`Node::ended`]). Locked alone.
    ended: Mutex<Option<String>>,
    /// What its links dropped since it was last asked ([`Node::dropped`]). Locked alone.
    dropped: Arc<Mutex<Dropped>>,
    /// Who each peer showed it is. Locked alone, or before `notices` and `gone`.
    who: Mutex<Vec<(SocketAddr, [u8; 32])>>,
    /// The relays whose last link here ended, each with the notice held for it: until it links here again, it is
    /// taken only from a later notice, so a relay that is down is not offered to wallets. Kept until that later
    /// one comes. Locked last.
    gone: Mutex<VecDeque<([u8; 32], Notice)>>,
    /// Whether the log says that old headers of the chain cannot be read ([`Node::unreadable`]).
    unread: AtomicBool,
    /// Whether a notice named a bond this chain does not hold, as every relay's may while the chain is still
    /// behind: the peers are asked for their notices again once its last block is a late one.
    unknown: AtomicBool,
    /// When its last peer left, or it started: 0 while it has a peer.
    lone: AtomicU64,
    /// The newest protocol a peer has said it runs.
    newest: AtomicU32,
    /// The highest block a pinned peer has said is its last.
    best: AtomicU64,
    /// The height each peer last said its chain has, for as long as it is linked: believed only to keep a node whose
    /// last block is old from mining, for `HOLDS` at most. Locked alone.
    claims: Mutex<Vec<(SocketAddr, u64)>>,
    /// When this node's chain last changed or was shown to be behind by a long batch of headers with their work, or a
    /// peer came where there was none, however short a time: a computer that slept drops its links only once it wakes.
    moved: AtomicU64,
    /// Whether any peer has said its last block yet: until one has, the node cannot know it is not behind.
    heard: AtomicBool,
    /// When the node started.
    started: u64,
    /// The seconds its clock is set off by (`Node::clocked`): 0 in every build but the public test network's.
    clock: i64,
    /// The time its clock shows in a test that sets it, else 0.
    #[cfg(test)]
    set: AtomicU64,
    /// The height and ID of each block this node mined.
    mined: Mutex<Vec<(usize, [u8; 64])>>,
    /// The nodes that run another protocol, each told once, and those not yet told. Locked alone.
    odd: Mutex<Odd>,
}

/// The names of the nodes found to run another protocol, and the places of those not yet told with the protocol
/// each runs.
type Odd = (Vec<[u8; 32]>, Vec<(String, u32)>);

/// Whether chunk `n` of an answer may pass on a way back whose next chunk is `next`, which then moves on: each
/// number passes once and in order, so no cover covers two chunks under one number, whose difference would show
/// to whoever saw both.
fn passes(next: &mut u32, n: u32) -> bool {
    let due = *next == n;
    *next += u32::from(due);
    due
}

/// Counts `cost` against the address of the peer at `at` in `list`, and says whether it is within `most` for this
/// minute.
fn counts(list: &Mutex<Vec<(std::net::IpAddr, u64, u32)>>, at: SocketAddr, cost: u32, most: u32) -> bool {
    let (now, mut list) = (now(), lock(list));
    list.retain(|(_, since, _)| since + 60 > now);
    if let Some((.., count)) = list.iter_mut().find(|(ip, ..)| *ip == at.ip()) {
        *count = count.saturating_add(cost);
        return *count <= most;
    }
    list.push((at.ip(), now, cost));
    cost <= most
}

/// The mean seconds between the packets a relay sends of its own as cover (`Node::decoy`).
const SENT: u64 = 60;

/// How many guards this relay's checks and cover enter by, and how long each is kept: a client's three and 60 days.
const GUARDS: usize = 3;
const GUARD: u64 = 60 * 86_400;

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

impl Book {
    /// Reads the file `peers` in `dir`. A line that names no place is passed over: the file is only a help to find peers
    /// sooner.
    fn read(dir: &Path) -> Self {
        let file = dir.join("peers");
        let known = std::fs::read_to_string(&file).unwrap_or_default();
        let known = known.lines().filter_map(|line| line.parse().ok()).take(KNOWN).collect();
        Book { known, file, ..Book::default() }
    }
}

impl<W: Fn(&[u8; 32], &[u8]) -> [u8; 32] + Sync, P: Fn(Proved<'_>) -> bool + Sync> Node<W, P> {
    /// A node keeping its chain in `dir`, with no peers yet; every block of it for good if `archive`. `machine` runs the
    /// programs of full contracts: one apart from this process, since a node has keys.
    ///
    /// # Errors
    /// As for [`Forks::open`].
    pub fn open(dir: &Path, archive: bool, machine: Machine, work: W, proof_ok: P) -> io::Result<Self> {
        let (held, machine, identity) = (held(dir)?, Arc::new(machine), identity(dir)?);
        let mut forks = chain_in(dir, archive, &machine, &proof_ok)?;
        // The snapshots are written with the chain let go, and each node's first after a random number of blocks,
        // so relays that started together do not all write at one height.
        forks.save_aside(u64::from_le_bytes(*random()?));
        forks.marks_alone(true);
        let (locks, votes) = (Locks::open(dir), finals::voting(dir, &mut forks, zero()));
        if locks.unread() {
            eprintln!("the file locks cannot be read: as a relay, this node signs no payment for a day of blocks");
        }
        let (pool, peers, asked, merged, old, stem, routes, packets, proofs, named, notices, gone) = Default::default();
        let key = route::Keys::new(*random::<64>()?, keys::node_name(identity.key()));
        // One onion key for packets, the one its notice names; its name is its identity's.
        Ok(Node {
            _held: held,
            identity,
            pins: Mutex::default(),
            away: Mutex::new(behind::Away::open(dir, forks.last().is_none())),
            forks: Mutex::new(forks),
            machine,
            pool,
            peers,
            book: Mutex::new(Book::read(dir)),
            asked,
            later: Mutex::default(),
            port: AtomicU16::new(0),
            id: u64::from_le_bytes(*random()?),
            work,
            worked: Mutex::default(),
            hashing: Mutex::default(),
            checkers: 1,
            proof_ok,
            merged,
            old,
            tor: None,
            unlisted: AtomicBool::new(false),
            stem,
            faulty: Mutex::default(),
            refused: Mutex::default(),
            false_proofs: Mutex::default(),
            checked: Mutex::default(),
            seed: u64::from_le_bytes(*random()?),
            onion: Mutex::new(onion::Onion::new(key, Instant::now())),
            routes,
            packets,
            questions: Mutex::default(),
            given: Mutex::default(),
            reads_of: Mutex::default(),
            answering: Mutex::default(),
            backs: Mutex::default(),
            blamed: Mutex::default(),
            brought: Mutex::default(),
            nodes: Mutex::default(),
            named,
            proofs,
            relay: None,
            clients: Mutex::default(),
            mix: Mutex::default(),
            notices,
            locks: Mutex::new(locks),
            votes: Mutex::new(votes),
            voting: Mutex::default(),
            making: Mutex::default(),
            clocks: Mutex::default(),
            links: links::Chains::default(),
            ours: Mutex::new(ours::Ours::of(dir)),
            parted: Mutex::default(),
            unmarked: Mutex::default(),
            strayed: AtomicBool::new(false),
            lacked: AtomicBool::new(false),
            known: Mutex::default(),
            reads: Mutex::default(),
            missed: AtomicBool::new(false),
            checking: Mutex::default(),
            guards: (dir.join("guards"), Mutex::new(guards(dir))),
            reports: Mutex::default(),
            wrongs: Mutex::default(),
            tried: Mutex::default(),
            signed: (dir.join("notice-time"), Mutex::new(noticed_at(dir))),
            made: Mutex::default(),
            ended: Mutex::default(),
            dropped: Arc::default(),
            who: Mutex::default(),
            gone,
            unread: AtomicBool::new(false),
            unknown: AtomicBool::new(false),
            lone: AtomicU64::new(now()),
            newest: AtomicU32::new(peer::PROTOCOL),
            best: AtomicU64::new(0),
            claims: Mutex::default(),
            moved: AtomicU64::new(now()),
            heard: AtomicBool::new(false),
            started: now(),
            clock: 0,
            #[cfg(test)]
            set: AtomicU64::new(0),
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
        let me = keys::node_name(self.identity.key());
        let votes = self.votes.get_mut().unwrap_or_else(PoisonError::into_inner);
        lock(&self.forks).marks_alone(place.is_none());
        if let Some(block) = finals::unshown(&lock(&self.forks), votes).filter(|_| place.is_some()) {
            eprintln!("the proof of the last final block, {}, is not here: other nodes are asked for it", hex(&block));
        }
        let sign = |vote: &[u8; 64]| Some(self.identity.vote(vote, *random().ok()?));
        if place.is_some() && !votes.relays(me, sign) {
            eprintln!(
                "there is no file of this relay's votes: it votes again once a block made after this start is final"
            );
        }
        if let Some(ours) = lock(&self.ours).as_ref().filter(|_| place.is_some()) {
            eprintln!("{}", ours.begins());
        }
        self
    }

    /// The bond a relay posts in this period, in units, as the chain stands here (`state::State::bond`).
    #[must_use]
    pub fn period_bond(&self) -> u64 {
        self.chain().state().bond()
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

    /// The node with its clock `seconds` ahead, or behind if below 0: a relay whose clock is wrong, tried on the public
    /// test network, whose build alone has this.
    #[cfg(feature = "public-test-network")]
    #[must_use]
    pub fn clocked(mut self, seconds: i64) -> Self {
        self.clock = seconds;
        self
    }

    /// The time blocks and relays' notices are dated and judged by. What only measures how long this node waits, or is
    /// for its log, goes by the computer's clock (`now`).
    pub(crate) fn now(&self) -> u64 {
        #[cfg(test)]
        if self.set.load(Relaxed) != 0 {
            return self.set.load(Relaxed);
        }
        now().saturating_add_signed(self.clock)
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
        let Some((height, id, _)) = chain::CHECKPOINT.filter(|at| !money::relays_make(at.0)) else {
            return !self.strays();
        };
        let held = usize::try_from(height).ok().and_then(|height| self.chain().at(height));
        held.is_none_or(|held| held == id)
    }

    /// Whether this node's chain goes past the release's block, one since relays make them, without it: it then goes no
    /// further on that chain, and is not to mine on it.
    #[must_use]
    pub fn strays(&self) -> bool {
        self.chain().astray().is_some()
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
        lock(&self.votes).writes();
        forks.save()?;
        Ok(forks.state().height())
    }

    /// The number of blocks in the mined chain: the active one, until relays make the blocks.
    pub fn height(&self) -> u64 {
        self.chain().mined()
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
    /// nor any linked peer's while this node's last block is older than `chain::WAIT` and its chain still comes in
    /// (`HOLDS`); or it has had peers for `UNTOLD` and none has said one, as on a chain started again, where no node
    /// has a block to tell of. A node that mines before then mines on a chain the network's replaces, and every block
    /// of it is lost: a node a day behind mines its next block at the least difficulty, after so long a wait, and finds
    /// dozens in seconds.
    #[must_use]
    pub fn synced(&self) -> bool {
        if self.heard.load(Relaxed) {
            let (height, time) = {
                let forks = self.chain();
                (forks.mined(), relays::last(&forks))
            };
            let fresh = self.now().saturating_sub(time) <= chain::WAIT;
            let comes = now().saturating_sub(self.moved.load(Relaxed)) < HOLDS;
            let ahead = || lock(&self.claims).iter().any(|(_, claimed)| *claimed >= height);
            return self.best() < height && (fresh || !comes || !ahead());
        }
        !lock(&self.peers).is_empty() && now().saturating_sub(self.started) >= UNTOLD
    }

    /// The blocks this node mined that are still in the mined chain.
    #[must_use]
    pub fn kept(&self) -> usize {
        let forks = self.chain();
        lock(&self.mined).iter().filter(|(height, id)| forks.mined_at(*height as u64) == Some(*id)).count()
    }

    /// The peers found since the last ask to run another protocol, each node once while this one runs.
    pub fn other_protocols(&self) -> Vec<(String, u32)> {
        std::mem::take(&mut lock(&self.odd).1)
    }

    /// What a person watching a relay is shown of the checks (`coinbase::checks`): its last report, by stretch,
    /// relays checked and answers, and its count of the period as the chain has it, done out of due.
    pub fn checked(&self) -> ((u64, usize, usize), (u64, u64)) {
        let me = keys::node_name(self.identity.key());
        let count = self.chain().state().checks().tally(&me);
        (*lock(&self.made), (count.passed + count.made, count.judged + count.owed))
    }

    /// How each try of this relay's last check ended, in words, once: a check too few of whose tries were run makes no
    /// report, and this alone says why.
    pub fn ended(&self) -> Option<String> {
        lock(&self.ended).take()
    }

    /// What the node's links dropped since this was last asked, each message to a link that held all it may.
    pub fn dropped(&self) -> Dropped {
        std::mem::take(&mut *lock(&self.dropped))
    }

    /// What a person watching the node is shown: the next block's difficulty, the transactions waiting and the
    /// peers.
    pub fn status(&self) -> (u64, usize, usize) {
        let forks = self.chain();
        let end = forks.mined_tip().and_then(|tip| forks.end(&tip));
        let difficulty = end.map_or(chain::START, |end| end.difficulty(self.now()));
        drop(forks);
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
                    if lock(&self.peers).len() >= WANT {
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
            if finals::FROM != u64::MAX {
                peers.spawn(|| {
                    loop {
                        thread::sleep(VOTES);
                        self.makes();
                        self.decided();
                    }
                });
            }
            peers.spawn(|| self.cover());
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
            for stream in listener.incoming() {
                // Asked again at once, a listener that fails is a processor's whole work.
                let Ok(stream) = stream else {
                    thread::sleep(Duration::from_millis(10));
                    continue;
                };
                peers.spawn(move || match stream.peer_addr() {
                    Ok(at) => self.talk(stream, at, false),
                    Err(e) => e,
                });
            }
        });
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
}

/// Writes the file `votes` of the relay whose directory is `dir`, which says that it never voted on a block (spec:
/// "Network", final blocks). Whoever makes a relay's key has it written; this is for a key from before there were votes.
///
/// # Errors
/// If there is such a file, there is no key in `dir`, a node runs there, the last final block kept there has this relay's
/// vote, or the disk fails.
pub fn votes_new(dir: &Path) -> io::Result<()> {
    if !dir.join("identity").exists() {
        return Err(io::Error::other(format!("there is no relay's key in {}", dir.display())));
    }
    let (_held, me) = (held(dir)?, keys::node_name(identity(dir)?.key()));
    let last = forks::last(dir)?;
    let proof = last.as_ref().and_then(|last| peer::Final::decode(&last.proof));
    if proof.is_none() && last.is_some_and(|last| money::relays_make(last.at.0)) {
        return Err(io::Error::other(
            "the last final block is here without its proof, which may have this relay's vote: start the node, stop it \
             once a new block is final, and try again",
        ));
    }
    if proof.is_some_and(|proof| proof.votes.iter().any(|(relay, _)| *relay == me)) {
        return Err(io::Error::other("this relay has voted: it votes again by itself once a new block is final"));
    }
    if votes::renews(dir, &zero())? {
        return Ok(());
    }
    // One of the two is enough, or one put aside as an old copy: it may have signed since.
    if ["votes", "votes2", "votes.old", "votes2.old"].iter().any(|file| dir.join(file).exists()) {
        return Err(io::Error::other("there is a file of this relay's votes already"));
    }
    votes::never(dir, &zero())
}

/// The ID of block 0.
fn zero() -> [u8; 64] {
    state::genesis().header.id()
}

/// Takes the directory `dir` for this program alone, for as long as the file returned is open: two nodes in one would
/// write over each other's chain, and as a relay sign apart. The lock is the operating system's, so it ends with the
/// program however that ends.
fn held(dir: &Path) -> io::Result<File> {
    std::fs::create_dir_all(dir)?;
    let lock = File::create(dir.join("lock"))?;
    match lock.try_lock() {
        Err(std::fs::TryLockError::WouldBlock) => {
            Err(io::Error::other(format!("another node runs in {}", dir.display())))
        }
        Err(std::fs::TryLockError::Error(e)) => Err(e),
        Ok(()) => Ok(lock),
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
/// to a day old takes it. It carries the end of this relay's links for the draw once the last final block in `dir`,
/// which a running node keeps there, is of `money::LINKS_FROM` or above: no block below takes them, and any block a
/// word without. `None` if `owner` is no public address of this network.
///
/// # Errors
/// If the identity file cannot be read or made, that of the last final block cannot be read, or there is no randomness.
pub fn word(dir: &Path, owner: &str) -> io::Result<Option<String>> {
    let Some(owner) = tx::address::t_parse(owner) else { return Ok(None) };
    let until = now() + tx::Claim::LASTS - 24 * 60 * 60;
    let relay = identity(dir)?;
    let end = if money::RELAYS_FROM == u64::MAX {
        None
    } else if let Some(why) = unlinked(dir)? {
        eprintln!("{why}");
        None
    } else {
        eprintln!("hashing this relay's {} links for the draw: that takes a while", turns::LINKS);
        Some(*turns::link(&keys::node_name(relay.key()), &relay.links(until), 0))
    };
    Ok(Some(hex(&tx::Claim::linked(&relay, &owner, until, end, *random()?).encode())))
}

/// Why a word made in `dir` can carry no links yet and what to do, if it cannot ([`word`]).
fn unlinked(dir: &Path) -> io::Result<Option<String>> {
    let last = forks::last(dir)?.map(|last| last.at.0);
    if last.is_some_and(|last| (money::LINKS_FROM..).contains(&last)) {
        return Ok(None);
    }
    Ok(Some(format!(
        "this word carries no links for the draw: start the node, let it catch up with the chain and make the word \
         again, from block {} on (the last final block in {} is {})",
        money::LINKS_FROM,
        dir.display(),
        last.map_or_else(|| "none yet".to_owned(), |last| last.to_string())
    )))
}

/// The identity whose seed is the file `identity` of `dir`, made the first time: a node's, or that of a machine
/// that merges for one.
///
/// # Errors
/// If the file cannot be written or read, or is not a seed.
pub fn identity(dir: &Path) -> io::Result<keys::Identity> {
    let seed = dir.join("identity");
    if !seed.exists() {
        // A new key has signed nothing.
        votes::never(dir, &zero())?;
        // Readable by its owner alone, and whole or not there: a crash leaves no short seed.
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

/// A lock, whether or not a thread died holding it: what it guards is changed only by calls that leave it whole. The
/// chain's may not, and is taken by `Node::chain`, which ends the program then.
fn lock<T>(of: &Mutex<T>) -> MutexGuard<'_, T> {
    of.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Fresh bytes from the operating system.
fn random<const N: usize>() -> io::Result<Zeroizing<[u8; N]>> {
    let mut bytes = Zeroizing::new([0; N]);
    getrandom::fill(&mut bytes[..]).map_err(|_| ErrorKind::Other)?;
    Ok(bytes)
}

/// This computer's clock, in seconds.
fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |since| since.as_secs())
}

/// The chain in `dir`, as [`Forks::open`] has it, kept to the release's block.
fn chain_in(
    dir: &Path,
    archive: bool,
    machine: &Arc<Machine>,
    proof_ok: &(impl Fn(Proved<'_>) -> bool + Sync),
) -> io::Result<Forks> {
    // A chain this build cannot read is set aside and fetched anew, so an update never leaves a node stopped.
    let forks = match Forks::open(dir, archive, machine.clone(), proof_ok) {
        Err(e) if e.kind() == io::ErrorKind::InvalidData => {
            let aside = forks::set_aside(dir)?;
            eprintln!("the chain could not be read ({e}); it is set aside in {} and fetched again", aside.display());
            Forks::open(dir, archive, machine.clone(), proof_ok)
        }
        forks => forks,
    };
    let mut forks = forks?;
    for (id, again) in forks.refused() {
        let then = if again {
            "it was judged once more as the relays' votes made it final, and failed again. This node stays on the chain \
             before it and votes no more: look for a newer release. To have it judged anew, stop the node and delete the \
             file `refused` in its folder"
        } else {
            "it is refused unjudged, and judged once more if the relays' votes make it final"
        };
        eprintln!("the program failed on the block {}: {then}", hex(id));
    }
    forks.names(chain::CHECKPOINT.map(|(height, id, _)| (height, id)));
    Ok(forks)
}

#[cfg(test)]
mod tests;

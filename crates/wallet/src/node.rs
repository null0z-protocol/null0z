//! The link to a node (spec: "Wallets"): following its chain from a checkpoint, asking it directly or by relays,
//! and sending a transaction.

use crate::relays::{again, last, untaken, went};
use crate::{FIRSTS, Ledger, PART, UNTAKEN, UNWRAPPED, Viewer, backed, first, saved_at};
use coinbase::Bonds;
use hash::{Digest, Tag, hash};
use keys::TAddr;
use link::{Open, Seal};
use peer::{Message, Notice};
use state::Block;
use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::io::{self, Error, ErrorKind, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Mutex, PoisonError, mpsc};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tx::Tx;
use zeroize::Zeroizing;

/// The most questions sent to a node before the first is answered: few enough that they fit the buffers of a link
/// whose other end is still sending its answers, about 8 kB. A larger number is first measured against the smallest
/// socket buffer a wallet or a node runs with. An error part way leaves questions unanswered on the link, which
/// every caller then drops. By a path they are the blocks one packet asks for: 16 of the public test network's come in
/// one part, and a relay reads them again for each part.
pub const ASKED: usize = 16;

/// How many questions for blocks a reading by relays has on their way at once: while the wallet takes the blocks of one
/// answer the next come. Provisional.
const AHEAD: usize = 8;

/// The most chunks a part of the answers to one of them comes in. Provisional.
const EACH: u32 = 2;
// However long the blocks are, no more is on its way at once than a relay has room for on one link: two of the longest
// answers (`node`'s `AHEAD`).
const _: () = assert!(AHEAD * EACH as usize <= 2 * route::CHUNKS as usize);

/// The wallet's link to the one node it asks for the chain: the encrypted link of `crates/link`, speaking the
/// messages of `crates/peer` as a peer that has no chain to give. The node sees that every block is fetched and
/// when a transaction is sent, not which notes are the wallet's. With a `path`, the node is the path's first relay
/// and the questions go wrapped through it: the relay sees the wallet and not what it reads, and the path's last
/// sees what is read and not by whom (spec: "The wallet program and a node").
#[expect(clippy::struct_excessive_bools, reason = "four things that are so or not, each apart from the others")]
pub struct Node<S> {
    stream: S,
    seal: Seal,
    open: Open,
    /// The relays the questions go by, each its name and key for packets, this link's own node first; none to ask
    /// the node.
    pub path: Vec<route::Hop>,
    /// The relays a question may go by besides the path's first, each apart from it (`peer::apart`): one unanswered
    /// for `SLOW` is asked once more by the first and two of these drawn anew.
    pub others: Vec<Notice>,
    /// The relays that were a path's middle on this link, those that were its last, and those of these that lacked a
    /// block asked of them. None takes both places, so none sees both the first relay and what is read ([`again`]).
    middles: Vec<route::Name>,
    lasts: Vec<route::Name>,
    lacking: Vec<route::Name>,
    /// Whether an answer is coming on the stream within a time, read with none of it taken ([`arrives`]): `None`
    /// asks each question once.
    pub arrives: Option<fn(&S, Duration) -> io::Result<bool>>,
    /// Whether whoever reads goes on by another first relay: then a question left unanswered for `SPENT` once it was
    /// asked again fails, and does not wait its whole `ANSWER`.
    pub next: bool,
    /// Whether a question left unanswered for `SLOW`, or answers that come slower than `LEAST`, fail the reading, and
    /// nothing is asked again: for a relay's check, since a wallet goes round such a relay and a check that waited for
    /// it would pass it.
    pub once: bool,
    /// When the link to the first relay stood and when the path was last drawn, as Unix times, for the times each
    /// question tells.
    #[cfg(feature = "ask-times")]
    pub stood: (f64, f64),
    /// The secret each packet's randomness is drawn from, with the packets wrapped so far.
    lot: Zeroizing<Digest>,
    asked: u64,
    /// The protocol the node said it runs, 0 until it says.
    protocol: u32,
    /// The relays registered on the chain as the wallet followed it: when there are three or more with notices,
    /// a payment goes by three of them, drawn here, and not by the node's peers.
    pub relays: Bonds,
    /// The relays' notices the node gave as the wallet followed it, which a payment's path is drawn from: asked for
    /// again just before sending, they would tell the node a payment goes now.
    pub notices: Vec<Notice>,
    /// Each registered relay with its bond's owner and the height its name has been registered since, as the wallet
    /// followed the chain ([`Ledger::since`]): how old a relay is and whose, for the first relay's draw ([`first`]).
    pub since: Vec<([u8; 32], TAddr, u64)>,
    /// The height the wallet followed the chain to: the first relay's age is reckoned at it.
    pub height: u64,
    /// The first relays this wallet keeps ([`kept_firsts`](crate::kept_firsts)), in the order they are tried; with none, each path's first is
    /// drawn anew.
    pub firsts: Vec<[u8; 32]>,
    /// The SOCKS5 proxy a link to the first relay goes by, if the wallet's links do.
    pub proxy: Option<String>,
    /// The names of the relays the last transaction sent went by, in order; none if it went by the node.
    pub by: Vec<[u8; 32]>,
    /// Whether a transaction goes to the node as it is, not by relays: only when the one sending asked for it
    /// (`wallet --direct`).
    pub direct: bool,
    /// Whether this link is a client's ([`Node::client`]).
    client: bool,
    /// True when the wallet locks while it follows the chain, or a payment asks to go first: following stops at
    /// the next block, so the keys it reads with go at once and not when a long read ends.
    pub halt: Option<fn() -> bool>,
    /// Set to each block's height as `follow` takes it, for a program that shows how far a long read has come.
    pub reached: Option<&'static std::sync::atomic::AtomicU64>,
    /// Told the height a ledger has once it took the last header the node gave, or 0 while the node's answer was
    /// full and more are to come: with `reached`, how far a reading is.
    pub end: Option<&'static std::sync::atomic::AtomicU64>,
    /// The checkpoint the chain is read to without its work, `chain::CHECKPOINT` but in tests.
    pub checkpoint: Option<Checkpoint>,
    /// How long a relay's bond has stood when its votes count, and the height of the block that names the first decision:
    /// `money::BACK` and as far below `money::VOTES_FROM`, but in tests. None where relays do not vote, and then no final
    /// block is asked for.
    pub finals: Option<(u64, u64)>,
    /// How many headers of relays' blocks are held at once: a longer way is read in parts, [`APART`] but in tests.
    pub apart: usize,
    /// The last height `follow` takes, if not the node's last: for `wallet checkpoint`.
    pub until: Option<u64>,
    /// Handed the view to save every `PART` blocks of a reading, while the answer it is read from goes `SETTLED`
    /// blocks past it: a reading that does not end leaves what it took.
    pub part: Option<Keep>,
    /// How many threads hash the headers' work, [`checkers`] but in tests.
    pub checkers: usize,
    /// Where a phone's wallet marks that it was shown a header without its work. With a place given and no mark there, a
    /// reading hashes the last `TOP` headers of an answer and one in `PART_OF` of the rest, drawn once all are here;
    /// with the mark, and with no place, every one. No part of a reading that spares is handed to `part`: a header drawn may
    /// show later that the blocks before it are made up. The mark holds the IDs of the headers found so, and they are
    /// hashed first wherever they come again, also once it is gone: were they refused unhashed, a hash this machine got
    /// wrong once would keep it from the true chain for good. The mark goes once the chain is read to an hour ago or less: until
    /// then whoever showed that chain could show it again for a new draw.
    pub sparing: Option<PathBuf>,
    /// The work a view must pass to be handed to `part`: that of the view the store holds, or of a chain another
    /// node gave, so a node on a chain with less work leaves the store as it is.
    pub floor: u128,
}

/// How many threads a wallet hashes headers' work on, for `randomx::work_on`: half the processors, four at most, and one on
/// a phone, whose heat is not measured. Provisional.
#[must_use]
pub fn checkers() -> usize {
    let half = std::thread::available_parallelism().map_or(1, usize::from) / 2;
    if cfg!(target_os = "android") { 1 } else { half.clamp(1, 4) }
}

/// The newest headers of an answer that are hashed whatever the draw: a chain made up from fewer blocks back costs its
/// whole work. Provisional.
const TOP: usize = 120;
/// One header in so many of those under them is hashed. Provisional.
const PART_OF: u8 = 4;

/// Which of `count` headers a reading that spares work hashes.
fn drawn(count: usize) -> io::Result<Vec<bool>> {
    let mut lots = vec![0; count];
    getrandom::fill(&mut lots).map_err(|_| ErrorKind::Other)?;
    Ok((0..count).map(|at| at + TOP >= count || lots[at].is_multiple_of(PART_OF)).collect())
}

/// What takes the blocks of a reading in turn: a wallet's [`Ledger`], or a relay's check of another, which asks what a
/// wallet asks by the same code and keeps nothing.
pub trait Reads {
    /// The last block's ID and the number of blocks.
    fn end(&self) -> (Digest, u64);
    /// The chain's work to there.
    fn total(&self) -> u128;
    /// Takes the next block, its work checked by `work` if given, and says whether it is the chain's.
    fn take(&mut self, block: Block, now: u64, work: Option<&impl Fn(&[u8; 32], &[u8]) -> [u8; 32]>) -> bool;
    /// The chain's end, by which the next headers' keys go: `None` if its work asks for none.
    fn chain(&self) -> Option<chain::End>;
    /// The relays that vote on the block after its last, each with the coins it counts, as a node has them: by bonds
    /// that stood `age` blocks before that (`State::bonded_before`), or the list its view keeps once relays make the
    /// blocks.
    fn voters(&self, age: u64) -> Vec<([u8; 32], u64)>;
    /// The view, if it is a wallet's and relays make the blocks after its last.
    fn relayed(&mut self) -> Option<&mut Ledger> {
        None
    }
    /// Whether it takes the relays' blocks once they make them. The mined ones beside those come in with them then, and
    /// it asks for none by itself; any other reader goes on along the mined chain.
    fn takes_relayed(&self) -> bool {
        false
    }
    /// What of it is saved.
    fn view(&self) -> Zeroizing<Vec<u8>>;
}

impl Reads for Ledger {
    fn end(&self) -> (Digest, u64) {
        (self.end.id, self.end.height)
    }

    fn total(&self) -> u128 {
        self.end.total
    }

    fn take(&mut self, block: Block, now: u64, work: Option<&impl Fn(&[u8; 32], &[u8]) -> [u8; 32]>) -> bool {
        match work {
            Some(work) => self.add(block, now, work),
            None => self.trusted(block, now),
        }
    }

    fn chain(&self) -> Option<chain::End> {
        Some(self.end.clone())
    }

    fn voters(&self, age: u64) -> Vec<([u8; 32], u64)> {
        if let Some(ran) = &self.ran {
            return ran.course.voters().to_vec();
        }
        self.end.height.checked_sub(age + 1).map_or_default(|since| self.relays.bonds.counted(since))
    }

    fn relayed(&mut self) -> Option<&mut Ledger> {
        self.ran.is_some().then_some(self)
    }

    fn takes_relayed(&self) -> bool {
        true
    }

    fn view(&self) -> Zeroizing<Vec<u8>> {
        self.encode()
    }
}

/// What a reading hands a view to, to be saved: [`Node::part`].
pub type Keep = Box<dyn Fn(&[u8]) + Send>;

/// The headers after a block, and the relays' notices if they came in the same answer.
pub type Level = (Vec<chain::Header>, Option<Vec<Notice>>);

/// A block's height, its ID and the hash of the state after it: `chain::CHECKPOINT`.
pub type Checkpoint = (u64, Digest, Digest);

/// The state a wallet with no notes has after the checkpoint block, as `wallet checkpoint` writes it: a file the
/// release carries, empty until a release sets a checkpoint.
pub(crate) const STATE: &[u8] = &[];

/// The file beside a wallet's `store` that holds its birthday: the height below which it was paid nothing, which
/// only a new wallet's maker writes (spec: "Wallets"). A restore has none unless the person gives one.
#[must_use]
pub fn birthday_file(store: &Path) -> std::path::PathBuf {
    store.with_extension("birthday")
}

/// The birthday kept beside `store`, if there is one.
#[must_use]
pub fn birthday(store: &Path) -> Option<u64> {
    std::fs::read_to_string(birthday_file(store)).ok()?.trim().parse().ok()
}

/// The time now, in seconds since 1970: the clock a chain is followed by.
#[must_use]
pub fn clock() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |since| since.as_secs())
}

/// How far under a chain's last block a release's checkpoint lies: as deep as a node reorganizes by itself
/// (`forks::DEEPEST`), a day on the main network (provisional).
pub const UNDER: u64 = 288;

/// A release's checkpoint from the chain the nodes `link` reaches give (spec: "Wallets"): the view at the block
/// [`UNDER`] below the last as `viewer` sees it, the chain's total work at the last, and the state there, which every
/// view of the chain shares. The
/// chain is read from the first block with every header's work, whatever checkpoint the program carries: a state
/// made over blocks taken without it would rest on the work of the last. Then it is read again to the checkpoint, and
/// from the state there alone on to the same last block, which must come to the same chain-wide state. Once relays make
/// the blocks the checkpoint is the last final one but one, and what is read on to is the last.
///
/// # Errors
///
/// A reading's, or that the chain is shorter than [`UNDER`] blocks or the state does not read on to the chain's.
pub fn checkpoint<S: Read + Write>(
    link: impl Fn() -> io::Result<Node<S>>,
    viewer: &Viewer,
    now: impl Fn() -> u64 + Copy,
    work: impl Fn(&[u8; 32], &[u8]) -> [u8; 32] + Sync,
) -> io::Result<(Ledger, u128, Zeroizing<Vec<u8>>)> {
    let read = |ledger: &mut Ledger, until| {
        let mut node = link()?;
        (node.checkpoint, node.until) = (None, until);
        node.follow(ledger, now, &work).map(|_| ())
    };
    let mut whole = Ledger::new(viewer.clone());
    // The relays' own blocks have no work: with it the chain is read as far as miners make it.
    read(&mut whole, Some(money::RELAYS_FROM - 1))?;
    if whole.ran.is_some() {
        return link()?.past(whole, now());
    }
    let last = whole.end.height.saturating_sub(1);
    let height = last.checked_sub(UNDER).ok_or_else(|| Error::other("the chain is shorter than 288 blocks"))?;
    let mut there = Ledger::new(viewer.clone());
    read(&mut there, Some(height))?;
    let state = there.chained().encode();
    let mut on = Ledger::decode(viewer.clone(), &state).ok_or(ErrorKind::InvalidData)?;
    read(&mut on, Some(last))?;
    same(&on, &whole)?;
    Ok((there, whole.end.total, state))
}

/// Refuses a release's state unless `on`, read on from it alone, came to the chain-wide state of `whole` at its last
/// block.
pub(crate) fn same(on: &Ledger, whole: &Ledger) -> io::Result<()> {
    if on.chained().encode() == whole.chained().encode() {
        Ok(())
    } else {
        Err(Error::other("the state does not read on to the chain's: nothing written"))
    }
}

/// The birthday a wallet made now has: the release's checkpoint height, as no wallet this program makes was paid
/// before the program was built; none without a checkpoint.
#[must_use]
pub fn born_now() -> Option<u64> {
    chain::CHECKPOINT.map(|(height, ..)| height)
}

/// Hands `packet` to the relay named `name` at `place` as a client, by the SOCKS5 proxy `proxy` if there is one, over a
/// link of its own, and waits for an answer to a question so the link is not closed under the packet. Nothing is sent
/// before the relay has shown it is the one named and said its protocol, so what goes is padded to its size class.
/// `randomness` must be fresh and secret.
///
/// # Errors
/// `NotConnected` if the relay cannot be reached, or is not the one named, and nothing was written to it;
/// `ResourceBusy` if it has no room for the packet, which then is on no way; another error if the link ends after the
/// packet went, which may be on its way.
pub fn hand(
    place: std::net::SocketAddr,
    name: &[u8; 32],
    proxy: Option<&str>,
    packet: Vec<u8>,
    randomness: Digest,
) -> io::Result<()> {
    let reached = || -> io::Result<Node<TcpStream>> {
        let stream = match proxy {
            Some(proxy) => link::proxied(proxy, &place.to_string())?,
            None => TcpStream::connect_timeout(&place, Duration::from_secs(30))?,
        };
        stream.set_read_timeout(Some(Duration::from_secs(60)))?;
        let mut first = Node::connect(stream, randomness)?.pinned(name)?;
        first.client()?;
        Ok(first)
    };
    let mut first = reached().map_err(|e| Error::new(ErrorKind::NotConnected, e))?;
    first.seal.send(&mut first.stream, &Message::Packet(packet).encode())?;
    let held = first.ask(&Message::GetBlock([0; 64]), |answer| match answer {
        Message::Missing(_) => Some(true),
        Message::Refused([0, ..], _) => Some(false),
        _ => None,
    })?;
    if held { Ok(()) } else { Err(ErrorKind::ResourceBusy.into()) }
}

impl<S: Read + Write> Node<S> {
    /// Opens the link over `stream`. `randomness` must be fresh and secret.
    ///
    /// # Errors
    /// If the stream fails.
    pub fn connect(mut stream: S, randomness: [u8; 64]) -> io::Result<Self> {
        let (mut seal, open) = link::connect(&mut stream, randomness)?;
        // From the first message: every node this wallet can follow pads, so nothing it says goes at its true length.
        seal.pad();
        let lot = Zeroizing::new(hash(Tag::Route, &[&randomness, b"asks"]));
        Ok(Node {
            stream,
            seal,
            open,
            path: vec![],
            others: vec![],
            middles: vec![],
            lasts: vec![],
            lacking: vec![],
            arrives: None,
            next: false,
            once: false,
            #[cfg(feature = "ask-times")]
            stood: (0.0, 0.0),
            lot,
            asked: 0,
            protocol: 0,
            relays: Bonds::default(),
            notices: vec![],
            since: vec![],
            height: 0,
            firsts: vec![],
            proxy: None,
            by: vec![],
            direct: false,
            client: false,
            halt: None,
            reached: None,
            end: None,
            checkpoint: chain::CHECKPOINT,
            finals: (money::VOTES_FROM != u64::MAX).then_some((money::BACK, money::VOTES_FROM - money::BACK)),
            apart: APART,
            until: None,
            part: None,
            checkers: checkers(),
            sparing: None,
            floor: 0,
        })
    }

    /// The link, once the node at the other end has shown it is the one named `name` (`keys::node_name` of its
    /// key) by the signature over the link's name every node sends first: one in the middle of the
    /// link cannot make it, so it cannot pose as the node to hide payments or drop the wallet's.
    ///
    /// # Errors
    /// If the stream fails or the node is another.
    pub fn pinned(mut self, name: &[u8; 32]) -> io::Result<Self> {
        match Message::decode(&self.open.receive(&mut self.stream)?) {
            Some(Message::Am(key, signature, protocol))
                if keys::node_verify(&key, self.seal.name(), &signature) && keys::node_name(&key) == *name =>
            {
                self.speaks(protocol);
                let mut newer = NEWER.lock().unwrap_or_else(PoisonError::into_inner);
                newer.retain(|known| known != name);
                if protocol > peer::PROTOCOL {
                    newer.push(*name);
                }
                Ok(self)
            }
            _ => Err(io::Error::new(ErrorKind::PermissionDenied, "the node is not the one named")),
        }
    }

    /// Says to a relay that this link is a client's, not a peer's: one whose places for peers from this part of the
    /// network are full still takes it, so a few nodes in one home or provider stop neither its payments nor its reading
    /// (`node`'s `GROUP`), and is told of no block or payment it did not ask for.
    ///
    /// # Errors
    /// If the stream fails.
    pub fn client(&mut self) -> io::Result<()> {
        self.client = true;
        self.seal.send(&mut self.stream, &Message::Client.encode())
    }

    /// Brings `ledger` up to the node's chain, block by block from the last it took, each checked by
    /// [`Ledger::add`] with `work` and `now`, the clock, read for each answer of headers: the first may take longer
    /// to check than a block may be ahead of the clock, and the next holds blocks mined meanwhile. Returns the view
    /// to save, if it took enough blocks for one: the ledger as it was `SETTLED` blocks before the end of what the
    /// node gave last.
    ///
    /// # Errors
    /// `WouldBlock` if the node's chain does not hold the ledger's last block and is shorter than the ledger's:
    /// the node is behind it, and another is asked or this one later. Otherwise if the stream fails, the node talks
    /// nonsense or lacks a block, or its chain is not the one the ledger followed so far: then a new ledger must
    /// follow it from the first block.
    pub fn follow(
        &mut self,
        ledger: &mut impl Reads,
        now: impl Fn() -> u64,
        work: impl Fn(&[u8; 32], &[u8]) -> [u8; 32] + Sync,
    ) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
        let mut named = None;
        if let Some(checkpoint) = self.checkpoint.filter(|at| ledger.end().1 <= at.0 && ledger.end().0 != at.1) {
            named = self.unworked(ledger, now(), checkpoint)?;
        }
        if let Some(view) = ledger.relayed() {
            return Ok(self.goes_on(view, now())?.or(named));
        }
        if ledger.end().1 > 0 && self.behind_it(ledger)? {
            return Err(io::Error::new(ErrorKind::WouldBlock, BEHIND));
        }
        let mut settled = self.finally(ledger, now(), &work)?;
        // Past the last mined block before the relays' own no headers follow: what became final while it read, once.
        if let Some(view) = ledger.relayed() {
            return Ok(self.goes_on(view, now())?.or(settled));
        }
        loop {
            let Some(Message::Headers(mut headers)) =
                self.fetch(vec![Message::GetHeaders(vec![ledger.end().0])])?.pop()
            else {
                return Err(ErrorKind::InvalidData.into());
            };
            headers.retain(|header| header.height < money::RELAYS_FROM || !ledger.takes_relayed());
            let now = now();
            settled = self.worked(ledger, &headers, now, &work)?.or(settled);
            if let Some(view) = ledger.relayed() {
                return Ok(self.goes_on(view, now)?.or(settled));
            }
            let level = headers.last().is_some_and(|last| now.saturating_sub(last.time) <= 3_600);
            if let Some(mark) = self.sparing.as_ref().filter(|mark| level && !peer::full(&headers) && mark.exists()) {
                std::fs::rename(mark, mark.with_extension("bare"))?;
            }
            if !peer::full(&headers) || self.until.is_some_and(|until| ledger.end().1 > until) {
                return Ok(settled);
            }
        }
    }

    /// The ID of the node's block at `height`, `None` if its chain is shorter: what a wallet that reads again from
    /// the first block says of the node that set it off. Headers from the first block, so only for that.
    ///
    /// # Errors
    /// If the stream fails or the node talks nonsense.
    pub fn at_height(&mut self, height: u64) -> io::Result<Option<Digest>> {
        let mut ask = vec![];
        loop {
            let Some(Message::Headers(headers)) = self.fetch(vec![Message::GetHeaders(ask)])?.pop() else {
                return Err(ErrorKind::InvalidData.into());
            };
            if let Some(found) = headers.iter().find(|header| header.height == height) {
                return Ok(Some(found.id()));
            }
            match headers.last() {
                Some(last) if peer::full(&headers) && last.height < height => ask = vec![last.id()],
                _ => return Ok(None),
            }
        }
    }

    /// Whether the node's chain lacks `ledger`'s last block and ends below it: a node still catching up, not a
    /// chain that left the ledger's.
    fn behind_it(&mut self, ledger: &impl Reads) -> io::Result<bool> {
        let mut ask = ledger.end().0;
        loop {
            let Some(Message::Headers(headers)) = self.fetch(vec![Message::GetHeaders(vec![ask])])?.pop() else {
                return Err(ErrorKind::InvalidData.into());
            };
            // On the ledger's chain: it holds the last block, or the walk found it ends below.
            let Some(last) = headers.last() else { return Ok(ask != ledger.end().0) };
            if ask == ledger.end().0 && headers[0].prev == ledger.end().0 {
                return Ok(false);
            }
            // Any height: nothing of these headers was checked.
            if last.height.saturating_add(1) >= ledger.end().1 {
                return Ok(false);
            }
            if !peer::full(&headers) {
                return Ok(true);
            }
            ask = last.id();
        }
    }

    /// Takes the blocks up to the built-in checkpoint without their work: first every header to it, which
    /// must chain to its ID before any body is asked for, then the bodies. A node whose chain does not reach it is
    /// one to leave; there is no reading without it. Returns the view to save where the checkpoint is a block since
    /// relays make them, whose headers are read back from it ([`Node::reaches`]).
    pub(crate) fn unworked(
        &mut self,
        ledger: &mut impl Reads,
        now: u64,
        (height, id, _): Checkpoint,
    ) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
        if money::relays_make(height) {
            let read = self.reaches(ledger, now, id)?;
            return if ledger.end().1 < height { Err(other_chain()) } else { Ok(read) };
        }
        let want = usize::try_from(height + 1 - ledger.end().1).map_err(|_| ErrorKind::InvalidData)?;
        let (mut headers, mut prev) = (Vec::<chain::Header>::new(), ledger.end().0);
        while headers.len() < want {
            let Some(Message::Headers(more)) = self.fetch(vec![Message::GetHeaders(vec![prev])])?.pop() else {
                return Err(ErrorKind::InvalidData.into());
            };
            if more.is_empty() {
                return Err(ErrorKind::InvalidData.into());
            }
            for header in more.into_iter().take(want - headers.len()) {
                // Each in its place, or one that names no block before it could stand in all of them.
                let at = ledger.end().1 + headers.len() as u64;
                if header.height != at || at != 0 && header.prev != prev {
                    return Err(ErrorKind::InvalidData.into());
                }
                prev = header.id();
                headers.push(header);
            }
        }
        if prev != id {
            return Err(other_chain());
        }
        self.bodies(ledger, &headers, now, None::<&fn(&[u8; 32], &[u8]) -> [u8; 32]>).map(|_| None)
    }

    /// Takes the blocks up to the newest final one without their headers' work, if four things hold, and none if not
    /// (spec: "Wallets"). This wallet's last block is no lower than the one that names the first decision: a bond whose
    /// relay left before that one has gone back whole. Relays this wallet knew at its last block signed it, with more
    /// than two thirds of the coins that voted then. That block is not too old for their word (`chain::outlived`). And
    /// the same signatures are enough by the list of the decision the block was final in, which is known once the
    /// reading gets to the block that names it: until then nothing is handed on to be saved, and if they are not, the
    /// work is done after all. Where relays made the final block, the mined ones go up to the last before that
    /// ([`Node::crosses`]).
    fn finally(
        &mut self,
        ledger: &mut impl Reads,
        now: u64,
        work: &(impl Fn(&[u8; 32], &[u8]) -> [u8; 32] + Sync),
    ) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
        let (id, height) = ledger.end();
        let asks = self.until.is_none() && self.protocol >= peer::NEWEST;
        let Some((age, _)) = self.finals.filter(|(_, first)| asks && height > *first) else { return Ok(None) };
        let Some(proof) = self.newest()? else { return Ok(None) };
        let Some(start) = ledger.chain() else { return Ok(None) };
        if !proof.enough(&ledger.voters(age)) {
            return Ok(None);
        }
        let (mut headers, mut prev) = (Vec::<chain::Header>::new(), id);
        while prev != proof.block {
            let Some(Message::Headers(more)) = self.fetch(vec![Message::GetHeaders(vec![prev])])?.pop() else {
                return Err(ErrorKind::InvalidData.into());
            };
            let ends = !peer::full(&more);
            for header in more {
                if header.prev != prev || header.height != height + headers.len() as u64 {
                    return Ok(None);
                }
                prev = header.id();
                headers.push(header);
                if prev == proof.block || height + headers.len() as u64 == money::RELAYS_FROM {
                    break;
                }
            }
            let blocks = height + headers.len() as u64;
            if chain::unlocked((height - 1, start.time()), blocks, now) {
                return Ok(None);
            }
            if prev != proof.block && blocks == money::RELAYS_FROM {
                return self.crosses(ledger, &proof, &headers, now, work);
            }
            if prev != proof.block && ends {
                return Ok(None);
            }
        }
        // The blocks up to the one that names the decision, itself among them: this wallet's last, or one under the
        // final.
        let (named, id) = proof.after;
        let to = named.checked_sub(height - 1).and_then(|to| usize::try_from(to).ok());
        let Some(to) = to.filter(|to| headers.get(*to).is_some_and(|next| next.prev == id)) else { return Ok(None) };
        if let Some(end) = self.end {
            end.store(height + headers.len() as u64, Relaxed);
        }
        let part = self.part.take();
        let read = self.bodies(ledger, &headers[..to], now, None::<&fn(&[u8; 32], &[u8]) -> [u8; 32]>);
        self.part = part;
        // An end of the link leaves the blocks read to whoever reads on, so they are not left on the signers' word.
        if read.as_ref().is_err_and(|e| e.kind() != ErrorKind::Interrupted) || !proof.enough(&ledger.voters(age)) {
            self.hashed(start, &headers, now, work)?;
        }
        let settled = read?;
        let later = self.bodies(ledger, &headers[to..], now, None::<&fn(&[u8; 32], &[u8]) -> [u8; 32]>)?;
        Ok(later.or(settled))
    }

    /// The proof of the newest final block the node knows, with those of its votes that are the relays' whose names
    /// they bear.
    pub(crate) fn newest(&mut self) -> io::Result<Option<peer::Final>> {
        let Some(Message::Final(mut proof)) = self.fetch(vec![Message::GetNewest])?.pop() else { return Ok(None) };
        let Some(Message::Relays(relays)) = self.fetch(vec![Message::GetRelays])?.pop() else { return Ok(None) };
        let keys: BTreeMap<_, _> = relays.iter().map(|relay| (keys::node_name(&relay.key), &relay.key)).collect();
        let signed = proof.signed();
        proof.votes.retain(|(name, by)| keys.get(name).is_some_and(|key| keys::vote_verify(key, &signed, by)));
        Ok(Some(*proof))
    }

    /// Checks the work of all of `headers`, which follow `chain`.
    pub(crate) fn hashed(
        &self,
        mut chain: chain::End,
        headers: &[chain::Header],
        now: u64,
        work: &(impl Fn(&[u8; 32], &[u8]) -> [u8; 32] + Sync),
    ) -> io::Result<()> {
        let (bad, halt) = (AtomicBool::new(false), self.halt);
        let next = Mutex::new(headers.iter().map(|header| (chain.key(), chain.push(header, now), header)));
        let next = || next.lock().unwrap_or_else(PoisonError::into_inner).next();
        let hashing = || {
            while let Some((key, fits, header)) = next() {
                if bad.load(Relaxed) || halt.is_some_and(|halted| halted()) {
                    break;
                }
                if !fits || !chain::worked(header, &key, work) {
                    bad.store(true, Relaxed);
                }
            }
        };
        std::thread::scope(|scope| (0..self.checkers.max(1)).for_each(|_| drop(scope.spawn(hashing))));
        self.going()?;
        if bad.into_inner() { Err(ErrorKind::InvalidData.into()) } else { Ok(()) }
    }

    /// Takes the blocks of `headers` as [`Node::bodies`] does, their work hashed meanwhile on threads apart
    /// ([`Node::checkers`]): the hashes are most of what a reading costs a wallet, and need nothing of the blocks still to
    /// come. The ledger still judges each header by its hash, in its turn; one spared ([`Node::sparing`]) counts as worked,
    /// and no block is taken before the newest headers' work is seen.
    fn worked(
        &mut self,
        ledger: &mut impl Reads,
        headers: &[chain::Header],
        now: u64,
        work: &(impl Fn(&[u8; 32], &[u8]) -> [u8; 32] + Sync),
    ) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
        // A mark that cannot be looked for counts as there. What becomes it is written before the draw, so that a full disk
        // spares nothing.
        let mark = self.sparing.clone().filter(|mark| mark.try_exists().is_ok_and(|there| !there));
        let bare = mark.as_ref().map_or_default(|mark| std::fs::read(mark.with_extension("bare")).unwrap_or_default());
        let written = |mark: &Path, id: &Digest| {
            let trial = mark.with_extension("trial");
            let mut file = std::fs::File::create(&trial)?;
            file.write_all(&bare)?;
            file.write_all(id)?;
            file.sync_all().map(|()| trial)
        };
        let mark = mark.filter(|mark| written(mark, &[0; 64]).is_ok());
        let sparing = mark.is_some();
        let hashed = if sparing { drawn(headers.len())? } else { vec![true; headers.len()] };
        let known = |of: &chain::Header| !bare.is_empty() && bare.as_chunks::<64>().0.contains(&of.id());
        let known: Vec<bool> = headers.iter().map(known).collect();
        let (mut chain, mut told, mut under, mut top) = (ledger.chain(), VecDeque::new(), vec![], vec![]);
        for (at, header) in headers.iter().enumerate() {
            let (key, blob) = (chain.as_ref().map_or([0; 32], chain::End::key), chain::blob(header));
            // None after one the chain does not take. Where work is spared the newest are part of the proof of the rest,
            // so then none at all.
            if chain.as_mut().is_some_and(|chain| !chain.push(header, now)) {
                if sparing {
                    return Err(ErrorKind::InvalidData.into());
                }
                break;
            }
            let (made, hash) = mpsc::channel();
            let hashed = hashed[at] || known[at];
            told.push_back((key, blob, hashed.then_some(hash)));
            if hashed {
                let first = sparing && (known[at] || at + TOP >= headers.len());
                if first { &mut top } else { &mut under }.push((key, blob, header, made));
            }
        }
        let threads = self.checkers.max(1);
        let (bad, halt, mark) = (&AtomicBool::new(false), self.halt, Mutex::new(mark));
        let worker = |of: &Mutex<std::vec::IntoIter<Job<'_>>>| {
            let lock = || of.lock().unwrap_or_else(PoisonError::into_inner);
            let next = || lock().next();
            while let Some((key, blob, header, made)) = next() {
                if bad.load(Relaxed) || halt.is_some_and(|halted| halted()) {
                    // Those left are dropped, or the ledger would wait for their hashes for ever.
                    lock().by_ref().for_each(drop);
                    break;
                }
                let hash = work(&key, &blob);
                if !chain::meets(&hash, header.difficulty) {
                    // Before anything else is done, or a program ended here would draw again.
                    let first = mark.lock().unwrap_or_else(PoisonError::into_inner).take();
                    let kept = first.map(|mark| std::fs::rename(written(&mark, &header.id())?, mark));
                    if let Some(Err(e)) = kept {
                        eprintln!("a header without its work, and no mark of it can be kept: {e}");
                    }
                    bad.store(true, Relaxed);
                }
                // Not told once the reading has ended.
                if made.send(hash).is_err() {
                    break;
                }
            }
        };
        if sparing {
            let top = Mutex::new(top.into_iter());
            std::thread::scope(|scope| (0..threads).for_each(|_| drop(scope.spawn(|| worker(&top)))));
            self.going()?;
            if bad.load(Relaxed) {
                return Err(ErrorKind::InvalidData.into());
            }
        }
        let under = Mutex::new(under.into_iter());
        let part = if sparing { self.part.take() } else { None };
        let read = std::thread::scope(|scope| {
            (0..threads).for_each(|_| drop(scope.spawn(|| worker(&under))));
            // Given for the very key and bytes they are of, and hashed here for any other. Dropped before the threads are
            // waited for, which ends them.
            let told = RefCell::new(told);
            let work = move |key: &[u8; 32], bytes: &[u8]| {
                if sparing && bad.load(Relaxed) {
                    return [0xff; 32];
                }
                let next = told.borrow_mut().pop_front().filter(|(of, blob, _)| of == key && blob == bytes);
                match next {
                    Some((.., None)) => [0; 32],
                    Some((.., Some(hash))) => hash.recv().unwrap_or_else(|_| work(key, bytes)),
                    None => work(key, bytes),
                }
            };
            self.bodies(ledger, headers, now, Some(&work))
        });
        self.part = part.or(self.part.take());
        read
    }

    /// Takes the blocks of `headers`, each matched to its header by ID: with `work`, its work is checked; without, it
    /// is under the checkpoint. What to save, if the block [`saved_at`] the last of `headers` is among them.
    pub(crate) fn bodies(
        &mut self,
        ledger: &mut impl Reads,
        headers: &[chain::Header],
        now: u64,
        work: Option<&impl Fn(&[u8; 32], &[u8]) -> [u8; 32]>,
    ) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
        let (mut at, mut settled) = (0, None);
        let kept = headers.last().and_then(|last| saved_at(last.height));
        // Under the checkpoint the headers end at it, not at the node's last.
        if let (Some(end), Some(last), true) = (self.end, headers.last(), work.is_some()) {
            let known = if headers.len() < peer::BATCH { last.height.saturating_add(1) } else { 0 };
            end.store(known, std::sync::atomic::Ordering::Relaxed);
        }
        let (mut ahead, mut next) = (Ahead::default(), 0);
        while at < headers.len() {
            // Asked of the node itself each batch waits for the one before, and what is held at once is one batch.
            while (if self.path.is_empty() { ahead.questions.is_empty() } else { ahead.room() }) && next < headers.len()
            {
                let asks: Vec<_> = headers[next..].iter().take(ASKED).map(|of| Message::GetBody(of.id())).collect();
                next += asks.len();
                let behind = ahead.questions.len();
                self.put(&mut ahead, behind, asks, None)?;
            }
            let (mut asks, answers, cut) = self.first(&mut ahead)?;
            // The rest of a short answer, where there was no room to ask for it at once.
            let rest = asks.split_off(answers.len().min(asks.len()));
            if !rest.is_empty() {
                self.put(&mut ahead, 0, rest, Some(cut))?;
            }
            let mut spoke = Instant::now();
            for answer in answers {
                // A node drops a link that says nothing, and a wallet of many notes may take minutes over a batch.
                if spoke.elapsed() >= QUIET {
                    self.seal.send(&mut self.stream, &Message::Quiet.encode())?;
                    spoke = Instant::now();
                }
                self.going()?;
                if self.until.is_some_and(|until| ledger.end().1 > until) {
                    return Ok(settled);
                }
                if kept.is_some_and(|kept| headers[at].height == kept + 1) {
                    settled = Some(ledger.view());
                } else if let Some(part) = self.part.as_ref().filter(|_| {
                    let under = headers[at].height.saturating_sub(1);
                    let above = ledger.total() > self.floor;
                    above && under > 0 && under.is_multiple_of(PART) && kept.is_some_and(|kept| under < kept)
                }) {
                    part(&ledger.view());
                }
                let block = body(answer)?;
                if block.header.id() != headers[at].id() {
                    return Err(ErrorKind::InvalidData.into());
                }
                if !ledger.take(block, now, work) {
                    return Err(ErrorKind::InvalidData.into());
                }
                if let Some(reached) = self.reached {
                    reached.store(ledger.end().1, std::sync::atomic::Ordering::Relaxed);
                }
                at += 1;
            }
        }
        Ok(settled)
    }

    /// How many blocks the node's chain has after `ledger`'s last, `None` if more than one answer holds or the
    /// node does not have that block or says nothing of relays. The notices of those `ledger` registers are held.
    ///
    /// # Errors
    /// If the stream fails.
    pub fn behind(&mut self, ledger: &Ledger) -> io::Result<Option<usize>> {
        self.relays = ledger.relays.bonds.clone();
        if let Some(ran) = &ledger.ran {
            return self.lacks(ledger.end.id, ran.number);
        }
        let Some((headers, Some(notices))) = self.level(ledger.end.id)? else { return Ok(None) };
        self.hold(notices);
        let follows = headers.first().is_none_or(|first| first.prev == ledger.end.id);
        Ok((follows && !peer::full(&headers)).then_some(headers.len()))
    }

    /// What a wallet about to pay asks ([`Level`]), `None` if no headers come. Through a path each question is
    /// a round trip by three relays, and asking them apart doubled a level wallet's wait to pay.
    ///
    /// # Errors
    /// If the stream fails.
    pub fn level(&mut self, from: Digest) -> io::Result<Option<Level>> {
        let mut answers = self.fetch(vec![Message::GetHeaders(vec![from]), Message::GetRelays])?.into_iter();
        let Some(Message::Headers(headers)) = answers.next() else { return Ok(None) };
        Ok(Some((headers, self.said(answers.next()))))
    }

    /// The relays' notices, asked for behind another question and answered by `answer`, `None` if by something else.
    pub(crate) fn said(&mut self, answer: Option<Message>) -> Option<Vec<Notice>> {
        match answer {
            Some(Message::Relays(notices)) => Some(notices),
            Some(_) => None,
            // From about 50 relays on they may have no room behind the other answer, and alone they come in parts.
            None => self.notices().ok(),
        }
    }

    /// The place the node sees this computer at, with `port`, and whether a connection the node made to it there was
    /// taken: whether a relay at that port could be reached from outside.
    ///
    /// # Errors
    /// If the stream fails or no answer comes in time: a node of a build before the question drops the link.
    pub fn reach(&mut self, port: u16) -> io::Result<(std::net::SocketAddr, bool)> {
        self.ask(&Message::Reach(port), |answer| match answer {
            Message::Reached(place, open) => Some((place, open)),
            _ => None,
        })
    }

    /// What the token or the object with the hash `id` is, asked as the chain is read; `None` if no pool
    /// holds any at the one asked.
    ///
    /// # Errors
    /// If the stream fails or the answer is not one.
    pub fn asset(&mut self, id: &Digest) -> io::Result<Option<tx::Asset>> {
        match self.fetch(vec![Message::GetAsset(*id)])?.pop() {
            Some(Message::Asset(asset)) if asset.id() == *id => Ok(Some(*asset)),
            Some(Message::Missing(_)) => Ok(None),
            _ => Err(ErrorKind::InvalidData.into()),
        }
    }

    /// The protocol the node said it runs, 0 until it has.
    #[must_use]
    pub fn protocol(&self) -> u32 {
        self.protocol
    }

    /// The answer to one question about the chain ([`Message::read`]), asked as the chain is read.
    ///
    /// # Errors
    /// If the stream fails or there is no answer.
    pub fn answer(&mut self, question: Message) -> io::Result<Message> {
        self.fetch(vec![question])?.pop().ok_or_else(|| ErrorKind::InvalidData.into())
    }

    /// Keeps `notices`, which the path's last gave, beside those its first gave as the link was made, for a payment's
    /// path to be drawn from.
    pub fn hold(&mut self, notices: Vec<Notice>) {
        self.notices = backed([notices, std::mem::take(&mut self.notices)].concat(), &self.relays);
        self.notices.truncate(peer::RELAYS);
    }

    /// The notices of the relays registered now, as the node, or the path's last, has them.
    ///
    /// # Errors
    /// If the stream fails or the answer is not one.
    pub fn notices(&mut self) -> io::Result<Vec<Notice>> {
        match self.fetch(vec![Message::GetRelays])?.pop() {
            Some(Message::Relays(notices)) => Ok(notices),
            _ => Err(ErrorKind::InvalidData.into()),
        }
    }

    /// The answers to `asks`, questions about the chain, in order: from the node one by one, or through the path
    /// in one packet, whose last answers as many as fit and at least one.
    pub(crate) fn fetch(&mut self, asks: Vec<Message>) -> io::Result<Vec<Message>> {
        let (mut one, mut question) = (Ahead::default(), Question::new(asks, route::CHUNKS));
        if !self.path.is_empty() {
            self.part(&mut question)?;
        }
        one.questions.push_back(question);
        self.first(&mut one).map(|(_, answers, _)| answers)
    }

    /// Puts the question `asks` at the place `at` of those `ahead`, `cut` where the answers ended if it is the rest of
    /// one: by a path it is sent now.
    fn put(&mut self, ahead: &mut Ahead, at: usize, asks: Vec<Message>, cut: Option<Cut>) -> io::Result<()> {
        let mut question = Question::new(asks, EACH);
        question.cut = cut;
        if !self.path.is_empty() {
            self.part(&mut question)?;
        }
        ahead.questions.insert(at, question);
        Ok(())
    }

    /// The answers to the first question of `ahead`, with what it asked and where they end, and takes it off. What comes
    /// for the others meanwhile is kept with them.
    fn first(&mut self, ahead: &mut Ahead) -> io::Result<(Vec<Message>, Vec<Message>, Cut)> {
        ahead.waited = Instant::now();
        loop {
            // Every loop of a following asks through here, so a lock stops it within one network wait.
            self.going()?;
            let first = ahead.questions.front_mut().ok_or(ErrorKind::InvalidInput)?;
            if self.path.is_empty() {
                let answers = self.straight(&first.asks)?;
                // The node itself answers all it is asked.
                return Ok((
                    ahead.questions.pop_front().ok_or(ErrorKind::InvalidInput)?.asks,
                    answers,
                    ([0; 32], (0, 0)),
                ));
            }
            if let Some((whole, cut)) = first.whole.take() {
                return Ok((ahead.questions.pop_front().ok_or(ErrorKind::InvalidInput)?.asks, whole, cut));
            }
            // Asked by a way found slow since: by the one that stands now, one question at a time, so that what comes
            // twice stays within a link's room.
            if ahead.left && !first.again && !self.stands(first) {
                self.anew(first)?;
            }
            let stepped = self.step(ahead);
            #[cfg(feature = "ask-times")]
            if stepped.is_err() {
                ahead.questions.iter().for_each(|of| of.tell(self.stood.0));
            }
            stepped?;
        }
    }

    /// The answers of the node itself to `asks`.
    fn straight(&mut self, asks: &[Message]) -> io::Result<Vec<Message>> {
        let answer = |answer| match answer {
            Message::Headers(_)
            | Message::Body(_)
            | Message::Light(_)
            | Message::Missing(_)
            | Message::Relays(_)
            | Message::Final(_)
            | Message::Ran(_)
            | Message::Asset(_)
            | Message::Contract(_)
            | Message::Program(_) => Some(answer),
            _ => None,
        };
        // A few at a time are sent before the first is answered: a node answers in the order it is asked, and one
        // answer awaited before the next question cost a block a round trip, most of a first reading's time.
        let mut answers = Vec::with_capacity(asks.len());
        for asks in asks.chunks(ASKED) {
            for ask in asks {
                self.seal.send(&mut self.stream, &ask.encode())?;
            }
            for _ in asks {
                let asked = Instant::now();
                answers.push(loop {
                    if let Some(answer) = self.heard(None)?.and_then(&answer) {
                        break answer;
                    }
                    timely(asked)?;
                });
            }
        }
        Ok(answers)
    }

    /// `Interrupted` if this side stops the reading.
    fn going(&self) -> io::Result<()> {
        if self.halt.is_some_and(|halt| halt()) { Err(ErrorKind::Interrupted.into()) } else { Ok(()) }
    }

    /// Takes the next that comes for the questions `ahead`, each wrapped for a path and answered by its last, which only
    /// this end can open, asked for part by part. One is slow once nothing comes for any of them for `SLOW`: it goes once
    /// more by the same first relay and two others drawn anew, which stand as the path from then on, and the first part to
    /// come whole is taken: a stalled relay stalls one way, not the following. So does one that spoils an answer, whose
    /// question is asked anew once. One whose last lacks a block is asked anew by another last, for as long as there is
    /// one ([`Node::further`]). Given up once nothing comes for `SPENT` more with a relay to go on by. A way whose answers
    /// come slower than `LEAST` is left like one that is silent, and a last that cut an answer short of a block that had
    /// room in it is asked no more.
    fn step(&mut self, ahead: &mut Ahead) -> io::Result<()> {
        // The first waits no more: the wallet can take nothing before it.
        if let Some(first) = ahead.questions.front_mut().filter(|of| of.whole.is_none() && of.tries.is_empty()) {
            self.part(first)?;
        }
        // What came while the wallet took blocks is on the stream, and what one answer waits behind another is not slow.
        let (came, next, once) = (ahead.came, self.next, self.once);
        let ways = once || !self.others.is_empty();
        // One question alone waits for its way there and back whatever the line: only of several is the rate its relays'.
        let (began, several) = (Instant::now(), ahead.questions.iter().filter(|of| !of.tries.is_empty()).count() > 1);
        let left = |of: &Question| {
            let since = came.map_or(of.asked, |came| came.max(of.asked));
            (if of.again { SPENT } else { SLOW }).saturating_sub(since.elapsed())
        };
        let open = ahead.questions.iter_mut().filter(|of| !of.tries.is_empty() && (!of.again || next));
        // Waited for with none of it taken, so a stall that ends the wait leaves no message half read.
        if let Some(arrives) = self.arrives.filter(|_| ways)
            && let Some(slow) = open.min_by_key(|of| left(of))
            && !arrives(&self.stream, left(slow))?
        {
            return if slow.again || once { Err(ErrorKind::TimedOut.into()) } else { self.anew(slow) };
        }
        // Begun, a chunk is whole soon: the first relay could give it a byte at a time, never silent.
        let said = self.heard(self.arrives.map(|_| Instant::now() + SPENT))?;
        if several && ahead.pace.slow(began.elapsed()) && ways {
            ahead.left = true;
            match ahead.questions.iter_mut().find(|of| !of.tries.is_empty()) {
                Some(first) if !(once || first.again && next) => self.anew(first)?,
                _ => return Err(ErrorKind::TimedOut.into()),
            }
        }
        let by = |back| {
            let by = |of: &Question| of.tries.iter().position(|way| way.asking.id() == back);
            ahead.questions.iter().enumerate().find_map(|(at, of)| Some((at, by(of)?)))
        };
        let (at, way, said) = match said {
            // The first relay has no room for a question now, whoever comes after it: the next kept one may.
            Some(Message::Refused(id, _)) if id == [0; 64] => return Err(ErrorKind::ResourceBusy.into()),
            Some(Message::Back(back, n, chunk)) if let Some((at, way)) = by(back) => {
                (at, way, Message::Back(back, n, chunk))
            }
            #[cfg(feature = "ask-times")]
            Some(Message::Back(back, ..)) => {
                eprintln!("ASKTIMES late {back} {:.2}", unix());
                return timely(ahead.waited);
            }
            _ => return timely(ahead.waited),
        };
        ahead.came = Some(Instant::now());
        let question = &mut ahead.questions[at];
        // A chunk no honest path sends puts that way out; the question fails once no way is left, nor a second.
        let part = match question.tries[way].take(said) {
            Ok(Some(part)) => part,
            Ok(None) => return Ok(()),
            Err(e) => {
                question.tries[way].faulty = true;
                if question.tries.len() == 1 {
                    self.anew(question)?;
                }
                return if question.tries.iter().all(|of| of.faulty) {
                    Err(Error::new(e.kind(), SPOILT))
                } else {
                    Ok(())
                };
            }
        };
        #[cfg(feature = "ask-times")]
        question.tell(self.stood.0);
        ahead.waited = Instant::now();
        let last = *question.tries[way].by.last().ok_or(ErrorKind::InvalidData)?;
        // Of the blocks alone: what fills a chunk behind them is not counted.
        ahead.pace.bytes += part.len();
        match question.answers.take(&part, question.asks.len()) {
            Ok(Some(whole)) => {
                // A last relay answers each question, a block it lacks by saying so, until the next answer has no room.
                // Without this one that gave a block at a time would cost a way there and back for each.
                if let Some((by, end)) = question.cut.take()
                    && matches!(whole[0], Message::Body(_))
                    && peer::follows(end, &peer::joined(&whole[..1]))
                {
                    if once {
                        return Err(ErrorKind::InvalidData.into());
                    }
                    if self.path.last().is_some_and(|(name, _)| *name == by)
                        && let Some(path) = self.ended(by)
                    {
                        self.path = path;
                    }
                }
                let end = question.answers.wanted();
                if let Some(path) = self.further(last, &question.asks, &whole) {
                    (self.path, question.answers) = (path, peer::Answers::by(end.1));
                } else {
                    return self.kept(ahead, at, whole, (last, end));
                }
            }
            Ok(None) => {}
            Err(e) => {
                self.path = self.redrawn().filter(|_| !question.spoilt).ok_or(e)?;
                (question.answers, question.spoilt) = (peer::Answers::by(question.answers.wanted().1), true);
            }
        }
        // With as much held as may be, the parts of all but the first wait until it is their turn.
        if at > 0 && ahead.held() >= HELD {
            ahead.questions[at].tries.clear();
            return Ok(());
        }
        self.part(&mut ahead.questions[at])
    }

    /// Keeps the answers `whole` to the question at `at`, which end at `cut`. They hold as many blocks as fit: the rest are
    /// asked for now and not once the wallet comes to them, or all it asked for after them would wait a way there and back.
    fn kept(&mut self, ahead: &mut Ahead, at: usize, whole: Vec<Message>, cut: Cut) -> io::Result<()> {
        let (question, many) = (&mut ahead.questions[at], whole.len());
        let short = matches!(question.asks[..], [Message::GetBody(_), ..]) && many < question.asks.len();
        question.tries.clear();
        (question.answers, question.whole) = (peer::Answers::by(cut.1.1), Some((whole, cut)));
        if short && ahead.room() {
            let rest = ahead.questions[at].asks.split_off(many);
            self.put(ahead, at + 1, rest, Some(cut))?;
        }
        Ok(())
    }

    /// Asks for the next part of `question`'s answers by the path as it stands.
    fn part(&mut self, question: &mut Question) -> io::Result<()> {
        question.tries = vec![self.by_path(&question.asks, question.answers.wanted())?];
        (question.asked, question.again) = (Instant::now(), false);
        Ok(())
    }

    /// Asks for the same part by the path drawn anew ([`Node::redrawn`]), if there is one. Where another question had it
    /// drawn anew since this one went, by that.
    fn anew(&mut self, question: &mut Question) -> io::Result<()> {
        (question.asked, question.again) = (Instant::now(), true);
        if self.stands(question) {
            let Some(path) = self.redrawn() else { return Ok(()) };
            self.path = path;
        }
        question.tries.push(self.by_path(&question.asks, question.answers.wanted())?);
        Ok(())
    }

    /// Whether `question` was last asked by the path as it stands, or waits to be.
    fn stands(&self, question: &Question) -> bool {
        question.tries.last().is_none_or(|way| way.by.iter().eq(self.path.iter().map(|(name, _)| name)))
    }

    /// Sends `asks` wrapped for the path as it stands, for the part of their answers that is `wanted`.
    fn by_path(&mut self, asks: &[Message], wanted: peer::Wanted) -> io::Result<Asked> {
        self.asked += 1;
        for (were, (name, _)) in [&mut self.middles, &mut self.lasts].into_iter().zip(self.path.iter().skip(1)) {
            if !were.contains(name) {
                were.push(*name);
            }
        }
        let lot = hash(Tag::Route, &[&self.lot[..], &self.asked.to_le_bytes()]);
        let (asking, packet) = peer::Asking::new(&self.path, asks, wanted, &lot).ok_or(ErrorKind::InvalidData)?;
        self.seal.send(&mut self.stream, &packet.encode())?;
        Ok(Asked {
            asking,
            by: self.path.iter().map(|(name, _)| *name).collect(),
            faulty: false,
            #[cfg(feature = "ask-times")]
            times: Times { drawn: self.stood.1, left: unix(), came: None },
        })
    }

    /// The path with another last, if `lacked`, which gave `answers` to `asks`, lacks a block of them: a node keeps the
    /// newest blocks alone unless it is an archive node. `None` if none is left that may be it ([`last`]). What a token
    /// or a program is every node of the chain knows or none does, so no other is shown that a wallet asks for it.
    fn further(&mut self, lacked: route::Name, asks: &[Message], answers: &[Message]) -> Option<Vec<route::Hop>> {
        let lacks = |(ask, answer): (&Message, &Message)| {
            matches!(answer, Message::Missing(_)) && !matches!(ask, Message::GetAsset(_) | Message::GetProgram(_))
        };
        asks.iter().zip(answers).any(lacks).then(|| self.ended(lacked)).flatten()
    }

    /// The path with another last than `left`, which is asked no more by this link: as it stands if that is another
    /// already. `None` if there is none.
    fn ended(&mut self, left: route::Name) -> Option<Vec<route::Hop>> {
        self.lacking.push(left);
        // Another question had it drawn anew since this one went: one relay that lacks blocks costs one other, not one for
        // each question it was asked.
        if self.path.last().is_some_and(|(name, _)| !self.lacking.contains(name)) {
            return Some(self.path.clone());
        }
        let [first, middle, _] = <[route::Hop; 3]>::try_from(self.path.clone()).ok()?;
        let lot = hash(Tag::Route, &[&self.lot[..], &self.asked.to_le_bytes(), b"further"]);
        let lot = std::array::from_fn(|i| lot[i]);
        let end = last(&self.others, &self.since, [&self.middles, &self.lacking], &lot)?;
        Some(vec![first, middle, (keys::node_name(&end.key), end.route)])
    }

    /// The path's first relay, a middle the stalled path did not have, and a last that was no middle of this link;
    /// `None` if no such two are known. So the second shares no link with the first, either way, and no relay sees both
    /// ends across a link's askings: a middle, which knows the first relay, never takes the last place, where the
    /// question is read, nor a last the middle's, and the last may stay last, where it learns nothing new.
    fn redrawn(&mut self) -> Option<Vec<route::Hop>> {
        let named = |notice: &Notice| keys::node_name(&notice.key);
        let [first, stalled, _] = <[route::Hop; 3]>::try_from(self.path.clone()).ok()?;
        let lot = |of: &[u8]| -> [u8; 32] {
            let lot = hash(Tag::Route, &[&self.lot[..], &self.asked.to_le_bytes(), b"again", of]);
            std::array::from_fn(|i| lot[i])
        };
        let (for_middle, for_last) = (lot(b"middle"), lot(b"last"));
        let were = [&self.middles[..], &self.lasts, &self.lacking];
        let [middle, end] = again(&self.others, &self.since, stalled.0, were, &for_middle, &for_last)?;
        #[cfg(feature = "ask-times")]
        {
            self.stood.1 = unix();
        }
        Some(vec![first, (named(&middle), middle.route), (named(&end), end.route)])
    }

    /// Stamps `tx` for relay, which takes about a second, and sends it to the node, wrapped for a path if the
    /// node names one: `randomness` must be fresh and secret. The node does not say whether
    /// it took it: the transaction shows in the chain once it is mined. So that the link is not closed under a
    /// transaction still on its way, this then asks for a block there is not and waits for the answer.
    ///
    /// # Errors
    /// If the stream fails, as it does when the node drops the sender of a transaction no honest wallet makes.
    pub fn send(&mut self, tx: Tx, randomness: [u8; 32]) -> io::Result<()> {
        let nonce = mempool::stamp(&tx);
        self.stamped(tx, nonce, randomness)
    }

    /// As [`Node::send`], with the stamp found already: finding it takes seconds, in which a link says nothing.
    ///
    /// # Errors
    /// As for [`Node::send`].
    pub fn stamped(&mut self, tx: Tx, nonce: u64, randomness: [u8; 32]) -> io::Result<()> {
        let (id, private) = (tx.id(), tx.shielded());
        let stem = Message::Stem(Box::new(tx), nonce).encode();
        self.by.clear();
        // By three relays the chain registers, drawn by the wallet and joined by it: no node it talks to picks the
        // path, and a key no bond stands for is no relay. There is no quiet second way: a path the node named could
        // be its own, and a transaction sent to it as it is ties the payment to this wallet's address.
        if self.direct {
            self.seal.send(&mut self.stream, &stem)?;
            // A node that does not take it says so before it answers the question after it.
            let answer = self.ask(&Message::GetBlock([0; 64]), |answer| match answer {
                Message::Missing(_) => Some(None),
                Message::Refused(refused, why) if refused == id => Some(Some(why)),
                _ => None,
            })?;
            // The node's words are printed: printable ASCII alone, so they write no line or escape of their own.
            let why = |why: String| why.chars().filter(|c| c.is_ascii_graphic() || *c == ' ').collect::<String>();
            let refused =
                |text| Error::other(format!("the node did not take the payment, which may still be sent: {text}"));
            return answer.map_or(Ok(()), |text| Err(refused(why(text))));
        }
        // A first relay that has no room for it, or is not reached, took nothing: another path is drawn without it.
        let mut passed = vec![];
        loop {
            let tries = u8::try_from(passed.len()).unwrap_or(u8::MAX);
            let lot = hash(Tag::Route, &[&randomness, b"first", &[tries]])[..32].try_into().unwrap_or(randomness);
            let path = self.drawn_but(&lot, &passed)?;
            #[cfg(feature = "ask-times")]
            let began = unix();
            let gone = went(&path, &stem, private, &lot, self.proxy.as_deref());
            #[cfg(feature = "ask-times")]
            {
                let name = keys::node_name(&path[0].key);
                let [first, tx] = [&name[..], &id[..]].map(|b| b.first_chunk().map_or(0, |b| u32::from_be_bytes(*b)));
                eprintln!("ASKTIMES hand {began:.3} {:.3} {first:08x} {tx:08x}", unix());
            }
            match gone {
                Err(e) if untaken(&e) && passed.len() + 1 < FIRSTS => passed.push(keys::node_name(&path[0].key)),
                Err(e) if untaken(&e) => return Err(Error::other(format!("{UNTAKEN} ({e})"))),
                Err(e) => return Err(e),
                Ok(()) => {
                    self.by = path.iter().map(|notice| keys::node_name(&notice.key)).collect();
                    return Ok(());
                }
            }
        }
    }

    /// Three registered relays, drawn at random from the notices the node gave as the wallet followed it that the
    /// chain stands behind, the first by its age ([`first`]). An error if there are not three.
    ///
    /// # Errors
    /// [`UNWRAPPED`] if no such three are known.
    pub fn drawn(&mut self, randomness: &[u8; 32]) -> io::Result<Vec<Notice>> {
        self.drawn_but(randomness, &[])
    }

    /// As [`Node::drawn`], with none of the relays named `but`, which took nothing: with too few beside them it is they
    /// that are missing, so the error is [`UNTAKEN`], which tells no one to send by the node.
    fn drawn_but(&self, randomness: &[u8; 32], but: &[[u8; 32]]) -> io::Result<Vec<Notice>> {
        let mut notices = backed(self.notices.clone(), &self.relays);
        notices.retain(|notice| !but.contains(&keys::node_name(&notice.key)));
        let path = first(notices, &self.firsts, &self.since, self.height, randomness);
        if path.len() == 3 { Ok(path) } else { Err(Error::other(if but.is_empty() { UNWRAPPED } else { UNTAKEN })) }
    }

    /// Sends `message` and waits for the answer `wanted` picks; anything else the node says meanwhile is passed
    /// over.
    fn ask<T>(&mut self, message: &Message, wanted: impl Fn(Message) -> Option<T>) -> io::Result<T> {
        self.seal.send(&mut self.stream, &message.encode())?;
        let asked = Instant::now();
        loop {
            if let Some(wanted) = self.heard(None)?.and_then(&wanted) {
                return Ok(wanted);
            }
            timely(asked)?;
        }
    }

    /// The node's next message, or `None` for one this end answers itself: its question about this side's chain,
    /// answered with no headers, and the protocol it runs. It fails if the message is not whole at the time `by`.
    fn heard(&mut self, by: Option<Instant>) -> io::Result<Option<Message>> {
        let said = self.open.receive(&mut Within { stream: &mut self.stream, by })?;
        match Message::decode(&said).ok_or(ErrorKind::InvalidData)? {
            // Asked of every link as it opens; a client is asked nothing after, and a relay ends the link of one that
            // speaks of its chain.
            Message::GetHeaders(_) if self.client => {}
            Message::GetHeaders(_) => self.seal.send(&mut self.stream, &Message::Headers(vec![]).encode())?,
            Message::Am(_, _, protocol) => self.speaks(protocol),
            answer => return Ok(Some(answer)),
        }
        Ok(None)
    }

    /// Takes the protocol the node runs. One that reads padded messages gets them: what the wallet sends, a payment
    /// above all, shows only its size class.
    fn speaks(&mut self, protocol: u32) {
        self.protocol = protocol;
        if protocol >= peer::STEPS {
            self.seal.steps();
        }
    }
}

/// The nodes that proved their names on a link of this program ([`Node::pinned`]) and by their last word run a newer
/// protocol than it.
static NEWER: Mutex<Vec<[u8; 32]>> = Mutex::new(vec![]);

/// Whether this wallet is out of date: of `bonded`, the relays registered and the coins each counts
/// ([`Ledger::bonded_now`]), one of the nodes `named` when the wallet was started, or any two, proved their names on
/// links of this program and run a newer protocol. One other relay's word is not taken: a relay may claim any
/// protocol, and a bond is open to anybody.
#[must_use]
pub fn outdated(bonded: &[([u8; 32], u64)], named: &[[u8; 32]]) -> bool {
    let newer = NEWER.lock().unwrap_or_else(PoisonError::into_inner);
    let says: Vec<_> = bonded.iter().map(|(name, _)| name).filter(|name| newer.contains(name)).collect();
    says.len() > 1 || says.iter().any(|name| named.contains(name))
}

/// How long a question waits for its answer while the node says other things, each of which starts the stream's own
/// limit again.
const ANSWER: Duration = Duration::from_secs(60);

/// What a reading says that needs a block older than those a node keeps.
const LACKS: &str = "a block this wallet needs is no longer kept there";
/// What [`Node::follow`] says of a node whose chain ends before the ledger's.
pub(crate) const BEHIND: &str = "the node is behind this wallet's view of the chain";
/// What [`Node::follow`] says, once relays make the blocks, of a ledger whose last block is too old by the clock to go
/// on from by votes (`chain::outlived`), to a node that has a later one.
pub const AWAY: &str = "this wallet's last block is too old to go on from by the relays' votes";

/// The failure of a chain that does not go through the release's block.
fn other_chain() -> Error {
    Error::new(ErrorKind::InvalidData, "the node's chain is not the one this program knows")
}

/// What a reading says when a relay on the path changed an answer: whoever gave it is not at fault.
pub const SPOILT: &str = "an answer was changed on its way";

/// How long a question by relays waits for the next of its answer before it is asked again by another way.
const SLOW: Duration = Duration::from_secs(3);

/// How long a question by relays waits once it was asked again, before the wallet goes on by the next first relay it
/// keeps: both ways go by the same one, which may be past its limit or stalled. Provisional.
const SPENT: Duration = Duration::from_secs(10);

/// The least bytes a second the answers to several questions by relays come at, what fills their chunks not counted,
/// before the wallet goes another way: a quarter of what a line of 1 Mbit/s carries. A relay that gives one chunk just
/// before each `SLOW` is under it. Provisional, until it is measured on the network.
const LEAST: u128 = 31_250;

/// What the answers to several questions came at while they were waited for, over `SPENT` of waiting at a time. The time
/// this side takes over the blocks is not in it.
#[derive(Default)]
struct Pace {
    waited: Duration,
    bytes: usize,
}

impl Pace {
    /// Counts a wait of `waited`, and says whether the answers come slower than `LEAST`.
    fn slow(&mut self, waited: Duration) -> bool {
        self.waited += waited;
        if self.waited < SPENT {
            return false;
        }
        let Pace { waited, bytes } = std::mem::take(self);
        (bytes as u128) * 1_000 < LEAST * waited.as_millis()
    }
}

/// A stream read until the time `by`, if there is one: a wait of its own for each read never ends one that is given a
/// byte at a time.
struct Within<'a, S> {
    stream: &'a mut S,
    by: Option<Instant>,
}

impl<S: Read> Read for Within<'_, S> {
    fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
        if self.by.is_some_and(|by| Instant::now() >= by) {
            return Err(ErrorKind::TimedOut.into());
        }
        self.stream.read(into)
    }
}

/// Whether bytes from the other end arrive on `stream` within `within`, none of them taken: a wait that a stalled
/// answer ends without leaving half a message read.
///
/// # Errors
/// If the stream fails or the other end closed it.
pub fn arrives(stream: &TcpStream, within: Duration) -> io::Result<bool> {
    let before = stream.read_timeout()?;
    stream.set_read_timeout(Some(within.max(Duration::from_millis(1))))?;
    let peeked = stream.peek(&mut [0]);
    stream.set_read_timeout(before)?;
    match peeked {
        Ok(0) => Err(ErrorKind::UnexpectedEof.into()),
        Ok(_) => Ok(true),
        Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => Ok(false),
        Err(e) => Err(e),
    }
}

/// The block of an answer to `GetBody`.
pub(crate) fn body(answer: Message) -> io::Result<state::Block> {
    match answer {
        Message::Body(block) => Ok(*block),
        // Nothing of the chain is in doubt, so the ledger stands and goes on by whoever keeps the block.
        Message::Missing(_) => Err(Error::new(ErrorKind::NotFound, LACKS)),
        _ => Err(ErrorKind::InvalidData.into()),
    }
}

/// The headers of a day of relays' blocks, one each ten seconds: some 3 MB. Provisional.
const APART: usize = 8_640;

/// A header to hash: RandomX's key, the bytes hashed, the header, and where the hash is told.
type Job<'a> = ([u8; 32], [u8; chain::BLOB], &'a chain::Header, mpsc::Sender<[u8; 32]>);

/// Where the answers to a question end: the relay that gave them, the path's last, and how many bytes they are, in parts
/// of how many chunks.
type Cut = (route::Name, peer::Wanted);

/// The bytes of answers held, whole or in part, past which only the first question's are asked for: the wallet then holds
/// these, one answer of the longest and a part for each other question at most. Blocks of 20 MB come alone, and of small
/// ones hundreds wait. Provisional.
const HELD: usize = if cfg!(test) { 1 << 20 } else { 8 << 20 };

/// Questions on their way at once, answered in this order whichever answer comes first.
struct Ahead {
    questions: VecDeque<Question>,
    /// When the last chunk of any of them came.
    came: Option<Instant>,
    /// Since when one is waited for, or the last part came whole.
    waited: Instant,
    pace: Pace,
    /// Whether a way was left because its answers came too slowly.
    left: bool,
}

impl Ahead {
    /// Whether one more question may go: under [`AHEAD`] are not whole, and under [`HELD`] bytes are held.
    fn room(&self) -> bool {
        self.questions.iter().filter(|of| of.whole.is_none()).count() < AHEAD && self.held() < HELD
    }

    /// The bytes of the answers that wait to be taken, and of the parts of those not whole.
    fn held(&self) -> usize {
        self.questions
            .iter()
            .map(|of| of.whole.as_ref().map_or(of.answers.wanted().0, |(_, (_, (bytes, _)))| *bytes))
            .sum()
    }
}

impl Default for Ahead {
    fn default() -> Self {
        let (pace, waited) = (Pace::default(), Instant::now());
        Self { questions: VecDeque::new(), came: None, waited, pace, left: false }
    }
}

/// What is asked at once, and what came of its answers.
struct Question {
    asks: Vec<Message>,
    answers: peer::Answers,
    /// The ways its next part was asked by, two at most: none once it is whole, or while it waits to be the first.
    tries: Vec<Asked>,
    /// When it last was.
    asked: Instant,
    /// Whether that part was asked for by a second way.
    again: bool,
    /// Whether its answers were spoilt once.
    spoilt: bool,
    /// Where the answers ended whose rest this asks for.
    cut: Option<Cut>,
    whole: Option<(Vec<Message>, Cut)>,
}

impl Question {
    /// `asks`, each part of their answers in `most` chunks at most.
    fn new(asks: Vec<Message>, most: u32) -> Self {
        let (answers, asked) = (peer::Answers::by(most), Instant::now());
        Self { asks, answers, tries: vec![], asked, again: false, spoilt: false, cut: None, whole: None }
    }

    #[cfg(feature = "ask-times")]
    fn tell(&self, stood: f64) {
        self.tries.iter().for_each(|way| way.tell(stood));
    }
}

/// One asking of a question by one path: what opens its answer, and what of it came.
pub(crate) struct Asked {
    asking: peer::Asking,
    /// The path's relays, whose last reads the question.
    by: Vec<route::Name>,
    faulty: bool,
    #[cfg(feature = "ask-times")]
    times: Times,
}

impl Asked {
    /// Takes what the first relay said of this question's answer ([`peer::Asking::take`]): nothing more once the way
    /// was found faulty.
    fn take(&mut self, said: Message) -> io::Result<Option<Vec<u8>>> {
        if self.faulty {
            return Ok(None);
        }
        #[cfg(feature = "ask-times")]
        {
            let now = unix();
            self.times.came = Some((self.times.came.map_or(now, |(first, _)| first), now));
        }
        self.asking.take(said)
    }

    /// One line on standard error, its first word in no other: the relays in path order, when they were drawn, when
    /// the link to the first stood, when the question left and when its answer's first and last chunk came, as Unix
    /// times, or `-` for what did not come.
    #[cfg(feature = "ask-times")]
    fn tell(&self, stood: f64) {
        let hex = |name: &route::Name| {
            name.iter().fold(String::new(), |mut text, byte| {
                let _ = std::fmt::Write::write_fmt(&mut text, format_args!("{byte:02x}"));
                text
            })
        };
        let names: Vec<String> = self.by.iter().map(hex).collect();
        let (first, last) = self
            .times
            .came
            .map_or(("-".into(), "-".into()), |(first, last)| (format!("{first:.2}"), format!("{last:.2}")));
        let Times { drawn, left, .. } = self.times;
        eprintln!(
            "ASKTIMES {} {} drawn {drawn:.2} stood {stood:.2} left {left:.2} first {first} last {last}",
            self.asking.id(),
            names.join(" ")
        );
    }
}

/// What [`Asked::tell`] tells.
#[cfg(feature = "ask-times")]
struct Times {
    drawn: f64,
    left: f64,
    came: Option<(f64, f64)>,
}

/// Now, as a Unix time.
#[cfg(feature = "ask-times")]
#[must_use]
pub fn unix() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0.0, |since| since.as_secs_f64())
}

/// Whether a question asked at `asked` may still wait for its answer.
///
/// # Errors
/// `TimedOut` once a question asked at `asked` has waited `ANSWER`.
fn timely(asked: Instant) -> io::Result<()> {
    if asked.elapsed() < ANSWER { Ok(()) } else { Err(ErrorKind::TimedOut.into()) }
}

impl Node<TcpStream> {
    /// Asks the node for the relays' words on public payments and hands `then` all it says from there on, until
    /// `then` gives `None`; what it gives otherwise are payments the node is asked for. Ends at once with a node of a
    /// protocol before them, and on a client's link, which a relay tells none.
    ///
    /// # Errors
    /// If the stream fails, or the node says nothing for `SILENT`.
    pub fn listen(&mut self, mut then: impl FnMut(Message) -> Option<Vec<Digest>>) -> io::Result<()> {
        if self.client || self.protocol < peer::LOCKS {
            return Ok(());
        }
        self.stream.set_read_timeout(Some(SILENT))?;
        self.seal.send(&mut self.stream, &Message::GetLocks.encode())?;
        let mut said = Instant::now();
        loop {
            let heard = self.heard(None)?;
            // A node drops a link that says nothing. Looked at whenever it speaks: at each block, or its own quiet.
            if said.elapsed() >= QUIET {
                self.seal.send(&mut self.stream, &Message::Quiet.encode())?;
                said = Instant::now();
            }
            let Some(message) = heard else { continue };
            let Some(asks) = then(message) else { return Ok(()) };
            for id in asks {
                self.seal.send(&mut self.stream, &Message::GetTx(id).encode())?;
            }
        }
    }
}

/// How long a node listened to may say nothing: four times as long as it lets pass between two messages.
const SILENT: Duration = Duration::from_mins(20);

/// How long this end says nothing to a node it listens to or reads from.
const QUIET: Duration = Duration::from_secs(60);

#[cfg(test)]
mod tests {
    use super::*;

    /// A question as the relays have it: its number, what it asks, and its answer in chunks.
    type Asked = (u64, Vec<Message>, Vec<(u32, Vec<u8>)>);
    /// A wallet's end of a link, and the four relays.
    type Linked = (Node<TcpStream>, [route::Hop; 4]);

    /// The next question that comes to the relays `nodes`, all of a path at once: its number, what it asks and its answer
    /// in chunks for the wallet: that they have no such thing, as many headers as the first byte asked from, by tens, or
    /// blocks, of which one asked for by an ID that begins with 1 comes alone, or as many relays as one answer names,
    /// which have no room behind another.
    fn asked(nodes: &[route::Keys], open: &mut Open, stream: &mut TcpStream) -> Asked {
        let (id, mut packet) = loop {
            if let Some(Message::Ask(id, packet)) = Message::decode(&open.receive(stream).unwrap()) {
                break (id, packet);
            }
        };
        let mut backs = vec![];
        loop {
            let opened = nodes.iter().find_map(|node| node.peel(&packet, route::Kind::Ask));
            match opened.expect("a layer of one of them") {
                (route::Peeled::Next(_, on), back, _) => (packet, ()) = (on, backs.push(back)),
                (route::Peeled::Last(bytes), back, _) => {
                    let (from, asks) = peer::asked(&bytes).unwrap();
                    let lacks = |ask: &Message| match ask {
                        Message::GetAsset(id) => Message::Missing(*id),
                        Message::GetHeaders(from) => {
                            Message::Headers(vec![state::genesis().header; 10 * usize::from(from[0][0])])
                        }
                        Message::GetBody(_) => Message::Body(Box::new(state::genesis())),
                        Message::GetNewest => Message::Final(Box::new(peer::Final {
                            after: (10, [1; 64]),
                            block: [2; 64],
                            round: 0,
                            votes: vec![([1; 32], Box::new([0; peer::AM_SIGNATURE]))],
                        })),
                        Message::GetRelays => {
                            let place = std::net::SocketAddr::from(([10, 0, 0, 1], 1));
                            let (key, signature) = (Box::new([1; peer::AM_KEY]), Box::new([0; peer::AM_SIGNATURE]));
                            let one = Notice { key, bond: [1; 64], place, route: [1; route::KEY], time: 0, signature };
                            Message::Relays(vec![one; peer::RELAYS])
                        }
                        _ => panic!("not asked here"),
                    };
                    let alone = matches!(asks[0], Message::GetBody(id) if id[0] == 1)
                        || matches!(asks[..], [_, Message::GetRelays]);
                    let given = asks.iter().take(if alone { 1 } else { asks.len() });
                    let answers = peer::joined(&given.map(lacks).collect::<Vec<_>>());
                    let chunks = (0..).zip(route::answer(&back, &peer::part(&answers, from)).unwrap());
                    let covered = chunks.map(|(n, mut chunk)| {
                        backs.iter().rev().for_each(|back| back.cover(n, &mut chunk));
                        (n, chunk)
                    });
                    return (id, asks, covered.collect());
                }
            }
        }
    }

    /// Four relays at one listener, and a wallet's link to be made to the first with a path by three of them.
    fn four() -> (std::net::TcpListener, Vec<route::Keys>, impl FnOnce() -> Linked) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let place = listener.local_addr().unwrap();
        let notices = [1, 2, 3, 4].map(|i| Notice {
            key: Box::new(*keys::Identity::new([i; 32]).key()),
            bond: [i; 64],
            place,
            route: route::Keys::new([i; 64], [i; 32]).public(),
            time: 0,
            signature: Box::new([0; peer::AM_SIGNATURE]),
        });
        let hops = notices.each_ref().map(|notice| (keys::node_name(&notice.key), notice.route));
        let nodes: Vec<_> = (1..).zip(&hops).map(|(i, (name, _))| route::Keys::new([i; 64], *name)).collect();
        let link = move || {
            let stream = TcpStream::connect(place).unwrap();
            // So that a wallet that does not ask again fails here and does not hang.
            stream.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
            let mut node = Node::connect(stream, [5; 64]).unwrap();
            node.since = (1..).zip(&hops).map(|(i, (name, _))| (*name, [i; keys::T_ADDR], 0)).collect();
            (node.path, node.others) = (hops[..3].to_vec(), notices[1..].to_vec());
            node.arrives = Some(arrives);
            (node, hops)
        };
        (listener, nodes, link)
    }

    #[test]
    fn a_header_of_the_greatest_height_is_read_as_any_other() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let place = listener.local_addr().unwrap();
        let last = chain::Header { height: u64::MAX, prev: [7; 64], ..state::genesis().header };
        let said = Message::Headers(vec![last.clone()]).encode();
        let other = std::thread::spawn(move || {
            let mut stream = listener.accept().unwrap().0;
            let (mut seal, mut open) = link::accept(&mut stream, [1; 32]).unwrap();
            while !matches!(Message::decode(&open.receive(&mut stream).unwrap()), Some(Message::GetHeaders(_))) {}
            seal.send(&mut stream, &said).unwrap();
        });
        let mut node = Node::connect(TcpStream::connect(place).unwrap(), [5; 64]).unwrap();
        let mut ledger = Ledger::new(crate::Viewer::new(&[1; 32], 1));
        ledger.end.height = 1;
        assert!(!node.behind_it(&ledger).unwrap());
        other.join().unwrap();
        // Its block is asked for, and the node is gone.
        let end: &std::sync::atomic::AtomicU64 = Box::leak(Box::default());
        node.end = Some(end);
        assert!(node.bodies(&mut ledger, &[last], 0, Some(&|_: &[u8; 32], _: &[u8]| [0; 32])).is_err());
        assert_eq!(end.load(Relaxed), u64::MAX);
    }

    #[test]
    fn answers_that_trickle_are_slow_and_those_over_a_poor_or_a_long_line_are_not() {
        // Whether the first judgement over parts of `bytes`, one after each wait of `wait`, finds them slow.
        let judged = |bytes: usize, wait: u64| {
            let (mut pace, wait) = (Pace::default(), Duration::from_millis(wait));
            while pace.waited + wait < SPENT {
                assert!(!pace.slow(wait), "not judged before `SPENT`");
                pace.bytes += bytes;
            }
            pace.slow(wait)
        };
        assert!(judged(peer::fits(1), 2_900), "a chunk just before each `SLOW`");
        assert!(judged(8 * 2_500, 2_900), "a near-empty block for each question, whatever fills their chunks");
        assert!(!judged(16 * 2_500, 525), "sixteen of them a chunk, at 1 Mbit/s");
        assert!(!judged(2 * peer::fits(1), 2_900), "two questions' answers after the longest way");
        let mut pace = Pace { waited: Duration::ZERO, bytes: 1 };
        assert!(pace.slow(SPENT) && !pace.slow(Duration::ZERO), "each stretch is judged alone");
    }

    #[test]
    fn a_message_begun_is_not_waited_for_past_its_time_however_its_bytes_come() {
        struct Drops;
        impl Read for Drops {
            fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
                std::thread::sleep(Duration::from_millis(10));
                into[0] = 0;
                Ok(1)
            }
        }
        let (began, mut whole) = (Instant::now(), [0; 1_000]);
        let by = Some(began + Duration::from_millis(100));
        let failed = Within { stream: &mut Drops, by }.read_exact(&mut whole).unwrap_err();
        assert!(failed.kind() == ErrorKind::TimedOut && began.elapsed() < Duration::from_secs(5));
        Within { stream: &mut Drops, by: None }.read_exact(&mut whole[..3]).unwrap();
    }

    /// Two questions are on their way before either is answered. The second's answer comes first and the first's never:
    /// that one alone is asked again, by another middle, and the two are read in the order asked.
    #[test]
    fn answers_are_read_in_the_order_asked_whichever_comes_first() {
        let (listener, nodes, link) = four();
        let relays = std::thread::spawn(move || {
            let mut stream = listener.accept().unwrap().0;
            let (mut seal, mut open) = link::accept(&mut stream, [1; 32]).unwrap();
            let [first, second] = [(); 2].map(|()| asked(&nodes, &mut open, &mut stream));
            let mut answer = |(id, asks, chunks): Asked, stream: &mut TcpStream| {
                for (n, chunk) in chunks {
                    seal.send(stream, &Message::Back(id, n, chunk).encode()).unwrap();
                }
                asks[0].encode()
            };
            let second = answer(second, &mut stream);
            let again = asked(&nodes, &mut open, &mut stream);
            [first.1[0].encode(), second, answer(again, &mut stream)]
        });
        let (mut node, hops) = link();
        let (mut ahead, asks) = (Ahead::default(), [7, 8].map(|n| Message::GetAsset([n; 64]).encode()));
        for (at, n) in [7, 8].into_iter().enumerate() {
            node.put(&mut ahead, at, vec![Message::GetAsset([n; 64])], None).unwrap();
        }
        for n in [7, 8] {
            let (_, answers, _) = node.first(&mut ahead).unwrap();
            assert!(matches!(answers[..], [Message::Missing(id)] if id == [n; 64]), "answer {n}");
        }
        assert!(ahead.questions.is_empty());
        assert_eq!(relays.join().unwrap(), [asks[0].clone(), asks[1].clone(), asks[0].clone()]);
        assert!(node.path[0] == hops[0] && node.path[1] != hops[1], "the same first, another middle");
    }

    /// A last relay that answers with fewer blocks than had room is asked no more, and fails a check; one whose next block
    /// had none, or that lacks it, is no less honest.
    #[test]
    fn a_last_relay_that_cuts_an_answer_short_of_what_fits_is_left_and_fails_a_check() {
        let block = peer::joined(&[Message::Body(Box::new(state::genesis()))]).len();
        let fits = peer::fits(EACH) - block;
        let run = |once: bool, before: usize, next: Message| {
            let (listener, nodes, link) = four();
            let relays = std::thread::spawn(move || {
                let mut stream = listener.accept().unwrap().0;
                let (mut seal, mut open) = link::accept(&mut stream, [1; 32]).unwrap();
                for _ in 0..2 {
                    let (id, _, chunks) = asked(&nodes, &mut open, &mut stream);
                    for (n, chunk) in chunks {
                        seal.send(&mut stream, &Message::Back(id, n, chunk).encode()).unwrap();
                    }
                }
                stream
            });
            let (mut node, hops) = link();
            node.once = once;
            let mut ahead = Ahead::default();
            node.put(&mut ahead, 0, vec![Message::GetBody([1; 64]), next], None).unwrap();
            let (asks, answers, (by, end)) = node.first(&mut ahead).unwrap();
            assert_eq!((answers.len(), by, end), (1, hops[2].0, (block, EACH)));
            assert_eq!((asks.len(), ahead.questions.len()), (1, 1), "the rest is on its way before this is taken");
            ahead.questions[0].cut = Some((by, (before, EACH)));
            let rest = node.first(&mut ahead).map(|(_, rest, _)| rest.len()).map_err(|e| e.kind());
            assert_eq!(node.path[..2], hops[..2]);
            relays.join().unwrap();
            (rest, node.path[2] == hops[2])
        };
        let body = || Message::GetBody([2; 64]);
        assert_eq!(run(false, block, body()), (Ok(1), false), "read, and another last from then on");
        assert_eq!(run(true, block, body()).0, Err(ErrorKind::InvalidData), "a check fails by it");
        assert_eq!(run(true, fits, body()).0, Err(ErrorKind::InvalidData), "the next had fitted to the byte");
        assert_eq!(run(true, fits + 1, body()), (Ok(1), true), "a byte more than there was room for");
        assert_eq!(run(true, block, Message::GetAsset([2; 64])), (Ok(1), true), "the next is not there");
    }

    /// The last answers with the headers alone, or with the newest final block's proof, as the relays' notices have no
    /// room behind them: they are asked for on their own, and come in two parts. Once relays make the blocks, too, only
    /// those of relays the wallet knows are held.
    #[test]
    fn relays_that_have_no_room_behind_another_answer_are_asked_for_alone() {
        for final_block in [false, true] {
            let (listener, nodes, link) = four();
            let relays = std::thread::spawn(move || {
                let mut stream = listener.accept().unwrap().0;
                let (mut seal, mut open) = link::accept(&mut stream, [1; 32]).unwrap();
                [(); 3].map(|()| {
                    let (id, asks, chunks) = asked(&nodes, &mut open, &mut stream);
                    for (n, chunk) in chunks {
                        seal.send(&mut stream, &Message::Back(id, n, chunk).encode()).unwrap();
                    }
                    asks.len()
                })
            });
            let mut node = link().0;
            if final_block {
                assert_eq!(node.lacks([1; 64], 5).unwrap(), Some(7), "the fifth to the eleventh");
                assert!(node.notices.is_empty(), "none of them is registered");
            } else {
                let (headers, notices) = node.level([1; 64]).unwrap().unwrap();
                assert_eq!((headers.len(), notices.map(|notices| notices.len())), (10, Some(peer::RELAYS)));
            }
            assert_eq!(relays.join().unwrap(), [2, 1, 1]);
        }
    }

    /// As many questions go at once as may, while the answers grow from a part of one chunk to four full ones: never is
    /// more on its way than a relay has room for, nothing is asked twice, and all are read in the order asked.
    #[test]
    fn however_the_answers_grow_no_more_is_on_its_way_than_a_relay_has_room_for() {
        let (listener, nodes, link) = four();
        let relays = std::thread::spawn(move || {
            let mut stream = listener.accept().unwrap().0;
            let (mut seal, mut open) = link::accept(&mut stream, [1; 32]).unwrap();
            let (mut waiting, mut most) = (VecDeque::new(), 0_usize);
            loop {
                // Every question on its way is taken before one is answered.
                loop {
                    match arrives(&stream, Duration::from_millis(50)) {
                        Ok(true) => waiting.push_back(asked(&nodes, &mut open, &mut stream)),
                        Ok(false) => break,
                        Err(_) => return most,
                    }
                }
                most = most.max(waiting.iter().map(|(.., chunks)| chunks.len()).sum::<usize>());
                let Some((id, _, chunks)) = waiting.pop_front() else { continue };
                for (n, chunk) in chunks {
                    seal.send(&mut stream, &Message::Back(id, n, chunk).encode()).unwrap();
                }
            }
        });
        let (mut node, hops) = link();
        // Tens of headers, some 3 kB each ten.
        let grow = (1..=24).map(|n| 5 * n).chain([125; AHEAD]).collect::<Vec<u8>>();
        let (mut ahead, mut next) = (Ahead::default(), 0);
        for n in &grow {
            while ahead.questions.len() < AHEAD && next < grow.len() {
                let behind = ahead.questions.len();
                node.put(&mut ahead, behind, vec![Message::GetHeaders(vec![[grow[next]; 64]])], None).unwrap();
                next += 1;
            }
            let (_, answers, _) = node.first(&mut ahead).unwrap();
            assert!(
                matches!(&answers[..], [Message::Headers(headers)] if headers.len() == 10 * usize::from(*n)),
                "{n}"
            );
        }
        assert!(node.path == hops[..3], "no other way was tried");
        drop(node);
        assert_eq!(relays.join().unwrap(), AHEAD * EACH as usize, "as much as may be, and no more");
    }

    /// A last relay that gives every question a long answer, all of them side by side, makes the wallet hold no more than
    /// its bound, and all are read in the order asked.
    #[test]
    fn however_long_the_answers_are_no_more_is_held_than_the_bound_and_one_answer() {
        let (listener, nodes, link) = four();
        let relays = std::thread::spawn(move || {
            let mut stream = listener.accept().unwrap().0;
            let (mut seal, mut open) = link::accept(&mut stream, [1; 32]).unwrap();
            while arrives(&stream, SPENT).is_ok_and(|came| came) {
                let (id, _, chunks) = asked(&nodes, &mut open, &mut stream);
                for (n, chunk) in chunks {
                    seal.send(&mut stream, &Message::Back(id, n, chunk).encode()).unwrap();
                }
            }
        });
        let (mut node, hops) = link();
        let (mut ahead, mut most) = (Ahead::default(), 0);
        let grow = std::array::from_fn::<u8, AHEAD, _>(|n| 200 - u8::try_from(n).unwrap());
        for (at, n) in grow.into_iter().enumerate() {
            node.put(&mut ahead, at, vec![Message::GetHeaders(vec![[n; 64]])], None).unwrap();
        }
        let long = peer::joined(&[Message::Headers(vec![state::genesis().header; 2_000])]).len();
        assert!(AHEAD * long > 2 * (HELD + long), "{long} bytes an answer");
        for n in grow {
            while ahead.questions[0].whole.is_none() {
                node.step(&mut ahead).unwrap();
                most = most.max(ahead.held());
            }
            let (_, answers, _) = node.first(&mut ahead).unwrap();
            assert!(matches!(&answers[..], [Message::Headers(headers)] if headers.len() == 10 * usize::from(n)), "{n}");
        }
        assert!((HELD..HELD + long + AHEAD * peer::fits(EACH)).contains(&most), "{most} bytes held");
        assert!(node.path == hops[..3], "no other way was tried");
        drop(node);
        relays.join().unwrap();
    }
}

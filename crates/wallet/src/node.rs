//! The link to a node (spec: "Wallets"): following its chain from a checkpoint, asking it directly or by relays,
//! and sending a transaction.

use crate::relays::{again, last, untaken, went};
use crate::{FIRSTS, Ledger, PART, UNTAKEN, UNWRAPPED, Viewer, backed, first, saved_at};
use coinbase::Bonds;
use hash::{Digest, Tag, hash};
use keys::TAddr;
use link::{Open, Seal};
use peer::{Message, Notice};
use std::io::{self, Error, ErrorKind, Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tx::Tx;
use zeroize::Zeroizing;

/// The most questions sent to a node before the first is answered: few enough that they fit the buffers of a link
/// whose other end is still sending its answers, about 8 kB. A larger number is first measured against the smallest
/// socket buffer a wallet or a node runs with. An error part way leaves questions unanswered on the link, which
/// every caller then drops. By a path they are the blocks one packet asks for: 16 of the longest run of the public test
/// network's, each with its header's Monero block, are half a megabyte, so the answers of a question asked twice stay
/// under the one past which a relay drops what its link is slow to take.
pub(crate) const ASKED: usize = 16;

/// The wallet's link to the one node it asks for the chain: the encrypted link of `crates/link`, speaking the
/// messages of `crates/peer` as a peer that has no chain to give. The node sees that every block is fetched and
/// when a transaction is sent, not which notes are the wallet's. With a `path`, the node is the path's first relay
/// and the questions go wrapped through it: the relay sees the wallet and not what it reads, and the path's last
/// sees what is read and not by whom (spec: "The wallet program and a node").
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
    /// The checkpoint the chain is read to bare, `chain::CHECKPOINT` but in tests.
    pub checkpoint: Option<Checkpoint>,
    /// The last height `follow` takes, if not the node's last: for `wallet checkpoint`.
    pub until: Option<u64>,
    /// Handed the view to save every `PART` blocks of a reading, while the answer it is read from goes `SETTLED`
    /// blocks past it: a reading that does not end leaves what it took.
    pub part: Option<Keep>,
    /// The work a view must pass to be handed to `part`: that of the view the store holds, or of a chain another
    /// node gave, so a node on a chain with less work leaves the store as it is.
    pub floor: u128,
}

/// What a reading hands a view to, to be saved: [`Node::part`].
pub type Keep = Box<dyn Fn(&[u8]) + Send>;

/// A block's height, its ID, what the chain had shown of Monero by it and the hash of the state after it:
/// `chain::CHECKPOINT`.
pub type Checkpoint = (u64, Digest, [u8; chain::monero::Seen::LEN], Digest);

/// The state a wallet with no notes has after the checkpoint block, as `wallet checkpoint` writes it: on the public
/// test network the file the release carries, empty elsewhere until a release sets one.
pub(crate) const STATE: &[u8] =
    if cfg!(feature = "public-test-network") { include_bytes!("../../../release/public-test.state") } else { &[] };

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
/// made over blocks taken bare would rest on the work of the last. Then it is read again to the checkpoint, and
/// from the state there alone on to the same last block, which must come to the same chain-wide state.
///
/// # Errors
///
/// A reading's, or that the chain is shorter than [`UNDER`] blocks or the state does not read on to the chain's.
pub fn checkpoint<S: Read + Write>(
    link: impl Fn() -> io::Result<Node<S>>,
    viewer: &Viewer,
    now: impl Fn() -> u64 + Copy,
    work: impl Fn(&[u8; 32], &[u8]) -> [u8; 32],
) -> io::Result<(Ledger, u128, Zeroizing<Vec<u8>>)> {
    let read = |ledger: &mut Ledger, until| {
        let mut node = link()?;
        (node.checkpoint, node.until) = (None, until);
        node.follow(ledger, now, &work).map(|_| ())
    };
    let mut whole = Ledger::new(viewer.clone());
    read(&mut whole, None)?;
    let last = whole.end.height.saturating_sub(1);
    let height = last.checked_sub(UNDER).ok_or_else(|| Error::other("the chain is shorter than 288 blocks"))?;
    let mut there = Ledger::new(viewer.clone());
    read(&mut there, Some(height))?;
    let state = there.chained().encode();
    let mut on = Ledger::decode(viewer.clone(), &state).ok_or(ErrorKind::InvalidData)?;
    read(&mut on, Some(last))?;
    if on.chained().encode() != whole.chained().encode() {
        return Err(Error::other("the state does not read on to the chain's: nothing written"));
    }
    Ok((there, whole.end.total, state))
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
            until: None,
            part: None,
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
        ledger: &mut Ledger,
        now: impl Fn() -> u64,
        work: impl Fn(&[u8; 32], &[u8]) -> [u8; 32],
    ) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
        if let Some(checkpoint) = self.checkpoint.filter(|(height, ..)| ledger.end.height <= *height) {
            self.bare(ledger, now(), checkpoint)?;
        }
        if ledger.end.height > 0 && self.behind_it(ledger)? {
            return Err(io::Error::new(ErrorKind::WouldBlock, "the node is behind this wallet's view of the chain"));
        }
        let mut settled = None;
        loop {
            // Bare: a merged block's Monero block comes with the block. With it a day's headers are tens of megabytes
            // in one answer, of which a relay passes on the first.
            let Some(Message::Headers(headers)) = self.fetch(&[Message::GetBare(vec![ledger.end.id])])?.pop() else {
                return Err(ErrorKind::InvalidData.into());
            };
            settled = self.bodies(ledger, &headers, now(), Some(&work))?.or(settled);
            if !peer::full(&headers) || self.until.is_some_and(|until| ledger.end.height > until) {
                return Ok(settled);
            }
        }
    }

    /// The ID of the node's block at `height`, `None` if its chain is shorter: what a wallet that reads again from
    /// the first block says of the node that set it off. Bare headers from the first block, so only for that.
    ///
    /// # Errors
    /// If the stream fails or the node talks nonsense.
    pub fn at_height(&mut self, height: u64) -> io::Result<Option<Digest>> {
        let mut ask = vec![];
        loop {
            let Some(Message::Headers(headers)) = self.fetch(&[Message::GetBare(ask)])?.pop() else {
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
    /// chain that left the ledger's. Asked bare, so a node that agrees costs only its new headers' bytes.
    fn behind_it(&mut self, ledger: &Ledger) -> io::Result<bool> {
        let mut ask = ledger.end.id;
        loop {
            let Some(Message::Headers(headers)) = self.fetch(&[Message::GetBare(vec![ask])])?.pop() else {
                return Err(ErrorKind::InvalidData.into());
            };
            // On the ledger's chain: it holds the last block, or the walk found it ends below.
            let Some(last) = headers.last() else { return Ok(ask != ledger.end.id) };
            if ask == ledger.end.id && headers[0].prev == ledger.end.id {
                return Ok(false);
            }
            if last.height + 1 >= ledger.end.height {
                return Ok(false);
            }
            if !peer::full(&headers) {
                return Ok(true);
            }
            ask = last.id();
        }
    }

    /// Takes the blocks up to the built-in checkpoint without their work: first every header to it, bare, which
    /// must chain to its ID before any body is asked for, then the bodies. A node whose chain does not reach it is
    /// one to leave; there is no reading without it.
    fn bare(&mut self, ledger: &mut Ledger, now: u64, (height, id, seen, _): Checkpoint) -> io::Result<()> {
        let want = usize::try_from(height + 1 - ledger.end.height).map_err(|_| ErrorKind::InvalidData)?;
        let (mut headers, mut prev) = (Vec::<chain::Header>::new(), ledger.end.id);
        while headers.len() < want {
            let Some(Message::Headers(more)) = self.fetch(&[Message::GetBare(vec![prev])])?.pop() else {
                return Err(ErrorKind::InvalidData.into());
            };
            if more.is_empty() {
                return Err(ErrorKind::InvalidData.into());
            }
            for header in more.into_iter().take(want - headers.len()) {
                if header.height != 0 && header.prev != prev {
                    return Err(ErrorKind::InvalidData.into());
                }
                prev = header.id();
                headers.push(header);
            }
        }
        if prev != id {
            return Err(io::Error::new(ErrorKind::InvalidData, "the node's chain is not the one this program knows"));
        }
        self.bodies(ledger, &headers, now, None::<&fn(&[u8; 32], &[u8]) -> [u8; 32]>)?;
        ledger.end = ledger.end.clone().seen(chain::monero::Seen::decode(&seen));
        Ok(())
    }

    /// Takes the blocks of the bare `headers`, each matched to its header by ID: with `work`, each with its header's
    /// `aux`, and its work is checked; without, as bare, under the checkpoint. What to save, if the block [`saved_at`]
    /// the last of `headers` is among them.
    fn bodies(
        &mut self,
        ledger: &mut Ledger,
        headers: &[chain::Header],
        now: u64,
        work: Option<&impl Fn(&[u8; 32], &[u8]) -> [u8; 32]>,
    ) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
        let (mut at, mut settled) = (0, None);
        let kept = headers.last().and_then(|last| saved_at(last.height));
        // Under the checkpoint the headers end at it, not at the node's last.
        if let (Some(end), Some(last), true) = (self.end, headers.last(), work.is_some()) {
            let known = if headers.len() < peer::BATCH { last.height + 1 } else { 0 };
            end.store(known, std::sync::atomic::Ordering::Relaxed);
        }
        let ask: fn(Digest) -> Message = if work.is_some() { Message::GetLight } else { Message::GetBody };
        while at < headers.len() {
            // A call's questions are those one batch sends, so the blocks held at once are as few as reading costs
            // nothing more for.
            let asks: Vec<_> = headers[at..].iter().take(ASKED).map(|h| ask(h.id())).collect();
            let mut spoke = std::time::Instant::now();
            for answer in self.fetch(&asks)? {
                // A node drops a link that says nothing, and a wallet of many notes may take minutes over a batch.
                if spoke.elapsed() >= QUIET {
                    self.seal.send(&mut self.stream, &Message::Quiet.encode())?;
                    spoke = std::time::Instant::now();
                }
                self.going()?;
                if self.until.is_some_and(|until| ledger.end.height > until) {
                    return Ok(settled);
                }
                if kept.is_some_and(|kept| headers[at].height == kept + 1) {
                    settled = Some(ledger.encode());
                } else if let Some(part) = self.part.as_ref().filter(|_| {
                    let under = headers[at].height.saturating_sub(1);
                    let above = ledger.end.total > self.floor;
                    above && under > 0 && under.is_multiple_of(PART) && kept.is_some_and(|kept| under < kept)
                }) {
                    part(&ledger.encode());
                }
                let block = match answer {
                    Message::Light(block) => block,
                    // Nothing of the chain is in doubt, so the ledger stands and goes on by whoever keeps the block.
                    Message::Missing(_) => return Err(Error::new(ErrorKind::NotFound, LACKS)),
                    _ => return Err(ErrorKind::InvalidData.into()),
                };
                if block.header.id() != headers[at].id() {
                    return Err(ErrorKind::InvalidData.into());
                }
                let taken = match work {
                    Some(work) => ledger.add(*block, now, work),
                    None => ledger.trusted(*block, now),
                };
                if !taken {
                    return Err(ErrorKind::InvalidData.into());
                }
                if let Some(reached) = self.reached {
                    reached.store(ledger.end.height, std::sync::atomic::Ordering::Relaxed);
                }
                at += 1;
            }
        }
        Ok(settled)
    }

    /// How many blocks the node's chain has after `ledger`'s last, `None` if more than one answer holds or the
    /// node does not have that block. The relays' notices come in the same answer and are kept: through a path each
    /// question is a round trip by three relays, and asking them apart doubled a level wallet's wait to pay.
    ///
    /// # Errors
    /// If the stream fails.
    pub fn behind(&mut self, ledger: &Ledger) -> io::Result<Option<usize>> {
        // Bare: only how many there are is wanted, not each Monero block.
        let mut answers = self.fetch(&[Message::GetBare(vec![ledger.end.id]), Message::GetRelays])?.into_iter();
        let Some(Message::Headers(headers)) = answers.next() else { return Ok(None) };
        if let Some(Message::Relays(notices)) = answers.next() {
            self.notices = notices;
        }
        let follows = headers.first().is_none_or(|first| first.prev == ledger.end.id);
        Ok((follows && !peer::full(&headers)).then_some(headers.len()))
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

    /// The notices of the relays registered now, as the node, or the path's last, has them.
    ///
    /// # Errors
    /// If the stream fails or the answer is not one.
    pub fn notices(&mut self) -> io::Result<Vec<Notice>> {
        match self.fetch(&[Message::GetRelays])?.pop() {
            Some(Message::Relays(notices)) => Ok(notices),
            _ => Err(ErrorKind::InvalidData.into()),
        }
    }

    /// The answers to `asks`, questions about the chain, in order: from the node one by one, or through the path
    /// in one packet, whose last answers as many as fit and at least one.
    fn fetch(&mut self, asks: &[Message]) -> io::Result<Vec<Message>> {
        // Every loop of a following asks through here, so a lock stops it within one network wait.
        self.going()?;
        if !self.path.is_empty() {
            return self.through(asks);
        }
        let answer = |answer| match answer {
            Message::Headers(_) | Message::Light(_) | Message::Missing(_) | Message::Relays(_) => Some(answer),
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
                let asked = std::time::Instant::now();
                answers.push(loop {
                    if let Some(answer) = self.heard()?.and_then(&answer) {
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

    /// `asks` wrapped for the path, and the answers its last sends back, which only this end can open. When nothing of
    /// them comes for `SLOW`, they go once more by the same first relay and two others drawn anew, which stand as the
    /// path from then on, and the first answer to come whole is taken: a stalled relay stalls one way, not the following.
    /// They go by another last for as long as the path's lacks a block of them ([`Node::further`]).
    fn through(&mut self, asks: &[Message]) -> io::Result<Vec<Message>> {
        loop {
            self.going()?;
            let mut tries = vec![self.by_path(asks)?];
            let answered = self.answered(asks, &mut tries);
            #[cfg(feature = "ask-times")]
            for asked in &tries {
                asked.tell(self.stood.0);
            }
            let (last, answers) = answered?;
            match self.further(last, &answers) {
                Some(path) => self.path = path,
                None => return Ok(answers),
            }
        }
    }

    /// The answers to the questions `tries` sent, with who gave them, asking again once the first is `SLOW`.
    fn answered(&mut self, asks: &[Message], tries: &mut Vec<Asked>) -> io::Result<(route::Name, Vec<Message>)> {
        let (asked, mut again) = (std::time::Instant::now(), self.arrives.filter(|_| !self.others.is_empty()));
        let mut last = asked;
        loop {
            // Waited for with none of it taken, so a stall that ends the wait leaves no message half read.
            if let Some(arrives) = again
                && !arrives(&self.stream, SLOW.saturating_sub(last.elapsed()))?
            {
                again = None;
                if let Some(path) = self.redrawn() {
                    self.path = path;
                    tries.push(self.by_path(asks)?);
                }
                continue;
            }
            let (at, said) = match self.heard()? {
                Some(said @ Message::Back(back, ..))
                    if let Some(at) = tries.iter().position(|of| of.asking.id() == back) =>
                {
                    last = std::time::Instant::now();
                    (at, said)
                }
                #[cfg(feature = "ask-times")]
                Some(Message::Back(back, ..)) => {
                    eprintln!("ASKTIMES late {back} {:.2}", unix());
                    timely(asked)?;
                    continue;
                }
                _ => {
                    timely(asked)?;
                    continue;
                }
            };
            // A chunk no honest path sends puts that way out; the question fails once no way is left.
            match tries[at].take(said) {
                Ok(Some(answers)) => return Ok((tries[at].last, answers)),
                Ok(None) => {}
                Err(e) => {
                    tries[at].faulty = true;
                    if tries.iter().all(|of| of.faulty) {
                        return Err(e);
                    }
                }
            }
        }
    }

    /// Sends `asks` wrapped for the path as it stands.
    fn by_path(&mut self, asks: &[Message]) -> io::Result<Asked> {
        self.asked += 1;
        for (were, (name, _)) in [&mut self.middles, &mut self.lasts].into_iter().zip(self.path.iter().skip(1)) {
            if !were.contains(name) {
                were.push(*name);
            }
        }
        let lot = hash(Tag::Route, &[&self.lot[..], &self.asked.to_le_bytes()]);
        let (asking, packet) = peer::Asking::new(&self.path, asks, &lot).ok_or(ErrorKind::InvalidData)?;
        self.seal.send(&mut self.stream, &packet.encode())?;
        Ok(Asked {
            asking,
            last: self.path.last().ok_or(ErrorKind::InvalidData)?.0,
            faulty: false,
            #[cfg(feature = "ask-times")]
            times: Times {
                path: self.path.iter().map(|(name, _)| *name).collect(),
                drawn: self.stood.1,
                left: unix(),
                came: None,
            },
        })
    }

    /// The path with another last, if `lacked`, which gave `answers`, lacks a block of them: a node keeps the newest
    /// blocks alone unless it is an archive node. `None` if none is left that may be it ([`last`]).
    fn further(&mut self, lacked: route::Name, answers: &[Message]) -> Option<Vec<route::Hop>> {
        if !answers.iter().any(|answer| matches!(answer, Message::Missing(_))) {
            return None;
        }
        self.lacking.push(lacked);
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
        let asked = std::time::Instant::now();
        loop {
            if let Some(wanted) = self.heard()?.and_then(&wanted) {
                return Ok(wanted);
            }
            timely(asked)?;
        }
    }

    /// The node's next message, or `None` for one this end answers itself: its question about this side's chain,
    /// answered with no headers, and the protocol it runs.
    fn heard(&mut self) -> io::Result<Option<Message>> {
        match Message::decode(&self.open.receive(&mut self.stream)?).ok_or(ErrorKind::InvalidData)? {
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

/// How long a question waits for its answer while the node says other things, each of which starts the stream's own
/// limit again.
const ANSWER: Duration = Duration::from_secs(60);

/// What a reading says that needs a block older than those a node keeps.
const LACKS: &str = "a block this wallet needs is no longer kept there";

/// How long a question by relays waits for the next of its answer before it is asked again by another way.
const SLOW: Duration = Duration::from_secs(3);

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

/// One asking of a question by one path: what opens its answer, and what of it came.
pub(crate) struct Asked {
    asking: peer::Asking,
    /// The path's last, which reads the question.
    last: route::Name,
    faulty: bool,
    #[cfg(feature = "ask-times")]
    times: Times,
}

impl Asked {
    /// Takes what the first relay said of this question's answer ([`peer::Asking::take`]): nothing more once the way
    /// was found faulty.
    fn take(&mut self, said: Message) -> io::Result<Option<Vec<Message>>> {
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
        let names: Vec<String> = self.times.path.iter().map(hex).collect();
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
    path: Vec<route::Name>,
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
fn timely(asked: std::time::Instant) -> io::Result<()> {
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
        let mut said = std::time::Instant::now();
        loop {
            let heard = self.heard()?;
            // A node drops a link that says nothing. Looked at whenever it speaks: at each block, or its own quiet.
            if said.elapsed() >= QUIET {
                self.seal.send(&mut self.stream, &Message::Quiet.encode())?;
                said = std::time::Instant::now();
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

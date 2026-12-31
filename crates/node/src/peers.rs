//! The conversation with each peer (spec: "Network"): the handshake and who it says it is, room for it among the peers,
//! what it sends and what it is told, the places of other nodes it names, and the points that drop or ban it.

use crate::line::{Line, written};
use crate::relays::{claimed, late};
use crate::{
    AHEAD, AHEAD_MESSAGES, ASKS, BAN, BANNED, BROKEN, CLIENTS, FORGED, FORGIVEN, GROUP, HUSHED, KEPT, KNOWN, Link,
    MEETING, MEETING_EACH, Node, PEERS, REACHED, READS, REMEMBERED, SHARE, SILENT, TOLD, WAIT, WANT, WRITE, counts,
    group, hex, lock, now, random,
};
use forks::Forks;
use hash::Digest;
use link::{Open, Seal};
use mempool::Refused::{Invalid, Stamp};
use peer::{Message, Peer, Stopped};
use state::Reject;
use std::io::{self, ErrorKind};
use std::net::{IpAddr, Ipv6Addr, SocketAddr, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::AcqRel, Ordering::Acquire, Ordering::Relaxed};
use std::sync::mpsc::SyncSender;
use std::time::Duration;
use tx::{Proved, Tx};

impl<W: Fn(&[u8; 32], &[u8]) -> [u8; 32] + Sync, P: Fn(Proved<'_>) -> bool + Sync> Node<W, P> {
    /// A stream to the node at `to`, by the proxy if there is one, and what the peer is known by here: its
    /// address, or by a proxy this end's, since every peer's is then the proxy's.
    pub(crate) fn dial(&self, to: &str) -> io::Result<(TcpStream, SocketAddr)> {
        let stream = match (&self.tor, to.parse::<SocketAddr>()) {
            (Some(proxy), _) => link::proxied(proxy, to)?,
            (None, Ok(at)) => link::reached(&at, WAIT)?,
            (None, Err(_)) => TcpStream::connect(to)?,
        };
        let at = if self.tor.is_some() { stream.local_addr()? } else { stream.peer_addr()? };
        Ok((stream, at))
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
            // the saying, and every name past the last kept was new again and a line of the log.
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
        if protocol >= peer::VOTES {
            self.votes_with(at);
        }
        Ok(protocol >= peer::PADS)
    }

    /// Takes from the peer at `at` a message about relays, or who it is.
    pub(crate) fn relayed(&self, at: SocketAddr, message: Message) {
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
    pub(crate) fn showed(&self, at: SocketAddr, name: [u8; 32]) {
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
    pub(crate) fn left(&self, at: SocketAddr) {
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

    /// Remembers the places of `named` it had not heard of and tells every peer but the one at `from` of them.
    pub(crate) fn learn(&self, named: &[SocketAddr], from: SocketAddr) {
        // One address fills a part of the book and no more: places cost nothing to make up. A part of the network
        // holds a part too, and a full book makes room at random, so no sender freezes it with its own.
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

    /// For headers the peer's chain is measured by, and for its new last block: their work hashed beforehand, outside
    /// the chain's lock, for a hash under another key than the last takes a machine first, a second or more. And for a
    /// batch worth a line in the log, its count and when its checking began. A peer whose headers are without work is
    /// refused here: measured, those before the first that falls short would be hashed under the lock.
    pub(crate) fn measuring(
        &self,
        at: SocketAddr,
        peer: &Peer,
        message: &Message,
    ) -> io::Result<Option<(usize, std::time::Instant)>> {
        let count = match message {
            Message::Headers(headers) if peer.measuring() => headers.len(),
            Message::Tip(_) => 1,
            _ => return Ok(None),
        };
        let asked = peer.work_asked(message, &self.chain(), self.now());
        // Few cost their maker too little to count as a chain that comes.
        let (told, long) = (count >= TOLD, asked.len() >= TOLD);
        if told {
            eprintln!("checking the work of {count} headers from {at}");
        }
        let began = std::time::Instant::now();
        if !self.hashed_before(asked) {
            return Err(self.blame(at, BROKEN));
        }
        if long {
            self.moved.store(now(), Relaxed);
        }
        Ok(told.then_some((count, began)))
    }

    /// Hashes what `asked` lists into the remembered work, on `checkers` threads and outside the chain's lock, so
    /// measuring a peer's headers under it finds each hash made. One key's after another's: merged blocks and this
    /// chain's own are under different keys and take turns, and each change costs a thread a machine. It ends at the
    /// first hash that falls short, so headers without work cost their sender the link and this node a hash a thread.
    /// One peer's at a time: headers of two peers under different keys would have the threads make their machines
    /// again and again. Returns whether none fell short.
    pub(crate) fn hashed_before(&self, mut asked: Vec<peer::Asked>) -> bool {
        let _one = lock(&self.hashing);
        asked.sort_by_key(|one| one.key);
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
        !short.into_inner()
    }

    /// The work hash of `bytes` under `key`, computed once: the same for every peer that sends the header.
    pub(crate) fn remembered(&self, key: &[u8; 32], bytes: &[u8]) -> [u8; 32] {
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
    pub(crate) fn talk(&self, mut stream: TcpStream, at: SocketAddr, connected: bool) -> io::Error {
        let (mut peer, open) = match self.meet(&mut stream, at, connected) {
            Ok(met) => met,
            Err(e) => {
                // A pinned peer's name is held once it is shown, before the peer has a place: refused one, no link
                // stands behind the name.
                lock(&self.who).retain(|(peer, _)| *peer != at);
                // And its protocol, said in `Am`: a peer counted as reading relays' words would be asked for them.
                lock(&self.reads).retain(|(peer, ..)| *peer != at);
                lock(&self.voting).retain(|(peer, _)| *peer != at);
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
                // Looked up here and not by the reader, which must never wait for a link that is being written to. A
                // peer's: every link pads from its first message, and a client covers nothing, so it keeps `SILENT`.
                if !padded.load(Relaxed) && peer_said() && line.as_ref().is_some_and(|line| lock(&line.seal).padded()) {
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
    pub(crate) fn forget(&self, at: SocketAddr) {
        let mut peers = lock(&self.peers);
        let had = peers.len();
        peers.retain(|(peer, ..)| *peer != at);
        if peers.is_empty() && peers.len() < had {
            self.lone.store(now(), Relaxed);
        }
        drop(peers);
        lock(&self.clients).retain(|(client, _)| *client != at);
        lock(&self.routes).retain(|(peer, ..)| *peer != at);
        lock(&self.brought).retain(|(peer, _)| *peer != at);
        lock(&self.claims).retain(|(peer, _)| *peer != at);
        lock(&self.reads).retain(|(peer, ..)| *peer != at);
        lock(&self.voting).retain(|(peer, _)| *peer != at);
        self.gone(at);
        lock(&self.nodes).retain(|peer| *peer != at);
        self.left(at);
        self.ways();
        let mut book = lock(&self.book);
        book.linked.retain(|(peer, ..)| *peer != at);
        book.dialed.retain(|peer| *peer != at);
    }

    /// Notes that the peer at `at` brought something new.
    pub(crate) fn brought(&self, at: SocketAddr) {
        let mut brought = lock(&self.brought);
        brought.retain(|(peer, _)| *peer != at);
        brought.push((at, now()));
    }

    /// A transaction the peer at `at` handed over, `Tx` or `Stem`: taken, or the peer told why not, and dropped for
    /// a forgery unless `claims` says the chain may have moved under it.
    pub(crate) fn handed_over(&self, at: SocketAddr, message: Message, claims: bool) -> io::Result<()> {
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

    /// Notes that the peer at `at` is a node, which a link from a wallet is not; false if its part of the network has
    /// `GROUP` nodes that came already, and the link goes. One this node chose, or on this machine, always is one.
    pub(crate) fn shown(&self, at: SocketAddr) -> bool {
        if lock(&self.nodes).contains(&at) {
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
    pub(crate) fn make_room(&self, at: SocketAddr, peers: &[SocketAddr], dialed: &[SocketAddr]) -> bool {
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

    /// Counts `points` against the address of the peer at `at`, and gives the error its link ends with.
    pub(crate) fn blame(&self, at: SocketAddr, points: u64) -> io::Error {
        let (now, host, mut blamed) = (now(), host(at.ip()), lock(&self.blamed));
        if !blamed.iter().any(|(ip, ..)| *ip == host) {
            if blamed.len() >= KNOWN {
                blamed.remove(0);
            }
            blamed.push((host, 0, now));
        }
        if let Some((_, had, since)) = blamed.iter_mut().find(|(ip, ..)| *ip == host) {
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
    pub(crate) fn banned(&self, at: SocketAddr) -> bool {
        let now = now();
        lock(&self.blamed)
            .iter()
            .any(|(ip, points, since)| *ip == host(at.ip()) && *points >= BAN && since + BANNED > now)
    }

    /// Opens the link, lists the peer and asks it for its chain.
    pub(crate) fn meet(&self, stream: &mut TcpStream, at: SocketAddr, connected: bool) -> io::Result<(Peer, Open)> {
        if self.banned(at) {
            return Err(ErrorKind::PermissionDenied.into());
        }
        // Before the key exchange, which costs: a peer that came has a place only among those kept for such.
        let peers: Vec<SocketAddr> = lock(&self.peers).iter().map(|(at, ..)| *at).collect();
        let dialed = lock(&self.book).dialed.clone();
        let full = !room(at, connected, &peers, &dialed) && (connected || !self.make_room(at, &peers, &dialed));
        // A relay that came to the end of them may still have a place for a client, apart from its peers'.
        if full && (connected || self.relay.is_none() || lock(&self.clients).len() >= CLIENTS) {
            return Err(ErrorKind::ConnectionRefused.into());
        }
        // Handshakes with peers that came are few at once, each within `WAIT` as a whole.
        if !connected {
            let (from, mut meeting) = (group(&at), lock(&self.meeting));
            let each = meeting.iter().filter(|group| **group == from).count();
            if meeting.len() >= MEETING || each >= MEETING_EACH {
                return Err(ErrorKind::ConnectionRefused.into());
            }
            meeting.push(from);
        }
        let by = std::time::Instant::now() + WAIT;
        let shaken = self.shake(stream, at, connected, by).and_then(|(seal, mut open)| {
            // The places of peers are full: it says it is a client first, or it goes. Until then its handshake is not
            // over, and it holds one's place.
            if full {
                let said = open.receive_within(&mut Until(&*stream, by), ASKS)?;
                if !matches!(Message::decode(&said), Some(Message::Client)) {
                    return Err(ErrorKind::ConnectionRefused.into());
                }
            }
            Ok((seal, open))
        });
        if !connected {
            let (from, mut meeting) = (group(&at), lock(&self.meeting));
            if let Some(index) = meeting.iter().position(|group| *group == from) {
                meeting.swap_remove(index);
            }
        }
        let (seal, open) = shaken?;
        if full {
            stream.set_read_timeout(Some(SILENT))?;
            stream.set_write_timeout(Some(WRITE))?;
            self.client(at, Line::new(seal, stream.try_clone()?, Arc::clone(&self.dropped)))?;
            return Ok((Peer::new(&self.chain()).0, open));
        }
        stream.set_read_timeout(Some(SILENT))?;
        let (peer, ask) = Peer::new(&self.chain());
        let mut peers = lock(&self.peers);
        // Many handshakes from one part of the network pass the check before them at once: it is made again
        // here, where they are counted one by one.
        let listed: Vec<SocketAddr> = peers.iter().map(|(at, ..)| *at).collect();
        if listed.len() >= PEERS || !connected && !room(at, false, &listed, &dialed) {
            return Err(ErrorKind::ConnectionRefused.into());
        }
        // What is sent to it from here on must be taken soon: a peer that reads nothing is dropped.
        stream.set_write_timeout(Some(WRITE))?;
        peers.push((at, Line::new(seal, stream.try_clone()?, Arc::clone(&self.dropped))));
        drop(peers);
        if self.lone.swap(0, Relaxed) != 0 {
            self.moved.store(now(), Relaxed);
        }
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
    pub(crate) fn single(&self, at: SocketAddr) {
        let came = |(peer, place, id): &&(SocketAddr, SocketAddr, Option<u64>)| {
            *peer != at && *place == at && id.is_some_and(|id| id > self.id)
        };
        let twice: Vec<SocketAddr> = lock(&self.book).linked.iter().filter(came).map(|(peer, ..)| *peer).collect();
        for link in twice.into_iter().filter_map(|peer| self.link(peer)) {
            link.end();
        }
    }

    /// The key exchange and who each end is, all before `by`, however slowly the peer sends.
    fn shake(
        &self,
        stream: &mut TcpStream,
        at: SocketAddr,
        connected: bool,
        by: std::time::Instant,
    ) -> io::Result<(Seal, Open)> {
        // Every message is padded to 512 bytes or more, so Nagle's algorithm saves few packets: it holds the second
        // of two messages for the first's acknowledgement, a round trip more for each handshake, block or reply
        // that takes several.
        stream.set_nodelay(true)?;
        stream.set_write_timeout(Some(WAIT))?;
        let mut until = Until(&*stream, by);
        let randomness = random::<64>()?;
        let (mut seal, mut open) = if connected {
            link::connect(&mut until, *randomness)?
        } else {
            link::accept(&mut until, std::array::from_fn(|i| randomness[i]))?
        };
        // Padded from the first message: every protocol a peer is kept at pads, so its first flight, whether this
        // node is listed and how many places it names, goes in the size classes as all after it.
        seal.pad();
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
                && protocol >= peer::STEPS
            {
                seal.steps();
            }
            self.showed(at, name);
        }
        Ok((seal, open))
    }

    /// A peer at `at` says it takes connections at `place` and is the node numbered `id` for its run: kept, unless
    /// it is this node, or a node linked already, whose second link is refused. A node that links by Tor keeps none:
    /// a place its peer is seen at is no use to it.
    pub(crate) fn at(&self, at: SocketAddr, place: SocketAddr, id: u64) -> io::Result<()> {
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
        // One entry for each peer's own place: a peer that says `At` again and again does not grow the list. One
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
    /// node is only if the peer is pinned, since any peer can claim one; any peer's keeps a node whose
    /// last block is old from mining (`synced`), while the peer is linked and for a time.
    pub(crate) fn told(&self, at: SocketAddr, height: u64) {
        self.heard.store(true, Relaxed);
        let mut claims = lock(&self.claims);
        claims.retain(|(peer, _)| *peer != at);
        claims.push((at, height));
        drop(claims);
        if lock(&self.pins).iter().any(|(pinned, _)| *pinned == at) {
            self.best.fetch_max(height, Relaxed);
        }
    }

    /// Waits for the peer's next message, answers it, and tells the other peers if the chain has a new last block.
    /// A transaction goes to the mempool instead, and its sender is dropped only for what no honest node sends:
    /// no stamp, a proof that does not check or a signature that is not its owner's.
    pub(crate) fn heard(&self, at: SocketAddr, peer: &mut Peer, bytes: &[u8]) -> io::Result<()> {
        let message = Message::decode(bytes).ok_or(ErrorKind::InvalidData)?;
        // Its protocol is believed once the signature over the link's name is its key's.
        let link = matches!(message, Message::Am(..))
            .then(|| lock(&self.peers).iter().find(|(peer, _)| *peer == at).map(|(_, link)| Arc::clone(link)))
            .flatten();
        if let (Message::Am(key, _, protocol), Some(link)) = (&message, link)
            && shown(bytes, &lock(&link.seal)) == Some(keys::node_name(key))
            && self.versioned(at, keys::node_name(key), *protocol)?
            && *protocol >= peer::STEPS
        {
            lock(&link.seal).steps();
        }
        let claims = claims(&message);
        // A wallet answers a node's question with no headers: only headers, or a last block, show a node.
        let node =
            matches!(&message, Message::Headers(headers) if !headers.is_empty()) || matches!(message, Message::Tip(..));
        if node && !self.shown(at) {
            return Err(ErrorKind::ConnectionRefused.into());
        }
        if let Message::Tip(header) = &message {
            self.told(at, header.height);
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
            Message::Vote(_) | Message::Final(_) | Message::GetFinal(_) | Message::GetProof(_) => {
                return self.final_said(at, peer, message);
            }
            message if Message::making(bytes) => return self.made_said(at, peer, message),
            // A relay's block is no part of the conversation about the mined chain.
            Message::Light(block) if block.header.difficulty == 0 => return self.light(at, *block),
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
            Message::GetBlock(id) | Message::GetLight(id) | Message::GetBody(id) | Message::GetProofs(id, _) => {
                return self.replies(at, self.read_for(at, peer, id, message));
            }
            _ => {}
        }
        let checking = self.measuring(at, peer, &message)?;
        self.votes_shown(peer, &message);
        let held = |tx: &Tx| lock(&self.pool).proof(tx);
        // Old headers are read from the disk under the chain's lock: for one peer at a time, as blocks are.
        let one = matches!(message, Message::GetHeaders(_) | Message::GetRan(_)).then(|| lock(&self.answering));
        let mut forks = self.chain_after(peer.coming(&message, held).as_ref());
        let before = (forks.state().tip(), forks.mined_tip());
        let work = |key: &[u8; 32], bytes: &[u8]| self.remembered(key, bytes);
        let reply = peer.receive(message, &mut forks, self.now(), work, |asked| self.proven(asked), held);
        self.unreadable(&forks);
        let tip = if forks.mined_tip() == before.1 { None } else { peer::tip(&forks) };
        if forks.state().tip() != before.0 {
            self.settled(&forks);
        }
        if let Some(Message::Tip(tip)) = &tip {
            lock(&self.votes).moved(tip.height, before.1 == Some(tip.prev), self.now());
        }
        let late = late(&forks, self.now());
        drop((forks, one));
        if let Some((count, began)) = checking {
            let how = if reply.is_ok() { "checked" } else { "refused" };
            eprintln!("{how} the work of {count} headers from {at} in {} s", began.elapsed().as_secs());
        }
        self.replies(at, reply)?;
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

    /// What the peer at `at` gets for `question`, which asks for the block `id` or a part of it. It is answered under
    /// the chain's lock from the disk, and may cost it a whole block for a few bytes: past what one address may have
    /// read, the node has none, and who asks goes to another. One such is answered at a time, so whoever else waits for
    /// the chain waits for one.
    fn read_for(
        &self,
        at: SocketAddr,
        peer: &mut Peer,
        id: Digest,
        question: Message,
    ) -> Result<Option<Message>, Stopped> {
        let from = SocketAddr::new(host(at.ip()), 0);
        let _one = lock(&self.answering);
        if !counts(&self.reads_of, from, 0, READS) {
            return Ok(Some(Message::Missing(id)));
        }
        let mut forks = self.chain();
        let drawn = forks.drawn();
        let work = |key: &[u8; 32], bytes: &[u8]| self.remembered(key, bytes);
        let reply = peer.receive(question, &mut forks, self.now(), work, |asked| self.proven(asked), |_| None);
        let drawn = u32::try_from((forks.drawn() - drawn) / 1_000_000).unwrap_or(READS);
        drop(forks);
        counts(&self.reads_of, from, drawn, READS);
        reply
    }

    /// Says once in the log that old headers of the chain cannot be read, if one just could not, and what to do: a
    /// record that stays spoiled ends a link each time it is needed.
    pub(crate) fn unreadable(&self, forks: &Forks) {
        if let Some(kind) = forks.failed()
            && !self.unread.swap(true, Relaxed)
        {
            eprintln!(
                "old headers of the chain cannot be read from the disk ({kind}): start the node again, and if this \
                 comes back, move the chain out of its folder (docs/running.md), to have it fetched again"
            );
        }
    }

    /// Sends the peer at `at` what `reply` has for it, or says why its link ends.
    fn replies(&self, at: SocketAddr, reply: Result<Option<Message>, Stopped>) -> io::Result<()> {
        match reply {
            Ok(Some(reply)) => self.send(|to| *to == at, &reply.encode()),
            // A fork too deep for this node is not the peer's fault, and it may still ask this node for blocks.
            Ok(None) | Err(Stopped::Deep) => {}
            Err(Stopped::Bad) => return Err(self.blame(at, BROKEN)),
            Err(Stopped::Apart) => return Err(ErrorKind::InvalidData.into()),
            Err(Stopped::Disk(kind)) => return Err(kind.into()),
        }
        Ok(())
    }

    /// Sends a message's bytes to every peer but the one at `from`.
    pub(crate) fn tell(&self, from: Option<SocketAddr>, bytes: &[u8]) {
        self.send(|to| Some(*to) != from, bytes);
    }

    /// Sends a message's bytes to the peers at the addresses `to` picks.
    pub(crate) fn send(&self, to: impl Fn(&SocketAddr) -> bool, bytes: &[u8]) {
        let links: Vec<_> = lock(&self.peers).iter().filter(|(at, _)| to(at)).map(|(_, link)| link.clone()).collect();
        written(links, bytes);
    }

    /// The link to the peer or client at `at`.
    pub(crate) fn link(&self, at: SocketAddr) -> Option<Link> {
        let peer = lock(&self.peers).iter().find(|(peer, _)| *peer == at).map(|(_, link)| link.clone());
        peer.or_else(|| lock(&self.clients).iter().find(|(client, _)| *client == at).map(|(_, link)| link.clone()))
    }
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
    // A client from the first, or once it says so: known here as it is read, for the next message is begun before this
    // one is handled.
    let mut most = if peer() { link::MOST } else { ASKS };
    while !ended.load(Relaxed) {
        if ahead.load(Relaxed) > AHEAD {
            std::thread::sleep(Duration::from_millis(10));
            continue;
        }
        if !hushed && padded.load(Relaxed) {
            // On the handle that reads: on Windows a limit set on another one does not reach it.
            hushed = reading.set_read_timeout(Some(HUSHED)).is_ok();
        }
        let bytes = match open.receive_within(&mut reading, most) {
            Ok(bytes) => bytes,
            Err(e) => {
                let _ = said.send(Err(e));
                return;
            }
        };
        if bytes.len() == 1 && matches!(Message::decode(&bytes), Some(Message::Client)) {
            most = ASKS;
        }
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
pub(crate) fn say(identity: &keys::Identity, seal: &mut Seal, stream: &mut impl io::Write) -> io::Result<()> {
    let signature = identity.sign(seal.name(), *random()?);
    seal.send(stream, &Message::Am(Box::new(*identity.key()), Box::new(signature), peer::PROTOCOL).encode())
}

/// The name of the node that said `bytes` on the link, if they say who it is and the signature is its own.
pub(crate) fn shown(bytes: &[u8], seal: &Seal) -> Option<[u8; 32]> {
    let Message::Am(key, signature, _) = Message::decode(bytes)? else { return None };
    keys::node_verify(&key, seal.name(), &signature).then(|| keys::node_name(&key))
}

/// What an address is blamed as: an IPv6 one as its first 64 bits, for one machine has all that share them.
pub(crate) fn host(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => Ipv6Addr::from_bits(v6.to_bits() >> 64 << 64).into(),
        v4 @ IpAddr::V4(_) => v4,
    }
}

/// Whether `message` carries a transaction that claims a locked output with its secret, which holds only below
/// the lock's height: a node a block behind takes one in good faith and sends it on as the lock runs out, so the
/// peer that sent one refused for its signature is not blamed, or honest nodes would ban each other.
fn claims(message: &Message) -> bool {
    let (Message::Tx(tx, _) | Message::Stem(tx, _)) = message else { return false };
    tx.t_inputs.iter().any(|input| input.locked.as_ref().is_some_and(|locked| locked.secret.is_ok()))
}

/// Says whether a node with `peers`, of which it chose `dialed`, has a place for the peer at `at` (spec:
/// "Network"). One it chose itself (`connected`) has any of the `PEERS` places. One that came has only those not
/// kept for the node's own choices, `WANT` of them, and at most `2 * GROUP` from one part of the network: so
/// whoever opens many links cannot take every place, and those that hold theirs longest keep them. Of those,
/// at most `GROUP` show themselves nodes (`Node::shown`, once the link speaks); the rest are wallets', so a home
/// whose nodes fill its part still opens its wallets. The same machine's own links are not counted by part: a
/// node behind Tor is reached from there.
pub(crate) fn room(at: SocketAddr, connected: bool, peers: &[SocketAddr], dialed: &[SocketAddr]) -> bool {
    let came = || peers.iter().filter(|peer| !dialed.contains(peer));
    let fits = came().filter(|peer| group(peer) == group(&at)).count() < 2 * GROUP;
    peers.len() < PEERS && (connected || came().count() < PEERS - WANT && (at.ip().is_loopback() || fits))
}

/// The place to join next of those `free`, by `lot`: one in a part of the network no peer is in, if there is
/// one. Not the first known, which whoever named places first would choose.
pub(crate) fn pick(free: &[SocketAddr], peers: &[SocketAddr], lot: u64) -> Option<SocketAddr> {
    let far: Vec<SocketAddr> =
        free.iter().filter(|at| peers.iter().all(|peer| group(peer) != group(at))).copied().collect();
    let of = if far.is_empty() { free } else { &far[..] };
    of.get(usize::try_from(lot % u64::try_from(of.len().max(1)).unwrap_or(1)).unwrap_or(0)).copied()
}

/// Whether a place a peer at `from` names is one to remember and join. A place inside a private network, or in no
/// network at all, is kept only when a peer of the same kind names it: from a peer on the internet it would send
/// this node knocking at addresses no one reaches from outside, which a hosting provider takes for a scan of its
/// network and answers with an abuse report.
pub(crate) fn kept(at: SocketAddr, from: SocketAddr) -> bool {
    at.port() != 0 && (public(at.ip()) || !public(from.ip()))
}

/// Whether `ip` is an address of the internet: not private, shared, local to a link or a machine, reserved,
/// for documentation, for many at once or none.
pub(crate) fn public(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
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
        IpAddr::V6(v6) => {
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

/// A stream read against one deadline: its read timeout is set to the time left before each read, so a peer that
/// sends a byte at a time keeps no handshake past it.
pub(crate) struct Until<'a>(&'a TcpStream, std::time::Instant);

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

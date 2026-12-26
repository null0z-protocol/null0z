//! Packets wrapped for a path of relays (`crates/route`, `docs/network.md`): a wallet's questions answered, a relay's
//! layer taken off and the rest handed on, a private payment held among others before it goes, answers sent back the
//! way they came, and the cover that keeps a link busy.

use crate::line::written;
use crate::mix;
#[cfg(feature = "privacy-tests")]
use crate::trace;
use crate::{
    ASK, ASKED, BACK, BACKS, CLIENTS, COVER, EPOCH, Link, Node, PACKET, PACKETS, PROOFS, SHARE, SPOILED, TICK,
    WAYS_BACK, WAYS_EVERY, group, lock, now, passes, random,
};
use mempool::Refused::{self, Clash, Fee, Full, Invalid, Stamp, Window};
use peer::Message;
use state::Reject;
use std::io::{self, ErrorKind};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::mpsc::Receiver;
use std::thread;
use std::time::{Duration, Instant};
use tx::Proved;

impl<W: Fn(&[u8; 32], &[u8]) -> [u8; 32] + Sync, P: Fn(Proved<'_>) -> bool + Sync> Node<W, P> {
    /// Tells every peer this node's key for packets and those of its peers, some if they are many: said when
    /// they change, so each peer knows whom this node can hand a packet on to.
    pub(crate) fn ways(&self) {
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
    pub(crate) fn hop(&self) -> route::Hop {
        lock(&self.onion).hop()
    }

    /// Takes the route's messages from the peer at `at` as they come, each with what it counted `ahead`, until its
    /// link ends: one that is not a message of the route, or panics, ends the link.
    pub(crate) fn route_said(
        &self,
        at: SocketAddr,
        said: Receiver<(Vec<u8>, usize)>,
        ahead: &AtomicUsize,
        stream: &TcpStream,
    ) {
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
            Some(message) => self.routed(at, message),
            None => return false,
        }
        true
    }

    /// Takes from the peer at `at` what concerns paths (`crates/route`): its key and its peers', a wallet's
    /// question for the ways on from here, or a packet.
    pub(crate) fn routed(&self, at: SocketAddr, message: Message) {
        match message {
            Message::Routes(hops) => {
                // The first is the peer itself, by the name its link proved: packets go on by that name and are
                // sealed under it, so a key another peer names as its own draws nothing.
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
            Message::Packet(packet) if self.counted(at, PACKET) => _ = self.packet(at, &packet, false),
            Message::Ask(..) if !self.counted(at, 1) => self.full(at),
            // A packet that asks for an answer: handed on with the way back kept, or answered as the path's last.
            Message::Ask(id, packet) => match self.peel(&packet, route::Kind::Ask) {
                Some((route::Peeled::Next(name, packet), back, _)) => {
                    let (Some(next), Ok(on)) = (self.next(&name), random::<8>()) else { return };
                    let on = u64::from_le_bytes(*on);
                    let (now, mut backs) = (now(), lock(&self.backs));
                    backs.retain(|way| way.5 + BACK > now);
                    // Its oldest has had its answer: nothing on the way back says which chunk is an answer's last.
                    if backs.iter().filter(|way| way.0 == at).count() >= BACKS
                        && let Some(oldest) = backs.iter().position(|way| way.0 == at)
                    {
                        backs.remove(oldest);
                    }
                    if backs.len() >= WAYS_BACK {
                        drop(backs);
                        return self.full(at);
                    }
                    backs.push((at, id, next, on, back, now, 0));
                    drop(backs);
                    self.send(|to| *to == next, &Message::Ask(on, packet).encode());
                }
                Some((route::Peeled::Last(bytes), back, _)) => {
                    let part =
                        peer::asked(&bytes).map(|(wanted, asks)| peer::part(&self.served(&asks, wanted.1), wanted));
                    for (n, chunk) in
                        (0u32..).zip(part.and_then(|part| route::answer(&back, &part)).unwrap_or_default())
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
                    backs.remove(index);
                }
                drop(backs);
                written(self.link(from), &Message::Back(id, n, chunk).encode());
            }
            _ => {}
        }
    }

    /// Tells the peer or wallet at `at` that its packet or question went nowhere: past its address's count, or no room.
    fn full(&self, at: SocketAddr) {
        written(self.link(at), &Message::Refused([0; 64], "full".into()).encode());
    }

    /// The peer whose link proved the name `name`. Of two links, as two nodes that joined each other at once have
    /// for a moment, the one that stays (`at`): the peer's if its number is the smaller, else this node's own. With no
    /// number said on either, the first: a peer that never said its place here is dialed again and again, and refuses
    /// each new link.
    pub(crate) fn next(&self, name: &route::Name) -> Option<SocketAddr> {
        let links: Vec<SocketAddr> = lock(&self.who).iter().filter(|(_, who)| who == name).map(|(at, _)| *at).collect();
        let book = lock(&self.book);
        let number =
            |at: &SocketAddr| book.linked.iter().filter(|(peer, ..)| peer == at).find_map(|(.., number)| *number);
        let smaller = links.iter().find(|at| number(at).is_some_and(|number| number < self.id));
        smaller.or_else(|| links.iter().find(|at| number(at).is_none())).or(links.first()).copied()
    }

    /// The answers to the questions about the chain a wallet asked in a packet, joined as `peer::joined` has them:
    /// all of them, or as many as a part of `most` chunks holds and at least one.
    pub(crate) fn served(&self, asks: &[Message], most: u32) -> Vec<u8> {
        let mut answers = vec![];
        for ask in asks {
            let answer = match ask {
                Message::GetRelays => Some(Message::Relays(self.relays())),
                ask => peer::served(ask, &self.chain()),
            };
            let Some(answer) = answer.map(|answer| peer::joined(&[answer])) else { break };
            if !answers.is_empty() && !peer::follows((answers.len(), most), &answer) {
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
    pub(crate) fn budgeted(&self, id: &[u8; 64], from: Option<SocketAddr>) -> bool {
        if self.waits(id) {
            return true;
        }
        let came = self.came(from);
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

    /// Gives back the place [`Node::budgeted`] took for the transaction `id` from `from`, if it was `refused` for what
    /// costs little to see. A proof, a signature and a contract's code cost, so one refused for those keeps its place;
    /// so does one refused for want of room, which is not remembered (`admit`).
    pub(crate) fn given_back(&self, id: &[u8; 64], from: Option<SocketAddr>, refused: &Refused) {
        let cheap = match refused {
            Clash | Fee => true,
            Invalid(reject) => !matches!(reject, Reject::Proof | Reject::Signature | Reject::Code),
            Stamp | Full | Window => false,
        };
        if !cheap || self.waits(id) {
            return;
        }
        let came = self.came(from);
        let mut proofs = lock(&self.proofs);
        proofs.1 = proofs.1.saturating_sub(1);
        proofs.2 = proofs.2.saturating_sub(u32::from(came));
    }

    /// Whether the transaction `id` waits here and is past its first leg.
    fn waits(&self, id: &[u8; 64]) -> bool {
        !self.stemming().contains(id) && lock(&self.pool).held(id).is_some()
    }

    /// Whether `from` is a peer that came to this node, not one it chose.
    fn came(&self, from: Option<SocketAddr>) -> bool {
        from.is_some_and(|from| !lock(&self.book).dialed.contains(&from))
    }

    /// Notes that the peer at `from` holds the waiting transaction `id`, to be asked for when a proof may be
    /// checked: so one that comes when the minute's proofs are spent is fetched the next minute, not lost.
    pub(crate) fn wait(&self, id: [u8; 64], from: SocketAddr) {
        if self.refuses(&[id]) {
            return;
        }
        // One peer has a part of the places, those it was asked for and has not answered among them: it cannot
        // fill them with transactions that do not exist.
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
    pub(crate) fn ask(&self) {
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
            // One held is not asked for, but one on its first leg here, which this node does not own to.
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
    pub(crate) fn peel(&self, packet: &[u8], kind: route::Kind) -> Option<(route::Peeled, route::Back, u16)> {
        lock(&self.onion).peel(packet, kind)
    }

    /// Draws a new onion key once the one others wrap with is a day old, and tells the peers; the next notice names it.
    pub(crate) fn turned(&self) {
        let now = Instant::now();
        if !lock(&self.onion).old(now) {
            return;
        }
        let Ok(seed) = random::<64>() else { return };
        lock(&self.onion).turn(route::Keys::new(*seed, keys::node_name(self.identity.key())), now);
        self.ways();
    }

    /// Counts `cost` questions against the address of the peer at `at`, and says whether it is within `PACKETS` for
    /// this minute: by address, and kept when a link ends, so a peer that links again starts no new count.
    pub(crate) fn counted(&self, at: SocketAddr, cost: u32) -> bool {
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
    pub(crate) fn part(&self) -> u64 {
        (self.seed ^ (now() / EPOCH)).wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 32
    }

    /// Sends an empty message, padded like any other, on each padded link at random: in each `TICK`, with odds of
    /// one in `COVER`, each link on its own. A watcher sees cells on every link whether or not anything is said.
    pub(crate) fn cover(&self) {
        let quiet = Message::Quiet.encode();
        loop {
            thread::sleep(TICK);
            let peers = lock(&self.peers);
            // Peers alone: a client's link is not padded, and one that is not read would hold up the cover of the rest,
            // each of which is dropped by a peer that hears nothing for `HUSHED`.
            let links: Vec<Link> = peers.iter().map(|(_, link)| link.clone()).collect();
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

    /// Waits for the next message of the client at `at` and answers it: the relays registered, its packets and
    /// questions, its quiet. Anything else ends its link.
    pub(crate) fn client_said(&self, at: SocketAddr, said: &[u8]) -> io::Result<()> {
        let Some(message) = Message::decode(said) else {
            return Err(io::Error::new(ErrorKind::InvalidData, "not a message"));
        };
        match message {
            Message::Quiet => {}
            Message::GetRelays => written(self.link(at), &Message::Relays(self.relays()).encode()),
            // A wallet's payment, the first leg's: handed on as from a peer. One seen already is dropped and the link
            // kept, as a peer's is.
            Message::Packet(packet) => {
                if !self.counted(at, PACKET) || !self.packet(at, &packet, true) {
                    // Past its address's budget, or no room: the wallet goes by another relay, rather than wait on a
                    // payment that is not on its way.
                    self.full(at);
                }
            }
            // A question about the chain goes on or is answered as a peer's is: wrapped, it shows no one who asks.
            Message::Ask(..) => self.routed(at, message),
            // The wallet's question after a packet, so its link is not closed under it: what it asks in the open, a client
            // is given no blocks.
            Message::GetBlock(id) => written(self.link(at), &Message::Missing(id).encode()),
            // The kind, its first byte, says which program spoke out of turn; nothing of the message is logged.
            _ => return Err(io::Error::new(ErrorKind::InvalidData, format!("a client sent kind {}", said[0]))),
        }
        Ok(())
    }

    /// Opens the layer of a packet from the `client` or peer at `at`, and holds what is inside for as long as the layer
    /// asks. One that opens to nothing is dropped: who handed it on did not make it. Says whether there was room.
    pub(crate) fn packet(&self, at: SocketAddr, packet: &[u8], client: bool) -> bool {
        let Some((peeled, _, wait)) = self.peel(packet, route::Kind::Packet) else { return true };
        let due = Instant::now() + Duration::from_secs(wait.into());
        let held = match peeled {
            route::Peeled::Next(name, packet) => mix::Held::Next(name, packet, due + mix::TRIED),
            route::Peeled::Last(bytes) => mix::Held::Last(bytes),
        };
        #[cfg(feature = "privacy-tests")]
        trace::trace("packet", held.mark(), if client { "client" } else { "in" }, wait);
        if wait > 0 {
            return lock(&self.mix).hold(due, at, client, held);
        }
        // One with no wait whose next relay has no link here yet, the moment after a link comes up, is tried again as
        // a waited one is, in the place of the client or relay it came from: dropped, a payment went out to no one.
        if let mix::Held::Next(name, ..) = &held
            && self.next(name).is_none()
        {
            return lock(&self.mix).hold(Instant::now() + mix::AGAIN, at, client, held);
        }
        self.released(at, held, false);
        true
    }

    /// Hands on what was held until now.
    pub(crate) fn mixed(&self) {
        let due = lock(&self.mix).due(Instant::now());
        for (at, held) in due {
            self.released(at, held, true);
        }
    }

    /// Hands on what `at` handed over, its wait out: to the peer its layer names, or, as the path's last, a transaction
    /// to the network. One that `waited` is told to all: its waits did what a first leg is for.
    fn released(&self, at: SocketAddr, held: mix::Held, waited: bool) {
        #[cfg(feature = "privacy-tests")]
        let mark = held.mark();
        match held {
            mix::Held::Next(name, packet, until) => {
                if let Some(next) = self.next(&name) {
                    #[cfg(feature = "privacy-tests")]
                    trace::trace("packet", mark, "out", packet.len());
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
                #[cfg(feature = "privacy-tests")]
                trace::trace("packet", mark, "told", bytes.len());
                // One with no stamp is let go before any check.
                if !mempool::shows(&tx, nonce) {
                    return;
                }
                // Who handed the packet on could not read it, so it is told like any other peer, and is not blamed. One
                // with a false proof or signature counts as `SPOILED` questions against its address, so packets that
                // force such checks run out the minute soon. No other does: the packets of many wallets go by that
                // address.
                let taken = if waited {
                    self.told_all(*tx, nonce, at)
                } else {
                    self.stemmed(Message::Stem(tx, nonce), Some(at), false)
                };
                if matches!(taken, Err(Invalid(Reject::Proof | Reject::Signature))) {
                    self.counted(at, SPOILED);
                }
            }
        }
    }

    /// The peer at `at` says it is a client: its link moves from the peers' to the clients', if it came to this
    /// node and this is a relay with room for it.
    pub(crate) fn became(&self, at: SocketAddr) -> io::Result<()> {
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
    pub(crate) fn client(&self, at: SocketAddr, link: Link) -> io::Result<()> {
        let mut clients = lock(&self.clients);
        // One part of the network has an eighth of the places (eight at the least), or one address, saying
        // `Client` on link after link, took them all with a thread each.
        let each = clients.iter().filter(|(client, _)| group(client) == group(&at)).count();
        if self.relay.is_none() || clients.len() >= CLIENTS || each >= (CLIENTS / 8).max(8) {
            return Err(ErrorKind::ConnectionRefused.into());
        }
        clients.push((at, link));
        Ok(())
    }
}

/// The way back of a packet handed on: the peer it came from and its number there, the peer it went to and its
/// number there, this node's key for the answer, when it was handed on, and the number of the next chunk to pass.
pub(crate) type WayBack = (SocketAddr, u64, SocketAddr, u64, route::Back, u64, u32);

/// A peer, its key for packets, and its peers' such keys.
pub(crate) type Way = (SocketAddr, route::Hop, Vec<route::Hop>);

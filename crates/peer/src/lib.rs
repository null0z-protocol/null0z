//! What two nodes say to each other to agree on the chain, headers first (spec: "Network", "Consensus").
//!
//! A node asks a peer for the headers after its own chain and checks each one: parent, height, difficulty, time
//! and proof of work. It keeps none of them, only the last ID of each full batch. If the chain they add up to has
//! more work than its own, it asks for the same batches again, takes one only if it links to the ID kept for it,
//! and fetches that batch's blocks in order. So a block is asked for only once its chain has shown more work, its
//! parent is always there before it, and a peer cannot fill memory or disk with headers or blocks that cost it
//! nothing to make.
//!
//! This is the conversation only: it takes a message and gives the reply. The link the messages travel over is
//! `link`; who is joined, for how long, and which transactions are passed on are `node`'s. Not here yet: a pruned
//! node fetching a chain that branches off below the blocks it has (`Stopped::Deep`).

pub mod vote;

use chain::{End, HEADER, Header};
use forks::{Forks, Refused};
use hash::{Digest, Tag, hash};
use state::Block;
use state::Report;
use std::borrow::Borrow;
use std::collections::{HashSet, VecDeque};
use std::io::{self, ErrorKind};
use std::net::{Ipv6Addr, SocketAddr};
use tx::{Proved, Tx};

/// The most headers in one message.
pub const BATCH: usize = if cfg!(test) { 4 } else { 2_000 };
/// The most RandomX keys a batch of headers is taken under at once: each costs a node a machine, half a second, and a
/// merged block may name any. A chain of its own blocks and Monero's needs a few; one under more is measured in
/// parts, for no batch of a valid chain may be refused.
const KEYS: usize = if cfg!(test) { 2 } else { 8 };
/// The most bytes of headers in one message, which merge-mined headers, each with a Monero coinbase, can reach
/// before `BATCH` does.
pub const HEADERS: usize = 32 << 20;
/// The most blocks a node names to say where its chain is: enough for any height.
const LOCATOR: usize = 64;
/// The most nodes one `Routes` names: the node itself and some of its peers.
pub const ROUTES: usize = 9;
/// The most ways one `Paths` names: the node itself and a way for each peer.
pub const WAYS: usize = 33;
/// The most proofs asked for in one message: more than a block of the smallest payments holds.
pub const PLACES: usize = 4_096;
/// The most nodes named in one message.
pub const NAMED: usize = 32;
/// A node's address on the wire: 16 bytes, an IPv4 address written as IPv6 writes one, then the port.
const NODE: usize = coinbase::wrong::PLACE;

/// The version of what nodes say to each other and of the rules they hold blocks to, said with `Am`. It goes up
/// with every change an older node would not understand. A node keeps a link to a peer that runs `OLDEST` or
/// later, speaking to each in the forms that peer knows, and a change takes effect at a height set ahead, so that
/// updating one node splits nothing (spec: "Network", versions). 2: a
/// merged block's RandomX key must be one Monero's schedule allows, from `chain::KEYS_FROM`. 3: links padded
/// (`link::Seal::pad`) and quiet ones covered, toward peers from `PADS` on. 4: difficulty by ASERT, falling
/// within a long wait, and block times at most two targets ahead. 5: packets that ask
/// for an answer (`Ask`, `Back`), by which a wallet reads the chain through three relays. 6: a new key on each
/// side of a link every 65,536 messages or GiB (`link::Seal::steps`), toward peers from `STEPS` on. 7: the relays'
/// pool, a share of each block set aside and paid to the registered relays at each period's end
/// (`coinbase::relay_pay`), and the fee floor at 0.00001 coin; the public test network started again from its first
/// block with it. 8: a relay is its hub, with one stake: the channels its hub opens count with its bond, it is
/// paid once by name, its pay is held at its bond to the term's end from `money::HELD_FROM`, and its notice names
/// its hub. 9: coins at a k-of-n address (`keys::t_multi`), spent by `k` of its members' keys from
/// `tx::MULTI_FROM`. 10: transparent addresses of 48 bytes, 24 under each hash (`keys::T_ADDR`), written in
/// Bech32m: a new chain. 11: one bond a relay: its hub's channels split off it before its term, and coins that
/// come to its address count with it (`coinbase::home`); a new chain. 12: a relay starts from a whole bond in one
/// output and stays registered while its bond's address holds half of what it had to post (`coinbase::kept`), so a split's fee no longer drops
/// it; a new chain. 13: relays check each other, report in blocks, and are paid by the checks they pass and the
/// reports they make (`coinbase::checks`); a new chain. 14: pay by checks passed, a stretch unchecked counting as none;
/// BLAKE2b-512 the second hash; transparent spends under ML-DSA-87 and SLH-DSA both, a channel's cooperative close
/// under ML-DSA-87, each key's SLH-DSA signature once a transaction; 4 MB of transparent room; the proof at 2^-256
/// with salted leaves; difficulty by ASERT from the first block; a new chain. 15: rewards in the open if a miner
/// asks; the relays' pool, set aside every block; a block's own work over an 80-byte blob, the nonce at byte 39;
/// the bond's term of half a year, its term weight, pay held a quarter, raising and renewal; forfeit for proved
/// wrongs; a new chain. 16: relays sign the public payments they see (`Message::Lock`); the same chain. 17: the
/// proof's opening hidden and random gates in its circuit; the treasury's share in two halves, the second a year on;
/// a new chain. 18: a relay's bond is an entry of the chain's state, posted out of the shielded pool, and comes back
/// to it as notes the chain makes (`tx::Bond`); payment channels are gone; a new chain.
pub const PROTOCOL: u32 = 18;
/// The first protocol whose nodes read a relay's word on a payment.
pub const LOCKS: u32 = 16;
/// The first protocol whose nodes read padded messages.
pub const PADS: u32 = 3;
/// The first protocol whose nodes read a link's new keys.
pub const STEPS: u32 = 6;
/// The oldest protocol this node still speaks: 18, whose chain started again. An older node is refused at once
/// rather than parted from by work its chain does not have.
pub const OLDEST: u32 = 18;

/// Bytes of a node's identity key, an ML-DSA-87 key.
pub const AM_KEY: usize = 2592;
/// Bytes of its signature.
pub const AM_SIGNATURE: usize = 4627;

/// The most payments one relay's word names, and the most coins they may spend together.
pub const PAID: usize = 256;
/// See [`PAID`].
pub const COINS: usize = 1_024;

/// The most notices one `Relays` holds.
pub const RELAYS: usize = 64;

/// A registered relay's word of where it is and which key opens the layers wrapped for it, signed with its
/// lasting key (spec: "Network", relays registered on the chain). Whoever reads it checks the signature, that the
/// key's name is the one the chain registers with `bond`: a
/// node cannot make up a relay, and needs no one's word for which keys are relays'.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Notice {
    /// The relay's lasting key: its name is the first half of this key's hash.
    pub key: Box<[u8; AM_KEY]>,
    /// Its bond on the chain, by the transaction that posted it.
    pub bond: tx::Entry,
    /// Where it takes connections.
    pub place: SocketAddr,
    /// The key that opens layers wrapped for it, new each time it starts (`crates/route`).
    pub route: [u8; route::KEY],
    /// When it said so, in seconds since 1970: of two notices of one relay the later stands.
    pub time: u64,
    /// The lasting key's signature over [`Notice::signed`].
    pub signature: Box<[u8; AM_SIGNATURE]>,
}

/// Whether two relays may share a path: not one relay, not in one part of the network but on this machine's own
/// addresses.
#[must_use]
pub fn apart(a: &Notice, b: &Notice) -> bool {
    let (one, two) = (keys::node_name(&a.key), keys::node_name(&b.key));
    one != two && (a.place.ip().is_loopback() || group(&a.place) != group(&b.place))
}

/// The part of the network a place is in: the first half of an IPv4 address, the first quarter of an IPv6 one.
/// Two relays in one part are near (`apart`).
#[must_use]
pub fn group(at: &SocketAddr) -> Vec<u8> {
    match at.ip() {
        std::net::IpAddr::V4(ip) => ip.octets()[..2].to_vec(),
        std::net::IpAddr::V6(ip) => ip.octets()[..4].to_vec(),
    }
}

impl Notice {
    /// Bytes on the wire.
    const LEN: usize = AM_KEY + 64 + NODE + route::KEY + 8 + AM_SIGNATURE;

    /// What the lasting key signs: everything but the key and the signature, and the network.
    #[must_use]
    pub fn signed(&self) -> Digest {
        coinbase::wrong::signed(&self.bond, &node(&self.place), &self.route, self.time)
    }

    /// What it said, as a proved wrong carries it (`coinbase::wrong`).
    #[must_use]
    pub fn said(&self) -> coinbase::wrong::Said {
        let (bond, place, time) = (self.bond, node(&self.place), self.time);
        coinbase::wrong::Said { bond, place, route: Box::new(self.route), time, signature: self.signature.clone() }
    }

    fn encode(&self) -> Vec<u8> {
        let (place, time) = (node(&self.place), self.time.to_le_bytes());
        [&self.key[..], &self.bond, &place, &self.route, &time, &self.signature[..]].concat()
    }

    fn decode(mut b: &[u8]) -> Option<Notice> {
        let b = &mut b;
        let (key, bond) = (Box::new(*tx::take(b)?), *tx::take(b)?);
        let (place, route) = (named(tx::take(b)?)?, *tx::take(b)?);
        let (time, signature) = (u64::from_le_bytes(*tx::take(b)?), Box::new(*tx::take(b)?));
        let notice = Notice { key, bond, place, route, time, signature };
        b.is_empty().then_some(notice)
    }
}

/// Blocks a relay's word holds for after the height it names: a day.
pub const ENDS: u64 = 288;
/// Blocks the height a word names may be ahead of its reader's.
pub const AHEAD: u64 = 6;

/// A transparent output: the transaction that made it and its place there.
pub type Coin = (Digest, u32);
/// A payment as relays sign it: its ID and the transparent outputs it spends, in its order.
pub type Payment = (Digest, Vec<Coin>);

/// A relay's word that each of these payments is the first it saw of the coins it spends (spec: "Network", relay
/// locks). It names no key: who reads it has the relay's from its [`Notice`].
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Lock {
    /// The relay's name.
    pub relay: [u8; 32],
    /// The height of the chain it was said at: it holds for a day of blocks from there.
    pub height: u64,
    /// The payments: at least one and at most [`PAID`], spending at most [`COINS`] coins together, none of either
    /// twice.
    pub payments: Vec<Payment>,
    /// The relay's lasting key's signature over [`Lock::signed`].
    pub signature: Box<[u8; AM_SIGNATURE]>,
}

impl Lock {
    /// What the lasting key signs: the height and the payments with their coins, and the network.
    #[must_use]
    pub fn signed(&self) -> Digest {
        hash::hash(hash::Tag::Lock, &[tx::NETWORK, &self.height.to_le_bytes(), &self.listed()])
    }

    /// Whether the word holds at the height `now`. One from a height far ahead is no honest relay's.
    #[must_use]
    pub fn holds(&self, now: u64) -> bool {
        self.height.saturating_add(ENDS) > now && self.height <= now.saturating_add(AHEAD)
    }

    fn listed(&self) -> Vec<u8> {
        let coin = |(tx, index): &Coin| [&tx[..], &index.to_le_bytes()].concat();
        let one = |(tx, coins): &Payment| {
            let count = u16::try_from(coins.len()).unwrap_or(u16::MAX).to_le_bytes();
            [&tx[..], &count, &coins.iter().flat_map(coin).collect::<Vec<_>>()].concat()
        };
        self.payments.iter().flat_map(one).collect()
    }

    fn encode(&self) -> Vec<u8> {
        [&self.relay[..], &self.signature[..], &self.height.to_le_bytes(), &self.listed()].concat()
    }

    fn decode(mut b: &[u8]) -> Option<Lock> {
        let b = &mut b;
        let (relay, signature, height) = (*tx::take(b)?, Box::new(*tx::take(b)?), u64::from_le_bytes(*tx::take(b)?));
        let (mut payments, mut spent) = (vec![], 0);
        let (mut paid, mut seen) = (HashSet::new(), HashSet::new());
        while !b.is_empty() {
            let (tx, count) = (*tx::take(b)?, usize::from(u16::from_le_bytes(*tx::take(b)?)));
            spent += count;
            if count == 0 || spent > COINS || payments.len() == PAID || !paid.insert(tx) {
                return None;
            }
            let coins = (0..count).map(|_| Some((*tx::take(b)?, u32::from_le_bytes(*tx::take(b)?))));
            let coins: Vec<Coin> = coins.collect::<Option<_>>()?;
            if !coins.iter().all(|coin| seen.insert(*coin)) {
                return None;
            }
            payments.push((tx, coins));
        }
        (!payments.is_empty()).then_some(Lock { relay, height, payments, signature })
    }
}

/// Whether the words `by` lock a payment: their relays hold more than two thirds of the coins `bonded`, each relay
/// with what it counts (`State::bonded`). Nodes and wallets count alike, by this.
#[must_use]
pub fn enough<L: Borrow<Lock>>(by: &[L], bonded: &[([u8; 32], u64)]) -> bool {
    most(|name| by.iter().any(|word| word.borrow().relay == *name), bonded)
}

/// Whether the relays that `said` hold more than two thirds of the coins `bonded`.
fn most(said: impl Fn(&[u8; 32]) -> bool, bonded: &[([u8; 32], u64)]) -> bool {
    let coins = |all: bool| -> u128 {
        bonded.iter().filter(|(name, _)| all || said(name)).map(|(_, coins)| u128::from(*coins)).sum()
    };
    3 * coins(false) > 2 * coins(true)
}

/// A message between two nodes.
pub enum Message {
    /// Asks for the headers of the receiver's active chain after the first of these blocks that is on it, or from
    /// its first block if none is.
    GetHeaders(Vec<Digest>),
    /// The answer: at most `BATCH` headers in order and at most `HEADERS` bytes of them, fewer only when the
    /// chain ends with them ([`full`]).
    Headers(Vec<Header>),
    /// The sender's active chain has a new last block.
    Tip(Header),
    /// Asks for a block.
    GetBlock(Digest),
    /// The block asked for.
    Block(Box<Block>),
    /// The sender does not hold the block asked for: it never saw it, or has pruned it.
    Missing(Digest),
    /// Asks for a block without its proofs: by a wallet, which checks none, or by a node that may hold them
    /// already, having relayed the block's transactions.
    GetLight(Digest),
    /// The block asked for, each proof as its hash.
    Light(Box<Block>),
    /// Asks for the headers as `GetHeaders` does, each with its `aux` left out: by a wallet, which takes it with the
    /// block. Answered with `Headers`.
    GetBare(Vec<Digest>),
    /// Asks for a block as `GetLight` does, but with its header's `aux` left out, which is not in the ID: by a wallet
    /// reading below the built-in checkpoint (`chain::CHECKPOINT`), which takes blocks without their work. Answered
    /// with `Light`.
    GetBody(Digest),
    /// Asks for the proofs of these transactions of a block, by their places in it: what a node lacks after it
    /// has put back the proofs it holds into the block that came without them. At least one, at most `PLACES`.
    GetProofs(Digest, Vec<u32>),
    /// The proofs asked for of that block, in the order asked.
    Proofs(Digest, Vec<Vec<u8>>),
    /// A transaction for the next block, and the nonce that stamps it for relay. The node takes it into its
    /// mempool; it is no part of the conversation about the chain.
    Tx(Box<Tx>, u64),
    /// A transaction on the first leg of its way (Dandelion++, spec: "Network"): the receiver hands it to one
    /// peer the same way, or tells every peer of it, and does not show meanwhile that it holds it. So the node a
    /// transaction is first seen at by all is not the one it came from.
    Stem(Box<Tx>, u64),
    /// Asks a node for the nodes a path through it can use: a wallet's question, answered with `Paths`.
    GetRoutes,
    /// The sender's name and key, then some of its peers', at most `ROUTES` in all: said to each peer whenever
    /// they change, so a node knows who its peers can hand a packet on to. The first name is the one the sender's
    /// link proved.
    Routes(Vec<route::Hop>),
    /// The ways on from a node: itself alone first, then for each of its peers that peer's `Routes`. A path is
    /// the node, a peer, and one of that peer's peers: links that are up as it is said.
    Paths(Vec<Vec<route::Hop>>),
    /// A message wrapped for a path of nodes, this one's layer outermost: of one of `route::SIZES`.
    Packet(Vec<u8>),
    /// The sender holds a waiting transaction with this ID. A node without it asks for it, so a transaction's
    /// bytes come to a node once however many of its peers hold it.
    Have(Digest),
    /// Asks for the waiting transaction with this ID, which comes as `Tx` if it still waits.
    GetTx(Digest),
    /// Nothing to say: the sender is still there. A node drops a peer it hears nothing from.
    Quiet,
    /// The sender takes connections at this port, and the number is its own for as long as it runs: a node that
    /// hears its own number has reached itself.
    At(u16, u64),
    /// Nodes that take connections, for the receiver to join: at least one, at most `NAMED`.
    Peers(Vec<SocketAddr>),
    /// Asks the receiver to connect back to the sender's address at this port: whether a relay there could be reached.
    /// Only the sender's own address is ever dialled, so the question aims at no one else.
    Reach(u16),
    /// The answer: the place the sender is seen at, with the port asked, and whether a connection to it was taken.
    Reached(SocketAddr, bool),
    /// Who the sender is: its identity key and that key's signature over the name of the link this comes by
    /// (`link::Seal::name`). The first thing a node says on a link; one that pinned the peer's name ends the
    /// link if this is not that node's. Then the protocol it runs, absent (0) from builds before there was one.
    Am(Box<[u8; AM_KEY]>, Box<[u8; AM_SIGNATURE]>, u32),
    /// A registered relay's notice, passed from node to node: a node that takes one new tells its peers.
    Relay(Box<Notice>),
    /// A relay's word on waiting public payments, passed from node to node: said only to a peer of [`LOCKS`] or
    /// later.
    Lock(Box<Lock>),
    /// Asks such a peer for the words it holds on payments that wait: all of them, for a word on one payment asked
    /// for would show who waits for it.
    GetLocks,
    /// Asks for the notices of the relays registered now, which a wallet draws its paths from.
    GetRelays,
    /// The answer: at most `RELAYS` notices.
    Relays(Vec<Notice>),
    /// A packet wrapped for a path of nodes that asks for an answer, under a number the receiver sends the answer
    /// back with. The path's last reads in it `Ask`s of its own ([`asked`]) and answers them from its chain.
    Ask(u64, Vec<u8>),
    /// A chunk of the answer to the `Ask` of that number, the chunk's own number, and the chunk: of
    /// `route::CHUNK` bytes.
    Back(u64, u32, Vec<u8>),
    /// A relay's report on the relays it checked (`coinbase::checks`), passed from node to node for a miner to
    /// put in a block.
    Report(Box<Report>),
    /// The sender is a client of the network, not a node: the first thing it says on a link. A relay gives it a place
    /// apart from its peers' and tells it nothing of the chain; it may ask for the relays and send packets and
    /// questions, and is dropped for anything else.
    Client,
    /// The transaction with this ID, which the receiver sent, was not taken, and why: told only to the link that
    /// handed it over, so a wallet sending its own payment learns it was refused. At most `WHY` bytes of text.
    Refused(Digest, String),
}

/// A `Message::Refused` from its body: the ID, the reason's length in a byte, and the reason.
fn refused(body: &[u8]) -> Option<Message> {
    let (id, rest) = body.split_first_chunk::<64>()?;
    let (len, why) = rest.split_first()?;
    Some(Message::Refused(*id, String::from_utf8(why.to_vec()).ok().filter(|why| why.len() == usize::from(*len))?))
}

/// A `Message::Reached` from its body: the place, then 1 if it took the connection, 0 if not.
fn reached(body: &[u8]) -> Option<Message> {
    let (place, open) = body.split_first_chunk::<NODE>()?;
    let open = match open {
        [0] => false,
        [1] => true,
        _ => return None,
    };
    Some(Message::Reached(named(place)?, open))
}

/// The longest reason a `Message::Refused` gives, its length in one byte before it.
pub const WHY: usize = 200;

impl Message {
    /// Whether this is a question a wallet reads the chain by: `GetHeaders`, `GetBare`, `GetLight` or `GetBody`.
    #[must_use]
    pub fn read(&self) -> bool {
        matches!(self, Message::GetHeaders(_) | Message::GetBare(_) | Message::GetLight(_) | Message::GetBody(_))
    }

    /// The wire bytes: the kind in one byte, then the IDs, headers or block with nothing between them.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let (kind, body) = match self {
            Message::GetHeaders(ids) => (0, ids.concat()),
            Message::Headers(headers) => (1, headers.iter().flat_map(Header::encode).collect()),
            Message::Tip(header) => (2, header.encode()),
            Message::GetBlock(id) => (3, id.to_vec()),
            Message::Block(block) => (4, block.encode()),
            Message::Missing(id) => (5, id.to_vec()),
            Message::Tx(tx, nonce) => (6, [&nonce.to_le_bytes()[..], &tx.encode()].concat()),
            Message::Quiet => (7, vec![]),
            Message::At(port, id) => (8, [&port.to_le_bytes()[..], &id.to_le_bytes()].concat()),
            Message::Peers(nodes) => (9, nodes.iter().flat_map(node).collect()),
            Message::Reach(port) => (36, port.to_le_bytes().to_vec()),
            Message::Reached(place, open) => (37, [&node(place)[..], &[u8::from(*open)]].concat()),
            Message::GetLight(id) => (10, id.to_vec()),
            Message::GetBody(id) => (32, id.to_vec()),
            Message::GetBare(ids) => (33, ids.concat()),
            Message::Light(block) => (11, block.light()),
            Message::Have(id) => (12, id.to_vec()),
            Message::GetTx(id) => (13, id.to_vec()),
            Message::Stem(tx, nonce) => (14, [&nonce.to_le_bytes()[..], &tx.encode()].concat()),
            Message::GetProofs(id, places) => {
                (20, id.iter().copied().chain(places.iter().flat_map(|at| at.to_le_bytes())).collect())
            }
            Message::Proofs(id, proofs) => {
                let sized =
                    |proof: &Vec<u8>| [&u32::try_from(proof.len()).unwrap_or(0).to_le_bytes()[..], proof].concat();
                (21, id.iter().copied().chain(proofs.iter().flat_map(sized)).collect())
            }
            Message::GetRoutes => (16, vec![]),
            Message::Am(key, signature, protocol) => (22, [&key[..], &signature[..], &protocol.to_le_bytes()].concat()),
            Message::Relay(notice) => (23, notice.encode()),
            Message::Lock(lock) => (34, lock.encode()),
            Message::GetLocks => (35, vec![]),
            Message::GetRelays => (24, vec![]),
            Message::Relays(notices) => (25, notices.iter().flat_map(Notice::encode).collect()),
            Message::Routes(hops) => (17, hops.iter().flat_map(hop).collect()),
            Message::Packet(packet) => (18, packet.clone()),
            Message::Ask(id, packet) => (26, [&id.to_le_bytes()[..], packet].concat()),
            Message::Back(id, n, chunk) => (27, [&id.to_le_bytes()[..], &n.to_le_bytes(), chunk].concat()),
            Message::Report(report) => (28, report.encode()),
            Message::Client => (30, vec![]),
            Message::Refused(id, why) => {
                let why = &why.as_bytes()[..why.len().min(WHY)];
                (31, [&id[..], &[u8::try_from(why.len()).unwrap_or(0)], why].concat())
            }
            Message::Paths(ways) => {
                let way = |way: &Vec<route::Hop>| {
                    [&[u8::try_from(way.len()).unwrap_or(0)][..], &way.iter().flat_map(hop).collect::<Vec<_>>()]
                        .concat()
                };
                (19, ways.iter().flat_map(way).collect())
            }
        };
        [&[kind][..], &body].concat()
    }

    /// Whether wire bytes are the route's: paths, packets, their questions and answers. A node
    /// takes these apart from the chain's messages, so a packet never waits behind a block being checked.
    #[must_use]
    pub fn routing(b: &[u8]) -> bool {
        matches!(b.first(), Some(16 | 17 | 18 | 26 | 27 | 29))
    }

    /// What wire bytes are, in a word for a node's log.
    #[must_use]
    pub fn word(b: &[u8]) -> &'static str {
        match b.first() {
            Some(18) => "packet",
            Some(26) => "question",
            Some(27) => "answer",
            Some(6 | 14) => "transaction",
            Some(4 | 11 | 21) => "block",
            _ => "other",
        }
    }

    /// Whether wire bytes say who a link's far end is (`Am`, `Client`): the route's messages that follow one wait
    /// for it, as they are read by the name it proves and the kind of link it makes.
    #[must_use]
    pub fn naming(b: &[u8]) -> bool {
        matches!(b.first(), Some(22 | 30))
    }

    /// A message from wire bytes, or `None` unless every byte is used and it is within the limits.
    #[must_use]
    pub fn decode(b: &[u8]) -> Option<Message> {
        let (&kind, body) = b.split_first()?;
        let (ids, nodes) = (body.as_chunks::<64>(), body.as_chunks::<NODE>());
        let headers = |mut b: &[u8]| -> Option<Vec<Header>> {
            let most = b.len() / HEADER;
            let headers =
                (0..most).map_while(|_| (!b.is_empty()).then(|| Header::decode(&mut b))).collect::<Option<_>>();
            headers.filter(|_| b.is_empty())
        };
        Some(match kind {
            0 if ids.1.is_empty() && ids.0.len() <= LOCATOR => Message::GetHeaders(ids.0.to_vec()),
            1 => Message::Headers(headers(body).filter(|headers| headers.len() <= BATCH && size(headers) <= HEADERS)?),
            2 => Message::Tip(headers(body).filter(|headers| headers.len() == 1)?.pop()?),
            3 => Message::GetBlock(body.try_into().ok()?),
            4 if body.len() <= tx::BLOCK + tx::PROOFS => Message::Block(Box::new(Block::decode(body)?)),
            5 => Message::Missing(body.try_into().ok()?),
            6 => {
                let (nonce, tx) = body.split_first_chunk()?;
                Message::Tx(Box::new(Tx::decode(tx)?), u64::from_le_bytes(*nonce))
            }
            7 if body.is_empty() => Message::Quiet,
            30 if body.is_empty() => Message::Client,
            31 => refused(body)?,
            8 => {
                let (port, id) = body.split_first_chunk()?;
                Message::At(u16::from_le_bytes(*port), u64::from_le_bytes(id.try_into().ok()?))
            }
            9 if nodes.1.is_empty() && (1..=NAMED).contains(&nodes.0.len()) => {
                Message::Peers(nodes.0.iter().map(named).collect::<Option<_>>()?)
            }
            10 => Message::GetLight(body.try_into().ok()?),
            32 => Message::GetBody(body.try_into().ok()?),
            33 if ids.1.is_empty() && ids.0.len() <= LOCATOR => Message::GetBare(ids.0.to_vec()),
            11 if body.len() <= tx::BLOCK => Message::Light(Box::new(Block::decode(body)?)),
            12 => Message::Have(body.try_into().ok()?),
            13 => Message::GetTx(body.try_into().ok()?),
            14 => {
                let (nonce, tx) = body.split_first_chunk()?;
                Message::Stem(Box::new(Tx::decode(tx)?), u64::from_le_bytes(*nonce))
            }
            20 => {
                let (id, places) = body.split_first_chunk::<64>()?;
                let (places, rest) = places.as_chunks::<4>();
                let places: Vec<u32> = places.iter().map(|at| u32::from_le_bytes(*at)).collect();
                // Each place once, in order: a place named again would have its proof sent again, a megabyte
                // for four bytes.
                let once = places.is_sorted_by(|a, b| a < b);
                (rest.is_empty() && once && (1..=PLACES).contains(&places.len()))
                    .then_some(Message::GetProofs(*id, places))?
            }
            21 if body.len() <= tx::PROOFS + 68 * PLACES => {
                let ((id, mut rest), mut proofs) = (body.split_first_chunk::<64>()?, vec![]);
                while let Some((len, after)) = rest.split_first_chunk::<4>() {
                    let (proof, after) = after.split_at_checked(usize::try_from(u32::from_le_bytes(*len)).ok()?)?;
                    proofs.push(proof.to_vec());
                    rest = after;
                }
                (rest.is_empty() && (1..=PLACES).contains(&proofs.len())).then_some(Message::Proofs(*id, proofs))?
            }
            16 if body.is_empty() => Message::GetRoutes,
            22 => {
                let (key, rest) = body.split_first_chunk()?;
                let (signature, rest) = rest.split_first_chunk()?;
                let protocol = u32::from_le_bytes(rest.try_into().ok()?);
                Message::Am(Box::new(*key), Box::new(*signature), protocol)
            }
            23 => Message::Relay(Box::new(Notice::decode(body)?)),
            24 if body.is_empty() => Message::GetRelays,
            25 if body.len() % Notice::LEN == 0 && body.len() <= RELAYS * Notice::LEN => {
                Message::Relays(body.chunks(Notice::LEN).map(Notice::decode).collect::<Option<_>>()?)
            }
            17 if body.len() % HOP == 0 && (1..=ROUTES).contains(&(body.len() / HOP)) => Message::Routes(hops(body)),
            18 if route::SIZES.contains(&body.len()) => Message::Packet(body.to_vec()),
            26 => {
                let (id, packet) = body.split_first_chunk()?;
                route::SIZES.contains(&packet.len()).then(|| Message::Ask(u64::from_le_bytes(*id), packet.to_vec()))?
            }
            27 => {
                let (id, rest) = body.split_first_chunk()?;
                let (n, chunk) = rest.split_first_chunk()?;
                let n = u32::from_le_bytes(*n);
                (chunk.len() == route::CHUNK && n < route::CHUNKS)
                    .then(|| Message::Back(u64::from_le_bytes(*id), n, chunk.to_vec()))?
            }
            28 => Message::Report(Box::new(Report::decode(body)?)),
            35 if body.is_empty() => Message::GetLocks,
            34 => Message::Lock(Box::new(Lock::decode(body)?)),
            19 => Message::Paths(paths(body)?),
            36 => Message::Reach(u16::from_le_bytes(body.try_into().ok()?)),
            37 => reached(body)?,
            _ => return None,
        })
    }
}

/// A node's address as wire bytes.
fn node(at: &SocketAddr) -> [u8; NODE] {
    let ip = match at {
        SocketAddr::V4(at) => at.ip().to_ipv6_mapped(),
        SocketAddr::V6(at) => *at.ip(),
    };
    std::array::from_fn(|i| if i < 16 { ip.octets()[i] } else { at.port().to_le_bytes()[i - 16] })
}

/// Bytes of a node on a path as it is written: its name, then its key.
const HOP: usize = 32 + route::KEY;

/// A node on a path as wire bytes.
fn hop((name, key): &route::Hop) -> Vec<u8> {
    [&name[..], key].concat()
}

/// The ways of a `Paths`, each a count and as many hops, or `None` past the limits.
fn paths(mut rest: &[u8]) -> Option<Vec<Vec<route::Hop>>> {
    let mut ways = vec![];
    while let Some((&count, after)) = rest.split_first() {
        let (way, after) = after.split_at_checked(usize::from(count) * HOP)?;
        ways.push(hops(way));
        rest = after;
    }
    (ways.len() <= WAYS && ways.iter().all(|way| (1..=ROUTES).contains(&way.len()))).then_some(ways)
}

/// The nodes on a path from wire bytes, whole `HOP`s.
fn hops(b: &[u8]) -> Vec<route::Hop> {
    let split = |b: &[u8; HOP]| b.split_first_chunk::<32>().and_then(|(name, key)| Some((*name, key.try_into().ok()?)));
    b.as_chunks::<HOP>().0.iter().filter_map(split).collect()
}

/// A node's address from wire bytes, or `None` unless these are the bytes it is written as.
fn named(b: &[u8; NODE]) -> Option<SocketAddr> {
    let (ip, port) = b.split_first_chunk::<16>()?;
    let ip = Ipv6Addr::from(*ip);
    let at =
        SocketAddr::new(ip.to_ipv4_mapped().map_or(ip.into(), Into::into), u16::from_le_bytes(port.try_into().ok()?));
    (node(&at) == *b).then_some(at)
}

/// Why the conversation with a peer ended.
#[derive(Debug, PartialEq, Eq)]
pub enum Stopped {
    /// It sent what was not asked for, or a header or block that breaks a rule. Drop it.
    Bad,
    /// Its chain has more work and branches off below the blocks this pruned node has. Not the peer's fault.
    Deep,
    /// Its chain starts from another block 0: another network, or a node not yet updated after the test network
    /// started again. Drop it, but not its fault: every node of a home shares one address, and one late to update
    /// would have the rest refused.
    Apart,
    /// This node's disk failed.
    Disk(ErrorKind),
}

/// The most times running a peer's chain may be asked for from the start because it changed while it was being
/// read, with no block taken and no end reached between: a chain changes now and then, not without end, and
/// each start has this node check headers anew. Provisional.
const AGAIN: u8 = 3;
/// Seconds a peer may leave a question about its chain unanswered while it says other things. Long enough for
/// the largest block over a slow line. Provisional.
const PATIENCE: u64 = 600;

/// One side of the conversation with one peer: where it stands, the times its chain was asked for anew, when
/// the question it has yet to answer was put, and the block that came without its proofs and waits for those
/// this node lacks, with their places.
pub struct Peer(Stage, u8, u64, Option<(Box<Block>, Vec<u32>)>);

enum Stage {
    /// Nothing asked.
    Idle,
    /// Headers asked for. Once the first have come: the block they start after, the chain checked so far, and the
    /// last ID of each full batch.
    Measuring(Option<Box<(Digest, End)>>, Vec<Digest>),
    /// The peer's chain has more work. `want` are the blocks still to fetch from the batch in hand; `marks` are
    /// the ends of the batches to ask for after it, the first of which starts after `from`.
    Fetching { from: Digest, marks: VecDeque<Digest>, want: VecDeque<Digest> },
}

/// A work hash to make: RandomX of `bytes` under `key`, which must meet `difficulty`.
#[derive(Clone, Debug)]
pub struct Asked {
    /// The RandomX key.
    pub key: [u8; 32],
    /// What is hashed.
    pub bytes: Vec<u8>,
    /// The difficulty its header claims.
    pub difficulty: u64,
}

impl Peer {
    /// Whether the peer's headers are being measured: each one's work is checked as it comes.
    #[must_use]
    pub fn measuring(&self) -> bool {
        matches!(self.0, Stage::Measuring(..))
    }

    /// The work hashes measuring `message` will ask for, headers of the peer's chain or its new last block, so they can
    /// be made beforehand, outside the chain's lock and on several threads: none where measuring asks for none, so a
    /// chain that breaks a rule, is too deep or is lighter than this node's, and a header this node holds, cost no
    /// RandomX here either. Asks nothing of the peer and changes nothing: what it misses is hashed as the headers are
    /// measured.
    #[must_use]
    pub fn work_asked(&self, message: &Message, forks: &Forks, now: u64) -> Vec<Asked> {
        let (headers, measured) = match (message, &self.0) {
            (Message::Headers(headers), Stage::Measuring(measured, _)) => (&headers[..], measured.as_deref()),
            (Message::Tip(header), Stage::Idle) => (std::slice::from_ref(header), None),
            _ => return vec![],
        };
        let headers = timely(headers, now);
        let first = headers.first().map_or([0; 64], |h| h.prev);
        let start = match measured {
            Some((from, end)) if end.id == first => Some((*from, end.clone())),
            Some(_) => None,
            None => forks.end(&first).filter(|end| !forks.deep(end)).map(|end| (first, end)),
        };
        let Some((from, mut end)) = start else { return vec![] };
        let Some((keys, more)) = keyed(headers, &mut end, now) else { return vec![] };
        if !more && !heavier(&end, &from, forks) {
            return vec![];
        }
        let mut asked = Vec::with_capacity(headers.len());
        for (h, key) in headers.iter().zip(&keys).filter(|(h, _)| forks.end(&h.id()).is_none()) {
            let _ = chain::work_of(h, key, |key, bytes| {
                asked.push(Asked { key: *key, bytes: bytes.to_vec(), difficulty: h.difficulty });
                [0; 32]
            });
        }
        asked
    }

    /// A peer that has just connected, and the question to send it.
    #[must_use]
    pub fn new(forks: &Forks) -> (Peer, Message) {
        (Peer(Stage::Measuring(None, vec![]), 0, 0, None), Message::GetHeaders(forks.locator()))
    }

    /// Takes a message from the peer and gives the one to send back, if any. `work`, `proof_ok` and `now` are as
    /// for [`Forks::add`]. `held` gives the proof this node holds for a transaction that came without its own:
    /// a new block is asked for without its proofs, and then only for the proofs that are not held.
    ///
    /// # Errors
    /// Why nothing more should be taken from this peer.
    pub fn receive(
        &mut self,
        message: Message,
        forks: &mut Forks,
        now: u64,
        work: impl FnMut(&[u8; 32], &[u8]) -> [u8; 32],
        proof_ok: impl Fn(Proved<'_>) -> bool + Sync,
        held: impl Fn(&Tx) -> Option<Vec<u8>>,
    ) -> Result<Option<Message>, Stopped> {
        let answer = self.answer(message, forks, now, work, proof_ok, held)?;
        let asks = matches!(
            answer,
            Some(Message::GetHeaders(_) | Message::GetBlock(_) | Message::GetLight(_) | Message::GetProofs(..))
        );
        if asks || self.2 == 0 || matches!(self.0, Stage::Idle) {
            self.2 = now;
        }
        // It talks, and has left what it was asked unanswered too long, or changed its chain too often.
        if self.1 > AGAIN || now > self.2.saturating_add(PATIENCE) {
            return self.stop(Stopped::Bad);
        }
        Ok(answer)
    }

    /// Takes a message and gives the one to send back, as [`Peer::receive`] has it.
    fn answer(
        &mut self,
        message: Message,
        forks: &mut Forks,
        now: u64,
        work: impl FnMut(&[u8; 32], &[u8]) -> [u8; 32],
        proof_ok: impl Fn(Proved<'_>) -> bool + Sync,
        held: impl Fn(&Tx) -> Option<Vec<u8>>,
    ) -> Result<Option<Message>, Stopped> {
        let wanted = |want: &VecDeque<Digest>, block: &Block| want.front() == Some(&block.header.id());
        match (message, &mut self.0) {
            (asked, _) if asked.read() || matches!(asked, Message::GetBlock(_)) => Ok(served(&asked, forks)),
            (Message::Light(mut block), Stage::Fetching { want, .. }) if wanted(want, &block) => {
                // A merge is in no mempool, and its transactions keep no proof to put back: it is asked for whole.
                if !block.merge.is_empty() {
                    return Ok(Some(Message::GetBlock(block.header.id())));
                }
                let mut lacking = vec![];
                for (at, tx) in (0u32..).zip(&mut block.txs).filter(|(_, tx)| tx.pruned()) {
                    match held(tx) {
                        Some(proof) => tx.proof = proof,
                        None => lacking.push(at),
                    }
                }
                if lacking.is_empty() {
                    return self.add(&block, forks, now, work, proof_ok);
                }
                if lacking.len() > PLACES {
                    return Ok(Some(Message::GetBlock(block.header.id())));
                }
                let ask = Message::GetProofs(block.header.id(), lacking.clone());
                self.3 = Some((block, lacking));
                Ok(Some(ask))
            }
            (Message::GetProofs(id, places), _) => {
                // A proof held only as its hash, one a merge made later stands for, is not held.
                let proof = |block: &Block, at: &u32| {
                    Some(block.txs.get(usize::try_from(*at).ok()?).filter(|tx| !tx.pruned())?.proof.clone())
                };
                let proofs = forks.block(&id).and_then(|block| places.iter().map(|at| proof(&block, at)).collect());
                Ok(Some(proofs.map_or(Message::Missing(id), |proofs| Message::Proofs(id, proofs))))
            }
            (Message::Proofs(id, proofs), Stage::Fetching { want, .. }) if want.front() == Some(&id) => {
                // Each must be the proof whose hash the block came with: the block is its header's only so.
                let Some((mut block, lacking)) = self.3.take().filter(|(block, _)| block.header.id() == id) else {
                    return self.stop(Stopped::Bad);
                };
                let fits = |tx: &Tx, proof: &Vec<u8>| tx.proof == hash::hash(hash::Tag::Light, &[proof]);
                let place = |at: &u32| usize::try_from(*at).unwrap_or(usize::MAX);
                if proofs.len() != lacking.len()
                    || !lacking.iter().zip(&proofs).all(|(at, proof)| fits(&block.txs[place(at)], proof))
                {
                    return self.stop(Stopped::Bad);
                }
                for (at, proof) in lacking.iter().zip(proofs) {
                    block.txs[place(at)].proof = proof;
                }
                self.add(&block, forks, now, work, proof_ok)
            }
            (Message::Tip(header), Stage::Idle) if forks.header(&header.id()).is_none() => {
                self.0 = Stage::Measuring(None, vec![]);
                if forks.end(&header.prev).is_none() {
                    return Ok(Some(Message::GetHeaders(forks.locator())));
                }
                self.measure(&[header], forks, now, work)
            }
            // A tip that is known, or will show when the headers are next asked for.
            // Or what is no part of the conversation about the chain.
            (
                Message::Tip(_)
                | Message::Quiet
                | Message::At(..)
                | Message::Peers(_)
                | Message::Reach(_)
                | Message::Reached(..)
                | Message::Am(..)
                | Message::Relay(_)
                | Message::Report(_)
                | Message::GetRelays
                | Message::Relays(_)
                | Message::Client
                | Message::Refused(..),
                _,
            ) => Ok(None),
            (Message::Headers(headers), Stage::Measuring(..)) => self.measure(&headers, forks, now, work),
            (Message::Headers(headers), Stage::Fetching { from, marks, want }) if want.is_empty() => {
                // Up to where this batch was measured to, which may be short of all the peer sends.
                let mark = marks.pop_front();
                let mut at = *from;
                let ids = headers.iter().map_while(|h| {
                    let next = h.prev == at && Some(at) != mark;
                    at = if next { h.id() } else { at };
                    next.then_some(at)
                });
                let ids = ids.collect();
                if Some(at) != mark {
                    return Ok(Some(self.again(forks))); // its chain changed since it was measured
                }
                (*from, *want) = (at, ids);
                Ok(Some(self.next(forks)))
            }
            (Message::Block(block), Stage::Fetching { want, .. }) if wanted(want, &block) => {
                self.add(&block, forks, now, work, proof_ok)
            }
            (Message::Missing(id), Stage::Fetching { want, .. }) if want.front() == Some(&id) => {
                Ok(self.idle()) // for another peer to serve
            }
            _ => self.stop(Stopped::Bad),
        }
    }

    /// The whole block `message` brings, as [`Peer::receive`] would take it in: a block asked for, or a light one
    /// whose proofs are held or have come. For its proofs to be checked before the chain is locked; `None` for
    /// any other message, or one `receive` would refuse before its proofs.
    #[must_use]
    pub fn coming(&self, message: &Message, held: impl Fn(&Tx) -> Option<Vec<u8>>) -> Option<Block> {
        let Stage::Fetching { want, .. } = &self.0 else { return None };
        let wanted = |block: &Block| want.front() == Some(&block.header.id());
        match message {
            Message::Block(block) if wanted(block) => Block::decode(&block.encode()),
            Message::Light(block) if wanted(block) && block.merge.is_empty() => {
                let mut block = Block::decode(&block.encode())?;
                for tx in block.txs.iter_mut().filter(|tx| tx.pruned()) {
                    tx.proof = held(tx)?;
                }
                Some(block)
            }
            Message::Proofs(id, proofs) => {
                let (block, lacking) = self.3.as_ref().filter(|(block, _)| block.header.id() == *id)?;
                let mut block = Block::decode(&block.encode())?;
                for (at, proof) in lacking.iter().zip(proofs) {
                    let tx = block.txs.get_mut(usize::try_from(*at).ok()?)?;
                    (tx.proof == hash::hash(hash::Tag::Light, &[proof])).then(|| tx.proof.clone_from(proof))?;
                }
                (proofs.len() == lacking.len()).then_some(block)
            }
            _ => None,
        }
    }

    /// Takes in the block that was asked for and asks for the next.
    fn add(
        &mut self,
        block: &Block,
        forks: &mut Forks,
        now: u64,
        work: impl FnMut(&[u8; 32], &[u8]) -> [u8; 32],
        proof_ok: impl Fn(Proved<'_>) -> bool + Sync,
    ) -> Result<Option<Message>, Stopped> {
        match forks.add(block, work, now, proof_ok) {
            Ok(_) => {
                self.1 = 0;
                Ok(Some(self.next(forks)))
            }
            // A chain that leaves this node's deep is taken at twice its work, which only its last blocks show: the
            // headers were measured to their end, so the blocks before it are kept and the fetch goes on. Stopping
            // at the first left a node on a cheap chain one block nearer the real one at each new tip.
            Err(Refused::Deep) if self.more() => Ok(Some(self.next(forks))),
            Err(Refused::Deep) => self.stop(Stopped::Deep),
            Err(Refused::Disk(kind)) => self.stop(Stopped::Disk(kind)),
            Err(_) => self.stop(Stopped::Bad),
        }
    }

    /// Whether the fetch has blocks or batches left after the one just taken.
    fn more(&self) -> bool {
        matches!(&self.0, Stage::Fetching { marks, want, .. } if want.len() > 1 || !marks.is_empty())
    }

    /// Checks the next headers of the peer's chain. When the chain ends, starts fetching it if it has more work
    /// than this node's.
    fn measure(
        &mut self,
        headers: &[Header],
        forks: &Forks,
        now: u64,
        mut work: impl FnMut(&[u8; 32], &[u8]) -> [u8; 32],
    ) -> Result<Option<Message>, Stopped> {
        let Stage::Measuring(measured, marks) = &mut self.0 else { return self.stop(Stopped::Bad) };
        // A header too far ahead of this node's clock breaks no rule of the chain: the chain is measured up to
        // it, and the rest shows when the headers are next asked for. Its sender may be the one whose clock is
        // right.
        let headers = timely(headers, now);
        // Before the start is looked up: another block 0 also names another block before it (`GENESIS_PREV`), and
        // a peer not yet updated for a reset was banned as broken instead of left apart.
        if headers.iter().any(|h| h.height == 0 && h.id() != chain::GENESIS_ID) {
            return self.stop(Stopped::Apart);
        }
        let first = headers.first().map_or([0; 64], |h| h.prev);
        if measured.is_none() && !headers.is_empty() {
            let Some(end) = forks.end(&first) else { return self.stop(Stopped::Bad) };
            if forks.deep(&end) {
                return self.stop(Stopped::Deep);
            }
            *measured = Some(Box::new((first, end)));
        }
        let Some((from, end)) = measured.as_deref_mut() else { return Ok(self.idle()) };
        if !headers.is_empty() && first != end.id {
            return Ok(Some(self.again(forks))); // its chain changed between two batches
        }
        // The rules first, which cost nothing; then the work, which costs a RandomX hash a header, and none for a
        // last batch that leaves the chain lighter than this node's.
        let Some((keys, more)) = keyed(headers, end, now) else { return self.stop(Stopped::Bad) };
        if !more && !heavier(end, from, forks) {
            return Ok(self.idle());
        }
        // A header this node holds had its work checked when it came: a peer that sent the node's own batch again
        // and again kept the chain's lock busy with RandomX for nothing (gate, 2026-12-14).
        let known = |h: &Header| forks.end(&h.id()).is_some();
        if !headers.iter().zip(&keys).all(|(h, key)| known(h) || chain::worked(h, key, &mut work)) {
            return self.stop(Stopped::Bad);
        }
        if more {
            marks.push(end.id);
            return Ok(Some(Message::GetHeaders(vec![end.id])));
        }
        // The last batch is in hand, so with no full batch before it there is nothing to ask for again.
        let want = if marks.is_empty() { headers.iter().map(Header::id).collect() } else { VecDeque::new() };
        self.0 = Stage::Fetching { from: *from, marks: std::mem::take(marks).into(), want };
        Ok(Some(self.next(forks)))
    }

    /// Asks for the next block this node does not have, then for the next batch of headers, then for what the
    /// peer has beyond those. The last block before the peer is asked what more it has goes without its
    /// proofs: it is most often the new one, whose transactions this node has relayed.
    fn next(&mut self, forks: &Forks) -> Message {
        let Stage::Fetching { from, marks, want } = &mut self.0 else { return self.again(forks) };
        while want.front().is_some_and(|id| forks.header(id).is_some()) {
            want.pop_front();
        }
        match want.front() {
            Some(id) if want.len() == 1 && marks.is_empty() => Message::GetLight(*id),
            Some(id) => Message::GetBlock(*id),
            None if marks.is_empty() => self.again(forks),
            None => Message::GetHeaders(vec![*from]),
        }
    }

    /// Asks from the start, from where this node's chain is now.
    fn again(&mut self, forks: &Forks) -> Message {
        (self.0, self.1) = (Stage::Measuring(None, vec![]), self.1.saturating_add(1));
        Message::GetHeaders(forks.locator())
    }

    fn idle(&mut self) -> Option<Message> {
        (self.0, self.1) = (Stage::Idle, 0);
        None
    }

    fn stop(&mut self, why: Stopped) -> Result<Option<Message>, Stopped> {
        self.0 = Stage::Idle;
        Err(why)
    }
}

/// The most questions one `Ask` carries, and the most bytes of answers to them: a wallet asks for the rest again.
pub const ASKS: usize = 256;
/// The most bytes of answers to one `Ask` the path's last sends, all but the first.
pub const ANSWERS: usize = 8 << 20;

/// The questions in what an `Ask` carries: each its length in four bytes and the message. Only questions about the
/// chain a wallet reads ([`Message::read`]) and `GetRelays`. `None` if anything else is there, or more
/// than `ASKS`.
#[must_use]
pub fn asked(bytes: &[u8]) -> Option<Vec<Message>> {
    let chain = |message: &Message| message.read() || matches!(message, Message::GetRelays);
    parted(bytes).filter(|asks| asks.len() <= ASKS && asks.iter().all(chain))
}

/// Messages as one `Ask` carries them and its answer holds them: each its length in four bytes and the message.
#[must_use]
pub fn joined(messages: &[Message]) -> Vec<u8> {
    let sized = |message: &Message| {
        let bytes = message.encode();
        [&u32::try_from(bytes.len()).unwrap_or(0).to_le_bytes()[..], &bytes].concat()
    };
    messages.iter().flat_map(sized).collect()
}

/// The messages `joined` put in `bytes`, or `None` if one is not a message.
#[must_use]
pub fn parted(mut bytes: &[u8]) -> Option<Vec<Message>> {
    let mut messages = vec![];
    while let Some((len, rest)) = bytes.split_first_chunk::<4>() {
        let (message, rest) = rest.split_at_checked(usize::try_from(u32::from_le_bytes(*len)).ok()?)?;
        messages.push(Message::decode(message)?);
        bytes = rest;
    }
    bytes.is_empty().then_some(messages)
}

/// Questions on their way through a path's relays, and what came back of their answers.
pub struct Asking {
    id: u64,
    asks: usize,
    backs: Vec<route::Back>,
    chunks: Vec<(u32, Vec<u8>)>,
    all: Option<usize>,
}

impl Asking {
    /// `asks` wrapped for `path`, and the message that carries them to its first relay. `lot` must be fresh and secret.
    /// `None` if a key of the path is none, or the questions are too long.
    #[must_use]
    pub fn new(path: &[route::Hop], asks: &[Message], lot: &Digest) -> Option<(Self, Message)> {
        let mut count = 0_u8;
        let fresh = || {
            count += 1;
            std::array::from_fn(|i| hash(Tag::Route, &[&lot[..], &[count]])[i])
        };
        let (packet, backs) = route::wrap(path, &[], &joined(asks), route::Kind::Ask, fresh)?;
        let id = u64::from_le_bytes(std::array::from_fn(|i| lot[i]));
        Some((Self { id, asks: asks.len(), backs, chunks: vec![], all: None }, Message::Ask(id, packet)))
    }

    /// The number the questions went under, which each chunk of their answer carries.
    #[must_use]
    pub fn id(&self) -> u64 {
        self.id
    }

    /// Takes what the first relay said, and gives the answers once they are whole: as many as were asked or the first
    /// of them, and one at least. `Err` if it is no answer an honest path sends, a chunk past its length or one number
    /// twice, and the path is then dropped rather than waited on.
    ///
    /// # Errors
    /// `InvalidData`, as above.
    pub fn take(&mut self, said: Message) -> io::Result<Option<Vec<Message>>> {
        let Message::Back(id, n, chunk) = said else { return Ok(None) };
        if id != self.id {
            return Ok(None);
        }
        self.all = self.all.or_else(|| route::chunks(&self.backs, &chunk));
        if self.all.is_some_and(|all| usize::try_from(n).map_or(true, |n| n >= all))
            || self.chunks.iter().any(|(m, _)| *m == n)
        {
            return Err(ErrorKind::InvalidData.into());
        }
        self.chunks.push((n, chunk));
        if self.chunks.len() < self.all.ok_or(ErrorKind::InvalidData)? {
            return Ok(None);
        }
        let answers = route::read(&self.backs, &self.chunks).and_then(|bytes| parted(&bytes));
        answers
            .filter(|answers| !answers.is_empty() && answers.len() <= self.asks)
            .map(Some)
            .ok_or(ErrorKind::InvalidData.into())
    }
}

/// The answer to a question about the chain that needs no conversation: `GetBlock` or one a wallet reads by
/// ([`Message::read`]).
#[must_use]
pub fn served(message: &Message, forks: &Forks) -> Option<Message> {
    Some(match message {
        Message::GetHeaders(locator) => Message::Headers(fit(forks.after(locator, BATCH, HEADERS))),
        Message::GetBare(locator) => Message::Headers(forks.bare(locator, BATCH)),
        Message::GetBlock(id) => forks.block(id).map_or(Message::Missing(*id), |block| Message::Block(Box::new(block))),
        Message::GetLight(id) => forks.light(id).map_or(Message::Missing(*id), |block| Message::Light(Box::new(block))),
        Message::GetBody(id) => forks.light(id).map_or(Message::Missing(*id), |mut block| {
            block.header.aux.clear();
            Message::Light(Box::new(block))
        }),
        _ => return None,
    })
}

/// What to tell every peer when the active chain has a new last block.
#[must_use]
pub fn tip(forks: &Forks) -> Option<Message> {
    forks.full(&forks.state().tip()).map(Message::Tip)
}

/// Whether a `Headers` answer is as long as one may be, so the chain may go on after it: `BATCH` headers, or so
/// many bytes that one more might not have fitted.
#[must_use]
pub fn full(headers: &[Header]) -> bool {
    headers.len() == BATCH || size(headers) + chain::HEADER + 4 + chain::AUX > HEADERS
}

/// The chain's RandomX key at each of the first of `headers`, which follow `end`, that are mined under at most `KEYS`
/// keys, the chain's or their Monero blocks', and whether the peer may have more after those; `end` is moved past
/// them. `None` if one breaks a rule of the chain.
fn keyed(headers: &[Header], end: &mut chain::End, now: u64) -> Option<(Vec<[u8; 32]>, bool)> {
    let (mut keys, mut under) = (Vec::with_capacity(headers.len()), Vec::with_capacity(KEYS));
    for h in headers {
        let key = end.key();
        let mined = chain::monero::Block::decode(&h.aux).map_or(key, |monero| monero.seed);
        if !under.contains(&mined) {
            if under.len() == KEYS {
                return Some((keys, true));
            }
            under.push(mined);
        }
        if !end.push(h, now) {
            return None;
        }
        keys.push(key);
    }
    Some((keys, full(headers)))
}

/// The first of `headers` that are not too far ahead of this node's clock.
fn timely(headers: &[Header], now: u64) -> &[Header] {
    let early = headers.iter().position(|h| h.time > now.saturating_add(chain::FUTURE_LIMIT));
    &headers[..early.unwrap_or(headers.len())]
}

/// Whether the chain that ends in `end` and goes on from the block `from` is worth fetching: heavier than this
/// node's, and one that leaves it more than `forks::DEEPEST` back only at twice its work.
fn heavier(end: &chain::End, from: &Digest, forks: &Forks) -> bool {
    end.total > forks.end(&forks.state().tip()).map_or(0, |ours| ours.total)
        && (forks.outweighs(end.total) || !forks.end(from).is_some_and(|start| forks.far(&start)))
}

/// The first of `headers` that fit in `HEADERS` bytes.
fn fit(mut headers: Vec<Header>) -> Vec<Header> {
    let mut total = 0;
    let fitting = headers.iter().take_while(|h| {
        total += h.encode().len();
        total <= HEADERS
    });
    headers.truncate(fitting.count());
    headers
}

/// Bytes of `headers` on the wire.
fn size(headers: &[Header]) -> usize {
    headers.iter().map(|h| h.encode().len()).sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_payment_is_locked_by_more_than_two_thirds_of_the_coins_bonded() {
        let by = |relays: &[u8]| -> Vec<Lock> {
            let word = |relay: &u8| {
                let signature = Box::new([0; AM_SIGNATURE]);
                Lock { relay: [*relay; 32], height: 5, payments: vec![([1; 64], vec![([7; 64], 0)])], signature }
            };
            relays.iter().map(word).collect()
        };
        let even = [1, 2, 3, 4].map(|relay| ([relay; 32], 10));
        assert!(enough(&by(&[1, 2, 3]), &even) && !enough(&by(&[1, 2]), &even));
        assert!(!enough(&by(&[1, 2]), &even[..3]), "two thirds and no more");
        let uneven = [([1; 32], 90), ([2; 32], 10), ([3; 32], 10), ([4; 32], 10)];
        assert!(enough(&by(&[1]), &uneven) && !enough(&by(&[2, 3, 4]), &uneven), "by coins, not by relays");
        assert!(!enough(&by(&[9]), &even) && !enough::<Lock>(&[], &[]), "one not registered, and none registered");
    }

    #[test]
    fn a_relay_s_word_names_no_payment_and_no_coin_twice_and_holds_its_bounds() {
        let coin = |n: u32| ([7; 64], n);
        let word = |payments: Vec<Payment>| {
            let lock = Lock { relay: [1; 32], height: 8, payments, signature: Box::new([4; AM_SIGNATURE]) };
            Lock::decode(&lock.encode())
        };
        let id = |n: u32| -> Digest { std::array::from_fn(|i| n.to_le_bytes()[i % 4]) };
        let count = |n: usize| u32::try_from(n).unwrap();
        assert!(word(vec![([1; 64], vec![coin(0), coin(1)]), ([2; 64], vec![coin(2)])]).is_some());
        assert!(word(vec![]).is_none() && word(vec![([1; 64], vec![])]).is_none(), "nothing named");
        assert!(word(vec![([1; 64], vec![coin(0)]), ([1; 64], vec![coin(1)])]).is_none(), "a payment twice");
        assert!(word(vec![([1; 64], vec![coin(0), coin(0)])]).is_none(), "a coin twice in one");
        assert!(word(vec![([1; 64], vec![coin(0)]), ([2; 64], vec![coin(0)])]).is_none(), "a coin twice in two");
        let many = |n: usize| (0..count(n)).map(|n| (id(n), vec![coin(n)])).collect::<Vec<_>>();
        assert!(word(many(PAID)).is_some() && word(many(PAID + 1)).is_none());
        let coins = |n: usize| vec![([1; 64], (0..count(n)).map(coin).collect())];
        assert!(word(coins(COINS)).is_some() && word(coins(COINS + 1)).is_none());
    }

    #[test]
    fn a_node_says_its_protocol() {
        let am = Message::Am(Box::new([3; AM_KEY]), Box::new([4; AM_SIGNATURE]), 7).encode();
        assert!(matches!(Message::decode(&am), Some(Message::Am(_, _, 7))));
        assert!(Message::decode(&am[..am.len() - 4]).is_none(), "nor is one that says none");
        assert!(Message::decode(&am[..am.len() - 1]).is_none());
        assert!(Message::decode(&[&am[..], &[0]].concat()).is_none());
    }

    #[test]
    fn a_proof_is_asked_for_once() {
        let asks = |places: &[u32]| Message::decode(&Message::GetProofs([7; 64], places.to_vec()).encode());
        assert!(asks(&[0, 3, 9]).is_some());
        assert!(asks(&[0, 0]).is_none() && asks(&[3, 0]).is_none(), "named twice, its proof would be sent twice");
    }
    use state::State;
    use std::path::PathBuf;
    use std::sync::LazyLock;

    static MINER: LazyLock<keys::Address> = LazyLock::new(|| keys::address(&[9; 32], 0));
    const NOW: u64 = chain::GENESIS_TIME + 1_000_000;

    /// A node, its side of the conversation with the other node, and the kinds of message it has sent.
    struct Node(Forks, Peer, Vec<u8>, PathBuf);

    /// A node holding `blocks`, and the question it opens with.
    fn node<'a>(name: &str, blocks: impl IntoIterator<Item = &'a Block>) -> (Node, Message) {
        let dir = std::env::temp_dir().join(format!("coin-peer-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut forks = Forks::open(&dir, false, |_| true).unwrap();
        for b in blocks {
            forks.add(b, |_, _| [0; 32], NOW, |_| true).unwrap();
        }
        let (peer, ask) = Peer::new(&forks);
        (Node(forks, peer, vec![], dir), ask)
    }

    fn mine(state: &mut State, blocks: usize, nonce: u64) -> Vec<Block> {
        mine_every(chain::TARGET, state, blocks, nonce)
    }

    /// Mines `blocks` on `state`, `gap` seconds apart, told apart from rival blocks by `nonce`.
    fn mine_every(gap: u64, state: &mut State, blocks: usize, nonce: u64) -> Vec<Block> {
        let mined = (0..blocks).map(|_| {
            let height = state.height();
            if height == 0 {
                let b = state::genesis(); // every chain's first
                state.apply(&b, &[0; 32], NOW, |_| true).unwrap();
                return b;
            }
            let header = Header {
                aux: vec![],
                version: state::VERSION,
                height,
                prev: state.tip(),
                time: chain::GENESIS_TIME + height * gap,
                difficulty: state.difficulty(chain::GENESIS_TIME + height * gap),
                tree: state.tree_after(&[]).unwrap(),
                txs: [0; 64],
                nonce,
            };
            let coinbase = coinbase::pay(height, &[(MINER.clone(), money::reward(height))], [1; 32]);
            let mut b = Block { header, coinbase, reports: vec![], wrongs: vec![], txs: vec![], merge: vec![] };
            b.header.txs = b.txs_root();
            state.apply(&b, &[0; 32], NOW, |_| true).unwrap();
            b
        });
        mined.collect()
    }

    /// Carries messages between the two nodes, as wire bytes, until neither has more to say.
    fn talk(a: &mut Node, b: &mut Node, first: Vec<(bool, Message)>) -> Result<(), Stopped> {
        let mut waiting = VecDeque::from(first);
        while let Some((to_b, message)) = waiting.pop_front() {
            let (from, to) = if to_b { (&mut *a, &mut *b) } else { (&mut *b, &mut *a) };
            let bytes = message.encode();
            from.2.push(bytes[0]);
            let message = Message::decode(&bytes).unwrap();
            let reply = to.1.receive(message, &mut to.0, NOW, |_, _| [0; 32], |_| true, |_| None)?;
            waiting.extend(reply.map(|reply| (!to_b, reply)));
        }
        Ok(())
    }

    fn close(nodes: Vec<Node>) {
        for Node(forks, .., dir) in nodes {
            drop(forks);
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn a_new_node_fetches_the_chain_batch_by_batch_and_then_each_new_block() {
        let mut chain = State::default();
        let blocks = mine(&mut chain, 2 * BATCH + 3, 0);
        let ((mut a, a_asks), (mut b, b_asks)) = (node("full", &blocks), node("new", &[]));
        talk(&mut a, &mut b, vec![(true, a_asks), (false, b_asks)]).unwrap();
        assert!(*b.0.state() == chain);
        assert!(!a.2.contains(&3) && !a.2.contains(&10), "the node with the chain asked for no block");
        let asked = |kind: u8| b.2.iter().map(|sent| usize::from(*sent == kind)).sum::<usize>();
        assert_eq!((asked(3), asked(10)), (blocks.len() - 3, 2), "each block but 0 asked for once, two without proofs");

        let next = mine(&mut chain, 1, 0).remove(0);
        a.0.add(&next, |_, _| [0; 32], NOW, |_| true).unwrap();
        b.2.clear();
        let news = tip(&a.0).unwrap();
        talk(&mut a, &mut b, vec![(true, news)]).unwrap();
        assert!(*b.0.state() == chain);
        assert_eq!(b.2, [10, 0], "the block, then whether there is more");
        close(vec![a, b]);
    }

    #[test]
    fn a_new_block_comes_without_its_proofs_and_only_those_not_held_are_asked_for() {
        let mut chain = State::default();
        let blocks = mine(&mut chain, 2, 0);
        let ((mut a, a_asks), (mut b, b_asks), (mut c, c_asks), (mut d, d_asks)) =
            (node("has", &blocks), node("held", &blocks), node("lacks", &blocks), node("lied to", &blocks));
        talk(&mut a, &mut b, vec![(true, a_asks), (false, b_asks)]).unwrap();
        talk(&mut a, &mut c, vec![(false, c_asks)]).unwrap();
        talk(&mut a, &mut d, vec![(false, d_asks)]).unwrap();
        (a.2, b.2, c.2) = (vec![], vec![], vec![]);
        let note = note::Note { value: 1, rho: [1; 64], memo: [0; note::MEMO], lock: None };
        let paid = Tx {
            version: tx::VERSION,
            anchor: chain.tree().root(),
            not_before: 0,
            reveal: [0; 32],
            pool: 0,
            moves: vec![],
            nullifiers: vec![[1; 64], [2; 64]],
            outputs: vec![note::send(&note, &MINER, [3; 32]), note::send(&note, &MINER, [4; 32])],
            t_inputs: vec![],
            t_outputs: vec![],
            fee: 0,
            proof: vec![7; 100],
            bond: None,
            carried: vec![],
            calls: vec![],
        };
        let mut next = mine(&mut chain.clone(), 1, 0).remove(0);
        (next.header.tree, next.txs) = (chain.tree_after(std::slice::from_ref(&paid)).unwrap(), vec![paid]);
        next.header.txs = next.txs_root();
        chain.apply(&next, &[0; 32], NOW, |_| true).unwrap();
        a.0.add(&next, |_, _| [0; 32], NOW, |_| true).unwrap();

        let mut said = tip(&a.0).unwrap();
        for held in [None, None, Some(vec![7; 100])] {
            let (from, to) = if matches!(said, Message::GetLight(_)) { (&mut b, &mut a) } else { (&mut a, &mut b) };
            from.2.push(said.encode()[0]);
            let heard = Message::decode(&said.encode()).unwrap();
            said = to.1.receive(heard, &mut to.0, NOW, |_, _| [0; 32], |_| true, |_| held.clone()).unwrap().unwrap();
        }
        assert!(*b.0.state() == chain && a.2 == [2, 11] && b.2 == [10], "the proof it held was put back");
        let id = next.header.id();
        let Some(Message::Light(body)) = served(&Message::GetBody(id), &a.0) else { panic!("no body") };
        assert!(body.header.id() == id && body.header.aux.is_empty(), "the header's aux left out");
        let ids = |answer| match answer {
            Some(Message::Headers(headers)) => headers.iter().map(|h| (h.id(), h.aux.is_empty())).collect::<Vec<_>>(),
            _ => vec![],
        };
        let bare = ids(served(&Message::GetBare(vec![[0; 64]]), &a.0));
        let whole = ids(served(&Message::GetHeaders(vec![[0; 64]]), &a.0));
        assert!(!bare.is_empty() && bare.iter().all(|(_, empty)| *empty), "bare headers");
        assert_eq!(
            bare.iter().map(|(id, _)| id).collect::<Vec<_>>(),
            whole.iter().map(|(id, _)| id).collect::<Vec<_>>()
        );
        let news = tip(&a.0).unwrap();
        talk(&mut a, &mut c, vec![(true, news)]).unwrap();
        assert!(*c.0.state() == chain);
        assert_eq!(c.2, [10, 20, 0], "without proofs, then the proof it lacks, then whether there is more");

        // Invariant: a proof that is not the one the block was mined with is refused, whoever sends it.
        let mut hear = |said: Message| d.1.receive(said, &mut d.0, NOW, |_, _| [0; 32], |_| true, |_| None);
        let ask = hear(tip(&a.0).unwrap()).unwrap().unwrap();
        assert_eq!(ask.encode(), Message::GetLight(next.header.id()).encode());
        let light = Message::Light(Box::new(a.0.light(&next.header.id()).unwrap()));
        assert_eq!(hear(light).unwrap().unwrap().encode(), Message::GetProofs(next.header.id(), vec![0]).encode());
        assert_eq!(hear(Message::Proofs(next.header.id(), vec![vec![8; 100]])).err(), Some(Stopped::Bad));
        assert!(d.0.header(&next.header.id()).is_none());
        close(vec![a, b, c, d]);
    }

    #[test]
    fn the_chain_with_more_work_is_fetched_and_the_one_with_less_is_not() {
        let mut ours = State::default();
        let shared = mine(&mut ours, 2, 0);
        let mut theirs = ours.clone();
        let (short, long) = (mine(&mut ours, 3, 0), mine(&mut theirs, BATCH + 2, 1));
        let (mut a, a_asks) = node("less", shared.iter().chain(&short));
        let (mut b, b_asks) = node("more", shared.iter().chain(&long));
        talk(&mut a, &mut b, vec![(true, a_asks), (false, b_asks)]).unwrap();
        assert!(*a.0.state() == theirs && *b.0.state() == theirs);
        assert!(!b.2.contains(&3), "headers showed less work, so no block was asked for");
        close(vec![a, b]);
    }

    /// `blocks` with the Monero block of `seed` as the work of each: the smallest whose coinbase commits to it.
    fn merged(blocks: &mut [Block], seed: impl Fn(u64) -> u8) {
        for block in blocks {
            let mut blob = [&[16, 0, 1][..], &[8; 32], &[0; 4], &[2, 60, 1, 0xff, 5, 1, 1, 2]].concat();
            blob.extend([&[7; 32][..], &[35, 3, 33, 0], &chain::monero::commitment(&block.header), &[0, 0]].concat());
            let seed = [seed(block.header.height); 32];
            block.header.aux = chain::monero::Block::from_blob(&blob, seed, vec![]).unwrap().encode();
        }
    }

    #[test]
    fn a_chain_under_more_keys_than_a_batch_is_taken_under_is_measured_in_parts() {
        let mut chain = State::default();
        let mut blocks = mine(&mut chain, 3 * BATCH + 2, 0);
        // Every key its own, but where this chain's and Monero's take turns.
        merged(&mut blocks[1..], |height| u8::try_from(height).unwrap());
        merged(&mut blocks[BATCH + 1..=2 * BATCH], |_| 200);
        for turn in blocks[BATCH + 1..=2 * BATCH].iter_mut().step_by(2) {
            turn.header.aux = vec![];
        }
        let ((mut a, _), (mut b, b_asks)) = (node("keyed", &blocks), node("behind", &[]));
        talk(&mut a, &mut b, vec![(false, b_asks)]).unwrap();
        assert!(*b.0.state() == chain);
        assert!(blocks.iter().all(|block| b.0.full(&block.header.id()).unwrap().aux == block.header.aux));

        // No part asks for the work of more keys than a node is to make machines for at once.
        let (mut empty, asks) = node("asked", &[]);
        let ids = |message: Message| match message {
            Message::GetHeaders(ids) => ids,
            _ => panic!("headers are asked for"),
        };
        let Node(forks, peer, ..) = &mut empty;
        let mut from = ids(asks);
        let mut parts = vec![];
        while let Some(Message::Headers(headers)) = served(&Message::GetHeaders(from), &a.0) {
            let headers = Message::Headers(headers);
            let asked = peer.work_asked(&headers, forks, NOW);
            let keys: std::collections::HashSet<[u8; 32]> = asked.iter().map(|one| one.key).collect();
            assert!(keys.len() <= KEYS);
            parts.push(asked.len());
            let work = |_: &[u8; 32], _: &[u8]| [0; 32];
            match peer.receive(headers, forks, NOW, work, |_| true, |_| None).unwrap() {
                Some(Message::GetHeaders(ids)) => from = ids,
                _ => break,
            }
        }
        assert_eq!(parts.iter().sum::<usize>(), blocks.len() - 1, "every header's work once: {parts:?}");
        close(vec![a, b, empty]);
    }

    #[test]
    fn a_node_first_shown_a_cheap_chain_fetches_one_of_twice_the_work_to_its_end() {
        let deepest = usize::try_from(forks::DEEPEST).unwrap();
        let (mut cheap, mut real) = (State::default(), State::default());
        let (short, long) = (mine(&mut cheap, deepest + 2, 0), mine(&mut real, 3 * (deepest + 2), 1));
        let (mut a, a_asks) = node("cheap", &short);
        let (mut b, b_asks) = node("real", &long);
        assert!(*a.0.state() == cheap);
        // The blocks between the cheap chain's work and twice it are refused as deep one by one; the fetch goes on.
        talk(&mut a, &mut b, vec![(true, a_asks), (false, b_asks)]).unwrap();
        assert!(*a.0.state() == real && *b.0.state() == real);
        close(vec![a, b]);
    }

    #[test]
    fn the_headers_of_a_lighter_chain_cost_no_work() {
        let mut ours = State::default();
        let shared = mine(&mut ours, 2, 0);
        let mut theirs = ours.clone();
        let (short, rival) = (mine(&mut ours, 3, 0), mine(&mut theirs, 1, 1));
        let (mut a, _) = node("lighter", shared.iter().chain(&short));
        let Node(forks, peer, ..) = &mut a;
        let headers = Message::Headers(rival.iter().map(|b| b.header.clone()).collect());
        let asked = |peer: &Peer, message: &Message| peer.work_asked(message, forks, NOW).len();
        assert_eq!(asked(peer, &headers), 0, "nor beforehand");
        let held = Message::Headers(short.iter().map(|b| b.header.clone()).collect());
        assert_eq!(asked(peer, &held), 0, "nor headers this node holds");
        let mut longer = ours.clone();
        let next = Message::Headers(mine(&mut longer, 2, 0).iter().map(|b| b.header.clone()).collect());
        assert_eq!(asked(peer, &next), 2, "a heavier chain's are");
        let worked = |_: &[u8; 32], _: &[u8]| -> [u8; 32] { unreachable!("a lighter chain is not worked") };
        assert!(peer.receive(headers, forks, NOW, worked, |_| true, |_| None).unwrap().is_none());
        close(vec![a]);
    }

    #[test]
    fn a_peer_is_stopped_for_headers_without_work_or_a_message_nobody_asked_for() {
        let mut chain = State::default();
        // A second apart, so the chain runs a half-life ahead of its schedule and the difficulty rises above 1.
        let blocks = mine_every(1, &mut chain, 40, 0);
        assert!(blocks[39].header.difficulty > 1);
        let headers = || Message::Headers(blocks.iter().map(|b| b.header.clone()).collect());
        let (mut a, _) = node("strict", &[]);
        let Node(forks, peer, ..) = &mut a;

        assert_eq!(
            peer.receive(headers(), forks, NOW, |_, _| [0xff; 32], |_| true, |_| None).err(),
            Some(Stopped::Bad)
        );
        assert_eq!(
            peer.receive(headers(), forks, NOW, |_, _| [0; 32], |_| true, |_| None).err(),
            Some(Stopped::Bad),
            "idle"
        );

        *peer = Peer::new(forks).0;
        let ask = peer.receive(headers(), forks, NOW, |_, _| [0; 32], |_| true, |_| None).unwrap().unwrap();
        assert_eq!(ask.encode(), Message::GetBlock(blocks[1].header.id()).encode(), "block 0 it has");
        let wrong = Message::Block(Box::new(mine(&mut State::default(), 2, 7).remove(1)));
        assert_eq!(peer.receive(wrong, forks, NOW, |_, _| [0; 32], |_| true, |_| None).err(), Some(Stopped::Bad));
        assert_eq!(forks.state().height(), 1, "nothing was stored past block 0");

        // A chain from another block 0, as a node not yet updated after a reset has: apart, not blamed.
        let mut other = blocks[0].header.clone();
        other.time += 1;
        *peer = Peer::new(forks).0;
        let apart = Message::Headers(vec![other.clone()]);
        assert_eq!(peer.receive(apart, forks, NOW, |_, _| [0; 32], |_| true, |_| None).err(), Some(Stopped::Apart));
        // One whose block 0 follows another Monero block too, as every reset's does.
        other.prev[0] ^= 1;
        *peer = Peer::new(forks).0;
        let apart = Message::Headers(vec![other, blocks[1].header.clone()]);
        assert_eq!(peer.receive(apart, forks, NOW, |_, _| [0; 32], |_| true, |_| None).err(), Some(Stopped::Apart));
        close(vec![a]);
    }

    #[test]
    fn a_peer_whose_chain_keeps_changing_or_that_leaves_a_question_unanswered_is_stopped() {
        let blocks = mine(&mut State::default(), BATCH + 1, 0);
        let headers =
            |of: std::ops::Range<usize>| Message::Headers(blocks[of].iter().map(|b| b.header.clone()).collect());
        let (mut a, _) = node("patient", &[]);
        let Node(forks, peer, ..) = &mut a;
        let mut hears =
            |peer: &mut Peer, message, now| peer.receive(message, forks, now, |_, _| [0; 32], |_| true, |_| None);

        // A full batch, then one that does not follow it: the chain changed, and it is asked for from the start.
        // That is borne a few times with no block taken between, not without end.
        for round in 0..=AGAIN {
            assert!(matches!(hears(peer, headers(0..BATCH), NOW), Ok(Some(Message::GetHeaders(_)))));
            let anew = hears(peer, headers(0..1), NOW);
            assert_eq!(anew.is_err(), round == AGAIN, "round {round}");
        }

        // A question may wait while the peer says other things, for a time.
        *peer = Peer(Stage::Measuring(None, vec![]), 0, 0, None);
        assert!(matches!(hears(peer, Message::Quiet, NOW), Ok(None)));
        assert!(matches!(hears(peer, Message::Quiet, NOW + PATIENCE), Ok(None)));
        assert_eq!(hears(peer, Message::Quiet, NOW + PATIENCE + 1).err(), Some(Stopped::Bad));
        // With nothing asked, a peer may be quiet as long as it likes.
        assert!(matches!(hears(peer, Message::Quiet, NOW + 9 * PATIENCE), Ok(None)));
        close(vec![a]);
    }

    #[test]
    fn a_message_decodes_only_from_exactly_its_bytes() {
        let block = mine(&mut State::default(), 1, 0).remove(0);
        let (header, id) = (block.header.clone(), block.header.id());
        let to = [(keys::address(&[9; 32], 0), 1), (keys::address(&[9; 32], 1), 2)];
        let tx = Tx {
            version: tx::VERSION,
            anchor: [1; 64],
            not_before: 0,
            reveal: [0; 32],
            pool: 0,
            moves: vec![],
            nullifiers: vec![[1; 64], [2; 64]],
            outputs: coinbase::pay(0, &to, [1; 32]).rewards.into_iter().map(|reward| reward.output).collect(),
            t_inputs: vec![],
            t_outputs: vec![],
            fee: 0,
            proof: vec![1],
            bond: None,
            carried: vec![],
            calls: vec![],
        };
        let notice = Notice {
            key: Box::new([3; AM_KEY]),
            bond: [5; 64],
            place: "10.1.2.3:18444".parse().unwrap(),
            route: [6; route::KEY],
            time: 9,
            signature: Box::new([4; AM_SIGNATURE]),
        };
        let messages = [
            Message::GetHeaders(vec![id, [7; 64]]),
            Message::Headers(vec![header.clone(), header.clone()]),
            Message::Tip(header.clone()),
            Message::GetBlock(id),
            Message::GetBody(id),
            Message::GetBare(vec![id]),
            Message::Block(Box::new(block)),
            Message::Missing(id),
            Message::Tx(Box::new(tx), 7),
            Message::At(18_444, 7),
            Message::Reach(18_445),
            Message::Reached("203.0.113.7:18445".parse().unwrap(), true),
            Message::Refused([5; 64], "spends what a waiting transaction spends".into()),
            Message::Am(Box::new([3; AM_KEY]), Box::new([4; AM_SIGNATURE]), PROTOCOL),
            Message::Peers(vec!["10.1.2.3:18444".parse().unwrap(), "[2001:db8::1]:9".parse().unwrap()]),
            Message::Relay(Box::new(notice.clone())),
            Message::Relays(vec![notice.clone(), notice]),
            Message::Routes(vec![([1; 32], [6; route::KEY]), ([2; 32], [7; route::KEY])]),
            Message::Paths(vec![vec![([1; 32], [6; route::KEY])], vec![([2; 32], [7; route::KEY]); 2]]),
            Message::Ask(9, vec![1; route::SIZES[0]]),
            Message::Back(9, 3, vec![2; route::CHUNK]),
            Message::GetLocks,
            Message::Lock(Box::new(Lock {
                relay: [1; 32],
                height: 8,
                payments: vec![(id, vec![([2; 64], 3), ([4; 64], 5)]), ([6; 64], vec![([7; 64], 0)])],
                signature: Box::new([4; AM_SIGNATURE]),
            })),
            Message::Report(Box::new(Report {
                key: Box::new([3; AM_KEY]),
                stretch: 4,
                checked: vec![([1; 32], true), ([2; 32], false)],
                signature: Box::new([4; AM_SIGNATURE]),
            })),
        ];
        for message in messages {
            let bytes = message.encode();
            assert_eq!(Message::decode(&bytes).unwrap().encode(), bytes);
            assert!(Message::decode(&[&bytes[..], &[0]].concat()).is_none(), "a byte too many");
            assert!(Message::decode(&bytes[..bytes.len() - 1]).is_none(), "a byte too few");
        }
        assert!(matches!(Message::decode(&[7]), Some(Message::Quiet)) && Message::Quiet.encode() == [7]);
        assert!(matches!(Message::decode(&[30]), Some(Message::Client)) && Message::Client.encode() == [30]);
        assert!(Message::decode(&[30, 0]).is_none());
        assert!(
            Message::decode(&[]).is_none() && Message::decode(&[8]).is_none() && Message::decode(&[7, 0]).is_none()
        );
        assert!(Message::decode(&Message::Headers(vec![header; BATCH + 1]).encode()).is_none());
        assert!(Message::decode(&Message::GetHeaders(vec![id; LOCATOR + 1]).encode()).is_none());
        let node: SocketAddr = "10.1.2.3:18444".parse().unwrap();
        assert!(Message::decode(&Message::Peers(vec![node; NAMED + 1]).encode()).is_none());
        assert!(Message::decode(&[9]).is_none(), "no node named");
        assert!(matches!(Message::decode(&[24]), Some(Message::GetRelays)));
        assert!(Message::decode(&Message::Back(9, route::CHUNKS, vec![2; route::CHUNK]).encode()).is_none());
        // What an `Ask` carries: questions about the chain only, and every byte used.
        let asks = joined(&[
            Message::GetHeaders(vec![id]),
            Message::GetBare(vec![id]),
            Message::GetBody(id),
            Message::GetRelays,
        ]);
        assert_eq!(asked(&asks).map(|asks| joined(&asks)), Some(asks.clone()));
        assert!(asked(&asks[..asks.len() - 1]).is_none() && asked(&joined(&[Message::GetBlock(id)])).is_none());
        assert!(asked(&joined(&(0..=ASKS).map(|_| Message::GetRelays).collect::<Vec<_>>())).is_none());
    }

    #[test]
    fn relays_of_one_part_of_the_network_are_not_apart() {
        let relay = |key: u8, place: &str| Notice {
            key: Box::new([key; AM_KEY]),
            bond: [key; 64],
            place: place.parse().unwrap(),
            route: [0; route::KEY],
            time: 0,
            signature: Box::new([0; AM_SIGNATURE]),
        };
        let one = relay(1, "5.180.151.214:18445");
        assert!(apart(&one, &relay(2, "77.216.251.212:18445")));
        assert!(!apart(&one, &one), "one relay");
        assert!(!apart(&one, &relay(2, "5.180.9.9:18445")), "one /16");
        assert!(apart(&relay(1, "127.0.0.1:1"), &relay(2, "127.0.0.1:2")), "this machine's own addresses");
    }
}

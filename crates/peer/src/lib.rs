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

use calls::Contract;
use calls::wire::Wire;
use chain::{End, HEADER, Header};
use forks::{Forks, Refused};
use hash::{Digest, Tag, hash};
use keys::TAddr;
use state::Block;
use state::Report;
use std::borrow::Borrow;
use std::collections::{BTreeSet, HashSet, VecDeque};
use std::io::{self, ErrorKind};
use std::net::{Ipv6Addr, SocketAddr};
use turns::Link;
use tx::{Asset, Proved, Tx};

mod made;

pub use made::Made;

/// The most headers in one message.
pub const BATCH: usize = if cfg!(test) { 4 } else { 2_000 };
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
/// The most bytes of a question about a contract: its address and the keys a call may name. Read only past this check,
/// since each key of none takes 8 bytes on the wire and three times that in memory.
const ASKS_CONTRACT: usize = keys::T_ADDR + 8 + tx::full::KEYS * (8 + tx::full::KEY);
/// The most bytes of the answer: its program's hash and length, its coins and size, and what lies under each key asked.
const CONTRACT: usize = 1 + 64 + 24 + 8 + tx::full::KEYS * (16 + tx::full::KEY + machine::VALUE);
/// A node's address on the wire: 16 bytes, an IPv4 address written as IPv6 writes one, then the port.
const NODE: usize = coinbase::wrong::PLACE;

/// The version of what nodes say to each other and of the rules they hold blocks to, said with `Am`. It goes up
/// with every change an older node would not understand. A node keeps a link to a peer that runs `OLDEST` or
/// later, speaking to each in the forms that peer knows, and a change takes effect at a height set ahead, so that
/// updating one node splits nothing (spec: "Network", versions). 2: a
/// merged block's RandomX key bounded to Monero's schedule. 3: links padded
/// (`link::Seal::pad`) and quiet ones covered, toward peers from `PADS` on. 4: difficulty by ASERT, falling
/// within a long wait, and block times at most two targets ahead. 5: packets that ask
/// for an answer (`Ask`, `Back`), by which a wallet reads the chain through three relays. 6: a new key on each
/// side of a link every 65,536 messages or GiB (`link::Seal::steps`), toward peers from `STEPS` on. 7: the relays'
/// pool, a share of each block set aside and paid to the registered relays at each period's end
/// (`coinbase::relay_pay`), and the fee floor at 0.00001 coin; the public test network started again from its first
/// block with it. 8: a relay is its hub, with one stake: the channels its hub opens count with its bond, it is
/// paid once by name, its pay is held at its bond to the term's end from `money::HELD_FROM`, and its notice names
/// its hub. 9: coins at a k-of-n address (`keys::t_multi`), spent by `k` of its members' keys from
/// a height. 10: transparent addresses of 48 bytes, 24 under each hash (`keys::T_ADDR`), written in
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
/// to it as notes the chain makes (`tx::Bond`); payment channels are gone; a spend of an ordinary transparent address
/// is under ML-DSA-87 alone, its SLH-DSA key kept for a switch (`tx::BOTH_FROM`), and one of a k-of-n address under
/// both still; a new chain. 19: tokens, objects and
/// contracts from the first blocks, an amount of one held in a note or in the open, and programs with a store of
/// their own (`tx::ASSETS_FROM`, `tx::FULL_FROM`); each relay draws in secret whom it checks and opens the draw in
/// its report; 12 MB of transparent room, and a block's root over each transaction without its keys and signatures;
/// 0.00001 coin at least in an output in the open; no merge mining, a header without `aux` and RandomX with the chain's
/// own settings; each header names the state its block is built on, and a transaction's ID block 0's; long answers
/// read through relays in parts; a new chain. 20: relays vote the mined blocks final from a height
/// (`Message::Vote`, `money::VOTES_FROM`); the same chain. 21: a wallet asks for the newest final block's proof
/// (`Message::GetNewest`); the same chain. 22: relays' votes begin, from a block that a node of an earlier one does not
/// know of; the same chain up to it. 23: relays make the blocks from a height (`money::RELAYS_FROM`), and their words
/// may carry links for the draw from one a period before it (`money::LINKS_FROM`); the same chain up to that.
pub const PROTOCOL: u32 = 23;
/// The first protocol whose nodes give a wallet the newest final block's proof.
pub const NEWEST: u32 = 21;
/// The first protocol whose nodes read a relay's vote and a final block's proof.
pub const VOTES: u32 = 20;
/// The first protocol whose nodes read a relay's word on a payment.
pub const LOCKS: u32 = 16;
/// The first protocol whose nodes read padded messages.
pub const PADS: u32 = 3;
/// The first protocol whose nodes read a link's new keys.
pub const STEPS: u32 = 6;
/// The oldest protocol this node still speaks: 19, whose chain started again. An older node is refused at once
/// rather than parted from by work its chain does not have.
pub const OLDEST: u32 = 19;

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

/// A relay's vote on the block that is final next after `after` (spec: "Network", final blocks). It names no key: who
/// reads it has the relay's from its [`Notice`].
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Vote {
    /// The relay's name.
    pub relay: [u8; 32],
    /// The last final block as the vote was given, which names the decision: its height and ID.
    pub after: (u64, Digest),
    /// What the relay says.
    pub message: finality::Message,
    /// The relay's lasting key's signature over [`Vote::signed`].
    pub signature: Box<[u8; AM_SIGNATURE]>,
}

impl Vote {
    /// What the lasting key signs: the decision, the message and the network (`coinbase::wrong::voted`).
    #[must_use]
    pub fn signed(&self) -> Digest {
        coinbase::wrong::voted(&self.after, self.message)
    }

    /// The vote as bytes: what it is on the link, and in the file of the relay that rests on it.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let (height, id) = &self.after;
        [&self.relay[..], &self.signature[..], &height.to_le_bytes(), id, &self.message.encode()].concat()
    }

    /// The vote [`Vote::encode`] wrote, or `None` if the bytes are not one.
    #[must_use]
    pub fn decode(mut b: &[u8]) -> Option<Vote> {
        let b = &mut b;
        let (relay, signature) = (*tx::take(b)?, Box::new(*tx::take(b)?));
        let after = (u64::from_le_bytes(*tx::take(b)?), *tx::take(b)?);
        let message = finality::Message::decode(b).filter(|_| b.is_empty())?;
        Some(Vote { relay, after, message, signature })
    }
}

/// A relay's name and its signature in a block's proof.
pub type Signed = ([u8; 32], Box<[u8; AM_SIGNATURE]>);

/// The proof that a block is final: the second votes for it in one round of the decision after `after`, by relays
/// with more than two thirds of the coins that count in it ([`Final::enough`]). A node takes the block as final by
/// this alone, whether or not it heard the votes as they were given.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Final {
    /// The last final block before it, which names the decision: its height and ID.
    pub after: (u64, Digest),
    /// The block that is final.
    pub block: Digest,
    /// The round the votes were given in.
    pub round: u32,
    /// Each relay's name and its lasting key's signature over [`Final::signed`]: at least one, the names rising. No more
    /// than the decision has relays, which who checks it knows (`node`'s `votes`).
    pub votes: Vec<Signed>,
}

impl Final {
    /// What each of its relays signed: its second vote for the block in the round.
    #[must_use]
    pub fn signed(&self) -> Digest {
        let said = finality::Said::Second(Some(self.block));
        coinbase::wrong::voted(&self.after, finality::Message { round: self.round, said })
    }

    /// Whether its relays hold more than two thirds of the coins `bonded`, the decision's list. The signatures are
    /// checked apart, each by its relay's key.
    #[must_use]
    pub fn enough(&self, bonded: &[([u8; 32], u64)]) -> bool {
        most(|name| self.votes.binary_search_by_key(name, |(relay, _)| *relay).is_ok(), bonded)
    }

    /// The proof as bytes: what a node keeps with its last final block.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let (height, id) = &self.after;
        let mut b = [&height.to_le_bytes()[..], id, &self.block, &self.round.to_le_bytes()].concat();
        for (relay, signature) in &self.votes {
            b.extend(relay.iter().chain(&signature[..]));
        }
        b
    }

    /// The proof [`Final::encode`] wrote, or `None` if the bytes are not one.
    #[must_use]
    pub fn decode(mut b: &[u8]) -> Option<Final> {
        let b = &mut b;
        let after = (u64::from_le_bytes(*tx::take(b)?), *tx::take(b)?);
        let (block, round) = (*tx::take(b)?, u32::from_le_bytes(*tx::take(b)?));
        let mut votes: Vec<Signed> = Vec::new();
        while !b.is_empty() {
            let vote: Signed = (*tx::take(b)?, Box::new(*tx::take(b)?));
            // One order and no relay twice, so a proof has one form and a relay counts once.
            if votes.last().is_some_and(|last| last.0 >= vote.0) {
                return None;
            }
            votes.push(vote);
        }
        (!votes.is_empty()).then_some(Final { after, block, round, votes })
    }
}

/// A message between two nodes.
pub enum Message {
    /// Asks for the headers of the receiver's active chain after the first of these blocks that is on it, or from
    /// its first block if none is.
    GetHeaders(Vec<Digest>),
    /// The answer: at most `BATCH` headers in order, fewer only when the chain ends with them ([`full`]).
    Headers(Vec<Header>),
    /// The sender's mined chain has a new last block.
    Tip(Box<Header>),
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
    /// Asks for a block as a wallet reads it. Answered with `Body`.
    GetBody(Digest),
    /// The block asked for by `GetBody`: unsigned (`Block::unsigned`), each proof and each transparent input's keys
    /// and signatures as their hashes. Still its header's.
    Body(Box<Block>),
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
    /// A relay's vote on the next final block, passed from node to node: said only to a peer of [`VOTES`] or later.
    Vote(Box<Vote>),
    /// Asks such a peer for the proof of the block that became final next after the block with this ID. Answered
    /// with `Final`, or with `Missing` and that ID.
    GetFinal(Digest),
    /// Asks for the proof of the newest final block, as a wallet that catches up does. Answered with `Final`, or with
    /// `Missing` and zeros if there is none or it is longer than an answer may be.
    GetNewest,
    /// Asks such a peer for the proof that the block with this ID is final. Answered with `Final`, or not at all.
    GetProof(Digest),
    /// The proof that a block is final.
    Final(Box<Final>),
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
    /// Asks what the token or the object with this hash is ([`Asset::id`]): by a wallet paid it privately, which
    /// learns its hash alone. Answered with `Asset`, or with `Missing`.
    GetAsset(Digest),
    /// The token or the object asked for by its hash, in an amount that says nothing: the asker has its own.
    Asset(Box<Asset>),
    /// Asks for the full contract at an address and what lies under these keys of its store, at most as many as a call
    /// names: by a wallet that tries a call before it is signed. Answered with `Contract`.
    GetContract(TAddr, BTreeSet<Vec<u8>>),
    /// The contract asked for, of its store what was asked for alone, or that there is none.
    Contract(Option<Box<Contract>>),
    /// Asks for the program with this hash. Answered with `Program`, or with `Missing`.
    GetProgram(Digest),
    /// The program asked for.
    Program(Vec<u8>),
    /// A relay's block that the receiver knows a relay proposed: said, as the four after it, only to a peer of
    /// [`VOTES`] or later, and only once relays make the blocks.
    Made(Box<Made>),
    /// Asks such a peer for the relay's block with this ID. Answered with `Made`, or not at all.
    GetMade(Digest),
    /// Asks such a peer for these payments of the relay's block with this ID, by their places in it, rising: at least
    /// one and at most `PLACES`. Always answered with `Payments`: with none if that block is not here.
    GetPayments(Digest, Vec<u32>),
    /// The payments asked for of that block, in the order asked, as many as one message holds.
    Payments(Digest, Vec<Tx>),
    /// Asks such a peer for the headers from the final block with this ID back (`Forks::ran`). Answered with `Ran`.
    GetRan(Digest),
    /// The answer: at most `BATCH` headers, the newest first.
    Ran(Vec<Header>),
    /// The link of a relay's chain for the place that is open, which that relay shows once it is
    /// (`turns::Course::open`).
    Place(u64, Box<Link>),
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
    /// Whether this is a question a wallet reads the chain by: `GetHeaders`, `GetLight`, `GetBody`,
    /// `GetAsset`, `GetContract`, `GetProgram`, `GetRan` or `GetNewest`.
    #[must_use]
    pub fn read(&self) -> bool {
        matches!(
            self,
            Message::GetHeaders(_)
                | Message::GetLight(_)
                | Message::GetBody(_)
                | Message::GetAsset(_)
                | Message::GetContract(..)
                | Message::GetProgram(_)
                | Message::GetRan(_)
                | Message::GetNewest
        )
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
            Message::GetAsset(id) => (39, id.to_vec()),
            Message::Asset(asset) => (40, asset.encode()),
            Message::GetContract(at, keys) => (41, wired(&(*at, keys.iter().cloned().collect::<Vec<_>>()))),
            Message::Contract(contract) => (42, wired(&contract.as_deref().cloned())),
            Message::GetProgram(id) => (43, id.to_vec()),
            Message::Program(program) => (44, program.clone()),
            Message::Made(made) => (50, made.encode()),
            Message::GetMade(id) => (51, id.to_vec()),
            Message::GetPayments(id, places) => (52, asks(id, places)),
            Message::Payments(id, txs) => (53, pieces(id, txs.iter().map(Tx::encode))),
            Message::GetRan(id) => (54, id.to_vec()),
            Message::Ran(headers) => (55, headers.iter().flat_map(Header::encode).collect()),
            Message::Place(place, link) => (56, [&place.to_le_bytes()[..], &link[..]].concat()),
            Message::Light(block) => (11, block.light()),
            Message::Body(block) => (38, block.unsigned()),
            Message::Have(id) => (12, id.to_vec()),
            Message::GetTx(id) => (13, id.to_vec()),
            Message::Stem(tx, nonce) => (14, [&nonce.to_le_bytes()[..], &tx.encode()].concat()),
            Message::GetProofs(id, places) => (20, asks(id, places)),
            Message::Proofs(id, proofs) => (21, pieces(id, proofs.iter().cloned())),
            Message::GetRoutes => (16, vec![]),
            Message::Am(key, signature, protocol) => (22, [&key[..], &signature[..], &protocol.to_le_bytes()].concat()),
            Message::Relay(notice) => (23, notice.encode()),
            Message::Lock(lock) => (34, lock.encode()),
            Message::GetLocks => (35, vec![]),
            Message::Vote(vote) => (45, vote.encode()),
            Message::GetFinal(after) => (46, after.to_vec()),
            Message::GetProof(block) => (48, block.to_vec()),
            Message::GetNewest => (49, vec![]),
            Message::Final(proof) => (47, proof.encode()),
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

    /// Whether wire bytes are of relays' blocks and between nodes alone: `GetRan` a wallet may ask too.
    #[must_use]
    pub fn making(b: &[u8]) -> bool {
        matches!(b.first(), Some(50..=53 | 55 | 56))
    }

    /// What wire bytes are, in a word for a node's log.
    #[must_use]
    pub fn word(b: &[u8]) -> &'static str {
        match b.first() {
            Some(18) => "packet",
            Some(26) => "question",
            Some(27) => "answer",
            Some(6 | 14) => "transaction",
            Some(4 | 11 | 21 | 38 | 50 | 53) => "block",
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
        let (ids, nodes, headers) = (body.as_chunks::<64>(), body.as_chunks::<NODE>(), body.as_chunks::<HEADER>());
        Some(match kind {
            0 if ids.1.is_empty() && ids.0.len() <= LOCATOR => Message::GetHeaders(ids.0.to_vec()),
            1 if headers.1.is_empty() && headers.0.len() <= BATCH => Message::Headers(
                headers.0.iter().map(|header| Header::decode(&mut &header[..])).collect::<Option<_>>()?,
            ),
            2 if body.len() == HEADER => Message::Tip(Header::decode(&mut &*body)?.into()),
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
            11 if body.len() <= tx::BLOCK => Message::Light(Box::new(Block::decode(body)?)),
            38 if body.len() <= tx::BLOCK => Message::Body(Box::new(Block::decode_unsigned(body)?)),
            12 => Message::Have(body.try_into().ok()?),
            13 => Message::GetTx(body.try_into().ok()?),
            14 => {
                let (nonce, tx) = body.split_first_chunk()?;
                Message::Stem(Box::new(Tx::decode(tx)?), u64::from_le_bytes(*nonce))
            }
            20 => places(body).map(|(id, places)| Message::GetProofs(id, places))?,
            21 if body.len() <= tx::PROOFS + 68 * PLACES => {
                read_pieces(body).map(|(id, all)| Message::Proofs(id, all))?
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
            45 => Message::Vote(Box::new(Vote::decode(body)?)),
            46 => Message::GetFinal(body.try_into().ok()?),
            48 => Message::GetProof(body.try_into().ok()?),
            49 if body.is_empty() => Message::GetNewest,
            47 => Message::Final(Box::new(Final::decode(body)?)),
            19 => Message::Paths(paths(body)?),
            36 => Message::Reach(u16::from_le_bytes(body.try_into().ok()?)),
            37 => reached(body)?,
            39 => Message::GetAsset(body.try_into().ok()?),
            40 => {
                let mut rest = body;
                let asset = Asset::decode(&mut rest).filter(|_| rest.is_empty())?;
                Message::Asset(Box::new(asset))
            }
            41 if body.len() <= ASKS_CONTRACT => {
                let (at, keys): (_, Vec<Vec<u8>>) = unwired(body)?;
                let fits = keys.len() <= tx::full::KEYS && keys.iter().all(|key| key.len() <= tx::full::KEY);
                fits.then(|| Message::GetContract(at, keys.into_iter().collect()))?
            }
            42 if body.len() <= CONTRACT => Message::Contract(unwired::<Option<Contract>>(body)?.map(Box::new)),
            43 => Message::GetProgram(body.try_into().ok()?),
            44 if body.len() <= tx::full::PROGRAM => Message::Program(body.to_vec()),
            50..=56 => made::read(kind, body)?,
            _ => return None,
        })
    }
}

/// A question about some places of the block with this ID.
fn asks(id: &Digest, places: &[u32]) -> Vec<u8> {
    id.iter().copied().chain(places.iter().flat_map(|at| at.to_le_bytes())).collect()
}

/// The block and the places in it that `body` asks about, or `None` past the limit.
fn places(body: &[u8]) -> Option<(Digest, Vec<u32>)> {
    let (id, places) = body.split_first_chunk::<64>()?;
    let (places, rest) = places.as_chunks::<4>();
    let places: Vec<u32> = places.iter().map(|at| u32::from_le_bytes(*at)).collect();
    // Each place once, in order: a place named again would have what lies there sent again, a megabyte for four bytes.
    let once = places.is_sorted_by(|a, b| a < b);
    (rest.is_empty() && once && (1..=PLACES).contains(&places.len())).then_some((*id, places))
}

/// What was asked for of the block with this ID, each piece after its length.
fn pieces(id: &Digest, pieces: impl Iterator<Item = Vec<u8>>) -> Vec<u8> {
    let sized = |piece: Vec<u8>| [&u32::try_from(piece.len()).unwrap_or(0).to_le_bytes()[..], &piece].concat();
    id.iter().copied().chain(pieces.flat_map(sized)).collect()
}

/// The block's ID and the pieces in `body`, or `None` past the limit.
fn read_pieces(body: &[u8]) -> Option<(Digest, Vec<Vec<u8>>)> {
    let ((id, mut rest), mut pieces) = (body.split_first_chunk::<64>()?, vec![]);
    // Counted as they are read: a message has room for millions of empty ones.
    while let Some((len, after)) = rest.split_first_chunk::<4>().filter(|_| pieces.len() < PLACES) {
        let (piece, after) = after.split_at_checked(usize::try_from(u32::from_le_bytes(*len)).ok()?)?;
        pieces.push(piece.to_vec());
        rest = after;
    }
    (rest.is_empty() && !pieces.is_empty()).then_some((*id, pieces))
}

fn wired(what: &impl Wire) -> Vec<u8> {
    let mut b = vec![];
    what.put(&mut b);
    b
}

/// What `b` is, every byte of it used.
fn unwired<T: Wire>(mut b: &[u8]) -> Option<T> {
    T::get(&mut b).filter(|_| b.is_empty())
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
    /// Its chain has more work and branches off below the blocks this pruned node has, or it goes past the release's
    /// block without it. Not the peer's fault.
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
/// the question it has yet to answer was put, the block that came without its proofs and waits for those
/// this node lacks, with their places, and the final block that the next block of its chain names and this node does
/// not know yet.
pub struct Peer(Stage, u8, u64, Option<(Box<Block>, Vec<u32>)>, Option<Digest>);

enum Stage {
    /// Nothing asked.
    Idle,
    /// Headers asked for. Once the first have come: the chain so far, and the last ID of each full batch.
    Measuring(Option<Box<Measured>>, Vec<Digest>),
    /// By what its headers claim the peer's chain is worth fetching, and those whose work was not checked are asked for
    /// again: the last of the batches that wait. Then the chain is measured on from here, or fetched if it was its end.
    Working { measured: Box<Measured>, marks: Vec<Digest>, more: bool },
    /// The peer's chain has more work. `want` are the blocks still to fetch from the batch in hand; `marks` are
    /// the ends of the batches to ask for after it, the first of which starts after `from`.
    Fetching { from: Digest, marks: VecDeque<Digest>, want: VecDeque<Digest> },
}

/// A peer's chain as far as its headers were checked.
struct Measured {
    /// The block they start after.
    from: Digest,
    /// The chain with them.
    end: End,
    /// What it goes through.
    through: Through,
    /// The batches with headers that are new here and whose work waits until the chain is worth fetching: by then what
    /// all of them claim is more than this node's chain has. A few hundred bytes for each batch.
    waits: Vec<Batch>,
}

/// Headers whose rules were checked and not their work: the chain before the first, and the ID of the last, which
/// stands for all of them.
struct Batch {
    start: End,
    last: Digest,
    /// The work they claim.
    claims: u128,
}

impl Batch {
    /// Those of `headers` that are this batch, or `None` if it is not there: the peer's chain changed.
    fn of<'a>(&self, headers: &'a [Header]) -> Option<&'a [Header]> {
        let last = headers.iter().position(|h| h.id() == self.last)?;
        headers.get(..=last).filter(|_| headers[0].prev == self.start.id)
    }
}

/// Whether the headers of a chain measured so far have the last final block among them, and the one shown to be final
/// that is not here yet (`Forks::wanted`).
#[derive(Clone, Copy, Default)]
struct Through {
    last: bool,
    wanted: bool,
}

impl Through {
    /// The same with `headers` after those before.
    fn and(self, headers: &[Header], forks: &Forks) -> Through {
        let (last, wanted) = (forks.fixed(), forks.wanted());
        if last.is_none() && wanted.is_none() {
            return self;
        }
        let ids = headers.iter().map(|header| Some(header.id()));
        ids.fold(self, |so, id| Through { last: so.last || id == last, wanted: so.wanted || id == wanted })
    }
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
    /// Whether the peer's headers are being measured, or their work checked.
    #[must_use]
    pub fn measuring(&self) -> bool {
        matches!(self.0, Stage::Measuring(..) | Stage::Working { .. })
    }

    /// The heights of the headers `message` shows, rising, those too far ahead of this node's clock and those of a
    /// lighter chain too, each with the work hash that shows it is no made-up one: none for a header this node holds.
    /// For a relay that cannot know what it signed, which must know whether a block it takes has others on it already.
    /// None of a chain that leaves this node's more than `forks::DEEPEST` back: from the first block on, headers
    /// without end cost next to nothing.
    ///
    /// Its clock may be behind by up to a half-life of the difficulty. Within one, a header above the chain's end costs
    /// about half a block's work or more, whatever time it bears; any time taken, a few cheap ones would reach as high
    /// as their maker likes and keep the relay silent as long.
    #[must_use]
    pub fn shows(&self, message: &Message, forks: &Forks, now: u64) -> Vec<(u64, Option<Asked>)> {
        let (headers, measured) = match (message, &self.0) {
            (Message::Headers(headers), Stage::Measuring(measured, _)) => (&headers[..], measured.as_deref()),
            (Message::Tip(header), _) => (std::slice::from_ref(&**header), None),
            _ => return vec![],
        };
        let latest = now.saturating_add(chain::HALF_LIFE);
        let headers = timely(headers, latest);
        let first = headers.first().map_or([0; 64], |h| h.prev);
        let end = match measured {
            Some(measured) => Some(measured.end.clone()).filter(|end| end.id == first && near(&measured.from, forks)),
            None => forks.end(&first).filter(|end| !forks.deep(end) && !forks.far(end)),
        };
        let keys = end.and_then(|mut end| keyed(headers, &mut end, latest)).unwrap_or_default();
        let shown = |(h, key): (&Header, [u8; 32])| {
            let asked = || Asked { key, bytes: chain::blob(h).to_vec(), difficulty: h.difficulty };
            (h.height, forks.header(&h.id()).is_none().then(asked))
        };
        headers.iter().zip(keys).map(shown).collect()
    }

    /// The work hashes measuring `message` will ask for, headers of the peer's chain or its new last block, so they can
    /// be made beforehand, outside the chain's lock and on several threads, the hardest first: none where measuring
    /// asks for none, so a chain that breaks a rule, is too deep or is lighter than this node's as far as it was shown,
    /// and a header this node holds, cost no RandomX here either. Asks nothing of the peer and changes nothing: what it
    /// misses is hashed as the headers are measured.
    #[must_use]
    pub fn work_asked(&self, message: &Message, forks: &Forks, now: u64) -> Vec<Asked> {
        let (headers, measured) = match (message, &self.0) {
            (Message::Headers(headers), Stage::Working { measured, .. }) => {
                let Some(batch) = measured.waits.last() else { return vec![] };
                let Some(headers) = batch.of(headers) else { return vec![] };
                let keys = keyed(headers, &mut batch.start.clone(), now).unwrap_or_default();
                return hashes(&unworked(headers, &keys, forks), forks);
            }
            (Message::Headers(headers), Stage::Measuring(measured, _)) => (&headers[..], measured.as_deref()),
            (Message::Tip(header), Stage::Idle) => (std::slice::from_ref(&**header), None),
            _ => return vec![],
        };
        let headers = timely(headers, now);
        let first = headers.first().map_or([0; 64], |h| h.prev);
        let start = match measured {
            // Behind others that wait it waits too.
            Some(before) if before.end.id == first && before.waits.is_empty() => {
                Some((before.from, before.end.clone(), before.through))
            }
            Some(_) => None,
            None => forks.end(&first).filter(|end| !forks.deep(end)).map(|end| (first, end, Through::default())),
        };
        let Some((from, mut end, through)) = start else { return vec![] };
        let Some(keys) = keyed(headers, &mut end, now) else { return vec![] };
        if !worth(&end, &from, through.and(headers, forks), forks) {
            return vec![];
        }
        hashes(&unworked(headers, &keys, forks), forks)
    }

    /// A peer that has just connected, and the question to send it.
    #[must_use]
    pub fn new(forks: &Forks) -> (Peer, Message) {
        (Peer(Stage::Measuring(None, vec![]), 0, 0, None, None), Message::GetHeaders(forks.locator()))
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
        forks.anew();
        let answer = self.answer(message, forks, now, work, proof_ok, held);
        // A header of this node's own that could not be read makes a peer's look wrong.
        if let (Err(Stopped::Bad | Stopped::Deep), Some(kind)) = (&answer, forks.failed()) {
            return self.stop(Stopped::Disk(kind));
        }
        let answer = answer?;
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
                self.measure(&[*header], forks, now, work)
            }
            (Message::Missing(id), Stage::Fetching { want, .. }) if want.front() == Some(&id) => {
                Ok(self.idle()) // for another peer to serve
            }
            // A tip that is known, or will show when the headers are next asked for. The answer to a question asked beside
            // this conversation. Or what is no part of the conversation about the chain.
            (
                Message::Tip(_)
                | Message::Missing(_)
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
            (Message::Headers(headers), Stage::Working { .. }) => self.work(&headers, forks, now, work),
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
            Err(Refused::Deep | Refused::Astray) => self.stop(Stopped::Deep),
            Err(Refused::Last) => {
                self.4 = Some(block.header.last);
                Ok(self.idle())
            }
            Err(Refused::Disk(kind)) => self.stop(Stopped::Disk(kind)),
            Err(Refused::Fault) => self.stop(Stopped::Disk(ErrorKind::Other)),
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
            *measured = Some(Box::new(Measured { from: first, end, through: Through::default(), waits: vec![] }));
        }
        let Some(Measured { from, end, through, waits }) = measured.as_deref_mut() else { return Ok(self.idle()) };
        if !headers.is_empty() && first != end.id {
            return Ok(Some(self.again(forks))); // its chain changed between two batches
        }
        // The rules first, which cost nothing; then the work, which costs a RandomX hash a header, and none before the
        // chain is worth fetching by what it claims: from the first block on, headers at the lowest difficulty are free
        // to make without end.
        let (more, start) = (full(headers), end.clone());
        let Some(keys) = keyed(headers, end, now) else { return self.stop(Stopped::Bad) };
        *through = through.and(headers, forks);
        let worth = worth(end, from, *through, forks);
        if !worth && (!more || left(end, from, *through, forks)) {
            return Ok(self.idle());
        }
        let unworked = unworked(headers, &keys, forks);
        if worth && waits.is_empty() {
            if !unworked.iter().all(|(h, key)| chain::worked(h, key, &mut work)) {
                return self.stop(Stopped::Bad);
            }
        } else if !unworked.is_empty() {
            if waits.len() as u64 >= waiting(now) {
                return Ok(self.idle());
            }
            waits.push(Batch { last: end.id, claims: end.total - start.total, start });
        }
        // Of several batches the last is fetched as the others are: a chain that leaves this node's deep may have twice
        // its work only with that one's blocks, and the fetch ends at the first block refused with nothing after it.
        if more || !marks.is_empty() && !headers.is_empty() {
            marks.push(end.id);
        }
        if worth && !waits.is_empty() {
            // The one that claims the most first: a chain that claims work it has not got falls at the first hash, and
            // the cheap headers are hashed only once the dear ones held.
            waits.sort_by_key(|batch| batch.claims);
            let (Some(measured), marks) = (measured.take(), std::mem::take(marks)) else { return Ok(self.idle()) };
            self.0 = Stage::Working { measured, marks, more };
            return Ok(Some(self.on(forks)));
        }
        if more {
            return Ok(Some(Message::GetHeaders(vec![end.id])));
        }
        // The last batch is in hand, so with no full batch before it there is nothing to ask for again.
        let want = if marks.is_empty() { headers.iter().map(Header::id).collect() } else { VecDeque::new() };
        self.0 = Stage::Fetching { from: *from, marks: std::mem::take(marks).into(), want };
        Ok(Some(self.next(forks)))
    }

    /// Checks the work of a batch of headers that waited for it.
    fn work(
        &mut self,
        headers: &[Header],
        forks: &Forks,
        now: u64,
        mut work: impl FnMut(&[u8; 32], &[u8]) -> [u8; 32],
    ) -> Result<Option<Message>, Stopped> {
        let Stage::Working { measured, .. } = &mut self.0 else { return self.stop(Stopped::Bad) };
        let Some(batch) = measured.waits.pop() else { return self.stop(Stopped::Bad) };
        let Some(headers) = batch.of(headers) else {
            return Ok(Some(self.again(forks))); // its chain changed since
        };
        let mut start = batch.start.clone();
        let Some(keys) = keyed(headers, &mut start, now) else { return self.stop(Stopped::Bad) };
        if !unworked(headers, &keys, forks).iter().all(|(h, key)| chain::worked(h, key, &mut work)) {
            return self.stop(Stopped::Bad);
        }
        Ok(Some(self.on(forks)))
    }

    /// Asks for the next batch whose work waits, and after the last goes on with the chain: with its next headers, or
    /// its blocks if they were all.
    fn on(&mut self, forks: &Forks) -> Message {
        let Stage::Working { measured, marks, more } = &mut self.0 else { return self.again(forks) };
        if let Some(batch) = measured.waits.last() {
            return Message::GetHeaders(vec![batch.start.id]);
        }
        let marks = std::mem::take(marks);
        if !*more {
            self.0 = Stage::Fetching { from: measured.from, marks: marks.into(), want: VecDeque::new() };
            return self.next(forks);
        }
        let end = measured.end.clone();
        let (from, through) = (measured.from, measured.through);
        let ask = Message::GetHeaders(vec![end.id]);
        self.0 = Stage::Measuring(Some(Box::new(Measured { from, end, through, waits: vec![] })), marks);
        ask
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
        (self.0, self.1, self.4) = (Stage::Measuring(None, vec![]), self.1.saturating_add(1), None);
        Message::GetHeaders(forks.locator())
    }

    /// The question that has the peer's chain measured now, if nothing is asked of it and a block shown to be final is
    /// not here (`Forks::wanted`), for the peer that showed it has it.
    pub fn fetches(&mut self, forks: &Forks) -> Option<Message> {
        let asks = matches!(self.0, Stage::Idle) && forks.wanted().is_some();
        asks.then(|| self.again(forks))
    }

    /// Whether a block of the peer's chain named a final block that was not known here, so that the rest of its chain
    /// waits for that.
    #[must_use]
    pub fn waits(&self) -> bool {
        self.4.is_some()
    }

    /// The question that has the peer's chain measured again, if nothing is asked of it and the final block it waited
    /// for is known here.
    pub fn resumes(&mut self, forks: &Forks) -> Option<Message> {
        let known = self.4.is_some_and(|last| forks.is_final(&last));
        (known && matches!(self.0, Stage::Idle)).then(|| self.again(forks))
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

/// The most questions one `Ask` carries.
pub const ASKS: usize = 256;
/// The most bytes of answers one `Ask` is sent, after how many there are in all: of several answers as many as fit,
/// whose rest a wallet asks for again, and of one longer alone a part ([`part`]).
pub const ANSWERS: usize = fits(route::CHUNKS);

/// The most bytes of answers a part of `most` chunks holds, after how many there are in all.
#[must_use]
pub const fn fits(most: u32) -> usize {
    route::room(most) - 8
}

/// Which part of some answers one `Ask` wants: the byte it begins at, and the most chunks it may come in, `route::CHUNKS`
/// at most. Who asks several questions at once so keeps what is on its way within a link's room, however long the
/// answers are.
pub type Wanted = (usize, u32);
/// The most bytes the answers to one `Ask` have in all its parts: more than the longest `Headers` and the longest block
/// without its proofs.
const WHOLE: u64 = tx::BLOCK as u64 + (4 << 20);
/// Whether the answer `next`, as [`joined`] writes it, has room behind the `before` bytes of answers in a part of `most`
/// chunks: by this a relay ends a part, and by this who asked finds one ended early.
#[must_use]
pub fn follows((before, most): Wanted, next: &[u8]) -> bool {
    before.checked_add(next.len()).is_some_and(|all| all <= fits(most))
}

/// How often answers that change while they are asked for in parts are begun again.
const CHANGED: u8 = 8;

/// What an `Ask` carries: the part of the answers to send ([`Wanted`]), and the questions, each its length in four bytes
/// and the message. Only questions about the chain a wallet reads ([`Message::read`]) and `GetRelays`. `None` if
/// anything else is there, or more than `ASKS`.
#[must_use]
pub fn asked(bytes: &[u8]) -> Option<(Wanted, Vec<Message>)> {
    let chain = |message: &Message| message.read() || matches!(message, Message::GetRelays);
    let (from, rest) = bytes.split_first_chunk::<8>()?;
    let (most, asks) = rest.split_first_chunk::<4>()?;
    let most = Some(u32::from_le_bytes(*most)).filter(|most| (1..=route::CHUNKS).contains(most))?;
    let asks = parted(asks).filter(|asks| asks.len() <= ASKS && asks.iter().all(chain))?;
    Some(((usize::try_from(u64::from_le_bytes(*from)).ok()?, most), asks))
}

/// The part of `answers` one `Ask` is sent: how many bytes there are in all, then those from the first one
/// wanted on, as many as the chunks wanted hold.
#[must_use]
pub fn part(answers: &[u8], (from, most): Wanted) -> Vec<u8> {
    let rest = answers.get(from..).unwrap_or_default();
    [&(answers.len() as u64).to_le_bytes()[..], &rest[..rest.len().min(fits(most))]].concat()
}

/// The answers to some questions as their parts come, one for each [`Asking`].
pub struct Answers {
    bytes: Vec<u8>,
    all: u64,
    changed: u8,
    most: u32,
}

impl Default for Answers {
    fn default() -> Self {
        Self::by(route::CHUNKS)
    }
}

impl Answers {
    /// None yet, each part to come in `most` chunks at most.
    #[must_use]
    pub fn by(most: u32) -> Self {
        Self { bytes: vec![], all: 0, changed: 0, most }
    }

    /// The part to ask for next.
    #[must_use]
    pub fn wanted(&self) -> Wanted {
        (self.bytes.len(), self.most)
    }

    /// Takes the part an [`Asking`] for [`Answers::wanted`] gave, and gives the answers once they are whole: as many as
    /// the questions, `asks`, or the first of them, and one at least. Parts of answers that changed in between, as the
    /// chain's last headers do with a new block, are let go, and the next is asked from the first byte.
    ///
    /// # Errors
    /// `InvalidData` if it is no part an honest relay sends.
    pub fn take(&mut self, part: &[u8], asks: usize) -> io::Result<Option<Vec<Message>>> {
        let (all, more) = part.split_first_chunk::<8>().ok_or(ErrorKind::InvalidData)?;
        let all = u64::from_le_bytes(*all);
        if !self.bytes.is_empty() && all != self.all {
            self.changed += 1;
            self.bytes.clear();
            return if self.changed < CHANGED { Ok(None) } else { Err(ErrorKind::InvalidData.into()) };
        }
        // Each part but the last is as long as one may be, so the parts are few.
        let left = all.checked_sub(self.bytes.len() as u64).filter(|_| all <= WHOLE).ok_or(ErrorKind::InvalidData)?;
        if more.len() as u64 != left.min(fits(self.most) as u64) {
            return Err(ErrorKind::InvalidData.into());
        }
        self.all = all;
        self.bytes.extend(more);
        if (self.bytes.len() as u64) < all {
            return Ok(None);
        }
        let answers = parted(&self.bytes).filter(|answers| !answers.is_empty() && answers.len() <= asks);
        answers.map(Some).ok_or(ErrorKind::InvalidData.into())
    }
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

/// Questions on their way through a path's relays, and what came back of one part of their answers.
pub struct Asking {
    id: u64,
    backs: Vec<route::Back>,
    chunks: Vec<(u32, Vec<u8>)>,
    all: Option<usize>,
}

impl Asking {
    /// `asks` wrapped for `path`, the part of their answers that is wanted, and the message that carries them to its
    /// first relay. `lot` must be fresh and secret. `None` if a key of the path is none, or the questions are too long.
    #[must_use]
    pub fn new(path: &[route::Hop], asks: &[Message], (from, most): Wanted, lot: &Digest) -> Option<(Self, Message)> {
        let mut count = 0_u8;
        let fresh = || {
            count += 1;
            let fresh = hash(Tag::Route, &[&lot[..], &[count]]);
            std::array::from_fn(|i| fresh[i])
        };
        let asks = [&(from as u64).to_le_bytes()[..], &most.to_le_bytes(), &joined(asks)].concat();
        let (packet, backs) = route::wrap(path, &[], &asks, route::Kind::Ask, fresh)?;
        let id = u64::from_le_bytes(std::array::from_fn(|i| lot[i]));
        Some((Self { id, backs, chunks: vec![], all: None }, Message::Ask(id, packet)))
    }

    /// The number the questions went under, which each chunk of their answer carries.
    #[must_use]
    pub fn id(&self) -> u64 {
        self.id
    }

    /// Takes what the first relay said, and gives the part of the answers asked for once it is whole, for
    /// [`Answers::take`]. `Err` if it is nothing an honest path sends, a chunk past its length or one number twice, and
    /// the path is then dropped rather than waited on.
    ///
    /// # Errors
    /// `InvalidData`, as above.
    pub fn take(&mut self, said: Message) -> io::Result<Option<Vec<u8>>> {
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
        route::read(&self.backs, &self.chunks).map(Some).ok_or(ErrorKind::InvalidData.into())
    }
}

/// The answer to a question about the chain that needs no conversation: `GetBlock` or one a wallet reads by
/// ([`Message::read`]).
#[must_use]
pub fn served(message: &Message, forks: &Forks) -> Option<Message> {
    Some(match message {
        Message::GetHeaders(locator) => Message::Headers(forks.after(locator, BATCH)),
        Message::GetBlock(id) => forks.block(id).map_or(Message::Missing(*id), |block| Message::Block(Box::new(block))),
        Message::GetLight(id) => forks.light(id).map_or(Message::Missing(*id), |block| Message::Light(Box::new(block))),
        Message::GetBody(id) => forks.light(id).map_or(Message::Missing(*id), |block| Message::Body(Box::new(block))),
        Message::GetAsset(id) => {
            forks.state().form(id).map_or(Message::Missing(*id), |asset| Message::Asset(Box::new(asset.clone())))
        }
        Message::GetContract(at, keys) => Message::Contract(forks.state().finds(at, keys).map(Box::new)),
        Message::GetProgram(id) => {
            forks.state().program(id).map_or(Message::Missing(*id), |program| Message::Program(program.to_vec()))
        }
        Message::GetRan(id) => Message::Ran(forks.ran(id, BATCH)),
        Message::GetNewest => {
            let proof = forks.last().filter(|last| last.proof.len() < ANSWERS - 8);
            let proof = proof.and_then(|last| Final::decode(&last.proof));
            proof.map_or(Message::Missing([0; 64]), |proof| Message::Final(Box::new(proof)))
        }
        _ => return None,
    })
}

/// What to tell every peer when the mined chain has a new last block.
#[must_use]
pub fn tip(forks: &Forks) -> Option<Message> {
    forks.header(&forks.mined_tip()?).map(|header| Message::Tip(header.into()))
}

/// Whether a `Headers` answer is as long as one may be, so the chain may go on after it.
#[must_use]
pub fn full(headers: &[Header]) -> bool {
    headers.len() == BATCH
}

/// The chain's RandomX key at each of `headers`, which follow `end`; `end` is moved past them. `None` if one breaks a
/// rule of the chain.
fn keyed(headers: &[Header], end: &mut chain::End, now: u64) -> Option<Vec<[u8; 32]>> {
    let next = |h| {
        let key = end.key();
        end.push(h, now).then_some(key)
    };
    headers.iter().map(next).collect()
}

/// The first of `headers` that are not too far ahead of this node's clock.
fn timely(headers: &[Header], now: u64) -> &[Header] {
    let early = headers.iter().position(|h| h.time > now.saturating_add(chain::FUTURE_LIMIT));
    &headers[..early.unwrap_or(headers.len())]
}

/// Those of `headers` whose work is to be checked, each with its key of `keys`, the hardest first: all but the ones
/// this node holds, whose work was checked when they came. A peer that sent the node's own batch again and again kept
/// the chain's lock busy with RandomX for nothing (gate, 2026-12-14).
fn unworked<'a>(headers: &'a [Header], keys: &[[u8; 32]], forks: &Forks) -> Vec<(&'a Header, [u8; 32])> {
    let unknown = headers.iter().zip(keys.iter().copied()).filter(|(h, _)| forks.header(&h.id()).is_none());
    let mut unknown: Vec<_> = unknown.collect();
    unknown.sort_by_key(|(h, _)| std::cmp::Reverse(h.difficulty));
    unknown
}

/// The most batches of a peer's headers whose work waits, at the time `now`: twice as many as a chain with a mined
/// block each `chain::TARGET` has had time for, and two more. It counts mined blocks alone, which come no closer
/// together for long: it may be more generous than the chain is long, never tighter. By the time and not by this node's
/// own height, which is low where it was away for long.
fn waiting(now: u64) -> u64 {
    2 * (now.saturating_sub(chain::GENESIS_TIME) / chain::TARGET / BATCH as u64) + 2
}

/// The work hashes of these headers, to be made beforehand.
fn hashes(unworked: &[(&Header, [u8; 32])], forks: &Forks) -> Vec<Asked> {
    // With a header of this node's own that could not be read the keys may be wrong: who measures them says so.
    if forks.failed().is_some() {
        return vec![];
    }
    let asked =
        |(h, key): &(&Header, [u8; 32])| Asked { key: *key, bytes: chain::blob(h).to_vec(), difficulty: h.difficulty };
    unworked.iter().map(asked).collect()
}

/// Whether a chain that goes on from this node's block `from` leaves it at most `forks::DEEPEST` back.
fn near(from: &Digest, forks: &Forks) -> bool {
    !forks.end(from).is_some_and(|start| forks.far(&start))
}

/// Whether the chain that ends in `end` and goes on from the block `from` is worth fetching: heavier than this
/// node's, and one that leaves it more than `forks::DEEPEST` back only at twice its work. One that is not `through`
/// the last final block never is, and one through a block shown to be final is whatever its work.
fn worth(end: &End, from: &Digest, through: Through, forks: &Forks) -> bool {
    let near = near(from, forks);
    let heavier = end.total > forks.mined_tip().and_then(|tip| forks.end(&tip)).map_or(0, |ours| ours.total);
    (through.last || forks.holds(from)) && (through.wanted && near || heavier && (near || forks.outweighs(end.total)))
}

/// Whether that chain went past the last final block without it, so that nothing more of it can make it worth fetching.
fn left(end: &End, from: &Digest, through: Through, forks: &Forks) -> bool {
    let last = forks.fixed().and_then(|id| forks.header(&id));
    !through.last && !forks.holds(from) && last.is_some_and(|last| end.height > last.height)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_answer_follows_if_it_fits_to_the_byte_and_not_a_byte_over() {
        for most in 1..=route::CHUNKS {
            for next in [joined(&[Message::Quiet]), joined(&[Message::Missing([7; 64])])] {
                let room = fits(most) - next.len();
                assert!(follows((room, most), &next) && !follows((room + 1, most), &next));
                // One that fits so goes whole in the part, and of one a byte longer the part leaves a byte.
                let given = |before: usize| part(&[vec![0; before], next.clone()].concat(), (0, most)).len() - 8;
                assert_eq!((given(room), given(room + 1)), (room + next.len(), room + next.len()));
            }
        }
        assert!(!follows((usize::MAX, 1), &[0]));
    }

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

    /// A block that fills the chain's limits goes in each message that brings one.
    #[test]
    fn the_largest_block_is_read_from_each_message_that_brings_one() {
        let report = coinbase::checks::Report {
            key: Box::new([0; AM_KEY]),
            stretch: 0,
            step: [0; 32],
            name: [0; 32],
            passed: true,
            signature: Box::new([0; AM_SIGNATURE]),
        };
        let filled = |merge| {
            let mut block = Box::new(state::genesis());
            let room = tx::BLOCK - block.encode().len();
            block.reports = vec![report.clone(); room / (4 + report.encode().len())];
            block.merge = vec![1; merge];
            block
        };
        assert!(filled(0).encode().len() > tx::BLOCK - 8_000);
        for message in [Message::Light(filled(0)), Message::Body(filled(0))] {
            assert!(Message::decode(&message.encode()).is_some());
        }
        let whole = Message::Block(filled(tx::PROOFS)).encode();
        assert!(whole.len() <= link::MOST && Message::decode(&whole).is_some());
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
    fn answers_longer_than_one_way_back_come_in_parts() {
        let nodes = [1, 2, 3].map(|seed| route::Keys::new([seed; 64], [seed; 32]));
        let path = nodes.each_ref().map(|node| (*node.name(), node.public()));
        let asks = [Message::GetBody([0; 64]), Message::GetRelays];
        // One part asked for from where the parts before it end, answered from `whole`, and what came of it.
        let step = |answers: &mut Answers, whole: &[u8]| {
            let (mut asking, Message::Ask(id, mut packet)) =
                Asking::new(&path, &asks, answers.wanted(), &[7; 64]).unwrap()
            else {
                panic!("not a question");
            };
            let mut backs = vec![];
            let chunks = loop {
                let (peeled, back, _) = nodes[backs.len()].peel(&packet, route::Kind::Ask).unwrap();
                match peeled {
                    route::Peeled::Next(_, on) => (packet, ()) = (on, backs.push(back)),
                    route::Peeled::Last(bytes) => {
                        let (from, asked) = asked(&bytes).unwrap();
                        assert_eq!((from, joined(&asked)), (answers.wanted(), joined(&asks)));
                        break route::answer(&back, &part(whole, from)).unwrap();
                    }
                }
            };
            let came = (0..).zip(chunks).find_map(|(n, mut chunk)| {
                backs.iter().rev().for_each(|back| back.cover(n, &mut chunk));
                asking.take(Message::Back(id, n, chunk)).unwrap()
            });
            answers.take(&came.expect("a whole part"), asks.len())
        };
        let report = |byte: u8| Report {
            key: Box::new([byte; AM_KEY]),
            stretch: 0,
            step: [0; 32],
            name: [0; 32],
            passed: true,
            signature: Box::new([byte; AM_SIGNATURE]),
        };
        let block = |count: usize, byte: u8| {
            let block = Block { reports: vec![report(byte); count], ..state::genesis() };
            joined(&[Message::Body(Box::new(block)), Message::Relays(vec![])])
        };
        // A block of 2 MB: five parts, the last a short one.
        let (whole, mut answers) = (block(300, 1), Answers::default());
        let parts = whole.len().div_ceil(ANSWERS);
        assert!(parts > 4);
        for _ in 1..parts {
            assert!(step(&mut answers, &whole).unwrap().is_none());
        }
        let read = step(&mut answers, &whole).unwrap().expect("whole");
        assert_eq!(joined(&read), whole);
        // By two chunks a part it takes more of them, none longer, and reads the same.
        let (parts, mut answers) = (whole.len().div_ceil(fits(2)), Answers::by(2));
        assert_eq!(part(&whole, answers.wanted()).len(), 8 + fits(2));
        for _ in 1..parts {
            assert!(step(&mut answers, &whole).unwrap().is_none());
        }
        assert_eq!(joined(&step(&mut answers, &whole).unwrap().expect("whole")), whole);
        // No part of no chunks, and none of more than an answer may have.
        let most = |most: u32| asked(&[&[0; 8][..], &most.to_le_bytes(), &joined(&asks)].concat()).is_some();
        assert!(most(1) && most(route::CHUNKS) && !most(0) && !most(route::CHUNKS + 1));
        // They changed after the first part: begun again, and read as they are now.
        let (longer, mut answers) = (block(450, 2), Answers::default());
        assert!(step(&mut answers, &whole).unwrap().is_none() && step(&mut answers, &longer).unwrap().is_none());
        assert_eq!(answers.wanted(), (0, route::CHUNKS));
        let read = (0..longer.len().div_ceil(ANSWERS)).find_map(|_| step(&mut answers, &longer).unwrap());
        assert_eq!(read.map(|read| joined(&read)), Some(longer.clone()));
        // A last that changes them at every part is left, as is one that sends less than a part, or more than there is.
        let mut answers = Answers::default();
        let ended = (0..100).find_map(|n| step(&mut answers, if n % 2 == 0 { &whole } else { &longer }).err());
        assert_eq!(ended.map(|e| e.kind()), Some(ErrorKind::InvalidData));
        let took =
            |all: u64, bytes: usize| Answers::default().take(&[&all.to_le_bytes()[..], &vec![0; bytes]].concat(), 2);
        assert!(took(2 * ANSWERS as u64, ANSWERS).unwrap().is_none());
        assert!(took(2 * ANSWERS as u64, ANSWERS - 1).is_err() && took(8, 9).is_err() && took(0, 0).is_err());
        assert!(took(WHOLE + 1, ANSWERS).is_err() && Answers::default().take(&[0; 7], 2).is_err());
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
        let mut forks = Forks::open(&dir, false, state::Machine::here().into(), |_| true).unwrap();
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
        mine_at(|height| chain::GENESIS_TIME + height * gap, state, blocks, nonce)
    }

    /// Mines `blocks` on `state`, each at the time its height has.
    fn mine_at(time: impl Fn(u64) -> u64, state: &mut State, blocks: usize, nonce: u64) -> Vec<Block> {
        let mined = (0..blocks).map(|_| {
            let height = state.height();
            if height == 0 {
                let b = state::genesis(); // every chain's first
                state.apply(&b, &[0; 32], NOW, |_| true, &state::Machine::here()).unwrap();
                return b;
            }
            let header = Header {
                version: state::VERSION,
                height,
                prev: state.tip(),
                time: time(height),
                difficulty: state.difficulty(time(height)),
                tree: state.tree_after(&[]).unwrap(),
                state: state.root(),
                last: [0; 64],
                txs: [0; 64],
                nonce,
            };
            let coinbase = coinbase::pay(height, &[(MINER.clone(), money::reward(height))], [1; 32]);
            let mut b = Block {
                header,
                coinbase,
                reports: vec![],
                wrongs: vec![],
                txs: vec![],
                merge: vec![],
                results: vec![],
                link: None,
                round: 0,
            };
            b.header.txs = b.txs_root();
            state.apply(&b, &[0; 32], NOW, |_| true, &state::Machine::here()).unwrap();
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
        assert_eq!(
            (asked(3), asked(10)),
            (blocks.len() - 2, 1),
            "each block but 0 asked for once, the last without proofs"
        );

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
        let note = note::Note { value: 1, thing: note::Thing::NONE, rho: [1; 64], memo: [0; note::MEMO], lock: None };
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
            full: None,
            seals: vec![],
        };
        let mut next = mine(&mut chain.clone(), 1, 0).remove(0);
        (next.header.tree, next.txs) = (chain.tree_after(std::slice::from_ref(&paid)).unwrap(), vec![paid]);
        next.header.txs = next.txs_root();
        chain.apply(&next, &[0; 32], NOW, |_| true, &state::Machine::here()).unwrap();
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
        let Some(Message::Body(body)) = served(&Message::GetBody(id), &a.0) else { panic!("no body") };
        assert_eq!(body.header.id(), id);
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

    #[test]
    fn a_lighter_chain_is_fetched_for_a_final_block_on_it_and_a_heavier_one_that_leaves_one_is_not() {
        let mut ours = State::default();
        let shared = mine(&mut ours, 2, 0);
        let mut theirs = ours.clone();
        let (long, short) = (mine(&mut ours, BATCH + 3, 0), mine(&mut theirs, 3, 1));
        let (mut a, a_asks) = node("final-long", shared.iter().chain(&long));
        let (mut b, b_asks) = node("final-short", shared.iter().chain(&short));
        let block = short[1].header.id();
        assert_eq!(b.0.finish(&block, &[1], 0, NOW, |_| true), Ok(forks::Finished::Final(false)));
        talk(&mut a, &mut b, vec![(true, a_asks), (false, b_asks)]).unwrap();
        assert!(*a.0.state() == ours && *b.0.state() == theirs);
        assert!(!a.2.contains(&3) && !b.2.contains(&3), "neither has a chain the other would take");
        // Shown the final block, the first asks for the chain through it: only that peer's, and once.
        assert!(a.1.fetches(&a.0).is_none());
        assert_eq!(a.0.finish(&block, &[1], 0, NOW, |_| true), Ok(forks::Finished::Not));
        let asks = a.1.fetches(&a.0).unwrap();
        talk(&mut a, &mut b, vec![(true, asks)]).unwrap();
        assert!(*a.0.state() == ours && a.1.fetches(&a.0).is_none(), "here now, and nothing more to ask for");
        assert_eq!(a.0.finish(&block, &[1], 0, NOW, |_| true), Ok(forks::Finished::Final(true)));
        assert!(*a.0.state() == theirs);
        close(vec![a, b]);
    }

    #[test]
    fn a_chain_of_many_batches_is_asked_the_work_of_each_header_once() {
        let mut chain = State::default();
        let blocks = mine(&mut chain, 3 * BATCH + 2, 0);
        let ((mut a, _), (mut b, b_asks)) = (node("keyed", &blocks), node("behind", &[]));
        talk(&mut a, &mut b, vec![(false, b_asks)]).unwrap();
        assert!(*b.0.state() == chain);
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

    #[cfg_attr(feature = "relay-blocks", ignore = "longer than the mined chain: a node goes back 288 blocks")]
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

    #[cfg_attr(feature = "relay-blocks", ignore = "longer than the mined chain: a node goes back 288 blocks")]
    #[test]
    fn a_chain_with_twice_the_work_only_by_its_last_few_blocks_is_fetched_to_its_end() {
        let deepest = usize::try_from(forks::DEEPEST).unwrap();
        let claims = |blocks: &[Block]| blocks.iter().map(|block| u128::from(block.header.difficulty)).sum::<u128>();
        let (mut cheap, mut real) = (State::default(), State::default());
        let short = mine(&mut cheap, deepest + 2, 0);
        let mut long = vec![];
        while claims(&long) < 2 * claims(&short) {
            long.extend(mine(&mut real, 1, 1));
        }
        assert_ne!((long.len() - 1) % BATCH, 0, "its last block is in a batch that is not full");
        let (mut a, a_asks) = node("shorter", &short);
        let (mut b, b_asks) = node("twice", &long);
        talk(&mut a, &mut b, vec![(true, a_asks), (false, b_asks)]).unwrap();
        assert!(*a.0.state() == real && *b.0.state() == real);
        close(vec![a, b]);
    }

    #[test]
    fn a_message_shows_the_headers_that_follow_the_rules_to_a_clock_a_half_life_behind() {
        let mut chain = State::default();
        let blocks = mine(&mut chain, 4, 0);
        let headers: Vec<Header> = blocks.iter().map(|block| block.header.clone()).collect();
        let (a, _) = node("shows", &blocks[..2]);
        let behind = headers[3].time - chain::FUTURE_LIMIT - chain::HALF_LIFE;
        let shows_at = |message: &Message, now: u64| {
            let shown = a.1.shows(message, &a.0, now);
            shown.into_iter().map(|(height, asked)| (height, asked.map(|asked| asked.bytes))).collect::<Vec<_>>()
        };
        let shows = |message: &Message| shows_at(message, behind);
        let of = |at: usize, held: bool| (headers[at].height, (!held).then(|| chain::blob(&headers[at]).to_vec()));
        // Both blocks this node lacks, and one it holds, which needs no work.
        let all = Message::Headers(headers[1..].to_vec());
        assert_eq!(shows(&all), [of(1, true), of(2, false), of(3, false)]);
        // Invariant: one dated further ahead shows nothing, for its work may be next to none.
        assert_eq!(shows_at(&all, behind - 1), [of(1, true), of(2, false)]);
        assert_eq!(shows(&Message::Tip(Box::new(headers[2].clone()))), [of(2, false)]);
        assert_eq!(shows(&Message::Tip(Box::new(headers[3].clone()))), [], "what it stands on is not known here");
        // Invariant: one that breaks a rule of the chain shows nothing.
        let mut false_one = headers[2].clone();
        false_one.difficulty += 1;
        assert_eq!(shows(&Message::Tip(Box::new(false_one))), []);
        close(vec![a]);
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

    /// How a conversation ended, and with the batches it took.
    type Ended = (Result<Option<Message>, Stopped>, usize);

    /// Hands `blocks`' headers to a new conversation of `node` batch by batch as it asks for them, and gives how it
    /// ended with the batches it took, and the difficulty of each hash it asked for beforehand.
    fn shown(node: &mut Node, blocks: &[Block], now: u64, mut work: impl FnMut() -> [u8; 32]) -> (Ended, Vec<u64>) {
        let Node(forks, peer, ..) = node;
        *peer = Peer::new(forks).0;
        let (mut from, mut batches, mut asked) = (1, 0, vec![]);
        loop {
            let batch = blocks.iter().skip(from).take(BATCH);
            let headers = Message::Headers(batch.map(|b| b.header.clone()).collect());
            asked.extend(peer.work_asked(&headers, forks, now).iter().map(|asked| asked.difficulty));
            batches += 1;
            match peer.receive(headers, forks, now, |_, _| work(), |_| true, |_| None) {
                Ok(Some(Message::GetHeaders(ids))) => {
                    from = blocks.iter().position(|b| b.header.id() == ids[0]).unwrap() + 1;
                }
                ended => return ((ended, batches), asked),
            }
        }
    }

    #[cfg_attr(feature = "relay-blocks", ignore = "longer than the mined chain: a node goes back 288 blocks")]
    #[test]
    fn cheap_headers_from_the_first_block_on_cost_no_work() {
        let deepest = usize::try_from(forks::DEEPEST).unwrap();
        let ours = mine(&mut State::default(), deepest + 10, 0);
        let theirs = mine(&mut State::default(), deepest + 5 * BATCH + 1, 1);
        assert!(theirs.len() > ours.len() && theirs.iter().all(|block| block.header.difficulty == chain::START));
        let (mut a, _) = node("flood", &ours);
        // Invariant: it has more work than this node's chain and not twice as much, so nothing of it is hashed.
        let ((ended, batches), asked) = shown(&mut a, &theirs, NOW, || unreachable!("nothing is hashed"));
        assert!(matches!(ended, Ok(None)) && asked.is_empty() && batches > deepest / BATCH);
        // Invariant: no more batches wait than a chain has had time for: two at the very first.
        let early = mine_every(1, &mut State::default(), 4 * BATCH + 1, 2);
        let ((ended, batches), asked) =
            shown(&mut a, &early, chain::GENESIS_TIME, || unreachable!("nothing is hashed"));
        assert!(matches!(ended, Ok(None)) && asked.is_empty() && batches == 3, "{batches}");
        // Once a block is final here that it goes past, it is asked for no further.
        let last = ours[2 * BATCH].header.id();
        assert_eq!(a.0.finish(&last, &[1], 0, NOW, |_| true), Ok(forks::Finished::Final(false)));
        let ((ended, batches), asked) = shown(&mut a, &theirs, NOW, || unreachable!("nothing is hashed"));
        assert!(matches!(ended, Ok(None)) && asked.is_empty() && batches == 2);
        close(vec![a]);
    }

    #[cfg_attr(feature = "relay-blocks", ignore = "longer than the mined chain: a node goes back 288 blocks")]
    #[test]
    fn headers_that_claim_work_they_have_not_got_fall_at_the_hardest() {
        let ours = mine(&mut State::default(), usize::try_from(forks::DEEPEST).unwrap() + 5, 0);
        // At the schedule's pace first and then a second apart, so the last claim many times what the first do.
        let time = |height: u64| chain::GENESIS_TIME + height.min(200) * chain::TARGET + height.saturating_sub(200);
        let theirs = mine_at(time, &mut State::default(), 231, 1);
        let claims = |blocks: &[Block]| blocks.iter().map(|block| u128::from(block.header.difficulty)).sum::<u128>();
        assert!(claims(&theirs) >= 2 * claims(&ours), "worth fetching by its claims");
        let (mut a, _) = node("claims", &ours);
        let mut hashes = 0;
        let ((ended, _), asked) = shown(&mut a, &theirs, NOW, || {
            hashes += 1;
            [0xff; 32]
        });
        assert!(matches!(ended, Err(Stopped::Bad)) && hashes == 1, "{hashes}");
        assert!(asked.len() <= BATCH && asked[0] > chain::START && asked.is_sorted_by(|a, b| a >= b), "{asked:?}");
        // With their work done all are hashed, each once, and the blocks asked for.
        let ((ended, _), asked) = shown(&mut a, &theirs, NOW, || [0; 32]);
        assert!(matches!(ended, Ok(Some(Message::GetBlock(_)))));
        assert_eq!(asked.len(), theirs.len() - 1);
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
        // One whose block 0 follows another block too, as every reset's does.
        other.prev[0] ^= 1;
        *peer = Peer::new(forks).0;
        let apart = Message::Headers(vec![other, blocks[1].header.clone()]);
        assert_eq!(peer.receive(apart, forks, NOW, |_, _| [0; 32], |_| true, |_| None).err(), Some(Stopped::Apart));
        close(vec![a]);
    }

    /// The key of the next block is in the first block's ID, which only the files have by then.
    #[cfg_attr(feature = "relay-blocks", ignore = "longer than the mined chain alone")]
    #[test]
    fn a_peer_is_not_stopped_for_a_header_of_this_node_s_own_that_cannot_be_read() {
        // Faster than its schedule, so the difficulty is above 1 and work under a wrong key falls short.
        let blocks = mine_every(chain::TARGET * 19 / 20, &mut State::default(), forks::KEEP + 8, 0);
        let (next, held) = blocks.split_last().unwrap();
        assert!(next.header.difficulty > 1);
        let (mut a, _) = node("unread", held);
        let Node(forks, peer, _, dir) = &mut a;
        let last = held.last().unwrap().header.id();
        assert_eq!(forks.finish(&last, &[1], 0, NOW, |_| true), Ok(forks::Finished::Final(false)));
        forks.save().unwrap();
        let first: [u8; 32] = *blocks[0].header.id().first_chunk().unwrap();
        let work = |key: &[u8; 32], _: &[u8]| if *key == first { [0; 32] } else { [0xff; 32] };
        let news = || Message::Tip(Box::new(next.header.clone()));
        let idle = || Peer(Stage::Idle, 0, 0, None, None);

        let file = dir.join("headers/active");
        let bytes = std::fs::read(&file).unwrap();
        std::fs::write(&file, []).unwrap();
        *peer = idle();
        let blamed = peer.answer(news(), forks, NOW, work, |_| true, |_| None).err();
        assert_eq!(blamed, Some(Stopped::Bad), "what the failed read makes of an honest header");
        *peer = idle();
        assert!(peer.work_asked(&news(), forks, NOW).is_empty());
        let stopped = peer.receive(news(), forks, NOW, work, |_| true, |_| None).err();
        assert!(matches!(stopped, Some(Stopped::Disk(_))), "{stopped:?}");

        std::fs::write(&file, bytes).unwrap();
        *peer = idle();
        let asks = peer.receive(news(), forks, NOW, work, |_| true, |_| None).unwrap().unwrap();
        assert_eq!(asks.encode(), Message::GetLight(next.header.id()).encode());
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
        *peer = Peer(Stage::Measuring(None, vec![]), 0, 0, None, None);
        assert!(matches!(hears(peer, Message::Quiet, NOW), Ok(None)));
        assert!(matches!(hears(peer, Message::Quiet, NOW + PATIENCE), Ok(None)));
        assert_eq!(hears(peer, Message::Quiet, NOW + PATIENCE + 1).err(), Some(Stopped::Bad));
        // With nothing asked, a peer may be quiet as long as it likes.
        assert!(matches!(hears(peer, Message::Quiet, NOW + 9 * PATIENCE), Ok(None)));
        close(vec![a]);
    }

    /// Holds a message to its bytes: read back alike, and not from one more or one fewer.
    fn exact(message: &Message) {
        let bytes = message.encode();
        assert_eq!(Message::decode(&bytes).unwrap().encode(), bytes);
        assert!(Message::decode(&[&bytes[..], &[0]].concat()).is_none(), "a byte too many");
        assert!(Message::decode(&bytes[..bytes.len() - 1]).is_none(), "a byte too few");
    }

    #[test]
    fn a_vote_and_a_final_blocks_proof_decode_only_from_exactly_their_bytes() {
        let after = (8, [2; 64]);
        let message = finality::Message { round: 3, said: finality::Said::First(Some([5; 64]), Some(1)) };
        let signature = Box::new([4; AM_SIGNATURE]);
        exact(&Message::Vote(Box::new(Vote { relay: [1; 32], after, message, signature })));
        exact(&Message::GetFinal([2; 64]));
        exact(&Message::GetProof([2; 64]));
        assert_eq!(Message::GetNewest.encode(), [49]);
        assert!(matches!(Message::decode(&[49]), Some(Message::GetNewest)) && Message::decode(&[49, 0]).is_none());
        let proof = |names: &[u16]| {
            let name = |name: &u16| std::array::from_fn(|at| name.to_be_bytes()[at % 2]);
            let votes = names.iter().map(|relay| (name(relay), Box::new([4; AM_SIGNATURE]))).collect();
            Message::Final(Box::new(Final { after, block: [5; 64], round: 3, votes }))
        };
        exact(&proof(&[1, 2]));
        // Invariant: a proof has one form: at least one relay, none twice, their names rising.
        for some in [65, 200, 6_000] {
            exact(&proof(&(0..some).collect::<Vec<_>>()));
        }
        for refused in [&[][..], &[1, 1], &[2, 1]] {
            assert!(Message::decode(&proof(refused).encode()).is_none());
        }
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
            full: None,
            seals: vec![],
        };
        assert!(tx.encode().len() > tx::BLOCK / state::HELD, "none is so small that more fit a block");
        let notice = Notice {
            key: Box::new([3; AM_KEY]),
            bond: [5; 64],
            place: "10.1.2.3:18444".parse().unwrap(),
            route: [6; route::KEY],
            time: 9,
            signature: Box::new([4; AM_SIGNATURE]),
        };
        let contract = Contract { program: id, long: 4, coins: 5, size: 6, kept: [(vec![1, 2], vec![3])].into() };
        let messages = [
            Message::GetHeaders(vec![id, [7; 64]]),
            Message::Headers(vec![header.clone(), header.clone()]),
            Message::Tip(header.clone().into()),
            Message::GetBlock(id),
            Message::GetBody(id),
            Message::GetAsset(id),
            Message::Asset(Box::new(Asset::Object { issuer: [8; 48], marks: 0, data: vec![1, 2] })),
            Message::GetContract([8; 48], [vec![], b"key".to_vec()].into()),
            Message::Contract(None),
            Message::Contract(Some(Box::new(contract))),
            Message::GetProgram(id),
            Message::Payments(id, vec![Tx::decode(&tx.encode()).unwrap(), Tx::decode(&tx.encode()).unwrap()]),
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
                step: [5; 32],
                name: [1; 32],
                passed: true,
                signature: Box::new([4; AM_SIGNATURE]),
            })),
        ];
        messages.iter().for_each(exact);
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
        let asks = |keys: u8, long| Message::GetContract([8; 48], (0..keys).map(|n| vec![n; long]).collect());
        assert!(Message::decode(&asks(64, 128).encode()).is_some() && Message::decode(&asks(65, 1).encode()).is_none());
        assert!(Message::decode(&asks(1, 129).encode()).is_none(), "no key is so long");
        let program = |long| Message::decode(&Message::Program(vec![5; long]).encode());
        assert!(matches!(program(3), Some(Message::Program(read)) if read == [5; 3]));
        assert!(program(tx::full::PROGRAM).is_some() && program(tx::full::PROGRAM + 1).is_none());
        assert!(matches!(Message::decode(&[24]), Some(Message::GetRelays)));
        assert!(Message::decode(&Message::Back(9, route::CHUNKS, vec![2; route::CHUNK]).encode()).is_none());
    }

    #[test]
    fn a_message_of_the_relays_blocks_decodes_only_from_exactly_its_bytes() {
        let mut b = state::genesis();
        assert!(Message::decode(&Message::Made(Box::new(Made::of(state::genesis()))).encode()).is_none(), "mined");
        b.header.difficulty = 0;
        let (header, id) = (b.header.clone(), b.header.id());
        exact(&Message::Made(Box::new(Made { txs: vec![(id, [6; 64]), (id, [7; 64])], ..Made::of(b) })));
        exact(&Message::Payments(id, vec![]));
        exact(&Message::GetMade(id));
        exact(&Message::GetPayments(id, vec![0, 5]));
        exact(&Message::GetRan(id));
        exact(&Message::Ran(vec![header.clone(), header.clone()]));
        exact(&Message::Place(7, Box::new([5; 64])));
        assert!(Message::decode(&Message::Ran(vec![header; BATCH + 1]).encode()).is_none());
    }

    #[test]
    fn a_relay_s_block_is_known_to_be_its_header_s_before_its_payments_are_here() {
        let mut b = state::genesis();
        b.header.difficulty = 0;
        b.header.txs = b.txs_root();
        let made = |txs| Made { txs, ..Made::of(Block::decode(&b.encode()).unwrap()) };
        assert!(made(vec![]).rooted() && !made(vec![([1; 64], [2; 64])]).rooted(), "none is added to it");
        let other = Block { reports: vec![], coinbase: coinbase::pay(1, &[], [0; 32]), ..made(vec![]).block };
        assert!(!Made { block: other, txs: vec![] }.rooted(), "nor another part changed");
        // As many as 20 MB have room for, of which a node would keep a place each.
        let many = |count| Message::decode(&Message::Made(Box::new(made(vec![([1; 64], [2; 64]); count]))).encode());
        assert!(many(state::HELD).is_some() && many(state::HELD + 1).is_none() && many(150_000).is_none());
    }

    /// It is read only within the most a node can answer: what lies under each of the keys a call may name.
    #[test]
    fn what_a_contract_has_is_told_within_what_a_call_may_name() {
        let found = |keys: u8| {
            let kept = (0..keys).map(|n| (vec![n; tx::full::KEY], vec![n; machine::VALUE])).collect();
            Message::Contract(Some(Box::new(Contract { program: [1; 64], long: 1, coins: 2, size: 3, kept })))
        };
        assert!(Message::decode(&found(64).encode()).is_some() && Message::decode(&found(65).encode()).is_none());
    }

    /// And every byte of it is used.
    #[test]
    fn an_ask_carries_questions_about_the_chain_alone() {
        let id = [7; 64];
        let asks = joined(&[
            Message::GetHeaders(vec![id]),
            Message::GetBody(id),
            Message::GetAsset(id),
            Message::GetContract([8; 48], [vec![5]].into()),
            Message::GetProgram(id),
            Message::GetRelays,
        ]);
        let from = |asks: &[u8]| asked(&[&7_u64.to_le_bytes()[..], &2_u32.to_le_bytes(), asks].concat());
        assert_eq!(from(&asks).map(|(from, asks)| (from, joined(&asks))), Some(((7, 2), asks.clone())));
        assert!(from(&asks[..asks.len() - 1]).is_none() && from(&joined(&[Message::GetBlock(id)])).is_none());
        assert!(from(&joined(&(0..=ASKS).map(|_| Message::GetRelays).collect::<Vec<_>>())).is_none());
        assert!(asked(&[0; 7]).is_none());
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

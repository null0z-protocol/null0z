//! The chain's state and the one function that changes it, `apply` (spec: "Blocks", "Consensus", "Coinbase",
//! "One pool", "Proof versions"). A block is checked against every rule before anything changes, so a rejected block leaves the
//! state as it was.
//!
//! Transparent coins (spec: "Transparent pool") are a public set of unspent outputs. A transparent input must spend
//! one that was there before its block, so a block's transactions can be checked in any order.
//!
//! `apply` returns what `undo` needs to take the block off again, which is how a node goes back to a fork point
//! (`crates/forks`). Once relays make the blocks, [`State::relayed`] takes them in its place (`relayed`).
//!
//! The RandomX hash and the check of a proof are the caller's, passed in as `work` and `proof_ok`. Not here yet:
//! the height that switches transparent spends to SLH-DSA.

use anchors::Anchors;
use chain::Header;
use coinbase::bonds::{self, Held, Return};
pub use coinbase::checks::Report;
use coinbase::registry::{Changed, Votes, Words};
pub use coinbase::wrong::Wrong;
use coinbase::wrong::{Proof, Said};
use coinbase::{Bonds, Checks, Coinbase, Registry};
use full::{Back, Fulls};
use hash::{Digest, Tag, hash};
use keys::TAddr;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::sync::atomic::{AtomicUsize, Ordering};
use tree::{Set, Tree};
use tx::{Asset, Crosses, Entry, Paid, Proved, Token, Tx};

mod anchors;
mod full;
mod relayed;
mod root;
mod saved;

pub use calls::{Machine, longest};
pub use full::{Asked, Came};
use relayed::{Relayed, Turned};
pub use relayed::{begins, brings, follows, maker, rewarded, ticket};

/// Block 0, the same on every node (spec: "Consensus"): at `chain::GENESIS_TIME` after `chain::GENESIS_PREV`,
/// paying nothing, as the subsidy has it. Its ID is `chain::GENESIS_ID`.
#[must_use]
pub fn genesis() -> Block {
    let header = Header {
        version: VERSION,
        height: 0,
        prev: chain::GENESIS_PREV,
        time: chain::GENESIS_TIME,
        difficulty: chain::START,
        tree: State::default().tree_after(&[]).unwrap_or([0; 64]),
        state: State::default().root(),
        last: [0; 64],
        txs: [0; 64],
        nonce: 0,
    };
    let coinbase = coinbase::pay(0, &[], [0; 32]);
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
    b
}

/// Consensus rules version a header must carry.
pub const VERSION: u16 = 1;
/// The most transactions a relay's block holds. Each takes more bytes than would have so many fill a block
/// (`tx::BLOCK`): an input in the open 7,336, and the notes of a payment more. So it keeps none out, and who reads what
/// stands for them knows how many there can be.
pub const HELD: usize = tx::BLOCK / 4_000;
/// How many recent block-end roots a transaction may name as its anchor (about 16.7 hours).
pub const ANCHORS: usize = 200;
/// How many entries the list of those roots has at most once relays make the blocks, as many as a year has steps: each
/// step adds one, and only a relay's block lets go of all but `ANCHORS`. Provisional.
pub const ENTRIES: usize = 105_120;
/// How many roots those entries hold together at most, unless the last `ANCHORS` alone hold more: each block with
/// payments adds one to its step's entry for each pool it changes. Provisional.
pub const ROOTS: usize = 4 * ENTRIES;
/// The height relays vote from: from it a header's `last` may name a block, and a block may show two votes of a relay.
/// Where none is set the tests have one, a few blocks after the first bond can be posted.
const VOTES_FROM: u64 = if cfg!(test) { money::MATURITY + 7 } else { money::VOTES_FROM };
/// The block that names the first decision. No relay of this chain votes after one below it.
const FIRST: u64 = VOTES_FROM.saturating_sub(if cfg!(test) { 4 } else { money::BACK });
/// The height from which a relay's word may carry the end of its links, and must be later than the last one of its
/// name. In the tests the second that can pay, wherever relays make the blocks from: `tests::still` has a word below
/// it.
const LINKS_FROM: u64 = if cfg!(test) { money::MATURITY + 4 } else { money::LINKS_FROM };

/// A block: its header, its coinbase and its transactions.
pub struct Block {
    /// What the miner committed to.
    pub header: Header,
    /// Pays the subsidy and the block's fees, and is checked against both.
    pub coinbase: Coinbase,
    /// The relays' reports on the relays they checked in the stretch before (`coinbase::checks`).
    pub reports: Vec<Report>,
    /// Relays' proved wrongs, each taking of the relay's pay or bond (`coinbase::wrong`).
    pub wrongs: Vec<Wrong>,
    /// Applied in this order.
    pub txs: Vec<Tx>,
    /// One proof in place of the shielded transactions' own (spec: "Scalability"; `docs/block.md`), or empty.
    /// 64 bytes are its hash, standing where it was.
    pub merge: Vec<u8>,
    /// What the transactions' calls to full contracts came to ([`calls::results`]), or empty where there are none. It
    /// stands in blocks from `tx::FULL_FROM` on.
    pub results: Vec<u8>,
    /// The link that settles a place of the draw (`turns::Course::settling`), in a relay's block alone.
    pub link: Option<turns::Link>,
    /// The round of the decision that a relay's block was made for, and so whose turn it was. The votes go by it: a
    /// rule of the chain cannot, which knows no round. A mined block has none in its bytes, and 0 here.
    pub round: u32,
}

impl Block {
    /// Has a relay's block name the `round` it is proposed in, and with it another ID.
    pub fn names(&mut self, round: u32) {
        if self.round != round {
            self.round = round;
            self.header.txs = self.txs_root();
        }
    }

    /// What `Header.txs` must be: a hash of the merge and of the wire bytes of the coinbase and every transaction,
    /// the merge and each proof as its hash and each transparent input's keys and signatures as theirs
    /// ([`Tx::unsigned`]). A block with one corrupted proof or signature has a different ID from the honest one, and
    /// a block whose proofs were dropped, or read without its signatures, has the same.
    ///
    /// A relay's block has each of these parts as its hash ([`leaf`]), so that one is known to be its header's before
    /// its transactions are here ([`Block::rooted_by`]).
    #[must_use]
    pub fn txs_root(&self) -> Digest {
        if self.header.difficulty == 0 {
            return self.root_over(&self.txs.iter().map(leaf).collect::<Vec<_>>());
        }
        hash(Tag::Txs, &self.parts(Tx::unsigned, true).iter().map(Vec::as_slice).collect::<Vec<_>>())
    }

    /// Whether a relay's block of which its transactions alone are not here is its header's, `txs` being what stands
    /// for each of them ([`leaf`]).
    #[must_use]
    pub fn rooted_by(&self, txs: &[Digest]) -> bool {
        self.header.difficulty == 0 && self.txs.is_empty() && self.header.txs == self.root_over(txs)
    }

    fn root_over(&self, txs: &[Digest]) -> Digest {
        let others = self.beside(true).into_iter().map(|part| hash(Tag::Part, &[&part]));
        let parts: Vec<Digest> = others.chain(txs.iter().copied()).collect();
        hash(Tag::Txs, &parts.iter().map(<[u8; 64]>::as_slice).collect::<Vec<_>>())
    }

    /// Whether the block is its header's: `Header.txs` is [`Block::txs_root`], or what that was when the block
    /// was mined with its proofs and no merge, if it is held with a merge made later in their place.
    #[must_use]
    pub fn rooted(&self) -> bool {
        let parts = self.parts(Tx::unsigned, true);
        let late = std::iter::once(&[][..]).chain(parts[1..].iter().map(Vec::as_slice)).collect::<Vec<_>>();
        self.header.txs == self.txs_root() || !self.merge.is_empty() && self.header.txs == hash(Tag::Txs, &late)
    }

    /// The wire bytes: the header's fields in order, then the merge, the coinbase, the reports, the wrongs, what the
    /// calls came to from `tx::FULL_FROM` on, in a relay's block its round and then its link if it has one, and each
    /// transaction, each after its length as a `u32`; within the reports and the wrongs, each after its length.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        self.written(Tx::encode, false)
    }

    /// The wire bytes with each proof's hash where the proof is: a block that decodes with its transactions
    /// `pruned`, and is still its header's.
    #[must_use]
    pub fn light(&self) -> Vec<u8> {
        self.written(Tx::light, true)
    }

    /// The light bytes with each transparent input's keys and signatures as their hash: what a wallet reads, read
    /// back by [`Block::decode_unsigned`], and still its header's.
    #[must_use]
    pub fn unsigned(&self) -> Vec<u8> {
        self.written(Tx::unsigned, true)
    }

    fn written(&self, tx: fn(&Tx) -> Vec<u8>, light: bool) -> Vec<u8> {
        let mut b = self.header.encode();
        for part in self.parts(tx, light) {
            b.extend(u32::try_from(part.len()).unwrap_or(u32::MAX).to_le_bytes());
            b.extend(part);
        }
        b
    }

    /// A block from wire bytes, or `None` unless every byte is used and each part decodes. Whether it follows the
    /// rules is for [`State::apply`] to judge.
    #[must_use]
    pub fn decode(b: &[u8]) -> Option<Block> {
        Block::decoded(b, Tx::decode)
    }

    /// A block from its unsigned bytes ([`Block::unsigned`]): one a wallet reads, whose transparent inputs cannot be
    /// spent as they are.
    #[must_use]
    pub fn decode_unsigned(b: &[u8]) -> Option<Block> {
        Block::decoded(b, Tx::decode_unsigned)
    }

    fn decoded(mut b: &[u8], tx: fn(&[u8]) -> Option<Tx>) -> Option<Block> {
        let header = Header::decode(&mut b)?;
        let merge = part(&mut b)?.to_vec();
        let coinbase = Coinbase::decode(part(&mut b)?)?;
        let (mut reported, mut reports) = (part(&mut b)?, vec![]);
        while !reported.is_empty() {
            reports.push(Report::decode(part(&mut reported)?)?);
        }
        let (mut proved, mut wrongs) = (part(&mut b)?, vec![]);
        while !proved.is_empty() {
            wrongs.push(Wrong::decode(part(&mut proved)?)?);
        }
        let begun = (tx::FULL_FROM..).contains(&header.height);
        let results = if begun { part(&mut b)?.to_vec() } else { vec![] };
        let (round, link) =
            if header.difficulty == 0 { part(&mut b)?.split_first_chunk()? } else { (&[0; 4], &[][..]) };
        let link = if link.is_empty() { None } else { Some(link.try_into().ok()?) };
        let mut txs = vec![];
        while !b.is_empty() {
            txs.push(tx(part(&mut b)?)?);
        }
        Some(Block { header, coinbase, reports, wrongs, txs, merge, results, link, round: u32::from_le_bytes(*round) })
    }

    /// The merge, the coinbase's wire bytes, the reports', the wrongs', what the calls came to where a block says it, a
    /// relay's block's round and link, then each transaction's as `tx` writes it; the merge as its hash if `light`.
    fn parts(&self, tx: fn(&Tx) -> Vec<u8>, light: bool) -> Vec<Vec<u8>> {
        self.beside(light).into_iter().chain(self.txs.iter().map(tx)).collect()
    }

    /// The parts but for the transactions.
    fn beside(&self, light: bool) -> Vec<Vec<u8>> {
        let hashed = light && !self.merge.is_empty() && self.merge.len() != 64;
        let merge = if hashed { hash(Tag::Light, &[&self.merge]).to_vec() } else { self.merge.clone() };
        let reports = self.reports.iter().flat_map(|report| sized(&report.encode())).collect();
        let wrongs = self.wrongs.iter().flat_map(|wrong| sized(&wrong.encode())).collect();
        let results = (tx::FULL_FROM..).contains(&self.header.height).then(|| self.results.clone());
        // No mined block has difficulty 0.
        let link = || self.round.to_le_bytes().into_iter().chain(self.link.iter().flatten().copied()).collect();
        let turn = (self.header.difficulty == 0).then(link);
        [merge, self.coinbase.encode(), reports, wrongs].into_iter().chain(results).chain(turn).collect()
    }
}

/// What stands for `tx` in the root of a relay's block ([`Block::txs_root`]): a hash of all its bytes on the wire, its
/// proof and each transparent input's keys and signatures by their own hashes. So it is the same for one that has those
/// hashes in their place ([`Tx::whole`]), and for no other.
#[must_use]
pub fn leaf(tx: &Tx) -> Digest {
    hash(Tag::Part, &[&tx.unsigned()])
}

/// Whether every one of these transactions' own proofs holds, checked on every core: a block of hundreds that
/// this node has not seen waiting is a minute and a half of work on one (measured: 300 in 96 s, 19 s on 16).
fn all_hold(own: &[Paid<'_>], proof_ok: &(impl Fn(Proved<'_>) -> bool + Sync)) -> bool {
    let (next, cores) = (AtomicUsize::new(0), std::thread::available_parallelism().map_or(1, usize::from));
    let check = || {
        // One that fails ends the others' work.
        while let Some(&(tx, t_in)) = own.get(next.fetch_add(1, Ordering::Relaxed)) {
            if !proof_ok(Proved::Tx(tx, t_in)) {
                next.store(own.len(), Ordering::Relaxed);
                return false;
            }
        }
        true
    };
    std::thread::scope(|scope| {
        let others: Vec<_> = (1..cores.min(own.len())).map(|_| scope.spawn(check)).collect();
        check() & others.into_iter().all(|other| other.join().unwrap_or(false))
    })
}

/// `bytes` after their length as a `u32`.
fn sized(bytes: &[u8]) -> Vec<u8> {
    [&u32::try_from(bytes.len()).unwrap_or(u32::MAX).to_le_bytes()[..], bytes].concat()
}

/// Takes a `u32` length and that many bytes from the front of `b`.
fn part<'a>(b: &mut &'a [u8]) -> Option<&'a [u8]> {
    let len = usize::try_from(u32::from_le_bytes(*tx::take(b)?)).ok()?;
    let (part, rest) = b.split_at_checked(len)?;
    *b = rest;
    Some(part)
}

/// Why a block was refused.
#[derive(Debug, PartialEq, Eq)]
pub enum Reject {
    /// Unknown consensus version.
    Version,
    /// `Header.last` is not the ID of a block of the header's own chain below it, or that block is lower than the one
    /// the block before named. Below the height relays vote from (`money::VOTES_FROM`): it is not zeros.
    Last,
    /// `Header.state` is not the hash of the state the block is built on ([`State::root`]).
    State,
    /// Not the next height.
    Height,
    /// Does not build on the tip.
    Prev,
    /// Time not after the median of the last 11 blocks, or too far in the future.
    Time,
    /// Not the difficulty the chain requires.
    Difficulty,
    /// The proof of work does not meet the difficulty.
    Work,
    /// The coinbase, reports and transactions take more than `tx::BLOCK` bytes, the proofs more than
    /// `tx::PROOFS`, or the transactions that move no note more than `tx::UNMOVED` or their proofs more than
    /// `tx::UNMOVED_PROOFS`.
    Size,
    /// `Header.txs` does not match the contents.
    Txs,
    /// A transaction names an anchor that is neither one of its pool's last `ANCHORS` block-end roots nor that
    /// pool's root now, or a pool that has not begun.
    Anchor,
    /// A transaction in a sealed pool that does other than move its notes out: at least one move, no transparent inputs
    /// or outputs, no bond (spec: "One pool").
    Aged,
    /// A shielded transaction in a stop (`money::STOPS`).
    Stopped,
    /// More would have left the shielded pools in this window than its blocks so far let out (`money::room`). What
    /// does not fit in this block may fit in a later one.
    Window,
    /// A moved note whose commitments do not open to its value, or a move from the newest pool.
    Move,
    /// A nullifier already spent, or spent twice in this block.
    Spent,
    /// A transaction whose `not_before` is above this block's height.
    Early,
    /// A transaction proof that does not verify, or a merge that is not of the block's transactions that carry no
    /// proof.
    Proof,
    /// A transparent input that names no unspent output, or one spent twice in this block.
    Unspent,
    /// A transparent input without its owner's key and signature, or a contract's code that says no having read
    /// nothing of the tip: as a signature does, it holds for the transaction whatever the tip, so a node that is
    /// handed one drops who handed it.
    Signature,
    /// A contract's code that says no having read its block's height or a block's chance: another tip may say yes, so
    /// who handed it over is not blamed.
    Code,
    /// A transaction with nothing shielded whose inputs are not its outputs plus its fee.
    Balance,
    /// More transparent bytes than a block may hold.
    Transparent,
    /// Fees, or the coinbase, do not add up.
    Coinbase,
    /// The shielded pool would pay out more than it holds: forged coins trying to leave.
    Pool,
    /// A relay's report that names a pair the lot did not draw for its checker in the stretch before, or one
    /// named already, or whose signature fails (`coinbase::checks`).
    Report,
    /// The commitment tree is full.
    Full,
    /// `Header.tree` is not the tree's root after this block.
    Tree,
    /// A bond posted below the bond in force, or under a name a live one has; or a change of a bond that is not the
    /// chain's, or without a coin of its owner's spent (`coinbase::Bonds::admits`). Or a relay's word that is not later
    /// than the last of its name.
    Relay,
    /// A wrong that proves nothing, is too old, was proved before, or has nothing to take.
    Wrong,
    /// A block that carries a merge while [`MERGES`] is off.
    Merged,
    /// A transaction that carries tokens or objects below `tx::ASSETS_FROM`; or that spends a coin that carries
    /// something with a bond; or that makes, changes or destroys an issuer's without spending a coin of the issuer's;
    /// or whose shielded part takes in other than it says, or more out than its pool holds.
    Asset,
    /// A call to a full contract below `tx::FULL_FROM`, or to one that is not there; or coins in the open for a full
    /// contract's address, or a call whose rest goes to one: what a contract has it is given by a call.
    Contract,
    /// A call after the last block it may be in.
    Late,
    /// The block's calls may take more steps than it has (`tx::full::BLOCK`, `tx::full::RELAYED`), or one fewer than
    /// reading the programs it names does (`calls::reads`).
    Steps,
    /// The block's calls came to something else than it says.
    Results,
    /// This computer could not do the block's calls, which says nothing of the block.
    Machine,
    /// The program failed as it judged the block, a fault of its own and no word on the block.
    Fault,
    /// A relay's block with a link that is not the open place's, or with one while no place is open
    /// (`turns::Course::settling`).
    Link,
    /// A block that names a mined one that does not stand on the last whose reward came in, or stands too far on it
    /// (`turns::Course::after`).
    Mined,
}

/// Whether a block may carry a merge. Not until a level of the merge's circuit verifies its own merges: until then a
/// block that carries one is refused before anything of the merge is read, and its payments carry their own proofs.
pub const MERGES: bool = false;

/// The rule of [`MERGES`], first of a block's body, for whoever keeps a block before it is applied.
///
/// # Errors
/// [`Reject::Merged`] for a block that carries a merge while merging is off.
pub fn unmerged(block: &Block) -> Result<(), Reject> {
    check(MERGES || block.merge.is_empty(), Reject::Merged)
}

/// What [`State::undo`] needs to take a block back off the tip: what the block replaced, spent and made.
pub struct Undo {
    tip: Digest,
    /// Each tree the block changed as it was before, or none for a pool it began.
    trees: Vec<(u32, Option<Tree>)>,
    blocks: Tree,
    pools: Vec<u64>,
    window: Window,
    relay_pool: u64,
    bond: u64,
    checks: Checks,
    anchor: Option<Vec<(u32, Digest)>>,
    past: Option<(u64, u64)>,
    matured: Vec<Maturing>,
    spent: HashSet<Digest>,
    t_spent: Vec<((Digest, u32), (u64, TAddr))>,
    t_made: Vec<(Digest, u32)>,
    /// What the outputs the block spent carried, and how much of each token it changed there was before.
    carried: Vec<((Digest, u32), Asset)>,
    supply: Vec<(Token, u128)>,
    /// What the pools held of each thing that crossed in the block.
    inside: Vec<(Place, Inside)>,
    full: Back,
    bonds: Vec<(Entry, Option<Held>)>,
    returned: Vec<Return>,
    words: Words,
    wronged: Vec<Wronged>,
    /// The height the block before named in its `last`.
    last: Option<u64>,
    /// What it changed beside, once relays make the blocks.
    turned: Option<Turned>,
}

/// What [`State::unpass`] needs to take a passed step back.
pub struct Passed {
    trees: Vec<(u32, Option<Tree>)>,
    pools: Vec<u64>,
    window: Window,
    relay_pool: u64,
    bond: u64,
    checks: Checks,
    returned: Vec<Return>,
    /// What relays were to be paid for voting, before a step that ends a period.
    votes: Option<Votes>,
    bonds: Vec<(Entry, Option<Held>)>,
    matured: Vec<Maturing>,
    made: Vec<(Digest, u32)>,
}

/// A pool and what a thing in it is (`tx::Asset::id`).
type Place = (u32, Digest);

/// How much of each thing enters each pool in a block, and how much leaves it.
pub type Crossing = BTreeMap<Place, (u128, u128)>;

/// How much of a thing a pool holds, by what crossed in the open: no more comes out, whatever a proof says. No rule
/// bounds it, as none bounds [`State::supply`]. Beside it what the thing is, for notes hold its hash alone and a node
/// that prunes drops the block that said it.
type Inside = (u128, Asset);

/// A wrong proved: the relay's name and the time of its notices.
type Wronged = ([u8; 32], u64);

/// What a block's coinbase leaves to mature.
#[derive(Clone, PartialEq, Eq)]
struct Maturing {
    /// The height it is due at.
    at: u64,
    /// The leaves of its notes, which enter the pool that is newest then.
    notes: Vec<Digest>,
    /// What those notes hold together, which enters that pool with them.
    value: u64,
    /// The miners' coins in the open.
    coins: Vec<((Digest, u32), (u64, TAddr))>,
}

impl Maturing {
    /// What `coinbase` leaves, which came in at the height `from`: its own, or once relays make the blocks the step it
    /// is taken in.
    fn of(coinbase: &Coinbase, from: u64) -> Maturing {
        let coins = coinbase::public(coinbase).into_iter().map(|(at, out)| (at, (out.value, out.t_addr)));
        Maturing {
            at: coinbase::matures_at(from),
            notes: coinbase.rewards.iter().map(|reward| tree::leaf(&reward.output.cm, &reward.output.cm2)).collect(),
            value: noted(coinbase),
            coins: coins.collect(),
        }
    }
}

/// What `tx`, whose ID is `id`, lays on its outputs: what it takes into the pool stands after the last and is on none.
fn laid(tx: &Tx, id: Digest) -> impl Iterator<Item = ((Digest, u32), Asset)> + '_ {
    let outputs = tx.carried.iter().filter(|(output, _)| usize::from(*output) < tx.t_outputs.len());
    outputs.map(move |(output, asset)| ((id, u32::from(*output)), asset.clone()))
}

/// What the notes of `coinbase` hold together, at most what `coinbase::valid` allows.
fn noted(coinbase: &Coinbase) -> u64 {
    coinbase.rewards.iter().map(|reward| reward.value).fold(0, u64::saturating_add)
}

/// The window of the limit on leaving the shielded pools that the last block is in (spec: "The limit on leaving").
#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct Window {
    /// What the pools held together as it began.
    start: u64,
    /// The new coins its blocks paid to notes.
    minted: u64,
    /// What has left the pools in it ([`leaves`]).
    left: u64,
}

/// What `tx` takes out of the shielded pools as the limit on leaving counts it: its transparent outputs, the bond it
/// posts and its fee above `FREE` floors of its shape, less its own transparent inputs, `t_in`. Not its moves, which
/// stay in a pool. A fee above that counts, or a miner could pay itself forged coins as one.
#[must_use]
pub fn leaves(tx: &Tx, t_in: u64) -> u64 {
    if !tx.shielded() {
        return 0;
    }
    let moved = tx.moves.iter().map(|made| made.value).sum::<u64>(); // part of `t_out`
    let fee = tx.fee.saturating_sub(FREE * tx::fee_floor(tx.outputs.len(), tx.transparent()));
    (tx.t_out() - moved + fee).saturating_sub(t_in) // `Tx::decode` checked that they fit together
}

/// The floors of its shape a transaction's fee may come to without counting as leaving: the most a wallet pays.
const FREE: u64 = 16;

/// Everything a validating node keeps (spec: "Blocks").
#[derive(Clone, PartialEq, Eq)]
pub struct State {
    height: u64,
    tip: Digest,
    /// Each pool's tree, the first pool's first (spec: "One pool").
    trees: Vec<Tree>,
    /// Every block's ID, at its height: its root is in each header's `state`, so any old block is shown by a path.
    blocks: Tree,
    /// The roots each of the last `ANCHORS` blocks left, of the pools it changed and the newest. Once relays make the
    /// blocks an entry is a step's, and the list goes back to `ANCHORS` steps before their last block.
    anchors: Anchors,
    /// Every nullifier spent, of every pool.
    spent: Set<0>,
    maturing: VecDeque<Maturing>,
    genesis: u64,
    anchor: (u64, u64),
    history: VecDeque<(u64, u64)>,
    /// The ID of every block from the height where outputs carry anything, the tip's last: what code reads, 64
    /// bytes a block, so that what waits on a block never loses it.
    seen: Vec<Digest>,
    /// The height of the block the tip's `last` names, if it names one: the next block names none lower. Not in a
    /// header's `state`: it is the chain's own, read off its headers.
    last: Option<u64>,
    /// What each pool holds, by public accounting.
    pools: Vec<u64>,
    window: Window,
    unspent: HashMap<(Digest, u32), (u64, TAddr)>,
    /// What unspent outputs carry beside their coins, and how much of each token there is.
    carried: HashMap<(Digest, u32), Asset>,
    supply: HashMap<Token, u128>,
    /// What the pools hold beside coins, only where there is any.
    inside: HashMap<Place, Inside>,
    full: Fulls,
    relays: Registry,
    wronged: HashSet<Wronged>,
    /// What a header's `state` commits to of the coins in the open, tokens, contracts and wrongs, and of the bonds: the
    /// hash of each at its place (`root`).
    entries: Set<64>,
    bonds: Set<64>,
    /// What is kept once relays make the blocks: from the last mined block that carries payments as those before it do.
    relayed: Option<Relayed>,
    /// Whether a change to all this began and has not ended ([`State::half`]).
    half: bool,
}

impl Default for State {
    fn default() -> Self {
        State {
            height: 0,
            tip: [0; 64],
            trees: vec![Tree::default()],
            blocks: Tree::default(),
            anchors: Anchors::default(),
            spent: Set::of(Tag::SetSpent, []),
            maturing: VecDeque::new(),
            genesis: 0,
            anchor: (0, 0),
            history: VecDeque::new(),
            seen: Vec::new(),
            last: None,
            pools: vec![0],
            window: Window::default(),
            unspent: HashMap::new(),
            carried: HashMap::new(),
            supply: HashMap::new(),
            inside: HashMap::new(),
            full: Fulls::default(),
            relays: Registry::default(),
            wronged: HashSet::new(),
            entries: Set::of(Tag::SetEntries, []),
            bonds: Set::of(Tag::SetBonds, []),
            relayed: None,
            half: false,
        }
    }
}

impl State {
    /// The height the next block must have; once relays make the blocks, the least it may: the step that runs.
    #[must_use]
    pub fn height(&self) -> u64 {
        self.height
    }

    /// The last block's ID (64 zero bytes before genesis).
    #[must_use]
    pub fn tip(&self) -> Digest {
        self.tip
    }

    /// How many blocks came so far that run code: the number of the next, and its height while each height has one.
    #[must_use]
    pub fn blocks(&self) -> u64 {
        self.blocks.size()
    }

    /// The tree of the pool the next block makes notes in, whose root a payment made now names.
    #[must_use]
    pub fn tree(&self) -> &Tree {
        static EMPTY: std::sync::LazyLock<Tree> = std::sync::LazyLock::new(Tree::default);
        self.trees.get(money::pool_at(self.height) as usize).unwrap_or(&EMPTY)
    }

    /// Coins the shielded pools hold together, by public accounting: matured rewards, bonds returned and transparent
    /// coins paid in, fees, bonds posted and transparent coins paid out.
    #[must_use]
    pub fn pool(&self) -> u64 {
        self.pools.iter().sum() // each below the supply
    }

    /// What each pool holds, the first pool's first: a fall below zero is a forgery refused (spec: "One pool").
    #[must_use]
    pub fn pools(&self) -> &[u64] {
        &self.pools
    }

    /// The limit on leaving as the next block comes: what has left the shielded pools in its window, the most that may
    /// have by its end if it pays `minted` new coins to notes, and the height the window after it begins at.
    #[must_use]
    pub fn leaving(&self, minted: u64) -> (u64, u64, u64) {
        let window = self.window_at(minted);
        (window.left, self.room(&window), (self.height / money::WINDOW + 1) * money::WINDOW)
    }

    /// The window the next block is in, with `minted` new coins of its own. Once relays make the blocks a window begins
    /// with a step and with none of its blocks.
    fn window_at(&self, minted: u64) -> Window {
        let begins = self.relayed.is_none() && self.height.is_multiple_of(money::WINDOW);
        let before = if begins { Window { start: self.pool(), ..Window::default() } } else { self.window };
        Window { minted: before.minted.saturating_add(minted), ..before }
    }

    fn room(&self, window: &Window) -> u64 {
        money::room(self.height, window.start, window.minted)
    }

    /// The value and `t_addr` of transparent output `index` of transaction `tx`, if it is unspent.
    #[must_use]
    pub fn unspent(&self, tx: &Digest, index: u32) -> Option<(u64, TAddr)> {
        self.unspent.get(&(*tx, index)).copied()
    }

    /// What transparent output `index` of transaction `tx` carries beside its coins, if it is unspent and carries
    /// anything.
    #[must_use]
    pub fn carried(&self, tx: &Digest, index: u32) -> Option<&Asset> {
        self.carried.get(&(*tx, index))
    }

    /// How much of `token` there is. More than any block's outputs can make it: a block holds some tens of
    /// thousands of outputs of at most 2^64 each, so no rule bounds it, and none could: a bound summed over a
    /// block that the mempool does not also sum lets two transactions, each good alone, spoil every block.
    #[must_use]
    pub fn supply(&self, token: &Token) -> u128 {
        self.supply.get(token).copied().unwrap_or(0)
    }

    /// What `pool` holds of the thing that is `asset` (`tx::Asset::id`).
    #[must_use]
    pub fn inside(&self, pool: u32, asset: &Digest) -> u128 {
        self.inside.get(&(pool, *asset)).map_or(0, |(amount, _)| *amount)
    }

    /// The thing that is `asset`, if a pool holds some of it, in the amount it first came in: whoever is paid it
    /// privately learns its hash alone.
    #[must_use]
    pub fn form(&self, asset: &Digest) -> Option<&Asset> {
        (0..=money::pool_at(self.height)).find_map(|pool| self.inside.get(&(pool, *asset))).map(|(_, form)| form)
    }

    /// The tokens `tx` makes or destroys, each with the amounts its inputs carried and its outputs carry; what it gives
    /// a full contract is still there.
    fn changes(&self, tx: &Tx) -> (Vec<(Token, u128, u128)>, BTreeSet<TAddr>) {
        let held = tx.t_inputs.iter().filter_map(|input| self.carried.get(&(input.tx, input.index)));
        let given = tx.full.iter().flat_map(|full| &full.gives);
        tx::asset::changes(held, tx.carried.iter().map(|(_, asset)| asset).chain(given))
    }

    /// The relays' bonds (`coinbase::bonds`).
    #[must_use]
    pub fn bonds(&self) -> &Bonds {
        &self.relays.bonds
    }

    /// Every relay registered now, once each, with the coins it counts (`coinbase::Held::counts`): what its word on a
    /// payment weighs.
    #[must_use]
    pub fn bonded(&self) -> Vec<([u8; 32], u64)> {
        self.relays.bonds.counts()
    }

    /// Of [`State::bonded`] the relays registered since the block at `height` or before, as it was before the last
    /// blocks, given what takes each of them back, the tip's last.
    #[must_use]
    pub fn bonded_before<'a>(
        &self,
        undos: impl DoubleEndedIterator<Item = &'a Undo>,
        height: u64,
    ) -> Vec<([u8; 32], u64)> {
        let mut bonds = self.relays.bonds.clone();
        undos.rev().for_each(|undo| bonds.undo(undo.bonds.clone()));
        bonds.counted(height)
    }

    /// The bond a relay is registered with in this period: paused through the launch year, then set by the
    /// controller each period (`money::bond_step`; protocol 15).
    #[must_use]
    pub fn bond(&self) -> u64 {
        self.relays.bond
    }

    /// Coins set aside for the relays and not yet paid to them (spec: "How a relay is paid").
    #[must_use]
    pub fn relay_pool(&self) -> u64 {
        self.relays.pool
    }

    /// Who checks whom in this stretch and each relay's count of the period (`coinbase::checks`).
    #[must_use]
    pub fn checks(&self) -> &Checks {
        &self.relays.checks
    }

    /// Coins the transparent pool holds: the total of the unspent outputs and of what full contracts have.
    #[must_use]
    pub fn transparent(&self) -> u64 {
        self.unspent.values().map(|&(value, _)| value).sum::<u64>() + self.full.coins()
    }

    /// The difficulty the next block must carry if its time is `time`.
    #[must_use]
    pub fn difficulty(&self, time: u64) -> u64 {
        chain::difficulty(self.genesis, self.anchor, self.height, &self.times(), time)
    }

    /// The root `Header.tree` must carry for a block with `txs` at the next height: over every pool's tree, with
    /// the rewards that mature there and the bonds the last block returned added to the newest, then each transaction's
    /// notes to its pool, unless that is sealed, and its moves to the newest. `None` if they do not fit a tree.
    #[must_use]
    pub fn tree_after(&self, txs: &[Tx]) -> Option<Digest> {
        self.grown(txs).map(|grown| self.roots(&grown))
    }

    /// The trees `txs` change in the next block, as they are after it.
    fn grown(&self, txs: &[Tx]) -> Option<BTreeMap<u32, Tree>> {
        let newest = money::pool_at(self.height);
        let mut grown: BTreeMap<u32, Tree> = BTreeMap::new();
        let mut add = |pool: u32, leaf: Digest| {
            let tree = grown.entry(pool).or_insert_with(|| self.trees.get(pool as usize).cloned().unwrap_or_default());
            tree.append(leaf).is_some()
        };
        let mut fits = self.due().flat_map(|due| &due.notes).all(|leaf| add(newest, *leaf));
        fits &= self.returned().iter().all(|ret| add(ret.pool, tree::leaf(&ret.cm, &ret.cm2)));
        for tx in txs {
            // The outputs of a transaction out of a sealed pool are worth nothing: the proof's shape has them.
            fits &= money::sealed(tx.pool, self.height)
                || tx.outputs.iter().all(|out| add(tx.pool, tree::leaf(&out.cm, &out.cm2)));
            fits &= tx.moves.iter().all(|made| add(newest, tree::leaf(&made.output.cm, &made.output.cm2)));
        }
        // The newest is in the root from its first block, changed or not.
        grown.entry(newest).or_insert_with(|| self.trees.get(newest as usize).cloned().unwrap_or_default());
        fits.then_some(grown)
    }

    /// What matures in the next block: one reward, or as many as came in one step. None is left behind for having
    /// been due lower, for it would keep back all that come after it.
    fn due(&self) -> impl Iterator<Item = &Maturing> {
        self.maturing.iter().take_while(|due| due.at <= self.height)
    }

    /// The bonds the height before returned, which the next block puts in their pool. Once relays make the blocks the
    /// next step does, and none of its blocks.
    fn returned(&self) -> &[Return] {
        if self.relayed.is_some() { &[] } else { &self.relays.returned }
    }

    /// What enters the newest pool with the next height, beside what is paid into it: the rewards that mature and the
    /// bonds the height before returned. Until then they are in no pool.
    fn entering(&self) -> u64 {
        let returned = self.returned().iter().map(|ret| ret.value);
        returned.chain(self.due().map(|due| due.value)).fold(0, u64::saturating_add) // below the supply
    }

    /// The coins in the open that come with this height, which no transaction makes: the treasury's that vest
    /// (`coinbase::vested`) and miners' rewards that mature (`coinbase::public`), spendable from the next block.
    /// Returns where they stand, and what matured.
    fn matures(&mut self) -> (Vec<(Digest, u32)>, Vec<Maturing>) {
        let height = self.height;
        let matured: Vec<_> = self.maturing.drain(..self.due().count()).collect();
        let treasury = coinbase::vested(height).into_iter().map(|(at, coin)| (at, (coin.value, coin.t_addr)));
        let coins: Vec<_> = treasury.chain(matured.iter().flat_map(|due| due.coins.iter().copied())).collect();
        self.unspent.extend(coins.iter().copied());
        (coins.into_iter().map(|(at, _)| at).collect(), matured)
    }

    /// Passes the next height with no block at it, once relays make the blocks and a height is a step of time
    /// (`turns::Anchor::step`): what falls due there comes all the same, since much waits for one height exactly. A
    /// reward matures, a period is paid, a bond ends, a window of what may leave begins. `lot` is what the relays'
    /// checks are drawn by if a stretch begins, as a block's ID is. The step has no ID among the blocks', and what code
    /// reads of it is the draw's to say. `None`, and nothing is changed, if a tree is full or the sums are no chain's.
    pub fn pass(&mut self, lot: &Digest) -> Option<Passed> {
        let newest = money::pool_at(self.height);
        let (mut pools, window) = (self.pools_with(newest), self.window_at(0));
        pools[newest as usize] = pools[newest as usize].saturating_add(self.entering());
        let (grown, mut relays) = (self.grown(&[])?, self.relays.clone());
        let bonds = relays.next((self.height, lot), &[], &[], &[])?.before;
        let (made, matured) = self.matures();
        // The roots a block may name are let go by the block, not by the steps before it.
        let (trees, _) = self.planted(grown, usize::MAX);
        let relays = std::mem::replace(&mut self.relays, relays);
        let passed = Passed {
            trees,
            pools: std::mem::replace(&mut self.pools, pools),
            window: std::mem::replace(&mut self.window, window),
            relay_pool: relays.pool,
            bond: relays.bond,
            checks: relays.checks,
            returned: relays.returned,
            votes: self.height.is_multiple_of(money::WEEK).then_some(relays.votes),
            bonds,
            matured,
            made,
        };
        self.height += 1;
        self.renew(&passed.changed());
        Some(passed)
    }

    /// Takes the last step back, given what passing it returned. Only the latest `Passed` fits.
    pub fn unpass(&mut self, passed: Passed) {
        let changed = passed.changed();
        self.height -= 1;
        (self.pools, self.window) = (passed.pools, passed.window);
        (self.relays.pool, self.relays.bond) = (passed.relay_pool, passed.bond);
        (self.relays.checks, self.relays.returned) = (passed.checks, passed.returned);
        self.relays.votes = passed.votes.unwrap_or_else(|| std::mem::take(&mut self.relays.votes));
        self.relays.bonds.undo(passed.bonds);
        self.uproot(passed.trees, None);
        for due in passed.matured.into_iter().rev() {
            self.maturing.push_front(due);
        }
        for at in &passed.made {
            self.unspent.remove(at);
        }
        self.renew(&changed);
    }

    /// The root over every pool's tree, those in `grown` as they are there.
    fn roots(&self, grown: &BTreeMap<u32, Tree>) -> Digest {
        let pools = grown.keys().last().map_or(0, |last| *last as usize + 1).max(self.trees.len());
        let tree = |pool: u32| grown.get(&pool).or(self.trees.get(pool as usize));
        let roots: Vec<Digest> =
            (0u32..).take(pools).map(|pool| tree(pool).map_or_else(|| Tree::default().root(), Tree::root)).collect();
        tree::over(&roots)
    }

    /// Whether `tx`'s anchor is a root of its pool: one that a block in the list of `anchors` left, or the pool's root
    /// now, which stays good for as long as the pool is not paid into. Of a sealed pool only that one is good, so every
    /// move out of it names the same, and no pool closes.
    fn anchored(&self, tx: &Tx) -> bool {
        let begun = tx.pool <= money::pool_at(self.height);
        // A pool begun with no block in it yet has the empty tree's root.
        let now = self.trees.get(tx.pool as usize).map_or_else(|| Tree::default().root(), Tree::root) == tx.anchor;
        begun && (now || !money::sealed(tx.pool, self.height) && self.anchors.holds(&(tx.pool, tx.anchor)))
    }

    /// Whether `tx` could be in the next block as far as it alone goes: nothing it spends is spent, its anchor is
    /// recent, and its proof, signatures and balance hold. Returns `t_in`, the total of its transparent inputs.
    ///
    /// # Errors
    /// The first rule it breaks.
    pub fn admits(&self, tx: &Tx, proof_ok: impl Fn(Proved<'_>) -> bool) -> Result<u64, Reject> {
        self.admitted(tx, proof_ok, true)
    }

    /// [`State::admits`] again for `tx`, which it took at an earlier tip: its proof and signatures hold for its ID
    /// and the outputs it spends, whatever the tip, so only the rules the chain can change are checked: a
    /// pool's SLH-DSA signatures had been verified again at every block.
    ///
    /// # Errors
    /// The first rule it breaks now.
    pub fn still_admits(&self, tx: &Tx) -> Result<u64, Reject> {
        self.admitted(tx, |_| true, false)
    }

    /// Whether the contracts `tx` calls say yes to it at every tip that has the coins it spends, as code does that
    /// reads neither its block's height nor a block's chance. A call to a full contract has a last block.
    #[must_use]
    pub fn stands(&self, tx: &Tx) -> bool {
        tx.full.is_none() && self.allowed(tx, &tx.id()) == contract::Answer::Yes
    }

    /// What the contracts `tx` calls answer it together: the worst of their answers.
    fn allowed(&self, tx: &Tx, id: &Digest) -> contract::Answer {
        if tx.calls.is_empty() {
            return contract::Answer::Yes;
        }
        let coin = |t_addr, value, carries: Option<&Asset>, from| contract::Coin {
            t_addr,
            value,
            carries: carries.cloned(),
            from,
        };
        let spent = tx.t_inputs.iter().filter_map(|input| {
            let at = (input.tx, input.index);
            self.unspent.get(&at).map(|&(value, t_addr)| coin(t_addr, value, self.carried.get(&at), Some(at)))
        });
        let made = tx.t_outputs.iter().enumerate().map(|(n, out)| coin(out.t_addr, out.value, tx.carried_by(n), None));
        let (spent, made): (Vec<_>, Vec<_>) = (spent.collect(), made.collect());
        tx.calls
            .iter()
            .map(|call| {
                let (contract, args) = (keys::t_contract(&call.code), &call.args[..]);
                let call_ = contract::Call {
                    contract: &contract,
                    args,
                    tx: id,
                    first: tx.not_before,
                    height: self.height,
                    spent: &spent,
                    made: &made,
                    block: &|height| self.shown(height),
                };
                contract::answer(&call.code, &call_)
            })
            .max()
            .unwrap_or(contract::Answer::Yes)
    }

    /// The last blocks' times, the latest last.
    fn times(&self) -> Vec<u64> {
        self.history.iter().map(|&(time, _)| time).collect()
    }

    /// The time the next block's contracts are told and its relays' words are judged by: the median of the last blocks',
    /// which never falls ([`chain::median`]). Once relays make the blocks that is kept ([`Relayed::told`]), for of the
    /// first ones after a mined block it could.
    fn time(&self) -> u64 {
        self.relayed.as_ref().map_or_else(|| chain::median(&self.times()), |relayed| relayed.told)
    }

    /// The chance of the block at `height`, if code in the next block reads it: `contract::BURIED` under that block at
    /// least, and among the ones kept. Of a step in which relays make the blocks it is what the draw gave it, once it
    /// did.
    #[must_use]
    pub fn shown(&self, height: u64) -> Option<Digest> {
        self.height.checked_sub(height).filter(|&under| under >= contract::BURIED)?;
        let kept = self.seen.get(usize::try_from(height.checked_sub(tx::ASSETS_FROM)?).ok()?)?;
        let drawn = self.relayed.as_ref().is_some_and(|relayed| height > relayed.course.anchor().height);
        Some(if drawn { *kept } else { contract::chance(kept) })
    }

    /// Keeps the ID of the block at `height` for code to read.
    fn sees(&mut self, height: u64, id: Digest) {
        if (tx::ASSETS_FROM..).contains(&height) {
            self.seen.push(id);
        }
    }

    fn admitted(&self, tx: &Tx, proof_ok: impl Fn(Proved<'_>) -> bool, verify: bool) -> Result<u64, Reject> {
        check(tx.nullifiers.iter().all(|nf| !self.spent.contains(nf)), Reject::Spent)?;
        check(tx.not_before <= self.height, Reject::Early)?;
        check(!tx.shielded() || !money::stopped(self.height), Reject::Stopped)?;
        let (id, mut t_in) = (tx.id(), 0u64);
        let called: BTreeSet<_> = tx.calls.iter().map(|call| keys::t_contract(&call.code)).collect();
        let (mut spends, mut held, mut owned) = (BTreeSet::new(), BTreeSet::new(), Vec::new());
        for (i, input) in tx.t_inputs.iter().enumerate() {
            let &(value, t_addr) = self.unspent.get(&(input.tx, input.index)).ok_or(Reject::Unspent)?;
            // A coin at a contract's address is spent by the contract's yes, and by no signature.
            if input.bare() {
                check(called.contains(&t_addr), Reject::Signature)?;
                held.insert(t_addr);
            } else {
                spends.insert(t_addr);
                owned.push((i, input, t_addr));
            }
            t_in = t_in.checked_add(value).ok_or(Reject::Balance)?;
        }
        // An issuer's tokens and objects come, change and go only with a coin of the issuer's spent.
        let carries = tx.t_inputs.iter().any(|input| self.carried.contains_key(&(input.tx, input.index)));
        check(tx.carried.is_empty() || (tx::ASSETS_FROM..).contains(&self.height), Reject::Asset)?;
        check(!carries || tx.bond.is_none(), Reject::Asset)?;
        self.full.admit(tx, self.height)?;
        let crosses = tx.crosses().ok_or(Reject::Asset)?;
        if tx.shielded() && (carries || crosses != Crosses::NONE) {
            // Nothing is made or destroyed on the way: what the coins spent carry is what the transaction says goes in
            // and stays in the open, and what comes out comes out of notes alone. No contract has a part in it.
            let whole = if crosses.enters > 0 { self.changes(tx).1.is_empty() } else { !carries };
            check(whole && tx.calls.is_empty() && held.is_empty(), Reject::Asset)?;
            check(u128::from(crosses.leaves) <= self.inside(tx.pool, &crosses.asset), Reject::Asset)?;
        }
        // A contract gives its leave where its code, brought by the transaction, says yes; none is called for nothing.
        let needed = if tx.shielded() { BTreeSet::new() } else { self.changes(tx).1 };
        check(tx.calls.is_empty() || (tx::ASSETS_FROM..).contains(&self.height), Reject::Asset)?;
        check(called.iter().all(|contract| needed.contains(contract) || held.contains(contract)), Reject::Asset)?;
        check(needed.iter().all(|issuer| spends.contains(issuer) || called.contains(issuer)), Reject::Asset)?;
        if tx.shielded() {
            let open = tx.moves.is_empty() || !tx.t_inputs.is_empty() || !tx.t_outputs.is_empty() || tx.bond.is_some();
            check(!open || !money::sealed(tx.pool, self.height), Reject::Aged)?;
            check(self.anchored(tx), Reject::Anchor)?;
            let opens = tx.moves.iter().zip(0u32..).all(|(made, i)| made.opens(&tx::moved_rho(&tx.nullifiers[0], i)));
            // A move leaves a pool before the newest: one within the newest would let any payment carry a move
            // of one unit and so take the room `tx::UNMOVED` keeps for moves.
            check(opens && (tx.moves.is_empty() || tx.pool < money::pool_at(self.height)), Reject::Move)?;
        } else {
            check(t_in == tx.t_out() + tx.fee, Reject::Balance)?; // `Tx::decode` checked that the sum fits
        }
        // A relay's word, one signature a transaction, is judged by the time of the chain before the
        // block, as its transactions are judged by that chain.
        let bond = |bond| {
            self.relays.bonds.admits(bond, (self.relays.bond, self.height, self.time()), |owner| spends.contains(owner))
        };
        check(tx.bond.as_ref().is_none_or(|change| bond(change) && self.undealt(change)), Reject::Relay)?;
        let good = |claim: &tx::Claim| {
            self.relays.words.admits(claim) && (claim.end.is_none() || (LINKS_FROM..).contains(&self.height))
        };
        check(tx.bond.as_ref().and_then(tx::Bond::claim).is_none_or(good), Reject::Relay)?;
        // What costs comes last, the signatures, the code and the proof, so that a refusal for any other rule cost
        // little: a node lets one try such a payment again, and blames no one for it.
        let authorized = |&(i, input, ref t_addr): &(usize, &tx::TInput, TAddr)| {
            input.authorized_after(&tx.t_inputs[..i], t_addr, &id, tx.not_before, self.height, verify)
        };
        check(owned.iter().all(authorized), Reject::Signature)?;
        check(!verify || tx.bond.as_ref().is_none_or(|bond| bond.signed(&id)), Reject::Signature)?;
        // Code is run again for a transaction that waits: the blocks it reads are not the same at every tip.
        match self.allowed(tx, &id) {
            contract::Answer::Yes | contract::Answer::Here => {}
            contract::Answer::NotHere => return Err(Reject::Code),
            contract::Answer::No => return Err(Reject::Signature),
        }
        check(!tx.shielded() || proof_ok(Proved::Tx(tx, t_in)), Reject::Proof)?;
        Ok(t_in)
    }

    /// Whether `wrongs` may go in the next block, of `time`, if each is proved ([`Wrong::proved`]): at most
    /// `wrong::MOST`, of different relays, each no older than a [`bonds::hold`] and with something to take, or any
    /// key's would fill blocks for nothing. Two of votes are of different bonds, for one that is cut answers no more, and
    /// none is taken in a block below the height relays vote from. That height is asked of the block, not of the vote:
    /// the first decision is named by a block below it, and whoever votes twice in that one is cut like any other. Two
    /// given after a block below that one are of no decision, but of a program that was tried, and cost nothing.
    #[must_use]
    pub fn takes(&self, wrongs: &[Wrong], time: u64) -> bool {
        let (mut names, mut cut) = (HashSet::new(), HashSet::new());
        wrongs.len() <= coinbase::wrong::MOST
            && wrongs.iter().all(|wrong| {
                let (name, bonds) = (wrong.name(), &self.relays.bonds);
                let takes = match &wrong.proof {
                    // Bounded from both sides by the block's time: a pair held back cannot take pay earned long after
                    // the wrong, nor a notice dated ahead stretch the window.
                    Proof::Notices([Said { time: at, .. }, _]) => {
                        let recent = time.saturating_sub(*at) <= bonds::hold(self.height) * chain::TARGET;
                        let new =
                            *at <= time.saturating_add(chain::FUTURE_LIMIT) && !self.wronged.contains(&(name, *at));
                        recent && new && bonds.owed(&name, self.height) > 0
                    }
                    Proof::Votes(votes) => {
                        let after = self.voted(votes.after.0).filter(|_| votes.after.0 >= FIRST);
                        let at = after.and_then(|after| bonds.answers(&name, after, self.height));
                        (VOTES_FROM..).contains(&self.height) && at.is_some_and(|bond| cut.insert(bond))
                    }
                };
                takes && names.insert(name)
            })
    }

    /// The pools' balances with the `newest` among them, a new pool's at nothing.
    fn pools_with(&self, newest: u32) -> Vec<u64> {
        let mut pools = self.pools.clone();
        pools.resize(pools.len().max(newest as usize + 1), 0);
        pools
    }

    /// Puts the trees a block changed in place and their roots among the anchors. Returns each tree as it was before,
    /// or none for a pool the block began, and the block's roots that fell out of the anchors, `most` being kept.
    #[expect(
        clippy::type_complexity,
        reason = "the trees as they were and the roots that fell out, returned to one caller"
    )]
    fn planted(
        &mut self,
        grown: BTreeMap<u32, Tree>,
        most: usize,
    ) -> (Vec<(u32, Option<Tree>)>, Option<Vec<(u32, Digest)>>) {
        // The root a changed pool had until this block too: one quiet for longer than `ANCHORS` has no block among the
        // last that left it, so of two moves made at that root the first mined would void the second. A pool that opens
        // had the empty tree's, which a payment that spends no note may name.
        let roots = grown.iter().flat_map(|(pool, tree)| {
            let until = self.trees.get(*pool as usize).map_or_else(|| Tree::default().root(), Tree::root);
            let changed = until != tree.root();
            [until, tree.root()].into_iter().skip(usize::from(!changed)).map(|root| (*pool, root))
        });
        let anchor = self.keeps(roots.collect(), most);
        let mut before = Vec::new();
        for (pool, tree) in grown {
            if let Some(old) = self.trees.get_mut(pool as usize) {
                before.push((pool, Some(std::mem::replace(old, tree))));
            } else {
                // Pools begin in order, one at a height, each from the block it opens at (`money::OPENINGS`).
                self.trees.resize_with(pool as usize, Tree::default);
                self.trees.push(tree);
                before.push((pool, None));
            }
        }
        (before, anchor)
    }

    /// Puts back what [`State::planted`] returned.
    fn uproot(&mut self, trees: Vec<(u32, Option<Tree>)>, anchor: Option<Vec<(u32, Digest)>>) {
        for (pool, tree) in trees.into_iter().rev() {
            match tree {
                Some(tree) => self.trees[pool as usize] = tree,
                None => {
                    self.trees.pop();
                }
            }
        }
        self.anchors.pop_back();
        match anchor {
            Some(roots) if self.relayed.is_some() => self.anchors.push_back(roots),
            Some(roots) => self.anchors.push_front(roots),
            None => {}
        }
    }

    /// Keeps the `roots` a block or a step left and lets go of the oldest entry past `most`, which it returns. Once
    /// relays make the blocks a block's join those of its step: returned is what that one had.
    fn keeps(&mut self, roots: Vec<(u32, Digest)>, most: usize) -> Option<Vec<(u32, Digest)>> {
        if self.relayed.is_some() {
            let before = self.anchors.pop_back()?;
            let new: Vec<_> = roots.into_iter().filter(|root| !before.contains(root)).collect();
            self.anchors.push_back([&before[..], &new].concat());
            return Some(before);
        }
        self.anchors.push_back(roots);
        if self.anchors.list.len() > most { self.anchors.pop_front() } else { None }
    }

    /// Counts into `supply`, how much of each token a block has changed there is so far, what `tx` makes and
    /// destroys of each. What goes into a pool or comes out of it is there all the while.
    fn counted(&self, tx: &Tx, supply: &mut BTreeMap<Token, u128>) {
        if tx.shielded() {
            return;
        }
        for (token, gone, come) in self.changes(tx).0 {
            let there = supply.entry(token).or_insert_with(|| self.supply(&token));
            // What is spent was counted when it was made, and no two transactions of a block spend one output.
            *there = (*there + come).saturating_sub(gone);
        }
    }

    /// Whether the next block can hold `tx` beside those counted into `crossing`, by what the pools hold of the thing
    /// that crosses in it, and counts it in if so. Two that each take out no more than there is may take more together.
    /// All that leaves was there before the block, so the order of its transactions says nothing, nor what else enters.
    pub fn crossed(&self, tx: &Tx, crossing: &mut Crossing) -> bool {
        let Some(crosses) = tx.crosses() else { return false };
        if crosses == Crosses::NONE {
            return true;
        }
        let at = (tx.pool, crosses.asset);
        let (enters, leaves) = crossing.get(&at).copied().unwrap_or_default();
        let (enters, leaves) = (enters + u128::from(crosses.enters), leaves + u128::from(crosses.leaves));
        let fits = leaves <= self.inside(at.0, &at.1);
        if fits {
            crossing.insert(at, (enters, leaves));
        }
        fits
    }

    /// Sets what a pool holds of a thing, and gives what it held.
    fn hold(&mut self, at: Place, (amount, form): Inside) -> Inside {
        let none = (0, form.clone());
        let before = if amount == 0 { self.inside.remove(&at) } else { self.inside.insert(at, (amount, form)) };
        before.unwrap_or(none)
    }

    /// Applies `crossing`, what crosses in a block's transactions `txs`, and gives what the pools held of each before.
    fn cross(&mut self, crossing: Crossing, txs: &[Tx]) -> Vec<(Place, Inside)> {
        let held = |(at, (enters, leaves)): (Place, (u128, u128))| {
            // A thing the pool has none of comes in with its form: what crosses in a transaction is what it carries
            // last.
            let mut come = txs.iter().filter(|tx| tx.shielded()).filter_map(|tx| tx.carried.last());
            let new = || come.find(|(_, asset)| asset.id() == at.1).map(|(_, asset)| (0, asset.clone()));
            let (amount, form) = self.inside.get(&at).cloned().or_else(new)?;
            Some((at, self.hold(at, (amount + enters - leaves, form))))
        };
        crossing.into_iter().filter_map(held).collect()
    }

    /// Sets how much of `token` there is, and gives how much there was.
    fn set(&mut self, token: Token, amount: u128) -> u128 {
        let before = if amount == 0 { self.supply.remove(&token) } else { self.supply.insert(token, amount) };
        before.unwrap_or(0)
    }

    /// Whether a panic left a change to the state half done: it is then the state after no block, and good for nothing
    /// but to be dropped.
    #[must_use]
    pub fn half(&self) -> bool {
        self.half
    }

    /// Does `act`, which judges a block, and makes [`Reject::Fault`] of a panic in it that came before it changed
    /// anything. One in the middle of a change goes on up, and the state stays [`State::half`].
    fn judged<T>(&mut self, act: impl FnOnce(&mut State) -> Result<T, Reject>) -> Result<T, Reject> {
        let done = catch_unwind(AssertUnwindSafe(|| act(self)));
        done.unwrap_or_else(|panic| if self.half { resume_unwind(panic) } else { Err(Reject::Fault) })
    }

    /// Takes the tip block off again, given what applying it returned. Only the latest `Undo` fits.
    pub fn undo(&mut self, mut undo: Undo) {
        self.half = true;
        let (changed, turned) = (undo.changed(), undo.turned.take());
        if turned.is_none() {
            self.unswitch();
            self.height -= 1;
            // The block the difficulty is anchored to taken off: no anchor until another takes its place.
            if self.height == chain::ANCHOR {
                self.anchor = (0, 0);
            }
        }
        (self.tip, self.pools, self.window) = (undo.tip, undo.pools, undo.window);
        self.uproot(undo.trees, undo.anchor);
        self.blocks = undo.blocks;
        let (taken, read) = turned.as_ref().map_or((1, 1), |turned| (turned.taken, turned.read));
        self.maturing.truncate(self.maturing.len().saturating_sub(taken));
        undo.matured.into_iter().rev().for_each(|x| self.maturing.push_front(x));
        self.history.pop_back();
        undo.past.into_iter().for_each(|x| self.history.push_front(x));
        self.seen.truncate(self.seen.len().saturating_sub(read));
        self.last = undo.last;
        self.spent.change(undo.spent.into_iter().map(|nf| (nf, None)));
        for outpoint in &undo.t_made {
            self.unspent.remove(outpoint);
            self.carried.remove(outpoint);
        }
        self.unspent.extend(undo.t_spent);
        self.carried.extend(undo.carried);
        for (token, before) in undo.supply {
            self.set(token, before);
        }
        for (at, before) in undo.inside {
            self.hold(at, before);
        }
        self.full.undo(undo.full);
        self.relays.bonds.undo(undo.bonds);
        (self.relays.pool, self.relays.bond) = (undo.relay_pool, undo.bond);
        (self.relays.checks, self.relays.returned, self.relays.words) = (undo.checks, undo.returned, undo.words);
        for wrong in &undo.wronged {
            self.wronged.remove(wrong);
        }
        self.renew(&changed);
        if let Some(turned) = turned {
            self.turn_back(turned);
        }
        self.half = false;
    }

    /// The height of the block a header on this tip names in its `last`, if it names one. From the height relays vote
    /// from it is the ID of a block of this chain, none lower than the one the tip named; below that height, and
    /// while no block has named one, zeros. Whether the block named has the relays' votes is no rule: a node that
    /// has not heard them would refuse what others take.
    fn named(&self, h: &Header) -> Result<Option<u64>, Reject> {
        if h.last == [0; 64] || h.height < VOTES_FROM {
            return check(h.last == [0; 64] && self.last.is_none(), Reject::Last).map(|()| None);
        }
        let from = self.last.unwrap_or(tx::ASSETS_FROM);
        let kept = usize::try_from(from - tx::ASSETS_FROM).ok().and_then(|at| self.seen.get(at..)).unwrap_or(&[]);
        let named = (from..).zip(kept).find(|(_, id)| **id == h.last).ok_or(Reject::Last)?;
        Ok(Some(named.0))
    }

    /// The rules for a header alone: that it is the next of this chain, with the work `work` for it. Returns the
    /// height its `last` names ([`State::named`]).
    fn follows(&self, h: &Header, work: &[u8; 32], now: u64) -> Result<Option<u64>, Reject> {
        check(h.version == VERSION, Reject::Version)?;
        let last = self.named(h)?;
        check(self.relayed.is_none() && h.height == self.height, Reject::Height)?;
        check(h.prev == if h.height == 0 { chain::GENESIS_PREV } else { self.tip }, Reject::Prev)?;
        check(chain::time_ok(h.time, &self.times(), now), Reject::Time)?;
        check(h.difficulty == self.difficulty(h.time), Reject::Difficulty)?;
        check(chain::meets(work, h.difficulty), Reject::Work)?;
        check(h.state == self.root(), Reject::State).map(|()| last)
    }

    /// Checks `block` against every rule and, only if all hold, applies it. `work` is the block's RandomX hash;
    /// `proof_ok` verifies a transaction's proof, given `t_in`, the total of its transparent inputs, or a block's
    /// merge, given its shielded transactions; `machine` does its calls to full contracts; `now` is this node's clock.
    /// The rules in their order, the cheap before the dear: `docs/block.md`.
    ///
    /// Returns what [`State::undo`] needs to take it off again.
    ///
    /// # Errors
    /// The first rule the block breaks; the state is then unchanged.
    pub fn apply(
        &mut self,
        block: &Block,
        work: &[u8; 32],
        now: u64,
        proof_ok: impl Fn(Proved<'_>) -> bool + Sync,
        machine: &Machine,
    ) -> Result<Undo, Reject> {
        self.judged(|state| {
            let last = state.follows(&block.header, work, now)?;
            let undo = state.taken(block, &[block], last, proof_ok, machine)?;
            if state.height == money::RELAYS_FROM {
                state.half = true;
                state.switch();
                state.half = false;
            }
            Ok(undo)
        })
    }

    /// The rules for all but a block's header, and what it changes, `mined` being the blocks whose rewards come in with
    /// it and `last` the height its header names. A height is the block's own, or once relays make the blocks the step
    /// that runs, whose dues have been taken. Nothing is changed until every rule has held.
    fn taken(
        &mut self,
        block: &Block,
        mined: &[&Block],
        last: Option<u64>,
        proof_ok: impl Fn(Proved<'_>) -> bool + Sync,
        machine: &Machine,
    ) -> Result<Undo, Reject> {
        let (h, height, steps) = (&block.header, self.height, self.relayed.is_some());
        let (room, merged) = (|whole| self.room_for(block, whole), !block.merge.is_empty());
        unmerged(block)?;
        check(fits(block, height, room), Reject::Size)?;
        check(block.rooted(), Reject::Txs)?;
        check(Bonds::apart(&block.txs), Reject::Relay)?;

        let transparent: usize = block.txs.iter().map(Tx::transparent).sum();
        check(transparent as u64 <= room(tx::TRANSPARENT as u64), Reject::Transparent)?;
        let (newest, mut spent, mut t_spent) = (money::pool_at(height), HashSet::new(), BTreeSet::new());
        let (mut supply, mut crossing) = (BTreeMap::new(), Crossing::new());
        let mut pools = self.pools_with(newest);
        // New coins alone make room, not the fees a reward carries, which were in the pools.
        let new = |one: &&Block| noted(&one.coinbase).min(money::reward(one.header.height));
        let mut window = self.window_at(mined.iter().map(new).fold(0, u64::saturating_add));
        // In a merged block a shielded transaction with its proof's hash where the proof was is the merge's; one
        // with a proof of its own is checked by it. Both once every cheaper rule has held.
        let (mut shielded, mut own) = (Vec::new(), Vec::new());
        for tx in &block.txs {
            let covered = merged && tx.pruned();
            let t_in = self.admits(tx, |_| true)?;
            if tx.shielded() {
                if covered { &mut shielded } else { &mut own }.push((tx, t_in));
            }
            check(tx.nullifiers.iter().all(|nf| spent.insert(*nf)), Reject::Spent)?;
            check(tx.t_inputs.iter().all(|input| t_spent.insert((input.tx, input.index))), Reject::Unspent)?;
            self.counted(tx, &mut supply);
            if tx.shielded() {
                check(self.crossed(tx, &mut crossing), Reject::Asset)?;
                paid_in(&mut pools, tx, t_in, newest)?;
                window.left = window.left.saturating_add(leaves(tx, t_in));
            }
        }
        check(window.left <= self.room(&window), Reject::Window)?;
        check(self.has_steps_for(block), Reject::Steps)?;
        let asked = self.asks(&block.txs).ok_or(Reject::Steps)?;
        let fees = block.txs.iter().try_fold(0u64, |sum, tx| sum.checked_add(tx.fee)).ok_or(Reject::Coinbase)?;
        // Once relays make the blocks the fees are theirs, and `mined` was judged with the header.
        check(steps || block.coinbase.height == height && coinbase::valid(&block.coinbase, fees), Reject::Coinbase)?;
        pools[newest as usize] = pools[newest as usize].saturating_add(self.entering());

        let grown = self.grown(&block.txs).ok_or(Reject::Full)?;
        check(h.tree == self.roots(&grown), Reject::Tree)?;
        // The merge first: one check, where a false one attached to an honest block would cost every proof's.
        check(!merged || proof_ok(Proved::Merge(&shielded, &block.merge)), Reject::Proof)?;
        check(all_hold(&own, &proof_ok), Reject::Proof)?;
        // The signatures last.
        check(self.takes(&block.wrongs, h.time) && block.wrongs.iter().all(Wrong::proved), Reject::Wrong)?;
        let (relays, changed) = self.relays_with(block, fees).ok_or(Reject::Report)?;
        let mut came = asked.came(&block.txs, machine).map_err(|_| Reject::Machine)?;
        check(block.results == came.results, Reject::Results)?;
        self.issued(&came.done, &mut supply);

        self.half = true;
        let (mut t_made, matured) = if steps { Default::default() } else { self.matures() };
        self.maturing.extend(mined.iter().map(|mined| Maturing::of(&mined.coinbase, height)));
        self.spent.change(spent.iter().map(|nf| (*nf, Some([]))));
        let t_spent: Vec<_> = t_spent.into_iter().filter_map(|at| Some((at, self.unspent.remove(&at)?))).collect();
        let carried = t_spent.iter().filter_map(|(at, _)| Some((*at, self.carried.remove(at)?))).collect();
        let supply = supply.into_iter().map(|(token, now)| (token, self.set(token, now))).collect();
        let inside = self.cross(crossing, &block.txs);
        // One by votes needs no place here: the name it is of is taken from its bond.
        let wronged: Vec<Wronged> =
            block.wrongs.iter().filter_map(|wrong| Some((wrong.name(), wrong.time()?))).collect();
        self.wronged.extend(&wronged);
        t_made.extend(self.paid(&block.txs, std::mem::take(&mut came.done)));
        let full = self.full.put(&block.txs, came);
        let before = std::mem::replace(&mut self.relays, relays);
        let (id, (trees, anchor)) = (h.id(), self.planted(grown, ANCHORS));
        #[cfg(test)]
        tests::fails();
        self.history.push_back((h.time, h.difficulty));
        let past = if self.history.len() > chain::MEDIAN_OF { self.history.pop_front() } else { None };
        let blocks = self.blocks.clone();
        self.blocks.append(id);
        if !steps {
            self.sees(height, id);
            // Undoing these blocks need not restore what they set: no block at or below them reads it.
            self.genesis = if height == 0 { h.time } else { self.genesis };
            self.anchor = if height == chain::ANCHOR { (h.time, h.difficulty) } else { self.anchor };
        }
        let undo = Undo {
            tip: std::mem::replace(&mut self.tip, id),
            trees,
            blocks,
            pools: std::mem::replace(&mut self.pools, pools),
            window: std::mem::replace(&mut self.window, window),
            relay_pool: before.pool,
            bond: before.bond,
            checks: before.checks,
            anchor,
            past,
            matured,
            spent,
            t_spent,
            t_made,
            carried,
            supply,
            inside,
            full,
            bonds: changed.before,
            returned: before.returned,
            words: before.words,
            wronged,
            last: std::mem::replace(&mut self.last, last),
            turned: None,
        };
        self.height += u64::from(!steps);
        self.renew(&undo.changed());
        self.half = false;
        Ok(undo)
    }

    /// The relays' registry with `block` in it, whose fees come to `fees`, and what that changed; `None` for a report
    /// that is not one.
    fn relays_with(&self, block: &Block, fees: u64) -> Option<(Registry, Changed)> {
        let (mut relays, height) = (self.relays.clone(), self.height);
        if (LINKS_FROM..).contains(&height) {
            relays.words.take(&block.txs, self.time());
        }
        let changed = if self.relayed.is_some() {
            let of = |number| self.voted(number).unwrap_or(height);
            relays.within((height, fees), &block.txs, &block.reports, &block.wrongs, of)
        } else {
            relays.next((height, &block.header.id()), &block.txs, &block.reports, &block.wrongs)
        };
        Some((relays, changed?))
    }
}

/// Whether `block` keeps to its sizes: `tx::BLOCK` beside the proofs, `tx::PROOFS` of them, and `tx::UNMOVED` for
/// the transactions that move nothing, and `tx::UNMOVED_PROOFS` of their proofs, while an older pool's notes are to
/// move at the block's `height` (`money::keeps_room`), so a flood of payments cannot hold them back; `room` is what the
/// block may hold of each.
fn fits(block: &Block, height: u64, room: impl Fn(u64) -> u64) -> bool {
    let parts = block.parts(Tx::encode, false);
    let whole = chain::HEADER + parts.iter().map(|part| 4 + part.len()).sum::<usize>();
    let proofs = block.txs.iter().map(Tx::beside).sum::<usize>() + block.merge.len().saturating_sub(64);
    let unmoved = block.txs.iter().zip(&parts[parts.len() - block.txs.len()..]).filter(|(tx, _)| tx.moves.is_empty());
    let (unmoved, unmoved_proofs) = unmoved
        .fold((0, 0), |(bytes, proofs), (tx, part)| (bytes + 4 + part.len() - tx.beside(), proofs + tx.beside()));
    let within = |bytes: usize, most: usize| bytes as u64 <= room(most as u64);
    let kept = || within(unmoved, tx::UNMOVED) && within(unmoved_proofs, tx::UNMOVED_PROOFS);
    within(whole - proofs, tx::BLOCK) && within(proofs, tx::PROOFS) && (!money::keeps_room(height) || kept())
}

/// Takes shielded `tx` into the pools' balances. The proof shows notes in + `t_in` = notes out + `t_out` + fee,
/// `t_out` with the moves, so this is what its pool's notes gained; the moves go to the `newest`. Each pool is
/// checked in the block's order.
fn paid_in(pools: &mut [u64], tx: &Tx, t_in: u64, newest: u32) -> Result<(), Reject> {
    let out = tx.t_out() + tx.fee; // `Tx::decode` checked that it fits
    let pool = &mut pools[tx.pool as usize]; // `anchored` checked that the pool has begun
    *pool = pool.checked_add(t_in).and_then(|pool| pool.checked_sub(out)).ok_or(Reject::Pool)?;
    let moved = tx.moves.iter().map(|made| made.value).sum::<u64>(); // part of `out`
    pools[newest as usize] = pools[newest as usize].checked_add(moved).ok_or(Reject::Pool)?;
    Ok(())
}

fn check(holds: bool, otherwise: Reject) -> Result<(), Reject> {
    if holds { Ok(()) } else { Err(otherwise) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use money::reward as subsidy;
    use note::{Note, send};

    mod full;
    mod relayed;
    mod still;

    const MINER: keys::Seed = [9; 32];
    /// Deriving an address makes an SLH-DSA key, which is slow; tests that run a maturity's worth of blocks derive it
    /// once.
    static MINER_ADDRESS: std::sync::LazyLock<keys::Address> = std::sync::LazyLock::new(|| keys::address(&MINER, 0));
    const WORK: [u8; 32] = [0; 32]; // meets any difficulty above zero

    type Spoil = (fn(&mut Block), Reject);

    thread_local! {
        /// Whether the next block this thread applies panics in the middle.
        static FAILS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    /// Panics if a test asked for it, once.
    pub(super) fn fails() {
        assert!(!FAILS.take(), "a test's panic in the middle of a change");
    }

    /// Red if a panic over a block that is judged changes anything, or one in the middle of a change goes unseen.
    #[test]
    fn a_panic_over_a_block_changes_nothing_or_shows_that_the_state_is_half_changed() {
        let mut state = State::default();
        grow(&mut state, 1);
        let b = block(&state, vec![spend(&state, [[1; 64], [2; 64]], 0)]);
        let before = state.clone();
        let judged = state.apply(&b, &WORK, b.header.time, |_| panic!("a check that fails"), &Machine::here());
        assert_eq!(judged.err(), Some(Reject::Fault), "no word on the block");
        assert!(state == before && !state.half());
        FAILS.set(true);
        assert!(catch_unwind(AssertUnwindSafe(|| apply(&mut state, &b))).is_err() && state.half());
        let mut state = before.clone();
        let undo = state.apply(&b, &WORK, b.header.time, |_| true, &Machine::here()).unwrap();
        assert!(!state.half());
        state.undo(undo);
        assert!(state == before);
    }

    fn time(height: u64) -> u64 {
        chain::GENESIS_TIME + height * chain::TARGET
    }

    /// The transparent coins of `state` that transactions made: all of them but the treasury's.
    fn open(state: &State) -> u64 {
        state.transparent() - (0..state.height()).flat_map(coinbase::vested).map(|(_, coin)| coin.value).sum::<u64>()
    }

    /// Blocks after which the rewards of the first two that pay are in the pool, for payments to come out of.
    const PAID: u64 = money::MATURITY + 3;

    /// What the pools hold with the rewards that have yet to mature into them.
    fn inside(state: &State) -> u64 {
        state.pool() + state.maturing.iter().map(|due| due.value).sum::<u64>()
    }

    /// What `state`'s miners were paid, less fees.
    fn mined(state: &State) -> u64 {
        (0..state.height()).map(subsidy).sum()
    }

    #[test]
    fn a_block_that_carries_a_merge_is_refused_before_the_merge_is_read() {
        use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
        let mut state = State::default();
        grow(&mut state, PAID);
        // Two payments: the merge is asked of the two, in their order.
        let txs = vec![spend(&state, [[1; 64], [2; 64]], 1), spend(&state, [[3; 64], [4; 64]], 2)];
        let ids: Vec<Digest> = txs.iter().map(Tx::id).collect();
        // A check that passes the merge of the two, and counts what it is asked.
        let asked = AtomicUsize::new(0);
        let merge_ok = |proved: Proved<'_>| {
            asked.fetch_add(1, Relaxed);
            matches!(proved, Proved::Merge(paid, merge)
                if merge == [7; 100] && paid.iter().map(|(tx, _)| tx.id()).eq(ids.iter().copied()))
        };
        let merged = |txs: &[Tx], merge: Vec<u8>| {
            let mut b = block(&state, txs.iter().map(|tx| Tx::decode(&tx.encode()).unwrap()).collect());
            b.merge = merge;
            b.header.txs = b.txs_root();
            b
        };
        let mut pruned: Vec<Tx> = txs.iter().map(|tx| Tx::decode(&tx.encode()).unwrap()).collect();
        for tx in &mut pruned {
            tx.proof = vec![9; 64];
        }
        // Invariant: a block every other rule takes, its merge one the check passes, is refused for its merge, in
        // every form it travels in: whole, light, and with a merge made after it was mined.
        let good = merged(&pruned, vec![7; 100]);
        let light = Block::decode(&good.light()).unwrap();
        assert_eq!((light.merge.len(), light.txs_root()), (64, good.header.txs));
        let mut late = merged(&pruned, vec![]);
        late.merge = vec![7; 100];
        assert!(
            Block::decode(&late.light()).unwrap().rooted() && late.header.id() == merged(&pruned, vec![]).header.id()
        );
        for b in [&good, &light, &late] {
            assert_eq!(
                state.clone().apply(b, &WORK, b.header.time, merge_ok, &Machine::here()).err(),
                Some(Reject::Merged)
            );
        }
        assert_eq!(asked.load(Relaxed), 0, "nothing of a merge is checked");
        // The same payments with their own proofs and no merge: the block is taken.
        let own = merged(&txs, vec![]);
        state.apply(&own, &WORK, own.header.time, |proved| matches!(proved, Proved::Tx(..)), &Machine::here()).unwrap();
    }

    #[test]
    fn the_treasury_s_first_half_vests_as_a_reward_matures_and_the_supply_is_the_subsidies() {
        let mut state = State::default();
        let ((id, index), coin) = coinbase::treasury(2, 0).unwrap();
        grow(&mut state, coinbase::vests(2, 0));
        assert_eq!(state.unspent(&id, index), None, "not before it vests");
        let b = block(&state, vec![]);
        let undo = state.apply(&b, &WORK, b.header.time, |_| true, &Machine::here()).unwrap();
        assert_eq!(state.unspent(&id, index), Some((money::treasury(2) / 2, coin.t_addr)));
        assert_eq!(state.unspent(&id, 1), None, "the second half waits a year");
        let paid: u64 = (1..state.height()).map(money::treasury).sum();
        let vested: u64 = (0..state.height()).flat_map(coinbase::vested).map(|(_, coin)| coin.value).sum();
        assert_eq!((state.transparent(), vested), (2 * (money::treasury(1) / 2), 2 * (money::treasury(1) / 2)));
        let held = inside(&state) + state.transparent() + state.relay_pool() + paid - vested;
        assert_eq!(held, (1..state.height()).map(money::subsidy).sum::<u64>(), "the rest waits to vest");
        // Invariant: a block taken off takes its coin with it.
        state.undo(undo);
        assert_eq!((state.unspent(&id, index), state.transparent()), (None, money::treasury(1) / 2));
    }

    #[test]
    fn a_reward_in_the_open_is_a_coin_from_maturity_on_and_a_block_taken_off_takes_it_back() {
        let mut state = State::default();
        grow(&mut state, 1);
        let t_addr = [7; keys::T_ADDR];
        let mut b = block(&state, vec![]);
        let due = money::reward(b.header.height);
        b.coinbase = coinbase::mined(b.header.height, &coinbase::Miner::Public(t_addr), due, [1; 32]);
        b.header.txs = b.txs_root();
        apply(&mut state, &b).unwrap();
        let ((id, index), _) = coinbase::public(&b.coinbase).pop().unwrap();
        while state.height() < coinbase::matures_at(b.header.height) {
            assert_eq!(state.unspent(&id, index), None, "not before it matures, at {}", state.height());
            grow(&mut state, 1);
        }
        let last = block(&state, vec![]);
        let undo = state.apply(&last, &WORK, last.header.time, |_| true, &Machine::here()).unwrap();
        assert_eq!(state.unspent(&id, index), Some((due, t_addr)));
        let saved = State::decode(&state.encode()).unwrap();
        assert_eq!(saved.unspent(&id, index), Some((due, t_addr)), "and it is in the snapshot");
        state.undo(undo);
        assert_eq!(state.unspent(&id, index), None);

        let mut over = block(&state, vec![]);
        over.coinbase.public.push(tx::TOutput { value: tx::LEAST, t_addr });
        assert!(!coinbase::valid(&over.coinbase, 0), "a coin in the open on top of the whole reward");
        let beside = |value| {
            let (height, whole) = (state.height(), money::reward(state.height()));
            let mut coinbase = coinbase::pay(height, &[(MINER_ADDRESS.clone(), whole - value)], [1; 32]);
            coinbase.public.push(tx::TOutput { value, t_addr });
            coinbase::valid(&coinbase, 0)
        };
        assert!(beside(tx::LEAST), "a coin in the open beside a note, the sum right");
        assert!(!beside(tx::LEAST - 1) && !beside(0), "none that holds less than an output does");
        assert_eq!(coinbase::Coinbase::decode(&b.coinbase.encode()).map(|c| c.public.len()), Some(1));
    }

    #[test]
    fn a_step_with_no_block_brings_all_that_falls_due_at_its_height() {
        let mut state = State::default();
        grow(&mut state, PAID);
        // One chain goes on with empty blocks; the other passes the same heights, the lots drawn by the same IDs.
        let mut mined = state.clone();
        for _ in 1..money::MATURITY {
            grow(&mut mined, 1);
            state.pass(&mined.tip()).unwrap();
            assert_eq!(state.height(), mined.height());
            assert!(state.trees == mined.trees, "the notes that matured");
            let (kept, last) = (state.anchors.list.iter().rev(), mined.anchors.list.iter().rev());
            assert!(kept.zip(last).all(|(one, other)| one == other), "their roots");
            assert_eq!(state.pools(), mined.pools(), "and what they hold");
            assert!(state.unspent == mined.unspent, "the treasury's coins");
            assert!(state.relays == mined.relays, "the relays' pool, their stretches and periods");
            assert_eq!(state.window.start, mined.window.start);
        }
        // What the passed steps did not have: a block, and new coins of their own.
        assert_ne!(state.tip(), mined.tip());
        assert!(state.maturing.len() < mined.maturing.len());
    }

    #[test]
    fn passed_steps_run_over_a_period_s_end_and_are_taken_back_one_by_one() {
        let mut state = State::default();
        grow(&mut state, PAID);
        let (before, first) = (state.clone(), state.height());
        let mut passed = vec![];
        while state.height() <= money::WEEK.max(money::WINDOW) {
            passed.push(state.pass(&[7; 64]).unwrap());
        }
        let shares: u64 = (first..state.height()).map(money::relay_share).sum();
        assert_eq!(state.relay_pool(), before.relay_pool() + shares, "no relay is there to be paid");
        assert_eq!(state.bond(), money::bond_paused(money::WEEK));
        assert!(state.maturing.is_empty() && state.pool() == inside(&before), "every reward came");
        assert_eq!(state.window.minted, 0, "a new window");
        for step in passed.into_iter().rev() {
            state.unpass(step);
        }
        assert!(state == before);
    }

    #[test]
    fn rewards_that_came_in_one_step_mature_in_one_step_and_so_do_those_after() {
        let mut state = State::default();
        grow(&mut state, PAID);
        // As if a second mined block had been taken in with the first of those that wait, and none after it.
        let two = state.maturing[0].clone();
        state.maturing.insert(1, Maturing { notes: vec![[7; 64]], coins: vec![(([7; 64], 0), (5, [7; 48]))], ..two });
        let (before, waiting) = (state.clone(), state.maturing.len());
        let (value, notes) = (state.pool(), state.tree().size());
        let mut passed = vec![];
        while state.maturing.len() == waiting {
            passed.push(state.pass(&[7; 64]).unwrap());
        }
        assert_eq!(state.maturing.len(), waiting - 2, "both at once");
        assert_eq!(state.pool() - value, 2 * before.maturing[0].value, "with what both hold");
        assert_eq!(state.tree().size() - notes, before.maturing[0].notes.len() as u64 + 1);
        assert_eq!(state.unspent(&[7; 64], 0).map(|(value, _)| value), Some(5));
        while !state.maturing.is_empty() {
            let left = state.maturing.len();
            passed.push(state.pass(&[7; 64]).unwrap());
            assert_eq!(state.maturing.len(), left - 1, "none after them is kept back");
        }
        for step in passed.into_iter().rev() {
            state.unpass(step);
        }
        assert!(state == before, "and back in their order");
    }

    /// The next block on `state`, paying the miner the subsidy plus the transactions' fees.
    fn block(state: &State, txs: Vec<Tx>) -> Block {
        let height = state.height();
        let fees: u64 = txs.iter().map(|tx| tx.fee).sum();
        let mined = money::reward(height);
        let coinbase = coinbase::pay(height, &[(MINER_ADDRESS.clone(), mined + fees)], [1; 32]);
        let header = Header {
            version: VERSION,
            height,
            prev: if height == 0 { chain::GENESIS_PREV } else { state.tip() },
            time: time(height),
            difficulty: state.difficulty(time(height)),
            tree: state.tree_after(&txs).unwrap(),
            state: state.root(),
            last: [0; 64],
            txs: [0; 64],
            nonce: 0,
        };
        let came = state.asks(&txs).and_then(|asked| asked.came(&txs, &Machine::here()).ok());
        let results = came.unwrap_or_default().results;
        let mut b = Block {
            header,
            coinbase,
            reports: vec![],
            wrongs: vec![],
            txs,
            merge: vec![],
            results,
            link: None,
            round: 0,
        };
        b.header.txs = b.txs_root();
        b
    }

    #[test]
    fn payments_that_move_nothing_leave_a_quarter_of_a_blocks_proofs_while_an_older_pools_notes_move() {
        // An unmerged block fills its proofs long before its bytes: a quarter of them stays for moves (E16).
        let state = State::default();
        let paying = |n: u8, proof: usize| {
            let mut tx = spend(&state, [[n; 64], [n + 100; 64]], tx::fee_floor(2, 0));
            tx.proof = vec![1; 64 + proof];
            tx
        };
        let half = tx::UNMOVED_PROOFS / 2;
        let fit = |height, last| {
            let mut b = block(&state, vec![paying(1, half), paying(2, last)]);
            b.header.height = height;
            fits(&b, height, |whole| whole)
        };
        assert!(fit(0, half + 1), "with one pool payments have the whole block");
        for &(opens, _) in money::OPENINGS {
            assert!(fit(opens - 1, half) && fit(opens, half) && !fit(opens, half + 1));
        }
    }

    fn apply(state: &mut State, b: &Block) -> Result<(), Reject> {
        state.apply(b, &WORK, b.header.time, |_| true, &Machine::here()).map(drop)
    }

    /// Builds the next block with `txs` and applies it.
    fn next(state: &mut State, txs: Vec<Tx>) -> Result<(), Reject> {
        let b = block(state, txs);
        apply(state, &b)
    }

    fn grow(state: &mut State, blocks: u64) {
        for _ in 0..blocks {
            next(state, vec![]).unwrap();
        }
    }

    fn grow_to(state: &mut State, height: u64) {
        grow(state, height - state.height());
    }

    /// Grows to where relays make the blocks: no mined block as those before is taken any more.
    fn mined_out(mut state: State) {
        grow_to(&mut state, money::RELAYS_FROM);
        assert_eq!(next(&mut state, vec![]), Err(Reject::Height));
    }

    fn spend(state: &State, nullifiers: [[u8; 64]; 2], fee: u64) -> Tx {
        let to = keys::address(&[2; 32], 0);
        let note = |i: u8| Note { value: 1, thing: note::Thing::NONE, rho: [i; 64], memo: [0; note::MEMO], lock: None };
        tx::Tx {
            version: tx::VERSION,
            anchor: state.tree().root(),
            not_before: state.height(),
            reveal: [0; 32],
            pool: money::pool_at(state.height()),
            moves: vec![],
            nullifiers: nullifiers.to_vec(),
            outputs: vec![send(&note(nullifiers[0][0]), &to, [3; 32]), send(&note(nullifiers[1][0]), &to, [3; 32])],
            t_inputs: vec![],
            t_outputs: vec![],
            fee,
            proof: vec![1],
            bond: None,
            carried: vec![],
            calls: vec![],
            full: None,
            seals: vec![],
        }
    }

    /// The transparent key pairs of address `index`, made once: SLH-DSA key generation is slow.
    fn t_keys(index: usize) -> &'static keys::Spend {
        static KEYS: std::sync::LazyLock<[keys::Spend; 2]> =
            std::sync::LazyLock::new(|| [keys::transparent(&MINER, 0), keys::transparent(&MINER, 1)]);
        &KEYS[index]
    }

    fn pays(value: u64, to: usize) -> tx::TOutput {
        tx::TOutput { value, t_addr: keys::t_address(t_keys(to)) }
    }

    /// Notes become transparent coins: the transaction of `spend` with transparent outputs.
    fn unshield(state: &State, nullifier: u8, t_outputs: Vec<tx::TOutput>, fee: u64) -> Tx {
        Tx { t_outputs, ..spend(state, [[nullifier; 64], [nullifier + 1; 64]], fee) }
    }

    /// Spends transparent outputs of address 0, each given as (transaction, index), signed by its owner.
    fn pay(state: &State, from: &[(Digest, u32)], t_outputs: Vec<tx::TOutput>, fee: u64) -> Tx {
        pay_as(0, state, from, t_outputs, fee)
    }

    /// Spends transparent outputs of address `who`, signed by its owner.
    fn pay_as(who: usize, state: &State, from: &[(Digest, u32)], t_outputs: Vec<tx::TOutput>, fee: u64) -> Tx {
        let keys = t_keys(who);
        let input = |&(tx, index): &(Digest, u32)| tx::TInput {
            tx,
            index,
            key: (*keys.ml_dsa.verification_key.as_ref()).into(),
            other: keys::t_other(keys),
            signature: [0; keys::T_SIGNATURE].into(),
            locked: None,
            fallback: None,
            multi: None,
            unsigned: None,
        };
        let mut tx = Tx {
            nullifiers: vec![],
            outputs: vec![],
            t_inputs: from.iter().map(input).collect(),
            t_outputs,
            proof: vec![],
            ..spend(state, [[0; 64]; 2], fee)
        };
        sign(&mut tx, keys);
        tx
    }

    /// Signs every input of `tx` with `keys`' ML-DSA key.
    fn sign(tx: &mut Tx, keys: &keys::Spend) {
        let id = tx.id();
        let signature = keys::t_sign(keys, &id, [4; 32]);
        tx.t_inputs.iter_mut().for_each(|input| input.signature = signature.into());
    }

    /// Checks in which the relay `name` alone passed every check of a whole period and made every report it owed,
    /// and has counted `least` as each block of the period came.
    fn passed(name: [u8; 32], least: u64) -> Checks {
        let (s, one) = (coinbase::checks::STRETCHES.to_le_bytes().repeat(5), 1u64.to_le_bytes());
        let held = [&one[..], &name, &least.to_le_bytes()].concat();
        Checks::decode(&mut &[&[0; 168][..], &one, &name, &s, &held].concat()[..]).unwrap()
    }

    /// The word of the relay of seed `relay` that address 0 may hold its bond.
    fn claim(relay: [u8; 32]) -> tx::Claim {
        claim_at(relay, chain::GENESIS_TIME)
    }

    /// As [`claim`], given after a last block of time `last`.
    fn claim_at(relay: [u8; 32], last: u64) -> tx::Claim {
        let until = last + tx::Claim::LASTS / 2;
        tx::Claim::new(&keys::Identity::new(relay), &keys::t_address(t_keys(0)), until, [1; 32])
    }

    /// `tx` with the posting of a bond of `value` for the relay of seed `relay`, owned and signed by address 0.
    fn posts(mut tx: Tx, relay: [u8; 32], value: u64) -> Tx {
        let returns = [0, 1].map(|index| {
            let note = Note {
                value,
                thing: note::Thing::NONE,
                rho: tx::Bond::rho(&tx, index).unwrap(),
                memo: [0; note::MEMO],
                lock: None,
            };
            let (output, inner, inner2) = note::seal(&note, &MINER_ADDRESS, [index; 32]);
            tx::Minted { value, inner, inner2, output }
        });
        tx.bond = Some(tx::Bond::post(claim(relay), t_keys(0), returns));
        tx.own(t_keys(0), [2; 32]);
        tx
    }

    /// Takes a block of `txs` and checks what must hold after every one: the state saved opens the same, the block
    /// undone gives back the state before it, and the supply is the subsidies, all of it somewhere.
    fn taken(state: &mut State, txs: Vec<Tx>) {
        let (b, before) = (block(state, txs), state.clone());
        let undo = state.apply(&b, &WORK, b.header.time, |_| true, &Machine::here()).unwrap();
        assert!(State::decode(&state.encode()).as_ref() == Some(&*state), "saved at {}", b.header.height);
        let mut undone = state.clone();
        undone.undo(Undo::decode(&undo.encode()).unwrap());
        assert!(undone == before, "undone at {}", b.header.height);
        let due = state.relays.returned.iter().map(|ret| ret.value).sum::<u64>();
        let vesting = (0..state.height()).map(money::treasury).sum::<u64>()
            - (0..state.height()).flat_map(coinbase::vested).map(|(_, coin)| coin.value).sum::<u64>();
        let held = inside(state) + state.transparent() + state.relay_pool() + state.bonds().total() + due + vesting;
        assert_eq!(held, (0..state.height()).map(money::subsidy).sum::<u64>(), "the supply at {}", b.header.height);
    }

    /// A chain with 100 transparent coins at address 0, in output 0 of the returned transaction.
    fn funded() -> (State, Digest) {
        let mut state = State::default();
        grow(&mut state, PAID);
        let tx = unshield(&state, 1, vec![pays(100, 0)], 5);
        let id = tx.id();
        next(&mut state, vec![tx]).unwrap();
        (state, id)
    }

    #[test]
    fn coins_cross_between_the_pools_in_the_open() {
        let (mut state, id) = funded();
        assert_eq!((open(&state), inside(&state)), (100, mined(&state) - 100), "fees stay with the miner's notes");
        assert_eq!(state.unspent(&id, 0), Some((100, keys::t_address(t_keys(0)))));

        let pay_tx = pay(&state, &[(id, 0)], vec![pays(60, 1), pays(30, 0)], 10);
        let paid = pay_tx.id();
        next(&mut state, vec![pay_tx]).unwrap();
        assert_eq!((open(&state), inside(&state)), (90, mined(&state) - 90));
        assert_eq!(state.unspent(&id, 0), None);
        assert_eq!(state.unspent(&paid, 1).unwrap().0, 30);

        // Shielding: address 0's 30 go back into notes. The proof would bind `t_in`; here it is handed to `proof_ok`.
        let mut shield = pay(&state, &[(paid, 1)], vec![], 1);
        let notes = spend(&state, [[8; 64], [9; 64]], 1);
        (shield.nullifiers, shield.outputs, shield.proof) = (notes.nullifiers, notes.outputs, notes.proof);
        sign(&mut shield, t_keys(0));
        let b = block(&state, vec![shield]);
        assert_eq!(
            state.apply(&b, &WORK, b.header.time, |asked| !matches!(asked, Proved::Tx(_, 30)), &Machine::here()).err(),
            Some(Reject::Proof)
        );
        state.apply(&b, &WORK, b.header.time, |asked| matches!(asked, Proved::Tx(_, 30)), &Machine::here()).unwrap();
        assert_eq!((open(&state), inside(&state)), (60, mined(&state) - 60));
    }

    #[test]
    fn nothing_is_carried_below_its_height_and_a_state_that_carries_nothing_is_saved_as_before() {
        let (state, id) = funded();
        let mut tx = pay(&state, &[(id, 0)], vec![pays(90, 0)], 10);
        tx.carried = vec![(
            0,
            Asset::Token(Token { issuer: keys::t_address(t_keys(0)), name: [1; 16], marks: 0, places: 0 }, 7),
        )];
        sign(&mut tx, t_keys(0));
        assert_eq!(refusal(&state, tx) == Some(Reject::Asset), !(tx::ASSETS_FROM..).contains(&state.height()));
        // What is carried and the blocks code reads are written only where there are any: 32 bytes of lengths
        // otherwise.
        let mut plain = state.clone();
        plain.seen.clear();
        let mut carrying = plain.clone();
        carrying.supply.insert(Token { issuer: [0; 48], name: [0; 16], marks: 0, places: 0 }, 1);
        assert_eq!(carrying.encode().len(), plain.encode().len() + 32 + 82);
        assert_eq!(
            state.encode().len(),
            plain.encode().len() + if state.seen.is_empty() { 0 } else { 32 + 64 * state.seen.len() }
        );
    }

    /// A bound on a token summed over a block would let two transactions, each good alone and both in the mempool,
    /// make every block built from it invalid.
    #[test]
    fn no_two_transactions_that_are_each_admitted_spoil_a_block_by_what_they_make_together() {
        if !(tx::ASSETS_FROM..).contains(&0) {
            return;
        }
        let (mut state, id) = funded();
        let split = pay(&state, &[(id, 0)], vec![pays(45, 0), pays(45, 0)], 10);
        let coins = split.id();
        next(&mut state, vec![split]).unwrap();
        let points = Token { issuer: keys::t_address(t_keys(0)), name: [1; 16], marks: 0, places: 0 };
        let mint = |coin| {
            let mut tx = pay(&state, &[(coins, coin)], vec![pays(40, 0)], 5);
            tx.carried = vec![(0, Asset::Token(points, u64::MAX))];
            sign(&mut tx, t_keys(0));
            tx
        };
        assert!(state.admits(&mint(0), |_| true).is_ok() && state.admits(&mint(1), |_| true).is_ok());
        let both = vec![mint(0), mint(1)];
        next(&mut state, both).unwrap();
        assert_eq!(state.supply(&points), 2 * u128::from(u64::MAX));
    }

    #[test]
    fn tokens_and_objects_come_change_and_go_only_with_a_coin_of_their_issuer_s() {
        if !(tx::ASSETS_FROM..).contains(&0) {
            return; // not on a network where nothing is carried yet
        }
        let (mut state, id) = funded();
        let issuer = keys::t_address(t_keys(0));
        let (points, thing) = (Token { issuer, name: [1; 16], marks: 0, places: 0 }, |data: &[u8]| Asset::Object {
            issuer,
            marks: 0,
            data: data.to_vec(),
        });
        let carrying = |mut tx: Tx, who: usize, carried: Vec<Asset>| {
            tx.carried = (0..).zip(carried).collect();
            sign(&mut tx, t_keys(who));
            tx
        };
        let mut steps = vec![];
        let mut step = |state: &mut State, tx: Tx| {
            let (id, before) = (tx.id(), state.clone());
            let b = block(state, vec![tx]);
            steps.push((before, state.apply(&b, &WORK, b.header.time, |_| true, &Machine::here()).unwrap()));
            id
        };

        // The issuer makes 7 of its token and an object, both for address 1.
        let out = vec![pays(40, 1), pays(25, 1), pays(25, 0)];
        let made = carrying(pay(&state, &[(id, 0)], out, 10), 0, vec![Asset::Token(points, 7), thing(b"one")]);
        let made = step(&mut state, made);
        assert_eq!((state.supply(&points), state.carried(&made, 1)), (7, Some(&thing(b"one"))));
        assert_eq!(state.carried(&made, 2), None);

        // Their holder moves and splits them, and can do no more.
        let held = [(made, 0), (made, 1)];
        let moved =
            |carried| carrying(pay_as(1, &state, &held, vec![pays(20, 0), pays(20, 1), pays(20, 1)], 5), 1, carried);
        for wrong in [
            vec![Asset::Token(points, 8), thing(b"one")],
            vec![Asset::Token(points, 6), thing(b"one")],
            vec![Asset::Token(points, 7), thing(b"two")],
            vec![Asset::Token(points, 7)],
            vec![
                Asset::Token(Token { issuer: keys::t_address(t_keys(1)), name: [1; 16], marks: 0, places: 0 }, 7),
                thing(b"one"),
            ],
            vec![Asset::Token(Token { marks: tx::PUBLIC_ONLY, ..points }, 7), thing(b"one")],
            vec![Asset::Token(points, 7), Asset::Object { issuer, marks: tx::PUBLIC_ONLY, data: b"one".to_vec() }],
        ] {
            assert_eq!(refusal(&state, moved(wrong)), Some(Reject::Asset));
        }
        let split = moved(vec![Asset::Token(points, 3), thing(b"one"), Asset::Token(points, 4)]);
        let split = step(&mut state, split);
        assert_eq!((state.supply(&points), state.carried(&made, 0)), (7, None));
        assert_eq!(state.carried(&split, 2), Some(&Asset::Token(points, 4)));
        assert_eq!(state.supply(&Token { marks: tx::PUBLIC_ONLY, ..points }), 0, "a marked token is counted apart");

        // The issuer takes back what it holds: 3 of the token gone, and the object changed.
        let taken = |carried| carrying(pay(&state, &[(split, 0), (made, 2)], vec![pays(40, 0)], 5), 0, carried);
        let changed = taken(vec![thing(b"two")]);
        let changed = step(&mut state, changed);
        assert_eq!((state.supply(&points), state.carried(&changed, 0)), (4, Some(&thing(b"two"))));

        // What a coin carries never goes into a note unsaid, not even by its issuer.
        let mut shield = pay(&state, &[(changed, 0)], vec![], 1);
        let notes = spend(&state, [[8; 64], [9; 64]], 1);
        (shield.nullifiers, shield.outputs, shield.proof) = (notes.nullifiers, notes.outputs, notes.proof);
        sign(&mut shield, t_keys(0));
        assert_eq!(refusal(&state, shield), Some(Reject::Asset));

        let bytes = state.encode();
        assert!(State::decode(&bytes) == Some(state.clone()), "what is carried is saved");
        for (before, undo) in steps.into_iter().rev() {
            state.undo(Undo::decode(&undo.encode()).unwrap());
            assert!(state == before);
        }
        assert_eq!(state.supply(&points), 0);
    }

    #[test]
    fn a_token_goes_into_the_shielded_pool_and_no_more_of_it_comes_out() {
        if !(tx::ASSETS_FROM..).contains(&0) {
            return; // not on a network where nothing is carried yet
        }
        let (mut state, id) = funded();
        let issuer = keys::t_address(t_keys(0));
        let token = |name| Token { issuer, name: [name; 16], marks: 0, places: 0 };
        let (points, other) = (|n| Asset::Token(token(1), n), |n| Asset::Token(token(2), n));
        let marked = |n| Asset::Token(Token { marks: tx::PUBLIC_ONLY, ..token(1) }, n);
        let mut steps = vec![];
        let mut step = |state: &mut State, txs: Vec<Tx>| {
            let (ids, before): (Vec<_>, _) = (txs.iter().map(Tx::id).collect(), state.clone());
            let b = block(state, txs);
            steps.push((before, state.apply(&b, &WORK, b.header.time, |_| true, &Machine::here()).unwrap()));
            ids
        };
        let mut made = pay(&state, &[(id, 0)], vec![pays(30, 0), pays(30, 0), pays(30, 0)], 10);
        made.carried = vec![(0, points(7)), (1, marked(5))];
        sign(&mut made, t_keys(0));
        let made = step(&mut state, vec![made])[0];

        // Into the pool: what stands after the last output, and what the inputs carry is all there.
        let enters = |state: &State, from: &[(Digest, u32)], n: u8, outs: Vec<tx::TOutput>, carried| {
            let notes = spend(state, [[n; 64], [n + 1; 64]], 5);
            let mut tx = pay(state, from, outs, 5);
            (tx.nullifiers, tx.outputs, tx.proof, tx.carried) = (notes.nullifiers, notes.outputs, notes.proof, carried);
            sign(&mut tx, t_keys(0));
            tx
        };
        let first = |state: &State, carried| enters(state, &[(made, 0)], 20, vec![pays(20, 0)], carried);
        for (carried, why) in [
            (vec![], "unsaid"),
            (vec![(1, points(6))], "one gone"),
            (vec![(1, points(8))], "one made, by its issuer"),
            (vec![(1, other(7))], "another token"),
            (vec![(1, Asset::Token(Token { places: 2, ..token(1) }, 7))], "another form"),
            (vec![(0, points(3)), (1, points(3))], "one gone of two parts"),
            (vec![(0, points(7))], "out of the pool, with a coin that carries it"),
        ] {
            assert_eq!(refusal(&state, first(&state, carried)), Some(Reject::Asset), "{why}");
        }
        let public = enters(&state, &[(made, 1)], 20, vec![], vec![(0, marked(5))]);
        assert_eq!(refusal(&state, public), Some(Reject::Asset), "public only");
        let unmarked = enters(&state, &[(made, 1)], 20, vec![], vec![(0, points(5))]);
        assert_eq!(refusal(&state, unmarked), Some(Reject::Asset), "nor without its mark");
        let part = first(&state, vec![(0, points(3)), (1, points(4))]);
        let entered = step(&mut state, vec![part])[0];
        let held = |state: &State, asset: &Asset| state.inside(0, &asset.id());
        assert_eq!(held(&state, &points(1)), 4);
        assert_eq!(state.form(&points(1).id()), Some(&points(4)), "whoever is paid some can ask what it is");
        assert_eq!((state.supply(&token(1)), state.carried(&entered, 0)), (7, Some(&points(3))), "there all the while");
        assert_eq!(state.carried(&entered, 1), None, "what went in is on no output");

        // Out of it: no more than went in, by one or by the two of a block.
        let leaves = |state: &State, n: u8, asset: Asset| {
            let mut tx = unshield(state, n, vec![pays(20, 1)], 5);
            tx.carried = vec![(0, asset)];
            tx
        };
        assert_eq!(refusal(&state, leaves(&state, 30, points(5))), Some(Reject::Asset), "more than it holds");
        let waiting = state.admits(&leaves(&state, 30, points(5)), |_| true);
        assert_eq!(waiting.err(), Some(Reject::Asset), "nor is it held for a block");
        assert_eq!(refusal(&state, leaves(&state, 30, other(1))), Some(Reject::Asset), "none of that");
        let three = [30, 40].map(|n| leaves(&state, n, points(3)));
        assert!(three.iter().all(|tx| state.admits(tx, |_| true).is_ok()), "each alone would do");
        assert_eq!(next(&mut state.clone(), three.into()), Err(Reject::Asset));
        // Nor does what enters in the same block make room for them.
        let more = || enters(&state, &[(entered, 0)], 50, vec![], vec![(0, points(3))]);
        let both = |state: &State| [30, 40].map(|n| leaves(state, n, points(3))).into_iter().chain([more()]).collect();
        assert_eq!(next(&mut state.clone(), both(&state)), Err(Reject::Asset));
        let (out, more) = (leaves(&state, 30, points(3)), more());
        let out = step(&mut state, vec![out, more])[0];
        assert_eq!(held(&state, &points(1)), 4);
        assert_eq!((state.carried(&out, 0), state.supply(&token(1))), (Some(&points(3)), 7));
        assert!(State::decode(&state.encode()) == Some(state.clone()), "what is inside is saved");
        let last = leaves(&state, 60, points(4));
        step(&mut state, vec![last]);
        assert!(state.inside.is_empty() && state.supply(&token(1)) == 7, "nothing is kept of what is not there");

        for (before, undo) in steps.into_iter().rev() {
            state.undo(Undo::decode(&undo.encode()).unwrap());
            assert!(state == before);
        }
    }

    /// A signed payout: the contract's code names a key, and its token is made only on that key's word over
    /// the transaction.
    #[test]
    fn a_contract_s_tokens_are_made_only_where_its_code_says_yes() {
        use contract::op;
        if !(tx::ASSETS_FROM..).contains(&0) {
            return; // not on a network where nothing is carried yet
        }
        let (mut state, id) = funded();
        let named = t_keys(1);
        let key = named.ml_dsa.verification_key.as_ref();
        let long = u16::try_from(key.len()).unwrap().to_le_bytes();
        let zero = [&[op::NUMBER][..], &[0; 8]].concat();
        let code =
            [&[contract::KIND, op::BYTES][..], &long, key, &[op::TX], &zero, &[op::ARG, op::SIGNED, op::MUST]].concat();
        let issued = Token { issuer: keys::t_contract(&code), name: [1; 16], marks: 0, places: 0 };
        let paid = |amount: u64| {
            let mut tx = pay(&state, &[(id, 0)], vec![pays(90, 0)], 10);
            tx.carried = vec![(0, Asset::Token(issued, amount))];
            sign(&mut tx, t_keys(0));
            tx
        };
        let calling = |mut tx: Tx, code: &[u8], word: Vec<u8>| {
            tx.calls = vec![tx::Called { code: code.to_vec(), args: vec![word] }];
            tx
        };
        let word = |tx: &Tx| keys::contract_sign(named, &tx.id(), [1; 32]).to_vec();

        assert_eq!(refusal(&state, paid(7)), Some(Reject::Asset), "no contract called");
        assert_eq!(
            refusal(&state, calling(paid(7), &code, word(&paid(8)))),
            Some(Reject::Signature),
            "a word for another"
        );
        let spend_word = keys::t_sign(named, &paid(7).id(), [1; 32]).to_vec();
        assert_eq!(refusal(&state, calling(paid(7), &code, spend_word)), Some(Reject::Signature), "a spend is no word");
        let other = [&code[..], &[op::SKIP, 0, 0]].concat();
        assert_eq!(refusal(&state, calling(paid(7), &other, word(&paid(7)))), Some(Reject::Asset), "another's code");
        let plain = pay(&state, &[(id, 0)], vec![pays(90, 0)], 10);
        assert_eq!(
            refusal(&state, calling(plain, &[contract::KIND], vec![])),
            Some(Reject::Asset),
            "called for nothing"
        );

        let before = state.clone();
        let made = calling(paid(7), &code, word(&paid(7)));
        let (made_id, b) = (made.id(), block(&state, vec![made]));
        let undo = state.apply(&b, &WORK, b.header.time, |_| true, &Machine::here()).unwrap();
        assert_eq!(state.supply(&issued), 7);

        // Its holder pays it on with no contract, and makes no more of it.
        let moved = |amount: u64| {
            let mut tx = pay(&state, &[(made_id, 0)], vec![pays(80, 1)], 10);
            tx.carried = vec![(0, Asset::Token(issued, amount))];
            sign(&mut tx, t_keys(0));
            tx
        };
        assert_eq!((refusal(&state, moved(7)), refusal(&state, moved(8))), (None, Some(Reject::Asset)));
        state.undo(Undo::decode(&undo.encode()).unwrap());
        assert!(state == before);
    }

    /// An offer: coins wait at a contract's address, and whoever pays the seller the price takes them.
    #[test]
    fn a_coin_a_contract_holds_is_spent_where_its_code_says_yes_and_by_no_signature() {
        use contract::op;
        if !(tx::ASSETS_FROM..).contains(&0) {
            return; // not on a network where nothing is carried yet
        }
        let (mut state, id) = funded();
        let number = |n: u64| [&[op::NUMBER][..], &n.to_le_bytes()].concat();
        let seller = [&[op::BYTES, 48, 0][..], &keys::t_address(t_keys(1))].concat();
        let to_seller = [&number(0)[..], &[op::ADDRESS, 1], &seller, &[op::SAME, op::MUST]].concat();
        let enough = [&number(0)[..], &[op::COINS, 1], &number(30), &[op::LESS, op::NOT, op::MUST]].concat();
        let code = [&[contract::KIND][..], &to_seller, &enough].concat();
        let offer = tx::TOutput { value: 40, t_addr: keys::t_contract(&code) };
        let b = block(&state, vec![pay(&state, &[(id, 0)], vec![offer, pays(50, 0)], 10)]);
        let offered = b.txs[0].id();
        let before = state.clone();
        let undo = state.apply(&b, &WORK, b.header.time, |_| true, &Machine::here()).unwrap();

        // The buyer spends the offer's coin with one of their own, which signs.
        let bought = |price: u64, calls: bool| {
            let mut tx = pay(&state, &[(offered, 0), (offered, 1)], vec![pays(price, 1), pays(80 - price, 0)], 10);
            (tx.t_inputs[0].key, tx.t_inputs[0].other) = ([0; keys::T_KEY].into(), [0; keys::T_ADDR]);
            sign(&mut tx, t_keys(0));
            tx.t_inputs[0].signature = [0; keys::T_SIGNATURE].into();
            tx.calls = if calls { vec![tx::Called { code: code.clone(), args: vec![] }] } else { vec![] };
            tx
        };
        assert!(bought(30, true).t_inputs[0].bare() && !bought(30, true).t_inputs[1].bare());
        assert_eq!(refusal(&state, bought(30, false)), Some(Reject::Signature), "the contract is not called");
        assert_eq!(refusal(&state, bought(29, true)), Some(Reject::Signature), "under the price");
        let signed = pay(&state, &[(offered, 0), (offered, 1)], vec![pays(80, 0)], 10);
        assert_eq!(refusal(&state, signed), Some(Reject::Signature), "no key is the contract's");
        let other = tx::Called { code: vec![contract::KIND], args: vec![] };
        let mut wrong = bought(30, true);
        wrong.calls = vec![other];
        assert_eq!(refusal(&state, wrong), Some(Reject::Signature), "another contract says yes to anything");
        assert_eq!(refusal(&state, bought(30, true)), None);
        assert_eq!(refusal(&state, bought(45, true)), None, "more than the price");
        state.undo(Undo::decode(&undo.encode()).unwrap());
        assert!(state == before);
    }

    /// A coin of 0.001 for address 0: enough that outputs made of it hold the deposit of what they carry.
    fn kit_funded() -> (State, Digest) {
        let mut state = State::default();
        grow(&mut state, PAID);
        let tx = unshield(&state, 1, vec![pays(100_000, 0)], 5);
        let id = tx.id();
        next(&mut state, vec![tx]).unwrap();
        (state, id)
    }

    /// The kit's contracts in transactions: an escrow released by its buyer's word or its arbiter's, and a pass
    /// bought by a payment into its contract, the object made with it.
    #[test]
    fn the_kit_s_contracts_say_yes_and_no_to_transactions() {
        use contract::kit;
        if !(tx::ASSETS_FROM..).contains(&0) {
            return; // not on a network where nothing is carried yet
        }
        let (mut state, id) = kit_funded();
        let (buyer, seller, arbiter) = (t_keys(0), t_keys(1), keys::transparent(&[7; 32], 0));
        let key = |keys: &keys::Spend| kit::key(keys.ml_dsa.verification_key.as_ref());
        let (to_buyer, to_seller) = (keys::t_address(buyer), keys::t_address(seller));
        let code = kit::escrow((&to_buyer, &key(buyer)), (&to_seller, &key(seller)), &key(&arbiter), 1_000_000);
        let escrow = keys::t_contract(&code);
        let b = block(
            &state,
            vec![pay(&state, &[(id, 0)], vec![tx::TOutput { value: 50_000, t_addr: escrow }, pays(40_000, 0)], 10_000)],
        );
        let paid = b.txs[0].id();
        apply(&mut state, &b).unwrap();

        // The escrow's coin first, by no signature; then the caller's own coin, which signs and pays the fee.
        let place = || 0u64.to_le_bytes().to_vec();
        let released = |to: usize, by: Option<&keys::Spend>| {
            let mut tx = pay(&state, &[(paid, 0), (paid, 1)], vec![pays(50_000, to), pays(30_000, 0)], 10_000);
            (tx.t_inputs[0].key, tx.t_inputs[0].other) = ([0; keys::T_KEY].into(), [0; keys::T_ADDR]);
            sign(&mut tx, buyer);
            tx.t_inputs[0].signature = [0; keys::T_SIGNATURE].into();
            let word = |keys: &keys::Spend| {
                let signature = keys::contract_sign(keys, &kit::word(&escrow, &tx.id()), [1; 32]);
                vec![signature.to_vec(), keys.ml_dsa.verification_key.as_ref().to_vec()]
            };
            let args = [vec![place()], by.map_or_default(word)].concat();
            tx.calls = vec![tx::Called { code: code.clone(), args }];
            copy(&tx)
        };
        assert_eq!(refusal(&state, released(1, Some(buyer))), None, "the buyer releases to the seller");
        assert_eq!(refusal(&state, released(0, Some(buyer))), Some(Reject::Signature), "and takes nothing back");
        assert_eq!(refusal(&state, released(0, Some(&arbiter))), None, "the arbiter gives it back");
        assert_eq!(refusal(&state, released(1, Some(&arbiter))), None, "or lets it go");
        assert_eq!(refusal(&state, released(0, None)), Some(Reject::Signature), "no word, before its height");
        let release = released(1, Some(buyer));
        next(&mut state, vec![release]).unwrap();

        // A pass: 30 into the contract, and in the coin after it an object that says the height it is good until.
        let (state, id) = kit_funded();
        let code = kit::pass(&key(seller), 30_000, 1_000);
        let pass = keys::t_contract(&code);
        let bought = |price: u64, until: u64| {
            let mut tx = pay(
                &state,
                &[(id, 0)],
                vec![tx::TOutput { value: price, t_addr: pass }, pays(90_000 - price, 0)],
                10_000,
            );
            tx.carried = vec![(1, Asset::Object { issuer: pass, marks: 0, data: until.to_le_bytes().to_vec() })];
            sign(&mut tx, buyer);
            tx.calls = vec![tx::Called { code: code.clone(), args: vec![place()] }];
            copy(&tx)
        };
        let until = state.height() + 1_000;
        assert_eq!(refusal(&state, bought(30_000, until)), None);
        assert_eq!(refusal(&state, bought(29_000, until)), Some(Reject::Signature), "under the price");
        assert_eq!(
            refusal(&state, bought(30_000, until + 1)),
            Some(Reject::Signature),
            "good for longer than its term"
        );
        let mut uncalled = bought(30_000, until);
        uncalled.calls = vec![];
        assert_eq!(refusal(&state, uncalled), Some(Reject::Asset), "the contract is not called");
    }

    /// A call of one of the kit's contracts on `tx`, a payment of address 0's with `carried` on its outputs, as a node
    /// reads it off the wire. Its first `held` inputs are coins of the contract's and show no key. It brings the
    /// place 0 and, where `by`, that key's word, signed last.
    fn kit_call(mut tx: Tx, carried: Vec<(u16, Asset)>, held: usize, code: &[u8], by: Option<&keys::Spend>) -> Tx {
        tx.carried = carried;
        let keyless = |input: &mut tx::TInput| (input.key, input.other) = ([0; keys::T_KEY].into(), [0; keys::T_ADDR]);
        tx.t_inputs[..held].iter_mut().for_each(keyless);
        sign(&mut tx, t_keys(0));
        tx.t_inputs[..held].iter_mut().for_each(|input| input.signature = [0; keys::T_SIGNATURE].into());
        let word = |keys: &keys::Spend| {
            let word = contract::kit::word(&keys::t_contract(code), &tx.id());
            vec![keys::contract_sign(keys, &word, [1; 32]).to_vec(), keys.ml_dsa.verification_key.as_ref().to_vec()]
        };
        let args = [vec![0u64.to_le_bytes().to_vec()], by.map_or_default(word)].concat();
        tx.calls = vec![tx::Called { code: code.to_vec(), args }];
        copy(&tx)
    }

    fn kit_key(index: usize) -> Digest {
        contract::kit::key(t_keys(index).ml_dsa.verification_key.as_ref())
    }

    /// An output of `value` at the address of the contract whose code is `code`.
    fn at_code(value: u64, code: &[u8]) -> tx::TOutput {
        tx::TOutput { value, t_addr: keys::t_contract(code) }
    }

    /// An object of the contract whose code is `code`, saying `number`.
    fn saying(code: &[u8], number: u64) -> Asset {
        Asset::Object { issuer: keys::t_contract(code), marks: 0, data: number.to_le_bytes().to_vec() }
    }

    /// The kit's contracts that hold a coin: an offer bought, a held payment handed over or taken back, a thing lent
    /// handed back.
    #[test]
    fn the_kit_s_contracts_hand_their_coins_to_whom_they_say() {
        use contract::kit;
        if !(tx::ASSETS_FROM..).contains(&0) {
            return; // not on a network where nothing is carried yet
        }
        let (mut state, id) = kit_funded();
        let (first, second, due) = (keys::t_address(t_keys(0)), keys::t_address(t_keys(1)), state.height() + 1);
        let offer = kit::offer((&second, &kit_key(1)), 15_000);
        let held = kit::held(&second, &kit_key(0), due);
        let lent = kit::lent(&first, &second, due);
        let fund = pay(
            &state,
            &[(id, 0)],
            vec![at_code(20_000, &offer), at_code(20_000, &held), at_code(20_000, &lent), pays(30_000, 0)],
            10_000,
        );
        let funded = fund.id();
        next(&mut state, vec![fund]).unwrap();
        // The contract's coin, then the caller's own of 30, which pays the fee of 10.
        let spent = |n: u32, code: &[u8], to: (u64, usize), by| {
            let tx = pay(&state, &[(funded, n), (funded, 3)], vec![pays(to.0, to.1), pays(40_000 - to.0, 0)], 10_000);
            refusal(&state, kit_call(tx, vec![], 1, code, by))
        };
        assert_eq!(spent(0, &offer, (15_000, 1), None), None, "the seller is paid the price");
        assert_eq!(spent(0, &offer, (14_000, 1), None), Some(Reject::Signature), "under the price");
        assert_eq!(spent(0, &offer, (20_000, 0), None), Some(Reject::Signature), "paid to the buyer");
        assert_eq!(spent(1, &held, (20_000, 1), None), None, "handed over from its height");
        assert_eq!(spent(1, &held, (20_000, 0), None), Some(Reject::Signature), "handed to another");
        assert_eq!(spent(1, &held, (20_000, 0), Some(t_keys(0))), None, "taken back by its payer");
        assert_eq!(
            spent(1, &held, (20_000, 0), Some(t_keys(1))),
            Some(Reject::Signature),
            "taken by its receiver's word"
        );
        assert_eq!(spent(2, &lent, (20_000, 0), None), None, "back to its owner");
        assert_eq!(spent(2, &lent, (20_000, 1), None), Some(Reject::Signature), "to its borrower");
    }

    /// An offer in parts, 30 at least: its seller issues what it sells, a buyer takes 40 of 100 and then the 60 left.
    #[test]
    fn an_offer_in_parts_is_bought_until_none_is_left() {
        use contract::kit;
        if !(tx::ASSETS_FROM..).contains(&0) {
            return; // not on a network where nothing is carried yet
        }
        let (mut state, id) = kit_funded();
        let seller = keys::t_address(t_keys(1));
        let points = |n| Asset::Token(Token { issuer: seller, name: [1; 16], marks: 0, places: 0 }, n);
        let offer = kit::offer_in_parts((&seller, &kit_key(1)), 100, std::num::NonZeroU64::new(30).unwrap());
        let give = pay(&state, &[(id, 0)], vec![pays(40_000, 1), pays(50_000, 0)], 10_000);
        let given = give.id();
        next(&mut state, vec![give]).unwrap();
        let mut open = pay_as(1, &state, &[(given, 0)], vec![at_code(10_000, &offer), pays(20_000, 1)], 10_000);
        open.carried = vec![(0, points(100))];
        sign(&mut open, t_keys(1));
        let opened = open.id();
        next(&mut state, vec![open]).unwrap();

        // The buyer's coin, then the offer's of 10,000. Made: what is bought, the price, what is left if any, the change.
        let buys = |state: &State, (own, coins): ((Digest, u32), u64), lies, bought, price, left: Option<u64>| {
            let rest = left.map(|_| at_code(10_000, &offer));
            let change = coins - 10_000 - price - if left.is_some() { 10_000 } else { 0 };
            let outputs = [vec![pays(10_000, 0), pays(price, 1)], rest.into_iter().collect(), vec![pays(change, 0)]];
            let mut tx = pay(state, &[own, lies], outputs.into_iter().flatten().collect(), 10_000);
            tx.carried = [vec![(0, points(bought))], left.map(|n| (2, points(n))).into_iter().collect()].concat();
            (tx.t_inputs[1].key, tx.t_inputs[1].other) = ([0; keys::T_KEY].into(), [0; keys::T_ADDR]);
            sign(&mut tx, t_keys(0));
            tx.t_inputs[1].signature = [0; keys::T_SIGNATURE].into();
            tx.calls = vec![tx::Called { code: offer.clone(), args: vec![1u64.to_le_bytes().to_vec()] }];
            copy(&tx)
        };
        let first = |bought, price, left| buys(&state, ((given, 1), 50_000), (opened, 0), bought, price, Some(left));
        assert_eq!(refusal(&state, first(40, 3_999, 60)), Some(Reject::Signature), "under the price");
        assert_eq!(refusal(&state, first(41, 4_000, 59)), Some(Reject::Signature), "more than paid for");
        assert_eq!(refusal(&state, first(29, 2_900, 71)), Some(Reject::Signature), "less than its least amount");
        assert_eq!(refusal(&state, first(40, 4_100, 59)), Some(Reject::Asset), "one of the token gone");
        let bought = first(40, 4_000, 60);
        let at = bought.id();
        next(&mut state, vec![bought]).unwrap();
        let rest = |price| refusal(&state, buys(&state, ((at, 3), 26_000), (at, 2), 60, price, None));
        assert_eq!((rest(5_999), rest(6_000)), (Some(Reject::Signature), None), "all that is left");
    }

    /// The kit's contracts that issue: a payout under its cap, a token up to its most from a count born once, a
    /// receipt for a payment, and a recipe at its rate.
    #[test]
    fn the_kit_s_contracts_issue_what_they_say_and_no_more() {
        use contract::kit;
        if !(tx::ASSETS_FROM..).contains(&0) {
            return; // not on a network where nothing is carried yet
        }
        let (mut state, id) = kit_funded();
        let token = |code: &[u8], name: u8, amount: u64| {
            Asset::Token(Token { issuer: keys::t_contract(code), name: [name; 16], marks: 0, places: 0 }, amount)
        };
        let whole = |state: &State, from: Digest, value: u64| pay(state, &[(from, 0)], vec![pays(value, 0)], 10_000);

        let payout = kit::payout(&kit_key(1), &[1; 16], (0, 0), 500);
        let paid = |amount: u64, by| {
            refusal(&state, kit_call(whole(&state, id, 90_000), vec![(0, token(&payout, 1, amount))], 0, &payout, by))
        };
        assert_eq!((paid(500, Some(t_keys(1))), paid(501, Some(t_keys(1)))), (None, Some(Reject::Signature)));
        assert_eq!(paid(500, Some(t_keys(0))), Some(Reject::Signature), "another key's word");

        let receipt = kit::receipt(&kit_key(1));
        let got = |says: u64| {
            let tx = pay(&state, &[(id, 0)], vec![at_code(40_000, &receipt), pays(50_000, 0)], 10_000);
            refusal(&state, kit_call(tx, vec![(1, saying(&receipt, says))], 0, &receipt, None))
        };
        assert_eq!((got(40_000), got(40_001)), (None, Some(Reject::Signature)), "a receipt says what was paid");

        // A recipe: its maker issues 9 of the one, and 9 turn into 3 of the other and no more.
        let plain = |name: u8| std::array::from_fn::<u8, 18, _>(|i| if i < 16 { name } else { 0 });
        let (used, made) = (plain(1), plain(2));
        let recipe = kit::recipe(&kit_key(1), &used, &made, std::num::NonZeroU64::new(3).unwrap(), 1);
        let issue =
            kit_call(whole(&state, id, 90_000), vec![(0, named(&recipe, used, 9))], 0, &recipe, Some(t_keys(1)));
        let issued = issue.id();
        let mut turning = state.clone();
        next(&mut turning, vec![issue]).unwrap();
        let turned = |amount: u64| {
            let carried = vec![(0, named(&recipe, made, amount))];
            refusal(&turning, kit_call(whole(&turning, issued, 80_000), carried, 0, &recipe, None))
        };
        assert_eq!((turned(3), turned(4)), (None, Some(Reject::Signature)), "9 of the one for 3 of the other");

        // A token with a most: its count is born of the one coin named, and every issue raises it by what is made.
        let most = kit::token(&kit_key(1), &[1; 16], (0, 0), 1_000, (&id, 0));
        let born = pay(&state, &[(id, 0)], vec![at_code(20_000, &most), pays(70_000, 0)], 10_000);
        let born = kit_call(born, vec![(0, saying(&most, 0))], 0, &most, None);
        let count = born.id();
        next(&mut state, vec![born]).unwrap();
        let adds = |counted: u64, amount: u64| {
            let tx = pay(&state, &[(count, 0), (count, 1)], vec![at_code(20_000, &most), pays(60_000, 0)], 10_000);
            let carried = vec![(0, saying(&most, counted)), (1, token(&most, 1, amount))];
            refusal(&state, kit_call(tx, carried, 1, &most, Some(t_keys(1))))
        };
        assert_eq!((adds(400, 400), adds(1_000, 1_000)), (None, None));
        assert_eq!(adds(400, 401), Some(Reject::Signature), "more made than counted");
        assert_eq!(adds(1_001, 1_001), Some(Reject::Signature), "past the most");
    }

    /// A token of the contract whose code is `code`, by its 16 bytes of name, its byte of marks and its places.
    fn named(code: &[u8], token: [u8; 18], amount: u64) -> Asset {
        let (name, [marks, places]) =
            token.split_first_chunk().map_or(([0; 16], [0; 2]), |(name, rest)| (*name, [rest[0], rest[1]]));
        Asset::Token(Token { issuer: keys::t_contract(code), name, marks, places }, amount)
    }

    /// The kit's contracts that wait for a height: a payment that recurs, taken once it is due, and a draw, settled
    /// by a block not mined when it was made.
    #[test]
    fn the_kit_s_contracts_wait_for_their_heights() {
        use contract::kit;
        if !(tx::ASSETS_FROM..).contains(&0) {
            return; // not on a network where nothing is carried yet
        }
        let (mut state, id) = kit_funded();
        let recurring = kit::recurring(&kit_key(0), &kit_key(1), 10_000, 30);
        let due = state.height();
        let open = pay(&state, &[(id, 0)], vec![at_code(50_000, &recurring), pays(40_000, 0)], 10_000);
        let open = kit_call(open, vec![(0, saying(&recurring, due))], 0, &recurring, Some(t_keys(0)));
        let opened = open.id();
        let mut paying = state.clone();
        next(&mut paying, vec![open]).unwrap();
        let takes = |left: u64, then: u64, by| {
            let outputs = vec![at_code(left, &recurring), pays(10_000, 1), pays(70_000 - left, 0)];
            let tx = pay(&paying, &[(opened, 0), (opened, 1)], outputs, 10_000);
            refusal(&paying, kit_call(tx, vec![(0, saying(&recurring, then))], 1, &recurring, by))
        };
        assert_eq!(takes(40_000, due + 30, Some(t_keys(1))), None, "the amount, and the rest due a period on");
        assert_eq!(takes(39_000, due + 30, Some(t_keys(1))), Some(Reject::Signature), "more than the amount");
        assert_eq!(takes(40_000, due + 29, Some(t_keys(1))), Some(Reject::Signature), "due again too soon");
        assert_eq!(takes(40_000, due + 30, None), Some(Reject::Signature), "no word");

        let draw = kit::draw(&kit_key(1), std::num::NonZeroU8::new(2).unwrap(), 2);
        let holder = keys::t_address(t_keys(0));
        let data = [&state.height().to_le_bytes()[..], &holder, &111u64.to_le_bytes(), &222u64.to_le_bytes()].concat();
        let waiting = Asset::Object { issuer: keys::t_contract(&draw), marks: 0, data };
        let make = pay(&state, &[(id, 0)], vec![at_code(50_000, &draw), pays(40_000, 0)], 10_000);
        let make = kit_call(make, vec![(0, waiting)], 0, &draw, Some(t_keys(1)));
        let waits = make.id();
        next(&mut state, vec![make]).unwrap();
        let settled = |state: &State, number: u64| {
            let tx = pay(state, &[(waits, 0), (waits, 1)], vec![pays(50_000, 0), pays(30_000, 0)], 10_000);
            refusal(state, kit_call(tx, vec![(0, saying(&draw, number))], 1, &draw, None))
        };
        let astray = pay(&state, &[(waits, 0), (waits, 1)], vec![pays(50_000, 1), pays(30_000, 0)], 10_000);
        let astray = kit_call(astray, vec![(0, saying(&draw, 111))], 1, &draw, None);
        assert_eq!(refusal(&state, astray), Some(Reject::Signature), "paid to another than its holder, at any height");
        let beside = pay(&state, &[(waits, 0), (waits, 1)], vec![pays(50_000, 0), pays(30_000, 0)], 10_000);
        let beside = kit_call(beside, vec![(1, saying(&draw, 111))], 1, &draw, None);
        assert_eq!(refusal(&state, beside), Some(Reject::Signature), "the number drawn on another coin, at any height");
        assert_eq!(settled(&state, 111), Some(Reject::Code), "its block is not yet mined");
        grow(&mut state, 8);
        let drawn = [111, 222].map(|number| settled(&state, number).is_none());
        assert!(drawn[0] != drawn[1], "one of the two numbers, and not the other: {drawn:?}");
    }

    /// The kit's auction in transactions: opened with the thing, raised by a bid that pays the one outbid back, and
    /// closed from its end, the thing to the last bidder and the bid to the seller.
    #[test]
    fn the_kit_s_auction_opens_is_raised_and_closes() {
        use contract::kit;
        if !(tx::ASSETS_FROM..).contains(&0) {
            return; // not on a network where nothing is carried yet
        }
        let (mut state, id) = kit_funded();
        let (seller, end) = (keys::t_address(t_keys(0)), state.height() + 5);
        // The thing: 500 of a token, issued by a payout's contract on its payer's word.
        let payout = kit::payout(&kit_key(1), &[1; 16], (0, 0), 500);
        let thing = Asset::Token(Token { issuer: keys::t_contract(&payout), name: [1; 16], marks: 0, places: 0 }, 500);
        let issue = pay(&state, &[(id, 0)], vec![pays(30_000, 0), pays(69_000, 0)], 1_000);
        let issue = kit_call(issue, vec![(0, thing.clone())], 0, &payout, Some(t_keys(1)));
        let issued = issue.id();
        next(&mut state, vec![issue]).unwrap();

        let auction = kit::auction(&seller, &thing, (&issued, 0), end, std::num::NonZeroU64::new(5_000).unwrap());
        let bid_of = |who: usize| {
            let data = keys::t_address(t_keys(who)).to_vec();
            Asset::Object { issuer: keys::t_contract(&auction), marks: 0, data }
        };
        let opened = |state: &State, carried: Vec<(u16, Asset)>| {
            let tx = pay(state, &[(issued, 0)], vec![at_code(15_000, &auction), at_code(14_000, &auction)], 1_000);
            kit_call(tx, carried, 0, &auction, None)
        };
        let swapped = opened(&state, vec![(0, thing.clone()), (1, bid_of(0))]);
        assert_eq!(refusal(&state, swapped), Some(Reject::Signature), "the thing where the first bid stands");
        let open = opened(&state, vec![(0, bid_of(0)), (1, thing.clone())]);
        let stood = open.id();
        next(&mut state, vec![open]).unwrap();

        // The standing bid of 15,000 first, by no signature; then the bidder's own coin. A no here has read the height.
        let raised = |state: &State, back: u64, bid: u64| {
            let outputs = vec![pays(back, 0), at_code(bid, &auction), pays(83_000 - back - bid, 0)];
            let tx = pay(state, &[(stood, 0), (issued, 1)], outputs, 1_000);
            kit_call(tx, vec![(1, bid_of(1))], 1, &auction, None)
        };
        assert_eq!(refusal(&state, raised(&state, 15_000, 19_999)), Some(Reject::Signature), "less than a step more");
        assert_eq!(refusal(&state, raised(&state, 14_999, 20_000)), Some(Reject::Signature), "the one outbid short");
        let raise = raised(&state, 15_000, 20_000);
        let bid = raise.id();
        next(&mut state, vec![raise]).unwrap();

        let again = |state: &State| {
            let outputs = vec![pays(20_000, 1), at_code(25_000, &auction), pays(22_000, 0)];
            let tx = pay(state, &[(bid, 1), (bid, 2)], outputs, 1_000);
            kit_call(tx, vec![(1, bid_of(0))], 1, &auction, None)
        };
        // The thing and then the standing bid, by no signature; then the caller's own coin for the fee.
        let closed = |state: &State, winner: usize, paid: u64| {
            let outputs = vec![pays(14_000, winner), pays(paid, 0), pays(67_000 - paid, 0)];
            let tx = pay(state, &[(stood, 1), (bid, 1), (bid, 2)], outputs, 1_000);
            kit_call(tx, vec![(0, thing.clone())], 2, &auction, None)
        };
        assert_eq!(refusal(&state, again(&state)), None, "raised again below its end");
        assert_eq!(refusal(&state, closed(&state, 1, 20_000)), Some(Reject::Signature), "closed before its end");
        grow(&mut state, 2);
        assert_eq!(refusal(&state, again(&state)), Some(Reject::Code), "raised at its end");
        assert_eq!(refusal(&state, closed(&state, 0, 20_000)), Some(Reject::Signature), "the thing to the one outbid");
        assert_eq!(refusal(&state, closed(&state, 1, 19_999)), Some(Reject::Signature), "the seller short");
        let close = closed(&state, 1, 20_000);
        next(&mut state, vec![close]).unwrap();
    }

    /// An auction by sealed bids in transactions: two bids opened in one block, the better put up, the thing to it, and
    /// the other's deposit whole.
    #[cfg_attr(feature = "relay-blocks", ignore = "longer than the mined chain: the openings take 100 blocks")]
    #[test]
    fn the_kit_s_sealed_auction_opens_every_bid_in_one_block() {
        use contract::kit;
        if !(tx::ASSETS_FROM..).contains(&0) {
            return; // not on a network where nothing is carried yet
        }
        let (mut state, id) = kit_funded();
        let (seller, close) = (keys::t_address(t_keys(0)), state.height() + 4);
        let (one, other) = (keys::t_address(t_keys(1)), [7; keys::T_ADDR]);
        let payout = kit::payout(&kit_key(1), &[1; 16], (0, 0), 500);
        let thing = Asset::Token(Token { issuer: keys::t_contract(&payout), name: [1; 16], marks: 0, places: 0 }, 500);
        let issue = pay(&state, &[(id, 0)], vec![pays(12_000, 0), pays(87_000, 0)], 1_000);
        let issue = kit_call(issue, vec![(0, thing.clone())], 0, &payout, Some(t_keys(1)));
        let issued = issue.id();
        next(&mut state, vec![issue]).unwrap();

        let terms = kit::Sealed { close, reveal: 100, settle: 35, deposit: 15_000, tick: 1_000, kept: 4_000 };
        let code = kit::sealed(&seller, &thing, (&issued, 1), terms).unwrap();
        let (opens, end) = (close + contract::BURIED, close + contract::BURIED + 135);
        let says = |data: Vec<u8>| Asset::Object { issuer: keys::t_contract(&code), marks: 0, data };
        let of = |amount: u64, who: TAddr| [&amount.to_le_bytes()[..], &who].concat();
        let standing = |amount, who| says([of(amount, who), vec![0]].concat());
        let sealed = |amount: u64, who: TAddr| {
            let bid = [&keys::t_contract(&code)[..], &amount.to_le_bytes(), &[9; 32], &who].concat();
            says([&hash::hash(hash::Tag::Contract, &[&bid])[..], &who].concat())
        };
        // The thing's coin pays its deposit and the fee; the coin named starts the auction, once.
        let outputs = vec![at_code(11_000, &code), at_code(11_000, &code), pays(38_000, 0), pays(38_000, 0)];
        let start = pay(&state, &[(issued, 1), (issued, 0)], outputs, 1_000);
        let start = kit_call(start, vec![(0, standing(10_000, seller)), (1, thing.clone())], 0, &code, None);
        let started = start.id();
        next(&mut state, vec![start]).unwrap();

        let bid = |state: &State, from: u32, amount, who| {
            let tx = pay(state, &[(started, from)], vec![at_code(15_000, &code), pays(22_000, 0)], 1_000);
            kit_call(tx, vec![(0, sealed(amount, who))], 0, &code, None)
        };
        let (low, high) = (bid(&state, 2, 12_000, one), bid(&state, 3, 13_000, other));
        let (lower, higher) = (low.id(), high.id());
        next(&mut state, vec![low, high]).unwrap();

        // Each opening spends its own bid and the opener's coin for the fee.
        let opened = |state: &State, of_bid: Digest, amount: u64, who| {
            let tx = pay(state, &[(of_bid, 0), (of_bid, 1)], vec![at_code(15_000, &code), pays(21_000, 0)], 1_000);
            let mut tx = kit_call(tx, vec![(0, says(of(amount, who)))], 1, &code, None);
            tx.calls[0].args.extend([amount.to_le_bytes().to_vec(), vec![9; 32]]);
            copy(&tx)
        };
        assert_eq!(refusal(&state, opened(&state, lower, 12_000, one)), Some(Reject::Signature), "before the openings");
        let left = opens - state.height();
        grow(&mut state, left);
        assert_eq!(refusal(&state, opened(&state, lower, 14_000, one)), Some(Reject::Signature), "another amount");
        let (low, high) = (opened(&state, lower, 12_000, one), opened(&state, higher, 13_000, other));
        let (lower, higher) = (low.id(), high.id());
        next(&mut state, vec![low, high]).expect("both in one block");

        let put_up = |state: &State, back: u64| {
            let outputs = vec![at_code(15_000, &code), pays(back, 0), pays(31_000 - back, 0)];
            let tx = pay(state, &[(higher, 0), (started, 0), (higher, 1)], outputs, 1_000);
            kit_call(tx, vec![(0, standing(13_000, other))], 2, &code, None)
        };
        assert_eq!(refusal(&state, put_up(&state, 10_999)), Some(Reject::Signature), "the one beaten short");
        let up = put_up(&state, 11_000);
        let stood = up.id();
        next(&mut state, vec![up]).unwrap();

        // The two held 26,000: the bid to the seller, the rest and the thing to the bidder.
        let ended = |state: &State, paid: u64| {
            let outputs = vec![tx::TOutput { value: 26_000 - paid, t_addr: other }, pays(paid, 0), pays(19_000, 0)];
            let tx = pay(state, &[(stood, 0), (started, 1), (stood, 2)], outputs, 1_000);
            kit_call(tx, vec![(0, thing.clone())], 2, &code, None)
        };
        let returned = |state: &State, back: u64| {
            let tx = pay(state, &[(lower, 0), (lower, 1)], vec![pays(back, 1), pays(35_000 - back, 0)], 1_000);
            kit_call(tx, vec![], 1, &code, None)
        };
        assert_eq!(refusal(&state, ended(&state, 13_000)), Some(Reject::Signature), "before the end");
        let left = end - state.height();
        grow(&mut state, left);
        assert_eq!(refusal(&state, ended(&state, 12_999)), Some(Reject::Signature), "the seller short");
        assert_eq!(refusal(&state, returned(&state, 14_999)), Some(Reject::Signature), "a loser short");
        let done = vec![ended(&state, 13_000), returned(&state, 15_000)];
        next(&mut state, done).unwrap();
    }

    /// Code that names one coin says yes to the transaction that spends it, and to no other.
    #[test]
    fn code_reads_which_coin_a_transaction_spends() {
        use contract::op;
        if !(tx::ASSETS_FROM..).contains(&0) {
            return; // not on a network where nothing is carried yet
        }
        let (mut state, id) = funded();
        let first = block(&state, vec![pay(&state, &[(id, 0)], vec![pays(40, 0), pays(50, 0)], 10)]);
        let named = first.txs[0].id();
        state.apply(&first, &WORK, first.header.time, |_| true, &Machine::here()).unwrap();
        let asks_for = |place: u32| {
            let coin = [&[op::BYTES, 68, 0][..], &named, &place.to_le_bytes()].concat();
            [&[contract::KIND, op::NUMBER][..], &1u64.to_le_bytes(), &[op::FROM], &coin, &[op::SAME, op::MUST]].concat()
        };
        let waits = |place| tx::TOutput { value: 15, t_addr: keys::t_contract(&asks_for(place)) };
        let second = block(&state, vec![pay(&state, &[(named, 0)], vec![waits(1), waits(2)], 10)]);
        let made = second.txs[0].id();
        state.apply(&second, &WORK, second.header.time, |_| true, &Machine::here()).unwrap();
        let takes = |n: u32| {
            let mut tx = pay(&state, &[(made, n), (named, 1)], vec![pays(55, 0)], 10);
            (tx.t_inputs[0].key, tx.t_inputs[0].other) = ([0; keys::T_KEY].into(), [0; keys::T_ADDR]);
            sign(&mut tx, t_keys(0));
            tx.t_inputs[0].signature = [0; keys::T_SIGNATURE].into();
            tx.calls = vec![tx::Called { code: asks_for(n + 1), args: vec![] }];
            tx
        };
        assert_eq!(refusal(&state, takes(0)), None, "the coin the code names is spent");
        assert_eq!(refusal(&state, takes(1)), Some(Reject::Signature), "the code names another");
    }

    /// Code reads the chance of a block once it is buried and while it is kept, in a block or waiting for one.
    #[test]
    fn code_reads_a_block_that_is_buried_and_kept() {
        use contract::op;
        if !(tx::ASSETS_FROM..).contains(&0) {
            return; // not on a network where nothing is carried yet
        }
        let (mut state, id) = funded();
        let arg = |n: u64| [&[op::NUMBER][..], &n.to_le_bytes(), &[op::ARG]].concat();
        let reads = [&arg(0)[..], &[op::AS_NUMBER, op::BLOCK], &arg(1), &[op::SAME, op::MUST]].concat();
        let code = [&[contract::KIND][..], &reads].concat();
        let waits = tx::TOutput { value: 40, t_addr: keys::t_contract(&code) };
        let b = block(&state, vec![pay(&state, &[(id, 0)], vec![waits, pays(50, 0)], 10)]);
        let (made, at, named) = (b.txs[0].id(), state.height(), contract::chance(&b.header.id()));
        apply(&mut state, &b).unwrap();
        let takes = |state: &State, height: u64, block: Digest| {
            let mut tx = pay(state, &[(made, 0), (made, 1)], vec![pays(80, 0)], 10);
            (tx.t_inputs[0].key, tx.t_inputs[0].other) = ([0; keys::T_KEY].into(), [0; keys::T_ADDR]);
            sign(&mut tx, t_keys(0));
            tx.t_inputs[0].signature = [0; keys::T_SIGNATURE].into();
            tx.calls =
                vec![tx::Called { code: code.clone(), args: vec![height.to_le_bytes().to_vec(), block.to_vec()] }];
            tx
        };
        grow(&mut state, contract::BURIED - 2);
        assert_eq!(refusal(&state, takes(&state, at, named)), Some(Reject::Code), "not yet buried");
        grow(&mut state, 1);
        assert_eq!(refusal(&state, takes(&state, at, named)), None);
        assert_eq!(refusal(&state, takes(&state, at, b.header.id())), Some(Reject::Code), "its ID is not its chance");
        assert_eq!(refusal(&state, takes(&state, at + 1, named)), Some(Reject::Code), "another height");
        assert_eq!(refusal(&state, takes(&state, state.height(), named)), Some(Reject::Code), "not mined");
        let saved = State::decode(&state.encode()).unwrap();
        assert!(saved == state && refusal(&saved, takes(&saved, at, named)).is_none());

        // A block once shown is shown for good, and a block taken back off the tip is shown no more.
        let waiting = takes(&state, at, named);
        // In a build where relays make the blocks from an early height, as far as they are mined.
        let left = (money::RELAYS_FROM - 2 - state.height()).min(300);
        grow(&mut state, left);
        assert!(state.still_admits(&waiting).is_ok());
        let before = state.clone();
        let b = block(&state, vec![]);
        let undo = state.apply(&b, &WORK, b.header.time, |_| true, &Machine::here()).unwrap();
        state.undo(Undo::decode(&undo.encode()).unwrap());
        assert!(state == before && state.still_admits(&waiting).is_ok());
    }

    /// Code reads the height of the block its transaction is in: the next block's, for one that waits.
    #[test]
    fn code_reads_the_height_of_its_block() {
        use contract::op;
        if !(tx::ASSETS_FROM..).contains(&0) {
            return; // not on a network where nothing is carried yet
        }
        let (mut state, id) = funded();
        let at = |height: u64| {
            [&[contract::KIND, op::HEIGHT, op::NUMBER][..], &height.to_le_bytes(), &[op::SAME, op::MUST]].concat()
        };
        let due = state.height() + 1;
        let waits = |height| tx::TOutput { value: 20, t_addr: keys::t_contract(&at(height)) };
        let paid = pay(&state, &[(id, 0)], vec![waits(due), waits(due + 1), pays(50, 0)], 10);
        next(&mut state, vec![paid]).unwrap();
        let made = state.unspent.keys().find(|at| state.unspent[*at].1 == waits(due).t_addr).unwrap().0;
        let takes = |n: u32| {
            let mut tx = pay(&state, &[(made, n), (made, 2)], vec![pays(60, 0)], 10);
            (tx.t_inputs[0].key, tx.t_inputs[0].other) = ([0; keys::T_KEY].into(), [0; keys::T_ADDR]);
            sign(&mut tx, t_keys(0));
            tx.t_inputs[0].signature = [0; keys::T_SIGNATURE].into();
            tx.calls = vec![tx::Called { code: at(due + u64::from(n)), args: vec![] }];
            tx
        };
        let (now, later) = (takes(0), takes(1));
        assert_eq!(refusal(&state, takes(0)), None);
        assert_eq!(refusal(&state, takes(1)), Some(Reject::Code), "a block too soon");
        assert!(state.still_admits(&now).is_ok() && state.still_admits(&later) == Err(Reject::Code));
        // The same no from code that reads nothing of the tip is a bad signature, whoever hands it over.
        let mut never = takes(0);
        never.calls[0].code = vec![contract::KIND, op::NUMBER, 0, 0, 0, 0, 0, 0, 0, 0, op::MUST];
        assert_eq!(refusal(&state, never), Some(Reject::Signature));
        grow(&mut state, 1);
        assert!(state.still_admits(&now).is_err() && state.still_admits(&later).is_ok(), "a block on");
    }

    #[test]
    fn transparent_spends_need_an_unspent_output_and_its_owner() {
        let (mut state, id) = funded();
        let refused = |state: &State, tx: Tx| next(&mut state.clone(), vec![tx]).unwrap_err();
        assert_eq!(refused(&state, pay(&state, &[(id, 1)], vec![pays(90, 1)], 10)), Reject::Unspent);
        assert_eq!(refused(&state, pay(&state, &[(id, 0)], vec![pays(91, 1)], 10)), Reject::Balance, "coins made");
        assert_eq!(refused(&state, pay(&state, &[(id, 0)], vec![pays(89, 1)], 10)), Reject::Balance, "coins lost");

        let mut unsigned = pay(&state, &[(id, 0)], vec![pays(90, 1)], 10);
        unsigned.t_outputs[0].value = 80;
        unsigned.fee = 20;
        assert_eq!(refused(&state, unsigned), Reject::Signature, "changed after signing");
        let mut thief = pay(&state, &[(id, 0)], vec![pays(90, 1)], 10);
        let keys = t_keys(1);
        (thief.t_inputs[0].key, thief.t_inputs[0].other) =
            ((*keys.ml_dsa.verification_key.as_ref()).into(), keys::t_other(keys));
        sign(&mut thief, keys);
        assert_eq!(refused(&state, thief), Reject::Signature, "another address's key");

        let (a, b) = (pay(&state, &[(id, 0)], vec![pays(90, 1)], 10), pay(&state, &[(id, 0)], vec![pays(95, 1)], 5));
        assert_eq!(next(&mut state.clone(), vec![a, b]), Err(Reject::Unspent), "twice in one block");
        let first = pay(&state, &[(id, 0)], vec![pays(90, 0)], 10);
        let chained = pay(&state, &[(first.id(), 0)], vec![pays(80, 1)], 10);
        assert_eq!(next(&mut state.clone(), vec![first, chained]), Err(Reject::Unspent), "made in this block");

        // A wallet reads the block without its keys and signatures, and it is still its header's; a copy whose
        // signature was changed on the way is not, and is refused for it before any signature is checked.
        let more = unshield(&state, 3, vec![pays(10_000, 0)], 5);
        let from = more.id();
        next(&mut state, vec![more]).unwrap();
        let b = block(&state, vec![pay(&state, &[(from, 0)], vec![pays(9_990, 1)], 10)]);
        let read = Block::decode_unsigned(&b.unsigned()).unwrap();
        assert!(read.rooted() && read.header.id() == b.header.id() && b.unsigned().len() + 7_000 < b.light().len());
        assert!(Block::decode(&b.unsigned()).is_none(), "and no node takes it for a block to apply");
        let mut changed = Block::decode(&b.encode()).unwrap();
        changed.txs[0].t_inputs[0].signature[9] ^= 1;
        assert_eq!(
            state.clone().apply(&changed, &WORK, changed.header.time, |_| true, &Machine::here()).err(),
            Some(Reject::Txs)
        );

        let honest = pay(&state, &[(id, 0)], vec![pays(90, 1)], 10);
        next(&mut state, vec![honest]).unwrap();
        assert_eq!(refused(&state, pay(&state, &[(id, 0)], vec![pays(90, 1)], 10)), Reject::Unspent, "spent");
    }

    /// A node lets a payment refused for what costs little be tried again, and blames no one: so nothing that costs may
    /// have been checked for it but a relay's word, the last of what costs little.
    #[test]
    fn a_payment_refused_for_what_costs_little_has_no_signature_code_or_proof_checked() {
        let (state, id) = funded();
        let why = |tx: &Tx| state.admits(tx, |_| panic!("its proof is checked")).unwrap_err();
        let forged = |from: &[(Digest, u32)], paid: u64| {
            let mut tx = pay(&state, from, vec![pays(paid, 1)], 10);
            tx.t_inputs.iter_mut().for_each(|input| input.signature = [0; keys::T_SIGNATURE].into());
            tx
        };
        assert_eq!(why(&forged(&[(id, 0)], 90)), Reject::Signature, "nothing else is wrong");
        assert_eq!(why(&forged(&[(id, 0), (id, 1)], 90)), Reject::Unspent);
        assert_eq!(why(&forged(&[(id, 0)], 91)), Reject::Balance);

        // Its public coin goes into notes, under a root the chain never had.
        let mut shield = Tx { t_inputs: forged(&[(id, 0)], 90).t_inputs, ..spend(&state, [[8; 64], [9; 64]], 1) };
        assert_eq!(why(&shield), Reject::Signature);
        shield.anchor = [7; 64];
        assert_eq!(why(&shield), Reject::Anchor);
        shield.t_inputs.clear();
        assert_eq!(why(&shield), Reject::Anchor);

        let mut bond = posts(unshield(&state, 3, vec![], 1), [7; 32], money::BOND - 1);
        bond.fee += 1; // no longer what its owner and its relay signed
        assert_eq!(why(&bond), Reject::Relay);
        bond.anchor = [7; 64];
        assert_eq!(why(&bond), Reject::Anchor, "before the relay's word");

        if (tx::ASSETS_FROM..).contains(&state.height()) {
            // A coin at the address of code that says no to anything.
            let no = vec![contract::KIND, contract::op::MUST];
            let mut state = state.clone();
            state.unspent.insert((id, 1), (100, keys::t_contract(&no)));
            let mut taken = forged(&[(id, 1)], 91);
            (taken.t_inputs[0].key, taken.t_inputs[0].other) = ([0; keys::T_KEY].into(), [0; keys::T_ADDR]);
            taken.calls = vec![tx::Called { code: no, args: vec![] }];
            assert_eq!(state.admits(&taken, |_| true), Err(Reject::Balance));
            taken.t_outputs[0].value = 90;
            assert_eq!(state.admits(&taken, |_| true), Err(Reject::Signature), "the code's no");
        }
    }

    #[test]
    fn a_block_holds_three_fifths_in_transparent_bytes() {
        let mut state = State::default();
        grow(&mut state, PAID);
        let before = state.clone();
        let outputs = |nullifier| unshield(&before, nullifier, (0..60_000).map(|_| pays(0, 0)).collect(), 0);
        assert!(4 * outputs(1).transparent() > tx::TRANSPARENT && 3 * outputs(1).transparent() <= tx::TRANSPARENT);
        let four = vec![outputs(1), outputs(3), outputs(5), outputs(7)];
        assert_eq!(next(&mut state, four), Err(Reject::Transparent));
        next(&mut state, vec![outputs(1), outputs(3), outputs(5)]).unwrap();
    }

    /// Every kind of change a block makes, undone newest first, leaves the state exactly as it was.
    #[test]
    fn undoing_blocks_restores_the_state() {
        let (mut state, id) = funded();
        grow(&mut state, money::MATURITY + chain::MEDIAN_OF as u64);
        let mut steps = vec![];
        let txs = [
            vec![pay(&state, &[(id, 0)], vec![pays(60, 1), pays(30, 0)], 10), spend(&state, [[5; 64], [6; 64]], 2)],
            vec![unshield(&state, 7, vec![pays(9, 1)], 1)],
            vec![],
        ];
        for txs in txs {
            let b = block(&state, txs);
            let before = state.clone();
            steps.push((before, state.apply(&b, &WORK, b.header.time, |_| true, &Machine::here()).unwrap()));
        }
        for (before, undo) in steps.into_iter().rev() {
            state.undo(undo);
            assert!(state == before);
        }
    }

    /// What a node reckons for the state's hash, each step on one core.
    #[test]
    #[ignore = "a timing, and 8 GB: run alone, with --nocapture"]
    fn how_long_the_states_hash_takes() {
        let timed = |what: &str, times: u32, step: &mut dyn FnMut()| {
            let start = std::time::Instant::now();
            (0..times).for_each(|_| step());
            println!("{what}: {:.3} ms", start.elapsed().as_secs_f64() * 1e3 / f64::from(times));
        };
        let (mut state, _) = funded();
        let posting = posts(unshield(&state, 5, vec![pays(9, 1)], 1), [7; 32], state.bond());
        next(&mut state, vec![posting]).unwrap();
        let named = |i: u64| hash(Tag::Entry, &[&i.to_le_bytes()]);
        let held = state.relays.bonds.iter().map(|(_, held)| held.clone()).next().unwrap();
        for relays in [200, 6_000] {
            let mut state = state.clone();
            let one = |i| {
                let mut one = held.clone();
                one.name = *named(i).first_chunk().unwrap();
                (named(i), Some(one))
            };
            state.relays.bonds.undo((0..relays).map(one).collect());
            let (chains, counts) = (state.relays.bonds.chains(), state.relays.bonds.counts());
            for stretch in 1..4 {
                state.relays.checks.turn(stretch * money::STRETCH, &[1; 64], &chains);
                state.relays.checks.hold(1, &counts);
            }
            state.gather();
            println!("{relays} relays: {} bytes a wallet's, {} a node's", state.wallet().len(), state.node().len());
            timed("  the hash of the state, once a block", 50, &mut || _ = std::hint::black_box(state.root()));
        }
        for coins in [1_000_000, 10_000_000] {
            let mut state = state.clone();
            state.unspent.extend((0..coins).map(|i| ((named(i), 0), (i, [3; keys::T_ADDR]))));
            println!("{coins} coins in the open");
            timed("  both sets made anew, at a node's start", 1, &mut || state.gather());
            // As many as a block of payments in the open changes, and about twenty times as many.
            for changed in [320, 6_000] {
                let mut at = 0;
                timed(&format!("  {changed} changed by a block"), 10, &mut || {
                    let these = (at..at + changed).map(|i| (named(coins + i), Some([5; 64])));
                    state.entries.change(these.collect::<Vec<_>>());
                    at += changed;
                });
            }
        }
    }

    #[test]
    fn a_header_names_all_of_the_state_its_block_is_built_on() {
        use calls::wire::Wire;
        // A change, and which of the four parts it shows in: a wallet's, a node's, the nullifiers, the entries.
        type Case<'a> = ([u8; 4], &'a dyn Fn(&mut State));
        let (mut state, _) = funded();
        let posting = posts(unshield(&state, 5, vec![pays(9, 1)], 1), [7; 32], state.bond());
        next(&mut state, vec![posting]).unwrap();
        let points = Token { issuer: [1; 48], name: [2; 16], marks: 0, places: 0 };
        let full = |coins: u64, value: u8| {
            let has =
                calls::Contract { program: [3; 64], long: 1, coins, size: 9, kept: [(vec![1], vec![value])].into() };
            let mut b = Vec::new();
            (1u64, (([4; 48], has), 0u64)).put(&mut b);
            Fulls::get(&mut &b[..]).unwrap()
        };
        state.supply.insert(points, 5);
        state.inside.insert((0, [5; 64]), (6, Asset::Token(points, 1)));
        state.wronged.insert(([6; 32], 7));
        state.full = full(8, 1);
        state.gather();
        let ret = |value| Return { entry: [1; 64], index: 0, pool: 0, value, cm: [2; 64], cm2: [3; 64] };
        state.relays.returned = vec![ret(1)];
        let changed = |change: &dyn Fn(&mut State)| {
            let mut other = state.clone();
            change(&mut other);
            other.gather();
            let parts = [other.wallet(), other.node(), other.spent.root().to_vec(), other.entries.root().to_vec()];
            (other.root(), parts)
        };
        let coin = *state.unspent.keys().next().unwrap();
        let bond = |s: &mut State, change: fn(&mut Held)| {
            let (at, mut held) = s.relays.bonds.iter().map(|(at, held)| (*at, held.clone())).next().unwrap();
            change(&mut held);
            s.relays.bonds.undo(vec![(at, Some(held))]);
        };
        let cases: [Case; 31] = [
            ([1, 0, 0, 0], &|s| s.trees[0] = Tree::default()),
            ([1, 0, 0, 0], &|s| s.trees.push(Tree::default())),
            ([1, 1, 0, 0], &|s| s.blocks = Tree::default()),
            ([1, 1, 0, 0], &|s| s.maturing[0].at += 1),
            ([1, 1, 0, 0], &|s| s.maturing[0].notes[0][0] ^= 1),
            ([0, 1, 0, 0], &|s| s.maturing[0].value += 1),
            ([0, 1, 0, 0], &|s| s.maturing[0].coins.push((([1; 64], 0), (1, [1; 48])))),
            ([0, 1, 0, 0], &|s| s.relays.returned[0].value += 1),
            ([1, 1, 0, 0], &|s| s.relays.returned[0].cm2[0] ^= 1),
            ([1, 1, 0, 0], &|s| s.relays.returned.clear()),
            ([1, 0, 0, 0], &|s| bond(s, |held| held.value += 1)),
            ([1, 0, 0, 0], &|s| bond(s, |held| held.revoked = true)),
            ([0, 1, 0, 0], &|s| s.pools[0] += 1),
            ([0, 1, 0, 0], &|s| s.window.start += 1),
            ([0, 1, 0, 0], &|s| s.window.minted += 1),
            ([0, 1, 0, 0], &|s| s.window.left += 1),
            ([0, 1, 0, 0], &|s| s.anchors.list[0][0].1[0] ^= 1),
            ([0, 1, 0, 0], &|s| s.relays.pool += 1),
            ([0, 1, 0, 0], &|s| s.relays.bond += 1),
            ([0, 1, 0, 0], &|s| s.relays.checks.hold(1, &[([9; 32], 1)])),
            ([0, 0, 1, 0], &|s| s.spent.change([([9; 64], Some([]))])),
            ([0, 0, 0, 1], &|s| s.unspent.get_mut(&coin).unwrap().0 += 1),
            ([0, 0, 0, 1], &|s| s.unspent.get_mut(&coin).unwrap().1[0] ^= 1),
            ([0, 0, 0, 1], &|s| s.unspent.retain(|at, _| *at != coin)),
            ([0, 0, 0, 1], &|s| s.carried = [(coin, Asset::Token(points, 1))].into()),
            ([0, 0, 0, 1], &|s| s.supply = [(points, 4)].into()),
            ([0, 0, 0, 1], &|s| s.supply = [(Token { places: 1, ..points }, 5)].into()),
            ([0, 0, 0, 1], &|s| s.inside.get_mut(&(0, [5; 64])).unwrap().0 += 1),
            ([0, 0, 0, 1], &|s| s.full = full(9, 1)),
            ([0, 0, 0, 1], &|s| s.full = full(8, 2)),
            ([0, 0, 0, 1], &|s| s.wronged.clear()),
        ];
        let (root, parts) = changed(&|_| ());
        assert_eq!(root, state.root(), "made anew it is the same");
        let mut roots = BTreeSet::from([root]);
        for (at, (shows, change)) in cases.iter().enumerate() {
            let (other, now) = changed(change);
            assert_eq!(std::array::from_fn(|part| u8::from(now[part] != parts[part])), *shows, "change {at}");
            assert!(roots.insert(other), "change {at} shows as none before it");
        }
        // The form of the entries is a rule of the chain: this root was reckoned by pycryptodome's TupleHash256.
        let mut fixed = State {
            unspent: [(([1; 64], 2), (3, [4; 48]))].into(),
            carried: [(([1; 64], 2), Asset::Token(points, 5))].into(),
            supply: state.supply.clone(),
            inside: state.inside.clone(),
            full: full(8, 1),
            wronged: state.wronged.clone(),
            ..State::default()
        };
        fixed.gather();
        assert_eq!(fixed.entries.root()[..8], [249, 252, 137, 244, 111, 29, 168, 232]);
        // The next block names it, whatever that block itself does.
        assert_eq!(block(&state, vec![]).header.state, root);
        // And any block of the chain by a path to the root in it.
        let mut blocks = Tree::default();
        blocks.append(state.seen[0]);
        let mut path = blocks.path();
        for (height, id) in (1..).zip(&state.seen[1..]) {
            blocks.append(*id);
            tree::follow([(0, &mut path)], &blocks, id);
            assert_eq!(blocks.size(), height + 1);
        }
        assert!(blocks == state.blocks && tree::holds(&blocks.root(), &state.seen[0], 0, &path));
    }

    #[test]
    fn block_0_is_the_one_in_the_code_and_valid() {
        let b = genesis();
        let id = b.header.id().iter().fold(String::new(), |id, byte| id + &format!("0x{byte:02x}, "));
        assert_eq!(b.header.id(), chain::GENESIS_ID, "a new block 0 (a reset): its ID in chain::GENESIS_ID is {id}");
        let mut state = State::default();
        state.apply(&b, &WORK, b.header.time, |_| true, &Machine::here()).unwrap();
        assert!(state.height() == 1 && state.transparent() == 0);
        // No other block 0 is a chain's first, however well formed: here one a second later.
        let mut end = chain::End::new([0; 64], 0, 0, (0, (0, 0)), vec![], [[0; 64]; 2]);
        let later = Header { time: b.header.time + 1, ..b.header.clone() };
        assert!(!end.clone().push(&later, later.time) && end.push(&b.header, b.header.time));
    }

    #[test]
    fn a_block_has_a_size_limit() {
        let mut state = State::default();
        grow(&mut state, PAID);
        // Proofs have a limit of their own, beside the block's.
        let big = |nf| Tx { proof: vec![1; tx::PROOFS / 8], ..spend(&state, [[nf; 64], [nf + 1; 64]], 0) };
        let many = |count: u8| (0..count).map(|at| big(1 + 2 * at)).collect::<Vec<_>>();
        assert_eq!(next(&mut state.clone(), many(9)), Err(Reject::Size));
        next(&mut state.clone(), many(8)).unwrap();
    }

    #[test]
    fn a_state_and_an_undo_are_saved_and_read_back() {
        let (mut state, id) = funded();
        let before = state.clone();
        let b =
            block(&state, vec![pay(&state, &[(id, 0)], vec![pays(95, 1)], 5), spend(&state, [[5; 64], [6; 64]], 0)]);
        let undo = state.apply(&b, &WORK, b.header.time, |_| true, &Machine::here()).unwrap();
        let bytes = state.encode();
        assert!(State::decode(&bytes) == Some(state.clone()));
        assert!(State::decode(&bytes[1..]).is_none() && State::decode(&[&bytes[..], &[0]].concat()).is_none());
        state.undo(Undo::decode(&undo.encode()).unwrap());
        assert!(state == before);
    }

    #[test]
    fn a_relays_word_is_good_until_the_median_of_the_last_times_is_past_it() {
        let mut state = funded().0;
        grow(&mut state, 11);
        let word = |until| {
            let mut tx = posts(unshield(&state, 3, vec![], 1), [7; 32], money::BOND);
            let Some(tx::Bond::Post { claim, .. }) = &mut tx.bond else { panic!("no posting") };
            *claim = tx::Claim::new(&keys::Identity::new([7; 32]), &keys::t_address(t_keys(0)), until, [1; 32]);
            tx.own(t_keys(0), [2; 32]);
            next(&mut state.clone(), vec![tx])
        };
        // The middle one of eleven, five blocks before the last, whose own time is past it.
        let ends = time(state.height() - 6);
        assert_eq!([word(ends), word(ends - 1)], [Ok(()), Err(Reject::Relay)]);
    }

    /// What the last block's returns of bonds hold, the least first.
    fn paid_back(state: &State) -> Vec<u64> {
        let mut value: Vec<u64> = state.relays.returned.iter().map(|ret| ret.value).collect();
        value.sort_unstable();
        value
    }

    #[cfg_attr(feature = "relay-blocks", ignore = "longer than the mined chain: a term is 520 blocks")]
    #[test]
    fn a_bond_is_posted_paid_and_returned_in_two_notes_each_in_the_tree_a_block_after_it_is_minted() {
        fn refused(state: &State, txs: Vec<Tx>) -> Reject {
            next(&mut state.clone(), txs).unwrap_err()
        }
        let (mut state, coin) = funded();
        let (name, other) = ([7; 32], [8; 32]);
        let post = |state: &State, nf, name, value| posts(unshield(state, nf, vec![], 1), name, value);
        assert_eq!(refused(&state, vec![post(&state, 3, name, money::BOND - 1)]), Reject::Relay, "too little");
        let twice = vec![post(&state, 3, name, money::BOND), post(&state, 5, name, money::BOND)];
        assert_eq!(refused(&state, twice), Reject::Relay, "two of one name in a block");
        // What another makes of a posting anyone can read: with the returns sealed to themselves, which they can only sign
        // as themselves; as such, whom the relay did not name; and the whole of it under a payment of their own.
        let posting = post(&state, 3, name, money::BOND);
        let Some(tx::Bond::Post { signature: read, .. }) = &posting.bond else { panic!("no posting") };
        let read = read.clone();
        let copies = |state: &State| {
            let mut copies = [0, 1, 2].map(|_| post(state, 11, name, state.bond()));
            for copy in &mut copies {
                // Under the relay's word of now: the one the posting shows has run out by the end.
                let Some(tx::Bond::Post { claim, .. }) = &mut copy.bond else { panic!("no posting") };
                *claim = claim_at(name, state.history.back().unwrap().0);
            }
            copies[0].own(t_keys(1), [2; 32]);
            if let Some(tx::Bond::Post { key, other, .. }) = &mut copies[1].bond {
                (**key, *other) = (*t_keys(1).ml_dsa.verification_key.as_ref(), keys::t_other(t_keys(1)));
            }
            copies[1].own(t_keys(1), [2; 32]);
            if let Some(tx::Bond::Post { signature, .. }) = &mut copies[2].bond {
                signature.clone_from(&read);
            }
            copies.map(|copy| refused(state, vec![copy]))
        };
        assert_eq!(copies(&state), [Reject::Signature, Reject::Relay, Reject::Signature], "while it waits");
        let (at, posted) = (posting.id(), state.height());
        taken(&mut state, vec![posting]);
        assert_eq!(
            state.bonds().registered().iter().map(|(at, held)| (*at, held.name)).collect::<Vec<_>>(),
            [(at, keys::node_name(keys::Identity::new(name).key()))]
        );
        assert_eq!(refused(&state, vec![post(&state, 5, name, money::BOND)]), Reject::Relay, "the name is taken");
        // From coins in the open too, whose return is sealed under the first coin it spends.
        let rich = unshield(&state, 5, vec![pays(money::BOND + 1, 0)], 1);
        let from = (rich.id(), 0);
        taken(&mut state, vec![rich]);
        let mut open = posts(pay(&state, &[from], vec![], 1), other, money::BOND);
        sign(&mut open, t_keys(0));
        let open_at = open.id();
        taken(&mut state, vec![open]);

        // The owner's changes are signed by a coin of theirs the transaction spends.
        let leave = |state: &State, nf| Tx { bond: Some(tx::Bond::Leave(at)), ..unshield(state, nf, vec![], 1) };
        assert_eq!(refused(&state, vec![leave(&state, 7)]), Reject::Relay, "no coin of the owner's");
        let moved = pay(&state, &[(coin, 0)], vec![pays(49, 0), pays(50, 1)], 1);
        let coins = moved.id();
        taken(&mut state, vec![moved]);
        let changed = |state: &State, keys, coin: ((Digest, u32), u64), bond| {
            let (mut tx, t) = (pay(state, &[coin.0], vec![], coin.1), t_keys(keys));
            (tx.t_inputs[0].key, tx.t_inputs[0].other) =
                ((*t.ml_dsa.verification_key.as_ref()).into(), keys::t_other(t));
            tx.bond = Some(bond);
            sign(&mut tx, t);
            tx
        };
        let theirs = changed(&state, 1, ((coins, 1), 50), tx::Bond::Revoke(at));
        assert_eq!(refused(&state, vec![theirs]), Reject::Relay, "another's coin");
        let own = |bond| changed(&state, 0, ((coins, 0), 49), bond);
        assert_eq!(refused(&state, vec![own(tx::Bond::Rename(at, claim(other)))]), Reject::Relay, "a name taken");
        assert_eq!(refused(&state, vec![own(tx::Bond::Leave([1; 64]))]), Reject::Relay, "no bond of the chain's");
        let tx = own(tx::Bond::Leave(at));
        taken(&mut state, vec![tx]);

        // Every block sets aside the relays' share, a relay registered or not; pay goes into the bond at a period's end.
        let period = state.height().next_multiple_of(money::WEEK);
        grow_to(&mut state, period);
        assert_eq!(state.relay_pool(), (0..period).map(money::relay_share).sum::<u64>(), "nobody checked, nobody paid");
        state.relays.checks = passed(claim(name).name(), money::BOND); // as if registered all through the period
        taken(&mut state, vec![]);
        let paid = money::YIELD * money::BOND / 1_000_000;
        let held = |state: &State, at| state.bonds().get(&at).map(|held| (held.value, held.counts(), held.returning));
        assert_eq!(held(&state, at), Some((money::BOND + paid, money::BOND, false)));

        // To the end of the term, where it is returned: minted there, and in the tree and its pool a block later, after
        // the reward that matures and before the block's own notes.
        let end = (posted + money::TERM).next_multiple_of(money::WEEK);
        if money::relays_make(end) {
            // The term is longer than the mined chain.
            return mined_out(state);
        }
        grow_to(&mut state, end);
        taken(&mut state, vec![]);
        // From the block relays vote from it is kept whole until the second return, for a wrong vote not yet shown.
        let kept = (money::VOTES_FROM..).contains(&end);
        assert_eq!(held(&state, at), Some(if kept { (money::BOND + paid, money::BOND, true) } else { (0, 0, true) }));
        // The other's term ends in the same block, and its owner did not leave: it is returned only if it holds less than
        // the bond in force by then, and not where terms are short.
        let short = state.bond() > money::BOND && end < money::SHORT_FROM;
        assert!(held(&state, open_at).is_some_and(|(.., returning)| returning == short));
        let all = if short { vec![money::BOND, money::BOND + paid] } else { vec![money::BOND + paid] };
        let first = if kept { vec![] } else { all.clone() };
        assert_eq!(paid_back(&state), first, "no pay of the last 13 periods, so all of it");
        let before = state.clone();
        let tx = spend(&state, [[9; 64], [10; 64]], 1);
        let notes = [0, 1].map(|n| tree::leaf(&tx.outputs[n].cm, &tx.outputs[n].cm2));
        let mut tree = before.tree().clone();
        let returned = before.relays.returned.iter().map(|ret| tree::leaf(&ret.cm, &ret.cm2));
        for leaf in before.due().flat_map(|due| due.notes.iter().copied()).chain(returned).chain(notes) {
            tree.append(leaf).unwrap();
        }
        taken(&mut state, vec![tx]);
        assert_eq!(state.tree().root(), tree.root());
        assert_eq!(state.relays.returned, []);
        grow_to(&mut state, end + bonds::hold(end));
        taken(&mut state, vec![]);
        assert_eq!(held(&state, at), None, "gone with its second return");
        assert_eq!(paid_back(&state), if kept { all } else { vec![] }, "which holds what was kept");
        assert_eq!(copies(&state), [Reject::Signature, Reject::Relay, Reject::Signature], "nor once the name is free");
    }

    #[test]
    fn a_proved_wrong_takes_the_pay_still_held_back_into_the_pool_once() {
        use coinbase::wrong::{PLACE, ROUTE};
        let relay = keys::Identity::new([9; 32]);
        let name = keys::node_name(relay.key());
        let mut state = State::default();
        grow(&mut state, PAID);
        let posting = posts(unshield(&state, 1, vec![], 1), [9; 32], money::BOND);
        taken(&mut state, vec![posting]);
        // Paid at the period's end as if it passed every check, and held a quarter.
        let left = state.height().next_multiple_of(money::WEEK) - state.height();
        grow(&mut state, left);
        state.relays.checks = passed(name, money::BOND);
        grow(&mut state, 1);
        let owed = |state: &State| state.bonds().owed(&name, state.height());
        let held = owed(&state);
        assert!(held > 0 && state.bonds().total() == money::BOND + held);
        let at = time(state.height());
        let said = |route: u8, time: u64| {
            let (bond, place, route) = ([1; 64], [2; PLACE], Box::new([route; ROUTE]));
            let signature = Box::new(relay.notice(&coinbase::wrong::signed(&bond, &place, &route, time), [5; 32]));
            Said { bond, place, route, time, signature }
        };
        let wrong = |route, time| {
            let proof = Proof::Notices([said(1, time), said(route, time)]);
            Wrong { key: Box::new(*relay.key()), proof }
        };
        let refused = |state: &State, wrongs| apply(&mut state.clone(), &with(state, wrongs)).unwrap_err();
        assert_eq!(refused(&state, vec![wrong(2, at + chain::FUTURE_LIMIT + 1)]), Reject::Wrong, "dated ahead");
        assert_eq!(refused(&state, vec![wrong(1, at)]), Reject::Wrong, "one notice twice");
        assert_eq!(refused(&state, vec![wrong(2, at), wrong(2, at - 1)]), Reject::Wrong, "one relay twice");
        let (before, pool, b) = (state.clone(), state.relay_pool(), with(&state, vec![wrong(2, at)]));
        let undo = state.apply(&b, &WORK, b.header.time, |_| true, &Machine::here()).unwrap();
        assert_eq!((owed(&state), state.bonds().total()), (0, money::BOND), "taken, and the bond left whole");
        assert_eq!(state.relay_pool(), pool + money::relay_share(b.header.height) + held, "back into the pool");
        assert!(state.wronged.contains(&(name, at)));
        assert_eq!(refused(&state, vec![wrong(2, at - 1)]), Reject::Wrong, "nothing left to take");
        // Paid again, the same two notices take nothing more, and two others do.
        let mut paid = state.clone();
        let entry = paid.bonds().registered()[0].0;
        let mut step = paid.relays.bonds.take(paid.height, &[], &[]);
        paid.relays.bonds.settle(paid.height, &[(entry, name, 5)], (money::BOND, &Checks::default()), &mut step);
        assert!(owed(&paid) == 5 && !paid.takes(&[wrong(2, at)], at) && paid.takes(&[wrong(2, at - 1)], at));
        assert!(State::decode(&state.encode()) == Some(state.clone()));
        state.undo(Undo::decode(&undo.encode()).unwrap());
        assert!(state == before, "undone, the pay is held again");
    }

    #[test]
    fn a_block_takes_no_more_wrongs_than_the_most() {
        use coinbase::wrong::{MOST, PLACE, ROUTE};
        let mut state = State::default();
        grow(&mut state, PAID);
        let posting = posts(unshield(&state, 1, vec![], 1), [9; 32], money::BOND);
        taken(&mut state, vec![posting]);
        // One relay more than a block takes wrongs of, each with pay held under its name.
        let relays: Vec<keys::Identity> = (20..).take(MOST + 1).map(|seed| keys::Identity::new([seed; 32])).collect();
        let entry = state.bonds().registered()[0].0;
        let pay: Vec<_> = relays.iter().map(|relay| (entry, keys::node_name(relay.key()), 5)).collect();
        let mut step = state.relays.bonds.take(state.height, &[], &[]);
        state.relays.bonds.settle(state.height, &pay, (money::BOND, &Checks::default()), &mut step);
        let at = time(state.height());
        let wrong = |relay: &keys::Identity| {
            let said = |route: u8| {
                let (bond, place, route) = ([1; 64], [2; PLACE], Box::new([route; ROUTE]));
                let signature = Box::new(relay.notice(&coinbase::wrong::signed(&bond, &place, &route, at), [5; 32]));
                Said { bond, place, route, time: at, signature }
            };
            Wrong { key: Box::new(*relay.key()), proof: Proof::Notices([said(1), said(2)]) }
        };
        let wrongs: Vec<Wrong> = relays.iter().map(wrong).collect();
        assert!(wrongs.iter().all(|wrong| state.takes(std::slice::from_ref(wrong), at)), "each by itself");
        assert!(state.takes(&wrongs[..MOST], at) && !state.takes(&wrongs, at));
    }

    /// `state`'s next block with `wrongs` in it.
    fn with(state: &State, wrongs: Vec<Wrong>) -> Block {
        let mut b = block(state, vec![]);
        b.wrongs = wrongs;
        b.header.txs = b.txs_root();
        b
    }

    #[test]
    fn two_votes_against_each_other_cut_the_bond_that_had_the_name_and_take_the_name() {
        use coinbase::wrong::{Votes, voted};
        use finality::{Message, Said::First};
        let relay = keys::Identity::new([9; 32]);
        let name = keys::node_name(relay.key());
        let mut state = State::default();
        grow(&mut state, PAID);
        let from = state.height();
        let posting = posts(unshield(&state, 1, vec![], 1), [9; 32], money::BOND);
        // The same relay, had its bond been there a block before.
        let mut early = state.clone();
        early.relays.bonds.take(from - 1, std::slice::from_ref(&posting), &[]);
        taken(&mut state, vec![posting]);
        let by = |relay: &keys::Identity, after: u64, blocks: [u8; 2]| {
            let after = (after, [7; 64]);
            let said = blocks.map(|block| {
                let message = Message { round: 0, said: First(Some([block; 64]), None) };
                (message, Box::new(relay.vote(&voted(&after, message), [5; 32])))
            });
            Wrong { key: Box::new(*relay.key()), proof: Proof::Votes(Votes { after, said }) }
        };
        let wrong = |after, blocks| by(&relay, after, blocks);
        let refused = |state: &State, wrongs| apply(&mut state.clone(), &with(state, wrongs)).unwrap_err();
        let low = state.height();
        grow(&mut state, VOTES_FROM - 1 - low);
        assert_eq!(refused(&state, vec![wrong(from, [1, 2])]), Reject::Wrong, "below the height relays vote from");
        grow(&mut state, 1);
        // From that height on, of a decision named by a block below it too, as the first is.
        let now = state.height();
        assert!(from < VOTES_FROM && now == VOTES_FROM);
        apply(&mut state.clone(), &with(&state, vec![wrong(from, [1, 2])])).unwrap();
        for (wrongs, why) in [
            (vec![wrong(from, [1, 1])], "one vote twice"),
            (vec![wrong(from - 1, [1, 2])], "of before it had the name"),
            (vec![wrong(now, [1, 2])], "of a block not there yet"),
            (vec![wrong(from, [1, 2]), wrong(from + 1, [1, 2])], "one relay twice"),
        ] {
            assert_eq!(refused(&state, wrongs), Reject::Wrong, "{why}");
        }
        // The first decision is named by the block `FIRST`: one before it is of none, whoever had a name then.
        early.height = now;
        let shown = |after| early.takes(&[wrong(after, [1, 2])], time(now));
        assert!(from == FIRST && shown(FIRST) && !shown(FIRST - 1));
        // One bond by two names: once cut for the first, it answers for the second no more.
        let (mut renamed, other) = (state.clone(), keys::Identity::new([8; 32]));
        let mut rename = spend(&state, [[1; 64], [2; 64]], 0);
        rename.bond = Some(tx::Bond::Rename(state.bonds().registered()[0].0, claim([8; 32])));
        renamed.relays.bonds.take(now, &[rename], &[]);
        renamed.height += 1;
        let two = [wrong(from, [1, 2]), by(&other, now, [1, 2])];
        assert!(renamed.takes(&two[..1], time(now)) && renamed.takes(&two[1..], time(now)));
        assert!(!renamed.takes(&two, time(now)));
        let mut signed = wrong(from, [1, 2]);
        if let Proof::Votes(votes) = &mut signed.proof {
            votes.after.1 = [8; 64];
        }
        assert_eq!(refused(&state, vec![signed]), Reject::Wrong, "a vote changed after signing");
        let (before, pool, b) = (state.clone(), state.relay_pool(), with(&state, vec![wrong(from, [1, 2])]));
        let undo = state.apply(&b, &WORK, b.header.time, |_| true, &Machine::here()).unwrap();
        assert_eq!((state.bonds().total(), state.bonds().registered().len()), (0, 0), "all that is bonded did it");
        assert_eq!(state.relay_pool(), pool + money::relay_share(now) + money::BOND, "into the pool");
        assert_eq!(refused(&state, vec![wrong(from + 1, [1, 2])]), Reject::Wrong, "its name is gone");
        assert!(State::decode(&state.encode()) == Some(state.clone()) && state.root() != before.root());
        state.undo(Undo::decode(&undo.encode()).unwrap());
        assert!(state == before && state.root() == before.root());
        assert_eq!(state.bonds().registered()[0].1.name, name);
    }

    #[test]
    fn a_block_goes_over_the_wire_and_back() {
        let mut state = State::default();
        grow(&mut state, PAID);
        let b = block(&state, vec![spend(&state, [[1; 64], [2; 64]], 0)]);
        let bytes = b.encode();
        let back = Block::decode(&bytes).unwrap();
        assert!(back.header == b.header && back.encode() == bytes);
        apply(&mut state, &back).unwrap();
        assert!(Block::decode(&bytes[..bytes.len() - 1]).is_none());
        assert!(Block::decode(&[&bytes[..], &[0]].concat()).is_none());
    }

    #[test]
    fn unshielding_cannot_take_more_than_the_pool_holds() {
        let mut state = State::default();
        grow(&mut state, PAID);
        let all = state.pool();
        assert_eq!(next(&mut state.clone(), vec![unshield(&state, 1, vec![pays(all, 0)], 1)]), Err(Reject::Pool));
        let most = unshield(&state, 1, vec![pays(all - 1, 0)], 1);
        next(&mut state, vec![most]).unwrap();
        assert_eq!((open(&state), inside(&state)), (all - 1, mined(&state) - (all - 1)));
    }

    #[test]
    fn a_chain_grows() {
        let mut state = State::default();
        grow(&mut state, 3);
        assert_eq!(state.height(), 3);
        assert_eq!(inside(&state), subsidy(1) + subsidy(2));
    }

    #[test]
    fn a_header_names_a_block_of_its_own_chain_and_none_lower_than_the_block_before_named() {
        let mut state = State::default();
        grow(&mut state, VOTES_FROM - 1);
        let naming = |state: &State, last: Digest| {
            let mut b = block(state, vec![]);
            b.header.last = last;
            b
        };
        let early = naming(&state, state.seen[1]);
        assert_eq!(apply(&mut state, &early), Err(Reject::Last), "below the height relays vote from");
        grow(&mut state, 1);
        // Invariant: what a chain's headers name never goes down, and is always a block under the one naming it.
        let known = state.seen.clone();
        let own = naming(&state, [0; 64]).header.id();
        for strange in [[7; 64], own] {
            let bad = naming(&state, strange);
            assert_eq!(apply(&mut state, &bad), Err(Reject::Last));
        }
        let before = state.clone();
        let first = naming(&state, known[2]);
        let undo = state.apply(&first, &WORK, first.header.time, |_| true, &Machine::here()).unwrap();
        assert_eq!(state.last, Some(2));
        assert!(State::decode(&state.encode()).unwrap() == state, "kept in a snapshot");
        for lower in [[0; 64], known[0], known[1]] {
            let bad = naming(&state, lower);
            assert_eq!(apply(&mut state, &bad), Err(Reject::Last), "lower than the block before named");
        }
        let (same, tip) = (naming(&state, known[2]), naming(&state, state.tip()));
        assert_eq!(apply(&mut state.clone(), &same), Ok(()));
        let named = state.clone();
        let undo_tip = state.apply(&tip, &WORK, tip.header.time, |_| true, &Machine::here()).unwrap();
        assert_eq!(state.last, Some(VOTES_FROM));
        // Taken back, the block before's is what counts again.
        let mut back = state.clone();
        back.undo(Undo::decode(&undo_tip.encode()).unwrap());
        assert!(back == named && back.last == Some(2));
        // A chain that went another way from below the block named does not have it.
        let mut other = before.clone();
        grow(&mut other, 1);
        let strange = naming(&other, state.tip());
        assert_eq!(apply(&mut other, &strange), Err(Reject::Last), "a block of another chain");
        let mut back = before.clone();
        back.apply(&first, &WORK, first.header.time, |_| true, &Machine::here()).unwrap();
        back.undo(Undo::decode(&undo.encode()).unwrap());
        assert!(back == before && back.last.is_none());
    }

    #[test]
    fn bad_headers_are_refused_and_change_nothing() {
        let mut state = State::default();
        grow(&mut state, 2);
        state.genesis += 20 * chain::RAMP; // twenty half-lives behind: a difficulty `[0xff; 32]` work cannot meet
        let good = block(&state, vec![]);
        let cases: [Spoil; 9] = [
            (|b| b.header.version = 2, Reject::Version),
            (|b| b.header.height += 1, Reject::Height),
            (|b| b.header.prev = [7; 64], Reject::Prev),
            (|b| b.header.time = 0, Reject::Time),
            (|b| b.header.difficulty += 1, Reject::Difficulty),
            (|b| b.header.txs = [7; 64], Reject::Txs),
            (|b| b.header.tree = [7; 64], Reject::Tree),
            (|b| b.header.state = [7; 64], Reject::State),
            (|b| b.header.last = [7; 64], Reject::Last),
        ];
        for (spoil, why) in cases {
            let mut bad = block(&state, vec![]);
            spoil(&mut bad);
            let before = (state.height(), state.tip(), state.pool());
            assert_eq!(apply(&mut state, &bad), Err(why));
            assert_eq!((state.height(), state.tip(), state.pool()), before);
        }
        assert_eq!(
            state.apply(&good, &[0xff; 32], good.header.time, |_| true, &Machine::here()).err(),
            Some(Reject::Work)
        );
        let early = state.apply(&good, &WORK, good.header.time - 10_000, |_| true, &Machine::here());
        assert_eq!(early.err(), Some(Reject::Time), "from the future");
        apply(&mut state, &good).unwrap();
    }

    #[test]
    fn a_coinbase_must_pay_exactly() {
        let mut state = State::default();
        grow(&mut state, 1);
        let mut greedy = block(&state, vec![]);
        greedy.coinbase = coinbase::pay(1, &[(MINER_ADDRESS.clone(), subsidy(1) + 1)], [1; 32]);
        greedy.header.txs = greedy.txs_root();
        assert_eq!(apply(&mut state, &greedy), Err(Reject::Coinbase));
    }

    #[test]
    fn rewards_enter_the_tree_after_maturity() {
        let (mut state, mut tree) = (State::default(), Tree::default());
        let first = [0, 1].map(|_| {
            let made = block(&state, vec![]);
            apply(&mut state, &made).unwrap();
            let [reward] = &made.coinbase.rewards[..] else { panic!("one miner") };
            tree::leaf(&reward.output.cm, &reward.output.cm2)
        });
        grow(&mut state, money::MATURITY - 2);
        assert_eq!(state.tree().size(), 0, "a maturity's worth of rewards, none in the tree yet");
        // Block 200 brings in genesis's reward, of no value, and block 201 block 1's: both commitments of each.
        for (leaf, size) in first.into_iter().zip(1..) {
            grow(&mut state, 1);
            tree.append(leaf).unwrap();
            assert_eq!((state.tree().size(), state.tree().root()), (size, tree.root()));
        }
        assert_eq!(state.maturing.len(), usize::try_from(money::MATURITY).unwrap());
    }

    #[test]
    fn nullifiers_are_spent_once() {
        let mut state = State::default();
        grow(&mut state, PAID);
        let tx = spend(&state, [[1; 64], [2; 64]], 10);
        // The same block without it: where rewards mature soon, one joins the tree here.
        let mut beside = state.clone();
        next(&mut beside, vec![]).unwrap();
        next(&mut state, vec![tx]).unwrap();
        assert_eq!(state.tree().size(), beside.tree().size() + 2);
        let again = spend(&state, [[2; 64], [3; 64]], 10);
        assert_eq!(next(&mut state, vec![again]), Err(Reject::Spent));
        let (a, b) = (spend(&state, [[4; 64], [5; 64]], 1), spend(&state, [[5; 64], [6; 64]], 1));
        assert_eq!(next(&mut state, vec![a, b]), Err(Reject::Spent), "twice in one block");
    }

    #[test]
    fn transaction_rules() {
        let mut state = State::default();
        grow(&mut state, PAID);
        let mut old_anchor = spend(&state, [[1; 64], [2; 64]], 1);
        old_anchor.anchor = [7; 64];
        assert_eq!(next(&mut state, vec![old_anchor]), Err(Reject::Anchor));
        let mut early = spend(&state, [[1; 64], [2; 64]], 1);
        early.not_before = state.height() + 1;
        assert_eq!(next(&mut state, vec![early]), Err(Reject::Early));
        let tx = spend(&state, [[1; 64], [2; 64]], 1);
        let b = block(&state, vec![tx]);
        assert_eq!(state.apply(&b, &WORK, b.header.time, |_| false, &Machine::here()).err(), Some(Reject::Proof));
    }

    /// A spend from `pool` that moves `value` to the newest, anchored on that pool's root now.
    fn moving(state: &State, pool: u32, nf: u8, value: u64, fee: u64) -> Tx {
        let mut tx = spend(state, [[nf; 64], [nf + 1; 64]], fee);
        (tx.pool, tx.anchor) = (pool, state.trees[pool as usize].root());
        let note = Note {
            value,
            thing: note::Thing::NONE,
            rho: tx::moved_rho(&tx.nullifiers[0], 0),
            memo: [0; note::MEMO],
            lock: None,
        };
        let (output, inner, inner2) = note::seal(&note, &MINER_ADDRESS, [4; 32]);
        tx.moves = vec![tx::Minted { value, inner, inner2, output }];
        tx
    }

    /// Why the next block on `state` with `tx` alone is refused, if it is.
    fn refusal(state: &State, tx: Tx) -> Option<Reject> {
        next(&mut state.clone(), vec![tx]).err()
    }

    fn copy(tx: &Tx) -> Tx {
        Tx::decode(&tx.encode()).unwrap()
    }

    /// Only with the test network's openings: the list is empty elsewhere.
    #[cfg_attr(feature = "relay-blocks", ignore = "longer than the mined chain: a pool opens at 300")]
    #[test]
    fn a_pool_opens_beside_the_first_and_seals_it_and_its_notes_move_out_at_the_frozen_root() {
        let Some(&(opens, sealed)) = money::OPENINGS.first() else { return };
        let mut state = State::default();
        // From a pool in the open: a payment of 3,000 with a fee of 1.
        let paying = |state: &State, pool, nf| {
            let mut tx = moving(state, pool, nf, 0, 1);
            (tx.moves, tx.t_outputs) = (vec![], vec![pays(3_000, 0)]);
            tx
        };
        grow(&mut state, opens - 1);
        let within = |state: &State| moving(state, money::pool_at(state.height()), 1, 5, 1);
        assert_eq!(refusal(&state, within(&state)), Some(Reject::Move), "no moves with one pool");
        taken(&mut state, vec![]);
        let (first, size) = (state.pools()[0], state.trees[0].size());
        assert_eq!(state.pools(), [first]);
        taken(&mut state, vec![]);
        // What matures goes to the newest pool, value and commitment, not the one it was mined in.
        assert_eq!(state.pools(), [first, subsidy(opens - money::MATURITY)]);
        assert_eq!((state.trees[0].size(), state.trees[1].size()), (size, 1));
        assert_eq!(refusal(&state, within(&state)), Some(Reject::Move), "none within the newest pool");
        // Both pay, each into its own tree, and notes of the first move to the second.
        let (one, two, three) = (paying(&state, 0, 1), paying(&state, 1, 3), moving(&state, 0, 5, 7, 1));
        let mut grown = state.trees[1].clone();
        let made = two.outputs.iter().chain(three.moves.iter().map(|made| &made.output));
        let made = made.map(|output| tree::leaf(&output.cm, &output.cm2));
        for leaf in state.due().flat_map(|due| due.notes.iter().copied()).chain(made) {
            grown.append(leaf).unwrap();
        }
        taken(&mut state, vec![one, two, three]);
        assert_eq!((state.pools()[0], state.trees[0].size()), (first - 3_001 - 8, size + 4));
        assert_eq!(state.trees[1].size(), 2 + 2 + 1, "two rewards, a payment's notes and the move's");
        assert_eq!(state.trees[1].root(), grown.root(), "both commitments of each");

        let left = sealed - 1 - state.height();
        grow(&mut state, left);
        let (late, early) = (paying(&state, 0, 7), moving(&state, 0, 9, 5, 1));
        taken(&mut state, vec![copy(&late)]);
        assert_eq!(state.height(), sealed);
        assert_eq!(refusal(&state, paying(&state, 0, 11)), Some(Reject::Aged), "sealed, it takes no payment");
        assert_eq!(refusal(&state, spend_of(&state, 0, 11)), Some(Reject::Aged), "nor one between notes");
        let mut open = moving(&state, 0, 11, 5, 1);
        open.t_outputs = vec![pays(3, 0)];
        assert_eq!(refusal(&state, open), Some(Reject::Aged), "nor a move that pays in the open");
        assert_eq!(refusal(&state, early), Some(Reject::Anchor), "the root of a block before is not the frozen one");
        let mut wrong = moving(&state, 0, 11, 5, 1);
        wrong.moves[0].value = 6;
        assert_eq!(refusal(&state, wrong), Some(Reject::Move), "a move opens to its value");
        let held = state.pools()[0];
        assert_eq!(refusal(&state, moving(&state, 0, 11, held, 1)), Some(Reject::Pool), "no pool goes below zero");
        let (frozen, second) = (state.trees[0].clone(), moving(&state, 0, 13, held - 11, 1));
        let first = moving(&state, 0, 11, 9, 1);
        taken(&mut state, vec![first]);
        assert!(state.trees.first() == Some(&frozen), "its outputs are in no tree");
        taken(&mut state, vec![second]);
        assert!(state.pools()[0] == 0 && state.trees.first() == Some(&frozen), "every move out names one root");
    }

    /// A payment from `pool` to notes of that pool.
    fn spend_of(state: &State, pool: u32, nf: u8) -> Tx {
        Tx { moves: vec![], ..moving(state, pool, nf, 0, 1) }
    }

    /// Only with the test network's stop, which ends where the next pool opens and seals the one before at once.
    #[cfg_attr(feature = "relay-blocks", ignore = "longer than the mined chain: a stop begins at 500")]
    #[test]
    fn in_a_stop_nothing_shielded_is_taken_and_the_rest_goes_on() {
        let Some(&(from, until)) = money::STOPS.first() else { return };
        assert_eq!(money::OPENINGS[1], (until, until));
        let (mut state, coin) = funded();
        let left = from - 1 - state.height();
        grow(&mut state, left);
        let last = spend(&state, [[3; 64], [9; 64]], 1);
        taken(&mut state, vec![last]);
        let refused = |state: &State| {
            let shields = {
                let mut tx = pay(state, &[(coin, 0)], vec![], 1);
                let notes = spend(state, [[21; 64], [22; 64]], 1);
                (tx.nullifiers, tx.outputs, tx.proof) = (notes.nullifiers, notes.outputs, notes.proof);
                tx
            };
            let posting = posts(unshield(state, 25, vec![], 1), [7; 32], state.bond());
            let all = [spend(state, [[23; 64], [24; 64]], 1), moving(state, 0, 23, 5, 1), shields, posting];
            all.map(|tx| refusal(state, tx))
        };
        let stopped = || [const { Some(Reject::Stopped) }; 4];
        assert_eq!(refused(&state), stopped());
        let open = pay(&state, &[(coin, 0)], vec![pays(90, 0)], 10);
        taken(&mut state.clone(), vec![open]);
        while state.height() < until - 1 {
            taken(&mut state, vec![]);
        }
        assert_eq!(refused(&state), stopped());
        taken(&mut state, vec![]);
        assert_eq!(refusal(&state, spend_of(&state, 1, 23)), Some(Reject::Aged), "the pool of the stop is sealed");
        let (move_out, fresh) = (moving(&state, 1, 23, 5, 1), spend(&state, [[27; 64], [28; 64]], 1));
        assert_eq!(fresh.pool, 2);
        taken(&mut state, vec![move_out]);
        taken(&mut state, vec![fresh]);
    }

    #[cfg_attr(feature = "relay-blocks", ignore = "longer than the mined chain: a window is 288 blocks")]
    #[test]
    fn no_more_leaves_in_a_window_than_its_blocks_have_let_out() {
        let mut state = State::default();
        grow(&mut state, money::WINDOW);
        let (held, new) = (state.pool(), subsidy(money::WINDOW));
        let room = money::room(money::WINDOW, held, new);
        assert_eq!(state.leaving(new), (0, room, 2 * money::WINDOW));
        let free = FREE * tx::fee_floor(2, 0);
        let out = |state: &State, nf, value| unshield(state, nf, vec![pays(value, 0)], free);
        assert_eq!(refusal(&state, out(&state, 1, room + 1)), Some(Reject::Window));
        assert_eq!(refusal(&state, unshield(&state, 1, vec![pays(room, 0)], free + 1)), Some(Reject::Window));
        // Two that fit apart and not together, whichever comes first.
        let two = |a: u8, b: u8| -> Vec<Tx> {
            [(a, room / 2 + 1), (b, room / 2)].map(|(nf, value)| out(&state, nf, value)).into()
        };
        let mut both = two(1, 3);
        both[1].t_outputs[0].value += room % 2;
        assert_eq!(next(&mut state.clone(), both), Err(Reject::Window));
        let exactly = out(&state, 1, room);
        taken(&mut state, vec![exactly]);
        // The next block opens a little more, its own new coins among it; a bond counts, and coins shielded do not.
        let (left, room, _) = state.leaving(new);
        let step = room - left;
        assert!(step >= new && step < held);
        assert_eq!(refusal(&state, out(&state, 3, step + 1)), Some(Reject::Window));
        let bond = posts(unshield(&state, 3, vec![pays(step - state.bond() + 1, 0)], 1), [7; 32], state.bond());
        assert_eq!(refusal(&state, bond), Some(Reject::Window));
        let within = out(&state, 3, step);
        taken(&mut state, vec![within]);
        assert_eq!(state.leaving(new).0, left + step);
        // The next window begins from what is held then.
        while state.height() < 2 * money::WINDOW {
            next(&mut state, vec![]).unwrap();
        }
        assert_eq!(state.leaving(new), (0, money::room(2 * money::WINDOW, state.pool(), new), 3 * money::WINDOW));
        taken(&mut state, vec![]);
    }

    #[test]
    fn the_pool_cannot_pay_out_more_than_it_holds() {
        let mut state = State::default();
        grow(&mut state, PAID);
        let forged = spend(&state, [[1; 64], [2; 64]], state.pool() + 1);
        assert_eq!(next(&mut state, vec![forged]), Err(Reject::Pool));
        let honest = spend(&state, [[1; 64], [2; 64]], state.pool());
        next(&mut state, vec![honest]).unwrap();
    }
}

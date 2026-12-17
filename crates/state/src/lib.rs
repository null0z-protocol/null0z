//! The chain's state and the one function that changes it, `apply` (spec: "Blocks", "Consensus", "Coinbase",
//! "Proof versions"). A block is checked against every rule before anything changes, so a rejected block leaves the
//! state as it was.
//!
//! Transparent coins (spec: "Transparent pool") are a public set of unspent outputs. A transparent input must spend
//! one that was there before its block, so a block's transactions can be checked in any order.
//!
//! `apply` returns what `undo` needs to take the block off again, which is how a node goes back to a fork point
//! (`crates/forks`).
//!
//! The RandomX hash and the check of a proof are the caller's, passed in as `work` and `proof_ok`. Not here yet:
//! the height that switches transparent spends to SLH-DSA.

use chain::Header;
pub use coinbase::checks::Report;
pub use coinbase::wrong::Wrong;
use coinbase::{Checks, Coinbase};
use hash::{Digest, Tag, hash};
use keys::TAddr;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use tree::Tree;
use tx::{Paid, Proved, Tx};

mod saved;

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
        txs: [0; 64],
        nonce: 0,
        aux: vec![],
    };
    let coinbase = coinbase::pay(0, &[], [0; 32]);
    let mut b = Block { header, coinbase, reports: vec![], wrongs: vec![], txs: vec![], merge: vec![] };
    b.header.txs = b.txs_root();
    b
}

/// Consensus rules version a header must carry.
pub const VERSION: u16 = 1;
/// How many recent block-end roots a transaction may name as its anchor (about 16.7 hours).
pub const ANCHORS: usize = 200;

/// A block: its header, its coinbase and its transactions.
pub struct Block {
    /// What the miner committed to.
    pub header: Header,
    /// Pays the subsidy and the block's fees, and is checked against both.
    pub coinbase: Coinbase,
    /// The relays' reports on the relays they checked in the stretch before (`coinbase::checks`).
    pub reports: Vec<Report>,
    /// Relays' proved wrongs, each taking back the pay the relay still has held (`coinbase::wrong`).
    pub wrongs: Vec<Wrong>,
    /// Applied in this order.
    pub txs: Vec<Tx>,
    /// One proof in place of the shielded transactions' own (spec: "Scalability"; `docs/block.md`), or empty.
    /// 64 bytes are its hash, standing where it was.
    pub merge: Vec<u8>,
}

impl Block {
    /// What `Header.txs` must be: a hash of the merge and of the wire bytes of the coinbase and every transaction,
    /// the merge and each proof as its hash. A block with one corrupted proof has a different ID from the honest
    /// one, and a block whose proofs were dropped has the same.
    #[must_use]
    pub fn txs_root(&self) -> Digest {
        hash(Tag::Txs, &self.parts(true).iter().map(Vec::as_slice).collect::<Vec<_>>())
    }

    /// Whether the block is its header's: `Header.txs` is [`Block::txs_root`], or what that was when the block
    /// was mined with its proofs and no merge, if it is held with a merge made later in their place.
    #[must_use]
    pub fn rooted(&self) -> bool {
        let parts = self.parts(true);
        let late = std::iter::once(&[][..]).chain(parts[1..].iter().map(Vec::as_slice)).collect::<Vec<_>>();
        self.header.txs == self.txs_root() || !self.merge.is_empty() && self.header.txs == hash(Tag::Txs, &late)
    }

    /// The wire bytes: the header's fields in order, then the merge, the coinbase, the reports, the wrongs and each
    /// transaction, each after its length as a `u32`; within the reports and the wrongs, each after its length.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        self.written(false)
    }

    /// The wire bytes with each proof's hash where the proof is: a block that decodes with its transactions
    /// `pruned`, and is still its header's.
    #[must_use]
    pub fn light(&self) -> Vec<u8> {
        self.written(true)
    }

    fn written(&self, light: bool) -> Vec<u8> {
        let mut b = self.header.encode();
        for part in self.parts(light) {
            b.extend(u32::try_from(part.len()).unwrap_or(u32::MAX).to_le_bytes());
            b.extend(part);
        }
        b
    }

    /// A block from wire bytes, or `None` unless every byte is used and each part decodes. Whether it follows the
    /// rules is for [`State::apply`] to judge.
    #[must_use]
    pub fn decode(mut b: &[u8]) -> Option<Block> {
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
        let mut txs = vec![];
        while !b.is_empty() {
            txs.push(Tx::decode(part(&mut b)?)?);
        }
        Some(Block { header, coinbase, reports, wrongs, txs, merge })
    }

    /// The merge, the coinbase's wire bytes, the reports', the wrongs', then each transaction's; if `light`, the merge and each
    /// proof as its hash.
    fn parts(&self, light: bool) -> Vec<Vec<u8>> {
        let hashed = light && !self.merge.is_empty() && self.merge.len() != 64;
        let merge = if hashed { hash(Tag::Light, &[&self.merge]).to_vec() } else { self.merge.clone() };
        let tx = if light { Tx::light } else { Tx::encode };
        let reports = self.reports.iter().flat_map(|report| sized(&report.encode())).collect();
        let wrongs = self.wrongs.iter().flat_map(|wrong| sized(&wrong.encode())).collect();
        [merge, self.coinbase.encode(), reports, wrongs].into_iter().chain(self.txs.iter().map(tx)).collect()
    }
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
    /// A transaction in a pool older than the one before the newest that does more than move its notes out: no
    /// transparent inputs or outputs there, no relay (spec: "The pool schedule").
    Aged,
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
    /// A transparent input without its owner's key and signature.
    Signature,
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
    /// A relay registered with an output that is not at its address or holds nothing, or locked for less than
    /// `money::TERM`; or a bond split before its term into less than it held, less the fee.
    Relay,
    /// A wrong that proves nothing, is too old, was proved before, or takes back other than the relay's pay held.
    Wrong,
}

/// What [`State::undo`] needs to take a block back off the tip: what the block replaced, spent and made.
pub struct Undo {
    tip: Digest,
    /// Each tree the block changed as it was before, or none for a pool it began.
    trees: Vec<(u32, Option<Tree>)>,
    pools: Vec<u64>,
    relay_pool: u64,
    bond: u64,
    checks: Checks,
    anchor: Option<Vec<(u32, Digest)>>,
    past: Option<(u64, u64)>,
    matured: Option<Maturing>,
    spent: HashSet<Digest>,
    t_spent: Vec<((Digest, u32), (u64, TAddr))>,
    t_made: Vec<(Digest, u32)>,
    r_spent: Vec<((Digest, u32), Registered)>,
    r_made: Vec<(Digest, u32)>,
    h_spent: Vec<((Digest, u32), Held)>,
    h_made: Vec<(Digest, u32)>,
    wronged: Vec<Wronged>,
}

/// A relay's pay as the state holds it until its release (`coinbase::pay_at`): the relay's name and the height
/// from which its owner opens it.
pub type Held = ([u8; 32], u64);

/// A wrong proved: the relay's name and the time of its notices.
type Wronged = ([u8; 32], u64);

/// A transparent coin as the state holds it, by where it is.
type Coin = ((Digest, u32), (u64, TAddr));

/// A registered relay as the state keeps it, under its bond: its name, the height its term ends, the address its
/// bond comes back to, which its pay goes to, its term, and the bond its registration had to post
/// (`coinbase::kept`).
pub type Registered = ([u8; 32], u64, TAddr, u64, u64);

/// A height, the commitments of the rewards that mature there, and the miners' coins in the open that do.
type Maturing = (u64, Vec<Digest>, Vec<((Digest, u32), (u64, TAddr))>);

/// What `coinbase` leaves to mature: its notes' commitments and its coins in the open, at the height they are due.
fn maturing(coinbase: &coinbase::Coinbase) -> Maturing {
    let rewards = coinbase.rewards.iter().map(|r| r.output.cm).collect();
    let public = coinbase::public(coinbase).into_iter().map(|(at, out)| (at, (out.value, out.t_addr)));
    (coinbase::matures_at(coinbase.height), rewards, public.collect())
}

/// Everything a validating node keeps (spec: "Blocks").
#[derive(Clone, PartialEq, Eq)]
pub struct State {
    height: u64,
    tip: Digest,
    /// Each pool's tree, the first pool's first (spec: "The pool schedule").
    trees: Vec<Tree>,
    /// The roots each of the last `ANCHORS` blocks left, of the pools it changed and the newest.
    anchors: VecDeque<Vec<(u32, Digest)>>,
    spent: HashSet<Digest>,
    maturing: VecDeque<Maturing>,
    genesis: u64,
    anchor: (u64, u64),
    history: VecDeque<(u64, u64)>,
    /// What each pool holds, by public accounting.
    pools: Vec<u64>,
    unspent: HashMap<(Digest, u32), (u64, TAddr)>,
    relays: HashMap<(Digest, u32), Registered>,
    relay_pool: u64,
    bond: u64,
    checks: Checks,
    held: HashMap<(Digest, u32), Held>,
    wronged: HashSet<Wronged>,
}

impl Default for State {
    fn default() -> Self {
        State {
            height: 0,
            tip: [0; 64],
            trees: vec![Tree::default()],
            anchors: VecDeque::new(),
            spent: HashSet::new(),
            maturing: VecDeque::new(),
            genesis: 0,
            anchor: (0, 0),
            history: VecDeque::new(),
            pools: vec![0],
            unspent: HashMap::new(),
            relays: HashMap::new(),
            relay_pool: 0,
            bond: money::BOND,
            checks: Checks::default(),
            held: HashMap::new(),
            wronged: HashSet::new(),
        }
    }
}

impl State {
    /// The height the next block must have.
    #[must_use]
    pub fn height(&self) -> u64 {
        self.height
    }

    /// The last block's ID (64 zero bytes before genesis).
    #[must_use]
    pub fn tip(&self) -> Digest {
        self.tip
    }

    /// The tree of the pool the next block makes notes in, whose root a payment made now names.
    #[must_use]
    pub fn tree(&self) -> &Tree {
        static EMPTY: std::sync::LazyLock<Tree> = std::sync::LazyLock::new(Tree::default);
        self.trees.get(money::pool_at(self.height) as usize).unwrap_or(&EMPTY)
    }

    /// The tree of `pool`, if it has begun.
    #[must_use]
    pub fn tree_of(&self, pool: u32) -> Option<&Tree> {
        self.trees.get(pool as usize)
    }

    /// Coins the shielded pools hold together, by public accounting: rewards and transparent coins paid in, fees
    /// and transparent coins paid out.
    #[must_use]
    pub fn pool(&self) -> u64 {
        self.pools.iter().sum() // each below the supply
    }

    /// What each pool holds, the first pool's first: a pool three periods old holds what was lost or forgotten,
    /// and a fall below zero is a forgery refused (spec: "The pool schedule").
    #[must_use]
    pub fn pools(&self) -> &[u64] {
        &self.pools
    }

    /// The value and `t_addr` of transparent output `index` of transaction `tx`, if it is unspent.
    #[must_use]
    pub fn unspent(&self, tx: &Digest, index: u32) -> Option<(u64, TAddr)> {
        self.unspent.get(&(*tx, index)).copied()
    }

    /// The relay whose bond or channel is transparent output `index` of transaction `tx`, and the coins it holds,
    /// while it counts: unspent, its term not out, and the relay registered (`coinbase::registered`).
    #[must_use]
    pub fn relay(&self, tx: &Digest, index: u32) -> Option<([u8; 32], u64)> {
        let &(name, ..) = self.relays.get(&(*tx, index)).filter(|(_, until, ..)| *until > self.height)?;
        let registered = self.registered().iter().any(|(relay, _)| relay.1 == name);
        registered.then_some((name, self.unspent(tx, index)?.0))
    }

    /// Every relay registered now, once each, by the output it is reckoned from (`coinbase::registered`).
    pub fn relays(&self) -> impl Iterator<Item = ((Digest, u32), [u8; 32])> {
        self.registered().into_iter().map(|((at, name, ..), _)| (at, name))
    }

    /// Every relay registered now, once each, with the coins it counts: what its word on a payment weighs.
    #[must_use]
    pub fn bonded(&self) -> Vec<([u8; 32], u64)> {
        self.registered().into_iter().map(|((_, name, ..), coins)| (name, coins)).collect()
    }

    /// Every relay registered now, once each, with the height it has been registered since without a break
    /// (`coinbase::Checks::since`). A services' directory ring takes relays registered two periods before the
    /// period, so no name is ground for a place on it once its seed is known (`docs/network.md` section 9, audit
    /// #153). A renewal keeps it, for the name is never unregistered; a rekey is a new name, a new place on the ring,
    /// and starts it; so does a name that fell under what it must keep, for one block or a term.
    pub fn relays_since(&self) -> impl Iterator<Item = ([u8; 32], u64)> {
        self.relays().map(|(_, name)| (name, self.checks.since(&name).unwrap_or(self.height)))
    }

    /// The relays registered as the next block comes, each with what it counts: its bond's coins and its channels'.
    fn registered(&self) -> Vec<(coinbase::Registration, u64)> {
        let held = |(at, &(name, until, owner, term, posted)): (&(Digest, u32), &Registered)| {
            let &(value, t_addr) = self.unspent.get(at)?;
            Some(((*at, name, until, owner, term, posted), value, t_addr == coinbase::home(&name, until, &owner)))
        };
        coinbase::registered(self.height, self.relays.iter().filter_map(held))
    }

    /// The bond a relay is registered with in this period: paused through the launch year, then set by the
    /// controller each period (`money::bond_step`; protocol 15).
    #[must_use]
    pub fn bond(&self) -> u64 {
        self.bond
    }

    /// Coins set aside for the relays and not yet paid to them (spec: "How a relay is paid").
    #[must_use]
    pub fn relay_pool(&self) -> u64 {
        self.relay_pool
    }

    /// Who checks whom in this stretch and each relay's count of the period (`coinbase::checks`).
    #[must_use]
    pub fn checks(&self) -> &Checks {
        &self.checks
    }

    /// Coins the transparent pool holds: the total of the unspent outputs.
    #[must_use]
    pub fn transparent(&self) -> u64 {
        self.unspent.values().map(|&(value, _)| value).sum()
    }

    /// The difficulty the next block must carry if its time is `time`.
    #[must_use]
    pub fn difficulty(&self, time: u64) -> u64 {
        let times: Vec<u64> = self.history.iter().map(|&(time, _)| time).collect();
        chain::difficulty(self.genesis, self.anchor, self.height, &times, time)
    }

    /// The root `Header.tree` must carry for a block with `txs` at the next height: over every pool's tree, with
    /// the rewards that mature there added to the pool they were mined in, each transaction's notes to its pool and
    /// its moves to the newest. `None` if they do not fit a tree.
    #[must_use]
    pub fn tree_after(&self, txs: &[Tx]) -> Option<Digest> {
        self.grown(txs).map(|grown| self.roots(&grown))
    }

    /// The trees `txs` change in the next block, as they are after it.
    fn grown(&self, txs: &[Tx]) -> Option<BTreeMap<u32, Tree>> {
        let newest = money::pool_at(self.height);
        let mut grown: BTreeMap<u32, Tree> = BTreeMap::new();
        let mut add = |pool: u32, cm: &Digest| {
            let tree = grown.entry(pool).or_insert_with(|| self.trees.get(pool as usize).cloned().unwrap_or_default());
            tree.append(*cm).is_some()
        };
        let matured = self.maturing.front().filter(|(at, ..)| *at == self.height);
        let mined = money::pool_at(self.height.saturating_sub(money::MATURITY));
        let mut fits = matured.is_none_or(|(_, cms, _)| cms.iter().all(|cm| add(mined, cm)));
        for tx in txs {
            fits &= tx.outputs.iter().all(|out| add(tx.pool, &out.cm));
            fits &= tx.moves.iter().all(|made| add(newest, &made.output.cm));
        }
        // The newest is in the root from its first block, changed or not.
        grown.entry(newest).or_insert_with(|| self.trees.get(newest as usize).cloned().unwrap_or_default());
        fits.then_some(grown)
    }

    /// The root over every pool's tree, those in `grown` as they are there.
    fn roots(&self, grown: &BTreeMap<u32, Tree>) -> Digest {
        let pools = grown.keys().last().map_or(0, |last| *last as usize + 1).max(self.trees.len());
        let tree = |pool: u32| grown.get(&pool).or(self.trees.get(pool as usize));
        let roots: Vec<Digest> =
            (0u32..).take(pools).map(|pool| tree(pool).map_or_else(|| Tree::default().root(), Tree::root)).collect();
        tree::over(&roots)
    }

    /// Whether `tx`'s anchor is a root of its pool: one of the last `ANCHORS` blocks left, or the pool's root now,
    /// which stays good for as long as the pool is not paid into, so a note in an old pool can always be moved.
    fn anchored(&self, tx: &Tx) -> bool {
        let named = |roots: &Vec<(u32, Digest)>| roots.contains(&(tx.pool, tx.anchor));
        let begun = tx.pool <= money::pool_at(self.height);
        // A pool begun with no block in it yet has the empty tree's root.
        let now = self.trees.get(tx.pool as usize).map_or_else(|| Tree::default().root(), Tree::root) == tx.anchor;
        begun && (now || self.anchors.iter().any(named))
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
    /// and the outputs it spends, whatever the tip, so only the rules the chain can change are checked (audit #69:
    /// a pool's SLH-DSA signatures were verified again at every block).
    ///
    /// # Errors
    /// The first rule it breaks now.
    pub fn still_admits(&self, tx: &Tx) -> Result<u64, Reject> {
        self.admitted(tx, |_| true, false)
    }

    fn admitted(&self, tx: &Tx, proof_ok: impl Fn(Proved<'_>) -> bool, verify: bool) -> Result<u64, Reject> {
        check(tx.nullifiers.iter().all(|nf| !self.spent.contains(nf)), Reject::Spent)?;
        check(tx.not_before <= self.height, Reject::Early)?;
        let (id, mut t_in) = (tx.id(), 0u64);
        // A bond spent before its term: its owner alone splits a channel off it (the owner's decision,
        // 2026-12-12: a relay has one bond, and its hub's channels come out of it and go back into it).
        let (mut split, mut taken) = (None, 0u64);
        for (i, input) in tx.t_inputs.iter().enumerate() {
            let &(value, t_addr) = self.unspent.get(&(input.tx, input.index)).ok_or(Reject::Unspent)?;
            let at = (input.tx, input.index);
            let bond = self.relays.get(&at).filter(|r| r.1 > self.height && coinbase::home(&r.0, r.1, &r.2) == t_addr);
            let bond = bond.map(|&(name, until, owner, ..)| (name, until, owner));
            check(bond.is_none() || split.is_none_or(|split| Some(split) == bond), Reject::Relay)?;
            let not_before = bond.map_or(tx.not_before, |r| r.1);
            let before = &tx.t_inputs[..i];
            let authorized = input.authorized_after(before, &t_addr, &id, not_before, self.height, verify);
            check(authorized, Reject::Signature)?;
            if let Some(bond) = bond {
                (split, taken) = (Some(bond), taken + value);
            }
            t_in = t_in.checked_add(value).ok_or(Reject::Balance)?;
        }
        let splits = |relay: &tx::Relay| split == Some((relay.name, relay.until, relay.owner));
        // A renewal spends the bond into a new one of the same relay and owner whose term ends no sooner, so the
        // relay stands without a gap and the bond is never free before its term ends (the owner's decision,
        // 2026-12-13, protocol 15). Raising a bond in place is a split whose output at the bond's address holds more.
        // A rekey is the same under a new name (`rekeys`).
        let renews = |relay: &tx::Relay| split.is_some_and(|from| coinbase::carries(from, relay));
        let rekey = |relay: &tx::Relay| split.is_some_and(|from| rekeys(from, relay));
        if let Some(relay) = &tx.relay {
            let bond = &tx.t_outputs[usize::from(relay.bond)]; // `Tx::decode` checked that it is there
            let term = relay.until >= self.height.saturating_add(money::TERM) || splits(relay) || rekey(relay);
            // Anything but a split or a rekey posts a whole bond in one output: a relay starts from a whole bond, and
            // its channels come only out of one (`coinbase::registered`). A rekey keeps what its bond had to post.
            let whole = splits(relay) || rekey(relay) || relay.receiver.is_none() && bond.value >= self.bond;
            check(relay.bonds(bond) && term && whole, Reject::Relay)?;
            // A name registered is its owner's while its term runs: a bond posted for it under another owner would
            // be the output whose term ends last, and take the relay's pay (audit #115).
            let others = |r: &Registered| r.0 == relay.name && r.1 > self.height && r.2 != relay.owner;
            check(!self.relays.values().any(others), Reject::Relay)?;
        }
        // What a split takes from the bond stays with it, less the fee: at the bond's address, or in the channel. The
        // bond pays at most the most a wallet pays (16 floors), or a miner's own transaction would free a bond before
        // its term as fee to itself (audit #84).
        if let Some((name, until, owner)) = split {
            let home = coinbase::home(&name, until, &owner);
            let channel =
                tx.relay.as_ref().filter(|relay| splits(relay) || renews(relay)).map(|relay| usize::from(relay.bond));
            let kept = (0..).zip(&tx.t_outputs).filter(|(i, out)| out.t_addr == home || Some(*i) == channel);
            let fee = tx.fee.min(16 * tx::fee_floor(tx.outputs.len()));
            check(kept.map(|(_, out)| out.value).sum::<u64>() + fee >= taken, Reject::Relay)?;
            check(!tx.relay.as_ref().is_some_and(rekey) || self.leaves(tx, &name, &owner), Reject::Relay)?;
        }
        if tx.shielded() {
            check(self.anchored(tx), Reject::Anchor)?;
            // A pool older than the one before only lets notes move out, and the fee (the Cryptographer's review).
            let moves_only = tx.t_inputs.is_empty() && tx.t_outputs.is_empty() && tx.relay.is_none();
            check(tx.pool.saturating_add(1) >= money::pool_at(self.height) || moves_only, Reject::Aged)?;
            let opens = tx.moves.iter().zip(0u32..).all(|(made, i)| made.opens(&tx::moved_rho(&tx.nullifiers[0], i)));
            // A move leaves a pool before the newest: one within the newest would let any payment carry a move
            // of one unit and so take the room `tx::UNMOVED` keeps for moves (audit #108).
            check(opens && (tx.moves.is_empty() || tx.pool < money::pool_at(self.height)), Reject::Move)?;
            check(proof_ok(Proved::Tx(tx, t_in)), Reject::Proof)?;
        } else {
            check(t_in == tx.t_out() + tx.fee, Reject::Balance)?; // `Tx::decode` checked that the sum fits
        }
        Ok(t_in)
    }

    /// Whether `tx`, a rekey of the relay `name` under `owner`, leaves nothing of it registered: it spends every coin at
    /// the name's bond addresses whose term runs and pays none back to one, or what stayed there would keep the old
    /// name a relay (`docs/network.md`, section 19).
    fn leaves(&self, tx: &Tx, name: &[u8; 32], owner: &TAddr) -> bool {
        let ours = |r: &&Registered| r.0 == *name && r.2 == *owner;
        let homes: Vec<TAddr> = self.relays.values().filter(ours).map(|r| coinbase::home(&r.0, r.1, &r.2)).collect();
        let held = |(at, r): &(&(Digest, u32), &Registered)| {
            ours(r) && r.1 > self.height && self.unspent.get(at).is_some_and(|coin| homes.contains(&coin.1))
        };
        let spent = |(at, _): (&(Digest, u32), _)| tx.t_inputs.iter().any(|input| (input.tx, input.index) == *at);
        self.relays.iter().filter(held).all(spent) && tx.t_outputs.iter().all(|out| !homes.contains(&out.t_addr))
    }

    /// Registers the output `tx` names for `relay` in a block at `height` that spent the registered outputs `spent`,
    /// and returns where it is. A registration and a renewal post the bond in force; a split keeps what its bond
    /// was posted at, and its term; a rekey of the bond `rekeyed` keeps what it was posted at, and its term starts
    /// again, as a registration's does (`docs/network.md` P2).
    fn registers(
        &mut self,
        tx: &Tx,
        relay: &tx::Relay,
        height: u64,
        spent: &[((Digest, u32), Registered)],
        rekeyed: Option<&Registered>,
    ) -> (Digest, u32) {
        let at = (tx.id(), u32::from(relay.bond));
        let fresh = |posted| (relay.until.saturating_sub(height), posted);
        let (term, posted) = match rekeyed {
            Some(from) => fresh(from.4),
            None => split_of(tx, relay, spent).unwrap_or_else(|| fresh(self.bond)),
        };
        self.relays.insert(at, (relay.name, relay.until, relay.owner, term, posted));
        at
    }

    /// Takes the outputs of `txs`, in a block at `height`, into the unspent coins and `t_made`, and into the relays:
    /// each registration, then what came to a bond's address but `paid`, the relays' pay. `r_spent` is the relays'
    /// outputs the block spent, `t_spent` the coins it spent, and `r_spent` gains every output of a name a rekey
    /// ended. Returns the outputs it registered.
    fn made(
        &mut self,
        txs: &[Tx],
        height: u64,
        r_spent: &mut Vec<((Digest, u32), Registered)>,
        t_spent: &[Coin],
        t_made: &mut Vec<(Digest, u32)>,
        paid: &[(Digest, u32)],
    ) -> Vec<(Digest, u32)> {
        let at_home = |(at, r): &&((Digest, u32), Registered)| {
            t_spent.iter().any(|(spent, (_, t_addr))| spent == at && *t_addr == coinbase::home(&r.0, r.1, &r.2))
        };
        let bonds: Vec<_> = r_spent.iter().filter(at_home).copied().collect();
        let (mut r_made, mut rekeyed) = (Vec::new(), Vec::new());
        for tx in txs {
            let id = tx.id();
            t_made.extend((0u32..).zip(&tx.t_outputs).map(|(i, _)| (id, i)));
            if let Some(relay) = &tx.relay {
                let from = rekeyed_by(tx, relay, &bonds);
                r_made.push(self.registers(tx, relay, height, r_spent, from));
                rekeyed.extend(from.copied());
            }
            self.unspent.extend((0u32..).zip(&tx.t_outputs).map(|(i, out)| ((id, i), (out.value, out.t_addr))));
        }
        // A rekeyed name ends with its channels: one closing back to its bond's address would register it again.
        let ended = |r: &Registered| rekeyed.iter().any(|from: &Registered| (from.0, from.2) == (r.0, r.2));
        r_spent.extend(self.relays.extract_if(|at, r| ended(r) && !r_made.contains(at)));
        let live: Vec<_> = r_spent.iter().filter(|(_, r)| !ended(r)).copied().collect();
        r_made.extend(self.homed(t_made.iter().filter(|at| !paid.contains(at)), &live));
        r_made
    }

    /// Registers each of `made` that came to a bond's address with that bond (`coinbase::home`), a bond spent in
    /// the same block too: raised in place, its address holds it again. Returns those it registered.
    fn homed<'a>(
        &mut self,
        made: impl Iterator<Item = &'a (Digest, u32)>,
        spent: &[((Digest, u32), Registered)],
    ) -> Vec<(Digest, u32)> {
        // One address may hold bonds registered at different heights, each with its own term and posted: the coin
        // carries the strictest (`strictest`), the same on every node whatever order its tables give them in.
        let mut homes: HashMap<TAddr, Registered> = HashMap::new();
        for r in spent.iter().map(|(_, r)| r).chain(self.relays.values()) {
            let held = homes.entry(coinbase::home(&r.0, r.1, &r.2)).or_insert(*r);
            *held = strictest(*held, *r);
        }
        let mut registered = Vec::new();
        for at in made {
            let bond = self.unspent.get(at).and_then(|(_, t_addr)| homes.get(t_addr));
            if let Some(bond) = bond.filter(|_| !self.relays.contains_key(at)) {
                self.relays.insert(*at, *bond);
                registered.push(*at);
            }
        }
        registered
    }

    /// What `block`'s wrongs take back from the relays' held pay, if each holds: at most `wrong::MOST`, of
    /// different relays, none proved before, each within `money::HOLD` blocks' time of the block, and each taking
    /// what its relay has held. The signatures last.
    fn taken(&self, block: &Block) -> Result<u64, Reject> {
        let (h, mut names, mut taken) = (&block.header, HashSet::new(), 0u64);
        check(block.wrongs.len() <= coinbase::wrong::MOST, Reject::Wrong)?;
        for wrong in &block.wrongs {
            // Bounded from both sides by the block's time: a pair held back cannot take pay earned long after the
            // wrong, nor a notice dated ahead stretch the window.
            let time = wrong.time();
            let recent =
                time <= h.time + chain::FUTURE_LIMIT && h.time.saturating_sub(time) <= money::HOLD * chain::TARGET;
            let new = !self.wronged.contains(&(wrong.name(), wrong.time())) && names.insert(wrong.name());
            // A wrong takes something, or any key's notices would grow `wronged` by `MOST` a block for nothing (audit
            // #85); one that takes all a relay holds leaves the next nothing to take until it is paid again.
            let held = self.held_of(&wrong.name(), h.height);
            check(recent && new && held > 0 && wrong.taken == held, Reject::Wrong)?;
            taken += wrong.taken; // each below the supply
        }
        check(block.wrongs.iter().all(Wrong::proved), Reject::Wrong)?;
        Ok(taken)
    }

    /// The pay of the relay `name` still held as block `height` comes: what a wrong of it takes back.
    #[must_use]
    pub fn held_of(&self, name: &[u8; 32], height: u64) -> u64 {
        let held = self.held.iter().filter(|(_, (of, release))| of == name && *release > height);
        held.filter_map(|(at, _)| self.unspent.get(at)).map(|(value, _)| value).sum()
    }

    /// Whether a wrong of the relay `name` with notices of `time` is proved on this chain already.
    #[must_use]
    pub fn wronged(&self, name: &[u8; 32], time: u64) -> bool {
        self.wronged.contains(&(*name, time))
    }

    /// Takes the pay still held of each relay `block` proves a wrong of out of the unspent coins, into `spent` and
    /// `held`, for the undo. Returns the wrongs, now proved.
    fn forfeit(&mut self, block: &Block, spent: &mut Vec<Coin>, held: &mut Vec<((Digest, u32), Held)>) -> Vec<Wronged> {
        let height = block.header.height;
        let proved: Vec<Wronged> = block.wrongs.iter().map(|wrong| (wrong.name(), wrong.time())).collect();
        let taken: Vec<(Digest, u32)> = self
            .held
            .iter()
            .filter(|(_, (name, release))| *release > height && proved.iter().any(|(of, _)| of == name))
            .map(|(at, _)| *at)
            .collect();
        for at in taken {
            held.extend(self.held.remove(&at).map(|pay| (at, pay)));
            spent.extend(self.unspent.remove(&at).map(|coin| (at, coin)));
        }
        self.wronged.extend(&proved);
        proved
    }

    /// Sets the bond after block `height`, the relays `bonds` registered as it came (`coinbase::next_bond`), and
    /// returns the bond before it.
    fn stepped(&mut self, height: u64, bonds: &[coinbase::Bond]) -> u64 {
        let next = coinbase::next_bond(height, self.bond, bonds);
        std::mem::replace(&mut self.bond, next)
    }

    /// The pools' balances with the `newest` among them, a new pool's at nothing.
    fn pools_with(&self, newest: u32) -> Vec<u64> {
        let mut pools = self.pools.clone();
        pools.resize(pools.len().max(newest as usize + 1), 0);
        pools
    }

    /// Puts the trees a block changed in place and their roots among the anchors. Returns each tree as it was
    /// before, or none for a pool the block began, and the block's roots that fell out of the anchors.
    #[allow(clippy::type_complexity)]
    fn planted(&mut self, grown: BTreeMap<u32, Tree>) -> (Vec<(u32, Option<Tree>)>, Option<Vec<(u32, Digest)>>) {
        self.anchors.push_back(grown.iter().map(|(pool, tree)| (*pool, tree.root())).collect());
        let anchor = if self.anchors.len() > ANCHORS { self.anchors.pop_front() } else { None };
        let mut before = Vec::new();
        for (pool, tree) in grown {
            if let Some(old) = self.trees.get_mut(pool as usize) {
                before.push((pool, Some(std::mem::replace(old, tree))));
            } else {
                // Pools begin in order: one a period, each from its first block.
                self.trees.resize_with(pool as usize, Tree::default);
                self.trees.push(tree);
                before.push((pool, None));
            }
        }
        (before, anchor)
    }

    /// Takes the tip block off again, given what applying it returned. Only the latest `Undo` fits.
    pub fn undo(&mut self, undo: Undo) {
        self.height -= 1;
        (self.tip, self.pools, self.relay_pool) = (undo.tip, undo.pools, undo.relay_pool);
        for (pool, tree) in undo.trees.into_iter().rev() {
            match tree {
                Some(tree) => self.trees[pool as usize] = tree,
                None => {
                    self.trees.pop();
                }
            }
        }
        (self.checks, self.bond) = (undo.checks, undo.bond);
        self.maturing.pop_back();
        undo.matured.into_iter().for_each(|x| self.maturing.push_front(x));
        self.anchors.pop_back();
        undo.anchor.into_iter().for_each(|x| self.anchors.push_front(x));
        self.history.pop_back();
        undo.past.into_iter().for_each(|x| self.history.push_front(x));
        // The block's own nullifiers, not a pass over every one ever spent (audit #53).
        for nf in &undo.spent {
            self.spent.remove(nf);
        }
        for outpoint in &undo.t_made {
            self.unspent.remove(outpoint);
        }
        self.unspent.extend(undo.t_spent);
        for bond in &undo.r_made {
            self.relays.remove(bond);
        }
        self.relays.extend(undo.r_spent);
        for pay in &undo.h_made {
            self.held.remove(pay);
        }
        self.held.extend(undo.h_spent);
        for wrong in &undo.wronged {
            self.wronged.remove(wrong);
        }
    }

    /// Checks `block` against every rule and, only if all hold, applies it. `work` is the block's RandomX hash;
    /// `proof_ok` verifies a transaction's proof, given `t_in`, the total of its transparent inputs, or a block's
    /// merge, given its shielded transactions; `now` is this node's clock. The rules in their order, the cheap
    /// before the dear: `docs/block.md`.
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
    ) -> Result<Undo, Reject> {
        let h = &block.header;
        let times: Vec<u64> = self.history.iter().map(|&(time, _)| time).collect();
        check(h.version == VERSION, Reject::Version)?;
        check(h.height == self.height, Reject::Height)?;
        check(h.prev == if h.height == 0 { chain::GENESIS_PREV } else { self.tip }, Reject::Prev)?;
        check(chain::time_ok(h.time, &times, now), Reject::Time)?;
        check(h.difficulty == self.difficulty(h.time), Reject::Difficulty)?;
        check(chain::meets(work, h.difficulty), Reject::Work)?;
        check(fits(block), Reject::Size)?;
        let merged = !block.merge.is_empty();
        check(block.rooted(), Reject::Txs)?;
        check(one_owner(&block.txs), Reject::Relay)?;

        let transparent: usize = block.txs.iter().map(Tx::transparent).sum();
        check(transparent <= tx::TRANSPARENT, Reject::Transparent)?;
        // The coins spent in one order on every node: what a registered output carries is read from them.
        let (newest, mut spent, mut t_spent) = (money::pool_at(h.height), HashSet::new(), BTreeSet::new());
        let mut pools = self.pools_with(newest);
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
            if tx.shielded() {
                paid_in(&mut pools, tx, t_in, newest)?;
            }
        }
        // The relays registered as the block comes: whom a period's end pays.
        let registered = self.registered();
        let fees = block.txs.iter().try_fold(0u64, |sum, tx| sum.checked_add(tx.fee)).ok_or(Reject::Coinbase)?;
        check(block.coinbase.height == h.height && coinbase::valid(&block.coinbase, fees), Reject::Coinbase)?;
        // The rewards' notes count in the pool they are mined in from now; those in the open are transparent coins.
        let noted = block.coinbase.rewards.iter().map(|reward| reward.value); // what `valid` confirmed
        pools[newest as usize] = noted.fold(pools[newest as usize], u64::saturating_add); // below the supply

        let grown = self.grown(&block.txs).ok_or(Reject::Full)?;
        check(h.tree == self.roots(&grown), Reject::Tree)?;
        // The merge first: one check, where a false one attached to an honest block would cost every proof's
        // (audit #14).
        check(!merged || proof_ok(Proved::Merge(&shielded, &block.merge)), Reject::Proof)?;
        check(all_hold(&own, &proof_ok), Reject::Proof)?;
        let (mut checks, names): (_, Vec<_>) = (self.checks.clone(), registered.iter().map(|(r, _)| r.1).collect());
        check(checks.take(h.height, &h.id(), &names, &block.reports), Reject::Report)?;
        // Pay follows the least each relay counted through the period, this block's coming the last of it.
        checks.hold(h.height, &registered);
        let bonds = coinbase::bonds(h.height, &registered, &checks);
        let taken = self.taken(block)?;

        let matured = self.maturing.pop_front_if(|(at, ..)| *at == h.height);
        self.maturing.push_back(maturing(&block.coinbase));
        self.spent.extend(&spent);
        let mut r_spent: Vec<_> = t_spent.iter().filter_map(|at| Some((*at, self.relays.remove(at)?))).collect();
        let mut h_spent: Vec<_> = t_spent.iter().filter_map(|at| Some((*at, self.held.remove(at)?))).collect();
        let mut t_spent: Vec<_> = t_spent.into_iter().filter_map(|at| Some((at, self.unspent.remove(&at)?))).collect();
        let wronged = self.forfeit(block, &mut t_spent, &mut h_spent);
        // The treasury's coin that vests here, which no transaction makes (`coinbase::vested`).
        let mut t_made: Vec<(Digest, u32)> = Vec::new();
        // And miners' rewards in the open that mature here (`coinbase::public`), spendable from the next block.
        let treasury = coinbase::vested(h.height).map(|(at, coin)| (at, (coin.value, coin.t_addr)));
        for (at, coin) in treasury.into_iter().chain(matured.iter().flat_map(|(_, _, coins)| coins.iter().copied())) {
            t_made.push(at);
            self.unspent.insert(at, coin);
        }
        // The relays' pay, at a period's end, which no transaction makes either (`coinbase::relay_pay`).
        let pool_in = self.relay_pool + money::relay_share(h.height) + taken; // below the supply
        let (pay, relay_pool) = coinbase::relay_pay(h.height, pool_in, self.bond, &bonds, &checks);
        // Pay is no part of a bond, even where its address happens to be one's; it is held until its release.
        let paid: Vec<(Digest, u32)> = pay.iter().map(|((at, _), _)| *at).collect();
        for ((at, coin), name) in pay {
            t_made.push(at);
            self.unspent.insert(at, (coin.value, coin.t_addr));
            self.held.insert(at, (name, h.height + money::HOLD));
        }
        let r_made = self.made(&block.txs, h.height, &mut r_spent, &t_spent, &mut t_made, &paid);
        let (trees, anchor) = self.planted(grown);
        self.history.push_back((h.time, h.difficulty));
        let past = if self.history.len() > chain::MEDIAN_OF { self.history.pop_front() } else { None };
        // Undoing these blocks need not restore what they set: no block at or below them reads it.
        self.genesis = if h.height == 0 { h.time } else { self.genesis };
        self.anchor = if h.height == chain::ANCHOR { (h.time, h.difficulty) } else { self.anchor };
        let undo = Undo {
            tip: std::mem::replace(&mut self.tip, h.id()),
            trees,
            pools: std::mem::replace(&mut self.pools, pools),
            relay_pool: std::mem::replace(&mut self.relay_pool, relay_pool),
            bond: self.stepped(h.height, &bonds),
            checks: std::mem::replace(&mut self.checks, checks),
            anchor,
            past,
            matured,
            spent,
            t_spent,
            t_made,
            r_spent,
            r_made,
            h_spent,
            h_made: paid,
            wronged,
        };
        self.height += 1;
        Ok(undo)
    }
}

/// Whether `block` keeps to its sizes: `tx::BLOCK` beside the proofs, `tx::PROOFS` of them, and `tx::UNMOVED` for
/// the transactions that move nothing, and `tx::UNMOVED_PROOFS` of their proofs, so a flood of payments cannot hold
/// an old pool's notes back.
fn fits(block: &Block) -> bool {
    let parts = block.parts(false);
    let whole = chain::HEADER + parts.iter().map(|part| 4 + part.len()).sum::<usize>();
    let proofs = block.txs.iter().map(Tx::beside).sum::<usize>() + block.merge.len().saturating_sub(64);
    let unmoved = block.txs.iter().zip(&parts[4..]).filter(|(tx, _)| tx.moves.is_empty());
    let (unmoved, unmoved_proofs) = unmoved
        .fold((0, 0), |(bytes, proofs), (tx, part)| (bytes + 4 + part.len() - tx.beside(), proofs + tx.beside()));
    whole - proofs <= tx::BLOCK
        && proofs <= tx::PROOFS
        && unmoved <= tx::UNMOVED
        && unmoved_proofs <= tx::UNMOVED_PROOFS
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

/// Whether no two of `txs` register one relay's name under different owners: `admitted` judges each against the
/// chain before the block, and cannot see the other (audit #115).
fn one_owner(txs: &[Tx]) -> bool {
    let mut owners = HashMap::new();
    txs.iter().filter_map(|tx| tx.relay.as_ref()).all(|r| *owners.entry(r.name).or_insert(r.owner) == r.owner)
}

/// Whether `relay` rekeys the bond `from` (its name, term's end and owner): carries it on under a new name
/// (`coinbase::carries`), so the old one is registered no longer from the next block.
fn rekeys(from: ([u8; 32], u64, TAddr), relay: &tx::Relay) -> bool {
    coinbase::carries(from, relay) && relay.name != from.0
}

/// The bond among `bonds`, bonds `tx` spends at their own addresses, that `tx` rekeys for `relay`, if it rekeys one.
fn rekeyed_by<'a>(tx: &Tx, relay: &tx::Relay, bonds: &'a [((Digest, u32), Registered)]) -> Option<&'a Registered> {
    let spends = |at: &(Digest, u32)| tx.t_inputs.iter().any(|input| (input.tx, input.index) == *at);
    let rekeyed = bonds.iter().filter(|(at, r)| spends(at) && rekeys((r.0, r.1, r.2), relay)).map(|(_, r)| r);
    rekeyed.max_by_key(|r| (r.4, r.3))
}

/// Of two registrations of one bond's address, the one that had to post more, then the one of the longer term:
/// what an output that comes of both carries. Two whole bonds posted for one name and term at different heights
/// differ in both, and taking whichever a table gave first set nodes apart (audit #171).
fn strictest(a: Registered, b: Registered) -> Registered {
    if (b.4, b.3) > (a.4, a.3) { b } else { a }
}

/// The term of the bond `tx` registers for `relay` and what it had to post, when it is split off one it spends, a
/// channel or a bond raised in place: that bond's, so its weight does not shorten as the term runs and what it must
/// keep does not move with the bond in force.
fn split_of(tx: &Tx, relay: &tx::Relay, spent: &[((Digest, u32), Registered)]) -> Option<(u64, u64)> {
    let bond = |(at, r): &((Digest, u32), Registered)| {
        tx.t_inputs.iter().any(|input| (input.tx, input.index) == *at) && (r.0, r.1) == (relay.name, relay.until)
    };
    spent.iter().filter(|spent| bond(spent)).map(|(_, r)| (r.3, r.4)).max_by_key(|(term, posted)| (*posted, *term))
}

#[cfg(test)]
mod tests {
    use super::*;
    use money::reward as subsidy;
    use note::{Note, send};

    const MINER: keys::Seed = [9; 32];
    /// Deriving an address makes an SLH-DSA key, which is slow; tests that run a maturity's worth of blocks derive it
    /// once.
    static MINER_ADDRESS: std::sync::LazyLock<keys::Address> = std::sync::LazyLock::new(|| keys::address(&MINER, 0));
    const WORK: [u8; 32] = [0; 32]; // meets any difficulty above zero

    type Spoil = (fn(&mut Block), Reject);

    fn time(height: u64) -> u64 {
        1_000_000 + height * chain::TARGET
    }

    /// The transparent coins of `state` that transactions made: all of them but the treasury's.
    fn open(state: &State) -> u64 {
        state.transparent() - (0..state.height()).filter_map(coinbase::vested).map(|(_, coin)| coin.value).sum::<u64>()
    }

    #[test]
    fn a_merged_block_is_proven_by_its_merge_alone() {
        let mut state = State::default();
        for _ in 0..2 {
            let b = block(&state, vec![]);
            state.apply(&b, &WORK, b.header.time, |_| true).unwrap();
        }
        // Two payments and what is transparent between them: the merge is asked of the two, in their order.
        let mut txs = vec![spend(&state, [[1; 64], [2; 64]], 1), spend(&state, [[3; 64], [4; 64]], 2)];
        let ids: Vec<Digest> = txs.iter().map(Tx::id).collect();
        let asked = |asked: Proved<'_>| match asked {
            Proved::Merge(paid, merge) => merge == [7; 100] && paid.iter().map(|(tx, _)| tx.id()).eq(ids.clone()),
            Proved::Tx(..) => false,
        };
        let merged = |txs: &[Tx], merge: Vec<u8>| {
            let mut b = block(&state, txs.iter().map(|tx| Tx::decode(&tx.encode()).unwrap()).collect());
            b.merge = merge;
            b.header.txs = b.txs_root();
            b
        };
        // Invariant: a merged block's payment that keeps a proof is checked by it, and here it is a bad one.
        let own = merged(&txs, vec![7; 100]);
        assert_eq!(state.clone().apply(&own, &WORK, own.header.time, asked).err(), Some(Reject::Proof));
        for tx in &mut txs {
            tx.proof = vec![9; 64];
        }
        // Invariant: without a merge, a payment whose proof is only a hash proves nothing.
        let bare = merged(&txs, vec![]);
        assert_eq!(state.clone().apply(&bare, &WORK, bare.header.time, asked).err(), Some(Reject::Proof));
        let other = merged(&txs, vec![8; 100]);
        assert_eq!(state.clone().apply(&other, &WORK, other.header.time, asked).err(), Some(Reject::Proof));
        let good = merged(&txs, vec![7; 100]);
        // Invariant: the header commits to the merge, and a block is still its header's with the merge as its hash.
        let mut swapped = merged(&txs, vec![7; 100]);
        swapped.merge = vec![8; 100];
        assert_eq!(state.clone().apply(&swapped, &WORK, good.header.time, asked).err(), Some(Reject::Txs));
        let light = Block::decode(&good.light()).unwrap();
        assert_eq!((light.merge.len(), light.txs_root()), (64, good.header.txs));
        assert_eq!(Block::decode(&good.encode()).unwrap().merge, good.merge);
        // Invariant: a block mined with its proofs is still its header's with a merge made later in their place,
        // and only a merge of its payments will do.
        let mut late = merged(&txs, vec![]);
        late.merge = vec![8; 100];
        assert_eq!(state.clone().apply(&late, &WORK, late.header.time, asked).err(), Some(Reject::Proof));
        late.merge = vec![7; 100];
        assert_eq!(late.header.id(), bare.header.id());
        assert!(Block::decode(&late.light()).unwrap().rooted(), "and so it is with the merge as its hash");
        state.clone().apply(&late, &WORK, late.header.time, asked).unwrap();
        state.apply(&good, &WORK, good.header.time, asked).unwrap();
    }

    #[test]
    fn the_treasury_s_coin_vests_at_twice_its_height_and_the_supply_is_the_subsidies() {
        let mut state = State::default();
        let ((id, index), coin) = coinbase::treasury(2).unwrap();
        grow(&mut state, coinbase::vests(2));
        assert_eq!(state.unspent(&id, index), None, "not before it vests");
        let b = block(&state, vec![]);
        let undo = state.apply(&b, &WORK, b.header.time, |_| true).unwrap();
        assert_eq!(state.unspent(&id, index), Some((money::treasury(2), coin.t_addr)));
        let paid: u64 = (1..state.height()).map(money::treasury).sum();
        let vested: u64 = (0..state.height()).filter_map(coinbase::vested).map(|(_, coin)| coin.value).sum();
        assert_eq!((state.transparent(), vested), (2 * money::treasury(1), 2 * money::treasury(1)));
        let held = state.pool() + state.transparent() + state.relay_pool() + paid - vested;
        assert_eq!(held, (1..state.height()).map(money::subsidy).sum::<u64>(), "the rest waits to vest");
        // Invariant: a block taken off takes its coin with it.
        state.undo(undo);
        assert_eq!((state.unspent(&id, index), state.transparent()), (None, money::treasury(1)));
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
        let undo = state.apply(&last, &WORK, last.header.time, |_| true).unwrap();
        assert_eq!(state.unspent(&id, index), Some((due, t_addr)));
        let saved = State::decode(&state.encode()).unwrap();
        assert_eq!(saved.unspent(&id, index), Some((due, t_addr)), "and it is in the snapshot");
        state.undo(undo);
        assert_eq!(state.unspent(&id, index), None);

        let mut over = block(&state, vec![]);
        over.coinbase.public.push(tx::TOutput { value: 1, t_addr });
        assert!(!coinbase::valid(&over.coinbase, 0), "a coin in the open on top of the whole reward");
        over.coinbase.public[0].value = 0;
        assert!(!coinbase::valid(&over.coinbase, 0), "nor one of value 0, though the sum is right");
        assert_eq!(coinbase::Coinbase::decode(&b.coinbase.encode()).map(|c| c.public.len()), Some(1));
    }

    /// The next block on `state`, paying the miner the subsidy plus the transactions' fees.
    fn block(state: &State, txs: Vec<Tx>) -> Block {
        let height = state.height();
        let fees: u64 = txs.iter().map(|tx| tx.fee).sum();
        let mined = money::reward(height);
        let coinbase = coinbase::pay(height, &[(MINER_ADDRESS.clone(), mined + fees)], [1; 32]);
        let header = Header {
            aux: vec![],
            version: VERSION,
            height,
            prev: if height == 0 { chain::GENESIS_PREV } else { state.tip() },
            time: time(height),
            difficulty: state.difficulty(time(height)),
            tree: state.tree_after(&txs).unwrap(),
            txs: [0; 64],
            nonce: 0,
        };
        let mut b = Block { header, coinbase, reports: vec![], wrongs: vec![], txs, merge: vec![] };
        b.header.txs = b.txs_root();
        b
    }

    #[test]
    fn payments_that_move_nothing_carry_at_most_three_quarters_of_a_blocks_proofs() {
        // An unmerged block fills its proofs long before its bytes: a quarter of them stays for moves (E16).
        let state = State::default();
        let paying = |n: u8, proof: usize| {
            let mut tx = spend(&state, [[n; 64], [n + 100; 64]], tx::fee_floor(2));
            tx.proof = vec![1; 64 + proof];
            tx
        };
        let half = tx::UNMOVED_PROOFS / 2;
        assert!(fits(&block(&state, vec![paying(1, half), paying(2, half)])));
        assert!(!fits(&block(&state, vec![paying(1, half), paying(2, half + 1)])));
    }

    fn apply(state: &mut State, b: &Block) -> Result<(), Reject> {
        state.apply(b, &WORK, b.header.time, |_| true).map(drop)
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

    fn spend(state: &State, nullifiers: [[u8; 64]; 2], fee: u64) -> Tx {
        let to = keys::address(&[2; 32], 0);
        let note = |i: u8| Note { value: 1, rho: [i; 64], memo: [0; note::MEMO], lock: None };
        tx::Tx {
            version: tx::VERSION,
            anchor: state.tree().root(),
            not_before: state.height(),
            reveal: [0; 32],
            pool: 0,
            moves: vec![],
            nullifiers: nullifiers.to_vec(),
            outputs: vec![send(&note(nullifiers[0][0]), &to, [3; 32]), send(&note(nullifiers[1][0]), &to, [3; 32])],
            t_inputs: vec![],
            t_outputs: vec![],
            fee,
            proof: vec![1],
            relay: None,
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
        let keys = t_keys(0);
        let input = |&(tx, index): &(Digest, u32)| tx::TInput {
            tx,
            index,
            key: *keys.ml_dsa.verification_key.as_ref(),
            other: keys::t_other(keys),
            signature: [0; keys::T_SIGNATURE],
            shared: None,
            locked: None,
            fallback: None,
            multi: None,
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

    /// Signs every input of `tx` with both of `keys`' keys, as a block wants them since protocol 14.
    fn sign(tx: &mut Tx, keys: &keys::Spend) {
        let id = tx.id();
        let (signature, leave) = (keys::t_sign(keys, &id, [4; 32]), tx::Fallback::sign(keys, &id, [4; 32]));
        for (i, input) in tx.t_inputs.iter_mut().enumerate() {
            (input.signature, input.fallback) = (signature, (i == 0).then(|| leave.clone()));
        }
    }

    /// Checks in which the relay `name` alone passed every check of a whole period and made every report it owed,
    /// and has counted `least` as each block of the period came.
    fn passed(name: [u8; 32], least: u64) -> Checks {
        let (s, one) = (coinbase::checks::STRETCHES.to_le_bytes().repeat(5), 1u64.to_le_bytes());
        let held = [&one[..], &name, &least.to_le_bytes()].concat();
        Checks::decode(&mut &[&[0; 16][..], &one, &name, &s, &held, &[0; 8]].concat()[..]).unwrap()
    }

    /// Grows `state` past the next period's first block and gives the relay `name` a whole period's checks passed
    /// there, with the least it has counted since that block: a relay counts from the first period it is registered
    /// all through (audit #151).
    fn into_next(state: &mut State, name: [u8; 32]) {
        let left = state.height().next_multiple_of(money::WEEK) + 2 - state.height();
        grow(state, left);
        state.checks = passed(name, state.checks.least(&name));
    }

    /// The close of the channel at `channel`, shared by address 0 and address 1 to `until`, into `outs`, both keys
    /// signing: as a relay closes a channel it split off to its own second key.
    fn closed(state: &State, channel: (Digest, u32), until: u64, outs: Vec<tx::TOutput>) -> Tx {
        let mut tx = pay(state, &[channel], outs, 1);
        let (id, receiver) = (tx.id(), t_keys(1));
        let theirs =
            (*receiver.ml_dsa.verification_key.as_ref(), keys::t_other(receiver), keys::t_sign(receiver, &id, [4; 32]));
        let shared = tx::Shared { height: until, receiver: keys::t_address(receiver), second: Some(Box::new(theirs)) };
        (tx.t_inputs[0].shared, tx.t_inputs[0].fallback) = (Some(shared), None);
        tx
    }

    /// A chain with 100 transparent coins at address 0, in output 0 of the returned transaction.
    fn funded() -> (State, Digest) {
        let mut state = State::default();
        grow(&mut state, 2);
        let tx = unshield(&state, 1, vec![pays(100, 0)], 5);
        let id = tx.id();
        next(&mut state, vec![tx]).unwrap();
        (state, id)
    }

    #[test]
    fn coins_cross_between_the_pools_in_the_open() {
        let (mut state, id) = funded();
        let mined = subsidy(1) + subsidy(2);
        assert_eq!((open(&state), state.pool()), (100, mined - 100), "fees stay with the miner's notes");
        assert_eq!(state.unspent(&id, 0), Some((100, keys::t_address(t_keys(0)))));

        let pay_tx = pay(&state, &[(id, 0)], vec![pays(60, 1), pays(30, 0)], 10);
        let paid = pay_tx.id();
        next(&mut state, vec![pay_tx]).unwrap();
        assert_eq!((open(&state), state.pool()), (90, mined + subsidy(3) - 90));
        assert_eq!(state.unspent(&id, 0), None);
        assert_eq!(state.unspent(&paid, 1).unwrap().0, 30);

        // Shielding: address 0's 30 go back into notes. The proof would bind `t_in`; here it is handed to `proof_ok`.
        let mut shield = pay(&state, &[(paid, 1)], vec![], 1);
        let notes = spend(&state, [[8; 64], [9; 64]], 1);
        (shield.nullifiers, shield.outputs, shield.proof) = (notes.nullifiers, notes.outputs, notes.proof);
        sign(&mut shield, t_keys(0));
        let b = block(&state, vec![shield]);
        assert_eq!(
            state.apply(&b, &WORK, b.header.time, |asked| !matches!(asked, Proved::Tx(_, 30))).err(),
            Some(Reject::Proof)
        );
        state.apply(&b, &WORK, b.header.time, |asked| matches!(asked, Proved::Tx(_, 30))).unwrap();
        assert_eq!((open(&state), state.pool()), (60, mined + subsidy(3) + subsidy(4) - 60));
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
            (*keys.ml_dsa.verification_key.as_ref(), keys::t_other(keys));
        sign(&mut thief, keys);
        assert_eq!(refused(&state, thief), Reject::Signature, "another address's key");

        let (a, b) = (pay(&state, &[(id, 0)], vec![pays(90, 1)], 10), pay(&state, &[(id, 0)], vec![pays(95, 1)], 5));
        assert_eq!(next(&mut state.clone(), vec![a, b]), Err(Reject::Unspent), "twice in one block");
        let first = pay(&state, &[(id, 0)], vec![pays(90, 0)], 10);
        let chained = pay(&state, &[(first.id(), 0)], vec![pays(80, 1)], 10);
        assert_eq!(next(&mut state.clone(), vec![first, chained]), Err(Reject::Unspent), "made in this block");

        let honest = pay(&state, &[(id, 0)], vec![pays(90, 1)], 10);
        next(&mut state, vec![honest]).unwrap();
        assert_eq!(refused(&state, pay(&state, &[(id, 0)], vec![pays(90, 1)], 10)), Reject::Unspent, "spent");
    }

    #[test]
    fn a_block_holds_a_fifth_in_transparent_bytes() {
        let mut state = State::default();
        grow(&mut state, 2);
        let before = state.clone();
        let outputs = |nullifier| unshield(&before, nullifier, (0..60_000).map(|_| pays(0, 0)).collect(), 0);
        assert!(2 * outputs(1).transparent() > tx::TRANSPARENT);
        assert_eq!(next(&mut state, vec![outputs(1), outputs(3)]), Err(Reject::Transparent));
        next(&mut state, vec![outputs(1)]).unwrap();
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
            steps.push((before, state.apply(&b, &WORK, b.header.time, |_| true).unwrap()));
        }
        for (before, undo) in steps.into_iter().rev() {
            state.undo(undo);
            assert!(state == before);
        }
    }

    #[test]
    fn block_0_is_the_one_in_the_code_and_valid() {
        let b = genesis();
        let id = b.header.id().iter().fold(String::new(), |id, byte| id + &format!("0x{byte:02x}, "));
        assert_eq!(b.header.id(), chain::GENESIS_ID, "a new block 0 (a reset): its ID in chain::GENESIS_ID is {id}");
        let mut state = State::default();
        state.apply(&b, &WORK, b.header.time, |_| true).unwrap();
        assert!(state.height() == 1 && state.transparent() == 0);
        // No other block 0 is a chain's first, however well formed: here one a second later.
        let mut end = chain::End::new([0; 64], 0, 0, (0, (0, 0)), vec![], [[0; 64]; 2]);
        let later = Header { time: b.header.time + 1, ..b.header.clone() };
        assert!(!end.clone().push(&later, later.time) && end.push(&b.header, b.header.time));
    }

    #[test]
    fn a_block_has_a_size_limit() {
        let mut state = State::default();
        grow(&mut state, 2);
        // Proofs have a limit of their own, beside the block's: for payments that move nothing, three quarters of it.
        let big = |nf| Tx { proof: vec![1; tx::PROOFS / 8], ..spend(&state, [[nf; 64], [nf + 1; 64]], 0) };
        let many = |count: u8| (0..count).map(|at| big(1 + 2 * at)).collect::<Vec<_>>();
        assert_eq!(next(&mut state.clone(), many(7)), Err(Reject::Size));
        next(&mut state.clone(), many(6)).unwrap();
    }

    #[test]
    fn a_state_and_an_undo_are_saved_and_read_back() {
        let (mut state, id) = funded();
        let before = state.clone();
        let b =
            block(&state, vec![pay(&state, &[(id, 0)], vec![pays(95, 1)], 5), spend(&state, [[5; 64], [6; 64]], 0)]);
        let undo = state.apply(&b, &WORK, b.header.time, |_| true).unwrap();
        let bytes = state.encode();
        assert!(State::decode(&bytes) == Some(state.clone()));
        assert!(State::decode(&bytes[1..]).is_none() && State::decode(&[&bytes[..], &[0]].concat()).is_none());
        state.undo(Undo::decode(&undo.encode()).unwrap());
        assert!(state == before);
    }

    #[test]
    fn relay_design_1_2_a_bond_registers_the_relay_and_its_pay_accrues_into_it() {
        fn refused(state: &State, tx: Tx) -> Reject {
            next(&mut state.clone(), vec![tx]).unwrap_err()
        }
        let mut state = State::default();
        grow(&mut state, 50);
        let (name, owner) = ([7; 32], keys::t_address(t_keys(0)));
        let until = state.height() + money::TERM;
        let bond = |until| keys::t_shared(&owner, &keys::relay_receiver(&name), until);
        let register = |state: &State, value, until, t_addr| {
            let relay = tx::Relay { bond: 0, name, owner, until, receiver: None };
            Tx { relay: Some(relay), ..unshield(state, 1, vec![tx::TOutput { value, t_addr }], 1) }
        };
        assert_eq!(refused(&state, register(&state, 0, until, bond(until))), Reject::Relay, "empty");
        assert_eq!(refused(&state, register(&state, money::BOND, until - 1, bond(until - 1))), Reject::Relay, "short");
        assert_eq!(refused(&state, register(&state, money::BOND, until, pays(0, 0).t_addr)), Reject::Relay, "free");
        let tx = register(&state, money::BOND, until, bond(until));
        let (id, before, b) = (tx.id(), state.clone(), block(&state, vec![tx]));
        let undo = state.apply(&b, &WORK, b.header.time, |_| true).unwrap();
        assert_eq!(state.relay(&id, 0), Some((name, money::BOND)));
        assert_eq!(state.relays().collect::<Vec<_>>(), [((id, 0), name)]);
        assert!(State::decode(&state.encode()) == Some(state.clone()));
        let mut undone = state.clone();
        undone.undo(Undo::decode(&undo.encode()).unwrap());
        assert!(undone == before && undone.relay(&id, 0).is_none());
        // The name is its owner's while its term runs: a bond for it under another owner, whose later term would
        // make it the output the relay's pay is reckoned from, is refused, in a later block or the same (audit #115).
        let other = keys::t_address(t_keys(1));
        let taking = |state: &State| {
            let (until, receiver) = (until + 1, keys::relay_receiver(&name));
            let out = tx::TOutput { value: money::BOND, t_addr: keys::t_shared(&other, &receiver, until) };
            let relay = tx::Relay { bond: 0, name, owner: other, until, receiver: None };
            Tx { relay: Some(relay), ..unshield(state, 3, vec![out], 1) }
        };
        assert_eq!(refused(&state, taking(&state)), Reject::Relay, "another owner's bond for the name");
        let both = vec![register(&before, money::BOND, until, bond(until)), taking(&before)];
        assert_eq!(next(&mut before.clone(), both).unwrap_err(), Reject::Relay, "nor in one block");
        next(&mut before.clone(), vec![taking(&before)]).unwrap();
        // Every block sets aside the relays' share, a relay registered or not (protocol 15); a period's end pays at
        // most a 200th of the pool.
        let (end, share) = (before.height().next_multiple_of(money::WEEK), money::relay_share(1));
        let left = end - state.height();
        grow(&mut state, left);
        assert_eq!(state.relay_pool(), (end - 1) * share);
        // The only relay: no one checks it, so it has earned nothing and the pool keeps its pay (audit #65).
        let mut unchecked = state.clone();
        grow(&mut unchecked, 1);
        assert_eq!(unchecked.relay_pool(), end * share);
        state.checks = passed(name, money::BOND); // as if registered all through the period
        grow(&mut state, 1);
        // A bond of the floor's coin at the least term: its yield, which a pool this large pays in full (protocol 15).
        let paid = money::YIELD * money::BOND / 1_000_000;
        let held = coinbase::pay_at(&name, &owner, end);
        assert_eq!(held, bond(end + money::HOLD), "the owner's a quarter after it is earned, whatever the term");
        let at = [&end.to_le_bytes()[..], &id, &0u32.to_le_bytes(), &paid.to_le_bytes(), &held[..]];
        let pay = hash::hash(hash::Tag::RelayPay, &at);
        assert_eq!(state.unspent(&pay, 0), Some((paid, held)), "out of the pool when earned");
        assert_eq!(state.relay(&pay, 0), None, "and no part of the bond");
        assert_eq!(state.relay_pool(), end * share - paid, "the rest stays");
        let left = until - state.height();
        grow(&mut state, left);
        assert_eq!(state.relay(&id, 0), None, "its term is out");
    }

    #[test]
    fn a_proved_wrong_takes_the_pay_still_held_back_into_the_pool_once() {
        use coinbase::wrong::{PLACE, ROUTE, Said};
        let relay = keys::Identity::new([9; 32]);
        let (name, owner) = (keys::node_name(relay.key()), keys::t_address(t_keys(0)));
        let mut state = State::default();
        grow(&mut state, 50);
        let until = state.height() + money::TERM;
        let bond = tx::TOutput { value: money::BOND, t_addr: coinbase::home(&name, until, &owner) };
        let tx = unshield(&state, 1, vec![bond], 1);
        next(&mut state, vec![Tx { relay: Some(tx::Relay { bond: 0, name, owner, until, receiver: None }), ..tx }])
            .unwrap();
        // Paid at the period's end as if it passed every check, and held a quarter.
        let left = state.height().next_multiple_of(money::WEEK) - state.height();
        grow(&mut state, left);
        state.checks = passed(name, money::BOND);
        grow(&mut state, 1);
        let held = state.held_of(&name, state.height());
        assert!(held > 0);
        let at = time(state.height());
        let said = |hub: u16, time: u64| {
            let (bond, place, route) = (([1; 64], 0), [2; PLACE], Box::new([4; ROUTE]));
            let signature = Box::new(relay.notice(&coinbase::wrong::signed(&bond, &place, hub, &route, time), [5; 32]));
            Said { bond, place, hub, route, time, signature }
        };
        let wrong = |taken, time| Wrong { key: Box::new(*relay.key()), said: [said(1, time), said(2, time)], taken };
        let with = |state: &State, wrongs: Vec<Wrong>| {
            let mut b = block(state, vec![]);
            b.wrongs = wrongs;
            b.header.txs = b.txs_root();
            b
        };
        let refused = |state: &State, wrongs| apply(&mut state.clone(), &with(state, wrongs)).unwrap_err();
        assert_eq!(refused(&state, vec![wrong(held - 1, at)]), Reject::Wrong, "taking less than is held");
        assert_eq!(refused(&state, vec![wrong(held, at + chain::FUTURE_LIMIT + 1)]), Reject::Wrong, "dated ahead");
        let mut forged = wrong(held, at);
        forged.said[1].hub = 3;
        assert_eq!(refused(&state, vec![forged]), Reject::Wrong, "a notice changed after signing");
        assert_eq!(refused(&state, vec![wrong(held, at), wrong(held, at - 1)]), Reject::Wrong, "one relay twice");
        let (before, pool, b) = (state.clone(), state.relay_pool(), with(&state, vec![wrong(held, at)]));
        let undo = state.apply(&b, &WORK, b.header.time, |_| true).unwrap();
        assert_eq!(state.held_of(&name, state.height()), 0, "taken");
        assert_eq!(state.relay_pool(), pool + money::relay_share(b.header.height) + held, "back into the pool");
        assert!(state.wronged(&name, at));
        assert_eq!(refused(&state, vec![wrong(0, at)]), Reject::Wrong, "once each");
        assert_eq!(refused(&state, vec![wrong(0, at - 1)]), Reject::Wrong, "nothing left to take (audit #85)");
        assert!(State::decode(&state.encode()) == Some(state.clone()));
        state.undo(Undo::decode(&undo.encode()).unwrap());
        assert!(state == before, "undone, the pay is held again");
    }

    #[test]
    fn relay_design_3_the_hub_opens_each_channel_out_of_the_bond() {
        let mut state = State::default();
        grow(&mut state, 50);
        let (name, owner, receiver) = ([9; 32], keys::t_address(t_keys(0)), keys::t_address(t_keys(1)));
        let until = state.height() + money::TERM;
        let home = coinbase::home(&name, until, &owner);
        let relay = tx::Relay { bond: 0, name, owner, until, receiver: None };
        let tx = unshield(&state, 1, vec![tx::TOutput { value: money::BOND, t_addr: home }], 1);
        let tx = Tx { relay: Some(relay), ..tx };
        let bond = (tx.id(), 0);
        next(&mut state, vec![tx]).unwrap();
        let tx = unshield(&state, 3, vec![tx::TOutput { value: 500, t_addr: home }], 1);
        let gift = (tx.id(), 0);
        next(&mut state, vec![tx]).unwrap();
        assert_eq!(state.relay(&gift.0, 0), Some((name, 500)), "what comes to the bond's address is the bond's");
        let split = |state: &State, back: Vec<tx::TOutput>| {
            let channel = tx::TOutput { value: money::BOND / 2, t_addr: keys::t_shared(&owner, &receiver, until) };
            let mut tx = pay(state, &[bond, gift], std::iter::once(channel).chain(back).collect(), 1);
            for input in &mut tx.t_inputs {
                let receiver = keys::relay_receiver(&name);
                input.shared = Some(tx::Shared { height: until, receiver, second: None });
            }
            tx.relay = Some(tx::Relay { receiver: Some(receiver), ..relay });
            sign(&mut tx, t_keys(0));
            tx
        };
        let rest = money::BOND / 2 + 500 - 1;
        let refused = |back| next(&mut state.clone(), vec![split(&state, back)]).unwrap_err();
        let out = |value, t_addr| tx::TOutput { value, t_addr };
        assert_eq!(refused(vec![out(rest, owner)]), Reject::Relay, "taken out of the bond");
        assert_eq!(refused(vec![out(rest - 1, home), out(1, owner)]), Reject::Relay, "a coin taken out");
        let tx = split(&state, vec![out(rest, home)]);
        let id = tx.id();
        next(&mut state, vec![tx]).unwrap();
        assert_eq!(state.relay(&id, 0), Some((name, money::BOND / 2)), "the channel");
        assert_eq!(state.relay(&id, 1), Some((name, rest)), "the bond, less the fee");
        assert_eq!(state.relays().count(), 1, "one relay");
    }

    #[test]
    fn a_bond_is_raised_in_place_and_renewed_into_a_new_term_and_never_freed_before_its_end() {
        let mut state = State::default();
        grow(&mut state, 50);
        let (name, owner) = ([6; 32], keys::t_address(t_keys(0)));
        let until = state.height() + money::TERM;
        let home = coinbase::home(&name, until, &owner);
        let relay = tx::Relay { bond: 0, name, owner, until, receiver: None };
        let tx = unshield(&state, 1, vec![tx::TOutput { value: money::BOND, t_addr: home }], 1);
        let tx = Tx { relay: Some(relay), ..tx };
        let bond = (tx.id(), 0);
        next(&mut state, vec![tx]).unwrap();
        let posted = state.height();
        assert_eq!(
            state.relays_since().collect::<Vec<_>>(),
            [(name, posted)],
            "registered since the block it was posted"
        );
        let tx = unshield(&state, 3, vec![tx::TOutput { value: 5, t_addr: keys::t_address(t_keys(0)) }], 1);
        let more = (tx.id(), 0);
        next(&mut state, vec![tx]).unwrap();
        // The owner spends the bond alone before its term, as a split does.
        let spend = |state: &State, inputs: &[(Digest, u32)], outs: Vec<tx::TOutput>, relay: Option<tx::Relay>| {
            let mut tx = pay(state, inputs, outs, 1);
            let receiver = keys::relay_receiver(&name);
            tx.t_inputs[0].shared = Some(tx::Shared { height: until, receiver, second: None });
            tx.relay = relay;
            sign(&mut tx, t_keys(0));
            tx
        };
        let out = |value, t_addr| tx::TOutput { value, t_addr };
        let refused = |state: &State, tx| next(&mut state.clone(), vec![tx]).unwrap_err();
        assert_eq!(
            refused(&state, spend(&state, &[bond], vec![out(money::BOND - 1, owner)], None)),
            Reject::Relay,
            "freed"
        );
        let mut as_fee = spend(&state, &[bond], vec![out(money::BOND / 2, home)], None);
        as_fee.fee = money::BOND / 2 + 4;
        sign(&mut as_fee, t_keys(0));
        assert_eq!(refused(&state, as_fee), Reject::Relay, "freed as fee to a miner (audit #84)");
        // Raised in place: more at the same address, the same term, its weight kept.
        let raised = spend(&state, &[bond, more], vec![out(money::BOND + 4, home)], None);
        let bond = (raised.id(), 0);
        next(&mut state, vec![raised]).unwrap();
        assert_eq!(state.relay(&bond.0, 0), Some((name, money::BOND + 4)), "raised");
        assert_eq!(state.relays[&bond].3, money::TERM, "the term chosen when it was posted");
        // Renewed: into a new bond whose term ends a year on, weighing 2 from its first block.
        let later = state.height() + 2 * money::TERM;
        let new = coinbase::home(&name, later, &owner);
        let renew = |until, to| Some(tx::Relay { until, ..relay }).map(|r| (r, to));
        let (r, to) = renew(until - 1, coinbase::home(&name, until - 1, &owner)).unwrap();
        assert_eq!(
            refused(&state, spend(&state, &[bond], vec![out(money::BOND + 3, to)], Some(r))),
            Reject::Relay,
            "sooner"
        );
        let other = tx::Relay { owner: keys::t_address(t_keys(1)), until: later, ..relay };
        let elsewhere = coinbase::home(&name, later, &other.owner);
        let tx = spend(&state, &[bond], vec![out(money::BOND + 3, elsewhere)], Some(other));
        assert_eq!(refused(&state, tx), Reject::Relay, "to another owner");
        let (r, to) = renew(later, new).unwrap();
        let tx = spend(&state, &[bond], vec![out(money::BOND + 3, to)], Some(r));
        let renewed = (tx.id(), 0);
        next(&mut state, vec![tx]).unwrap();
        assert_eq!(state.relay(&renewed.0, 0), Some((name, money::BOND + 3)), "the relay stands without a gap");
        let term = state.relays[&renewed].3;
        assert!(term >= 2 * money::TERM - 1 && coinbase::weight(term) == 2_000, "a year's weight");
        assert_eq!(
            state.relays_since().collect::<Vec<_>>(),
            [(name, posted)],
            "a renewal keeps the name's first height"
        );
    }

    #[test]
    fn relay_design_1_3_a_whole_bond_stays_a_relay_through_its_splits() {
        let mut state = State::default();
        grow(&mut state, 50);
        let (name, owner, receiver) = ([8; 32], keys::t_address(t_keys(0)), keys::t_address(t_keys(1)));
        let until = state.height() + money::TERM + 2;
        let bond = tx::Relay { bond: 0, name, owner, until, receiver: None };
        let home = coinbase::home(&name, until, &owner);
        let post = |state: &State, relay: tx::Relay, value, t_addr| Tx {
            relay: Some(relay),
            ..unshield(state, 1, vec![tx::TOutput { value, t_addr }], 1)
        };
        let half = post(&state, bond, money::BOND / 2, home);
        assert_eq!(next(&mut state.clone(), vec![half]), Err(Reject::Relay), "half a bond");
        let channel = tx::Relay { receiver: Some(receiver), ..bond };
        let alone = post(&state, channel, money::BOND, keys::t_shared(&owner, &receiver, until));
        assert_eq!(next(&mut state.clone(), vec![alone]), Err(Reject::Relay), "a channel out of no bond");
        let tx = post(&state, bond, money::BOND, home);
        let mut from = (tx.id(), 0);
        next(&mut state, vec![tx]).unwrap();
        // A split puts `opened` in a channel and leaves the rest at the bond's address, less a fee of one.
        let split = |state: &State, from: (Digest, u32), opened: u64| {
            let left = state.relay(&from.0, from.1).unwrap().1 - opened - 1;
            let out = |value, t_addr| tx::TOutput { value, t_addr };
            let outputs = vec![out(opened, keys::t_shared(&owner, &receiver, until)), out(left, home)];
            let mut tx = pay(state, &[from], outputs, 1);
            for input in &mut tx.t_inputs {
                let receiver = keys::relay_receiver(&name);
                input.shared = Some(tx::Shared { height: until, receiver, second: None });
            }
            tx.relay = Some(channel);
            sign(&mut tx, t_keys(0));
            tx
        };
        // Each split pays its fee out of the bond, which then holds less than a whole bond: still the relay.
        for _ in 0..2 {
            let tx = split(&state, from, money::BOND / 40);
            from = (tx.id(), 1);
            next(&mut state, vec![tx]).unwrap();
            assert_eq!(state.relays().count(), 1, "a split with its fee keeps the relay");
        }
        // Audit #149 as the owner decided it (release 9): what the relay's own channels hold counts with its bond's
        // address while they are open, so a relay with nearly all its bond in channels stays registered and is paid
        // on the whole.
        let (held, kept) = (state.relay(&from.0, from.1).unwrap().1, coinbase::kept(state.relays[&from].4));
        assert_eq!(kept, money::BOND / 2, "what it had to post is kept through its splits");
        let tx = split(&state, from, held - 2);
        let channel = (tx.id(), 0);
        next(&mut state, vec![tx]).unwrap();
        let counted = money::BOND - 3;
        let counts = |state: &State| state.registered().iter().map(|(_, counted)| *counted).collect::<Vec<_>>();
        assert_eq!(counts(&state), [counted], "one coin at its address, the rest in its channels, less three fees");
        into_next(&mut state, name);
        grow(&mut state, money::WEEK - 1);
        let whole = money::YIELD * coinbase::weight(state.relays[&channel].3) * counted / 1_000_000_000;
        assert_eq!(state.held_of(&name, state.height()), whole, "paid on the whole");
        // Its channel to its own second key closed, those coins count no more from that block: the coin at its
        // bond's address and the two small channels are under half.
        let close = closed(&state, channel, until, vec![tx::TOutput { value: held - 3, t_addr: owner }]);
        next(&mut state, vec![close]).unwrap();
        assert_eq!(state.relays().count(), 0, "closed to itself, it is no relay");
    }

    #[test]
    fn a_channel_a_payer_opens_to_a_relay_is_no_part_of_its_bond() {
        let mut state = State::default();
        grow(&mut state, 50);
        let (name, owner, payer) = ([7; 32], keys::t_address(t_keys(0)), keys::t_address(t_keys(1)));
        let until = state.height() + money::TERM;
        let (outs, relay) = bond_of(name, until, money::BOND);
        let tx = Tx { relay, ..unshield(&state, 1, outs, 1) };
        next(&mut state, vec![tx]).unwrap();
        // A payer's channel to the relay, and coins paid to the address a channel of the relay's own would have.
        let out = |t_addr| tx::TOutput { value: money::BOND, t_addr };
        let outs = vec![out(keys::t_shared(&payer, &owner, until)), out(keys::t_shared(&owner, &payer, until))];
        let tx = unshield(&state, 3, outs, 1);
        let id = tx.id();
        next(&mut state, vec![tx]).unwrap();
        assert_eq!((state.relay(&id, 0), state.relay(&id, 1)), (None, None));
        assert_eq!(state.registered().iter().map(|(_, counted)| *counted).collect::<Vec<_>>(), [money::BOND]);
    }

    #[test]
    fn a_bond_raised_for_a_periods_last_block_earns_on_the_half_held_through_it() {
        let mut state = State::default();
        grow(&mut state, 50);
        let (name, owner, receiver) = ([6; 32], keys::t_address(t_keys(0)), keys::t_address(t_keys(1)));
        let until = state.height() + money::TERM;
        let (home, out) = (coinbase::home(&name, until, &owner), |value, t_addr| tx::TOutput { value, t_addr });
        let (outs, relay) = bond_of(name, until, money::BOND);
        let tx = Tx { relay, ..unshield(&state, 1, outs, 1) };
        let bond = (tx.id(), 0);
        next(&mut state, vec![tx]).unwrap();
        // Half taken out through a channel to its own second key, split off and closed at once.
        let opened = out(money::BOND / 2 - 2, keys::t_shared(&owner, &receiver, until));
        let mut split = pay(&state, &[bond], vec![opened, out(money::BOND / 2 + 1, home)], 1);
        let shared = tx::Shared { height: until, receiver: keys::relay_receiver(&name), second: None };
        (split.t_inputs[0].shared, split.relay) =
            (Some(shared), Some(tx::Relay { receiver: Some(receiver), ..relay.unwrap() }));
        sign(&mut split, t_keys(0));
        let channel = (split.id(), 0);
        next(&mut state, vec![split]).unwrap();
        let close = closed(&state, channel, until, vec![out(money::BOND / 2 - 3, owner)]);
        next(&mut state, vec![close]).unwrap();
        let half = money::BOND / 2 + 1;
        let counts = |state: &State| state.registered().iter().map(|(_, counted)| *counted).collect::<Vec<_>>();
        assert_eq!(counts(&state), [half], "half held, and still the relay");
        let coin = unshield(&state, 3, vec![pays(money::BOND / 2 + 1, 0)], 1);
        let coin = (coin.id(), next(&mut state, vec![coin]).map(|()| 0).unwrap());
        into_next(&mut state, name);
        // The other half brought back for the period's last block.
        let end = state.height().next_multiple_of(money::WEEK);
        let left = end - 1 - state.height();
        grow(&mut state, left);
        let raised = pay(&state, &[coin], vec![out(money::BOND / 2, home)], 1);
        next(&mut state, vec![raised]).unwrap();
        assert_eq!(counts(&state), [half + money::BOND / 2], "as the period's last block comes");
        grow(&mut state, 1);
        assert_eq!(state.held_of(&name, state.height()), money::YIELD * half / 1_000_000, "paid on the half");
    }

    /// The bond of the relay `[5; 32]` at address 0 to `until`, with a coin that came to its address, a channel split
    /// off it and another owner's relay `[3; 32]`, some blocks on and the bond in force moved since it was posted.
    /// Returns the bond's two coins at its address, what they hold together, and `until`.
    fn rekeyable() -> (State, [(Digest, u32); 2], u64, u64) {
        let mut state = State::default();
        grow(&mut state, 50);
        let (name, owner, receiver) = ([5; 32], keys::t_address(t_keys(0)), keys::t_address(t_keys(1)));
        let until = state.height() + money::TERM;
        let home = coinbase::home(&name, until, &owner);
        let post = |state: &State, nf, relay: tx::Relay| {
            let to = coinbase::home(&relay.name, relay.until, &relay.owner);
            Tx { relay: Some(relay), ..unshield(state, nf, vec![tx::TOutput { value: money::BOND, t_addr: to }], 1) }
        };
        let tx = post(&state, 1, tx::Relay { bond: 0, name, owner, until, receiver: None });
        let bond = (tx.id(), 0);
        next(&mut state, vec![tx]).unwrap();
        let tx = unshield(&state, 3, vec![tx::TOutput { value: 500, t_addr: home }], 1);
        let gift = (tx.id(), 0);
        next(&mut state, vec![tx]).unwrap();
        let other = tx::Relay { bond: 0, name: [3; 32], owner: receiver, until: until + 10, receiver: None };
        let other = post(&state, 5, other);
        next(&mut state, vec![other]).unwrap();
        let channel = tx::TOutput { value: 1_000, t_addr: keys::t_shared(&owner, &receiver, until) };
        let rest = tx::TOutput { value: money::BOND - 1_001, t_addr: home };
        let relay = Some(tx::Relay { bond: 0, name, owner, until, receiver: Some(receiver) });
        let tx = rekeyed(&state, &[bond], (name, until), vec![channel, rest], relay, t_keys(0));
        let bond = (tx.id(), 1);
        next(&mut state, vec![tx]).unwrap();
        grow(&mut state, 5);
        state.bond = 2 * money::BOND;
        (state, [bond, gift], money::BOND - 1_001 + 500, until)
    }

    /// A spend of the bond coins `from` of the relay `old` to the term's end `until` by the key `keys`, before its
    /// term, as a split, a renewal or a rekey is, into `outs` for `relay`.
    fn rekeyed(
        state: &State,
        from: &[(Digest, u32)],
        (old, until): ([u8; 32], u64),
        outs: Vec<tx::TOutput>,
        relay: Option<tx::Relay>,
        keys: &keys::Spend,
    ) -> Tx {
        let mut tx = pay(state, from, outs, 1);
        for input in &mut tx.t_inputs {
            input.shared = Some(tx::Shared { height: until, receiver: keys::relay_receiver(&old), second: None });
        }
        tx.relay = relay;
        sign(&mut tx, keys);
        tx
    }

    /// A bond of `value` for the relay `name` to `until` under address 0, and its registration.
    #[test]
    fn audit_171_a_coin_come_home_to_two_bonds_carries_the_stricter_on_every_node() {
        let mut state = State::default();
        grow(&mut state, 50);
        let (name, until) = ([4; 32], state.height() + money::TERM + 10);
        let (outs, relay) = bond_of(name, until, money::BOND);
        let longer = until - state.height();
        let bond = Tx { relay, ..unshield(&state, 1, outs, 1) };
        next(&mut state, vec![bond]).unwrap();
        grow(&mut state, 5);
        // A second whole bond for the same name and term's end, posted later: its term is shorter.
        let (outs, relay) = bond_of(name, until, money::BOND);
        let bond = Tx { relay, ..unshield(&state, 3, outs, 1) };
        next(&mut state, vec![bond]).unwrap();
        let home = coinbase::home(&name, until, &keys::t_address(t_keys(0)));
        for nullifier in [5, 7, 9, 11] {
            let coin = unshield(&state, nullifier, vec![tx::TOutput { value: 1, t_addr: home }], 1);
            let at = (coin.id(), 0);
            next(&mut state, vec![coin]).unwrap();
            assert_eq!(state.relays[&at].3, longer, "the longer term, whichever its table gave first");
        }
    }

    fn bond_of(name: [u8; 32], until: u64, value: u64) -> (Vec<tx::TOutput>, Option<tx::Relay>) {
        let owner = keys::t_address(t_keys(0));
        let out = tx::TOutput { value, t_addr: coinbase::home(&name, until, &owner) };
        (vec![out], Some(tx::Relay { bond: 0, name, owner, until, receiver: None }))
    }

    #[test]
    fn relay_design_h3_a_rekey_is_the_owner_s_alone_and_takes_the_whole_bond_on() {
        let (state, both, all, until) = rekeyable();
        let (old, owner) = (([5; 32], until), keys::t_address(t_keys(0)));
        let refused = |tx| next(&mut state.clone(), vec![tx]).unwrap_err();
        let (outs, relay) = bond_of([4; 32], until, all - 1);
        let tx = rekeyed(&state, &both, old, outs, relay, t_keys(1));
        assert_eq!(refused(tx), Reject::Signature, "anyone but the owner, the relay's own key among them");
        let (outs, relay) = bond_of([4; 32], until, money::BOND - 1_002);
        let tx = rekeyed(&state, &both[..1], old, outs, relay, t_keys(0));
        assert_eq!(refused(tx), Reject::Relay, "a coin left at the old name's address keeps it a relay");
        let (mut outs, relay) = bond_of([4; 32], until, all - 2);
        outs.push(tx::TOutput { value: 1, t_addr: coinbase::home(&old.0, until, &owner) });
        assert_eq!(refused(rekeyed(&state, &both, old, outs, relay, t_keys(0))), Reject::Relay, "nor one paid back");
        let (mut outs, relay) = bond_of([4; 32], until, all - 2);
        outs.push(tx::TOutput { value: 1, t_addr: owner });
        assert_eq!(refused(rekeyed(&state, &both, old, outs, relay, t_keys(0))), Reject::Relay, "a coin taken out");
        let (outs, relay) = bond_of([4; 32], until - 1, all - 1);
        assert_eq!(refused(rekeyed(&state, &both, old, outs, relay, t_keys(0))), Reject::Relay, "sooner");
        let (outs, relay) = bond_of([3; 32], until, all - 1);
        let tx = rekeyed(&state, &both, old, outs, relay, t_keys(0));
        assert_eq!(refused(tx), Reject::Relay, "to a name another owner holds");
    }

    #[test]
    fn relay_design_h3_the_owner_rekeys_or_revokes_a_relay_from_the_next_block() {
        let (mut state, both, all, until) = rekeyable();
        let (name, owner, new) = ([5; 32], keys::t_address(t_keys(0)), [4; 32]);
        // From the next block the old name is no relay, its channel no part of one, and a coin paid to its address in
        // the same block not its bond; the new name keeps what the bond had to post, and its term starts again.
        let (outs, relay) = bond_of(new, until, all - 1);
        let tx = rekeyed(&state, &both, (name, until), outs, relay, t_keys(0));
        let (at, height, before) = ((tx.id(), 0), state.height(), state.clone());
        let late = unshield(&state, 7, vec![tx::TOutput { value: 9, t_addr: coinbase::home(&name, until, &owner) }], 1);
        let late_id = late.id();
        let b = block(&state, vec![tx, late]);
        let undo = state.apply(&b, &WORK, b.header.time, |_| true).unwrap();
        assert_eq!(state.relays().map(|(_, name)| name).collect::<Vec<_>>(), [[3; 32], new]);
        assert!(!state.relays.values().any(|r| r.0 == name), "the old name and its channel are gone");
        assert_eq!(state.relay(&late_id, 0), None);
        assert_eq!((state.relays[&at].3, state.relays[&at].4), (until - height, money::BOND));
        let since = state.relays_since().find(|(relay, _)| *relay == new).map(|(_, since)| since);
        assert_eq!(since, Some(state.height()), "a new name is registered from the rekey, a new place on the ring");
        assert!(State::decode(&state.encode()) == Some(state.clone()));
        let mut undone = state.clone();
        undone.undo(Undo::decode(&undo.encode()).unwrap());
        assert!(undone == before);
        // Revoked: moved to a name no lasting key hashes to, so no node signs for it; its coins stay a bond to the
        // term's end.
        let dead = coinbase::revoked(&at);
        let (outs, relay) = bond_of(dead, until, all - 2);
        let tx = rekeyed(&state, &[at], (new, until), outs, relay, t_keys(0));
        let at = (tx.id(), 0);
        next(&mut state, vec![tx]).unwrap();
        assert!(state.relays().count() == 2 && state.relays().any(|(_, of)| of == dead) && dead != new);
        assert_eq!(state.unspent(&at.0, 0), Some((all - 2, coinbase::home(&dead, until, &owner))));
        let freed =
            rekeyed(&state, &[at], (dead, until), vec![tx::TOutput { value: all - 3, t_addr: owner }], None, t_keys(0));
        assert_eq!(next(&mut state.clone(), vec![freed]), Err(Reject::Relay), "not freed before its term");
        // And the owner moves it again, to a real name.
        let (outs, relay) = bond_of([2; 32], until, all - 3);
        let tx = rekeyed(&state, &[at], (dead, until), outs, relay, t_keys(0));
        next(&mut state, vec![tx]).unwrap();
        assert_eq!(state.relays().map(|(_, name)| name).collect::<Vec<_>>(), [[2; 32], [3; 32]]);
        let left = until - state.height();
        grow(&mut state, left);
        assert_eq!(state.relays().map(|(_, name)| name).collect::<Vec<_>>(), [[3; 32]], "its term is out");
    }

    #[test]
    fn a_block_goes_over_the_wire_and_back() {
        let mut state = State::default();
        grow(&mut state, 2);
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
        grow(&mut state, 2);
        let all = state.pool();
        assert_eq!(next(&mut state.clone(), vec![unshield(&state, 1, vec![pays(all, 0)], 1)]), Err(Reject::Pool));
        let most = unshield(&state, 1, vec![pays(all - 1, 0)], 1);
        next(&mut state, vec![most]).unwrap();
        assert_eq!((open(&state), state.pool()), (all - 1, subsidy(3) + 1));
    }

    #[test]
    fn a_chain_grows() {
        let mut state = State::default();
        grow(&mut state, 3);
        assert_eq!(state.height(), 3);
        assert_eq!(state.pool(), subsidy(1) + subsidy(2));
    }

    #[test]
    fn bad_headers_are_refused_and_change_nothing() {
        let mut state = State::default();
        grow(&mut state, 2);
        state.genesis += 20 * chain::RAMP; // twenty half-lives behind: a difficulty `[0xff; 32]` work cannot meet
        let good = block(&state, vec![]);
        let cases: [Spoil; 7] = [
            (|b| b.header.version = 2, Reject::Version),
            (|b| b.header.height += 1, Reject::Height),
            (|b| b.header.prev = [7; 64], Reject::Prev),
            (|b| b.header.time = 0, Reject::Time),
            (|b| b.header.difficulty += 1, Reject::Difficulty),
            (|b| b.header.txs = [7; 64], Reject::Txs),
            (|b| b.header.tree = [7; 64], Reject::Tree),
        ];
        for (spoil, why) in cases {
            let mut bad = block(&state, vec![]);
            spoil(&mut bad);
            let before = (state.height(), state.tip(), state.pool());
            assert_eq!(apply(&mut state, &bad), Err(why));
            assert_eq!((state.height(), state.tip(), state.pool()), before);
        }
        assert_eq!(state.apply(&good, &[0xff; 32], good.header.time, |_| true).err(), Some(Reject::Work));
        let early = state.apply(&good, &WORK, good.header.time - 10_000, |_| true);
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
        let mut state = State::default();
        grow(&mut state, money::MATURITY);
        assert_eq!(state.tree().size(), 0, "a maturity's worth of rewards, none in the tree yet");
        grow(&mut state, 1);
        assert_eq!(state.tree().size(), 1, "block 200 brings in genesis's (zero-value) reward");
        grow(&mut state, 1);
        assert_eq!(state.tree().size(), 2, "block 201 brings in block 1's");
        assert_eq!(state.maturing.len(), usize::try_from(money::MATURITY).unwrap());
    }

    #[test]
    fn nullifiers_are_spent_once() {
        let mut state = State::default();
        grow(&mut state, 2);
        let tx = spend(&state, [[1; 64], [2; 64]], 10);
        next(&mut state, vec![tx]).unwrap();
        assert_eq!(state.tree().size(), 2);
        let again = spend(&state, [[2; 64], [3; 64]], 10);
        assert_eq!(next(&mut state, vec![again]), Err(Reject::Spent));
        let (a, b) = (spend(&state, [[4; 64], [5; 64]], 1), spend(&state, [[5; 64], [6; 64]], 1));
        assert_eq!(next(&mut state, vec![a, b]), Err(Reject::Spent), "twice in one block");
    }

    #[test]
    fn transaction_rules() {
        let mut state = State::default();
        grow(&mut state, 2);
        let mut old_anchor = spend(&state, [[1; 64], [2; 64]], 1);
        old_anchor.anchor = [7; 64];
        assert_eq!(next(&mut state, vec![old_anchor]), Err(Reject::Anchor));
        let mut early = spend(&state, [[1; 64], [2; 64]], 1);
        early.not_before = state.height() + 1;
        assert_eq!(next(&mut state, vec![early]), Err(Reject::Early));
        let tx = spend(&state, [[1; 64], [2; 64]], 1);
        let b = block(&state, vec![tx]);
        assert_eq!(state.apply(&b, &WORK, b.header.time, |_| false).err(), Some(Reject::Proof));
    }

    /// A spend from `pool` that moves `value` to the newest, anchored on that pool's root now.
    fn moving(state: &State, pool: u32, nf: u8, value: u64, fee: u64) -> Tx {
        let mut tx = spend(state, [[nf; 64], [nf + 1; 64]], fee);
        (tx.pool, tx.anchor) = (pool, state.tree_of(pool).unwrap().root());
        let note = Note { value, rho: tx::moved_rho(&tx.nullifiers[0], 0), memo: [0; note::MEMO], lock: None };
        let (output, inner, inner2) = note::seal(&note, &MINER_ADDRESS, [4; 32]);
        tx.moves = vec![tx::Minted { value, inner, inner2, output }];
        tx
    }

    #[test]
    fn a_pool_a_period_each_with_its_tree_and_balance() {
        let (mut state, period) = (State::default(), money::PERIOD);
        grow(&mut state, period);
        let first: u64 = (0..period).map(subsidy).sum();
        assert_eq!(state.pools(), [first]);
        let before = state.clone();
        let b = block(&state, vec![]);
        let undo = state.apply(&b, &WORK, b.header.time, |_| true).unwrap();
        assert_eq!(state.pools(), [first, subsidy(period)], "a new pool, its first reward in it");
        assert!(State::decode(&state.encode()).is_some_and(|read| read == state), "saved with every pool");
        state.undo(undo);
        assert!(state == before, "a block that began a pool is taken off whole");
        grow(&mut state, 1);
        // The pool before still pays and is paid in the open; its anchor is its root now.
        let mut paid = moving(&state, 0, 1, 5, 1);
        (paid.moves, paid.t_outputs) = (vec![], vec![pays(3, 0)]);
        next(&mut state, vec![paid]).unwrap();
        grow(&mut state, period);
        // Two periods on, pool 0 is old: only moves and the fee leave it, though notes still come to it.
        let mut out = moving(&state, 0, 3, 5, 1);
        out.t_outputs = vec![pays(3, 0)];
        assert_eq!(next(&mut state.clone(), vec![out]), Err(Reject::Aged));
        let mut wrong = moving(&state, 0, 3, 5, 1);
        wrong.moves[0].value = 6;
        assert_eq!(next(&mut state.clone(), vec![wrong]), Err(Reject::Move), "a move opens to its value");
        let here = money::pool_at(state.height());
        let within = moving(&state, here, 5, 1, 1);
        assert_eq!(next(&mut state.clone(), vec![within]), Err(Reject::Move), "no move within the newest pool");
        let held = state.pools()[0];
        let greedy = moving(&state, 0, 3, held, 1);
        assert_eq!(next(&mut state.clone(), vec![greedy]), Err(Reject::Pool), "no pool goes below zero");
        let newest = state.pools()[2];
        let out = moving(&state, 0, 3, held - 1, 1);
        next(&mut state, vec![out]).unwrap();
        let reward = subsidy(state.height() - 1) + 1;
        assert_eq!((state.pools()[0], state.pools()[2]), (0, newest + held - 1 + reward));
        assert_eq!(state.tree_of(2).unwrap().size(), 1, "the moved note in the newest tree");
    }

    #[test]
    fn the_pool_cannot_pay_out_more_than_it_holds() {
        let mut state = State::default();
        grow(&mut state, 2);
        let forged = spend(&state, [[1; 64], [2; 64]], state.pool() + 1);
        assert_eq!(next(&mut state, vec![forged]), Err(Reject::Pool));
        let honest = spend(&state, [[1; 64], [2; 64]], state.pool());
        next(&mut state, vec![honest]).unwrap();
    }
}

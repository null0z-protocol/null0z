//! The chain's state and the one function that changes it, `apply` (spec: "Blocks", "Consensus", "Coinbase",
//! "One pool", "Proof versions"). A block is checked against every rule before anything changes, so a rejected block leaves the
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
use coinbase::bonds::{Held, Return};
pub use coinbase::checks::Report;
pub use coinbase::wrong::Wrong;
use coinbase::{Bonds, Checks, Coinbase, Registry};
use hash::{Digest, Tag, hash};
use keys::TAddr;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use tree::Tree;
use tx::{Asset, Entry, Paid, Proved, Token, Tx};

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
    /// A transparent input without its owner's key and signature, or a contract's code that says no: as a signature
    /// does, it holds for the transaction whatever the tip, so a node that is handed one drops who handed it.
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
    /// A bond posted below the bond in force, or under a name a live one has; or a change of a bond that is not the
    /// chain's, or without a coin of its owner's spent (`coinbase::Bonds::admits`).
    Relay,
    /// A wrong that proves nothing, is too old, was proved before, or takes back other than the relay's pay held.
    Wrong,
    /// A block that carries a merge while [`MERGES`] is off.
    Merged,
    /// A transaction that carries tokens or objects below `tx::ASSETS_FROM`; or that spends a coin that carries
    /// something with a shielded part or a bond; or that makes, changes or destroys
    /// an issuer's without spending a coin of the issuer's.
    Asset,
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
    pools: Vec<u64>,
    window: Window,
    relay_pool: u64,
    bond: u64,
    checks: Checks,
    anchor: Option<Vec<(u32, Digest)>>,
    past: Option<(u64, u64)>,
    /// The block's ID that left the ones code reads.
    unseen: Option<Digest>,
    matured: Option<Maturing>,
    spent: HashSet<Digest>,
    t_spent: Vec<((Digest, u32), (u64, TAddr))>,
    t_made: Vec<(Digest, u32)>,
    /// What the outputs the block spent carried, and how much of each token it changed there was before.
    carried: Vec<((Digest, u32), Asset)>,
    supply: Vec<(Token, u128)>,
    bonds: Vec<(Entry, Option<Held>)>,
    returned: Vec<Return>,
    wronged: Vec<Wronged>,
}

/// A wrong proved: the relay's name and the time of its notices.
type Wronged = ([u8; 32], u64);

/// What a block's coinbase leaves to mature.
#[derive(Clone, PartialEq, Eq)]
struct Maturing {
    /// The height it is due at.
    at: u64,
    /// The commitments of its notes, which enter the pool that is newest then.
    notes: Vec<Digest>,
    /// What those notes hold together, which enters that pool with them.
    value: u64,
    /// The miners' coins in the open.
    coins: Vec<((Digest, u32), (u64, TAddr))>,
}

impl Maturing {
    fn of(coinbase: &Coinbase) -> Maturing {
        let coins = coinbase::public(coinbase).into_iter().map(|(at, out)| (at, (out.value, out.t_addr)));
        Maturing {
            at: coinbase::matures_at(coinbase.height),
            notes: coinbase.rewards.iter().map(|reward| reward.output.cm).collect(),
            value: noted(coinbase),
            coins: coins.collect(),
        }
    }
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
    let fee = tx.fee.saturating_sub(FREE * tx.floor());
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
    /// The roots each of the last `ANCHORS` blocks left, of the pools it changed and the newest.
    anchors: VecDeque<Vec<(u32, Digest)>>,
    spent: HashSet<Digest>,
    maturing: VecDeque<Maturing>,
    genesis: u64,
    anchor: (u64, u64),
    history: VecDeque<(u64, u64)>,
    /// The IDs of the last blocks, the tip's last, at most `contract::PAST` of them: what code reads.
    seen: VecDeque<Digest>,
    /// What each pool holds, by public accounting.
    pools: Vec<u64>,
    window: Window,
    unspent: HashMap<(Digest, u32), (u64, TAddr)>,
    /// What unspent outputs carry beside their coins, and how much of each token there is.
    carried: HashMap<(Digest, u32), Asset>,
    supply: HashMap<Token, u128>,
    relays: Registry,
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
            seen: VecDeque::new(),
            pools: vec![0],
            window: Window::default(),
            unspent: HashMap::new(),
            carried: HashMap::new(),
            supply: HashMap::new(),
            relays: Registry::default(),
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

    /// The window the next block is in, with `minted` new coins of its own.
    fn window_at(&self, minted: u64) -> Window {
        let begins = self.height.is_multiple_of(money::WINDOW);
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

    /// The tokens `tx` makes or destroys, each with the amounts its inputs carried and its outputs carry.
    fn changes(&self, tx: &Tx) -> (Vec<(Token, u128, u128)>, BTreeSet<TAddr>) {
        let held = tx.t_inputs.iter().filter_map(|input| self.carried.get(&(input.tx, input.index)));
        tx::asset::changes(held, tx.carried.iter().map(|(_, asset)| asset))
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
        let mut add = |pool: u32, cm: &Digest| {
            let tree = grown.entry(pool).or_insert_with(|| self.trees.get(pool as usize).cloned().unwrap_or_default());
            tree.append(*cm).is_some()
        };
        let mut fits = self.due().is_none_or(|due| due.notes.iter().all(|cm| add(newest, cm)));
        fits &= self.relays.returned.iter().all(|ret| add(ret.pool, &ret.cm));
        for tx in txs {
            // The outputs of a transaction out of a sealed pool are worth nothing: the proof's shape has them.
            fits &= money::sealed(tx.pool, self.height) || tx.outputs.iter().all(|out| add(tx.pool, &out.cm));
            fits &= tx.moves.iter().all(|made| add(newest, &made.output.cm));
        }
        // The newest is in the root from its first block, changed or not.
        grown.entry(newest).or_insert_with(|| self.trees.get(newest as usize).cloned().unwrap_or_default());
        fits.then_some(grown)
    }

    /// What matures in the next block.
    fn due(&self) -> Option<&Maturing> {
        self.maturing.front().filter(|due| due.at == self.height)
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
    /// which stays good for as long as the pool is not paid into. Of a sealed pool only that one is good, so every move
    /// out of it names the same, and no pool closes.
    fn anchored(&self, tx: &Tx) -> bool {
        let named = |roots: &Vec<(u32, Digest)>| roots.contains(&(tx.pool, tx.anchor));
        let begun = tx.pool <= money::pool_at(self.height);
        // A pool begun with no block in it yet has the empty tree's root.
        let now = self.trees.get(tx.pool as usize).map_or_else(|| Tree::default().root(), Tree::root) == tx.anchor;
        begun && (now || !money::sealed(tx.pool, self.height) && self.anchors.iter().any(named))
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

    /// Whether every contract `tx` calls says yes to it.
    fn allowed(&self, tx: &Tx, id: &Digest) -> bool {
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
        let carried =
            |n: usize| tx.carried.iter().find(|(output, _)| usize::from(*output) == n).map(|(_, asset)| asset);
        let made = tx.t_outputs.iter().enumerate().map(|(n, out)| coin(out.t_addr, out.value, carried(n), None));
        let (spent, made): (Vec<_>, Vec<_>) = (spent.collect(), made.collect());
        tx.calls.iter().all(|call| {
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
            contract::allows(&call.code, &call_)
        })
    }

    /// The ID of the block at `height`, if code in the next block reads it: `contract::BURIED` under that block at
    /// least, and among the ones kept.
    fn shown(&self, height: u64) -> Option<Digest> {
        let under = self.height.checked_sub(height).filter(|&under| under >= contract::BURIED)?;
        let back = usize::try_from(under).ok()?;
        self.seen.len().checked_sub(back).and_then(|at| self.seen.get(at)).copied()
    }

    /// Keeps the ID of the block at `height` for code to read, and gives the one that leaves for it.
    fn sees(&mut self, height: u64, id: Digest) -> Option<Digest> {
        if (tx::ASSETS_FROM..).contains(&height) {
            self.seen.push_back(id);
        }
        if self.seen.len() as u64 > contract::PAST { self.seen.pop_front() } else { None }
    }

    fn admitted(&self, tx: &Tx, proof_ok: impl Fn(Proved<'_>) -> bool, verify: bool) -> Result<u64, Reject> {
        check(tx.nullifiers.iter().all(|nf| !self.spent.contains(nf)), Reject::Spent)?;
        check(tx.not_before <= self.height, Reject::Early)?;
        check(!tx.shielded() || !money::stopped(self.height), Reject::Stopped)?;
        let (id, mut t_in) = (tx.id(), 0u64);
        let called: BTreeSet<_> = tx.calls.iter().map(|call| keys::t_contract(&call.code)).collect();
        let (mut spends, mut held) = (BTreeSet::new(), BTreeSet::new());
        for (i, input) in tx.t_inputs.iter().enumerate() {
            let &(value, t_addr) = self.unspent.get(&(input.tx, input.index)).ok_or(Reject::Unspent)?;
            let before = &tx.t_inputs[..i];
            // A coin at a contract's address is spent by the contract's yes, and by no signature.
            if input.held() {
                check(called.contains(&t_addr), Reject::Signature)?;
                held.insert(t_addr);
            } else {
                let authorized = input.authorized_after(before, &t_addr, &id, tx.not_before, self.height, verify);
                check(authorized, Reject::Signature)?;
                spends.insert(t_addr);
            }
            t_in = t_in.checked_add(value).ok_or(Reject::Balance)?;
        }
        check(!verify || tx.bond.as_ref().is_none_or(|bond| bond.signed(&id)), Reject::Signature)?;
        // A relay's word is judged by the last block's time, as a block's transactions are judged by the chain before it.
        let last = self.history.back().map_or(chain::GENESIS_TIME, |&(time, _)| time);
        let bond = |bond| self.relays.bonds.admits(bond, (self.relays.bond, last), |owner| spends.contains(owner));
        check(tx.bond.as_ref().is_none_or(bond), Reject::Relay)?;
        // An issuer's tokens and objects come, change and go only with a coin of the issuer's spent.
        // And what a coin carries goes to an output in the open, never into a note or a bond with its coin.
        let carries = tx.t_inputs.iter().any(|input| self.carried.contains_key(&(input.tx, input.index)));
        check(tx.carried.is_empty() || (tx::ASSETS_FROM..).contains(&self.height), Reject::Asset)?;
        check(!carries || !tx.shielded() && tx.bond.is_none(), Reject::Asset)?;
        // A contract gives its leave where its code, brought by the transaction, says yes; none is called for nothing.
        let needed = self.changes(tx).1;
        check(tx.calls.is_empty() || (tx::ASSETS_FROM..).contains(&self.height), Reject::Asset)?;
        check(called.iter().all(|contract| needed.contains(contract) || held.contains(contract)), Reject::Asset)?;
        check(needed.iter().all(|issuer| spends.contains(issuer) || called.contains(issuer)), Reject::Asset)?;
        // Code is run again for a transaction that waits: the blocks it reads are not the same at every tip.
        check(self.allowed(tx, &id), Reject::Signature)?;
        if tx.shielded() {
            let open = tx.moves.is_empty() || !tx.t_inputs.is_empty() || !tx.t_outputs.is_empty() || tx.bond.is_some();
            check(!open || !money::sealed(tx.pool, self.height), Reject::Aged)?;
            check(self.anchored(tx), Reject::Anchor)?;
            let opens = tx.moves.iter().zip(0u32..).all(|(made, i)| made.opens(&tx::moved_rho(&tx.nullifiers[0], i)));
            // A move leaves a pool before the newest: one within the newest would let any payment carry a move
            // of one unit and so take the room `tx::UNMOVED` keeps for moves.
            check(opens && (tx.moves.is_empty() || tx.pool < money::pool_at(self.height)), Reject::Move)?;
            check(proof_ok(Proved::Tx(tx, t_in)), Reject::Proof)?;
        } else {
            check(t_in == tx.t_out() + tx.fee, Reject::Balance)?; // `Tx::decode` checked that the sum fits
        }
        Ok(t_in)
    }

    /// Checks `block`'s wrongs: at most `wrong::MOST`, of different relays, none proved before, each within
    /// `money::HOLD` blocks' time of the block, and each taking what its relay has held. The signatures last.
    fn proved(&self, block: &Block) -> Result<(), Reject> {
        let (h, mut names) = (&block.header, HashSet::new());
        check(block.wrongs.len() <= coinbase::wrong::MOST, Reject::Wrong)?;
        for wrong in &block.wrongs {
            // Bounded from both sides by the block's time: a pair held back cannot take pay earned long after the
            // wrong, nor a notice dated ahead stretch the window.
            let time = wrong.time();
            let recent =
                time <= h.time + chain::FUTURE_LIMIT && h.time.saturating_sub(time) <= money::HOLD * chain::TARGET;
            let new = !self.wronged.contains(&(wrong.name(), wrong.time())) && names.insert(wrong.name());
            // A wrong takes something, or any key's notices would grow `wronged` by `MOST` a block for nothing;
            // one that takes all a relay holds leaves the next nothing to take until it is paid again.
            let held = self.relays.bonds.owed(&wrong.name(), h.height);
            check(recent && new && held > 0 && wrong.taken == held, Reject::Wrong)?;
        }
        check(block.wrongs.iter().all(Wrong::proved), Reject::Wrong)
    }

    /// Whether a wrong of the relay `name` with notices of `time` is proved on this chain already.
    #[must_use]
    pub fn wronged(&self, name: &[u8; 32], time: u64) -> bool {
        self.wronged.contains(&(*name, time))
    }

    /// The pools' balances with the `newest` among them, a new pool's at nothing.
    fn pools_with(&self, newest: u32) -> Vec<u64> {
        let mut pools = self.pools.clone();
        pools.resize(pools.len().max(newest as usize + 1), 0);
        pools
    }

    /// Puts the trees a block changed in place and their roots among the anchors. Returns each tree as it was
    /// before, or none for a pool the block began, and the block's roots that fell out of the anchors.
    #[expect(
        clippy::type_complexity,
        reason = "the trees as they were and the roots that fell out, returned to one caller"
    )]
    fn planted(&mut self, grown: BTreeMap<u32, Tree>) -> (Vec<(u32, Option<Tree>)>, Option<Vec<(u32, Digest)>>) {
        // The root a changed pool had until this block too: one quiet for longer than `ANCHORS` has no block among the
        // last that left it, so of two moves made at that root the first mined would void the second.
        let roots = grown.iter().flat_map(|(pool, tree)| {
            let until = self.trees.get(*pool as usize).map(Tree::root).filter(|root| *root != tree.root());
            [until, Some(tree.root())].into_iter().flatten().map(|root| (*pool, root))
        });
        self.anchors.push_back(roots.collect());
        let anchor = if self.anchors.len() > ANCHORS { self.anchors.pop_front() } else { None };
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

    /// Counts into `supply`, how much of each token a block has changed there is so far, what `tx` makes and
    /// destroys of each.
    fn counted(&self, tx: &Tx, supply: &mut BTreeMap<Token, u128>) {
        for (token, gone, come) in self.changes(tx).0 {
            let there = supply.entry(token).or_insert_with(|| self.supply(&token));
            // What is spent was counted when it was made, and no two transactions of a block spend one output.
            *there = (*there + come).saturating_sub(gone);
        }
    }

    /// Sets how much of `token` there is, and gives how much there was.
    fn set(&mut self, token: Token, amount: u128) -> u128 {
        let before = if amount == 0 { self.supply.remove(&token) } else { self.supply.insert(token, amount) };
        before.unwrap_or(0)
    }

    /// Takes the tip block off again, given what applying it returned. Only the latest `Undo` fits.
    pub fn undo(&mut self, undo: Undo) {
        self.height -= 1;
        (self.tip, self.pools, self.window) = (undo.tip, undo.pools, undo.window);
        // The block the difficulty is anchored to taken off: no anchor until another takes its place.
        if self.height == chain::ANCHOR {
            self.anchor = (0, 0);
        }
        for (pool, tree) in undo.trees.into_iter().rev() {
            match tree {
                Some(tree) => self.trees[pool as usize] = tree,
                None => {
                    self.trees.pop();
                }
            }
        }
        self.maturing.pop_back();
        undo.matured.into_iter().for_each(|x| self.maturing.push_front(x));
        self.anchors.pop_back();
        undo.anchor.into_iter().for_each(|x| self.anchors.push_front(x));
        self.history.pop_back();
        undo.past.into_iter().for_each(|x| self.history.push_front(x));
        self.seen.pop_back();
        undo.unseen.into_iter().for_each(|x| self.seen.push_front(x));
        // The block's own nullifiers, not a pass over every one ever spent.
        for nf in &undo.spent {
            self.spent.remove(nf);
        }
        for outpoint in &undo.t_made {
            self.unspent.remove(outpoint);
            self.carried.remove(outpoint);
        }
        self.unspent.extend(undo.t_spent);
        self.carried.extend(undo.carried);
        for (token, before) in undo.supply {
            self.set(token, before);
        }
        self.relays.bonds.undo(undo.bonds);
        (self.relays.pool, self.relays.bond) = (undo.relay_pool, undo.bond);
        (self.relays.checks, self.relays.returned) = (undo.checks, undo.returned);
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
        unmerged(block)?;
        check(fits(block), Reject::Size)?;
        let merged = !block.merge.is_empty();
        check(block.rooted(), Reject::Txs)?;
        check(Bonds::apart(&block.txs), Reject::Relay)?;

        let transparent: usize = block.txs.iter().map(Tx::transparent).sum();
        check(transparent <= tx::TRANSPARENT, Reject::Transparent)?;
        let (newest, mut spent, mut t_spent) = (money::pool_at(h.height), HashSet::new(), BTreeSet::new());
        let mut supply = BTreeMap::new();
        let mut pools = self.pools_with(newest);
        // New coins alone make room, not the fees a reward carries, which were in the pools.
        let mut window = self.window_at(noted(&block.coinbase).min(money::reward(h.height)));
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
                paid_in(&mut pools, tx, t_in, newest)?;
                window.left = window.left.saturating_add(leaves(tx, t_in));
            }
        }
        check(window.left <= self.room(&window), Reject::Window)?;
        let fees = block.txs.iter().try_fold(0u64, |sum, tx| sum.checked_add(tx.fee)).ok_or(Reject::Coinbase)?;
        check(block.coinbase.height == h.height && coinbase::valid(&block.coinbase, fees), Reject::Coinbase)?;
        // What enters the newest pool's tree with this block enters its balance: the rewards that mature and the bonds
        // the last block returned. Until then they are in no pool.
        let entering = self.relays.returned.iter().map(|ret| ret.value).chain(self.due().map(|due| due.value));
        pools[newest as usize] = entering.fold(pools[newest as usize], u64::saturating_add); // below the supply

        let grown = self.grown(&block.txs).ok_or(Reject::Full)?;
        check(h.tree == self.roots(&grown), Reject::Tree)?;
        // The merge first: one check, where a false one attached to an honest block would cost every proof's.
        check(!merged || proof_ok(Proved::Merge(&shielded, &block.merge)), Reject::Proof)?;
        check(all_hold(&own, &proof_ok), Reject::Proof)?;
        let (id, mut relays) = (h.id(), self.relays.clone());
        self.proved(block)?;
        let changed = relays.next((h.height, &id), &block.txs, &block.reports, &block.wrongs).ok_or(Reject::Report)?;

        let matured = self.maturing.pop_front_if(|due| due.at == h.height);
        self.maturing.push_back(Maturing::of(&block.coinbase));
        self.spent.extend(&spent);
        let t_spent: Vec<_> = t_spent.into_iter().filter_map(|at| Some((at, self.unspent.remove(&at)?))).collect();
        let carried = t_spent.iter().filter_map(|(at, _)| Some((*at, self.carried.remove(at)?))).collect();
        let supply = supply.into_iter().map(|(token, now)| (token, self.set(token, now))).collect();
        let wronged: Vec<Wronged> = block.wrongs.iter().map(|wrong| (wrong.name(), wrong.time())).collect();
        self.wronged.extend(&wronged);
        // The treasury's coins that vest here, which no transaction makes (`coinbase::vested`).
        let mut t_made: Vec<(Digest, u32)> = Vec::new();
        // And miners' rewards in the open that mature here (`coinbase::public`), spendable from the next block.
        let treasury = coinbase::vested(h.height).into_iter().map(|(at, coin)| (at, (coin.value, coin.t_addr)));
        for (at, coin) in treasury.into_iter().chain(matured.iter().flat_map(|due| due.coins.iter().copied())) {
            t_made.push(at);
            self.unspent.insert(at, coin);
        }
        for tx in &block.txs {
            let id = tx.id();
            for (at, out) in (0u32..).map(|i| (id, i)).zip(&tx.t_outputs) {
                t_made.push(at);
                self.unspent.insert(at, (out.value, out.t_addr));
            }
            let carried = tx.carried.iter().map(|(output, asset)| ((id, u32::from(*output)), asset.clone()));
            self.carried.extend(carried);
        }
        let before = std::mem::replace(&mut self.relays, relays);
        let (trees, anchor) = self.planted(grown);
        self.history.push_back((h.time, h.difficulty));
        let past = if self.history.len() > chain::MEDIAN_OF { self.history.pop_front() } else { None };
        let unseen = self.sees(h.height, id);
        // Undoing these blocks need not restore what they set: no block at or below them reads it.
        self.genesis = if h.height == 0 { h.time } else { self.genesis };
        self.anchor = if h.height == chain::ANCHOR { (h.time, h.difficulty) } else { self.anchor };
        let undo = Undo {
            tip: std::mem::replace(&mut self.tip, id),
            trees,
            pools: std::mem::replace(&mut self.pools, pools),
            window: std::mem::replace(&mut self.window, window),
            relay_pool: before.pool,
            bond: before.bond,
            checks: before.checks,
            anchor,
            past,
            unseen,
            matured,
            spent,
            t_spent,
            t_made,
            carried,
            supply,
            bonds: changed.before,
            returned: before.returned,
            wronged,
        };
        self.height += 1;
        Ok(undo)
    }
}

/// Whether `block` keeps to its sizes: `tx::BLOCK` beside the proofs, `tx::PROOFS` of them, and `tx::UNMOVED` for
/// the transactions that move nothing, and `tx::UNMOVED_PROOFS` of their proofs, while an older pool's notes are to
/// move (`money::keeps_room`), so a flood of payments cannot hold them back.
fn fits(block: &Block) -> bool {
    let parts = block.parts(false);
    let whole = chain::HEADER + parts.iter().map(|part| 4 + part.len()).sum::<usize>();
    let proofs = block.txs.iter().map(Tx::beside).sum::<usize>() + block.merge.len().saturating_sub(64);
    let unmoved = block.txs.iter().zip(&parts[4..]).filter(|(tx, _)| tx.moves.is_empty());
    let (unmoved, unmoved_proofs) = unmoved
        .fold((0, 0), |(bytes, proofs), (tx, part)| (bytes + 4 + part.len() - tx.beside(), proofs + tx.beside()));
    whole - proofs <= tx::BLOCK
        && proofs <= tx::PROOFS
        && (!money::keeps_room(block.header.height) || unmoved <= tx::UNMOVED && unmoved_proofs <= tx::UNMOVED_PROOFS)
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
            assert_eq!(state.clone().apply(b, &WORK, b.header.time, merge_ok).err(), Some(Reject::Merged));
        }
        assert_eq!(asked.load(Relaxed), 0, "nothing of a merge is checked");
        // The same payments with their own proofs and no merge: the block is taken.
        let own = merged(&txs, vec![]);
        state.apply(&own, &WORK, own.header.time, |proved| matches!(proved, Proved::Tx(..))).unwrap();
    }

    #[test]
    fn the_treasury_s_first_half_vests_as_a_reward_matures_and_the_supply_is_the_subsidies() {
        let mut state = State::default();
        let ((id, index), coin) = coinbase::treasury(2, 0).unwrap();
        grow(&mut state, coinbase::vests(2, 0));
        assert_eq!(state.unspent(&id, index), None, "not before it vests");
        let b = block(&state, vec![]);
        let undo = state.apply(&b, &WORK, b.header.time, |_| true).unwrap();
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
            fits(&b)
        };
        assert!(fit(0, half + 1), "with one pool payments have the whole block");
        for &(opens, _) in money::OPENINGS {
            assert!(fit(opens - 1, half) && fit(opens, half) && !fit(opens, half + 1));
        }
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
            key: *keys.ml_dsa.verification_key.as_ref(),
            other: keys::t_other(keys),
            signature: [0; keys::T_SIGNATURE],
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

    /// Signs every input of `tx` with `keys`' ML-DSA key.
    fn sign(tx: &mut Tx, keys: &keys::Spend) {
        let id = tx.id();
        let signature = keys::t_sign(keys, &id, [4; 32]);
        tx.t_inputs.iter_mut().for_each(|input| input.signature = signature);
    }

    /// Checks in which the relay `name` alone passed every check of a whole period and made every report it owed,
    /// and has counted `least` as each block of the period came.
    fn passed(name: [u8; 32], least: u64) -> Checks {
        let (s, one) = (coinbase::checks::STRETCHES.to_le_bytes().repeat(5), 1u64.to_le_bytes());
        let held = [&one[..], &name, &least.to_le_bytes()].concat();
        Checks::decode(&mut &[&[0; 16][..], &one, &name, &s, &held, &[0; 8]].concat()[..]).unwrap()
    }

    /// The word of the relay of seed `relay` that address 0 may hold its bond.
    fn claim(relay: [u8; 32]) -> tx::Claim {
        tx::Claim::new(
            &keys::Identity::new(relay),
            &keys::t_address(t_keys(0)),
            chain::GENESIS_TIME + tx::Claim::LASTS / 2,
            [1; 32],
        )
    }

    /// `tx` with the posting of a bond of `value` for the relay of seed `relay`, owned and signed by address 0.
    fn posts(mut tx: Tx, relay: [u8; 32], value: u64) -> Tx {
        let returns = [0, 1].map(|index| {
            let note = Note { value, rho: tx::Bond::rho(&tx, index).unwrap(), memo: [0; note::MEMO], lock: None };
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
        let undo = state.apply(&b, &WORK, b.header.time, |_| true).unwrap();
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
            state.apply(&b, &WORK, b.header.time, |asked| !matches!(asked, Proved::Tx(_, 30))).err(),
            Some(Reject::Proof)
        );
        state.apply(&b, &WORK, b.header.time, |asked| matches!(asked, Proved::Tx(_, 30))).unwrap();
        assert_eq!((open(&state), inside(&state)), (60, mined(&state) - 60));
    }

    #[test]
    fn nothing_is_carried_below_its_height_and_a_state_that_carries_nothing_is_saved_as_before() {
        let (state, id) = funded();
        let mut tx = pay(&state, &[(id, 0)], vec![pays(90, 0)], 10);
        tx.carried = vec![(0, Asset::Token(Token { issuer: keys::t_address(t_keys(0)), name: [1; 16], marks: 0 }, 7))];
        sign(&mut tx, t_keys(0));
        assert_eq!(refusal(&state, tx) == Some(Reject::Asset), !(tx::ASSETS_FROM..).contains(&state.height()));
        // What is carried and the blocks code reads are written only where there are any: 24 bytes of lengths
        // otherwise.
        let mut plain = state.clone();
        plain.seen.clear();
        let mut carrying = plain.clone();
        carrying.supply.insert(Token { issuer: [0; 48], name: [0; 16], marks: 0 }, 1);
        assert_eq!(carrying.encode().len(), plain.encode().len() + 24 + 81);
        assert_eq!(
            state.encode().len(),
            plain.encode().len() + if state.seen.is_empty() { 0 } else { 24 + 64 * state.seen.len() }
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
        let points = Token { issuer: keys::t_address(t_keys(0)), name: [1; 16], marks: 0 };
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
        let (points, thing) = (Token { issuer, name: [1; 16], marks: 0 }, |data: &[u8]| Asset::Object {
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
            steps.push((before, state.apply(&b, &WORK, b.header.time, |_| true).unwrap()));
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
            vec![Asset::Token(Token { issuer: keys::t_address(t_keys(1)), name: [1; 16], marks: 0 }, 7), thing(b"one")],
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

        // What a coin carries never goes into a note or a bond with it, not even by its issuer.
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
        let slip = Token { issuer: keys::t_contract(&code), name: [1; 16], marks: 0 };
        let paid = |amount: u64| {
            let mut tx = pay(&state, &[(id, 0)], vec![pays(90, 0)], 10);
            tx.carried = vec![(0, Asset::Token(slip, amount))];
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
        let undo = state.apply(&b, &WORK, b.header.time, |_| true).unwrap();
        assert_eq!(state.supply(&slip), 7);

        // Its holder pays it on with no contract, and makes no more of it.
        let moved = |amount: u64| {
            let mut tx = pay(&state, &[(made_id, 0)], vec![pays(80, 1)], 10);
            tx.carried = vec![(0, Asset::Token(slip, amount))];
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
        let undo = state.apply(&b, &WORK, b.header.time, |_| true).unwrap();

        // The buyer spends the offer's coin with one of their own, which signs.
        let bought = |price: u64, calls: bool| {
            let mut tx = pay(&state, &[(offered, 0), (offered, 1)], vec![pays(price, 1), pays(80 - price, 0)], 10);
            (tx.t_inputs[0].key, tx.t_inputs[0].other) = ([0; keys::T_KEY], [0; keys::T_ADDR]);
            sign(&mut tx, t_keys(0));
            tx.t_inputs[0].signature = [0; keys::T_SIGNATURE];
            tx.calls = if calls { vec![tx::Called { code: code.clone(), args: vec![] }] } else { vec![] };
            tx
        };
        assert!(bought(30, true).t_inputs[0].held() && !bought(30, true).t_inputs[1].held());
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
        state.apply(&first, &WORK, first.header.time, |_| true).unwrap();
        let asks_for = |place: u32| {
            let coin = [&[op::BYTES, 68, 0][..], &named, &place.to_le_bytes()].concat();
            [&[contract::KIND, op::NUMBER][..], &1u64.to_le_bytes(), &[op::FROM], &coin, &[op::SAME, op::MUST]].concat()
        };
        let waits = |place| tx::TOutput { value: 15, t_addr: keys::t_contract(&asks_for(place)) };
        let second = block(&state, vec![pay(&state, &[(named, 0)], vec![waits(1), waits(2)], 10)]);
        let made = second.txs[0].id();
        state.apply(&second, &WORK, second.header.time, |_| true).unwrap();
        let takes = |n: u32| {
            let mut tx = pay(&state, &[(made, n), (named, 1)], vec![pays(55, 0)], 10);
            (tx.t_inputs[0].key, tx.t_inputs[0].other) = ([0; keys::T_KEY], [0; keys::T_ADDR]);
            sign(&mut tx, t_keys(0));
            tx.t_inputs[0].signature = [0; keys::T_SIGNATURE];
            tx.calls = vec![tx::Called { code: asks_for(n + 1), args: vec![] }];
            tx
        };
        assert_eq!(refusal(&state, takes(0)), None, "the coin the code names is spent");
        assert_eq!(refusal(&state, takes(1)), Some(Reject::Signature), "the code names another");
    }

    /// Code reads the ID of a block once it is buried and while it is kept, in a block or waiting for one.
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
        let (made, at, named) = (b.txs[0].id(), state.height(), b.header.id());
        apply(&mut state, &b).unwrap();
        let takes = |state: &State, height: u64, block: Digest| {
            let mut tx = pay(state, &[(made, 0), (made, 1)], vec![pays(80, 0)], 10);
            (tx.t_inputs[0].key, tx.t_inputs[0].other) = ([0; keys::T_KEY], [0; keys::T_ADDR]);
            sign(&mut tx, t_keys(0));
            tx.t_inputs[0].signature = [0; keys::T_SIGNATURE];
            tx.calls =
                vec![tx::Called { code: code.clone(), args: vec![height.to_le_bytes().to_vec(), block.to_vec()] }];
            tx
        };
        grow(&mut state, contract::BURIED - 2);
        assert_eq!(refusal(&state, takes(&state, at, named)), Some(Reject::Signature), "not yet buried");
        grow(&mut state, 1);
        assert_eq!(refusal(&state, takes(&state, at, named)), None);
        assert_eq!(refusal(&state, takes(&state, at, [7; 64])), Some(Reject::Signature), "not its ID");
        assert_eq!(refusal(&state, takes(&state, at + 1, named)), Some(Reject::Signature), "another height");
        assert_eq!(refusal(&state, takes(&state, state.height(), named)), Some(Reject::Signature), "not mined");
        let saved = State::decode(&state.encode()).unwrap();
        assert!(saved == state && refusal(&saved, takes(&saved, at, named)).is_none());

        // It waits while the block is kept, and no longer.
        let waiting = takes(&state, at, named);
        grow(&mut state, contract::PAST - contract::BURIED);
        assert!(state.still_admits(&waiting).is_ok());
        let before = state.clone();
        let b = block(&state, vec![]);
        let undo = state.apply(&b, &WORK, b.header.time, |_| true).unwrap();
        assert_eq!(state.still_admits(&waiting), Err(Reject::Signature), "the block is kept no longer");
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
            (tx.t_inputs[0].key, tx.t_inputs[0].other) = ([0; keys::T_KEY], [0; keys::T_ADDR]);
            sign(&mut tx, t_keys(0));
            tx.t_inputs[0].signature = [0; keys::T_SIGNATURE];
            tx.calls = vec![tx::Called { code: at(due + u64::from(n)), args: vec![] }];
            tx
        };
        let (now, later) = (takes(0), takes(1));
        assert_eq!(refusal(&state, takes(0)), None);
        assert_eq!(refusal(&state, takes(1)), Some(Reject::Signature), "a block too soon");
        assert!(state.still_admits(&now).is_ok() && state.still_admits(&later).is_err());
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
        grow(&mut state, PAID);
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
        let undo = state.apply(&b, &WORK, b.header.time, |_| true).unwrap();
        let bytes = state.encode();
        assert!(State::decode(&bytes) == Some(state.clone()));
        assert!(State::decode(&bytes[1..]).is_none() && State::decode(&[&bytes[..], &[0]].concat()).is_none());
        state.undo(Undo::decode(&undo.encode()).unwrap());
        assert!(state == before);
    }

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
            let mut tx = pay(state, &[coin.0], vec![], coin.1);
            let t = t_keys(keys);
            (tx.t_inputs[0].key, tx.t_inputs[0].other) = (*t.ml_dsa.verification_key.as_ref(), keys::t_other(t));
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
        let left = period - state.height();
        grow(&mut state, left);
        assert_eq!(state.relay_pool(), (0..period).map(money::relay_share).sum::<u64>(), "nobody checked, nobody paid");
        state.relays.checks = passed(claim(name).name(), money::BOND); // as if registered all through the period
        taken(&mut state, vec![]);
        let paid = money::YIELD * money::BOND / 1_000_000;
        let held = |state: &State, at| state.bonds().get(&at).map(|held| (held.value, held.counts(), held.returning));
        assert_eq!(held(&state, at), Some((money::BOND + paid, money::BOND, false)));

        // To the end of the term, where it is returned: minted there, and in the tree and its pool a block later, after
        // the reward that matures and before the block's own notes.
        let end = (posted + money::TERM).next_multiple_of(money::WEEK);
        let left = end - state.height();
        grow(&mut state, left);
        taken(&mut state, vec![]);
        assert_eq!(held(&state, at), Some((0, 0, true)));
        // The other's term ends in the same block, and its owner did not leave: it is returned only if it holds less than
        // the bond in force by then.
        let short = state.bond() > money::BOND;
        assert!(held(&state, open_at).is_some_and(|(.., returning)| returning == short));
        let mut value: Vec<u64> = state.relays.returned.iter().map(|ret| ret.value).collect();
        value.sort_unstable();
        let all = if short { vec![money::BOND, money::BOND + paid] } else { vec![money::BOND + paid] };
        assert_eq!(value, all, "no pay of the last 13 periods, so all of it");
        let before = state.clone();
        let tx = spend(&state, [[9; 64], [10; 64]], 1);
        let notes = [tx.outputs[0].cm, tx.outputs[1].cm];
        let mut tree = before.tree().clone();
        let reward = &before.due().unwrap().notes;
        for cm in reward.iter().chain(before.relays.returned.iter().map(|ret| &ret.cm)).chain(&notes) {
            tree.append(*cm).unwrap();
        }
        taken(&mut state, vec![tx]);
        assert_eq!(state.tree().root(), tree.root());
        assert_eq!(state.relays.returned, []);
        let left = end + money::HOLD - state.height();
        grow(&mut state, left);
        taken(&mut state, vec![]);
        assert_eq!(held(&state, at), None, "gone with its second return");
        assert!(state.relays.returned.is_empty(), "which held nothing");
        assert_eq!(copies(&state), [Reject::Signature, Reject::Relay, Reject::Signature], "nor once the name is free");
    }

    #[test]
    fn a_proved_wrong_takes_the_pay_still_held_back_into_the_pool_once() {
        use coinbase::wrong::{PLACE, ROUTE, Said};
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
        *forged.said[1].route = [3; ROUTE];
        assert_eq!(refused(&state, vec![forged]), Reject::Wrong, "a notice changed after signing");
        assert_eq!(refused(&state, vec![wrong(held, at), wrong(held, at - 1)]), Reject::Wrong, "one relay twice");
        let (before, pool, b) = (state.clone(), state.relay_pool(), with(&state, vec![wrong(held, at)]));
        let undo = state.apply(&b, &WORK, b.header.time, |_| true).unwrap();
        assert_eq!((owed(&state), state.bonds().total()), (0, money::BOND), "taken, and the bond left whole");
        assert_eq!(state.relay_pool(), pool + money::relay_share(b.header.height) + held, "back into the pool");
        assert!(state.wronged(&name, at));
        assert_eq!(refused(&state, vec![wrong(0, at)]), Reject::Wrong, "once each");
        assert_eq!(refused(&state, vec![wrong(0, at - 1)]), Reject::Wrong, "nothing left to take");
        assert!(State::decode(&state.encode()) == Some(state.clone()));
        state.undo(Undo::decode(&undo.encode()).unwrap());
        assert!(state == before, "undone, the pay is held again");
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
        assert_eq!(state.apply(&b, &WORK, b.header.time, |_| false).err(), Some(Reject::Proof));
    }

    /// A spend from `pool` that moves `value` to the newest, anchored on that pool's root now.
    fn moving(state: &State, pool: u32, nf: u8, value: u64, fee: u64) -> Tx {
        let mut tx = spend(state, [[nf; 64], [nf + 1; 64]], fee);
        (tx.pool, tx.anchor) = (pool, state.trees[pool as usize].root());
        let note = Note { value, rho: tx::moved_rho(&tx.nullifiers[0], 0), memo: [0; note::MEMO], lock: None };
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
    #[test]
    fn a_pool_opens_beside_the_first_and_seals_it_and_its_notes_move_out_at_the_frozen_root() {
        let Some(&(opens, sealed)) = money::OPENINGS.first() else { return };
        let mut state = State::default();
        // From a pool in the open: a payment of 3 with a fee of 1.
        let paying = |state: &State, pool, nf| {
            let mut tx = moving(state, pool, nf, 0, 1);
            (tx.moves, tx.t_outputs) = (vec![], vec![pays(3, 0)]);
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
        taken(&mut state, vec![one, two, three]);
        assert_eq!((state.pools()[0], state.trees[0].size()), (first - 4 - 8, size + 4));
        assert_eq!(state.trees[1].size(), 2 + 2 + 1, "two rewards, a payment's notes and the move's");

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
    #[test]
    fn in_a_stop_nothing_shielded_is_taken_and_the_rest_goes_on() {
        let Some(&(from, until)) = money::STOPS.first() else { return };
        assert_eq!(money::OPENINGS[1], (until, until));
        let (mut state, coin) = funded();
        let left = from - 1 - state.height();
        grow(&mut state, left);
        let last = spend(&state, [[1; 64], [9; 64]], 1);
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

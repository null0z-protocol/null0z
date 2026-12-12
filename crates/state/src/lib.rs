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
use coinbase::Coinbase;
use hash::{Digest, Tag, hash};
use keys::TAddr;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use tree::Tree;
use tx::{Paid, Proved, Tx};

mod saved;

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

    /// The wire bytes: the header's fields in order, then the coinbase and each transaction, each after its length
    /// as a `u32`.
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
        let mut txs = vec![];
        while !b.is_empty() {
            txs.push(Tx::decode(part(&mut b)?)?);
        }
        Some(Block { header, coinbase, txs, merge })
    }

    /// The merge, the coinbase's wire bytes, then each transaction's; if `light`, the merge and each proof as its
    /// hash.
    fn parts(&self, light: bool) -> Vec<Vec<u8>> {
        let hashed = light && !self.merge.is_empty() && self.merge.len() != 64;
        let merge = if hashed { hash(Tag::Light, &[&self.merge]).to_vec() } else { self.merge.clone() };
        let tx = if light { Tx::light } else { Tx::encode };
        [merge, self.coinbase.encode()].into_iter().chain(self.txs.iter().map(tx)).collect()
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
    /// The coinbase and transactions take more than `tx::BLOCK` bytes, or the proofs more than `tx::PROOFS`.
    Size,
    /// `Header.txs` does not match the contents.
    Txs,
    /// A transaction names an anchor outside the last `ANCHORS` block-end roots.
    Anchor,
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
    /// The commitment tree is full.
    Full,
    /// `Header.tree` is not the tree's root after this block.
    Tree,
    /// A relay registered with a bond that is not at its address, is under `money::BOND`, or is locked for less
    /// than `money::TERM`.
    Relay,
}

/// What [`State::undo`] needs to take a block back off the tip: what the block replaced, spent and made.
pub struct Undo {
    tip: Digest,
    tree: Tree,
    pool: u64,
    relay_pool: u64,
    anchor: Option<Digest>,
    past: Option<(u64, u64)>,
    matured: Option<(u64, Vec<Digest>)>,
    spent: HashSet<Digest>,
    t_spent: Vec<((Digest, u32), (u64, TAddr))>,
    t_made: Vec<(Digest, u32)>,
    r_spent: Vec<((Digest, u32), Registered)>,
    r_made: Vec<(Digest, u32)>,
}

/// A registered relay as the state keeps it, under its bond: its name, the height its term ends and the address
/// its bond comes back to, which its pay goes to.
pub type Registered = ([u8; 32], u64, TAddr);

/// Everything a validating node keeps (spec: "Blocks").
#[derive(Clone, PartialEq, Eq)]
pub struct State {
    height: u64,
    tip: Digest,
    tree: Tree,
    anchors: VecDeque<Digest>,
    spent: HashSet<Digest>,
    maturing: VecDeque<(u64, Vec<Digest>)>,
    history: VecDeque<(u64, u64)>,
    pool: u64,
    unspent: HashMap<(Digest, u32), (u64, TAddr)>,
    relays: HashMap<(Digest, u32), Registered>,
    relay_pool: u64,
}

impl Default for State {
    fn default() -> Self {
        State {
            height: 0,
            tip: [0; 64],
            tree: Tree::default(),
            anchors: VecDeque::new(),
            spent: HashSet::new(),
            maturing: VecDeque::new(),
            history: VecDeque::new(),
            pool: 0,
            unspent: HashMap::new(),
            relays: HashMap::new(),
            relay_pool: 0,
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

    /// The commitment tree.
    #[must_use]
    pub fn tree(&self) -> &Tree {
        &self.tree
    }

    /// Coins the shielded pool holds, by public accounting: coinbase and transparent coins paid in, fees and
    /// transparent coins paid out.
    #[must_use]
    pub fn pool(&self) -> u64 {
        self.pool
    }

    /// The value and `t_addr` of transparent output `index` of transaction `tx`, if it is unspent.
    #[must_use]
    pub fn unspent(&self, tx: &Digest, index: u32) -> Option<(u64, TAddr)> {
        self.unspent.get(&(*tx, index)).copied()
    }

    /// The relay whose bond is transparent output `index` of transaction `tx`, and the bond's value, while it is
    /// registered: its bond unspent and its term not out.
    #[must_use]
    pub fn relay(&self, tx: &Digest, index: u32) -> Option<([u8; 32], u64)> {
        let &(name, ..) = self.relays.get(&(*tx, index)).filter(|(_, until, _)| *until > self.height)?;
        Some((name, self.unspent(tx, index)?.0))
    }

    /// Every relay registered now, by its bond.
    pub fn relays(&self) -> impl Iterator<Item = ((Digest, u32), [u8; 32])> + '_ {
        self.relays.iter().filter(|(_, (_, until, _))| *until > self.height).map(|(bond, (name, ..))| (*bond, *name))
    }

    /// Coins set aside for the relays and not yet paid to them (spec: "How a relay is paid").
    #[must_use]
    pub fn relay_pool(&self) -> u64 {
        self.relay_pool
    }

    /// Coins the transparent pool holds: the total of the unspent outputs.
    #[must_use]
    pub fn transparent(&self) -> u64 {
        self.unspent.values().map(|&(value, _)| value).sum()
    }

    /// The difficulty the next block must carry if its time is `time`.
    #[must_use]
    pub fn difficulty(&self, time: u64) -> u64 {
        chain::difficulty(&self.history.iter().copied().collect::<Vec<_>>(), self.height, time)
    }

    /// The root `Header.tree` must carry for a block with `txs` at the next height: the tree with the rewards that
    /// mature there and the transactions' notes added. `None` if they do not fit the tree.
    #[must_use]
    pub fn tree_after(&self, txs: &[Tx]) -> Option<Digest> {
        self.grown(txs).map(|tree| tree.root())
    }

    fn grown(&self, txs: &[Tx]) -> Option<Tree> {
        let matured = self.maturing.front().filter(|(at, _)| *at == self.height).map(|(_, cms)| &cms[..]);
        let mut tree = self.tree.clone();
        let cms = matured.unwrap_or_default().iter().chain(txs.iter().flat_map(|tx| &tx.outputs).map(|out| &out.cm));
        cms.map(|cm| tree.append(*cm)).all(|position| position.is_some()).then_some(tree)
    }

    /// Whether `tx` could be in the next block as far as it alone goes: nothing it spends is spent, its anchor is
    /// recent, and its proof, signatures and balance hold. Returns `t_in`, the total of its transparent inputs.
    ///
    /// # Errors
    /// The first rule it breaks.
    pub fn admits(&self, tx: &Tx, proof_ok: impl Fn(Proved<'_>) -> bool) -> Result<u64, Reject> {
        check(tx.nullifiers.iter().all(|nf| !self.spent.contains(nf)), Reject::Spent)?;
        check(tx.not_before <= self.height, Reject::Early)?;
        let (id, mut t_in) = (tx.id(), 0u64);
        for input in &tx.t_inputs {
            let &(value, t_addr) = self.unspent.get(&(input.tx, input.index)).ok_or(Reject::Unspent)?;
            check(input.authorized(&t_addr, &id, tx.not_before, self.height), Reject::Signature)?;
            t_in = t_in.checked_add(value).ok_or(Reject::Balance)?;
        }
        if let Some(relay) = &tx.relay {
            let bond = &tx.t_outputs[usize::from(relay.bond)]; // `Tx::decode` checked that it is there
            let term = relay.until >= self.height.saturating_add(money::TERM);
            check(relay.bonds(bond, money::BOND) && term, Reject::Relay)?;
        }
        if tx.shielded() {
            check(self.anchors.contains(&tx.anchor), Reject::Anchor)?;
            check(proof_ok(Proved::Tx(tx, t_in)), Reject::Proof)?;
        } else {
            check(t_in == tx.t_out() + tx.fee, Reject::Balance)?; // `Tx::decode` checked that the sum fits
        }
        Ok(t_in)
    }

    /// Takes the tip block off again, given what applying it returned. Only the latest `Undo` fits.
    pub fn undo(&mut self, undo: Undo) {
        self.height -= 1;
        (self.tip, self.tree, self.pool, self.relay_pool) = (undo.tip, undo.tree, undo.pool, undo.relay_pool);
        self.maturing.pop_back();
        undo.matured.into_iter().for_each(|x| self.maturing.push_front(x));
        self.anchors.pop_back();
        undo.anchor.into_iter().for_each(|x| self.anchors.push_front(x));
        self.history.pop_back();
        undo.past.into_iter().for_each(|x| self.history.push_front(x));
        self.spent.retain(|nf| !undo.spent.contains(nf));
        for outpoint in &undo.t_made {
            self.unspent.remove(outpoint);
        }
        self.unspent.extend(undo.t_spent);
        for bond in &undo.r_made {
            self.relays.remove(bond);
        }
        self.relays.extend(undo.r_spent);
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
        check(h.prev == self.tip, Reject::Prev)?;
        check(chain::time_ok(h.time, &times, now), Reject::Time)?;
        check(h.difficulty == self.difficulty(h.time), Reject::Difficulty)?;
        check(chain::meets(work, h.difficulty), Reject::Work)?;
        let whole = chain::HEADER + block.parts(false).iter().map(|part| 4 + part.len()).sum::<usize>();
        let proofs = block.txs.iter().map(Tx::beside).sum::<usize>() + block.merge.len().saturating_sub(64);
        check(whole - proofs <= tx::BLOCK && proofs <= tx::PROOFS, Reject::Size)?;
        let merged = !block.merge.is_empty();
        check(block.rooted(), Reject::Txs)?;

        let transparent: usize = block.txs.iter().map(Tx::transparent).sum();
        check(transparent <= tx::TRANSPARENT, Reject::Transparent)?;
        let (mut spent, mut t_spent, mut pool) = (HashSet::new(), HashSet::new(), self.pool);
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
            // The proof shows notes in + `t_in` = notes out + `t_out` + fee, so this is what the notes gained.
            let out = tx.t_out() + tx.fee; // `Tx::decode` checked that it fits
            pool = pool.checked_add(t_in).and_then(|pool| pool.checked_sub(out)).ok_or(Reject::Pool)?;
        }
        // The relays registered as the block comes: what it sets aside for them, and whom a period's end pays.
        let registered = self.relays.iter().filter(|(_, (_, until, _))| *until > h.height);
        let bond = |at| self.unspent.get(at).map(|&(_, t_addr)| t_addr);
        let bonds: Vec<((Digest, u32), TAddr)> =
            registered.filter_map(|(at, r)| Some((*at, coinbase::relay_to(h.height, r.2, bond(at)?)))).collect();
        let relays = bonds.len() as u64;
        let fees = block.txs.iter().try_fold(0u64, |sum, tx| sum.checked_add(tx.fee)).ok_or(Reject::Coinbase)?;
        check(block.coinbase.height == h.height && coinbase::valid(&block.coinbase, fees, relays), Reject::Coinbase)?;
        let paid = coinbase::mined(h.height, relays) + fees; // what `valid` just confirmed the coinbase pays
        let pool = pool.checked_add(paid).ok_or(Reject::Pool)?;

        let tree = self.grown(&block.txs).ok_or(Reject::Full)?;
        check(h.tree == tree.root(), Reject::Tree)?;
        check(all_hold(&own, &proof_ok), Reject::Proof)?;
        check(!merged || proof_ok(Proved::Merge(&shielded, &block.merge)), Reject::Proof)?;

        let matured = self.maturing.pop_front_if(|(at, _)| *at == h.height);
        let rewards = block.coinbase.rewards.iter().map(|r| r.output.cm).collect();
        self.maturing.push_back((coinbase::matures_at(h.height), rewards));
        self.spent.extend(&spent);
        let r_spent = t_spent.iter().filter_map(|at| Some((*at, self.relays.remove(at)?))).collect();
        let t_spent = t_spent.into_iter().filter_map(|at| Some((at, self.unspent.remove(&at)?))).collect();
        let mut r_made = Vec::new();
        // The treasury's share, which no transaction makes (`coinbase::treasury`).
        let mut t_made: Vec<(Digest, u32)> = Vec::new();
        if let Some((at, coin)) = coinbase::treasury(h.height) {
            t_made.push(at);
            self.unspent.insert(at, (coin.value, coin.t_addr));
        }
        // The relays' pay, at a period's end, which no transaction makes either (`coinbase::relay_pay`).
        let (pay, relay_pool) =
            coinbase::relay_pay(h.height, self.relay_pool + money::relay_share(h.height, relays), &bonds);
        for (at, coin) in pay {
            t_made.push(at);
            self.unspent.insert(at, (coin.value, coin.t_addr));
        }
        for tx in &block.txs {
            let id = tx.id();
            t_made.extend((0u32..).zip(&tx.t_outputs).map(|(i, _)| (id, i)));
            if let Some(relay) = &tx.relay {
                r_made.push((id, u32::from(relay.bond)));
                self.relays.insert((id, u32::from(relay.bond)), (relay.name, relay.until, relay.owner));
            }
            self.unspent.extend((0u32..).zip(&tx.t_outputs).map(|(i, out)| ((id, i), (out.value, out.t_addr))));
        }
        self.anchors.push_back(tree.root());
        let anchor = if self.anchors.len() > ANCHORS { self.anchors.pop_front() } else { None };
        self.history.push_back((h.time, h.difficulty));
        let past = if self.history.len() > chain::WINDOW + 1 { self.history.pop_front() } else { None };
        let undo = Undo {
            tip: std::mem::replace(&mut self.tip, h.id()),
            tree: std::mem::replace(&mut self.tree, tree),
            pool: std::mem::replace(&mut self.pool, pool),
            relay_pool: std::mem::replace(&mut self.relay_pool, relay_pool),
            anchor,
            past,
            matured,
            spent,
            t_spent,
            t_made,
            r_spent,
            r_made,
        };
        self.height += 1;
        Ok(undo)
    }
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
        state.transparent() - (0..state.height()).map(money::treasury).sum::<u64>()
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
    fn the_treasury_has_a_transparent_coin_each_block_and_the_supply_is_the_subsidies() {
        let mut state = State::default();
        let mined = |state: &mut State| {
            let b = block(state, vec![]);
            state.apply(&b, &WORK, b.header.time, |_| true).unwrap()
        };
        let undo: Vec<Undo> = (0..3).map(|_| mined(&mut state)).collect();
        let ((id, index), coin) = coinbase::treasury(2).unwrap();
        assert_eq!(state.unspent(&id, index), Some((money::treasury(2), coin.t_addr)));
        assert_eq!(state.transparent(), money::treasury(1) + money::treasury(2));
        assert_eq!(state.pool() + state.transparent(), money::subsidy(1) + money::subsidy(2));
        // Invariant: a block taken off takes its coin with it.
        state.undo(undo.into_iter().next_back().unwrap());
        assert_eq!((state.unspent(&id, index), state.transparent()), (None, money::treasury(1)));
    }

    /// The next block on `state`, paying the miner the subsidy plus the transactions' fees.
    fn block(state: &State, txs: Vec<Tx>) -> Block {
        let height = state.height();
        let fees: u64 = txs.iter().map(|tx| tx.fee).sum();
        let mined = coinbase::mined(height, state.relays().count() as u64);
        let coinbase = coinbase::pay(height, &[(MINER_ADDRESS.clone(), mined + fees)], [1; 32]);
        let header = Header {
            aux: vec![],
            version: VERSION,
            height,
            prev: state.tip(),
            time: time(height),
            difficulty: state.difficulty(time(height)),
            tree: state.tree_after(&txs).unwrap(),
            txs: [0; 64],
            nonce: 0,
        };
        let mut b = Block { header, coinbase, txs, merge: vec![] };
        b.header.txs = b.txs_root();
        b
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
            anchor: state.anchors.back().copied().unwrap(),
            not_before: state.height(),
            reveal: [0; 32],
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
        };
        let mut tx = Tx {
            nullifiers: vec![],
            outputs: vec![],
            t_inputs: from.iter().map(input).collect(),
            t_outputs,
            proof: vec![],
            ..spend(state, [[0; 64]; 2], fee)
        };
        let signature = keys::t_sign(keys, &tx.id(), [4; 32]);
        tx.t_inputs.iter_mut().for_each(|input| input.signature = signature);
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
        shield.t_inputs[0].signature = keys::t_sign(t_keys(0), &shield.id(), [4; 32]);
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
        thief.t_inputs[0].signature = keys::t_sign(keys, &thief.id(), [4; 32]);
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
    fn a_block_holds_a_tenth_in_transparent_bytes() {
        let mut state = State::default();
        grow(&mut state, 2);
        let before = state.clone();
        let outputs = |nullifier| unshield(&before, nullifier, (0..14_000).map(|_| pays(0, 0)).collect(), 0);
        assert!(2 * outputs(1).transparent() > tx::TRANSPARENT);
        assert_eq!(next(&mut state, vec![outputs(1), outputs(3)]), Err(Reject::Transparent));
        next(&mut state, vec![outputs(1)]).unwrap();
    }

    /// Every kind of change a block makes, undone newest first, leaves the state exactly as it was.
    #[test]
    fn undoing_blocks_restores_the_state() {
        let (mut state, id) = funded();
        grow(&mut state, money::MATURITY + chain::WINDOW as u64);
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
    fn a_block_has_a_size_limit() {
        let mut state = State::default();
        grow(&mut state, 2);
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
    fn a_relay_is_registered_by_its_bond_until_its_term_is_out() {
        fn refused(state: &State, tx: Tx) -> Reject {
            next(&mut state.clone(), vec![tx]).unwrap_err()
        }
        let mut state = State::default();
        grow(&mut state, 50);
        let (name, owner) = ([7; 32], keys::t_address(t_keys(0)));
        let until = state.height() + money::TERM;
        let bond = |until| keys::t_shared(&owner, &keys::relay_receiver(&name), until);
        let register = |state: &State, value, until, t_addr| {
            let relay = tx::Relay { bond: 0, name, owner, until };
            Tx { relay: Some(relay), ..unshield(state, 1, vec![tx::TOutput { value, t_addr }], 1) }
        };
        assert_eq!(refused(&state, register(&state, money::BOND - 1, until, bond(until))), Reject::Relay, "small");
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
        // Each block from the next sets aside a period's pay spread over the period; the period's end pays it out.
        let (registered, end) = (before.height(), before.height().next_multiple_of(money::WEEK));
        let left = end - state.height();
        grow(&mut state, left);
        assert_eq!(state.relay_pool(), (end - registered - 1) * money::relay_share(1, 1));
        grow(&mut state, 1);
        let pay = hash::hash(hash::Tag::RelayPay, &[&end.to_le_bytes(), &id, &0u32.to_le_bytes()]);
        assert_eq!(
            state.unspent(&pay, 0),
            Some(((end - registered) * money::relay_share(1, 1), bond(until))),
            "held at its bond, its owner's when the term ends"
        );
        assert_eq!(state.relay_pool(), 0);
        let left = until - state.height();
        grow(&mut state, left);
        assert_eq!(state.relay(&id, 0), None, "its term is out");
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
        for past in &mut state.history {
            past.1 = 1_000_000; // a difficulty that `[0xff; 32]` work cannot meet
        }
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

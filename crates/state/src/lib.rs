//! The chain's state and the one function that changes it, `apply` (spec: "Blocks", "Consensus", "Coinbase",
//! "Proof versions"). A block is checked against every rule before anything changes, so a rejected block leaves the
//! state as it was.
//!
//! Transparent coins (spec: "Transparent pool") are a public set of unspent outputs. A transparent input must spend
//! one that was there before its block, so a block's transactions can be checked in any order.
//!
//! Not here yet: reorganizations (going back to a fork point needs block storage), the RandomX hash (passed in as
//! `work`) and proof verification (passed in as `proof_ok` until the proof system exists), and the
//! height that switches transparent spends to SLH-DSA.

use chain::Header;
use coinbase::Coinbase;
use hash::{Digest, Tag, hash};
use std::collections::{HashMap, HashSet, VecDeque};
use tree::Tree;
use tx::Tx;

/// Consensus rules version a header must carry.
pub const VERSION: u16 = 1;
/// How many recent block-end roots a transaction may name as its anchor (about 16.7 hours).
pub const ANCHORS: usize = 200;

/// A block: its header, its coinbase and its transactions.
pub struct Block {
    /// What the miner committed to.
    pub header: Header,
    /// The mining reward.
    pub coinbase: Coinbase,
    /// The transactions.
    pub txs: Vec<Tx>,
}

impl Block {
    /// What `Header.txs` must be: a hash of the full wire bytes of the coinbase and every transaction, proofs
    /// included, so a block with one corrupted proof has a different ID from the honest one.
    #[must_use]
    pub fn txs_root(&self) -> Digest {
        root(&self.wire())
    }

    fn wire(&self) -> Vec<Vec<u8>> {
        std::iter::once(self.coinbase.encode()).chain(self.txs.iter().map(Tx::encode)).collect()
    }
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
    /// The coinbase and transactions take more than `tx::BLOCK` bytes.
    Size,
    /// `Header.txs` does not match the contents.
    Txs,
    /// A transaction names an anchor outside the last `ANCHORS` block-end roots.
    Anchor,
    /// A nullifier already spent, or spent twice in this block.
    Spent,
    /// A transaction whose `not_before` is above this block's height.
    Early,
    /// A transaction proof that does not verify.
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
}

/// Everything a validating node keeps (spec: "Blocks").
#[derive(Clone)]
pub struct State {
    height: u64,
    tip: Digest,
    tree: Tree,
    anchors: VecDeque<Digest>,
    spent: HashSet<Digest>,
    maturing: VecDeque<(u64, Vec<Digest>)>,
    history: VecDeque<(u64, u64)>,
    pool: u64,
    unspent: HashMap<(Digest, u32), (u64, Digest)>,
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
    pub fn unspent(&self, tx: &Digest, index: u32) -> Option<(u64, Digest)> {
        self.unspent.get(&(*tx, index)).copied()
    }

    /// Coins the transparent pool holds: the total of the unspent outputs.
    #[must_use]
    pub fn transparent(&self) -> u64 {
        self.unspent.values().map(|&(value, _)| value).sum()
    }

    /// The difficulty the next block must carry.
    #[must_use]
    pub fn next_difficulty(&self) -> u64 {
        chain::next_difficulty(&self.history.iter().copied().collect::<Vec<_>>())
    }

    /// Checks `block` against every rule and, only if all hold, applies it. `work` is the block's RandomX hash;
    /// `proof_ok` verifies a transaction's proof, given `t_in`, the total of its transparent inputs; `now` is this
    /// node's clock.
    ///
    /// # Errors
    /// The first rule the block breaks; the state is then unchanged.
    pub fn apply(
        &mut self,
        block: &Block,
        work: &[u8; 32],
        now: u64,
        proof_ok: impl Fn(&Tx, u64) -> bool,
    ) -> Result<(), Reject> {
        let h = &block.header;
        let times: Vec<u64> = self.history.iter().map(|&(time, _)| time).collect();
        check(h.version == VERSION, Reject::Version)?;
        check(h.height == self.height, Reject::Height)?;
        check(h.prev == self.tip, Reject::Prev)?;
        check(chain::time_ok(h.time, &times, now), Reject::Time)?;
        check(h.difficulty == self.next_difficulty(), Reject::Difficulty)?;
        check(chain::meets(work, h.difficulty), Reject::Work)?;
        let wire = block.wire();
        check(wire.iter().map(Vec::len).sum::<usize>() <= tx::BLOCK, Reject::Size)?;
        check(h.txs == root(&wire), Reject::Txs)?;

        let transparent: usize = block.txs.iter().map(Tx::transparent).sum();
        check(transparent <= tx::TRANSPARENT, Reject::Transparent)?;
        let (mut spent, mut t_spent, mut pool) = (HashSet::new(), HashSet::new(), self.pool);
        for tx in &block.txs {
            check(tx.nullifiers.iter().all(|nf| !self.spent.contains(nf) && spent.insert(*nf)), Reject::Spent)?;
            check(tx.not_before <= h.height, Reject::Early)?;
            let (id, mut t_in) = (tx.id(), 0u64);
            for input in &tx.t_inputs {
                let outpoint = (input.tx, input.index);
                let &(value, t_addr) = self.unspent.get(&outpoint).ok_or(Reject::Unspent)?;
                check(t_spent.insert(outpoint), Reject::Unspent)?;
                check(input.authorized(&t_addr, &id), Reject::Signature)?;
                t_in = t_in.checked_add(value).ok_or(Reject::Balance)?;
            }
            let out = tx.t_out() + tx.fee; // `Tx::decode` checked that it fits
            if tx.shielded() {
                check(self.anchors.contains(&tx.anchor), Reject::Anchor)?;
                check(proof_ok(tx, t_in), Reject::Proof)?;
            } else {
                check(t_in == out, Reject::Balance)?;
            }
            // The proof shows notes in + `t_in` = notes out + `t_out` + fee, so this is what the notes gained.
            pool = pool.checked_add(t_in).and_then(|pool| pool.checked_sub(out)).ok_or(Reject::Pool)?;
        }
        let fees = block.txs.iter().try_fold(0u64, |sum, tx| sum.checked_add(tx.fee)).ok_or(Reject::Coinbase)?;
        check(block.coinbase.height == h.height && coinbase::valid(&block.coinbase, fees), Reject::Coinbase)?;
        let paid = money::subsidy(h.height) + fees; // what `valid` just confirmed the coinbase pays
        let pool = pool.checked_add(paid).ok_or(Reject::Pool)?;

        let due = self.maturing.front().is_some_and(|&(at, _)| at == h.height);
        let matured = if due { self.maturing.front().map_or(0, |(_, cms)| cms.len()) } else { 0 };
        let new = matured + block.txs.iter().map(|tx| tx.outputs.len()).sum::<usize>();
        check(self.tree.size() + new as u64 <= 1 << tree::DEPTH, Reject::Full)?;

        if let Some((_, cms)) = self.maturing.pop_front_if(|(at, _)| *at == h.height) {
            for cm in cms {
                self.tree.append(cm);
            }
        }
        for out in block.txs.iter().flat_map(|tx| &tx.outputs) {
            self.tree.append(out.cm);
        }
        let rewards = block.coinbase.rewards.iter().map(|r| r.output.cm).collect();
        self.maturing.push_back((coinbase::matures_at(h.height), rewards));
        self.spent.extend(spent);
        for outpoint in &t_spent {
            self.unspent.remove(outpoint);
        }
        for tx in &block.txs {
            let id = tx.id();
            self.unspent.extend((0u32..).zip(&tx.t_outputs).map(|(i, out)| ((id, i), (out.value, out.t_addr))));
        }
        self.anchors.push_back(self.tree.root());
        if self.anchors.len() > ANCHORS {
            self.anchors.pop_front();
        }
        self.history.push_back((h.time, h.difficulty));
        if self.history.len() > chain::WINDOW + 1 {
            self.history.pop_front();
        }
        self.pool = pool;
        self.tip = h.id();
        self.height += 1;
        Ok(())
    }
}

fn root(wire: &[Vec<u8>]) -> Digest {
    hash(Tag::Txs, &wire.iter().map(Vec::as_slice).collect::<Vec<_>>())
}

fn check(holds: bool, otherwise: Reject) -> Result<(), Reject> {
    if holds { Ok(()) } else { Err(otherwise) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use money::subsidy;
    use note::{Note, send};

    const MINER: keys::Seed = [9; 32];
    /// Deriving an address makes an SLH-DSA key, which is slow; tests that run a maturity's worth of blocks derive it once.
    static MINER_ADDRESS: std::sync::LazyLock<keys::Address> = std::sync::LazyLock::new(|| keys::address(&MINER, 0));
    const WORK: [u8; 32] = [0; 32]; // meets any difficulty above zero

    type Spoil = (fn(&mut Block), Reject);

    fn time(height: u64) -> u64 {
        1_000_000 + height * chain::TARGET
    }

    /// The next block on `state`, paying the miner the subsidy plus the transactions' fees.
    fn block(state: &State, txs: Vec<Tx>) -> Block {
        let height = state.height();
        let fees: u64 = txs.iter().map(|tx| tx.fee).sum();
        let coinbase = coinbase::pay(height, &[(MINER_ADDRESS.clone(), subsidy(height) + fees)], [1; 32]);
        let header = Header {
            version: VERSION,
            height,
            prev: state.tip(),
            time: time(height),
            difficulty: state.next_difficulty(),
            tree: [0; 64],
            txs: [0; 64],
            nonce: 0,
        };
        let mut b = Block { header, coinbase, txs };
        b.header.txs = b.txs_root();
        b
    }

    fn apply(state: &mut State, b: &Block) -> Result<(), Reject> {
        state.apply(b, &WORK, b.header.time, |_, _| true)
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
        assert_eq!((state.transparent(), state.pool()), (100, mined - 100), "fees stay with the miner's notes");
        assert_eq!(state.unspent(&id, 0), Some((100, keys::t_address(t_keys(0)))));

        let pay_tx = pay(&state, &[(id, 0)], vec![pays(60, 1), pays(30, 0)], 10);
        let paid = pay_tx.id();
        next(&mut state, vec![pay_tx]).unwrap();
        assert_eq!((state.transparent(), state.pool()), (90, mined + subsidy(3) - 90));
        assert_eq!(state.unspent(&id, 0), None);
        assert_eq!(state.unspent(&paid, 1).unwrap().0, 30);

        // Shielding: address 0's 30 go back into notes. The proof would bind `t_in`; here it is handed to `proof_ok`.
        let mut shield = pay(&state, &[(paid, 1)], vec![], 1);
        let notes = spend(&state, [[8; 64], [9; 64]], 1);
        (shield.nullifiers, shield.outputs, shield.proof) = (notes.nullifiers, notes.outputs, notes.proof);
        shield.t_inputs[0].signature = keys::t_sign(t_keys(0), &shield.id(), [4; 32]);
        let b = block(&state, vec![shield]);
        assert_eq!(state.apply(&b, &WORK, b.header.time, |_, t_in| t_in != 30), Err(Reject::Proof));
        state.apply(&b, &WORK, b.header.time, |_, t_in| t_in == 30).unwrap();
        assert_eq!((state.transparent(), state.pool()), (60, mined + subsidy(3) + subsidy(4) - 60));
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

    #[test]
    fn a_block_has_a_size_limit() {
        let mut state = State::default();
        grow(&mut state, 2);
        let big = |nf| Tx { proof: vec![1; tx::BLOCK / 2], ..spend(&state, [[nf; 64], [nf + 1; 64]], 0) };
        assert_eq!(next(&mut state.clone(), vec![big(1), big(3)]), Err(Reject::Size));
        next(&mut state.clone(), vec![big(1)]).unwrap();
    }

    #[test]
    fn unshielding_cannot_take_more_than_the_pool_holds() {
        let mut state = State::default();
        grow(&mut state, 2);
        let all = state.pool();
        assert_eq!(next(&mut state.clone(), vec![unshield(&state, 1, vec![pays(all, 0)], 1)]), Err(Reject::Pool));
        let most = unshield(&state, 1, vec![pays(all - 1, 0)], 1);
        next(&mut state, vec![most]).unwrap();
        assert_eq!((state.transparent(), state.pool()), (all - 1, subsidy(3) + 1));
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
        let cases: [Spoil; 6] = [
            (|b| b.header.version = 2, Reject::Version),
            (|b| b.header.height += 1, Reject::Height),
            (|b| b.header.prev = [7; 64], Reject::Prev),
            (|b| b.header.time = 0, Reject::Time),
            (|b| b.header.difficulty += 1, Reject::Difficulty),
            (|b| b.header.txs = [7; 64], Reject::Txs),
        ];
        for (spoil, why) in cases {
            let mut bad = block(&state, vec![]);
            spoil(&mut bad);
            let before = (state.height(), state.tip(), state.pool());
            assert_eq!(apply(&mut state, &bad), Err(why));
            assert_eq!((state.height(), state.tip(), state.pool()), before);
        }
        assert_eq!(state.apply(&good, &[0xff; 32], good.header.time, |_, _| true), Err(Reject::Work));
        assert_eq!(
            state.apply(&good, &WORK, good.header.time - 10_000, |_, _| true),
            Err(Reject::Time),
            "from the future"
        );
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
        assert_eq!(state.apply(&b, &WORK, b.header.time, |_, _| false), Err(Reject::Proof));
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

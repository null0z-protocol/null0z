//! The chain's state and the one function that changes it, `apply` (spec: "Blocks", "Consensus", "Coinbase",
//! "Proof versions"). A block is checked against every rule before anything changes, so a rejected block leaves the
//! state as it was.
//!
//! Not here yet: reorganizations (going back to a fork point needs block storage), the RandomX hash (passed in as
//! `work`) and proof verification (passed in as `proof_ok` until the proof system exists).

use chain::Header;
use coinbase::Coinbase;
use hash::{Digest, Tag, hash};
use std::collections::{HashSet, VecDeque};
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
    /// The private transactions.
    pub txs: Vec<Tx>,
}

impl Block {
    /// What `Header.txs` must be: a hash of the full wire bytes of the coinbase and every transaction, proofs
    /// included, so a block with one corrupted proof has a different ID from the honest one.
    #[must_use]
    pub fn txs_root(&self) -> Digest {
        let bytes: Vec<Vec<u8>> =
            std::iter::once(self.coinbase.encode()).chain(self.txs.iter().map(Tx::encode)).collect();
        hash(Tag::Txs, &bytes.iter().map(Vec::as_slice).collect::<Vec<_>>())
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

    /// Coins the shielded pool holds, by public accounting: coinbase paid in, fees paid out.
    #[must_use]
    pub fn pool(&self) -> u64 {
        self.pool
    }

    /// The difficulty the next block must carry.
    #[must_use]
    pub fn next_difficulty(&self) -> u64 {
        chain::next_difficulty(&self.history.iter().copied().collect::<Vec<_>>())
    }

    /// Checks `block` against every rule and, only if all hold, applies it. `work` is the block's RandomX hash;
    /// `proof_ok` verifies a transaction's proof; `now` is this node's clock.
    ///
    /// # Errors
    /// The first rule the block breaks; the state is then unchanged.
    pub fn apply(
        &mut self,
        block: &Block,
        work: &[u8; 32],
        now: u64,
        proof_ok: impl Fn(&Tx) -> bool,
    ) -> Result<(), Reject> {
        let h = &block.header;
        let times: Vec<u64> = self.history.iter().map(|&(time, _)| time).collect();
        check(h.version == VERSION, Reject::Version)?;
        check(h.height == self.height, Reject::Height)?;
        check(h.prev == self.tip, Reject::Prev)?;
        check(chain::time_ok(h.time, &times, now), Reject::Time)?;
        check(h.difficulty == self.next_difficulty(), Reject::Difficulty)?;
        check(chain::meets(work, h.difficulty), Reject::Work)?;
        check(h.txs == block.txs_root(), Reject::Txs)?;

        let mut spent = HashSet::new();
        for tx in &block.txs {
            check(self.anchors.contains(&tx.anchor), Reject::Anchor)?;
            check(tx.nullifiers.iter().all(|nf| !self.spent.contains(nf) && spent.insert(*nf)), Reject::Spent)?;
            check(tx.not_before <= h.height, Reject::Early)?;
            check(proof_ok(tx), Reject::Proof)?;
        }
        let fees = block.txs.iter().try_fold(0u64, |sum, tx| sum.checked_add(tx.fee)).ok_or(Reject::Coinbase)?;
        check(block.coinbase.height == h.height && coinbase::valid(&block.coinbase, fees), Reject::Coinbase)?;
        let paid = money::subsidy(h.height) + fees; // what `valid` just confirmed the coinbase pays
        let pool = self.pool.checked_sub(fees).ok_or(Reject::Pool)?.checked_add(paid).ok_or(Reject::Pool)?;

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
        state.apply(b, &WORK, b.header.time, |_| true)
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
            fee,
            proof: vec![1],
        }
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
        assert_eq!(state.apply(&good, &[0xff; 32], good.header.time, |_| true), Err(Reject::Work));
        assert_eq!(
            state.apply(&good, &WORK, good.header.time - 10_000, |_| true),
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
        assert_eq!(state.apply(&b, &WORK, b.header.time, |_| false), Err(Reject::Proof));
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

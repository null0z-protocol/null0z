//! Every block a node knows, and which chain of them is the active one (spec: "Consensus").
//!
//! The active chain is the one with the most work: the largest sum of difficulty. A block is fully checked only when
//! its chain becomes the heaviest, by taking the active chain back to the fork point and applying the other branch;
//! until then it must only show the work its header claims, so storing it costs its sender real work. Of two chains
//! with equal work the one seen first stays.
//!
//! Not here yet: keeping blocks on disk (they are all held in memory), and blocks whose parent has not arrived.

use hash::Digest;
use state::{Block, Reject, State, Undo};
use std::collections::HashMap;
use tx::Tx;

/// Why a block was not taken.
#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    /// Its parent is not known.
    Orphan,
    /// Its proof of work does not meet the difficulty its header claims.
    Work,
    /// Its chain had the most work, but one of the chain's blocks broke this rule. That block and those built on it
    /// in this chain are forgotten.
    Invalid(Reject),
}

/// The block tree and the state at the tip of its heaviest valid chain.
#[derive(Default)]
pub struct Forks {
    state: State,
    blocks: HashMap<Digest, Known>,
    active: Vec<(Digest, Undo)>,
}

struct Known {
    block: Block,
    work: [u8; 32],
    /// Sum of difficulty from genesis to this block.
    total: u128,
}

impl Forks {
    /// The state at the active tip.
    #[must_use]
    pub fn state(&self) -> &State {
        &self.state
    }

    /// Takes in `block`, whose RandomX hash is `work`, and makes its chain the active one if it now has the most
    /// work. Returns whether the tip changed. `proof_ok` and `now` are as for [`State::apply`].
    ///
    /// # Errors
    /// Why the block was refused. The active chain is then as it was.
    pub fn add(
        &mut self,
        block: Block,
        work: [u8; 32],
        now: u64,
        proof_ok: impl Fn(&Tx, u64) -> bool,
    ) -> Result<bool, Refused> {
        let (id, h) = (block.header.id(), &block.header);
        if self.blocks.contains_key(&id) {
            return Ok(false);
        }
        let before = if h.height == 0 { 0 } else { self.blocks.get(&h.prev).ok_or(Refused::Orphan)?.total };
        if !chain::meets(&work, h.difficulty) {
            return Err(Refused::Work);
        }
        let total = before + u128::from(h.difficulty);
        self.blocks.insert(id, Known { block, work, total });
        if total <= self.total() {
            return Ok(false);
        }
        self.switch(id, now, &proof_ok).map(|()| true).map_err(Refused::Invalid)
    }

    fn total(&self) -> u128 {
        self.active.last().map_or(0, |(id, _)| self.blocks[id].total)
    }

    /// Makes the chain ending in `tip` the active one, or puts the old one back and forgets the block that failed.
    fn switch(&mut self, tip: Digest, now: u64, proof_ok: &impl Fn(&Tx, u64) -> bool) -> Result<(), Reject> {
        let mut branch = vec![];
        let mut at = tip;
        let fork = loop {
            let Some(known) = self.blocks.get(&at) else {
                self.forget(&branch); // built on a block that was forgotten for breaking a rule
                return Err(Reject::Prev);
            };
            let h = &known.block.header;
            let height = usize::try_from(h.height).unwrap_or(usize::MAX);
            if self.active.get(height).is_some_and(|(id, _)| *id == at) {
                break height + 1;
            }
            branch.push(at);
            if h.height == 0 {
                break 0;
            }
            at = h.prev;
        };
        let old: Vec<Digest> =
            self.active.drain(fork..).rev().map(|(id, undo)| (id, self.state.undo(undo)).0).collect();
        let Err((bad, why)) = self.extend(branch.iter().rev(), now, proof_ok) else { return Ok(()) };
        for (_, undo) in self.active.drain(fork..).rev() {
            self.state.undo(undo);
        }
        let built_on_it = branch.iter().position(|id| *id == bad).map_or(0, |at| at + 1);
        self.forget(&branch[..built_on_it]);
        // Already checked once, so the proofs are not verified again. If the clock has gone back so far that an
        // old block is now from the future, the chain stays shorter until a block arrives.
        let _ = self.extend(old.iter().rev(), now, &|_, _| true);
        Err(why)
    }

    fn forget(&mut self, ids: &[Digest]) {
        for id in ids {
            self.blocks.remove(id);
        }
    }

    /// Applies known blocks to the tip in order, stopping at the first that breaks a rule.
    fn extend<'a>(
        &mut self,
        ids: impl Iterator<Item = &'a Digest>,
        now: u64,
        proof_ok: &impl Fn(&Tx, u64) -> bool,
    ) -> Result<(), (Digest, Reject)> {
        for id in ids {
            let known = &self.blocks[id];
            let undo = self.state.apply(&known.block, &known.work, now, proof_ok).map_err(|why| (*id, why))?;
            self.active.push((*id, undo));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chain::Header;
    use std::sync::LazyLock;

    static MINER: LazyLock<keys::Address> = LazyLock::new(|| keys::address(&[9; 32], 0));
    const WORK: [u8; 32] = [0; 32]; // meets any difficulty above zero
    const NOW: u64 = 2_000_000;

    /// The next block on `state`, told apart from its rivals by `nonce`, paying the miner `extra` too much.
    fn block(state: &State, nonce: u64, extra: u64) -> Block {
        let height = state.height();
        let coinbase = coinbase::pay(height, &[(MINER.clone(), money::subsidy(height) + extra)], [1; 32]);
        let header = Header {
            version: state::VERSION,
            height,
            prev: state.tip(),
            time: 1_000_000 + height * chain::TARGET,
            difficulty: state.next_difficulty(),
            tree: state.tree_after(&[]).unwrap(),
            txs: [0; 64],
            nonce,
        };
        let mut b = Block { header, coinbase, txs: vec![] };
        b.header.txs = b.txs_root();
        b
    }

    /// Mines `blocks` on `state`, a miner's own view of one branch, and returns them in order.
    fn mine(state: &mut State, blocks: usize, nonce: u64) -> Vec<Block> {
        let mined = (0..blocks).map(|_| {
            let b = block(state, nonce, 0);
            state.apply(&b, &WORK, NOW, |_, _| true).unwrap();
            b
        });
        mined.collect()
    }

    fn add(forks: &mut Forks, b: Block) -> Result<bool, Refused> {
        forks.add(b, WORK, NOW, |_, _| true)
    }

    #[test]
    fn the_chain_with_the_most_work_becomes_active() {
        let (mut forks, mut ours, mut theirs) = (Forks::default(), State::default(), State::default());
        for b in mine(&mut ours, 3, 0) {
            assert_eq!(add(&mut forks, b), Ok(true));
        }
        let mut rival = mine(&mut theirs, 4, 1);
        let last = rival.pop().unwrap();
        for b in rival {
            assert_eq!(add(&mut forks, b), Ok(false), "no more work than ours, so ours stays");
        }
        assert!(*forks.state() == ours);
        assert_eq!(add(&mut forks, last), Ok(true));
        assert!(*forks.state() == theirs, "exactly the state of a node that only ever saw the other chain");

        for b in mine(&mut ours, 2, 0) {
            let _ = add(&mut forks, b);
        }
        assert!(*forks.state() == ours, "and back again, onto blocks set aside earlier");
    }

    #[test]
    fn a_heavier_chain_with_a_bad_block_is_refused_and_ours_put_back() {
        let (mut forks, mut ours, mut theirs) = (Forks::default(), State::default(), State::default());
        for b in mine(&mut ours, 2, 0) {
            add(&mut forks, b).unwrap();
        }
        for b in mine(&mut theirs, 2, 1) {
            add(&mut forks, b).unwrap();
        }
        let greedy = block(&theirs, 1, 1);
        let (id, child) = (greedy.header.id(), Header { height: 3, prev: greedy.header.id(), ..greedy.header.clone() });
        assert_eq!(add(&mut forks, greedy), Err(Refused::Invalid(Reject::Coinbase)));
        assert!(*forks.state() == ours);
        assert!(!forks.blocks.contains_key(&id), "forgotten");
        let orphan = Block { header: child, ..block(&theirs, 1, 0) };
        assert_eq!(add(&mut forks, orphan), Err(Refused::Orphan), "and nothing can build on it");
        assert!(*forks.state() == ours);

        let honest = block(&theirs, 1, 0);
        assert_eq!(add(&mut forks, honest), Ok(true), "the same branch, honestly extended, wins");
    }

    #[test]
    fn blocks_need_a_known_parent_and_their_work() {
        let (mut forks, mut ours) = (Forks::default(), State::default());
        let mut blocks = mine(&mut ours, 2, 0);
        let (second, first) = (blocks.pop().unwrap(), blocks.pop().unwrap());
        assert_eq!(add(&mut forks, second), Err(Refused::Orphan));
        let mut hard = block(&State::default(), 5, 0);
        hard.header.difficulty = 2; // difficulty 1 is met by any hash
        assert_eq!(forks.add(hard, [0xff; 32], NOW, |_, _| true), Err(Refused::Work));
        assert_eq!(add(&mut forks, first), Ok(true));
        let again = block(&State::default(), 0, 0);
        assert_eq!(add(&mut forks, again), Ok(false), "known already");
    }
}

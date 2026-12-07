//! Every block a node knows, and which chain of them is the active one (spec: "Consensus").
//!
//! The active chain is the one with the most work: the largest sum of difficulty. A block is fully checked only when
//! its chain becomes the heaviest, by taking the active chain back to the fork point and applying the other branch.
//! Until then it must be within the size limit, carry the height, difficulty and time its own chain requires, and
//! show the work for that difficulty, so storing it costs its sender what mining it there would. Of two chains with
//! equal work the one seen first stays.
//!
//! Blocks are kept in one file (`crates/store`), each after its RandomX hash; headers and what undoes each active
//! block are held in memory. Opening the file again takes in every block in the order it first came.
//!
//! Not here yet: a state snapshot, so that opening does not check the whole chain again; a floor on a branch's
//! work, so that cheap blocks cannot be stored on an old part of the chain; dropping undo data too deep to need.
//! A block whose parent is not known is refused, for the peer-to-peer code to ask for the parent first.

use chain::Header;
use hash::Digest;
use state::{Block, Reject, State, Undo};
use std::collections::HashMap;
use std::io::{self, ErrorKind};
use std::path::Path;
use store::Store;
use tx::Tx;

/// Why a block was not taken.
#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    /// Its parent is not known.
    Orphan,
    /// It is over the size limit, or its height, difficulty or time is not what its parent's chain requires.
    Header,
    /// Its proof of work does not meet its difficulty.
    Work,
    /// Its chain had the most work, but one of the chain's blocks broke this rule. That block and those built on it
    /// in this chain are forgotten.
    Invalid(Reject),
    /// The block file could not be written or read.
    Disk(ErrorKind),
}

/// The block tree and the state at the tip of its heaviest valid chain.
pub struct Forks {
    state: State,
    store: Store,
    blocks: HashMap<Digest, Known>,
    active: Vec<(Digest, Undo)>,
}

struct Known {
    header: Header,
    /// Sum of difficulty from genesis to this block.
    total: u128,
    /// Where the block is in the file.
    at: u64,
}

impl Forks {
    /// Opens the block file at `path`, making it if it is not there, and takes in every block in it. `proof_ok` and
    /// `now` are as for [`State::apply`].
    ///
    /// # Errors
    /// If the file cannot be opened or read, or holds something that is not a block.
    pub fn open(path: &Path, now: u64, proof_ok: impl Fn(&Tx, u64) -> bool) -> io::Result<Forks> {
        let (store, records) = Store::open(path)?;
        let mut forks = Forks { state: State::default(), store, blocks: HashMap::new(), active: vec![] };
        for at in records {
            let (block, work) = forks.read(at)?;
            if let Err(Refused::Disk(kind)) = forks.take(&block, work, Some(at), now, &proof_ok) {
                return Err(kind.into());
            }
        }
        Ok(forks)
    }

    /// The state at the active tip.
    #[must_use]
    pub fn state(&self) -> &State {
        &self.state
    }

    /// Takes in `block`, whose RandomX hash is `work`, and makes its chain the active one if it now has the most
    /// work. Returns whether the tip changed. `proof_ok` and `now` are as for [`State::apply`].
    ///
    /// # Errors
    /// Why the block was refused. The active chain is then as it was, unless the disk failed while changing it.
    pub fn add(
        &mut self,
        block: &Block,
        work: [u8; 32],
        now: u64,
        proof_ok: impl Fn(&Tx, u64) -> bool,
    ) -> Result<bool, Refused> {
        self.take(block, work, None, now, &proof_ok)
    }

    /// `add`, for a block that is already in the file if `at` says where.
    fn take(
        &mut self,
        block: &Block,
        work: [u8; 32],
        at: Option<u64>,
        now: u64,
        proof_ok: &impl Fn(&Tx, u64) -> bool,
    ) -> Result<bool, Refused> {
        let (id, header) = (block.header.id(), block.header.clone());
        if self.blocks.contains_key(&id) {
            return Ok(false);
        }
        let total = self.before(&header, now)? + u128::from(header.difficulty);
        if !chain::meets(&work, header.difficulty) {
            return Err(Refused::Work);
        }
        let at = if let Some(at) = at {
            at
        } else {
            let record = [&work[..], &block.encode()].concat();
            if record.len() > work.len() + tx::BLOCK {
                return Err(Refused::Header);
            }
            self.store.append(&record).map_err(|e| Refused::Disk(e.kind()))?
        };
        self.blocks.insert(id, Known { header, total, at });
        if total <= self.active.last().map_or(0, |(id, _)| self.blocks[id].total) {
            return Ok(false);
        }
        self.switch(id, now, proof_ok).map(|()| true)
    }

    /// The work of the chain a block with this header extends, if the header is what that chain requires next.
    fn before(&self, h: &Header, now: u64) -> Result<u128, Refused> {
        let (height, before) = match self.blocks.get(&h.prev) {
            Some(parent) => (parent.header.height.wrapping_add(1), parent.total),
            None if h.height == 0 && self.blocks.is_empty() => (0, 0),
            None => return Err(Refused::Orphan),
        };
        let mut past = vec![];
        let mut at = &h.prev;
        while past.len() <= chain::WINDOW
            && let Some(known) = self.blocks.get(at)
        {
            past.push((known.header.time, known.header.difficulty));
            at = &known.header.prev;
        }
        past.reverse();
        let times: Vec<u64> = past.iter().map(|&(time, _)| time).collect();
        let fits =
            h.height == height && h.difficulty == chain::next_difficulty(&past) && chain::time_ok(h.time, &times, now);
        if fits { Ok(before) } else { Err(Refused::Header) }
    }

    /// Makes the chain ending in `tip` the active one, or puts the old one back and forgets the block that failed.
    fn switch(&mut self, tip: Digest, now: u64, proof_ok: &impl Fn(&Tx, u64) -> bool) -> Result<(), Refused> {
        let mut branch = vec![];
        let mut at = tip;
        let fork = loop {
            let Some(known) = self.blocks.get(&at) else {
                self.forget(&branch); // built on a block that was forgotten for breaking a rule
                return Err(Refused::Invalid(Reject::Prev));
            };
            let height = usize::try_from(known.header.height).unwrap_or(usize::MAX);
            if self.active.get(height).is_some_and(|(id, _)| *id == at) {
                break height + 1;
            }
            branch.push(at);
            if known.header.height == 0 {
                break 0;
            }
            at = known.header.prev;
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
        // old block is now from the future, or the disk fails, the chain stays shorter until a block arrives.
        let _ = self.extend(old.iter().rev(), now, &|_, _| true);
        Err(why)
    }

    fn forget(&mut self, ids: &[Digest]) {
        for id in ids {
            self.blocks.remove(id);
        }
    }

    /// Applies known blocks to the tip in order, stopping at the first that breaks a rule or cannot be read.
    fn extend<'a>(
        &mut self,
        ids: impl Iterator<Item = &'a Digest>,
        now: u64,
        proof_ok: &impl Fn(&Tx, u64) -> bool,
    ) -> Result<(), (Digest, Refused)> {
        for id in ids {
            let (block, work) = self.read(self.blocks[id].at).map_err(|e| (*id, Refused::Disk(e.kind())))?;
            let undo = self.state.apply(&block, &work, now, proof_ok).map_err(|why| (*id, Refused::Invalid(why)))?;
            self.active.push((*id, undo));
        }
        Ok(())
    }

    fn read(&mut self, at: u64) -> io::Result<(Block, [u8; 32])> {
        let record = self.store.read(at)?;
        let block = record.split_first_chunk().and_then(|(work, block)| Some((Block::decode(block)?, *work)));
        block.ok_or(ErrorKind::InvalidData.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::LazyLock;

    static MINER: LazyLock<keys::Address> = LazyLock::new(|| keys::address(&[9; 32], 0));
    const WORK: [u8; 32] = [0; 32]; // meets any difficulty
    const NOW: u64 = 2_000_000;

    /// The next block on `state`, told apart from its rivals by `nonce`, paying the miner `extra` too much. Blocks
    /// come at twice the target rate, so the difficulty rises above 1, which any hash meets.
    fn block(state: &State, nonce: u64, extra: u64) -> Block {
        let height = state.height();
        let coinbase = coinbase::pay(height, &[(MINER.clone(), money::subsidy(height) + extra)], [1; 32]);
        let header = Header {
            version: state::VERSION,
            height,
            prev: state.tip(),
            time: 1_000_000 + height * chain::TARGET / 2,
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

    fn add(forks: &mut Forks, b: &Block) -> Result<bool, Refused> {
        forks.add(b, WORK, NOW, |_, _| true)
    }

    fn file(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!("coin-forks-{}-{name}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        path
    }

    fn open(path: &Path) -> Forks {
        Forks::open(path, NOW, |_, _| true).unwrap()
    }

    /// A node and a miner's view after `shared` blocks that every branch in the test builds on.
    fn start(path: &Path, shared: usize) -> (Forks, State) {
        let (mut forks, mut state) = (open(path), State::default());
        for b in mine(&mut state, shared, 0) {
            assert_eq!(add(&mut forks, &b), Ok(true));
        }
        (forks, state)
    }

    #[test]
    fn the_chain_with_the_most_work_becomes_active_and_is_there_after_a_restart() {
        let path = file("most-work");
        let (mut forks, mut ours) = start(&path, 2);
        let mut theirs = ours.clone();
        for b in mine(&mut ours, 3, 0) {
            assert_eq!(add(&mut forks, &b), Ok(true));
        }
        let mut rival = mine(&mut theirs, 4, 1);
        let last = rival.pop().unwrap();
        for b in rival {
            assert_eq!(add(&mut forks, &b), Ok(false), "no more work than ours, so ours stays");
        }
        assert!(*forks.state() == ours);
        assert_eq!(add(&mut forks, &last), Ok(true));
        assert!(*forks.state() == theirs, "exactly the state of a node that only ever saw the other chain");

        for b in mine(&mut ours, 2, 0) {
            let _ = add(&mut forks, &b);
        }
        assert!(*forks.state() == ours, "and back again, onto blocks set aside earlier");

        drop(forks);
        assert!(*open(&path).state() == ours, "read back from the file");
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn a_heavier_chain_with_a_bad_block_is_refused_and_ours_put_back() {
        let path = file("bad-block");
        let (mut forks, mut ours) = start(&path, 2);
        let mut theirs = ours.clone();
        for b in mine(&mut ours, 2, 0) {
            add(&mut forks, &b).unwrap();
        }
        for b in mine(&mut theirs, 2, 1) {
            add(&mut forks, &b).unwrap();
        }
        let greedy = block(&theirs, 1, 1);
        let id = greedy.header.id();
        assert_eq!(add(&mut forks, &greedy), Err(Refused::Invalid(Reject::Coinbase)));
        assert!(*forks.state() == ours);
        let mut child = block(&theirs, 1, 0);
        (child.header.height, child.header.prev) = (child.header.height + 1, id);
        assert_eq!(add(&mut forks, &child), Err(Refused::Orphan), "forgotten, so nothing can build on it");

        let honest = block(&theirs, 1, 0);
        assert_eq!(add(&mut forks, &honest), Ok(true), "the same branch, honestly extended, wins");
        theirs.apply(&honest, &WORK, NOW, |_, _| true).unwrap();
        drop(forks);
        assert!(*open(&path).state() == theirs, "the bad block is in the file and is refused again");
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn a_block_is_stored_only_if_it_fits_its_own_chain() {
        let path = file("fits");
        let (mut forks, mut ours) = (open(&path), State::default());
        let mut blocks = mine(&mut ours, 2, 0);
        let (second, first) = (blocks.pop().unwrap(), blocks.pop().unwrap());
        assert_eq!(add(&mut forks, &second), Err(Refused::Orphan));
        assert_eq!(add(&mut forks, &first), Ok(true));
        assert_eq!(add(&mut forks, &first), Ok(false), "known already");
        assert_eq!(add(&mut forks, &block(&State::default(), 5, 0)), Err(Refused::Orphan), "one first block only");
        add(&mut forks, &second).unwrap();

        let next = block(&ours, 0, 0);
        assert!(next.header.difficulty > 1);
        assert_eq!(forks.add(&next, [0xff; 32], NOW, |_, _| true), Err(Refused::Work));
        let header = |change: fn(&mut Header)| {
            let mut b = block(&ours, 0, 0);
            change(&mut b.header);
            b
        };
        for wrong in [
            header(|h| h.difficulty -= 1),
            header(|h| h.height += 1),
            header(|h| h.time = NOW + chain::FUTURE_LIMIT + 1),
        ] {
            assert_eq!(add(&mut forks, &wrong), Err(Refused::Header));
        }
        assert_eq!(
            std::fs::metadata(&path).unwrap().len(),
            2 * (4 + 32) + (first.encode().len() + second.encode().len()) as u64
        );
        assert_eq!(add(&mut forks, &next), Ok(true));
        std::fs::remove_file(&path).unwrap();
    }
}

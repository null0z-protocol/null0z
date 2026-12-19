//! Every block a node knows, and which chain of them is the active one (spec: "Consensus", "Blocks", "Tracing
//! counterfeit coins").
//!
//! The active chain is the one with the most work: the largest sum of difficulty. A block is fully checked only when
//! its chain becomes the heaviest, by taking the active chain back to the fork point and applying the other branch.
//! Until then it must be within the size limit, carry the height, difficulty and time its own chain requires, and
//! show the work for that difficulty, so storing it costs its sender what mining it there would. Of two chains with
//! equal work the one seen first stays.
//!
//! A node keeps the last `KEEP` blocks (`crates/store`) and what undoes each one. About once a day it saves a
//! snapshot (the state, the undo data and every header it holds) and deletes the block files it no longer needs,
//! unless it is an archive node. Opening reads the snapshot and takes in the blocks that came after it.
//!
//! A block's proofs are nearly all of its bytes and are needed once, to check it, so they are kept apart from the
//! rest of it and for less time: those of the blocks since the snapshot before the last, one to two days. An
//! older block is still its header's without them (`Block::light`): a wallet can read it and a node can put it
//! back on its chain, but only an archive node can hand it to a node that must check it.
//!
//! How far back a chain may branch off is not a rule of the chain, but no node takes by itself one that leaves
//! its own more than `DEEPEST` blocks back; below that the most work wins. An archive node follows such a chain by
//! applying its blocks again from the first. A pruned node no longer has them, so it answers
//! `Refused::Deep`, which tells the peer-to-peer code to fetch the chain again from an archive node.
//!
//! Not here yet: that fetching; a database for the state, which is held in memory and written whole. A block
//! whose parent is not known is refused, and `crates/peer` asks for blocks parent first, and only for a chain
//! whose headers have shown more work, so cheap blocks on an old part of the chain are never asked for.

use chain::monero::{self, Seen};
use chain::{End, Header};
use hash::Digest;
use state::{Block, Reject, State, Undo};
use std::collections::{HashMap, VecDeque};
use std::fs::{self, File};
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};
use store::{At, Store};
use tx::{Proved, Tx, take};

/// How many blocks a pruned node keeps, and so how far back it can leave its chain by itself: about a week.
pub const KEEP: usize = if cfg!(test) { 12 } else { 2_016 };
/// Blocks between snapshots: about a day.
const EVERY: u64 = if cfg!(test) { 5 } else { 288 };

/// How far below its tip a chain may branch off and this node still take it by itself when it has more work: a day
/// of blocks. A longer private chain is how a miner with most of the work rewrites history (`docs/difficulty.md`);
/// a node that refuses it keeps its own, and its operator, who sees the other chain's tip, decides.
/// Provisional (release 9).
pub const DEEPEST: u64 = if cfg!(test) { 40 } else { 288 };

/// Why a block was not taken.
#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    /// Its parent is not known.
    Orphan,
    /// It is over the size limit, or its height, difficulty or time is not what its parent's chain requires.
    Header,
    /// Its proof of work does not meet its difficulty.
    Work,
    /// It branches off below the blocks this pruned node still has, or more than `DEEPEST` below its tip. Not a
    /// verdict on the block: if peers show that chain to have the most work, the node must fetch it from the first
    /// block and check it, or its operator choose it.
    Deep,
    /// Its chain had the most work, but one of the chain's blocks broke this rule. That block and those built on it
    /// in this chain are forgotten.
    Invalid(Reject),
    /// The block files or the snapshot could not be written or read.
    Disk(ErrorKind),
}

/// Whether a block lacks what proves its shielded transactions: its merge is only a hash, or it has none and a
/// proof is only a hash.
fn unproven(block: &Block) -> bool {
    block.merge.len() == 64 || block.merge.is_empty() && block.txs.iter().any(Tx::pruned)
}

/// Whether a block held with a merge made after it was mined has a merge of the proofs it stands for. Anyone can
/// attach a merge to an honest block, and one kept under the block's ID would be blamed on the peer that later
/// brings the block it waits for, so it is checked before it is kept. A merge made later is of
/// payments no transparent coin pays into.
fn late_holds(block: &Block, proof_ok: &impl Fn(Proved<'_>) -> bool) -> bool {
    if block.merge.is_empty() || block.header.txs == block.txs_root() {
        return true;
    }
    let of: Vec<_> = block.txs.iter().filter(|tx| tx.shielded() && tx.pruned()).map(|tx| (tx, 0)).collect();
    of.iter().all(|(tx, _)| tx.t_inputs.is_empty()) && proof_ok(Proved::Merge(&of, &block.merge))
}

/// The block tree and the state at the tip of its heaviest valid chain.
pub struct Forks {
    dir: PathBuf,
    archive: bool,
    state: State,
    store: Store,
    /// The proofs of each block, as one record.
    proofs: Store,
    /// Merges made after their blocks were mined (`docs/block.md`): a block's ID, then what its record of proofs
    /// holds once the merge stands for those it is of. Never deleted: this is what an old block is checked by.
    merges: Store,
    /// Each known header's `aux`, the Monero block a merged block carries: up to `chain::AUX` bytes a header, kept
    /// here and not in memory.
    auxes: Store,
    /// Where each block's merge is in `merges`.
    late: HashMap<Digest, At>,
    /// The active chain's blocks below this height need their record of proofs no more.
    shed: usize,
    /// The lowest height the active chain was reorganized at since [`Forks::reorganized`] was last asked.
    low: usize,
    blocks: HashMap<Digest, Known>,
    active: Vec<Digest>,
    /// What undoes the last blocks of the active chain, at most `KEEP` of them.
    undos: VecDeque<Undo>,
    /// The state's height at the last snapshot.
    saved: u64,
    /// Whether the caller writes the snapshots ([`Forks::save_aside`]), not [`Forks::add`].
    aside: bool,
}

/// A snapshot made in memory by [`Forks::snapshot`], for its caller to write with the forks let go.
pub struct Snapshot {
    /// The file's parts in order: its start, the state, then the undos and headers.
    parts: [Vec<u8>; 3],
    dir: PathBuf,
    /// The floor it was made at, and the first file of proofs written after it.
    floor: u64,
    proofs: u32,
}

impl Snapshot {
    /// Writes the snapshot beside the old one and renames it over it, so a crash leaves one of the two whole.
    ///
    /// # Errors
    /// If the disk fails: the snapshot before stays whole.
    pub fn write(&self) -> io::Result<()> {
        let new = self.dir.join("snapshot.new");
        let mut file = File::create(&new)?;
        for part in &self.parts {
            file.write_all(part)?;
        }
        file.sync_all()?;
        fs::rename(new, self.dir.join("snapshot"))
    }
}

struct Known {
    header: Header,
    /// Sum of difficulty from genesis to this block.
    total: u128,
    /// Where the block is in the block files, if its file has not been deleted.
    at: At,
    /// What the merged blocks up to it have shown of Monero.
    seen: Seen,
    /// Where its header's `aux` is in `auxes`, if it has one: `header` holds none.
    aux: Option<At>,
}

impl Forks {
    /// Opens the node's directory, making it if it is not there: reads the snapshot, then takes in every block that
    /// came after it, or block 0 (`state::genesis`) into a directory with none. An archive node keeps every block file. `proof_ok` is as for [`State::apply`]. No
    /// block read back is too new: each was held against the clock when it was first taken, and a clock set back
    /// since must not cut the chain short.
    ///
    /// # Errors
    /// If the directory cannot be opened or read, or holds a snapshot or a block that does not parse.
    pub fn open(dir: &Path, archive: bool, proof_ok: impl Fn(Proved<'_>) -> bool + Sync) -> io::Result<Forks> {
        fs::create_dir_all(dir)?;
        let (from, state, undos, blocks) = match fs::read(dir.join("snapshot")) {
            Ok(bytes) => snapshot(&bytes).ok_or(ErrorKind::InvalidData)?,
            Err(e) if e.kind() == ErrorKind::NotFound => (0, State::default(), VecDeque::new(), HashMap::new()),
            Err(e) => return Err(e),
        };
        let (mut active, mut at) = (vec![], state.tip());
        while (active.len() as u64) < state.height()
            && let Some(known) = blocks.get(&at)
        {
            active.push(at);
            at = known.header.prev;
        }
        if active.len() as u64 != state.height() {
            return Err(ErrorKind::InvalidData.into());
        }
        active.reverse();
        let (store, records) = Store::open(dir, from)?;
        fs::create_dir_all(dir.join("proofs"))?;
        let (proofs, _) = Store::open(&dir.join("proofs"), 0)?;
        fs::create_dir_all(dir.join("merges"))?;
        let (merges, kept) = Store::open(&dir.join("merges"), 0)?;
        let of = |at| Ok::<_, io::Error>((*merges.read(at)?.first_chunk().ok_or(ErrorKind::InvalidData)?, at));
        let late = kept.into_iter().map(of).collect::<io::Result<_>>()?;
        fs::create_dir_all(dir.join("aux"))?;
        let (mut auxes, _) = Store::open(&dir.join("aux"), 0)?;
        let mut blocks = blocks;
        // A snapshot from before `auxes` holds each header whole.
        for known in blocks.values_mut().filter(|known| !known.header.aux.is_empty()) {
            known.aux = Some(auxes.append(&std::mem::take(&mut known.header.aux))?);
        }
        let (dir, saved, shed, low) = (dir.to_path_buf(), state.height(), 0, usize::MAX);
        let mut forks = Forks {
            dir,
            archive,
            state,
            store,
            proofs,
            merges,
            auxes,
            late,
            shed,
            low,
            blocks,
            active,
            undos,
            saved,
            aside: false,
        };
        for at in records {
            let (block, work) = forks.read(at, true)?;
            if let Err(Refused::Disk(kind)) = forks.take(&block, |_, _| work, Some(at), u64::MAX, &proof_ok) {
                return Err(kind.into());
            }
        }
        // Every chain starts with block 0, the one in the code. Its difficulty is `START`, which every hash meets.
        if forks.active.is_empty() {
            match forks.take(&state::genesis(), |_, _| [0; 32], None, u64::MAX, &proof_ok) {
                Err(Refused::Disk(kind)) => return Err(kind.into()),
                Err(_) => return Err(ErrorKind::InvalidData.into()),
                Ok(_) => {}
            }
        }
        Ok(forks)
    }

    /// The state at the active tip.
    #[must_use]
    pub fn state(&self) -> &State {
        &self.state
    }

    /// The ID of the active chain's block at `height`, if it is that long.
    #[must_use]
    pub fn at(&self, height: usize) -> Option<Digest> {
        self.active.get(height).copied()
    }

    /// The header of a block this node knows.
    #[must_use]
    pub fn header(&self, id: &Digest) -> Option<&Header> {
        self.blocks.get(id).map(|known| &known.header)
    }

    /// A known header with its `aux`, read from the disk: as it is sent to a peer.
    #[must_use]
    pub fn full(&self, id: &Digest) -> Option<Header> {
        let known = self.blocks.get(id)?;
        let aux = known.aux.map(|at| self.auxes.read(at)).transpose().ok()?.unwrap_or_default();
        Some(Header { aux, ..known.header.clone() })
    }

    /// A known block, if this node still holds it and its proofs.
    #[must_use]
    pub fn block(&self, id: &Digest) -> Option<Block> {
        Some(self.read(self.blocks.get(id)?.at, true).ok()?.0).filter(|block| !unproven(block))
    }

    /// A known block without its proofs, if its file has not been deleted.
    #[must_use]
    pub fn light(&self, id: &Digest) -> Option<Block> {
        let at = self.blocks.get(id)?.at;
        // A merge made later shows as its hash, so who asks takes the block whole: the proofs it stands for are
        // held as their hashes alone.
        if self.late.contains_key(id) {
            return Block::decode(&self.read(at, true).ok()?.0.light());
        }
        Some(self.read(at, false).ok()?.0)
    }

    /// The first block of the active chain at height `from` or above that a merge can be made for: one held
    /// whole, with no merge, and two payments of one shape that no transparent coin pays into. Its
    /// height, the block, and which of its transactions those are: the rest keep their proofs.
    /// Who merges takes the block and works without the chain: `proof::merge::merged` is minutes of work.
    #[must_use]
    pub fn unmerged(&self, from: usize) -> Option<(usize, Block, Vec<usize>)> {
        (from..self.active.len()).find_map(|height| {
            let block = self.block(&self.active[height]).filter(|block| block.merge.is_empty())?;
            let of: Vec<usize> = (0..block.txs.len()).filter(|&at| block.txs[at].t_inputs.is_empty()).collect();
            let merges = tx::merges(&of.iter().map(|&at| &block.txs[at]).collect::<Vec<_>>());
            let of: Vec<usize> = of.into_iter().zip(merges).filter_map(|(at, merges)| merges.then_some(at)).collect();
            (!of.is_empty()).then_some((height, block, of))
        })
    }

    /// The lowest height the active chain was reorganized at since this was last asked, if it was: a node that
    /// walks the chain goes back there.
    pub fn reorganized(&mut self) -> Option<usize> {
        Some(std::mem::replace(&mut self.low, usize::MAX)).filter(|low| *low != usize::MAX)
    }

    /// Keeps `merge`, the merge of the transactions `of` of `block` as [`Forks::unmerged`] gave them, to stand in
    /// place of their proofs from now on.
    ///
    /// # Errors
    /// If the disk fails.
    pub fn merged(&mut self, mut block: Block, of: &[usize], merge: &[u8]) -> io::Result<()> {
        for &at in of {
            let tx = block.txs.get_mut(at).ok_or(ErrorKind::InvalidInput)?;
            tx.proof = hash::hash(hash::Tag::Light, &[&tx.proof]).to_vec();
        }
        let proofs = block.txs.iter().map(|tx| &tx.proof[..]).chain([merge]);
        let record: Vec<u8> = proofs.flat_map(|proof| [&len(proof)[..], proof].concat()).collect();
        let id = block.header.id();
        let at = self.merges.append(&[&id[..], &record].concat())?;
        self.late.insert(id, at);
        Ok(())
    }

    /// Deletes the records of proofs that merges have made needless: those of the active chain's blocks up to
    /// the first that has a proof and no merge. For a node that keeps every block and merges them in order.
    ///
    /// # Errors
    /// If the disk fails.
    pub fn shed(&mut self) -> io::Result<()> {
        let mut first = self.proofs.newest();
        while let Some(id) = self.active.get(self.shed) {
            let record = self.store.read(self.blocks[id].at)?;
            let (file, block) = (record[32..].first_chunk().copied(), record.get(44..).and_then(Block::decode));
            let (Some(file), Some(block)) = (file, block) else { return Err(ErrorKind::InvalidData.into()) };
            if !self.late.contains_key(id) && block.txs.iter().any(|tx| !tx.proof.is_empty()) {
                first = u32::from_le_bytes(file);
                break;
            }
            self.shed += 1;
        }
        self.proofs.keep(&(first..self.proofs.newest()).collect())
    }

    /// The transactions of the active chain whose proof `proof_ok` refuses, each as its height and ID, and those
    /// it cannot judge: a merge proved them and their own proofs are gone, so a fault in the merge is not traced
    /// here. Handed a verifier with a fault mended, it finds every transaction that got in through
    /// the fault. `None` if a block of the chain is no longer held: only an archive node can trace.
    #[must_use]
    pub fn forged(&self, proof_ok: impl Fn(&Tx, u64) -> bool) -> Option<(Traced, Traced)> {
        let (mut forged, mut merged) = (vec![], vec![]);
        for (height, id) in (0..).zip(&self.active) {
            for tx in self.block(id)?.txs.iter().filter(|tx| tx.shielded()) {
                if tx.pruned() {
                    merged.push((height, tx.id()));
                } else if !proof_ok(tx, height) {
                    forged.push((height, tx.id()));
                }
            }
        }
        Some((forged, merged))
    }

    /// The end of the chain at block `id`, for checking headers that follow it. 64 zero bytes, or what block 0
    /// commits to in their place (`chain::GENESIS_PREV`), name the chain with no block, which every chain starts from: a node that holds blocks still measures another chain from its
    /// first block, or two nodes that each mined before they met could never agree.
    #[must_use]
    pub fn end(&self, id: &Digest) -> Option<End> {
        let Some(last) = self.blocks.get(id) else {
            let none = *id == [0; 64] || *id == chain::GENESIS_PREV;
            return none.then(|| End::new(*id, 0, 0, (0, (0, 0)), vec![], [[0; 64]; 2]));
        };
        let mut past = vec![];
        let mut at = id;
        while past.len() < chain::MEDIAN_OF
            && let Some(known) = self.blocks.get(at)
        {
            past.push((known.header.time, known.header.difficulty));
            at = &known.header.prev;
        }
        past.reverse();
        let epoch = last.header.height & !(chain::EPOCH - 1);
        let keys = [
            epoch.checked_sub(chain::EPOCH).map_or([0; 64], |before| self.ancestor(id, before)),
            self.ancestor(id, epoch),
        ];
        let at = |height| {
            self.blocks.get(&self.ancestor(id, height)).map(|block| (block.header.time, block.header.difficulty))
        };
        let genesis = at(0).map_or(0, |(time, _)| time);
        let anchor = if last.header.height >= chain::ANCHOR { at(chain::ANCHOR).unwrap_or_default() } else { (0, 0) };
        let from = (genesis, anchor);
        Some(End::new(*id, last.header.height.wrapping_add(1), last.total, from, past, keys).seen(last.seen))
    }

    /// The block at `height` on the chain that ends with block `id`: zeros if this node does not know it.
    fn ancestor(&self, id: &Digest, height: u64) -> Digest {
        let active = |height: u64| usize::try_from(height).ok().and_then(|height| self.active.get(height));
        let mut at = id;
        while let Some(Known { header, .. }) = self.blocks.get(at) {
            if header.height == height {
                return *at;
            }
            if active(header.height) == Some(at) {
                return active(height).copied().unwrap_or([0; 64]);
            }
            at = &header.prev;
        }
        [0; 64]
    }

    /// Blocks of the active chain that tell a peer where this node is: the last, then back by 1, 2, 4 and so on,
    /// with the block `DEEPEST` back among them, then the first. A peer's headers start at the first it holds, and
    /// the chain they make is judged deep from there (`far`): without that block a fork 256 to 287 back was met at
    /// 511 and left, though `take` takes it.
    #[must_use]
    pub fn locator(&self) -> Vec<Digest> {
        let (mut ids, mut back, deepest) = (vec![], 0, usize::try_from(DEEPEST).unwrap_or(usize::MAX));
        while back < self.active.len() {
            ids.push(self.active[self.active.len() - 1 - back]);
            back = if back < deepest && back * 2 + 1 > deepest { deepest } else { back * 2 + 1 };
        }
        ids.extend(self.active.first().filter(|first| ids.last() != Some(first)));
        ids
    }

    /// Up to `most` headers of the active chain, read until they pass `room` bytes: those after the first block of
    /// `locator` that is on it, or from the chain's first block if none is. The reading stops there, so a question
    /// costs no more of the disk than its answer holds.
    #[must_use]
    pub fn after(&self, locator: &[Digest], most: usize, room: usize) -> Vec<Header> {
        let from = self.past(locator);
        let mut left = Some(room);
        let fits = |h: &Header| {
            let fit = left.is_some();
            left = left.and_then(|left| left.checked_sub(chain::HEADER + h.aux.len()));
            fit
        };
        self.active[from..].iter().take(most).map_while(|id| self.full(id)).take_while(fits).collect()
    }

    /// Up to `most` headers of the active chain from where [`Forks::after`] starts, each without its `aux`: from
    /// memory, so the question reads nothing from the disk, and the answer is `most` long wherever the chain goes
    /// on, which is how who asked tells its end.
    #[must_use]
    pub fn bare(&self, locator: &[Digest], most: usize) -> Vec<Header> {
        self.active[self.past(locator)..].iter().take(most).filter_map(|id| self.header(id).cloned()).collect()
    }

    /// The height after the first block of `locator` that is on the active chain, 0 if none is.
    fn past(&self, locator: &[Digest]) -> usize {
        let on_chain = |id: &Digest| {
            let height = usize::try_from(self.blocks.get(id)?.header.height).ok()?;
            (self.active.get(height) == Some(id)).then_some(height + 1)
        };
        locator.iter().find_map(on_chain).unwrap_or(0)
    }

    /// Takes in `block` and makes its chain the active one if it now has the most work. Returns whether the tip
    /// changed. `work` is RandomX: the hash, under the key it is given, of the header bytes it is given. `proof_ok`
    /// and `now` are as for [`State::apply`].
    ///
    /// # Errors
    /// Why the block was refused. The active chain is then as it was, unless the disk failed.
    pub fn add(
        &mut self,
        block: &Block,
        work: impl FnOnce(&[u8; 32], &[u8]) -> [u8; 32],
        now: u64,
        proof_ok: impl Fn(Proved<'_>) -> bool + Sync,
    ) -> Result<bool, Refused> {
        let changed = self.take(block, work, None, now, &proof_ok)?;
        if !self.aside && self.due() {
            self.save().map_err(|e| Refused::Disk(e.kind()))?;
        }
        Ok(changed)
    }

    /// Leaves the snapshots every `EVERY` blocks to the caller, who writes them with the forks let go when
    /// [`Forks::due`] says one is (a node, whose chain is locked while a snapshot is written). The first is due
    /// `early` blocks (at most `EVERY`) sooner, so nodes that started together do not all write at one height.
    pub fn save_aside(&mut self, early: u64) {
        self.aside = true;
        self.saved = self.saved.saturating_sub(early % EVERY);
    }

    /// Whether a snapshot is due: `EVERY` blocks since the last.
    #[must_use]
    pub fn due(&self) -> bool {
        self.state.height() >= self.saved + EVERY
    }

    /// `add`, for a block that is already in the block files if `at` says where.
    fn take(
        &mut self,
        block: &Block,
        work: impl FnOnce(&[u8; 32], &[u8]) -> [u8; 32],
        at: Option<At>,
        now: u64,
        proof_ok: &(impl Fn(Proved<'_>) -> bool + Sync),
    ) -> Result<bool, Refused> {
        let (id, header) = (block.header.id(), block.header.clone());
        if self.blocks.contains_key(&id) {
            return Ok(false);
        }
        state::unmerged(block).map_err(Refused::Invalid)?;
        let (total, key, seen) = self.fits(&header, now)?;
        let work = chain::work_of(&header, &key, work).filter(|work| chain::meets(work, header.difficulty));
        let work = work.ok_or(Refused::Work)?;
        let at = if let Some(at) = at {
            at
        } else {
            // Its header's own, before it is kept under the header's ID: another body kept there would stand
            // in the way of the true one.
            if block.encode().len() > tx::BLOCK + tx::PROOFS
                || unproven(block)
                || !block.rooted()
                || !late_holds(block, proof_ok)
            {
                return Err(Refused::Header);
            }
            let disk = |e: io::Error| Refused::Disk(e.kind());
            // The merge after the proofs: both are dropped together.
            let proofs = block.txs.iter().map(|tx| &tx.proof).chain([&block.merge]);
            let proofs: Vec<u8> = proofs.flat_map(|proof| [&len(proof)[..], proof].concat()).collect();
            let (file, start) = self.proofs.append(&proofs).map_err(disk)?;
            let record = [&work[..], &file.to_le_bytes(), &start.to_le_bytes(), &block.light()].concat();
            self.store.append(&record).map_err(disk)?
        };
        let disk = |e: io::Error| Refused::Disk(e.kind());
        let aux = (!header.aux.is_empty()).then(|| self.auxes.append(&header.aux)).transpose().map_err(disk)?;
        self.blocks.insert(id, Known { header: Header { aux: vec![], ..header }, total, at, seen, aux });
        if total <= self.active.last().map_or(0, |id| self.blocks[id].total) {
            return Ok(false);
        }
        if self.leaves(&id) && !self.outweighs(total) {
            return Err(Refused::Deep);
        }
        self.switch(id, now, proof_ok)?;
        self.undos.drain(..self.undos.len().saturating_sub(KEEP));
        Ok(true)
    }

    /// Whether a chain that goes on from `end` branches off below the blocks this node keeps: it takes it only
    /// from the disk, and a peer's headers for it are not worth a RandomX hash.
    #[must_use]
    pub fn deep(&self, end: &End) -> bool {
        !self.archive && end.height < self.floor()
    }

    /// Whether a chain that goes on from `end` leaves the active one more than `DEEPEST` blocks below its end.
    #[must_use]
    pub fn far(&self, end: &End) -> bool {
        end.height.saturating_add(DEEPEST) < self.state.height()
    }

    /// Whether a chain of `total` work is taken though it leaves the active one more than `DEEPEST` back: it has
    /// twice the active chain's work from the first block. A miner with most of the work cannot double a chain's
    /// whole work in a private one; a node that was first shown a cheap chain of `DEEPEST` blocks leaves it for
    /// the real one.
    #[must_use]
    pub fn outweighs(&self, total: u128) -> bool {
        total / 2 >= self.active.last().map_or(0, |id| self.blocks[id].total)
    }

    /// Whether the chain ending in `tip` leaves the active one more than `DEEPEST` blocks below its end.
    fn leaves(&self, tip: &Digest) -> bool {
        let Some(below) = self.state.height().checked_sub(DEEPEST) else { return false };
        usize::try_from(below).ok().and_then(|at| self.active.get(at)) != Some(&self.ancestor(tip, below))
    }

    /// The lowest height a node still holds blocks and undo data for.
    fn floor(&self) -> u64 {
        self.state.height().saturating_sub(KEEP as u64)
    }

    /// The work of the chain up to a block with this header and the RandomX key it is mined under, if the header is
    /// what its parent's chain requires next.
    fn fits(&self, h: &Header, now: u64) -> Result<(u128, [u8; 32], Seen), Refused> {
        let mut end = self.end(&h.prev).ok_or(Refused::Orphan)?;
        if self.deep(&end) || self.cut(&h.prev) {
            return Err(Refused::Deep);
        }
        let key = end.key();
        if end.push(h, now) { Ok((end.total, key, end.monero())) } else { Err(Refused::Header) }
    }

    /// Whether the chain ending at block `id` reaches back into blocks this node has dropped, so its end would be
    /// measured with a short past or a key of zeros: a header on it is then `Deep`, to be fetched from an archive
    /// node, not refused as breaking a rule and its sender blamed.
    fn cut(&self, id: &Digest) -> bool {
        let Some(last) = self.blocks.get(id) else { return false };
        let mut at = id;
        for _ in 0..chain::MEDIAN_OF {
            match self.blocks.get(at) {
                Some(known) if known.header.height == 0 => break,
                Some(known) => at = &known.header.prev,
                None => return true,
            }
        }
        let epoch = last.header.height & !(chain::EPOCH - 1);
        let gone = |height| self.ancestor(id, height) == [0; 64];
        gone(epoch) || epoch.checked_sub(chain::EPOCH).is_some_and(gone)
    }

    /// Makes the chain ending in `tip` the active one, or puts the old one back and forgets the block that failed.
    fn switch(
        &mut self,
        tip: Digest,
        now: u64,
        proof_ok: &(impl Fn(Proved<'_>) -> bool + Sync),
    ) -> Result<(), Refused> {
        let mut branch = vec![];
        let mut at = tip;
        let fork = loop {
            let Some(known) = self.blocks.get(&at) else {
                self.forget(&branch); // built on a block that was forgotten for breaking a rule
                return Err(Refused::Invalid(Reject::Prev));
            };
            let height = usize::try_from(known.header.height).unwrap_or(usize::MAX);
            if self.active.get(height) == Some(&at) {
                break height + 1;
            }
            branch.push(at);
            if known.header.height == 0 {
                break 0;
            }
            at = known.header.prev;
        };
        // Blocks that come in below where `shed` and a merging node have reached are looked at again.
        if fork < self.active.len() {
            (self.shed, self.low) = (self.shed.min(fork), self.low.min(fork));
        }
        let deep = self.active.len() - fork > self.undos.len();
        if deep && !self.archive {
            return Err(Refused::Deep);
        }
        let old: Vec<Digest> = self.active.drain(fork..).rev().collect();
        if deep {
            // A failure here (the disk, the clock) leaves the old chain to put back, not a shorter one.
            if let Err(why) = self.again(now) {
                let _ = self.extend(old.iter().rev(), now, &|_| true, false);
                return Err(why);
            }
        } else {
            self.undo(old.len());
        }
        let Err((bad, why)) = self.extend(branch.iter().rev(), now, proof_ok, true) else { return Ok(()) };
        self.undo(self.active.len() - fork);
        self.active.truncate(fork);
        // Only a block that breaks a rule is forgotten, and those built on it: one not read from the disk, or
        // whose proofs are dropped, is still the block its header names.
        if matches!(why, Refused::Invalid(_)) {
            let built_on_it = branch.iter().position(|id| *id == bad).map_or(0, |at| at + 1);
            self.forget(&branch[..built_on_it]);
        }
        // Already checked once, so the proofs are not verified again. If the clock has gone back so far that an
        // old block is now from the future, or the disk fails, the chain stays shorter until a block arrives.
        let _ = self.extend(old.iter().rev(), now, &|_| true, false);
        Err(why)
    }

    /// Builds the state of the active chain from its first block, for a fork below the undo data. The blocks were
    /// checked once, so their proofs are not verified again.
    fn again(&mut self, now: u64) -> Result<(), Refused> {
        let active = std::mem::take(&mut self.active);
        (self.state, self.undos) = (State::default(), VecDeque::new());
        self.extend(active.iter(), now, &|_| true, false).map_err(|(_, why)| why)?;
        self.undos.drain(..self.undos.len().saturating_sub(KEEP));
        Ok(())
    }

    /// Takes the last `blocks` blocks off the state.
    fn undo(&mut self, blocks: usize) {
        for undo in self.undos.drain(self.undos.len() - blocks..).rev() {
            self.state.undo(undo);
        }
    }

    fn forget(&mut self, ids: &[Digest]) {
        for id in ids {
            self.blocks.remove(id);
        }
    }

    /// Applies known blocks to the tip in order, stopping at the first that breaks a rule or cannot be read.
    /// `proven` says `proof_ok` checks proofs: then a block whose proofs this node has dropped is `Refused::Deep`,
    /// to be fetched again.
    fn extend<'a>(
        &mut self,
        ids: impl Iterator<Item = &'a Digest>,
        now: u64,
        proof_ok: &(impl Fn(Proved<'_>) -> bool + Sync),
        proven: bool,
    ) -> Result<(), (Digest, Refused)> {
        for id in ids {
            let (block, work) = self.read(self.blocks[id].at, proven).map_err(|e| (*id, Refused::Disk(e.kind())))?;
            if proven && unproven(&block) {
                return Err((*id, Refused::Deep));
            }
            let undo = self.state.apply(&block, &work, now, proof_ok).map_err(|why| (*id, Refused::Invalid(why)))?;
            self.active.push(*id);
            self.undos.push_back(undo);
        }
        Ok(())
    }

    /// The block recorded at `at` and its work, with its proofs if `proofs` asks for them and they are still held.
    fn read(&self, at: At, proofs: bool) -> io::Result<(Block, [u8; 32])> {
        let record = self.store.read(at)?;
        let mut b = &record[..];
        let (work, file, start) = (take(&mut b).copied(), take(&mut b).copied(), take(&mut b).copied());
        let block = Block::decode(b).zip(work).zip(file.zip(start));
        let ((mut block, work), (file, start)) = block.ok_or(ErrorKind::InvalidData)?;
        // Without its proofs, the block is read alone: its proofs record may be tens of megabytes.
        if !proofs {
            return Ok((block, work));
        }
        // A merge made later stands before the proofs: it is less to send and less to check.
        let held = match self.late.get(&block.header.id()) {
            Some(&at) => self.merges.read(at).map(|record| record[64..].to_vec()),
            None => self.proofs.read((u32::from_le_bytes(file), u64::from_le_bytes(start))),
        };
        match held {
            Ok(held) => {
                let mut held = &held[..];
                for kept in block.txs.iter_mut().map(|tx| &mut tx.proof).chain([&mut block.merge]) {
                    let len = take(&mut held).map(|len| u32::from_le_bytes(*len) as usize);
                    let (proof, rest) = len.and_then(|len| held.split_at_checked(len)).ok_or(ErrorKind::InvalidData)?;
                    (*kept, held) = (proof.to_vec(), rest);
                }
            }
            Err(e) if e.kind() != ErrorKind::NotFound => return Err(e),
            Err(_) => {} // the file was deleted with the blocks of its day
        }
        Ok((block, work))
    }

    /// Writes the snapshot, then drops what a node no longer needs: headers of side branches below the floor,
    /// block files with nothing at or above it, and the proofs of every block before the last snapshot. Blocks
    /// that arrive from now on go to a new file, which is where opening starts reading. Done every `EVERY` blocks,
    /// and when a node is asked to stop, so it opens without taking those blocks again.
    ///
    /// # Errors
    /// If the disk fails: the snapshot before stays whole.
    pub fn save(&mut self) -> io::Result<()> {
        let snapshot = self.snapshot()?;
        snapshot.write()?;
        self.saved(&snapshot)
    }

    /// The snapshot [`Forks::save`] writes, made in memory for the caller to write ([`Snapshot::write`]) and hand
    /// back to [`Forks::saved`]. Headers of side branches below the floor are dropped, and blocks that arrive from now
    /// on go to a new file, which is where opening starts reading.
    ///
    /// # Errors
    /// If a new block file cannot be made.
    pub fn snapshot(&mut self) -> io::Result<Snapshot> {
        let (from, proofs, floor, active) = (self.store.turn()?, self.proofs.turn()?, self.floor(), &self.active);
        let on_chain =
            |id: &Digest, h: &Header| usize::try_from(h.height).is_ok_and(|height| active.get(height) == Some(id));
        let archive = self.archive;
        self.blocks.retain(|id, known| archive || known.header.height >= floor || on_chain(id, &known.header));

        // In parts, so the state, which is most of it, is in memory once more and not twice.
        let state = self.state.encode();
        let start = [&NEW.to_le_bytes()[..], &from.to_le_bytes(), &(state.len() as u64).to_le_bytes()].concat();
        let mut b = (self.undos.len() as u64).to_le_bytes().to_vec();
        for undo in self.undos.iter().map(Undo::encode) {
            b.extend((undo.len() as u64).to_le_bytes());
            b.extend(undo);
        }
        for Known { header, total, at, seen, aux } in self.blocks.values() {
            let (has, aux) = aux.map_or(([0], (0, 0)), |aux| ([1], aux));
            let (files, places) = ([at.0, aux.0].map(u32::to_le_bytes), [at.1, aux.1].map(u64::to_le_bytes));
            b.extend(
                [&header.encode()[..], &total.to_le_bytes(), files.as_flattened(), places.as_flattened()].concat(),
            );
            b.extend([&has[..], &seen.encode()].concat());
        }
        self.saved = self.state.height();
        Ok(Snapshot { parts: [start, state, b], dir: self.dir.clone(), floor, proofs })
    }

    /// Drops, once `snapshot` is written, what a node no longer needs: block files with nothing at or above its
    /// floor, and the proofs of every block before it.
    ///
    /// # Errors
    /// If a file cannot be deleted.
    pub fn saved(&mut self, snapshot: &Snapshot) -> io::Result<()> {
        if self.archive {
            return Ok(());
        }
        let (floor, proofs, active) = (snapshot.floor, snapshot.proofs, &self.active);
        let on_chain =
            |id: &Digest, h: &Header| usize::try_from(h.height).is_ok_and(|height| active.get(height) == Some(id));
        let needed = self.blocks.values().filter(|known| known.header.height >= floor);
        self.store.keep(&needed.map(|known| known.at.0).collect())?;
        // The proofs of side branches above the floor stay too, so a switch onto one within `KEEP` blocks
        // needs no archive node.
        let side =
            self.blocks.iter().filter(|(id, known)| known.header.height >= floor && !on_chain(id, &known.header));
        let files = side.filter_map(|(_, known)| self.store.read(known.at).ok()?.get(32..36)?.try_into().ok());
        let kept = files.map(u32::from_le_bytes).chain([proofs - 1]).collect();
        self.proofs.keep(&kept)
    }
}

/// Moves the chain kept in `dir` into a folder of its own in it, `unread-<seconds>`, so a node that cannot read
/// it starts again from nothing and fetches the chain anew instead of stopping: what a build whose snapshot or
/// records changed shape needs. The node's other files, its identity and its peers, stay. Returns the folder.
///
/// # Errors
/// If the folder cannot be made or a file cannot be moved.
pub fn set_aside(dir: &Path) -> io::Result<PathBuf> {
    let seconds = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let aside = dir.join(format!("unread-{seconds}"));
    fs::create_dir(&aside)?;
    for entry in fs::read_dir(dir)? {
        let name = entry?.file_name();
        let text = name.to_string_lossy();
        let chain =
            ["snapshot", "snapshot.new", "proofs", "merges", "aux"].contains(&&*text) || text.ends_with(".blocks");
        if chain {
            fs::rename(dir.join(&name), aside.join(&name))?;
        }
    }
    Ok(aside)
}

/// The first four bytes of a snapshot that keeps each header's `aux` apart: no block file is numbered so.
const NEW: u32 = u32::MAX;

/// Transactions of the chain, each as its height and ID: what [`Forks::forged`] finds.
pub type Traced = Vec<(u64, Digest)>;

/// What a snapshot holds: the block file to read on from, the state, the undo data and the known blocks.
type Opened = (u32, State, VecDeque<Undo>, HashMap<Digest, Known>);

/// Reads the snapshot `Forks::save` wrote.
fn snapshot(mut b: &[u8]) -> Option<Opened> {
    let b = &mut b;
    let mut from = u32::from_le_bytes(*take(b)?);
    let new = from == NEW;
    if new {
        from = u32::from_le_bytes(*take(b)?);
    }
    let state = State::decode(part(b)?)?;
    let undos = (0..number(b)?).map(|_| Undo::decode(part(b)?)).collect::<Option<_>>()?;
    let mut blocks = HashMap::new();
    while !b.is_empty() {
        let header = Header::decode(b)?;
        let total = u128::from_le_bytes(*take(b)?);
        let mut known = Known { header, total, at: (0, 0), seen: Seen::default(), aux: None };
        if new {
            // The block's file and its aux's, then where in each.
            let (files, places) = ((*take(b)?, *take(b)?), (*take(b)?, *take(b)?));
            let has: [u8; 1] = *take(b)?;
            known.at = (u32::from_le_bytes(files.0), u64::from_le_bytes(places.0));
            known.aux = (has == [1]).then(|| (u32::from_le_bytes(files.1), u64::from_le_bytes(places.1)));
            known.seen = Seen::decode(take(b)?);
        } else {
            known.at = (u32::from_le_bytes(*take(b)?), number(b)?);
        }
        blocks.insert(known.header.id(), known);
    }
    if !new {
        seen(&mut blocks);
    }
    Some((from, state, undos, blocks))
}

/// Works out again what each block's merged blocks have shown of Monero, parents first. A block whose parent is
/// not known starts from nothing seen.
fn seen(blocks: &mut HashMap<Digest, Known>) {
    let mut ids: Vec<(u64, Digest)> = blocks.iter().map(|(id, known)| (known.header.height, *id)).collect();
    ids.sort_unstable();
    for (_, id) in ids {
        let header = &blocks[&id].header;
        let before = blocks.get(&header.prev).map_or_else(Seen::default, |parent| parent.seen);
        let merged = monero::Block::decode(&header.aux).and_then(|block| before.next(&block, header.time));
        let seen = merged.unwrap_or(before);
        if let Some(known) = blocks.get_mut(&id) {
            known.seen = seen;
        }
    }
}

/// A proof's length as it is written before it.
fn len(proof: &[u8]) -> [u8; 4] {
    u32::try_from(proof.len()).unwrap_or(u32::MAX).to_le_bytes()
}

fn number(b: &mut &[u8]) -> Option<u64> {
    Some(u64::from_le_bytes(*take(b)?))
}

/// The next part of `b`, which follows its length.
fn part<'a>(b: &mut &'a [u8]) -> Option<&'a [u8]> {
    let len = usize::try_from(number(b)?).ok()?;
    let (part, rest) = b.split_at_checked(len)?;
    *b = rest;
    Some(part)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::LazyLock;

    static MINER: LazyLock<keys::Address> = LazyLock::new(|| keys::address(&[9; 32], 0));
    const WORK: [u8; 32] = [0; 32]; // meets any difficulty
    const NOW: u64 = chain::GENESIS_TIME + 1_000_000;

    /// The next block on `state`, told apart from its rivals by `nonce`, paying the miner `extra` too much.
    fn block(state: &State, nonce: u64, extra: u64) -> Block {
        with(state, nonce, extra, vec![])
    }

    /// [`block`], holding `txs`.
    fn with(state: &State, nonce: u64, extra: u64, txs: Vec<Tx>) -> Block {
        let height = state.height();
        if height == 0 {
            return state::genesis(); // every chain's first
        }
        let coinbase = coinbase::pay(height, &[(MINER.clone(), money::reward(height) + extra)], [1; 32]);
        let header = Header {
            aux: vec![],
            version: state::VERSION,
            height,
            prev: state.tip(),
            time: chain::GENESIS_TIME + height * chain::TARGET,
            difficulty: state.difficulty(chain::GENESIS_TIME + height * chain::TARGET),
            tree: state.tree_after(&txs).unwrap(),
            txs: [0; 64],
            nonce,
        };
        let mut b = Block { header, coinbase, reports: vec![], wrongs: vec![], txs, merge: vec![] };
        b.header.txs = b.txs_root();
        b
    }

    /// A payment on `state` whose proof is the one byte `proof`.
    fn spend(state: &State, proof: u8) -> Tx {
        let note = note::Note { value: 1, rho: [proof; 64], memo: [0; note::MEMO], lock: None };
        Tx {
            version: tx::VERSION,
            anchor: state.tree().root(),
            not_before: state.height(),
            reveal: [0; 32],
            pool: 0,
            moves: vec![],
            nullifiers: vec![[proof; 64], [proof + 100; 64]],
            outputs: vec![note::send(&note, &MINER, [3; 32]), note::send(&note, &MINER, [4; 32])],
            t_inputs: vec![],
            t_outputs: vec![],
            fee: 0,
            proof: vec![proof],
            bond: None,
        }
    }

    /// Mines `blocks` on `state`, a miner's own view of one branch, and returns them in order.
    fn mine(state: &mut State, blocks: usize, nonce: u64) -> Vec<Block> {
        let mined = (0..blocks).map(|_| {
            let b = block(state, nonce, 0);
            state.apply(&b, &WORK, NOW, |_| true).unwrap();
            b
        });
        mined.collect()
    }

    fn add(forks: &mut Forks, b: &Block) -> Result<bool, Refused> {
        forks.add(b, |_, _| WORK, NOW, |_| true)
    }

    fn dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("coin-forks-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    fn open(dir: &Path) -> Forks {
        Forks::open(dir, false, |_| true).unwrap()
    }

    #[test]
    fn a_chain_this_build_cannot_read_is_set_aside_and_the_node_starts_from_nothing() {
        let dir = dir("unread");
        drop(open(&dir));
        for (name, bytes) in [("snapshot", &b"a shape from another build"[..]), ("identity", &[7; 32][..])] {
            fs::write(dir.join(name), bytes).unwrap();
        }
        let refused = Forks::open(&dir, false, |_| true).err().map(|e| e.kind());
        assert_eq!(refused, Some(ErrorKind::InvalidData));
        let aside = set_aside(&dir).unwrap();
        assert_eq!(open(&dir).state().height(), 1, "fetched anew from block 0");
        assert!(aside.join("snapshot").exists() && aside.join("0000000000.blocks").exists(), "kept, not deleted");
        assert_eq!(fs::read(dir.join("identity")).unwrap(), [7; 32], "the node's identity stays");
    }

    /// A node and a miner's view after `shared` blocks that every branch in the test builds on.
    fn start(dir: &Path, shared: usize) -> (Forks, State) {
        let (mut forks, mut state) = (open(dir), State::default());
        for b in mine(&mut state, shared, 0) {
            assert_eq!(add(&mut forks, &b), Ok(b.header.height > 0), "block 0 is there from the start");
        }
        (forks, state)
    }

    fn files(dir: &Path) -> Vec<String> {
        let mut files: Vec<String> =
            fs::read_dir(dir).unwrap().map(|f| f.unwrap().file_name().into_string().unwrap()).collect();
        files.sort();
        files
    }

    #[test]
    fn a_header_aux_is_kept_on_the_disk_and_through_a_snapshot() {
        let dir = dir("aux");
        let (mut forks, mut state) = (open(&dir), State::default());
        let blocks = mine(&mut state, 3, 0);
        for b in &blocks {
            add(&mut forks, b).unwrap();
        }
        let id = blocks[1].header.id();
        let at = forks.auxes.append(&vec![5; 70_000]).unwrap();
        forks.blocks.get_mut(&id).unwrap().aux = Some(at);
        forks.save().unwrap();
        drop(forks);
        let forks = open(&dir);
        assert!(forks.header(&id).unwrap().aux.is_empty(), "not held in memory");
        assert_eq!(forks.full(&id).unwrap().aux, vec![5; 70_000]);
        assert_eq!(forks.after(&[], 3, usize::MAX)[1].aux, vec![5; 70_000], "and sent whole");
        // Bare, it is as many headers as were asked for whatever their aux weighs, and none of it is read.
        assert_eq!(forks.after(&[], 3, 70_000).len(), 2, "whole, the second fills the room");
        let bare = forks.bare(&[], 3);
        assert!(bare.len() == 3 && bare.iter().all(|header| header.aux.is_empty()), "none of it read");
        let whole: Vec<_> = forks.after(&[], 3, usize::MAX).iter().map(Header::id).collect();
        assert_eq!(bare.iter().map(Header::id).collect::<Vec<_>>(), whole);
        assert_eq!(forks.bare(&[bare[0].id()], 9).len(), forks.bare(&[], 9).len() - 1, "from after the block named");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_chain_with_the_most_work_becomes_active_and_is_there_after_a_restart() {
        let dir = dir("most-work");
        let (mut forks, mut ours) = start(&dir, 2);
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
        assert!(*open(&dir).state() == ours, "read back from the snapshot and the blocks after it");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_snapshot_left_aside_is_written_by_the_caller_and_read_back() {
        let dir = dir("aside");
        let (mut forks, mut ours) = start(&dir, 2);
        forks.save_aside(2);
        let blocks = mine(&mut ours, usize::try_from(EVERY).unwrap() - 2, 0);
        let written = || fs::metadata(dir.join("snapshot")).and_then(|file| file.modified()).ok();
        let before = written();
        for b in blocks {
            assert_eq!(add(&mut forks, &b), Ok(true));
        }
        assert!(forks.due() && written() == before, "due, and not written by `add`");
        let snapshot = forks.snapshot().unwrap();
        assert!(!forks.due());
        for b in mine(&mut ours, 1, 0) {
            assert_eq!(add(&mut forks, &b), Ok(true), "a block comes while the snapshot is written");
        }
        snapshot.write().unwrap();
        forks.saved(&snapshot).unwrap();
        drop(forks);
        assert!(*open(&dir).state() == ours, "read back from the snapshot and the block after it");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_heavier_chain_with_a_bad_block_is_refused_and_ours_put_back() {
        let dir = dir("bad-block");
        let (mut forks, mut ours) = start(&dir, 2);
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
        theirs.apply(&honest, &WORK, NOW, |_| true).unwrap();
        drop(forks);
        assert!(*open(&dir).state() == theirs, "the bad block is in the file and is refused again");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_heavier_chain_from_block_1_replaces_one_mined_apart() {
        let dir = dir("apart");
        let (mut forks, ours) = start(&dir, 2);
        let mut theirs = State::default();
        let apart = mine(&mut theirs, 3, 1);
        assert!(forks.end(&[0; 64]).is_some(), "a chain is measured from no block whatever this node holds");
        assert_eq!(add(&mut forks, &apart[0]), Ok(false));
        assert_eq!(add(&mut forks, &apart[1]), Ok(false));
        assert!(*forks.state() == ours, "no more work yet");
        assert_eq!(add(&mut forks, &apart[2]), Ok(true));
        assert!(*forks.state() == theirs);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Bytes of every block file in `dir`.
    fn stored(dir: &Path) -> u64 {
        let files = fs::read_dir(dir).unwrap().map(Result::unwrap);
        files.filter(|f| f.path().extension().is_some_and(|e| e == "blocks")).map(|f| f.metadata().unwrap().len()).sum()
    }

    #[test]
    fn a_block_is_stored_only_if_it_fits_its_own_chain() {
        let dir = dir("fits");
        let (mut forks, mut ours) = (open(&dir), State::default());
        let mut other = state::genesis();
        other.header.time += 1;
        assert_eq!(add(&mut forks, &other), Err(Refused::Header), "no block 0 but the one in the code");
        ours.apply(&state::genesis(), &WORK, NOW, |_| true).unwrap();
        let quick = |state: &State| {
            let mut b = block(state, 0, 0);
            b.header.time = chain::GENESIS_TIME + state.height(); // a second apart, so the difficulty rises above 1
            b.header.difficulty = state.difficulty(b.header.time);
            b
        };
        let (first, second) = (quick(&ours), block(&ours, 5, 0));
        ours.apply(&first, &WORK, NOW, |_| true).unwrap();
        let third = quick(&ours);
        assert_eq!(add(&mut forks, &third), Err(Refused::Orphan));
        assert_eq!(add(&mut forks, &first), Ok(true));
        assert_eq!(add(&mut forks, &first), Ok(false), "known already");
        assert_eq!(add(&mut forks, &second), Ok(false), "another block 1 is a branch of its own");
        add(&mut forks, &third).unwrap();
        ours.apply(&third, &WORK, NOW, |_| true).unwrap();

        let mut next = quick(&ours);
        while next.header.difficulty == 1 {
            add(&mut forks, &next).unwrap(); // until the chain is a half-life ahead of its schedule
            ours.apply(&next, &WORK, NOW, |_| true).unwrap();
            next = quick(&ours);
        }
        let kept = stored(&dir);
        assert_eq!(forks.add(&next, |_, _| [0xff; 32], NOW, |_| true), Err(Refused::Work));
        let header = |change: fn(&mut Header)| {
            let mut b = quick(&ours);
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
        assert_eq!(stored(&dir), kept, "none of those");
        assert_eq!(add(&mut forks, &next), Ok(true));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_node_drops_old_proofs_and_keeps_the_rest_of_each_block() {
        let dir = dir("proofs");
        let mut forks = Forks::open(&dir, false, |_| true).unwrap();
        let mut state = State::default();
        for b in mine(&mut state, 2, 0) {
            add(&mut forks, &b).unwrap();
        }
        let first = with(&state, 0, 0, vec![spend(&state, 1)]);
        state.apply(&first, &WORK, NOW, |_| true).unwrap();
        add(&mut forks, &first).unwrap();
        assert!(forks.block(&first.header.id()).unwrap().encode() == first.encode(), "held whole at first");
        // A block that carries a merge is refused before it is kept, whole or light: nothing of it is stored.
        let pruned = |proof| Tx { proof: vec![proof; 64], ..spend(&state, proof) };
        let mut merged = with(&state, 0, 0, vec![pruned(2), pruned(3)]);
        merged.merge = vec![7; 100];
        merged.header.txs = merged.txs_root();
        let kept = stored(&dir);
        for b in [&merged, &Block::decode(&merged.light()).unwrap()] {
            assert_eq!(add(&mut forks, b), Err(Refused::Invalid(Reject::Merged)));
        }
        assert!(stored(&dir) == kept && forks.header(&merged.header.id()).is_none());
        // A block of three payments, held whole until its proofs go.
        let second = with(&state, 0, 0, vec![spend(&state, 4), spend(&state, 5), spend(&state, 6)]);
        state.apply(&second, &WORK, NOW, |_| true).unwrap();
        add(&mut forks, &second).unwrap();
        let mut rival = state.clone();
        let days = usize::try_from(2 * EVERY).unwrap();
        for b in mine(&mut state, days, 0) {
            add(&mut forks, &b).unwrap();
        }
        assert!(forks.block(&first.header.id()).is_none(), "its proofs went with the second snapshot");
        let light = forks.light(&first.header.id()).unwrap();
        assert!(light.encode() == first.light() && light.txs_root() == first.header.txs, "the rest is its header's");
        assert!(forks.block(&second.header.id()).is_none(), "and the second's");
        // A rival chain with more work takes the old one off and is refused: the old one goes back without proofs.
        let mut blocks = mine(&mut rival, days, 1);
        blocks.push(block(&rival, 1, 1));
        assert_eq!(forks.reorganized(), None);
        let refused: Vec<_> = blocks.iter().map(|b| add(&mut forks, b)).collect();
        assert!(forks.reorganized().is_some() && forks.reorganized().is_none(), "sent back once");
        assert_eq!(refused.last(), Some(&Err(Refused::Invalid(Reject::Coinbase))));
        assert!(*forks.state() == state);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_node_that_keeps_every_block_sheds_the_proofs_its_merges_stand_for() {
        let dir = dir("shed");
        let (mut forks, mut state) = (Forks::open(&dir, true, |_| true).unwrap(), State::default());
        for b in mine(&mut state, 2, 0) {
            add(&mut forks, &b).unwrap();
        }
        let paid = with(&state, 0, 0, vec![spend(&state, 1), spend(&state, 2)]);
        state.apply(&paid, &WORK, NOW, |_| true).unwrap();
        add(&mut forks, &paid).unwrap();
        for b in mine(&mut state, usize::try_from(EVERY).unwrap(), 0) {
            add(&mut forks, &b).unwrap();
        }
        let files = || fs::read_dir(dir.join("proofs")).unwrap().count();
        // Nothing is shed before the merge is made: the block's proofs are all that proves it.
        forks.shed().unwrap();
        assert_eq!((files(), forks.block(&paid.header.id()).unwrap().merge.len()), (2, 0));
        let (_, held, of) = forks.unmerged(0).unwrap();
        forks.merged(held, &of, &[7; 100]).unwrap();
        forks.shed().unwrap();
        assert_eq!(files(), 1, "the file of its proofs is gone");
        drop(forks);
        // Invariant: the block is still held whole, by its merge, and the chain is checked again from it.
        let forks = Forks::open(&dir, true, |_| true).unwrap();
        let held = forks.block(&paid.header.id()).unwrap();
        assert!(held.merge == [7; 100] && held.txs.iter().all(Tx::pruned) && *forks.state() == state);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_mended_verifier_finds_the_forged_transactions() {
        let (dir, pruned) = (dir("forged"), dir("forged-pruned"));
        let mut forks = Forks::open(&dir, true, |_| true).unwrap();
        let mut state = State::default();
        let mut blocks = mine(&mut state, 2, 0);
        for proof in [1, 2, 3] {
            let b = with(&state, 0, 0, vec![spend(&state, proof)]);
            state.apply(&b, &WORK, NOW, |_| true).unwrap();
            blocks.push(b);
        }
        let ids: Vec<Digest> = blocks.iter().map(|b| b.txs.first().map_or([0; 64], Tx::id)).collect();
        for b in &blocks {
            assert_eq!(add(&mut forks, b), Ok(b.header.height > 0), "block 0 is there from the start");
        }
        assert_eq!(forks.forged(|_, _| true), Some((vec![], vec![])));
        // The fault let proofs of an even first byte through.
        assert_eq!(forks.forged(|tx, _| tx.proof[0] % 2 == 1), Some((vec![(3, ids[3])], vec![])));
        let fourth = Some((vec![(4, ids[4])], vec![]));
        assert_eq!(forks.forged(|_, height| height != 4), fourth, "the height is the block's");

        let (mut forks, mut state) = start(&pruned, 1);
        for b in mine(&mut state, 2 * KEEP, 0) {
            assert_eq!(add(&mut forks, &b), Ok(true));
        }
        assert_eq!(forks.forged(|_, _| true), None, "a pruned node has dropped the old blocks");
        fs::remove_dir_all(&dir).unwrap();
        fs::remove_dir_all(&pruned).unwrap();
    }

    #[test]
    fn a_pruned_node_keeps_a_week_of_blocks_and_an_archive_node_follows_the_most_work_to_any_depth() {
        let (dir, archive) = (dir("pruned"), dir("archive"));
        let (mut forks, mut ours) = start(&dir, 3);
        let mut all = Forks::open(&archive, true, |_| true).unwrap();
        let (deep, mut blocks) = (ours.clone(), mine(&mut State::default(), 3, 0));
        blocks.extend(mine(&mut ours, 2 * KEEP, 0));
        let mut shallow = ours.clone();
        blocks.extend(mine(&mut ours, 3, 0));
        for b in &blocks {
            let _ = (add(&mut forks, b), add(&mut all, b));
        }
        assert!(*forks.state() == ours && *all.state() == ours);
        assert!(!files(&dir).contains(&"0000000000.blocks".into()), "the oldest blocks are gone: {:?}", files(&dir));
        assert!(files(&dir).len() < files(&archive).len() && files(&archive).contains(&"0000000000.blocks".into()));

        drop(forks);
        let mut forks = open(&dir);
        assert!(*forks.state() == ours, "the snapshot and the blocks after it");
        assert_eq!(add(&mut forks, &block(&deep, 1, 0)), Err(Refused::Deep));
        for b in mine(&mut shallow, 4, 1) {
            let _ = add(&mut forks, &b);
        }
        assert!(*forks.state() == shallow, "a reorganization after a restart, with undo data from the snapshot");

        let mut heavier = deep.clone();
        for b in mine(&mut heavier, 2 * KEEP + 4, 1) {
            let _ = add(&mut all, &b);
        }
        assert!(*all.state() == heavier, "from below the undo data, by applying the chain again from its first block");
        drop(all);
        assert!(*Forks::open(&archive, true, |_| true).unwrap().state() == heavier);
        fs::remove_dir_all(&dir).unwrap();
        fs::remove_dir_all(&archive).unwrap();
    }

    #[test]
    fn a_node_first_shown_a_cheap_chain_leaves_it_for_one_of_twice_the_work() {
        let archive = dir("cheap");
        let mut all = Forks::open(&archive, true, |_| true).unwrap();
        let (mut cheap, mut real, deepest) = (State::default(), State::default(), usize::try_from(DEEPEST).unwrap());
        for b in mine(&mut cheap, deepest + 2, 0) {
            let _ = add(&mut all, &b);
        }
        assert!(*all.state() == cheap);
        let mut refused = false;
        for b in mine(&mut real, 3 * (deepest + 2), 1) {
            refused |= add(&mut all, &b) == Err(Refused::Deep);
        }
        assert!(refused, "not at a little more work");
        assert!(*all.state() == real, "at twice the work the node is on the real chain");
        fs::remove_dir_all(&archive).unwrap();
    }

    #[test]
    fn no_node_takes_by_itself_a_chain_that_leaves_its_own_more_than_a_day_back() {
        let archive = dir("deepest");
        let mut all = Forks::open(&archive, true, |_| true).unwrap();
        let mut ours = State::default();
        for b in mine(&mut ours, 3, 0) {
            let _ = add(&mut all, &b);
        }
        let (mut theirs, deepest) = (ours.clone(), usize::try_from(DEEPEST).unwrap());
        for b in mine(&mut ours, deepest + 1, 0) {
            assert_eq!(add(&mut all, &b), Ok(true));
        }
        let mut refused = false;
        for b in mine(&mut theirs, deepest + 4, 1) {
            refused |= add(&mut all, &b) == Err(Refused::Deep);
        }
        assert!(refused && *all.state() == ours, "heavier, but it branches off more than DEEPEST back");
        // A fork at most DEEPEST back is met no deeper than that, so a peer's chain from it is not judged far.
        let height = |id: &Digest| all.end(id).unwrap().height;
        let locator = all.locator();
        assert!(locator.windows(2).all(|two| height(&two[0]) > height(&two[1])), "from the last block down");
        let met = |depth: u64| locator.iter().find(|id| ours.height() - height(id) >= depth).unwrap();
        assert!((1..=DEEPEST).all(|depth| !all.far(&all.end(met(depth)).unwrap())));
        assert!(all.far(&all.end(met(DEEPEST + 1)).unwrap()), "and one deeper is far");
        fs::remove_dir_all(&archive).unwrap();
    }
}

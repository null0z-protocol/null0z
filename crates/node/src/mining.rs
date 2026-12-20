//! Blocks this node makes (spec: "Blocks"): merged proofs, a template of the waiting transactions that pay most, mining
//! in light mode, and the jobs `P2Pool` asks for and solves.

use crate::{JOB, JOBS, Job, MERGED, Node, lock, miner, now, random};
use chain::Header;
use coinbase::Miner;
use forks::Refused;
use mempool::Room;
use state::{Block, Report, Wrong};
use std::io::{self, ErrorKind};
use std::sync::atomic::Ordering::Relaxed;
use tx::{Paid, Proved, Tx};

impl<W: Fn(&[u8; 32], &[u8]) -> [u8; 32] + Sync, P: Fn(Proved<'_>) -> bool + Sync> Node<W, P> {
    /// Merges the waiting payments that pay most, at most [`MERGED`] of them and each shape twice or more, for
    /// [`Node::mine`] to carry in a block in place of their proofs. `merge` is `proof::merge::merged`: seconds of
    /// every core for each payment, so a miner's own choice and on its own thread. Returns how many it merged:
    /// none if fewer than two wait, or the same ones are merged already, or merging is off (`state::MERGES`).
    pub fn merge(&self, merge: impl Fn(&[Paid<'_>]) -> Option<Vec<u8>>) -> usize {
        if !state::MERGES {
            return 0;
        }
        let hidden = self.stemming();
        let (forks, pool) = (self.chain(), lock(&self.pool));
        let shielded = |tx: &&Tx| !tx.nullifiers.is_empty() && !hidden.contains(&tx.id());
        let brings = |tx: &Tx| Some((Tx::decode(&tx.encode())?, forks.state().still_admits(tx).ok()?));
        let best: Vec<&Tx> =
            pool.template(Room::of(forks.state(), 0)).into_iter().filter(shielded).take(MERGED).collect();
        let merges = tx::merges(&best);
        let waiting: Vec<(Tx, u64)> =
            best.into_iter().zip(merges).filter(|(_, merges)| *merges).filter_map(|(tx, _)| brings(tx)).collect();
        drop((forks, pool));
        let light: Vec<Tx> = waiting.iter().filter_map(|(tx, _)| Tx::decode(&tx.light())).collect();
        let same = |held: &(Vec<Tx>, Vec<u8>)| held.0.iter().map(Tx::id).eq(light.iter().map(Tx::id));
        if waiting.len() < 2 || lock(&self.merged).as_ref().is_some_and(same) {
            return 0;
        }
        let paid: Vec<Paid<'_>> = waiting.iter().map(|(tx, t_in)| (tx, *t_in)).collect();
        let Some(bytes) = merge(&paid) else { return 0 };
        *lock(&self.merged) = Some((light, bytes));
        waiting.len()
    }

    /// Makes the merge of the next old block that has payments to merge, to stand in place of their proofs,
    /// and deletes the proofs that merges have made needless (`docs/block.md`): for a node that keeps every
    /// block. `merge` is as for [`Node::merge`], and works without holding the chain. Returns the block's height,
    /// or `None` when no block is left to merge or merging is off (`state::MERGES`).
    ///
    /// # Errors
    /// If the disk fails.
    pub fn merge_old(&self, merge: impl Fn(&[Paid<'_>]) -> Option<Vec<u8>>) -> io::Result<Option<usize>> {
        if !state::MERGES {
            return Ok(None);
        }
        let mut forks = self.chain();
        // A reorganization below where this reached brings blocks to merge there.
        let from = forks.reorganized().map_or(self.old.load(Relaxed), |low| low.min(self.old.load(Relaxed)));
        let Some((height, block, of)) = forks.unmerged(from) else {
            // Nothing is left up to the tip: the next look starts there, not at `from` again.
            self.old.store(usize::try_from(forks.state().height()).unwrap_or(usize::MAX), Relaxed);
            return Ok(None);
        };
        drop(forks);
        let paid: Vec<Paid<'_>> = of.iter().map(|&at| (&block.txs[at], 0)).collect();
        let bytes = merge(&paid);
        if bytes.is_none() && !paid.is_empty() {
            eprintln!("block {height} not merged: the merge of its {} payments failed", paid.len());
        }
        self.old.store(height + 1, Relaxed);
        if let Some(bytes) = bytes {
            let mut forks = self.chain();
            forks.merged(block, &of, &bytes)?;
            forks.shed()?;
        }
        Ok(Some(height))
    }

    /// Tries `tries` nonces for the next block of the active chain: the waiting transactions that pay most, the
    /// reward and their fees paid to `to`. If one meets the difficulty the block joins the chain and every peer is
    /// told. Returns whether one did. `work` is RandomX again, the caller's own: a machine hashes for one thread
    /// at a time, so each mining thread brings one and the node's stays free to check blocks.
    ///
    /// # Errors
    /// If the operating system gives no randomness or the disk fails.
    pub fn mine(&self, to: &Miner, tries: u64, work: impl Fn(&[u8; 32], &[u8]) -> [u8; 32]) -> io::Result<bool> {
        let Some((mut block, key)) = self.template(to)? else { return Ok(false) };
        for nonce in 0..tries {
            block.header.nonce = nonce;
            let work = work(&key, &chain::blob(&block.header));
            if chain::meets(&work, block.header.difficulty) {
                let joined = self.found(&block, |_, _| work)?;
                if joined {
                    lock(&self.mined)
                        .push((usize::try_from(block.header.height).unwrap_or(usize::MAX), block.header.id()));
                }
                return Ok(joined);
            }
        }
        Ok(false)
    }

    /// A block for Monero miners to commit to (merge mining, spec: "Consensus"): the commitment and header of the
    /// next block of the active chain, paying the address written `to`. The same is given again for `JOB` seconds
    /// while the chain's last block stays, so a miner need not start over at every ask. `None` if the chain changed
    /// while it was made.
    ///
    /// # Errors
    /// If `to` is no address, or the operating system gives no randomness.
    pub fn job(&self, to: &str) -> io::Result<Option<([u8; 32], Header)>> {
        let tip = self.chain().state().tip();
        let fresh = |(_, block, paid, made): &&Job| block.header.prev == tip && paid == to && now() < made + JOB;
        if let Some((commitment, block, ..)) = lock(&self.jobs).iter().find(fresh) {
            return Ok(Some((*commitment, block.header.clone())));
        }
        let miner = miner(to).ok_or(ErrorKind::InvalidInput)?;
        let Some((block, _)) = self.template(&miner)? else { return Ok(None) };
        let (commitment, header) = (chain::monero::commitment(&block.header), block.header.clone());
        let mut jobs = lock(&self.jobs);
        jobs.truncate(JOBS - 1);
        jobs.push_front((commitment, block, to.to_string(), now()));
        Ok(Some((commitment, header)))
    }

    /// Takes a Monero block that commits to job `commitment` as `P2Pool` hands it over ([`chain::monero::Block`]),
    /// and the block of this chain whose work it is joins the chain if the work is enough. Returns whether it did;
    /// a job is taken once.
    ///
    /// # Errors
    /// If the disk fails.
    pub fn solved(&self, commitment: &[u8; 32], blob: &[u8], seed: [u8; 32], aux: Vec<[u8; 32]>) -> io::Result<bool> {
        let Some(monero) = chain::monero::Block::from_blob(blob, seed, aux) else { return Ok(false) };
        let mut jobs = lock(&self.jobs);
        let job = jobs.iter().position(|job| job.0 == *commitment).and_then(|at| jobs.remove(at));
        drop(jobs);
        let Some(mut job) = job else { return Ok(false) };
        job.1.header.aux = monero.encode();
        let joined = self.found(&job.1, &self.work)?;
        if !joined {
            // Not this one's work: the job stays for another.
            job.1.header.aux.clear();
            lock(&self.jobs).push_back(job);
        }
        Ok(joined)
    }

    /// The next block of the active chain with nonce 0, paying `to` its reward and fees, and the RandomX key it is
    /// mined under; `None` if the chain changed while it was made.
    pub(crate) fn template(&self, to: &Miner) -> io::Result<Option<(Block, [u8; 32])>> {
        let hidden = self.stemming();
        let told = |tx: &&Tx| !hidden.contains(&tx.id());
        let forks = self.chain();
        let (state, height) = (forks.state(), forks.state().height());
        let subsidy = money::reward(height);
        let pay = |fees| Ok::<_, io::Error>(coinbase::mined(height, to, fees, *random()?));
        // The reports that count in it, and those of stretches past dropped.
        let (mut checks, mut held) = (state.checks().clone(), lock(&self.reports));
        checks.turn(height, &[0; 64], &[]);
        held.retain(|report| report.stretch + 1 >= height / money::STRETCH);
        let reports: Vec<Report> = held.iter().filter(|report| checks.count(height, report)).cloned().collect();
        drop(held);
        // The wrongs not yet proved on this chain, each taking what its relay has held now; those too old dropped. One
        // with nothing to take, or dated ahead, waits: a block with it is refused, and so would every next one be.
        let mut wrongs = lock(&self.wrongs);
        wrongs.retain(|wrong| now().saturating_sub(wrong.time()) <= money::HOLD * chain::TARGET);
        let wrongs: Vec<Wrong> = wrongs
            .iter()
            .filter(|wrong| !state.wronged(&wrong.name(), wrong.time()) && wrong.time() <= now() + chain::FUTURE_LIMIT)
            .map(|wrong| Wrong { taken: state.bonds().owed(&wrong.name(), height), ..wrong.clone() })
            .filter(|wrong| wrong.taken > 0)
            .take(coinbase::wrong::MOST)
            .collect();
        let reported = (reports.iter().map(Report::encode).chain(wrongs.iter().map(Wrong::encode)))
            .map(|bytes| 4 + bytes.len())
            .sum::<usize>();
        let beside = chain::HEADER + 16 + reported + pay(0)?.encode().len();
        // A reward in the open makes no room for coins to leave.
        let minted = if matches!(to, Miner::Shielded(_)) { subsidy } else { 0 };
        let room = Room { block: tx::BLOCK - beside, ..Room::of(state, minted) };
        let (pool, mut merged) = (lock(&self.pool), lock(&self.merged));
        let again = |tx: &Tx| Tx::decode(&tx.encode());
        let (mut txs, mut merge): (Vec<Tx>, _) =
            (pool.template(room).into_iter().filter(told).filter_map(again).collect(), vec![]);
        // A merge that waits is carried if each of its payments still waits and what they take out of the shielded
        // pools may leave: those first, in the merge's order and without their proofs, then what else fits.
        merged.take_if(|(of, _)| !of.iter().all(|tx| pool.proof(tx).is_some()));
        let leaves = |of: &[Tx]| of.iter().map(|tx| pool.leaves(&tx.id())).fold(0, u64::saturating_add);
        if let Some((of, bytes)) = merged.as_ref().filter(|(of, _)| leaves(of) <= room.leaving) {
            let taken = 64 + of.iter().map(|tx| 4 + tx.encode().len()).sum::<usize>();
            let (ids, proofs): (Vec<_>, _) = (of.iter().map(Tx::id).collect(), tx::PROOFS.saturating_sub(bytes.len()));
            // The merged payments' transparent parts count against the block's room for them.
            let transparent = tx::TRANSPARENT.saturating_sub(of.iter().map(Tx::transparent).sum());
            let (block, leaving) = (room.block.saturating_sub(taken), room.leaving - leaves(of));
            let rest = pool.template(Room { block, proofs, transparent, leaving, ..room }).into_iter();
            let rest = rest.filter(told).filter(|tx| !ids.contains(&tx.id()));
            (txs, merge) = (of.iter().chain(rest).filter_map(again).collect(), bytes.clone());
        }
        drop((pool, merged));
        let (Some(end), Some(tree)) = (forks.end(&state.tip()), state.tree_after(&txs)) else { return Ok(None) };
        // A block mined within the second of the one before may need a later time than the clock's.
        let time = now().max(end.earliest());
        let (version, prev, difficulty) = (state::VERSION, state.tip(), state.difficulty(time));
        drop(forks);
        let header = Header { aux: vec![], version, height, prev, time, difficulty, tree, txs: [0; 64], nonce: 0 };
        let coinbase = pay(subsidy + txs.iter().map(|tx| tx.fee).sum::<u64>())?;
        let mut block = Block { header, coinbase, reports, wrongs, txs, merge };
        block.header.txs = block.txs_root();
        Ok(Some((block, end.key())))
    }

    /// Adds a block just mined, whose work `work` gives, and tells every peer. Returns whether it joined the chain.
    pub(crate) fn found(&self, block: &Block, work: impl FnOnce(&[u8; 32], &[u8]) -> [u8; 32]) -> io::Result<bool> {
        let mut forks = self.chain();
        let added = forks.add(block, work, now(), |asked| self.proven(asked));
        self.settled(&forks);
        match added {
            Ok(true) => {
                let tip = peer::tip(&forks);
                drop(forks);
                self.save_due();
                if let Some(tip) = tip {
                    self.tell(None, &tip.encode());
                }
                Ok(true)
            }
            Err(Refused::Disk(kind)) => Err(kind.into()),
            _ => Ok(false), // the chain moved on while it was mined, or the work is not enough
        }
    }
}

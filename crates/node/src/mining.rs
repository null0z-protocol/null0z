//! Blocks this node makes (spec: "Blocks"): merged proofs, a template of the waiting transactions that pay most, mining
//! in light mode.

use crate::{MERGED, Node, lock, random};
use chain::Header;
use coinbase::Miner;
use coinbase::wrong::Proof;
use forks::Refused;
use mempool::Room;
use state::{Asked, Block, Came, Crossing, Report, State, Wrong};
use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind};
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
        let hidden = self.withheld();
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

    /// The next block of the active chain with nonce 0, paying `to` its reward and fees, and the RandomX key it is
    /// mined under; `None` if the chain changed while it was made.
    pub(crate) fn template(&self, to: &Miner) -> io::Result<Option<(Block, [u8; 32])>> {
        let hidden = self.withheld();
        let told = |tx: &&Tx| !hidden.contains(&tx.id());
        let mut forks = self.chain();
        if money::relays_make(forks.mined()) {
            return self.beside(&mut forks, to);
        }
        let (state, height) = (forks.state(), forks.state().height());
        let Some(end) = forks.end(&state.tip()) else { return Ok(None) };
        // A block mined within the second of the one before may need a later time than the clock's.
        let time = self.now().max(end.earliest());
        let subsidy = money::reward(height);
        let pay = |fees| Ok::<_, io::Error>(coinbase::mined(height, to, fees, *random()?));
        let (reports, wrongs) = self.carries(state, height, time);
        let reported = (reports.iter().map(Report::encode).chain(wrongs.iter().map(Wrong::encode)))
            .map(|bytes| 4 + bytes.len())
            .sum::<usize>();
        let beside = chain::HEADER + 16 + mempool::RESULTS + reported + pay(0)?.encode().len();
        // A reward in the open makes no room for coins to leave.
        let minted = if matches!(to, Miner::Shielded(_)) { subsidy } else { 0 };
        let room = Room { block: tx::BLOCK - beside, ..Room::of(state, minted) };
        let (pool, mut merged) = (lock(&self.pool), lock(&self.merged));
        let again = |tx: &Tx| Tx::decode(&tx.encode());
        let (mut txs, mut merge): (Vec<Tx>, _) =
            (pool.template(room).into_iter().filter(told).filter_map(again).collect(), vec![]);
        // A merge that waits is carried if each of its payments still waits and what they take out of the shielded
        // pools may leave: those first, in the merge's order and without their proofs, then what else fits.
        merged.take_if(|(of, _)| !of.iter().all(|tx| told(&tx) && pool.proof(tx).is_some()));
        let leaves = |of: &[Tx]| of.iter().map(|tx| pool.leaves(&tx.id())).fold(0, u64::saturating_add);
        let crossed =
            |of: &[Tx]| of.iter().try_fold(Crossing::new(), |mut all, tx| state.crossed(tx, &mut all).then_some(all));
        let fit = |of: &[Tx]| leaves(of) <= room.leaving && crossed(of).is_some();
        if let Some((of, bytes)) = merged.as_ref().filter(|(of, _)| fit(of)) {
            let taken = 64 + of.iter().map(|tx| 4 + tx.encode().len()).sum::<usize>();
            let proofs = tx::PROOFS.saturating_sub(bytes.len());
            // The merged payments' transparent parts count against the block's room for them.
            let transparent = tx::TRANSPARENT.saturating_sub(of.iter().map(Tx::transparent).sum());
            let (block, leaving) = (room.block.saturating_sub(taken), room.leaving - leaves(of));
            let rest = pool.template(Room { block, proofs, transparent, leaving, first: of, ..room });
            let rest = rest.into_iter().filter(told);
            (txs, merge) = (of.iter().chain(rest).filter_map(again).collect(), bytes.clone());
        }
        drop((pool, merged));
        let Some(tree) = state.tree_after(&txs) else { return Ok(None) };
        let (version, prev, difficulty) = (state::VERSION, state.tip(), state.difficulty(time));
        let (calls, before, last) = (state.asks(&txs), state.root(), crate::finals::names(&forks));
        drop(forks);
        let (txs, results) = self.called(calls, txs);
        let header =
            Header { version, height, prev, time, difficulty, tree, state: before, last, txs: [0; 64], nonce: 0 };
        let coinbase = pay(subsidy + txs.iter().map(|tx| tx.fee).sum::<u64>())?;
        let mut block = Block { header, coinbase, reports, wrongs, txs, merge, results, link: None, round: 0 };
        block.header.txs = block.txs_root();
        Ok(Some((block, end.key())))
    }

    /// The reports and the relays' wrongs that may go in a block at `height`, of `time`, on `state`. Those too old are
    /// dropped.
    pub(crate) fn carries(&self, state: &State, height: u64, time: u64) -> (Vec<Report>, Vec<Wrong>) {
        let (mut checks, mut held) = (state.checks().clone(), lock(&self.reports));
        checks.turn(height, &[0; 64], &[]);
        held.retain(|report| report.stretch + 1 >= height / money::STRETCH);
        let reports: Vec<Report> = held.iter().filter(|report| checks.count(height, report)).cloned().collect();
        drop(held);
        // One proved already, with nothing to take or dated ahead waits: a block with it is refused, and so would every
        // next one be.
        let most = coinbase::bonds::hold(height);
        let mut held = lock(&self.wrongs);
        held.retain(|wrong| match &wrong.proof {
            Proof::Notices([said, _]) => time.saturating_sub(said.time) <= most * chain::TARGET,
            Proof::Votes(votes) => height.saturating_sub(state.voted(votes.after.0).unwrap_or(height)) <= most,
        });
        let mut wrongs: Vec<Wrong> = vec![];
        for wrong in held.iter() {
            wrongs.push(wrong.clone());
            if !state.takes(&wrongs, time) {
                wrongs.pop();
            }
        }
        (reports, wrongs)
    }

    /// Does the calls of a block's transactions `txs` to full contracts and gives what the block says of them. If this
    /// computer cannot, the block goes without any, and those it cannot do by themselves wait here no more: another's
    /// may.
    fn called(&self, calls: Option<Asked>, mut txs: Vec<Tx>) -> (Vec<Tx>, Vec<u8>) {
        if let Some(came) = calls.and_then(|calls| self.runs(calls, &txs)) {
            return (txs, came.results);
        }
        for tx in txs.iter().filter(|tx| tx.full.is_some()) {
            let one = std::slice::from_ref(tx);
            let asked = self.chain().state().asks(one);
            if asked.is_none_or(|asked| self.runs(asked, one).is_none()) {
                eprintln!("a waiting call to a contract could not be done here and is dropped");
                lock(&self.pool).drops(&tx.id());
            }
        }
        txs.retain(|tx| tx.full.is_none());
        (txs, vec![])
    }

    /// What the calls of `txs` came to here: none if this computer cannot do them, or the program fails on them.
    pub(crate) fn runs(&self, calls: Asked, txs: &[Tx]) -> Option<Came> {
        catch_unwind(AssertUnwindSafe(|| calls.came(txs, &self.machine))).ok()?.ok()
    }

    /// Adds a block just mined, whose work `work` gives, and tells every peer. Returns whether it joined the chain.
    pub(crate) fn found(&self, block: &Block, work: impl FnOnce(&[u8; 32], &[u8]) -> [u8; 32]) -> io::Result<bool> {
        let mut forks = self.chain();
        let added = forks.add(block, work, self.now(), |asked| self.proven(asked));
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
            Err(Refused::Fault) => {
                self.failed_on(block);
                Ok(false)
            }
            _ => Ok(false), // the chain moved on while it was mined, or the work is not enough
        }
    }
}

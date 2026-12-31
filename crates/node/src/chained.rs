//! The chain behind its one lock (spec: "Consensus"): who holds it and for how long, what is saved and when, and the
//! proofs a block's checking asks for.

use crate::locks::Coin;
use crate::{LONG_HOLD, Node, hex, lock, now, random};
use forks::Forks;
use hash::Digest;
use state::Block;
use std::sync::MutexGuard;
use std::sync::atomic::Ordering::Relaxed;
use std::time::{Duration, Instant};
use tx::{Proved, Tx};

impl<W: Fn(&[u8; 32], &[u8]) -> [u8; 32] + Sync, P: Fn(Proved<'_>) -> bool + Sync> Node<W, P> {
    /// Forgets the waiting transactions and the relays' words that the new tip of `forks` leaves nothing to spend, and
    /// the refusals that held for the tip before.
    pub(crate) fn settled(&self, forks: &Forks) {
        self.moved.store(now(), Relaxed);
        let state = forks.state();
        lock(&self.pool).settle(state);
        lock(&self.refused).retain(|(.., stands)| *stands);
        let unspent = |coin: &Coin| state.unspent(&coin.0, coin.1).is_some();
        let mut locks = lock(&self.locks);
        newest(&mut locks, forks);
        locks.settle(state.height(), &state.bonded(), unspent);
    }

    /// Lets this relay sign the transaction `id`, whose first leg ended here, a moment after it is told to all: were
    /// its word the first and at once, it would show where the leg ended.
    pub(crate) fn opens(&self, id: &Digest) {
        let more = random::<8>().map_or(0, |more| u64::from_le_bytes(*more) % 1_500);
        let mut pool = lock(&self.pool);
        pool.opens(id, Instant::now() + Duration::from_millis(1_500 + more));
        // Held for all to see from here on, so words that name other coins count for nothing (`signed_by`).
        if let Some(coins) = pool.spends(id) {
            lock(&self.locks).corrects(&(*id, coins));
        }
    }

    /// The chain's lock, taken once the proofs of `block`, if a message brings one, are checked and its calls to full
    /// contracts done with it let go (the machine then has the answer at hand):
    /// those of the transactions the mempool does not hold, each at the `t_in` the tip gives it. One in a block
    /// that does not follow the tip, or that spends what its own block makes, is checked under the lock as before.
    #[track_caller]
    pub(crate) fn chain_after(&self, block: Option<&Block>) -> Chain<'_> {
        // A body that is not its header's costs nothing to send: nothing in it is checked aside.
        let Some(block) = block.filter(|block| block.rooted()) else { return self.chain() };
        let forks = self.chain();
        if block.header.prev != forks.state().tip() {
            return forks;
        }
        let pool = lock(&self.pool);
        let unheld = |(tx, t_in): &(&Tx, u64)| !pool.holds(tx, *t_in);
        let shielded = block.txs.iter().filter(|tx| tx.shielded() && !tx.pruned());
        let asked: Vec<(&Tx, u64)> =
            shielded.filter_map(|tx| Some((tx, forks.state().still_admits(tx).ok()?))).filter(unheld).collect();
        let calls = forks.state().asks(&block.txs);
        drop((pool, forks));
        self.check_aside(&asked);
        // Whether it could do them is asked again as the block is applied.
        let _ = calls.map(|calls| self.runs(calls, &block.txs));
        self.chain()
    }

    /// Whether the proof `asked` holds: from the proofs checked aside when it is one of them, or checked now.
    pub(crate) fn proof_of(&self, asked: Proved<'_>) -> bool {
        if let Proved::Tx(tx, t_in) = asked {
            let key = (tx.id(), tx.proof_hash(), t_in);
            if let Some(&(_, held)) = lock(&self.checked).iter().rev().find(|(of, _)| *of == key) {
                return held;
            }
        }
        (self.proof_ok)(asked)
    }

    /// Writes the snapshot of the chain if one is due: made under the chain's lock, written and synced with it let
    /// go, and the files it leaves needless deleted under it again.
    pub(crate) fn save_due(&self) {
        let mut forks = self.chain();
        if !forks.due() {
            return;
        }
        let snapshot = forks.snapshot();
        drop(forks);
        let saved = snapshot.and_then(|snapshot| {
            snapshot.write()?;
            self.chain().saved(&snapshot)
        });
        if let Err(e) = saved {
            eprintln!("the chain's snapshot was not written: {e}");
        }
    }

    /// The chain's lock, taken here: see [`Chain`]. If a thread died in the middle of a change to the chain the program
    /// ends: every block after would be refused, or judged on a state of no block. Started again it opens the chain
    /// from the disk.
    #[track_caller]
    pub(crate) fn chain(&self) -> Chain<'_> {
        let forks = lock(&self.forks);
        if let Some((height, id)) = forks.half() {
            eprintln!(
                "a fault over the block {} at height {height}, or one being made on it, left the chain half changed: \
                 the node stops, and opens the chain from its files when started again",
                hex(&id)
            );
            std::process::exit(1);
        }
        Chain(forks, Instant::now(), std::panic::Location::caller())
    }
}

/// The chain's lock, held: a hold of over a second is logged on letting go, with where it was taken and how long,
/// so what keeps public payments waiting on a relay shows in its log.
pub(crate) struct Chain<'a>(MutexGuard<'a, Forks>, Instant, &'static std::panic::Location<'static>);

impl std::ops::Deref for Chain<'_> {
    type Target = Forks;

    fn deref(&self) -> &Forks {
        &self.0
    }
}

impl std::ops::DerefMut for Chain<'_> {
    fn deref_mut(&mut self) -> &mut Forks {
        &mut self.0
    }
}

impl Drop for Chain<'_> {
    fn drop(&mut self) {
        let held = self.1.elapsed();
        if held > LONG_HOLD {
            eprintln!(
                "held the chain {:.2} s, taken at line {} of {}",
                held.as_secs_f64(),
                self.2.line(),
                self.2.file()
            );
        }
    }
}

/// Tells `locks` of the `DEEP - 1` newest blocks of `forks` and their transactions: a coin they made is signed for
/// only if it comes from a payment that was locked.
pub(crate) fn newest(locks: &mut crate::locks::Locks, forks: &Forks) {
    let blocks = forks.state().blocks();
    let last: Vec<Digest> = (blocks.saturating_sub(crate::locks::DEEP - 1)..blocks)
        .filter_map(|h| forks.at(usize::try_from(h).ok()?))
        .collect();
    locks.ages(&last, |id| forks.light(id).map_or_else(Vec::new, |block| block.txs.iter().map(Tx::id).collect()));
}

//! Transactions waiting for a block, and the relay rules for taking one in (spec: "Network", "Transparent pool").
//!
//! A transaction is checked cheapest rule first, so that a node spends time on a proof only for a sender who has
//! spent more: the stamp (a small proof of work over the whole transaction, proof included), the fee floor,
//! a clash with a transaction already waiting, and only then what the chain itself would check. The first of two
//! transactions that spend the same thing stays. When the pool is full, the transactions paying least per byte
//! make way for one paying more.
//!
//! These are relay rules, not consensus: a block may hold a transaction this pool would refuse. Every number here
//! is provisional. Not here yet: putting back the transactions of blocks a reorganization undid (wallets send
//! them again).

use hash::{Digest, Tag, hash};
use state::{Reject, State};
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use tx::{Proved, Tx};

/// Leading zero bits a stamp's hash must have: about a million hashes, a second beside a proof that takes six.
pub const STAMP: u32 = if cfg!(test) { 4 } else { 20 };
/// Most bytes of transactions held: two blocks' worth of proofs.
const ROOM: usize = if cfg!(test) { 16_000 } else { 2 * tx::PROOFS };

/// Why a transaction was not taken.
#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    /// Its stamp does not show the work.
    Stamp,
    /// Its fee is below the floor for its shape.
    Fee,
    /// It is waiting already, or spends what a waiting transaction spends.
    Clash,
    /// The chain would refuse it in the next block, for this reason. Its sender is to be dropped.
    Invalid(Reject),
    /// The pool is full of transactions that pay at least as much per byte.
    Full,
}

/// The waiting transactions. None spends what another spends.
#[derive(Default)]
pub struct Mempool {
    txs: HashMap<Digest, Held>,
    nullifiers: HashSet<Digest>,
    t_spent: HashSet<(Digest, u32)>,
    bytes: usize,
}

struct Held {
    tx: Tx,
    /// The nonce that stamps it, sent on with it.
    nonce: u64,
    /// Its bytes on the wire.
    size: usize,
}

impl Held {
    /// How what this pays per byte compares with what `other` pays.
    fn rate(&self, other: &Held) -> Ordering {
        let paid = |a: &Held, b: &Held| u128::from(a.tx.fee) * b.size as u128;
        paid(self, other).cmp(&paid(other, self))
    }
}

/// The nonce that stamps `tx` for relay: found by trying, about 2^`STAMP` hashes.
#[must_use]
pub fn stamp(tx: &Tx) -> u64 {
    let whole = hash(Tag::Stamp, &[&tx.encode()]);
    (0..u64::MAX).find(|nonce| stamped(&whole, *nonce)).unwrap_or_default()
}

fn stamped(whole: &Digest, nonce: u64) -> bool {
    let work = hash(Tag::Stamp, &[whole, &nonce.to_le_bytes()]);
    work.first_chunk().is_some_and(|start| u64::from_be_bytes(*start).leading_zeros() >= STAMP)
}

impl Mempool {
    /// Takes `tx` in if it passes the relay rules and `state`, the chain's tip, would have it in the next block.
    /// `proof_ok` is as for [`State::apply`].
    ///
    /// # Errors
    /// The first rule it breaks.
    pub fn add(
        &mut self,
        tx: Tx,
        nonce: u64,
        state: &State,
        proof_ok: impl Fn(Proved<'_>) -> bool,
    ) -> Result<(), Refused> {
        let wire = tx.encode();
        check(stamped(&hash(Tag::Stamp, &[&wire]), nonce), Refused::Stamp)?;
        check(tx.fee >= tx::fee_floor(tx.outputs.len()), Refused::Fee)?;
        let clash = tx.nullifiers.iter().any(|nf| self.nullifiers.contains(nf))
            || tx.t_inputs.iter().any(|input| self.t_spent.contains(&(input.tx, input.index)));
        check(!clash && !self.txs.contains_key(&tx.id()), Refused::Clash)?;
        state.admits(&tx, proof_ok).map_err(Refused::Invalid)?;

        let new = Held { tx, nonce, size: wire.len() };
        let mut cheapest: Vec<(&Digest, &Held)> = self.txs.iter().filter(|(_, held)| new.rate(held).is_gt()).collect();
        cheapest.sort_by(|(_, a), (_, b)| a.rate(b));
        let (mut over, mut out) = ((self.bytes + new.size).saturating_sub(ROOM), vec![]);
        for (id, held) in cheapest {
            if over == 0 {
                break;
            }
            over = over.saturating_sub(held.size);
            out.push(*id);
        }
        check(over == 0, Refused::Full)?;
        for id in &out {
            self.remove(id);
        }
        self.nullifiers.extend(&new.tx.nullifiers);
        self.t_spent.extend(new.tx.t_inputs.iter().map(|input| (input.tx, input.index)));
        self.bytes += new.size;
        self.txs.insert(new.tx.id(), new);
        Ok(())
    }

    /// The waiting transaction with this ID and the nonce that stamps it, for a peer that asks for it.
    #[must_use]
    pub fn held(&self, id: &Digest) -> Option<(Tx, u64)> {
        let held = self.txs.get(id)?;
        Some((Tx::decode(&held.tx.encode())?, held.nonce))
    }

    /// The proof of the waiting transaction that `pruned` is with its proof dropped, for a block that came
    /// without its proofs.
    #[must_use]
    pub fn proof(&self, pruned: &Tx) -> Option<Vec<u8>> {
        let held = &self.txs.get(&pruned.id())?.tx;
        (held.light() == pruned.encode()).then(|| held.proof.clone())
    }

    /// Whether `tx` waits here with this very proof, which was checked when it was taken in: a block that holds it
    /// need not check the proof again.
    #[must_use]
    pub fn holds(&self, tx: &Tx) -> bool {
        self.txs.get(&tx.id()).is_some_and(|held| held.tx.proof == tx.proof)
    }

    /// Transactions for the next block, the best paying per byte first, in at most `room` bytes of block and
    /// `proofs` bytes of proofs beside it (`tx::BLOCK`, `tx::PROOFS`).
    #[must_use]
    pub fn template(&self, mut room: usize, mut proofs: usize) -> Vec<&Tx> {
        let mut best: Vec<&Held> = self.txs.values().collect();
        best.sort_by(|a, b| b.rate(a));
        let mut transparent = tx::TRANSPARENT;
        let fits = |held: &&Held| {
            let (beside, t) = (held.tx.beside(), held.tx.transparent());
            let size = 4 + held.size - beside;
            let fits = size <= room && beside <= proofs && t <= transparent;
            if fits {
                (room, proofs, transparent) = (room - size, proofs - beside, transparent - t);
            }
            fits
        };
        best.into_iter().filter(fits).map(|held| &held.tx).collect()
    }

    /// Drops what `state`, the new tip, would no longer have: transactions now in a block, or clashing with one.
    pub fn settle(&mut self, state: &State) {
        let gone: Vec<Digest> =
            self.txs.iter().filter(|(_, held)| state.admits(&held.tx, |_| true).is_err()).map(|(id, _)| *id).collect();
        for id in &gone {
            self.remove(id);
        }
    }

    fn remove(&mut self, id: &Digest) {
        let Some(Held { tx, size, .. }) = self.txs.remove(id) else { return };
        for nf in &tx.nullifiers {
            self.nullifiers.remove(nf);
        }
        for input in &tx.t_inputs {
            self.t_spent.remove(&(input.tx, input.index));
        }
        self.bytes -= size;
    }
}

fn check(holds: bool, otherwise: Refused) -> Result<(), Refused> {
    if holds { Ok(()) } else { Err(otherwise) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use note::{Note, send};
    use state::Block;
    use tx::STEP;

    /// A chain of two blocks, so there is an anchor to name and a reward for fees to come out of.
    fn chain() -> State {
        let mut state = State::default();
        apply(&mut state, vec![]);
        apply(&mut state, vec![]);
        state
    }

    fn apply(state: &mut State, txs: Vec<Tx>) {
        let height = state.height();
        let fees: u64 = txs.iter().map(|tx| tx.fee).sum();
        let coinbase = coinbase::pay(height, &[(keys::address(&[9; 32], 0), money::reward(height) + fees)], [1; 32]);
        let header = chain::Header {
            aux: vec![],
            version: state::VERSION,
            height,
            prev: state.tip(),
            time: 1_000_000 + height * chain::TARGET,
            difficulty: state.difficulty(1_000_000 + height * chain::TARGET),
            tree: state.tree_after(&txs).unwrap(),
            txs: [0; 64],
            nonce: 0,
        };
        let mut b = Block { header, coinbase, txs, merge: vec![] };
        b.header.txs = b.txs_root();
        state.apply(&b, &[0; 32], b.header.time, |_| true).unwrap();
    }

    /// A shielded transaction spending two notes told apart by `n`, with no real proof.
    fn spend(state: &State, n: u8, fee: u64) -> Tx {
        let to = keys::address(&[2; 32], 0);
        let note = |i: u8| Note { value: 1, rho: [i; 64], memo: [0; note::MEMO], lock: None };
        Tx {
            version: tx::VERSION,
            anchor: state.tree().root(),
            not_before: 0,
            reveal: [0; 32],
            nullifiers: vec![[n; 64], [n + 100; 64]],
            outputs: vec![send(&note(n), &to, [3; 32]), send(&note(n + 100), &to, [3; 32])],
            t_inputs: vec![],
            t_outputs: vec![],
            fee,
            proof: vec![1],
            relay: None,
        }
    }

    fn copy(tx: &Tx) -> Tx {
        Tx::decode(&tx.encode()).unwrap()
    }

    fn add(pool: &mut Mempool, state: &State, tx: &Tx) -> Result<(), Refused> {
        pool.add(copy(tx), stamp(tx), state, |_| true)
    }

    #[test]
    fn a_transaction_is_taken_only_with_a_stamp_a_fee_and_nothing_spent_twice() {
        let (mut pool, state) = (Mempool::default(), chain());
        let tx = spend(&state, 1, STEP);
        let unstamped = (0..u64::MAX).find(|nonce| !stamped(&hash(Tag::Stamp, &[&tx.encode()]), *nonce)).unwrap();
        assert_eq!(pool.add(copy(&tx), unstamped, &state, |_| true), Err(Refused::Stamp));
        assert_eq!(add(&mut pool, &state, &spend(&state, 1, STEP - 1)), Err(Refused::Fee));
        assert_eq!(pool.add(copy(&tx), stamp(&tx), &state, |_| false), Err(Refused::Invalid(Reject::Proof)));
        assert_eq!(add(&mut pool, &state, &tx), Ok(()));
        assert_eq!(add(&mut pool, &state, &tx), Err(Refused::Clash));
        let mut again = spend(&state, 1, 2 * STEP);
        again.nullifiers[1] = [50; 64];
        assert_eq!(add(&mut pool, &state, &again), Err(Refused::Clash), "the first seen stays, whatever the fee");

        let (mut wide, more) = (spend(&state, 2, 2 * STEP - 1), spend(&state, 3, 0));
        wide.nullifiers.extend(more.nullifiers);
        wide.outputs.extend(more.outputs);
        assert_eq!(add(&mut pool, &state, &wide), Err(Refused::Fee), "four outputs pay two steps");
    }

    #[test]
    fn a_block_gets_the_best_paying_and_the_pool_forgets_what_was_mined() {
        let (mut pool, mut state) = (Mempool::default(), chain());
        let txs = [spend(&state, 1, STEP), spend(&state, 2, 3 * STEP), spend(&state, 3, 2 * STEP)];
        for tx in &txs {
            add(&mut pool, &state, tx).unwrap();
        }
        let size = 4 + txs[0].encode().len();
        let fees = |txs: Vec<&Tx>| txs.iter().map(|tx| tx.fee / STEP).collect::<Vec<_>>();
        assert_eq!(fees(pool.template(3 * size, usize::MAX)), [3, 2, 1]);
        assert_eq!(fees(pool.template(2 * size, usize::MAX)), [3, 2]);
        assert_eq!(fees(pool.template(size - 1, usize::MAX)), []);

        apply(&mut state, pool.template(2 * size, usize::MAX).into_iter().map(copy).collect());
        pool.settle(&state);
        assert_eq!(fees(pool.template(usize::MAX, usize::MAX)), [1]);
        assert_eq!(add(&mut pool, &state, &txs[1]), Err(Refused::Invalid(Reject::Spent)));
    }

    #[test]
    fn a_full_pool_drops_the_worst_paying_for_a_better_one() {
        let (mut pool, state) = (Mempool::default(), chain());
        let held = ROOM / spend(&state, 0, STEP).encode().len();
        for n in 0..held {
            let n = u8::try_from(n).unwrap();
            add(&mut pool, &state, &spend(&state, n, STEP * (2 + u64::from(n)))).unwrap();
        }
        assert_eq!(
            add(&mut pool, &state, &spend(&state, 50, 2 * STEP)),
            Err(Refused::Full),
            "no better than the worst"
        );
        assert_eq!(add(&mut pool, &state, &spend(&state, 50, 3 * STEP)), Ok(()));
        let fees: Vec<u64> = pool.template(usize::MAX, usize::MAX).iter().map(|tx| tx.fee / STEP).collect();
        assert!(!fees.contains(&2) && fees.len() == held, "the worst made way: {fees:?}");
        assert_eq!(add(&mut pool, &state, &spend(&state, 0, 9 * STEP)), Ok(()), "what it spent is free again");
    }
}

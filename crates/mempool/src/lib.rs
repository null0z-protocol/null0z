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
use std::time::Instant;
use tx::{Proved, Tx};

/// Leading zero bits a stamp's hash must have: about a million hashes, a second beside a proof that takes six.
pub const STAMP: u32 = if cfg!(test) { 4 } else { 20 };
/// Most bytes of transactions held: two blocks' worth of proofs.
const ROOM: usize = if cfg!(test) { 16_000 } else { 2 * tx::PROOFS };
/// Most bytes of transparent parts held, the same share of `ROOM` as a block's transparent room is of the block: a
/// transparent payment at the floor pays fifteen times a shielded one's fee a byte, so without a share of its own
/// a flood of them at the floor took the whole pool from shielded payments (audit #69).
const T_ROOM: usize = ROOM / (tx::BLOCK / tx::TRANSPARENT);

/// Why a transaction was not taken.
#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    /// Its stamp does not show the work.
    Stamp,
    /// Its fee is below the floor for its shape.
    Fee,
    /// It is waiting already, spends what a waiting transaction spends, or registers the relay one registers for
    /// another owner.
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
    transparent: usize,
}

struct Held {
    tx: Tx,
    /// The nonce that stamps it, sent on with it.
    nonce: u64,
    /// Its bytes on the wire.
    size: usize,
    /// The total of its transparent inputs its proof was checked under: an input's value can change with the
    /// chain (a relay's pay), so the proof holds for this total alone.
    t_in: u64,
    /// Whether relays have locked it: it makes way for a better-paying one after all that are not.
    locked: bool,
    /// From when a relay may sign it: none while only the nodes of its first leg may know of it.
    open: Option<Instant>,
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

/// Whether `tx` passes the rules [`Mempool::add`] has for it alone, at what they cost there: for a copy of one that
/// waits already. `proof_ok` is as for [`State::apply`].
///
/// # Errors
/// The first rule it breaks.
pub fn passes(tx: &Tx, nonce: u64, state: &State, proof_ok: impl Fn(Proved<'_>) -> bool) -> Result<(), Refused> {
    check(stamped(&hash(Tag::Stamp, &[&tx.encode()]), nonce), Refused::Stamp)?;
    check(tx.fee >= tx::fee_floor(tx.outputs.len()), Refused::Fee)?;
    state.admits(tx, proof_ok).map(drop).map_err(Refused::Invalid)
}

/// The transparent output `input` spends.
fn coin(input: &tx::TInput) -> (Digest, u32) {
    (input.tx, input.index)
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
            || tx.t_inputs.iter().any(|input| self.t_spent.contains(&(input.tx, input.index)))
            || self.txs.values().any(|held| rivals(&held.tx, &tx));
        check(!clash && !self.txs.contains_key(&tx.id()), Refused::Clash)?;
        // Whether it would fit is decided before its proof is checked, which costs (audit #44).
        let mut new = Held { tx, nonce, size: wire.len(), t_in: 0, locked: false, open: None };
        let mut cheapest: Vec<(&Digest, &Held)> = self.txs.iter().filter(|(_, held)| new.rate(held).is_gt()).collect();
        // Those relays have locked last, but they do: locked ones at the floor could else keep the pool shut. The
        // relays' words still hold the coins of one put out.
        cheapest.sort_by(|(_, a), (_, b)| a.locked.cmp(&b.locked).then(a.rate(b)));
        let mut over = (self.bytes + new.size).saturating_sub(ROOM);
        let (mut t_over, mut out) = ((self.transparent + new.tx.transparent()).saturating_sub(T_ROOM), vec![]);
        for (id, held) in cheapest {
            let t = held.tx.transparent();
            if over == 0 && (t_over == 0 || t == 0) {
                if t_over == 0 {
                    break;
                }
                continue; // frees no transparent room
            }
            (over, t_over) = (over.saturating_sub(held.size), t_over.saturating_sub(t));
            out.push(*id);
        }
        check(over == 0 && t_over == 0, Refused::Full)?;
        new.t_in = state.admits(&new.tx, proof_ok).map_err(Refused::Invalid)?;
        for id in &out {
            self.remove(id);
        }
        self.put(new);
        Ok(())
    }

    /// As [`Mempool::add`], for a payment relays have locked: what waits here and spends the same transparent coins
    /// makes way once the payment has passed every rule.
    ///
    /// # Errors
    /// As for [`Mempool::add`]; what waited stays.
    pub fn replace(
        &mut self,
        tx: Tx,
        nonce: u64,
        state: &State,
        proof_ok: impl Fn(Proved<'_>) -> bool,
    ) -> Result<(), Refused> {
        let id = tx.id();
        let spends = |held: &Held| held.tx.t_inputs.iter().any(|a| tx.t_inputs.iter().any(|b| coin(a) == coin(b)));
        let rivals: Vec<Digest> =
            self.txs.iter().filter(|(of, held)| **of != id && spends(held)).map(|(of, _)| *of).collect();
        let gone: Vec<Held> = rivals.iter().filter_map(|id| self.remove(id)).collect();
        let added = self.add(tx, nonce, state, proof_ok);
        if added.is_err() {
            for held in gone {
                self.put(held);
            }
        }
        self.locks(&id);
        added
    }

    /// The waiting transaction with this ID and the nonce that stamps it, for a peer that asks for it.
    #[must_use]
    pub fn held(&self, id: &Digest) -> Option<(Tx, u64)> {
        let held = self.txs.get(id)?;
        Some((Tx::decode(&held.tx.encode())?, held.nonce))
    }

    /// The transparent outputs the waiting transaction `id` spends.
    #[must_use]
    pub fn spends(&self, id: &Digest) -> Option<Vec<(Digest, u32)>> {
        self.txs.get(id).map(|held| held.tx.t_inputs.iter().map(coin).collect())
    }

    /// The waiting payments that spend only coins of ordinary and k-of-n addresses, which no height can make
    /// unspendable, and register no relay, which the registry's rules could refuse later: each with its ID and
    /// those coins, the best paying per byte that two blocks have room for and every node may know of: what relays
    /// sign (spec: "Network", relay locks).
    #[must_use]
    pub fn public(&self) -> Vec<(Digest, Vec<(Digest, u32)>)> {
        let open = |(_, held): &(&Digest, &Held)| {
            let Tx { t_inputs, nullifiers, relay, .. } = &held.tx;
            let plain = t_inputs.iter().all(|input| input.shared.is_none() && input.locked.is_none());
            plain && !t_inputs.is_empty() && nullifiers.is_empty() && relay.is_none()
        };
        let mut best: Vec<_> = self.txs.iter().filter(open).collect();
        best.sort_by(|(_, a), (_, b)| b.rate(a));
        let (mut room, now) = (2 * tx::TRANSPARENT, Instant::now());
        let fits = |(_, held): &(&Digest, &Held)| {
            room = room.saturating_sub(held.tx.transparent());
            room > 0
        };
        let coins = |tx: &Tx| tx.t_inputs.iter().map(|input| (input.tx, input.index)).collect();
        let told = |(_, held): &(&Digest, &Held)| held.open.is_some_and(|open| open <= now);
        best.into_iter().take_while(fits).filter(told).map(|(id, held)| (*id, coins(&held.tx))).collect()
    }

    /// Lets a relay sign the waiting transaction `id` from the time `at`, or from when it could before if that is
    /// sooner: every node may know of it.
    pub fn opens(&mut self, id: &Digest, at: Instant) {
        if let Some(held) = self.txs.get_mut(id) {
            held.open = Some(held.open.map_or(at, |open| open.min(at)));
        }
    }

    /// Lets a relay sign the waiting transaction `id` now, if it could later: another relay has.
    pub fn hastens(&mut self, id: &Digest) {
        if let Some(open) = self.txs.get_mut(id).and_then(|held| held.open.as_mut()) {
            *open = (*open).min(Instant::now());
        }
    }

    /// Keeps the waiting transaction `id`, which relays have locked: it makes way for room last from now on.
    /// Says whether it waits here.
    pub fn locks(&mut self, id: &Digest) -> bool {
        self.txs.get_mut(id).map(|held| held.locked = true).is_some()
    }

    /// The proof of the waiting transaction that `pruned` is with its proof dropped, for a block that came
    /// without its proofs.
    #[must_use]
    pub fn proof(&self, pruned: &Tx) -> Option<Vec<u8>> {
        let held = &self.txs.get(&pruned.id())?.tx;
        (held.light() == pruned.encode()).then(|| held.proof.clone())
    }

    /// Whether `tx` waits here with this very proof, which was checked when it was taken in, under the same total
    /// of transparent inputs `t_in`: a block that holds it need not check the proof again.
    #[must_use]
    pub fn holds(&self, tx: &Tx, t_in: u64) -> bool {
        self.txs.get(&tx.id()).is_some_and(|held| held.tx.proof == tx.proof && held.t_in == t_in)
    }

    /// Whether it holds `pruned`, a payment a merged block carries with its proof's hash, with the proof that hash is
    /// of: a proof checked when it came, which the block's merge must agree with.
    #[must_use]
    pub fn proves(&self, pruned: &Tx) -> bool {
        let light = |held: &Held| held.tx.proof_hash()[..] == pruned.proof[..];
        pruned.pruned() && self.txs.get(&pruned.id()).is_some_and(light)
    }

    /// Transactions for the next block, the best paying per byte first, in at most `room` bytes of block and
    /// `proofs` bytes of proofs beside it and `transparent` bytes of transparent parts (`tx::BLOCK`, `tx::PROOFS`,
    /// `tx::TRANSPARENT`, less what a merge carried beside them takes), those that move no note in
    /// `tx::UNMOVED` and their proofs in `tx::UNMOVED_PROOFS`.
    #[must_use]
    pub fn template(&self, mut room: usize, mut proofs: usize, mut transparent: usize) -> Vec<&Tx> {
        let mut best: Vec<&Held> = self.txs.values().collect();
        best.sort_by(|a, b| b.rate(a));
        let (mut unmoved, mut unmoved_proofs) = (tx::UNMOVED, tx::UNMOVED_PROOFS);
        let fits = |held: &&Held| {
            let (beside, t) = (held.tx.beside(), held.tx.transparent());
            let size = 4 + held.size - beside;
            let moving = !held.tx.moves.is_empty();
            let kept = moving || size <= unmoved && beside <= unmoved_proofs;
            let fits = size <= room && beside <= proofs && t <= transparent && kept;
            if fits {
                (room, proofs, transparent) = (room - size, proofs - beside, transparent - t);
                if !moving {
                    (unmoved, unmoved_proofs) = (unmoved - size, unmoved_proofs - beside);
                }
            }
            fits
        };
        best.into_iter().filter(fits).map(|held| &held.tx).collect()
    }

    /// Drops what `state`, the new tip, would no longer have: transactions now in a block, or clashing with one.
    pub fn settle(&mut self, state: &State) {
        let gone: Vec<Digest> =
            self.txs.iter().filter(|(_, held)| state.still_admits(&held.tx).is_err()).map(|(id, _)| *id).collect();
        for id in &gone {
            self.remove(id);
        }
    }

    fn put(&mut self, new: Held) {
        self.nullifiers.extend(&new.tx.nullifiers);
        self.t_spent.extend(new.tx.t_inputs.iter().map(coin));
        self.bytes += new.size;
        self.transparent += new.tx.transparent();
        self.txs.insert(new.tx.id(), new);
    }

    fn remove(&mut self, id: &Digest) -> Option<Held> {
        let held = self.txs.remove(id)?;
        let tx = &held.tx;
        for nf in &tx.nullifiers {
            self.nullifiers.remove(nf);
        }
        for input in &tx.t_inputs {
            self.t_spent.remove(&coin(input));
        }
        self.bytes -= held.size;
        self.transparent -= tx.transparent();
        Some(held)
    }
}

/// Whether `a` and `b` register one relay under two owners. The chain would take either and no block holds both, so
/// with both waiting every block made of them would be refused.
fn rivals(a: &Tx, b: &Tx) -> bool {
    a.relay.as_ref().zip(b.relay.as_ref()).is_some_and(|(a, b)| a.name == b.name && a.owner != b.owner)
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
        let mut b = Block { header, coinbase, reports: vec![], wrongs: vec![], txs, merge: vec![] };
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
            pool: 0,
            moves: vec![],
            nullifiers: vec![[n; 64], [n + 100; 64]],
            outputs: vec![send(&note(n), &to, [3; 32]), send(&note(n + 100), &to, [3; 32])],
            t_inputs: vec![],
            t_outputs: vec![],
            fee,
            proof: vec![1],
            relay: None,
        }
    }

    #[test]
    fn two_owners_do_not_wait_to_register_one_relay() {
        let (state, mut pool) = (chain(), Mempool::default());
        let until = state.height() + money::TERM;
        let registers = |n: u8, name: u8, owner: u8| {
            let (name, owner) = ([name; 32], [owner; keys::T_ADDR]);
            let t_addr = keys::t_shared(&owner, &keys::relay_receiver(&name), until);
            let t_outputs = vec![tx::TOutput { value: money::BOND, t_addr }];
            let relay = Some(tx::Relay { bond: 0, name, owner, until, receiver: None });
            Tx { t_outputs, relay, ..spend(&state, n, 2 * STEP) }
        };
        assert_eq!(add(&mut pool, &state, &registers(1, 7, 1)), Ok(()));
        assert_eq!(add(&mut pool, &state, &registers(2, 7, 2)), Err(Refused::Clash), "no block holds both");
        assert_eq!(add(&mut pool, &state, &registers(3, 7, 1)), Ok(()), "its own owner's");
        assert_eq!(add(&mut pool, &state, &registers(4, 8, 2)), Ok(()), "another relay");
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
        assert!(pool.holds(&tx, 0), "its proof was checked under no transparent input");
        assert!(!pool.holds(&tx, 1), "the same proof under another t_in is checked again");
        let pruned = Tx::decode(&tx.light()).unwrap();
        assert!(pool.proves(&pruned) && !pool.proves(&tx), "a merged block's payment, its proof here");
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
        assert_eq!(fees(pool.template(3 * size, usize::MAX, tx::TRANSPARENT)), [3, 2, 1]);
        assert_eq!(fees(pool.template(2 * size, usize::MAX, tx::TRANSPARENT)), [3, 2]);
        assert_eq!(fees(pool.template(size - 1, usize::MAX, tx::TRANSPARENT)), []);

        apply(&mut state, pool.template(2 * size, usize::MAX, tx::TRANSPARENT).into_iter().map(copy).collect());
        pool.settle(&state);
        assert_eq!(fees(pool.template(usize::MAX, usize::MAX, tx::TRANSPARENT)), [1]);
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
        let fees: Vec<u64> =
            pool.template(usize::MAX, usize::MAX, tx::TRANSPARENT).iter().map(|tx| tx.fee / STEP).collect();
        assert!(!fees.contains(&2) && fees.len() == held, "the worst made way: {fees:?}");
        let best = spend(&state, 0, 90 * STEP);
        assert_eq!(add(&mut pool, &state, &best), Ok(()), "what it spent is free again");
        // Relays lock all but the best: it makes way first, and the locked ones, the worst of them first, after it.
        let ids: Vec<Digest> = pool.txs.keys().filter(|id| **id != best.id()).copied().collect();
        assert!(ids.iter().all(|id| pool.locks(id)));
        assert_eq!(add(&mut pool, &state, &spend(&state, 51, 2 * STEP)), Err(Refused::Full));
        assert_eq!(add(&mut pool, &state, &spend(&state, 51, 91 * STEP)), Ok(()));
        assert!(!pool.txs.contains_key(&best.id()) && ids.iter().all(|id| pool.txs.contains_key(id)));
        assert!(pool.locks(&spend(&state, 51, 91 * STEP).id()));
        assert_eq!(add(&mut pool, &state, &spend(&state, 52, 90 * STEP)), Ok(()), "locked ones keep no pool shut");
        assert_eq!(ids.iter().filter(|id| pool.txs.contains_key(*id)).count(), ids.len() - 1);
    }

    #[test]
    fn transparent_parts_fill_their_share_of_the_pool_and_no_more() {
        // Audit #69: a flood of transparent payments at the floor, each paying more a byte than a shielded one,
        // took the whole pool. Here unshielding spends with 40 transparent outputs, two of which pass the share.
        let (mut pool, state) = (Mempool::default(), chain());
        let open = |n: u8, fee: u64| {
            let mut tx = spend(&state, n, fee);
            tx.t_outputs = (0..40).map(|_| tx::TOutput { value: 1, t_addr: [n; keys::T_ADDR] }).collect();
            tx
        };
        assert!(2 * open(1, STEP).transparent() > T_ROOM && open(1, STEP).transparent() <= T_ROOM);
        assert_eq!(add(&mut pool, &state, &open(1, 2 * STEP)), Ok(()));
        assert_eq!(add(&mut pool, &state, &open(2, 2 * STEP)), Err(Refused::Full), "no better than the one held");
        assert_eq!(add(&mut pool, &state, &open(3, 3 * STEP)), Ok(()), "a better one takes its place");
        assert_eq!(pool.template(usize::MAX, usize::MAX, tx::TRANSPARENT).len(), 1);
        assert_eq!(add(&mut pool, &state, &spend(&state, 4, STEP)), Ok(()), "a shielded one at the floor still fits");
        assert_eq!(pool.template(usize::MAX, usize::MAX, tx::TRANSPARENT).len(), 2);
    }
}

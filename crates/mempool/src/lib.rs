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
use state::{Block, Crossing, HELD, Reject, State};
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{self, AtomicU64};
use std::time::Instant;
use tx::{Proved, Tx};

/// Leading zero bits a stamp's hash must have: about a million hashes, a second beside a proof that takes six.
pub const STAMP: u32 = if cfg!(test) { 4 } else { 20 };
/// Most bytes of transactions held: two blocks' worth of proofs.
const ROOM: usize = if cfg!(test) { 250_000 } else { 2 * tx::PROOFS };
/// Most bytes of transparent parts held, the same share of `ROOM` as a block's transparent room is of the block: a
/// transparent payment at the floor pays fifteen times a shielded one's fee a byte, so without a share of its own
/// a flood of them at the floor took the whole pool from shielded payments.
const T_ROOM: usize = ROOM * tx::TRANSPARENT / tx::BLOCK;
/// Most bytes held of payments that leave the shielded pools: on a day when little more may leave, those waiting to
/// would else push out the ones that leave nothing.
const L_ROOM: usize = ROOM / 4;
/// Most held of what contracts called weigh ([`called`]): one block's transparent room. Each new tip runs the code of
/// every one again, since the blocks it reads change with the tip, so this bounds that to one block's check.
const C_ROOM: usize = if cfg!(test) { 20_000 } else { tx::TRANSPARENT };

/// What a block has room for.
#[derive(Clone, Copy)]
pub struct Room<'a> {
    /// Bytes of it beside the proofs.
    pub block: usize,
    /// Bytes of proofs.
    pub proofs: usize,
    /// Bytes of transparent parts.
    pub transparent: usize,
    /// Coins that may leave the shielded pools in it (`State::leaving`).
    pub leaving: u64,
    /// Of these, the bytes and the bytes of proofs that transactions which move no note may take, where it keeps the
    /// rest for those that do (`money::keeps_room`).
    pub unmoved: Option<(usize, usize)>,
    /// The steps its calls to full contracts may take.
    pub steps: u64,
    /// The state it comes after, which says what may leave the pools beside coins (`State::crossed`): anything with
    /// none.
    pub after: Option<&'a State>,
    /// The transactions it holds already, a merge's: counted there first, and not given again.
    pub first: &'a [Tx],
}

impl Room<'_> {
    /// A whole block's, the next on `state`, that pays `minted` new coins to notes.
    #[must_use]
    pub fn of(state: &State, minted: u64) -> Room<'_> {
        let (left, most, _) = state.leaving(minted);
        Room {
            block: tx::BLOCK,
            proofs: tx::PROOFS,
            transparent: tx::TRANSPARENT,
            leaving: most.saturating_sub(left),
            unmoved: money::keeps_room(state.height()).then_some((tx::UNMOVED, tx::UNMOVED_PROOFS)),
            steps: tx::full::BLOCK,
            after: Some(state),
            first: &[],
        }
    }

    /// What it has beside `bytes` that the block holds in any case.
    #[must_use]
    pub fn beside(self, bytes: usize) -> Self {
        Room { block: self.block.saturating_sub(bytes), ..self }
    }

    /// The same of a relay's block of this `time`, the block before it being of the time `before`.
    #[must_use]
    pub fn turned(self, before: u64, time: u64) -> Self {
        let part = |whole: u64| turns::room(whole, before, time);
        let bytes = |whole: usize| usize::try_from(part(whole as u64)).unwrap_or(whole);
        Room {
            block: bytes(self.block),
            proofs: bytes(self.proofs),
            transparent: bytes(self.transparent),
            unmoved: self.unmoved.map(|(block, proofs)| (bytes(block), bytes(proofs))),
            steps: part(self.steps).min(tx::full::RELAYED),
            ..self
        }
    }
}

/// Why a transaction was not taken.
#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    /// Its stamp does not show the work.
    Stamp,
    /// Its fee is below the floor for its shape.
    Fee,
    /// It is waiting already, spends what a waiting transaction spends, or bonds the relay one bonds.
    Clash,
    /// The chain would refuse it in the next block, for this reason. Its sender is to be dropped.
    Invalid(Reject),
    /// The pool is full of transactions that pay at least as much per byte, or its share for those that leave the
    /// shielded pools of ones that pay as much for each coin.
    Full,
    /// More would leave the shielded pools by it than any window lets out (`money::most_room`).
    Window,
}

/// The waiting transactions. None spends what another spends.
#[derive(Default)]
pub struct Mempool {
    txs: HashMap<Digest, Held>,
    nullifiers: HashSet<Digest>,
    t_spent: HashSet<(Digest, u32)>,
    bytes: usize,
    transparent: usize,
    called: usize,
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
    /// What it takes out of the shielded pools (`state::leaves`).
    leaves: u64,
    /// Whether relays have locked it: it makes way for a better-paying one after all that are not.
    locked: bool,
    /// From when a relay may sign it: none while only the nodes of its first leg may know of it.
    open: Option<Instant>,
    /// Whether the contracts it calls let it pass at every tip ([`State::stands`]).
    stands: bool,
}

/// What is left of a block's room as transactions go into it, and what they bring into and out of each pool.
struct Left<'a>(Room<'a>, Crossing);

impl Left<'_> {
    /// Takes `tx`, of `size` bytes on the wire, if it fits.
    fn takes(&mut self, tx: &Tx, size: usize) -> bool {
        let (beside, t, still) = (tx.beside(), tx.transparent(), tx.moves.is_empty());
        // What its call comes to stands in the block too.
        let size = 4 + size - beside + tx.full.as_ref().map_or(0, state::longest);
        let Room { block, proofs, transparent, unmoved, .. } = self.0;
        let kept = !still || unmoved.is_none_or(|(block, proofs)| size <= block && beside <= proofs);
        let fits = size <= block && beside <= proofs && t <= transparent && kept && self.crosses(tx);
        if fits {
            let room = &mut self.0;
            (room.block, room.proofs, room.transparent) = (block - size, proofs - beside, transparent - t);
            room.unmoved =
                unmoved.map(|(block, proofs)| if still { (block - size, proofs - beside) } else { (block, proofs) });
        }
        fits
    }

    /// Takes what `tx` brings out of its pool and the steps of its call, if both are left.
    fn crosses(&mut self, tx: &Tx) -> bool {
        let Left(room, crossing) = self;
        let steps = tx.full.as_ref().map_or(0, |full| full.most);
        let fits = room.after.is_none_or(|after| after.crossed(tx, crossing)) && steps <= room.steps;
        if fits {
            room.steps -= steps;
        }
        fits
    }
}

/// The bytes of what a block says of its calls beside how each ended: its length, how many, and a hash.
pub const RESULTS: usize = 4 + 8 + 64;

/// The steps of a call to a full contract that cost what one byte does.
const BYTE_STEPS: u64 = tx::full::FEE_STEPS / tx::STEP_BYTES as u64;

/// How what one transaction pays per byte compares with what another pays, each with its bytes on the wire, or per
/// [`BYTE_STEPS`] where it takes more of those.
fn rate(one: (&Tx, usize), other: (&Tx, usize)) -> Ordering {
    let steps = |of: &Tx| of.full.as_ref().map_or(0, |full| full.most / BYTE_STEPS);
    let paid = |a: &Tx, (b, size): (&Tx, usize)| u128::from(a.fee) * u128::from(steps(b).max(size as u64));
    paid(one.0, other).cmp(&paid(other.0, one))
}

impl Held {
    /// [`rate`] of two that wait.
    fn rate(&self, other: &Held) -> Ordering {
        rate((&self.tx, self.size), (&other.tx, other.size))
    }

    /// How what this pays per coin that leaves the shielded pools compares with what `other` pays.
    fn leaving_rate(&self, other: &Held) -> Ordering {
        let paid = |a: &Held, b: &Held| u128::from(a.tx.fee) * u128::from(b.leaves);
        paid(self, other).cmp(&paid(other, self))
    }
}

/// The nonce that stamps `tx` for relay, found by trying about 2^`STAMP` hashes on every core at once: the
/// smallest, as one core trying them in order finds it. On one core the wait was chance and took up to six seconds
/// of a payment.
#[must_use]
pub fn stamp(tx: &Tx) -> u64 {
    let whole = hash(Tag::Stamp, &[&tx.encode()]);
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get() as u64);
    let found = AtomicU64::new(u64::MAX);
    std::thread::scope(|scope| {
        for first in 0..threads {
            let (whole, found) = (&whole, &found);
            // Each core tries every `threads`th nonce, and stops once a smaller one stamps.
            scope.spawn(move || {
                let mut nonce = first;
                while nonce < found.load(atomic::Ordering::Relaxed) {
                    if stamped(whole, nonce) {
                        found.fetch_min(nonce, atomic::Ordering::Relaxed);
                    }
                    let Some(next) = nonce.checked_add(threads) else { break };
                    nonce = next;
                }
            });
        }
    });
    found.into_inner()
}

/// Whether `tx` passes the rules [`Mempool::add`] has for it alone, at what they cost there: for a copy of one that
/// waits already. `proof_ok` is as for [`State::apply`].
///
/// # Errors
/// The first rule it breaks.
pub fn passes(tx: &Tx, nonce: u64, state: &State, proof_ok: impl Fn(Proved<'_>) -> bool) -> Result<(), Refused> {
    check(shows(tx, nonce), Refused::Stamp)?;
    check(tx.fee >= tx.floor(), Refused::Fee)?;
    state.admits(tx, proof_ok).map(drop).map_err(Refused::Invalid)
}

/// Whether `nonce` stamps `tx` ([`stamp`]): the first rule and the cheapest, for a caller that has no sender to blame.
#[must_use]
pub fn shows(tx: &Tx, nonce: u64) -> bool {
    stamped(&hash(Tag::Stamp, &[&tx.encode()]), nonce)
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
        // One that brings only hashes of its proof or its signatures has nothing that could be checked.
        check(tx.whole(), Refused::Invalid(Reject::Proof))?;
        check(tx.fee >= tx.floor(), Refused::Fee)?;
        let clash = tx.nullifiers.iter().any(|nf| self.nullifiers.contains(nf))
            || tx.t_inputs.iter().any(|input| self.t_spent.contains(&(input.tx, input.index)))
            || self.txs.values().any(|held| rivals(&held.tx, &tx));
        check(!clash && !self.txs.contains_key(&tx.id()), Refused::Clash)?;
        // Whether it would fit is decided before its proof is checked, which costs.
        let t_in = tx.t_inputs.iter().filter_map(|input| state.unspent(&input.tx, input.index)).map(|(value, _)| value);
        let leaves = state::leaves(&tx, t_in.fold(0, u64::saturating_add));
        check(leaves <= money::most_room(state.height()), Refused::Window)?;
        let mut new = Held { tx, nonce, size: wire.len(), t_in: 0, leaves, locked: false, open: None, stands: false };
        let mut out =
            self.crowded(&new, Room::of(state, money::reward(state.height())).leaving).ok_or(Refused::Full)?;
        let mut cheapest: Vec<(&Digest, &Held)> =
            self.txs.iter().filter(|(id, held)| !out.contains(id) && new.rate(held).is_gt()).collect();
        // Those relays have locked last, but they do: locked ones at the floor could else keep the pool shut. The
        // relays' words still hold the coins of one put out.
        cheapest.sort_by(|(_, a), (_, b)| a.locked.cmp(&b.locked).then(a.rate(b)));
        // What each takes of the pool, of its transparent share and of its room for calls.
        let takes = |held: &Held| [held.size, held.tx.transparent(), called(&held.tx)];
        let freed = |n: usize| out.iter().map(|id| takes(&self.txs[id])[n]).sum::<usize>();
        let (rooms, now) = ([ROOM, T_ROOM, C_ROOM], [self.bytes, self.transparent, self.called]);
        let mut over = [0, 1, 2].map(|n| (now[n] + takes(&new)[n]).saturating_sub(rooms[n] + freed(n)));
        for (id, held) in cheapest {
            if over == [0; 3] {
                break;
            }
            let gives = takes(held);
            if (0..3).all(|n| over[n] == 0 || gives[n] == 0) {
                continue; // frees none of the room still wanted
            }
            over = [0, 1, 2].map(|n| over[n].saturating_sub(gives[n]));
            out.push(*id);
        }
        check(over == [0; 3], Refused::Full)?;
        new.t_in = state.admits(&new.tx, proof_ok).map_err(Refused::Invalid)?;
        new.stands = state.stands(&new.tx);
        for id in &out {
            self.remove(id);
        }
        self.put(new);
        Ok(())
    }

    /// The payments put out for `new` to wait among those that leave the shielded pools, none if it does not leave them:
    /// the last in order when they are more than `L_ROOM`, or `None` if that is `new` itself. First come those the next
    /// block would take in the `leaving` coins it has room for, then the rest: by what each pays per coin alone,
    /// payments too large to fit could hold every place and keep out all that would.
    fn crowded(&self, new: &Held, leaving: u64) -> Option<Vec<Digest>> {
        if new.leaves == 0 {
            return Some(vec![]);
        }
        let held = self.txs.iter().filter(|(_, held)| held.leaves > 0).map(|(id, held)| (Some(*id), held));
        let mut order: Vec<(Option<Digest>, &Held)> = held.chain([(None, new)]).collect();
        order.sort_by(|(_, a), (_, b)| b.leaving_rate(a));
        let (mut fit, rest) = split(order, leaving, |(_, held)| held.leaves);
        fit.extend(rest);
        let mut bytes = 0;
        let over = fit.iter().skip_while(|(_, held)| {
            bytes += held.size;
            bytes <= L_ROOM
        });
        over.map(|(id, _)| *id).collect()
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

    /// The waiting payments that spend only coins of ordinary and k-of-n addresses and of contracts, which no height can
    /// make unspendable, neither post nor change a bond, which the registry's rules could refuse later, and call no
    /// contract that could say no at a later tip: relays' words would hold the coins of one no block can take. Each with
    /// its ID and those coins, the best paying per byte that two blocks have room for and every node may know of: what
    /// relays sign (spec: "Network", relay locks).
    #[must_use]
    pub fn public(&self) -> Vec<(Digest, Vec<(Digest, u32)>)> {
        let open = |(_, held): &(&Digest, &Held)| {
            let Tx { t_inputs, nullifiers, bond, .. } = &held.tx;
            let plain = t_inputs.iter().all(|input| input.locked.is_none());
            plain && !t_inputs.is_empty() && nullifiers.is_empty() && bond.is_none() && held.stands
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

    /// How many transactions wait.
    #[must_use]
    pub fn waiting(&self) -> usize {
        self.txs.len()
    }

    /// What the waiting transaction `id` takes out of the shielded pools, nothing if it does not wait here.
    #[must_use]
    pub fn leaves(&self, id: &Digest) -> u64 {
        self.txs.get(id).map_or(0, |held| held.leaves)
    }

    /// Transactions for the next block, the best paying per byte first, in the `room` it has, less what a merge carried
    /// beside them takes. Of those that leave the shielded pools the ones that pay most for each coin that fit what may
    /// leave; one that does not is passed over, and no room is held for it. If the block keeps a part for moves, those
    /// that move no note stay in `tx::UNMOVED` and their proofs in `tx::UNMOVED_PROOFS`.
    #[must_use]
    pub fn template(&self, room: Room<'_>) -> Vec<&Tx> {
        let there: Vec<Digest> = room.first.iter().map(Tx::id).collect();
        let others = self.txs.iter().filter(|(id, _)| !there.contains(id)).map(|(_, held)| held);
        let (mut leave, stay): (Vec<&Held>, Vec<&Held>) = others.partition(|held| held.leaves > 0);
        leave.sort_by(|a, b| b.leaving_rate(a));
        let mut best = split(leave, room.leaving, |held| held.leaves).0;
        best.extend(stay);
        best.sort_by(|a, b| b.rate(a));
        let mut left = Left(room, Crossing::new());
        for tx in room.first {
            left.crosses(tx);
        }
        best.into_iter().filter(|held| left.takes(&held.tx, held.size)).map(|held| &held.tx).collect()
    }

    /// The best paying per byte of the waiting transactions that a whole step's `room` takes and a turn's, `turned`,
    /// does not, but for those `hidden`: what a relay's block holds alone in the first turn of a step by the clock
    /// ([`turns::wide`]).
    #[must_use]
    pub fn lone(&self, room: Room<'_>, turned: Room<'_>, hidden: &[Digest]) -> Option<&Tx> {
        let fits = |room, held: &Held| Left(room, Crossing::new()).takes(&held.tx, held.size);
        let large = |held: &Held| held.leaves <= room.leaving && fits(room, held) && !fits(turned, held);
        let told = self.txs.iter().filter(|(id, held)| !hidden.contains(id) && large(held));
        told.map(|(_, held)| held).max_by(|a, b| a.rate(b)).map(|held| &held.tx)
    }

    /// What a relay's `block` leaves out and should carry (spec: "Relays make the blocks"): the waiting transactions
    /// that every node may have known of at the time `by`, that a block could still take after it, `after` being the
    /// state then, and that have room in it beside those of its own that pay as much per byte. The block before it is
    /// of the time `before`. None for one that only a whole step's room takes, nor if the block is of one such alone.
    #[must_use]
    pub fn left_out(&self, block: &Block, before: u64, after: &State, by: Instant) -> Vec<Digest> {
        let sized: Vec<(&Tx, usize)> = block.txs.iter().map(|tx| (tx, tx.encode().len())).collect();
        let whole = Room { after: None, ..Room::of(after, 0) };
        // As its maker counts, who cannot know beforehand whether it says anything of calls.
        let rest = RESULTS + block.encode().len().saturating_sub(sized.iter().map(|(_, size)| 4 + size).sum());
        let room = whole.turned(before, block.header.time).beside(rest);
        let alone = |(tx, size): &(&Tx, usize)| sized.len() == 1 && !Left(room, Crossing::new()).takes(tx, *size);
        if sized.len() >= HELD || sized.iter().any(alone) {
            return vec![];
        }
        let fits = |held: &Held| {
            let mut left = Left(room, Crossing::new());
            for (tx, size) in sized.iter().filter(|other| rate(**other, (&held.tx, held.size)).is_ge()) {
                left.takes(tx, *size);
            }
            left.takes(&held.tx, held.size)
        };
        let owed = |(_, held): &(&Digest, &Held)| {
            let told = held.open.is_some_and(|open| open <= by);
            told && held.leaves <= room.leaving && after.still_admits(&held.tx).is_ok() && fits(held)
        };
        self.txs.iter().filter(owed).map(|(id, _)| *id).collect()
    }

    /// Drops the waiting transaction `id`: this computer could not do its call.
    pub fn drops(&mut self, id: &Digest) {
        self.remove(id);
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
        self.called += called(&new.tx);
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
        self.called -= called(tx);
        Some(held)
    }
}

/// `all` in two: those that fit `room` together, taken in their order and one that does not passed over, and the rest.
/// `takes` is what each takes of it.
fn split<T>(all: Vec<T>, mut room: u64, takes: impl Fn(&T) -> u64) -> (Vec<T>, Vec<T>) {
    all.into_iter().partition(|one| {
        let left = room.checked_sub(takes(one));
        room = left.unwrap_or(room);
        left.is_some()
    })
}

/// What the contracts `tx` calls weigh: their code and arguments, and [`tx::CALLED`] each.
fn called(tx: &Tx) -> usize {
    let each = |call: &tx::Called| call.code.len() + call.args.iter().map(Vec::len).sum::<usize>() + tx::CALLED;
    tx.calls.iter().map(each).sum()
}

/// Whether `a` and `b` bond one relay, by a posting or another relay's word in its place, whoever their owners are. The
/// chain would take either and no block holds both, so with both waiting every block made of them would be refused.
fn rivals(a: &Tx, b: &Tx) -> bool {
    let named = |tx: &Tx| tx.bond.as_ref().and_then(tx::Bond::name);
    named(a).is_some_and(|name| named(b) == Some(name))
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

    static MINER: std::sync::LazyLock<keys::Address> = std::sync::LazyLock::new(|| keys::address(&[9; 32], 0));

    /// A chain whose first rewards have matured, so there is an anchor to name and coins for fees to come out of.
    fn chain() -> State {
        let mut state = State::default();
        (0..money::MATURITY + 5).for_each(|_| apply(&mut state, vec![]));
        state
    }

    /// Room for anything.
    const ALL: Room<'_> = Room {
        block: usize::MAX,
        proofs: usize::MAX,
        transparent: tx::TRANSPARENT,
        leaving: u64::MAX,
        unmoved: None,
        steps: tx::full::BLOCK,
        after: None,
        first: &[],
    };

    fn apply(state: &mut State, txs: Vec<Tx>) {
        let height = state.height();
        let fees: u64 = txs.iter().map(|tx| tx.fee).sum();
        let coinbase = coinbase::pay(height, &[(MINER.clone(), money::reward(height) + fees)], [1; 32]);
        let header = chain::Header {
            version: state::VERSION,
            height,
            prev: if height == 0 { chain::GENESIS_PREV } else { state.tip() },
            time: chain::GENESIS_TIME + height * chain::TARGET,
            difficulty: state.difficulty(chain::GENESIS_TIME + height * chain::TARGET),
            tree: state.tree_after(&txs).unwrap(),
            state: state.root(),
            last: [0; 64],
            txs: [0; 64],
            nonce: 0,
        };
        let mut b = Block {
            header,
            coinbase,
            reports: vec![],
            wrongs: vec![],
            txs,
            merge: vec![],
            results: vec![],
            link: None,
            round: 0,
        };
        b.header.txs = b.txs_root();
        state.apply(&b, &[0; 32], b.header.time, |_| true, &state::Machine::here()).unwrap();
    }

    /// A shielded transaction spending two notes told apart by `n`, with no real proof.
    fn spend(state: &State, n: u8, fee: u64) -> Tx {
        let to = keys::address(&[2; 32], 0);
        let note = |i: u8| Note { value: 1, thing: note::Thing::NONE, rho: [i; 64], memo: [0; note::MEMO], lock: None };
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
            bond: None,
            carried: vec![],
            calls: vec![],
            full: None,
            seals: vec![],
        }
    }

    /// The same posting `owner`'s bond for a `relay`, whose word carries the `end` of a chain of links if there is one.
    fn posting(state: &State, n: u8, relay: u8, owner: &keys::Spend, end: Option<Digest>) -> Tx {
        let mut tx = spend(state, n, 2 * STEP);
        let returns = [0, 1].map(|index| {
            let rho = tx::Bond::rho(&tx, index).unwrap();
            let note = Note { value: money::BOND, thing: note::Thing::NONE, rho, memo: [0; note::MEMO], lock: None };
            let (output, inner, inner2) = note::seal(&note, &keys::address(&[2; 32], 0), [index; 32]);
            tx::Minted { value: money::BOND, inner, inner2, output }
        });
        let (relay, until) = (keys::Identity::new([relay; 32]), chain::GENESIS_TIME + tx::Claim::LASTS / 2);
        let claim = tx::Claim::linked(&relay, &keys::t_address(owner), until, end, [1; 32]);
        tx.bond = Some(tx::Bond::post(claim, owner, returns));
        tx.fee = tx.fee.max(tx.floor());
        tx.own(owner, [2; 32]);
        tx
    }

    #[test]
    fn a_relay_s_word_carries_links_only_from_the_height_there_is_for_them() {
        let (state, owner) = (chain(), keys::transparent(&[1; 32], 0));
        let taken = |end| add(&mut Mempool::default(), &state, &posting(&state, 1, 7, &owner, end));
        assert_eq!(taken(None), Ok(()));
        // On a network with no such height never: a node from before could not read it.
        let from = (money::LINKS_FROM..).contains(&state.height());
        assert_eq!(taken(Some([6; 64])), if from { Ok(()) } else { Err(Refused::Invalid(Reject::Relay)) });
    }

    #[test]
    fn two_bonds_of_one_relay_do_not_wait_together() {
        let (state, mut pool) = (chain(), Mempool::default());
        let owners = [0, 1].map(|index| keys::transparent(&[1; 32], index));
        let posts = |n: u8, relay: u8, owner: usize| posting(&state, n, relay, &owners[owner], None);
        // A copy with another signature has the same ID, and does not keep the real one out.
        let mut spoiled = posts(1, 7, 0);
        if let Some(tx::Bond::Post { signature, .. }) = &mut spoiled.bond {
            signature[9] ^= 1;
        }
        assert_eq!(spoiled.id(), posts(1, 7, 0).id());
        assert_eq!(add(&mut pool, &state, &spoiled), Err(Refused::Invalid(Reject::Signature)));
        assert_eq!(add(&mut pool, &state, &posts(1, 7, 0)), Ok(()));
        assert_eq!(add(&mut pool, &state, &posts(2, 7, 1)), Err(Refused::Clash), "another owner's");
        assert_eq!(add(&mut pool, &state, &posts(3, 7, 0)), Err(Refused::Clash), "its own owner's");
        assert_eq!(add(&mut pool, &state, &posts(4, 8, 1)), Ok(()), "another relay");
        let txs: Vec<Tx> = pool.template(ALL).into_iter().map(copy).collect();
        assert_eq!(txs.len(), 2);
        apply(&mut state.clone(), txs);
    }

    fn copy(tx: &Tx) -> Tx {
        Tx::decode(&tx.encode()).unwrap()
    }

    fn add(pool: &mut Mempool, state: &State, tx: &Tx) -> Result<(), Refused> {
        pool.add(copy(tx), stamp(tx), state, |_| true)
    }

    #[test]
    fn the_stamp_found_on_every_core_is_the_smallest_one_core_finds() {
        let state = chain();
        for value in 1..9 {
            let tx = spend(&state, 1, value * STEP);
            let whole = hash(Tag::Stamp, &[&tx.encode()]);
            assert_eq!(stamp(&tx), (0..u64::MAX).find(|nonce| stamped(&whole, *nonce)).unwrap());
        }
    }

    #[test]
    fn a_transaction_is_taken_only_with_a_stamp_a_fee_and_nothing_spent_twice() {
        let (mut pool, state) = (Mempool::default(), chain());
        let tx = spend(&state, 1, STEP);
        let unstamped = (0..u64::MAX).find(|nonce| !stamped(&hash(Tag::Stamp, &[&tx.encode()]), *nonce)).unwrap();
        assert_eq!(pool.add(copy(&tx), unstamped, &state, |_| true), Err(Refused::Stamp));
        assert_eq!(add(&mut pool, &state, &spend(&state, 1, STEP - 1)), Err(Refused::Fee));
        assert_eq!(pool.add(copy(&tx), stamp(&tx), &state, |_| false), Err(Refused::Invalid(Reject::Proof)));
        let light = Tx::decode(&tx.light()).unwrap();
        assert_eq!(add(&mut pool, &state, &light), Err(Refused::Invalid(Reject::Proof)), "its proof's hash alone");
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
        wide.seals = vec![0; tx::SEALS];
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
        assert_eq!(fees(pool.template(Room { block: 3 * size, ..ALL })), [3, 2, 1]);
        assert_eq!(fees(pool.template(Room { block: 2 * size, ..ALL })), [3, 2]);
        assert_eq!(fees(pool.template(Room { block: size - 1, ..ALL })), []);

        apply(&mut state, pool.template(Room { block: 2 * size, ..ALL }).into_iter().map(copy).collect());
        pool.settle(&state);
        assert_eq!(fees(pool.template(ALL)), [1]);
        assert_eq!(add(&mut pool, &state, &txs[1]), Err(Refused::Invalid(Reject::Spent)));
    }

    #[test]
    fn a_relay_s_block_is_owed_what_all_know_of_and_it_has_room_for() {
        let (state, mut pool, long) = (chain(), Mempool::default(), std::time::Duration::from_secs(20));
        let known = Tx { proof: vec![1; 1_000], ..spend(&state, 1, 2 * STEP) };
        for tx in [&known, &spend(&state, 2, 2 * STEP), &spend(&state, 3, 2 * STEP)] {
            assert_eq!(add(&mut pool, &state, tx), Ok(()));
        }
        // The second is still on its first leg, the third came just now.
        let now = Instant::now();
        pool.opens(&known.id(), now);
        pool.opens(&spend(&state, 3, 2 * STEP).id(), now + long);
        let block = |txs: Vec<Tx>, turns: u64| {
            let mut block = state::genesis();
            (block.txs, block.header.time) = (txs, turns * turns::TURN);
            block
        };
        let owed = |txs, turns| pool.left_out(&block(txs, turns), 0, &state, now);
        assert_eq!(owed(vec![], 1), [known.id()]);
        // Two that fill a turn's room for proofs, by what they pay per byte.
        let Room { proofs, unmoved, .. } = Room::of(&state, 0).turned(0, turns::TURN);
        let most = unmoved.map_or(proofs, |(_, unmoved)| unmoved);
        let paid = |fee| {
            let large = |n| Tx { proof: vec![0; most / 2 + 64], ..spend(&state, n, fee) };
            vec![large(4), large(5)]
        };
        let even = 2 * STEP * (most as u64) / known.encode().len() as u64;
        assert!(owed(paid(even), 1).is_empty(), "no room beside those that pay as much");
        assert_eq!(owed(paid(even / 3), 1), [known.id()], "it pays more than they do");
        assert_eq!(owed(paid(even), 2), [known.id()], "two turns have room for all three");
        // One larger than a turn's room is owed only once there are turns enough, though the block is empty.
        let large = Room::of(&state, 0).turned(0, turns::TURN).block + known.beside();
        pool.txs.get_mut(&known.id()).unwrap().size = large;
        let owed = |turns| pool.left_out(&block(vec![], turns), 0, &state, now);
        assert_eq!((owed(1), owed(2)), (vec![], vec![known.id()]));
        // Nor in the first turn of a step by the clock, where it could be alone: a block of others is as good.
        let (time, whole) = (chain::TARGET, Room::of(&state, 0));
        let turned = whole.turned(time - turns::TURN, time);
        let first = |txs| {
            let mut block = block(txs, 1);
            block.header.time = time;
            pool.left_out(&block, time - turns::TURN, &state, now)
        };
        assert!(turns::wide(time) && first(vec![]).is_empty() && first(paid(even / 3)).is_empty());
        let taken = |hidden: &[Digest]| pool.lone(whole, turned, hidden).map(Tx::id);
        assert_eq!((taken(&[]), taken(&[known.id()])), (Some(known.id()), None));
        // And one that is alone there leaves nothing out, whatever pays more.
        pool.txs.get_mut(&known.id()).unwrap().size = known.encode().len();
        let first = |txs| {
            let mut block = block(txs, 1);
            block.header.time = time;
            pool.left_out(&block, time - turns::TURN, &state, now)
        };
        let alone = Tx { proof: vec![0; proofs + 65], ..spend(&state, 6, STEP) };
        assert_eq!((first(vec![]), first(vec![alone])), (vec![known.id()], vec![]));
        assert_eq!(pool.lone(whole, turned, &[]).map(Tx::id), None, "what a turn takes waits for no such turn");
    }

    #[test]
    fn a_full_pool_drops_the_worst_paying_for_a_better_one() {
        let (mut pool, state) = (Mempool::default(), chain());
        // Each a tenth of a floor above the last, all within what a fee may be and not count as coins that leave.
        let at = |tenths: u64| STEP + tenths * STEP / 10;
        let held = ROOM / spend(&state, 0, STEP).encode().len();
        for n in 0..held {
            let n = u8::try_from(n).unwrap();
            add(&mut pool, &state, &spend(&state, n, at(2 + u64::from(n)))).unwrap();
        }
        assert_eq!(add(&mut pool, &state, &spend(&state, 50, at(2))), Err(Refused::Full), "no better than the worst");
        assert_eq!(add(&mut pool, &state, &spend(&state, 50, at(3))), Ok(()));
        let fees: Vec<u64> = pool.template(ALL).iter().map(|tx| (tx.fee - STEP) * 10 / STEP).collect();
        assert!(!fees.contains(&2) && fees.len() == held, "the worst made way: {fees:?}");
        let best = spend(&state, 0, at(90));
        assert_eq!(add(&mut pool, &state, &best), Ok(()), "what it spent is free again");
        // Relays lock all but the best: it makes way first, and the locked ones, the worst of them first, after it.
        let ids: Vec<Digest> = pool.txs.keys().filter(|id| **id != best.id()).copied().collect();
        assert!(ids.iter().all(|id| pool.locks(id)));
        assert_eq!(add(&mut pool, &state, &spend(&state, 51, at(2))), Err(Refused::Full));
        assert_eq!(add(&mut pool, &state, &spend(&state, 51, at(91))), Ok(()));
        assert!(!pool.txs.contains_key(&best.id()) && ids.iter().all(|id| pool.txs.contains_key(id)));
        assert!(pool.locks(&spend(&state, 51, at(91)).id()));
        assert_eq!(add(&mut pool, &state, &spend(&state, 52, at(90))), Ok(()), "locked ones keep no pool shut");
        assert_eq!(ids.iter().filter(|id| pool.txs.contains_key(*id)).count(), ids.len() - 1);
    }

    #[test]
    fn payments_that_leave_wait_in_a_share_of_their_own_and_go_by_what_they_pay_per_coin() {
        let (mut pool, state) = (Mempool::default(), chain());
        let room = Room::of(&state, money::reward(state.height()));
        // `value` leaves; 79 more outputs of the least one holds make it large.
        let out = |n: u8, fee: u64, value: u64| {
            let mut tx = spend(&state, n, fee);
            tx.t_outputs = (0..80).map(|_| tx::TOutput { value: tx::LEAST, t_addr: [n; keys::T_ADDR] }).collect();
            tx.t_outputs[0].value = value - 79 * tx::LEAST;
            tx
        };
        let never = out(1, 9 * STEP, money::most_room(state.height()) + 1);
        assert_eq!(add(&mut pool, &state, &never), Err(Refused::Window), "no window lets it out");
        // Payments that can not go in the next block, at a high rate, until they fill the share.
        let held = L_ROOM / out(1, STEP, room.leaving).encode().len();
        let large = |n: u8| out(n, 9_000_000 * STEP, room.leaving + 1);
        for n in 0..held {
            assert_eq!(add(&mut pool, &state, &large(u8::try_from(n).unwrap())), Ok(()));
        }
        assert_eq!(add(&mut pool, &state, &large(40)), Err(Refused::Full), "no better than those held");
        assert!(pool.template(room).is_empty(), "none fits");
        assert_eq!(add(&mut pool, &state, &spend(&state, 41, STEP)), Ok(()), "one that leaves nothing has the rest");
        // One that fits takes a place at a lower rate, and is in the template.
        let fits = out(42, STEP, room.leaving);
        assert_eq!(add(&mut pool, &state, &fits), Ok(()));
        let ids = |txs: Vec<&Tx>| txs.into_iter().map(Tx::id).collect::<Vec<_>>();
        assert!(pool.waiting() == held + 1 && pool.leaves(&fits.id()) == room.leaving);
        assert!(pool.template(room).len() == 2 && ids(pool.template(room)).contains(&fits.id()));
        // Per coin, not per byte: the same fee on half the coins goes first, and the other no longer fits beside it.
        let half = out(43, STEP, room.leaving / 2);
        assert_eq!(add(&mut pool, &state, &half), Ok(()));
        let next = ids(pool.template(room));
        assert!(next.len() == 2 && next.contains(&half.id()) && !next.contains(&fits.id()));
    }

    #[test]
    fn transparent_parts_fill_their_share_of_the_pool_and_no_more() {
        // A flood of transparent payments at the floor, each paying more a byte than a shielded one,
        // took the whole pool. Here spends of one public coin to 1,600 outputs, two of which pass the share.
        let (mut pool, mut state) = (Mempool::default(), chain());
        let keys = keys::transparent(&[5; 32], 0);
        let mut coins = spend(&state, 9, STEP);
        coins.t_outputs = (0..3).map(|_| tx::TOutput { value: 10_000_000, t_addr: keys::t_address(&keys) }).collect();
        let made = coins.id();
        apply(&mut state, vec![coins]);
        let open = |n: u32, fee: u64| {
            let mut tx = Tx { nullifiers: vec![], outputs: vec![], proof: vec![], fee, ..spend(&state, 0, fee) };
            tx.t_inputs = vec![tx::TInput {
                tx: made,
                index: n,
                key: (*keys.ml_dsa.verification_key.as_ref()).into(),
                other: keys::t_other(&keys),
                signature: [0; keys::T_SIGNATURE].into(),
                locked: None,
                fallback: None,
                multi: None,
                unsigned: None,
            }];
            tx.t_outputs = (0..1_600).map(|_| tx::TOutput { value: tx::LEAST, t_addr: [7; keys::T_ADDR] }).collect();
            tx.t_outputs[0].value = 10_000_000 - 1_599 * tx::LEAST - fee;
            tx.t_inputs[0].signature = keys::t_sign(&keys, &tx.id(), [1; 32]).into();
            tx
        };
        assert!(2 * open(0, STEP).transparent() > T_ROOM && open(0, STEP).transparent() <= T_ROOM);
        // 96,936 public bytes: thirteen steps of the floor.
        let floor = open(0, 0).floor();
        assert_eq!(floor, 13 * STEP);
        assert_eq!(add(&mut pool, &state, &open(0, floor + STEP)), Ok(()));
        assert_eq!(add(&mut pool, &state, &open(1, floor + STEP)), Err(Refused::Full), "no better than the one held");
        assert_eq!(add(&mut pool, &state, &open(2, floor + 2 * STEP)), Ok(()), "a better one takes its place");
        assert_eq!(pool.template(ALL).len(), 1);
        assert_eq!(add(&mut pool, &state, &spend(&state, 4, STEP)), Ok(()), "a shielded one at the floor still fits");
        assert_eq!(pool.template(ALL).len(), 2);
    }

    #[test]
    fn contracts_called_fill_one_block_and_no_more() {
        // Each new tip runs the code of every call waiting again: two of these pass the room for calls, though the
        // pool and its transparent share hold both. A shielded spend calls no contract, so one that has made room is
        // refused after, and the one held stays.
        let (mut pool, state) = (Mempool::default(), chain());
        let calling = |n: u8, fee: u64| {
            let mut tx = spend(&state, n, fee);
            tx.calls = vec![tx::Called { code: vec![n; C_ROOM * 2 / 3 - tx::CALLED], args: vec![] }];
            tx
        };
        assert!(2 * calling(1, 0).transparent() < T_ROOM);
        let fee = calling(1, 0).floor() + STEP;
        let held = calling(1, fee);
        pool.put(Held {
            size: held.encode().len(),
            tx: held,
            nonce: 0,
            t_in: 0,
            leaves: 0,
            locked: false,
            open: None,
            stands: true,
        });
        let tried = |pool: &mut Mempool, tx: Tx| {
            let nonce = stamp(&tx);
            pool.add(tx, nonce, &state, |_| true)
        };
        assert_eq!(tried(&mut pool, calling(2, fee)), Err(Refused::Full), "no better than the one held");
        assert!(matches!(tried(&mut pool, calling(3, fee + STEP)), Err(Refused::Invalid(_))), "room made");
        assert_eq!((pool.waiting(), pool.called), (1, C_ROOM * 2 / 3));
        assert_eq!(tried(&mut pool, spend(&state, 4, STEP)), Ok(()), "a payment that calls nothing still fits");
    }

    #[test]
    fn a_block_takes_no_more_of_a_token_out_of_the_pool_than_is_there() {
        let (mut pool, mut state) = (Mempool::default(), chain());
        if !(tx::ASSETS_FROM..).contains(&state.height()) {
            return; // not on a network where nothing is carried yet
        }
        let keys = keys::transparent(&[5; 32], 0);
        let issuer = keys::t_address(&keys);
        let points = |n| tx::Asset::Token(tx::Token { issuer, name: [1; 16], marks: 0, places: 0 }, n);
        let mut coins = spend(&state, 9, STEP);
        coins.t_outputs = vec![tx::TOutput { value: 100_000, t_addr: issuer }];
        // Made in the open, then five into the pool, each from the last one's first output.
        let from = |state: &State, made: Digest, notes: Tx, fee: u64| {
            let mut tx = Tx { not_before: state.height(), fee, ..notes };
            tx.t_inputs = vec![tx::TInput {
                tx: made,
                index: 0,
                key: (*keys.ml_dsa.verification_key.as_ref()).into(),
                other: keys::t_other(&keys),
                signature: [0; keys::T_SIGNATURE].into(),
                locked: None,
                fallback: None,
                multi: None,
                unsigned: None,
            }];
            tx.carried = vec![(0, points(5))];
            tx
        };
        let signed = |mut tx: Tx| {
            tx.t_inputs[0].signature = keys::t_sign(&keys, &tx.id(), [1; 32]).into();
            tx
        };
        let coins = {
            let id = coins.id();
            apply(&mut state, vec![coins]);
            id
        };
        let open = Tx { nullifiers: vec![], outputs: vec![], proof: vec![], ..spend(&state, 0, 0) };
        let mut made = from(&state, coins, open, 9 * STEP);
        made.t_outputs = vec![tx::TOutput { value: 100_000 - 9 * STEP, t_addr: issuer }];
        let made = signed(made);
        let id = made.id();
        apply(&mut state, vec![made]);
        let into = |asset: tx::Asset, fee: u64| {
            signed(Tx { carried: vec![(0, asset)], ..from(&state, id, spend(&state, 20, fee), fee) })
        };
        // What goes in is what the coins spent carry, no more, no less and nothing else; the least fee is its deposit.
        let another = tx::Asset::Token(tx::Token { issuer, name: [2; 16], marks: 0, places: 0 }, 5);
        for wrong in [points(4), points(6), another] {
            let refused = add(&mut Mempool::default(), &state, &into(wrong, tx::asset::DEPOSIT));
            assert_eq!(refused, Err(Refused::Invalid(Reject::Asset)));
        }
        let cheap = into(points(5), tx::asset::DEPOSIT - 1);
        assert_eq!(add(&mut Mempool::default(), &state, &cheap), Err(Refused::Fee));
        let enters = into(points(5), tx::asset::DEPOSIT);
        assert_eq!(add(&mut Mempool::default(), &state, &enters), Ok(()));
        apply(&mut state, vec![enters]);
        assert_eq!(state.inside(0, &points(1).id()), 5);

        let leaves = |n: u8, fee: u64| {
            let mut tx = spend(&state, n, fee);
            tx.t_outputs = vec![tx::TOutput { value: tx::asset::DEPOSIT, t_addr: [n; keys::T_ADDR] }];
            tx.carried = vec![(0, points(3))];
            tx
        };
        let (best, next) = (leaves(30, 6 * STEP), leaves(31, 5 * STEP));
        for tx in [&next, &best, &spend(&state, 32, 2 * STEP)] {
            assert_eq!(add(&mut pool, &state, tx), Ok(()));
        }
        let room = Room::of(&state, money::reward(state.height()));
        let ids = |room| pool.template(room).into_iter().map(Tx::id).collect::<Vec<_>>();
        assert!(ids(room).len() == 2 && ids(room)[0] == best.id(), "the one that pays more, and what takes out none");
        apply(&mut state.clone(), pool.template(room).into_iter().map(copy).collect());
        // A merge with the other one leaves no room for it, and is not given again.
        let first = [copy(&next)];
        assert_eq!(ids(Room { first: &first, ..room }), [spend(&state, 32, 2 * STEP).id()]);
    }

    #[test]
    fn calls_to_full_contracts_wait_until_their_last_block_and_fill_a_block_s_steps_and_no_more() {
        let (mut pool, mut state) = (Mempool::default(), chain());
        if !(tx::FULL_FROM..).contains(&state.height()) {
            return; // not on a network where they have yet to begin
        }
        let keys = keys::transparent(&[5; 32], 0);
        let mut coins = spend(&state, 9, STEP);
        coins.t_outputs = (0..13).map(|_| tx::TOutput { value: 1_000_000, t_addr: keys::t_address(&keys) }).collect();
        let made = coins.id();
        apply(&mut state, vec![coins]);
        // Each puts a contract on the chain; no program is run while it waits.
        let calls = |n: u32, most: u64, until: u64| {
            let mut tx = Tx { nullifiers: vec![], outputs: vec![], proof: vec![], ..spend(&state, 0, 0) };
            tx.t_inputs = vec![tx::TInput {
                tx: made,
                index: n,
                key: (*keys.ml_dsa.verification_key.as_ref()).into(),
                other: keys::t_other(&keys),
                signature: [0; keys::T_SIGNATURE].into(),
                locked: None,
                fallback: None,
                multi: None,
                unsigned: None,
            }];
            let (words, gives, names) = (vec![], vec![], tx::full::Names::new());
            let (to, back) = (tx::To::New(b"a program".to_vec()), [7; keys::T_ADDR]);
            tx.full =
                Some(tx::Full { to, words, coins: 0, lays: 0, gives, back, least: (0, vec![]), until, most, names });
            tx.fee = tx.floor();
            tx.t_outputs = vec![tx::TOutput { value: 1_000_000 - tx.fee, t_addr: back }];
            tx.fee = tx.floor();
            tx.t_outputs[0].value = 1_000_000 - tx.fee;
            tx.t_inputs[0].signature = keys::t_sign(&keys, &tx.id(), [1; 32]).into();
            tx
        };
        let now = state.height();
        let light = calls(0, 1_000_000, now);
        let left = tx::full::RELAYED - 1_000_000;
        let later = [(0, 1_000_000), (11, left + 1), (12, left)].map(|(n, most)| calls(n, most, now + 5));
        assert_eq!(light.fee, 3 * STEP, "one step of the fee for each 400,000 of the call");
        let mut cheap = copy(&light);
        cheap.fee = 2 * STEP;
        assert_eq!(add(&mut pool, &state, &cheap), Err(Refused::Fee));
        for tx in (1..11).map(|n| calls(n, tx::full::STEPS, now + 5)).chain([copy(&light)]) {
            assert_eq!(add(&mut pool, &state, &tx), Ok(()));
            pool.opens(&tx.id(), Instant::now());
        }
        assert!(pool.public().is_empty(), "no relay signs for what has a last block");
        let ids = |room| pool.template(room).into_iter().map(Tx::id).collect::<Vec<_>>();
        let room = Room::of(&state, money::reward(now));
        assert_eq!((ids(room).len(), ids(room)[0]), (10, light.id()), "it pays more for each step, and one waits");
        assert_eq!(ids(Room { block: 500_000, ..room }), [light.id()], "what a call may come to has room too");
        apply(&mut state, vec![]);
        pool.settle(&state);
        assert_eq!((pool.waiting(), pool.held(&light.id()).is_none()), (10, true));
        let one = pool.template(ALL)[0].id();
        pool.drops(&one);
        assert_eq!(pool.waiting(), 9);
        // A relay's block has the steps of one call, however late it is. The first of these leaves so many of them.
        let turned = Room::of(&state, 0).turned(0, 2 * chain::TARGET);
        let mut takes = |tx: Option<&Tx>| {
            assert!(tx.is_none_or(|tx| add(&mut pool, &state, tx) == Ok(())));
            pool.template(turned).len()
        };
        assert_eq!((takes(None), later.each_ref().map(|tx| takes(Some(tx)))), (1, [1, 1, 2]));
    }

    #[test]
    fn relays_are_given_no_payment_whose_contract_read_the_tip() {
        use contract::{KIND, op};
        let (mut pool, mut state) = (Mempool::default(), chain());
        if !(tx::ASSETS_FROM..).contains(&state.height()) {
            return; // not on a network where nothing is carried yet
        }
        let keys = keys::transparent(&[5; 32], 0);
        let mut coins = spend(&state, 9, STEP);
        coins.t_outputs = (0..2).map(|_| tx::TOutput { value: 100_000, t_addr: keys::t_address(&keys) }).collect();
        let made = coins.id();
        apply(&mut state, vec![coins]);
        // Each makes a token by the leave of the code it brings.
        let calls = |n: u32, code: &[u8]| {
            let token = tx::Token { issuer: keys::t_contract(code), name: [b'a'; 16], marks: 0, places: 0 };
            let mut tx = Tx { nullifiers: vec![], outputs: vec![], proof: vec![], ..spend(&state, 0, 20 * STEP) };
            tx.t_inputs = vec![tx::TInput {
                tx: made,
                index: n,
                key: (*keys.ml_dsa.verification_key.as_ref()).into(),
                other: keys::t_other(&keys),
                signature: [0; keys::T_SIGNATURE].into(),
                locked: None,
                fallback: None,
                multi: None,
                unsigned: None,
            }];
            tx.t_outputs = vec![tx::TOutput { value: 100_000 - 20 * STEP, t_addr: [7; keys::T_ADDR] }];
            tx.carried = vec![(0, tx::Asset::Token(token, 1))];
            tx.calls = vec![tx::Called { code: code.to_vec(), args: vec![] }];
            tx.t_inputs[0].signature = keys::t_sign(&keys, &tx.id(), [1; 32]).into();
            tx
        };
        let (stands, ends) = (calls(0, &[KIND]), calls(1, &[KIND, op::HEIGHT, op::DROP]));
        for tx in [&stands, &ends] {
            assert_eq!(add(&mut pool, &state, tx), Ok(()));
            pool.opens(&tx.id(), Instant::now());
        }
        let ids: Vec<Digest> = pool.public().into_iter().map(|(id, _)| id).collect();
        assert_eq!((pool.template(ALL).len(), ids), (2, vec![stands.id()]));
    }
}

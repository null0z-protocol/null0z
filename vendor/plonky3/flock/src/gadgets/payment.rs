//! A payment of `N` plain notes in and `N` out: the coin's spec, "Transaction and spend circuit", without the
//! signature (step 4).
//!
//! For each note spent, from the keys, `nk`, the note's opening and its place in the tree:
//!
//! ```text
//!     nk_cm = hash(nk_cm, nk)
//!     owner = hash(owner, ML-DSA key, SLH-DSA key, nk_cm, index, enroll_cm, move_cm)
//!     inner = hash(inner, owner, r, no lock)
//!     cm    = hash(cm, value, amount, asset, rho, inner)
//!     leaf  = pair(leaf, cm, cm2)
//!     root  = the tree's, from the leaf up 40 levels of pair(node, left, right)
//!     nf    = pair(nf, nk, rho)
//! ```
//!
//! An input opens its `cm` alone: its `cm2` is the prover's to name, as the leaf holds it. A move carries its note's
//! second owner tag over, so it opens `cm2` too, and works out the new note's.
//!
//! A note that holds nothing need not be in the tree, and its nullifier is `pair(dummy, nk, rho)` ([`Dummy`]). One
//! wallet spends every input: its keys and `nk` are the first input's.
//!
//! Who may spend a locked note, and that its nullifier is under `r`, is [`Lock`]'s part; the note's owner tag
//! is then not the spender's and is the prover's to give. That part is told what the first output is, for a sale:
//! `sold_for = hash(sale, value, amount, asset, inner, inner2)`.
//!
//! For output `j`: `rho = hash(rho, first nullifier, j)` and `cm` as above; its `inner` is the prover's to
//! give, as in the coin's own statement (`crates/spend`), so an output may hold any owner and any lock. Beside
//! it stands `cm2`, the same value, amount, asset and `rho` under BLAKE2b with an `inner2` the prover gives
//! ([`Shadow`]). Every input that holds anything has the anchor as its root, the values balance as integers, and so
//! do the amounts, all of one asset ([`Balance`]).
//!
//! Each hash is a [`sponge`] or a level of a [`merkle`] path, joined by links; one payment is one instance. The
//! root, the nullifiers, the outputs' commitments, the transparent totals and the fee are left free: they are
//! the statement, the caller's to make public. The random gates of a hidden proof are part of it ([`Blind`]).

use alloc::vec;
use alloc::vec::Vec;

use super::Gadget;
use super::balance::Balance;
use super::blind::{self, Blind};
use super::called::{Caller, SEALED};
use super::dummy::Dummy;
use super::keccak_rounds::{KeccakRounds, ROUNDS};
use super::lock::{self, Lock};
use super::merkle::{self, DIGEST, MerkleNode, MerklePath};
use super::rule::{self, Beside, Call, Given, Rule};
use super::shadow::{Inner, Shadow};
use super::signature::{self, Signature};
use super::sponge::{self, Place};
use super::{choose, some};
use crate::Witness;
use crate::circuit::{Circuit, Part, Port};
use crate::wiring::Link;
use zeroize::Zeroize;

/// Levels of the note tree.
pub const DEPTH: usize = 40;

/// Levels of a note's path: the tree's, and under them the leaf, the pair of `cm` and `cm2`.
const LEVELS: usize = DEPTH + 1;

/// Instances of [`KeccakRounds`] in one permutation.
const PIECES: usize = 24 / ROUNDS;

/// The parts of each hash, in bytes: `nk_cm`, the owner tag, `inner`, `cm` and an output's `rho`. Those of `cm` are
/// the value, the amount, the asset, `rho` and `inner`.
const HASHES: [&[usize]; 5] = [
    &[64],
    &[2592, 64, 64, 4, 64, 64],
    &[64, 64, 105],
    &[8, 8, 64, 64, 64],
    &[64, 4],
];

/// The parts of the two hashes a move adds: the new note's `r`, from `nk` and the old note's nullifier, and
/// its `inner`.
const MOVED: [&[usize]; 2] = [&[64, 64], HASHES[2]];

/// The permutations of an input's path and nullifier, before those of its hashes; and the items of an input.
const BEFORE: [usize; 2] = [LEVELS, 1];

/// The bits a kind is widened to in a hidden proof: `hidden::kind_log_bits` at a first fold of 5.
pub const HIDDEN: usize = 14;

/// The items of an input: its path, its nullifier and four hashes. An output has two hashes.
const ITEMS: usize = 6;

/// The states the hashes start from: the coin's `pair_start` with a pair's padding added, and `hash_start`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Starts {
    /// Of a tree node.
    pub node: [u64; 25],
    /// Of a leaf, the pair of a note's commitments.
    pub leaf: [u64; 25],
    /// Of a nullifier.
    pub nf: [u64; 25],
    /// Of the nullifier of a note that holds nothing.
    pub dummy: [u64; 25],
    /// Of `nk_cm`, the owner tag, `inner`, `cm` and `rho`.
    pub hashes: [[u64; 25]; 5],
    /// Of `sold_for`, whose parts are as long as `cm`'s.
    pub sale: [u64; 25],
    /// Of the `r` of a note moved to a new pool.
    pub moved: [u64; 25],
    /// Of a second commitment: BLAKE2b's state after the name's block.
    pub shadow: [u64; DIGEST],
    /// Of its `inner2`, which a move works out, and a contract's rule.
    pub inner2: [u64; DIGEST],
    /// Of a contract's rule.
    pub rule: rule::Starts,
}

/// What the owner of a note knows of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Input {
    /// The ML-DSA public key.
    pub ml_dsa: Vec<u8>,
    /// The SLH-DSA public key.
    pub slh_dsa: Vec<u8>,
    /// The address's index.
    pub index: u32,
    /// What the owner tag holds of the wallet's enroll secret, which no spend uses.
    pub enroll_cm: [u8; 64],
    /// What the owner tag holds of the wallet's move key, which no spend uses yet.
    pub move_cm: [u8; 64],
    /// The nullifier key.
    pub nk: [u8; 64],
    /// The note's randomness.
    pub r: [u8; 64],
    /// The note's value.
    pub value: u64,
    /// How much it holds of a thing beside its coins.
    pub amount: u64,
    /// What that thing is.
    pub asset: [u8; 64],
    /// The note's `rho`.
    pub rho: [u8; 64],
    /// The owner tag the note was paid to, if not the spender's own: a locked note spent by its refund owner.
    pub owner: Option<[u8; 64]>,
    /// The note's lock, zero for none.
    pub lock: [u8; lock::BYTES],
    /// The note's second commitment, beside `cm` in the leaf.
    pub cm2: [u64; DIGEST],
    /// The second owner tag the note was paid to, which a move alone reads.
    pub owner2: [u8; 64],
    /// The leaf's index in the tree.
    pub position: u64,
    /// A sibling per level, from the leaf up.
    pub siblings: Vec<[u64; DIGEST]>,
}

impl Zeroize for Input {
    fn zeroize(&mut self) {
        (
            self.ml_dsa.zeroize(),
            self.slh_dsa.zeroize(),
            self.index.zeroize(),
        );
        (
            self.enroll_cm.zeroize(),
            self.move_cm.zeroize(),
            self.nk.zeroize(),
            self.r.zeroize(),
        );
        (self.amount.zeroize(), self.asset.zeroize());
        (
            self.value.zeroize(),
            self.rho.zeroize(),
            self.owner.zeroize(),
            self.lock.zeroize(),
        );
        (self.cm2.zeroize(), self.owner2.zeroize());
        (self.position.zeroize(), self.siblings.zeroize());
    }
}

/// A note made: what it holds, and the hash of its owner tag, randomness and lock.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Output {
    /// `inner = hash(inner, owner tag, r, lock)`.
    pub inner: [u8; 64],
    /// The same under the second hash, of the second owner tag.
    pub inner2: [u8; 64],
    /// The note's value.
    pub value: u64,
    /// How much it holds of a thing beside its coins.
    pub amount: u64,
    /// What that thing is.
    pub asset: [u8; 64],
}

impl Zeroize for Output {
    fn zeroize(&mut self) {
        (
            self.inner.zeroize(),
            self.inner2.zeroize(),
            self.value.zeroize(),
        );
        (self.amount.zeroize(), self.asset.zeroize());
    }
}

/// A payment of `N` notes in and `N` out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Payment<const N: usize> {
    /// The notes spent.
    pub inputs: [Input; N],
    /// The tree's root every input that holds anything is under.
    pub anchor: [u64; DIGEST],
    /// The notes made.
    pub outputs: [Output; N],
    /// The transparent coins in.
    pub t_in: u64,
    /// The transparent coins out.
    pub t_out: u64,
    /// The fee.
    pub fee: u64,
    /// How much of a thing enters from the open, and how much leaves to it.
    pub crosses: [u64; 2],
    /// What that thing is, zeros for none.
    pub crossing: [u8; 64],
    /// SHA-256 and Keccak-256 of the transaction's `reveal`, which its verifier works out.
    pub reveal: [[u64; 4]; 2],
    /// The transaction's `not_before`.
    pub not_before: u64,
    /// The contract it calls, if any: a payment of more than two notes can.
    pub call: Option<Call>,
    /// The seals of the notes the contract goes on in, words of no meaning where none does.
    pub seals: [[u64; SEALED]; rule::PLACES],
}

/// The notes and the call; the rest is the statement, which is public.
impl<const N: usize> Zeroize for Payment<N> {
    fn zeroize(&mut self) {
        self.inputs.zeroize();
        self.outputs.zeroize();
        self.call.zeroize();
    }
}

/// The words of a payment that are its statement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Statement {
    /// The anchor: the tree's root, as the first input is given it; the links give every input the same.
    pub root: core::ops::Range<usize>,
    /// Each input's nullifier.
    pub nullifiers: Vec<core::ops::Range<usize>>,
    /// Each output's commitment.
    pub commitments: Vec<core::ops::Range<usize>>,
    /// Each output's second commitment.
    pub shadows: Vec<core::ops::Range<usize>>,
    /// The transparent coins in, the transparent coins out, the fee, then how much of a thing enters from the open
    /// and how much leaves to it.
    pub amounts: [usize; 5],
    /// What that thing is.
    pub crossing: core::ops::Range<usize>,
    /// The two hashes of `reveal`, four words each, then `not_before`.
    pub locks: core::ops::Range<usize>,
    /// The transaction's id, which the spender signed, in a payment that checks the signature.
    pub id: Option<core::ops::Range<usize>>,
    /// What a move shows of its note: its value, its amount and its asset.
    pub moved: Vec<usize>,
    /// The seals of the notes a contract goes on in, in a payment that can call one.
    pub seals: Vec<core::ops::Range<usize>>,
}

/// Whether a payment of `N` notes can call a contract.
const fn calls<const N: usize>() -> bool {
    N >= rule::SEEN
}

/// Whether a note for sale may be bought in the circuit of `N` notes. The move of one note makes that note again, so
/// nobody pays in it, and its table has no room for the hash.
const fn sells<const N: usize>() -> bool {
    N > 1
}

/// Where the permutations stand. The pieces are a kind for each power of two in their number, so that none is
/// left over; each item (an input's path, its nullifier, a hash) is whole in one of them, the largest placed
/// first ([`placed`]). Input `n`'s items are from `ITEMS * n`, then output `n`'s `rho` and `cm` from
/// `ITEMS * N + 2 * n`, then `sold_for`.
fn layout<const N: usize>() -> (Vec<usize>, Vec<(usize, usize)>) {
    let hash = |hash: usize| sponge::blocks(HASHES[hash]);
    let input = BEFORE.into_iter().chain((0..4).map(hash));
    let output = [4, 3].into_iter().map(hash);
    let sizes: Vec<usize> = (0..N)
        .flat_map(|_| input.clone())
        .chain((0..N).flat_map(|_| output.clone()))
        .chain(sells::<N>().then(|| hash(3)))
        .collect();
    placed(&sizes)
}

/// Places items of `sizes` permutations: the permutations of each kind of pieces, and each item's kind and first
/// permutation in it.
pub(super) fn placed(sizes: &[usize]) -> (Vec<usize>, Vec<(usize, usize)>) {
    let all: usize = sizes.iter().sum();
    let bins: Vec<usize> = (0..usize::BITS)
        .rev()
        .map(|bit| all & (1 << bit))
        .filter(|&bin| bin > 0)
        .collect();
    let (mut used, mut at) = (vec![0; bins.len()], vec![(0, 0); sizes.len()]);
    let mut order: Vec<usize> = (0..sizes.len()).collect();
    order.sort_by_key(|&item| core::cmp::Reverse(sizes[item]));
    for item in order {
        let bin = (0..bins.len())
            .find(|&bin| used[bin] + sizes[item] <= bins[bin])
            .expect("the items fill the pieces");
        at[item] = (bin, used[bin]);
        used[bin] += sizes[item];
    }
    (bins, at)
}

/// The kinds of a payment, the largest in a hidden proof first: the circuit of each with its copies, and
/// where each came to stand: the pieces' kinds, then the nodes, each hash's packing, the balance and the random
/// gates.
fn kinds<const N: usize>(signed: bool, moved: bool) -> (Vec<(Circuit, usize)>, Vec<usize>) {
    assert!(N.is_power_of_two(), "a power of two of notes");
    let log = |copies: usize| copies.next_power_of_two().ilog2() as usize;
    let mut kinds: Vec<(Circuit, usize)> = layout::<N>()
        .0
        .into_iter()
        .map(|bin| (KeccakRounds::circuit(), log(PIECES * bin)))
        .collect();
    kinds.push((MerkleNode::circuit(), log(N * (LEVELS + 1))));
    // An input has every hash but `rho`, an output `cm` and `rho`; what the first is sold for is packed as a `cm` is.
    kinds.extend((0..5).map(|hash| {
        (
            sponge::pack(HASHES[hash]),
            log([N, 2 * N + usize::from(sells::<N>())][usize::from(hash == 3)]),
        )
    }));
    kinds.push((Balance::<N>::circuit(), 0));
    kinds.push((Blind::circuit(), blind::LOG_COPIES));
    kinds.push((Dummy::circuit(), log(N)));
    kinds.push((Lock::circuit(), log(N)));
    // A move opens the old note's second commitment too.
    kinds.push((Shadow::circuit(), log(N) + usize::from(moved)));
    if calls::<N>() {
        kinds.extend(rule::kinds());
    }
    if signed {
        kinds.extend(signature::kinds());
    }
    if moved {
        let blocks: usize = MOVED.iter().map(|parts| sponge::blocks(parts)).sum();
        kinds.push((KeccakRounds::circuit(), log(PIECES * blocks)));
        kinds.extend(MOVED.iter().map(|parts| (sponge::pack(parts), 0)));
        kinds.push((Inner::circuit(), 1)); // the old note's `inner2` and the new one's
    }
    let mut order: Vec<usize> = (0..kinds.len()).collect();
    // By size in a hidden proof, then by size: a small kind of many copies grows more there than a large one.
    order.sort_by_key(|&kind| {
        let (k_log, copies) = (kinds[kind].0.k_log(), kinds[kind].1);
        core::cmp::Reverse(((k_log + 1).max(HIDDEN) + copies, k_log + copies))
    });
    let mut at = vec![0; kinds.len()];
    for (place, &kind) in order.iter().enumerate() {
        at[kind] = place;
    }
    (order.iter().map(|&kind| kinds[kind].clone()).collect(), at)
}

/// The circuit of one payment.
///
/// # Panics
///
/// `N` is not a power of two.
#[must_use]
pub fn circuit<const N: usize>() -> Circuit {
    Circuit::spaced(kinds::<N>(false, false).0)
}

/// The circuit of one payment with the check of its spender's signature over the transaction's id: what a
/// spend proves. [`circuit`] is a payment's statement without it.
///
/// # Panics
///
/// `N` is not a power of two.
#[must_use]
pub fn signed<const N: usize>() -> Circuit {
    Circuit::spaced(kinds::<N>(true, false).0)
}

/// The circuit of a move: one note spent and one made in a new pool with no signature (spec: "The pool
/// schedule"). It is a payment of one note whose output the circuit makes and the prover does not choose: the
/// same owner tag, value and lock, and `r = hash(moved, nk, nullifier)`, so that nothing has to reach the
/// owner and whoever holds `nk` can make it.
#[must_use]
pub fn moved() -> Circuit {
    Circuit::composite(kinds::<1>(false, true).0)
}

/// The parts of a payment, and the place of each of its hashes.
struct Places<'a, const N: usize> {
    /// The pieces' kinds.
    pieces: Vec<&'a Part>,
    /// The nodes, the five packings, the balance, the random gates and the parts of [`Dummy`] and of [`Lock`].
    rest: Vec<&'a Part>,
    /// Each item's kind of pieces and its first permutation there.
    items: Vec<(usize, usize)>,
    /// The part of each kind, in the order [`kinds`] makes them.
    at: Vec<usize>,
    /// The parts of a contract's rule, in a payment that can call one.
    rule: Option<Rule<'a>>,
    /// The check of the signature, in a payment that has it.
    check: Option<Signature>,
    /// A move's own parts: the pieces of its two hashes, their packings, and [`Inner`].
    moved: Option<[&'a Part; 4]>,
}

impl<'a, const N: usize> Places<'a, N> {
    /// The parts of `payment`.
    fn of(payment: &'a Circuit) -> Self {
        let (bins, items) = layout::<N>();
        // A payment's own kinds are its pieces' and eleven more, then a rule's; one with more has the check's.
        let beside = bins.len() + 11;
        let own = beside + if calls::<N>() { rule::kinds().len() } else { 0 };
        // A move has four more.
        let moved = payment.parts().len() == own + MOVED.len() + 2;
        let at = kinds::<N>(payment.parts().len() > own && !moved, moved).1;
        let mut parts: Vec<&Part> = at[..beside]
            .iter()
            .map(|&place| &payment.parts()[place])
            .collect();
        let rest = parts.split_off(bins.len());
        let check =
            (at.len() > own && !moved).then(|| Signature::within(payment, at[own..].to_vec()));
        let moved = moved.then(|| core::array::from_fn(|part| &payment.parts()[at[own + part]]));
        let rule = (own > beside).then(|| Rule::within(payment, &at[beside..own]));
        Self {
            pieces: parts,
            rest,
            items,
            at,
            rule,
            check,
            moved,
        }
    }

    /// The nodes.
    fn nodes(&self) -> &'a Part {
        self.rest[0]
    }

    /// The pieces `item` is in, and its first piece there.
    fn item(&self, item: usize) -> (&'a Part, usize) {
        let (bin, first) = self.items[item];
        (self.pieces[bin], PIECES * first)
    }

    /// The place of hash `hash` of item `item`, packed in copy `copy`.
    fn place(&self, item: usize, hash: usize, copy: usize) -> Place<'a> {
        let (pieces, first) = self.item(item);
        Place {
            pieces,
            first,
            packed: self.rest[1 + hash],
            copy,
        }
    }

    /// The place of hash `hash` of input `note`.
    fn input(&self, note: usize, hash: usize) -> Place<'a> {
        self.place(ITEMS * note + BEFORE.len() + hash, hash, note)
    }

    /// The place of output `note`'s `rho` (0) or `cm` (1).
    fn output(&self, note: usize, which: usize) -> Place<'a> {
        let copy = [note, N + note][which];
        self.place(ITEMS * N + 2 * note + which, [4, 3][which], copy)
    }

    /// The place of `sold_for`.
    fn sale(&self) -> Place<'a> {
        self.place((ITEMS + 2) * N, 3, 2 * N)
    }

    /// The words of input `note`'s root (0) or nullifier (1): the digest its last permutation ends in.
    fn digest(&self, note: usize, which: usize) -> core::ops::Range<usize> {
        let (pieces, first) = self.item(ITEMS * note + which);
        let out = pieces.kind().port(Port::Output(0)).expect("pieces").start;
        let first = pieces.word(first + PIECES * BEFORE[which] - 1, out);
        first..first + DIGEST
    }

    /// Word `word` of port `port` of input `note`'s part of [`Dummy`].
    fn dummy(&self, note: usize, port: Port, word: usize) -> usize {
        let part = self.rest[8];
        part.word(note, part.kind().port(port).expect("a part").start + word)
    }

    /// Word `word` of port `port` of input `note`'s part of [`Lock`].
    fn lock(&self, note: usize, port: Port, word: usize) -> usize {
        let part = self.rest[9];
        part.word(note, part.kind().port(port).expect("a part").start + word)
    }

    /// Word `word` of port `port` of output `note`'s part of [`Shadow`].
    fn shadow(&self, note: usize, port: Port, word: usize) -> usize {
        let part = self.rest[10];
        part.word(note, part.kind().port(port).expect("a part").start + word)
    }

    /// The places of a move's two hashes: the new `r`, then the new `inner`.
    fn moved(&self) -> Option<[Place<'a>; 2]> {
        let [pieces, fresh, inner, _] = self.moved?;
        let place = |first: usize, packed| Place {
            pieces,
            first: PIECES * first,
            packed,
            copy: 0,
        };
        Some([place(0, fresh), place(sponge::blocks(MOVED[0]), inner)])
    }

    /// The words of input `note`'s leaf, the pair of its commitments: the digest of its path's first permutation.
    fn leaf(&self, note: usize) -> core::ops::Range<usize> {
        let (pieces, first) = self.item(ITEMS * note);
        let out = pieces.kind().port(Port::Output(0)).expect("pieces").start;
        let first = pieces.word(first + PIECES - 1, out);
        first..first + DIGEST
    }

    /// The words of port `port` of a move's [`Inner`] of the old note (0) or the new (1).
    fn inner2(&self, which: usize, port: Port) -> Option<core::ops::Range<usize>> {
        let part = self.moved?[3];
        let words = part.kind().port(port).expect("a part");
        Some(part.word(which, words.start)..part.word(which, words.end))
    }

    /// The word of the balance's input `port`.
    fn amount(&self, port: usize) -> usize {
        self.rest[6].word(0, port)
    }

    /// The words of the asset the balance gives input `at`, output `at - N`, what crosses at
    /// `2 * N`, or for a contract's rule the payment at all at `2 * N + 1`.
    fn asset(&self, at: usize) -> core::ops::Range<usize> {
        let port = self.rest[6]
            .kind()
            .port(Port::Output(2 + at))
            .expect("a balance");
        let first = self.rest[6].word(0, port.start);
        first..first + DIGEST
    }

    /// The words a contract's rule is tied to.
    fn beside(&self) -> Beside {
        let held = |note| [0, 1].map(|at| self.lock(note, Port::Input(8), at));
        Beside {
            taken: core::array::from_fn(|note| {
                let lock = |port| self.lock(note, Port::Input(port), 0);
                (lock(0), lock(2), held(note))
            }),
            caller: {
                let lock = |port| self.lock(rule::PLACES, Port::Input(port), 0);
                (lock(1), lock(2), held(rule::PLACES), lock(0))
            },
            made: core::array::from_fn(|note| {
                let cm = self.output(note, 1);
                (cm.part(0).start, cm.part(1).start, cm.part(4).start)
            }),
            on: core::array::from_fn(|note| {
                let cm = self.output(note, 1);
                let inner2 = self.shadow(note, Port::Input(5), 0);
                [cm.digest(HASHES[3]).start, inner2, cm.part(2).start]
            }),
            asset: self.asset(2 * N + 1).start,
            not_before: self.lock(0, Port::Input(5), 0),
        }
    }

    /// The links of copy `copy` of [`Shadow`] to the note `cm` is of: the same value, amount, asset and `rho`, from its
    /// own name.
    fn seconds(
        &self,
        slot: usize,
        copy: usize,
        cm: &Place<'_>,
        start: &[u64; DIGEST],
    ) -> Vec<Link> {
        let shadow = |port, word| (slot, self.shadow(copy, Port::Input(port), word));
        let named = (0..DIGEST).map(|word| Link::fixed(shadow(0, word), start[word]));
        let same = (0..4).flat_map(|part| {
            let words = cm.part(part).enumerate();
            words.map(move |(at, word)| Link::equal((slot, word), shadow(1 + part, at)))
        });
        named.chain(same).collect()
    }

    /// The links of what a note's `cm` holds to the balance: the value to input `value`, the amount to input
    /// `amount`, and the asset to the one the balance gives at `at`.
    fn holds(
        &self,
        slot: usize,
        cm: &Place<'_>,
        [value, amount, at]: [usize; 3],
    ) -> impl Iterator<Item = Link> {
        let one = |part, port| Link::equal((slot, cm.part(part).start), (slot, self.amount(port)));
        [one(0, value), one(1, amount)].into_iter().chain(equal(
            slot,
            self.asset(at).start,
            cm.part(2).start,
            DIGEST,
        ))
    }
}

/// The links of words `to` each to the word of `from` at its place.
fn equal(slot: usize, from: usize, to: usize, words: usize) -> impl Iterator<Item = Link> {
    (0..words).map(move |word| Link::equal((slot, from + word), (slot, to + word)))
}

/// The links inside one payment, an instance of [`circuit`] at `slot` of a block.
///
/// # Panics
///
/// The circuit is not a payment's of `N` notes.
#[must_use]
pub fn links<const N: usize>(payment: &Circuit, slot: usize, starts: &Starts) -> Vec<Link> {
    let places = Places::<N>::of(payment);
    let (nodes, balance) = (places.nodes(), places.rest[6]);
    let node = |port| nodes.kind().port(Port::Input(port)).expect("a node").start;
    let hash = |place: &Place<'_>, hash: usize| {
        sponge::links_at(place, HASHES[hash], slot, &starts.hashes[hash])
    };
    let first_key = places.input(0, 1).part(0);
    let mut links = Vec::new();
    for note in 0..N {
        let level = (LEVELS + 1) * note;
        let (pieces, piece) = places.item(ITEMS * note);
        links.extend(merkle::links_at(
            pieces,
            piece,
            nodes,
            level..level + 1,
            slot,
            &starts.leaf,
            None,
        ));
        links.extend(merkle::links_at(
            pieces,
            piece + PIECES,
            nodes,
            level + 1..level + LEVELS,
            slot,
            &starts.node,
            None,
        ));
        let nf = level + LEVELS;
        let (pieces, piece) = places.item(ITEMS * note + 1);
        links.extend(merkle::links_at(
            pieces,
            piece,
            nodes,
            nf..nf + 1,
            slot,
            &starts.nf,
            Some(places.dummy(note, Port::Output(1), 0)),
        ));
        let [nk_cm, owner, inner, cm] = core::array::from_fn(|hash| places.input(note, hash));
        for (at, place) in [&nk_cm, &owner, &inner, &cm].into_iter().enumerate() {
            links.extend(hash(place, at));
        }
        // Each digest is a part of the next hash, but the spender's tag, which [`Lock`] sets against the note's;
        // the commitment is the leaf's left half, and the leaf goes to the path above it; the nullifier hashes the key
        // that part gives, and `rho`; the root goes to the input's part of [`Dummy`], which has the first's anchor.
        let joins = [
            (nk_cm.digest(HASHES[0]).start, owner.part(2).start),
            (
                owner.digest(HASHES[1]).start,
                places.lock(note, Port::Input(1), 0),
            ),
            (inner.part(0).start, places.lock(note, Port::Input(2), 0)),
            (nk_cm.part(0).start, places.lock(note, Port::Input(6), 0)),
            (inner.part(1).start, places.lock(note, Port::Input(7), 0)),
            (inner.digest(HASHES[2]).start, cm.part(4).start),
            (cm.digest(HASHES[3]).start, nodes.word(level, node(0))),
            (places.leaf(note).start, nodes.word(level + 1, node(0))),
            (
                places.lock(note, Port::Output(1), 0),
                nodes.word(nf, node(0)),
            ),
            (cm.part(3).start, nodes.word(nf, node(1))),
            (
                places.digest(note, 0).start,
                places.dummy(note, Port::Input(1), 0),
            ),
            (
                places.dummy(0, Port::Input(2), 0),
                places.dummy(note, Port::Input(2), 0),
            ),
            (places.input(0, 1).part(1).start, owner.part(1).start),
            (places.input(0, 1).part(4).start, owner.part(4).start),
            (places.input(0, 1).part(5).start, owner.part(5).start),
            (places.input(0, 0).part(0).start, nk_cm.part(0).start),
        ];
        links.extend(
            joins
                .into_iter()
                .filter(|(from, to)| from != to)
                .flat_map(|(from, to)| equal(slot, from, to, DIGEST)),
        );
        // A root that differs from the anchor is that of a note that holds nothing, whose nullifier starts from the other
        // name: the part's doing, from the value, the amount and the two starts' difference.
        links.extend(
            (0..DIGEST)
                .map(|word| Link::fixed((slot, places.dummy(note, Port::Output(0), word)), 0)),
        );
        links.extend((0..25).map(|lane| {
            Link::fixed(
                (slot, places.dummy(note, Port::Input(3), lane)),
                starts.nf[lane] ^ starts.dummy[lane],
            )
        }));
        links.extend([0, 1].map(|held| {
            let word = places.dummy(note, Port::Input(0), held);
            Link::equal((slot, cm.part(held).start), (slot, word))
        }));
        // One wallet spends the whole payment: every input's keys and `nk` are the first's (above), and so
        // is its ML-DSA key.
        if note > 0 {
            links.extend(equal(
                slot,
                first_key.start,
                owner.part(0).start,
                first_key.len(),
            ));
        }
        // A leaf's children are in order, and a nullifier's; the lock and what the note holds are the part's to read,
        // with what the transaction opens, which is the first input's; a spend it refuses is none; what it holds is
        // one side's.
        links.extend([level, nf].map(|pair| Link::fixed((slot, nodes.word(pair, node(2))), 0)));
        let lock = |port, word| places.lock(note, Port::Input(port), word);
        links.extend(equal(
            slot,
            inner.part(2).start,
            lock(0, 0),
            inner.part(2).len(),
        ));
        links.extend(
            equal(slot, places.lock(0, Port::Input(3), 0), lock(3, 0), 9).filter(|_| note > 0),
        );
        links.extend(
            [0, 1].map(|held| Link::equal((slot, cm.part(held).start), (slot, lock(8, held)))),
        );
        links.push(Link::fixed(
            (slot, places.lock(note, Port::Output(0), 0)),
            0,
        ));
        if sells::<N>() {
            let sold_for = places.sale().digest(HASHES[3]).start;
            links.extend(equal(slot, sold_for, lock(9, 0), DIGEST));
        } else {
            links.extend((0..DIGEST).map(|word| Link::fixed((slot, lock(9, word)), 0)));
        }
        // A contract's rule takes notes at its own places alone.
        let takes = [lock(10, 0), places.dummy(note, Port::Input(4), 0)];
        let rule = places.rule.as_ref().filter(|_| note < rule::PLACES);
        let which = rule.map(|rule| (slot, rule.which(note)));
        links.extend(takes.map(|word| {
            which.map_or(Link::fixed((slot, word), 0), |which| {
                Link::equal(which, (slot, word))
            })
        }));
        links.extend(places.holds(slot, &cm, [note, 2 * N + 3 + note, note]));
    }
    for note in 0..N {
        let [rho, cm] = core::array::from_fn(|which| places.output(note, which));
        links.extend(hash(&rho, 4));
        links.extend(hash(&cm, 3));
        links.extend(equal(
            slot,
            places.digest(0, 1).start,
            rho.part(0).start,
            DIGEST,
        ));
        links.extend(equal(
            slot,
            rho.digest(HASHES[4]).start,
            cm.part(3).start,
            DIGEST,
        ));
        links.push(Link::fixed((slot, rho.part(1).start), note as u64));
        links.extend(places.seconds(slot, note, &cm, &starts.shadow));
        links.extend(places.holds(slot, &cm, [N + 1 + note, 3 * N + 4 + note, N + note]));
    }
    // What a sale's lock is held against: the first output, by all its second commitment is of but `rho`.
    if sells::<N>() {
        let (sale, first) = (places.sale(), places.output(0, 1));
        links.extend(sponge::links_at(&sale, HASHES[3], slot, &starts.sale));
        let inner2 = places.shadow(0, Port::Input(5), 0);
        let held = [0, 1, 2].map(|part| (first.part(part), sale.part(part).start));
        let hidden = [(first.part(4), 3), (inner2..inner2 + DIGEST, 4)];
        let hidden = hidden.map(|(from, part)| (from, sale.part(part).start));
        links.extend(
            held.into_iter()
                .chain(hidden)
                .flat_map(|(from, to)| equal(slot, from.start, to, from.len())),
        );
    }
    // A move makes its one output itself: `r` from `nk` and the nullifier, the owner tag and the lock the
    // old note's, and what it holds the old note's.
    if let Some([fresh, made]) = places.moved() {
        links.extend(sponge::links_at(&fresh, MOVED[0], slot, &starts.moved));
        links.extend(sponge::links_at(&made, MOVED[1], slot, &starts.hashes[2]));
        let (old, old_cm, new_cm) = (places.input(0, 2), places.input(0, 3), places.output(0, 1));
        let same = [
            (places.input(0, 0).part(0), fresh.part(0)),
            (places.digest(0, 1), fresh.part(1)),
            (old.part(0), made.part(0)),
            (fresh.digest(MOVED[0]), made.part(1)),
            (old.part(2), made.part(2)),
            (made.digest(MOVED[1]), new_cm.part(4)),
            (old_cm.part(0), new_cm.part(0)),
            (old_cm.part(1), new_cm.part(1)),
            (old_cm.part(2), new_cm.part(2)),
        ];
        for (from, to) in same {
            links.extend(equal(slot, from.start, to.start, to.len()));
        }
        // The old note's second commitment, opened, is the one beside its `cm` in the leaf. The new note's is of the
        // same second owner tag and lock under the new `r`.
        links.extend(places.seconds(slot, N, &old_cm, &starts.shadow));
        let inner2 = |which, port| places.inner2(which, port).expect("a move");
        let shadow = |copy, port| {
            let first = places.shadow(copy, port, 0);
            first..first + DIGEST
        };
        let leaf = nodes.word(0, node(1));
        let same = [
            (old.part(1), inner2(0, Port::Input(2))),
            (old.part(2), inner2(0, Port::Input(3))),
            (inner2(0, Port::Output(0)), shadow(N, Port::Input(5))),
            (shadow(N, Port::Output(0)), leaf..leaf + DIGEST),
            (inner2(0, Port::Input(1)), inner2(1, Port::Input(1))),
            (fresh.digest(MOVED[0]), inner2(1, Port::Input(2))),
            (old.part(2), inner2(1, Port::Input(3))),
            (inner2(1, Port::Output(0)), shadow(0, Port::Input(5))),
        ];
        for (from, to) in same {
            assert_eq!(from.len(), to.len(), "a part's words");
            links.extend(equal(slot, from.start, to.start, to.len()));
        }
        for which in [0, 1] {
            let start = inner2(which, Port::Input(0)).zip(starts.inner2);
            links.extend(start.map(|(word, value)| Link::fixed((slot, word), value)));
        }
    }
    if let Some(rule) = &places.rule {
        let own = (&starts.hashes[2], &starts.inner2);
        links.extend(rule.links(slot, &places.beside(), &starts.rule, own));
    }
    // The two sides sum alike, of coins and of amounts.
    let differs = [0, 1].map(|sum| balance.kind().port(Port::Output(sum)).expect("a balance"));
    links.extend(
        differs
            .into_iter()
            .flatten()
            .map(|word| Link::fixed((slot, balance.word(0, word)), 0)),
    );
    // The signature is checked under the key the notes' owner tag is of: its seed, then the rest.
    if let Some(check) = &places.check {
        links.extend(check.links(slot));
        let [seed, t1] = check.words().key;
        links.extend(equal(slot, first_key.start, seed.start, seed.len()));
        links.extend(equal(
            slot,
            first_key.start + seed.len(),
            t1.start,
            t1.len(),
        ));
    }
    links
}

/// The words of a payment that are its statement.
///
/// # Panics
///
/// The circuit is not a payment's of `N` notes.
#[must_use]
pub fn statement<const N: usize>(payment: &Circuit) -> Statement {
    let places = Places::<N>::of(payment);
    Statement {
        root: places.dummy(0, Port::Input(2), 0)..places.dummy(0, Port::Input(2), DIGEST),
        nullifiers: (0..N).map(|note| places.digest(note, 1)).collect(),
        commitments: (0..N)
            .map(|note| places.output(note, 1).digest(HASHES[3]))
            .collect(),
        shadows: (0..N)
            .map(|note| {
                places.shadow(note, Port::Output(0), 0)
                    ..places.shadow(note, Port::Output(0), DIGEST)
            })
            .collect(),
        amounts: [N, 2 * N + 1, 2 * N + 2, 3 * N + 3, 4 * N + 4].map(|port| places.amount(port)),
        crossing: places.asset(2 * N),
        locks: places.lock(0, Port::Input(3), 0)..places.lock(0, Port::Input(3), 9),
        id: places.check.as_ref().map(|check| check.words().id),
        moved: (0..3)
            .filter(|_| places.moved.is_some())
            .flat_map(|part| places.input(0, 3).part(part))
            .collect(),
        seals: places.rule.iter().flat_map(Rule::seals).collect(),
    }
}

impl Statement {
    /// The statement's words in order: the root, each nullifier, each commitment and second commitment, the five
    /// amounts, the asset that crosses, the hashes of `reveal` and `not_before`, then the transaction's id if the
    /// signature is checked, what a move shows, and the seals.
    pub fn words(&self) -> impl Iterator<Item = usize> + '_ {
        let digests = self
            .nullifiers
            .iter()
            .chain(&self.commitments)
            .chain(&self.shadows);
        let digests = core::iter::once(&self.root).chain(digests);
        digests
            .flat_map(Clone::clone)
            .chain(self.amounts)
            .chain(self.crossing.clone())
            .chain(self.locks.clone())
            .chain(self.id.clone().into_iter().flatten())
            .chain(self.moved.iter().copied())
            .chain(self.seals.iter().flat_map(Clone::clone))
    }

    /// The links that make the statement public: each of its words fixed to its value, in the order of
    /// [`Self::words`]. The wiring is bound into the proof, so these are what the proof is of.
    ///
    /// # Panics
    ///
    /// There is not a value for each word.
    #[must_use]
    pub fn public(&self, slot: usize, values: &[u64]) -> Vec<Link> {
        assert_eq!(values.len(), self.words().count(), "a value for each word");
        let fixed = |(word, &value)| Link::fixed((slot, word), value);
        self.words().zip(values).map(fixed).collect()
    }
}

/// The words of input `note`'s leaf.
#[cfg(test)]
pub(super) fn leaf<const N: usize>(payment: &Circuit, note: usize) -> core::ops::Range<usize> {
    Places::<N>::of(payment).leaf(note)
}

/// The words of the spender's owner tag at input `note`.
#[cfg(test)]
pub(super) fn spender<const N: usize>(payment: &Circuit, note: usize) -> core::ops::Range<usize> {
    let first = Places::<N>::of(payment).lock(note, Port::Input(1), 0);
    first..first + DIGEST
}

/// The words by which the parts beside the hashes are told what a note holds, and by which an output's second
/// commitment is of the note its first is.
#[cfg(test)]
pub(super) fn tied<const N: usize>(payment: &Circuit) -> Vec<usize> {
    let places = Places::<N>::of(payment);
    let mut words = Vec::new();
    for note in 0..N {
        words.extend([0, 1].map(|held| places.dummy(note, Port::Input(0), held)));
        words.extend([0, 1].map(|held| places.lock(note, Port::Input(8), held)));
        words.extend(
            [note, N + 1 + note, 2 * N + 3 + note, 3 * N + 4 + note].map(|at| places.amount(at)),
        );
        words.extend([note, N + note].into_iter().flat_map(|at| places.asset(at)));
        let same = [1, 1, DIGEST, DIGEST].into_iter().zip(1..);
        words.extend(same.flat_map(|(len, port)| {
            let first = places.shadow(note, Port::Input(port), 0);
            first..first + len
        }));
    }
    words
}

/// The words a payer chooses, and why each may be free: a note spent is bound by its commitment, a leaf under the
/// anchor; a note made by its commitment, which the statement shows.
#[cfg(test)]
pub(super) fn chosen<const N: usize>(payment: &Circuit) -> Vec<usize> {
    let places = Places::<N>::of(payment);
    let port = |part: &Part, copy, port| inputs(part, copy).nth(port).expect("a port");
    let mut words = Vec::new();
    for note in 0..N {
        let [nk_cm, owner, inner, cm] = core::array::from_fn(|hash| places.input(note, hash));
        if note == 0 {
            // `nk`: its hash is in the owner tag, which is the note's own or its lock's. The others' is the first's.
            words.extend(nk_cm.part(0));
            // The keys, the enroll secret's hash and the move key's: in the owner tag. The others' are the first's.
            words.extend([0, 1, 4, 5].into_iter().flat_map(|part| owner.part(part)));
        }
        // The address's index: in the owner tag.
        words.extend(owner.part(3));
        // The note's owner tag, `r` and lock: in `inner`, which is in `cm`.
        words.extend((0..3).flat_map(|part| inner.part(part)));
        // The note's `rho`, value and amount: in `cm`. A move shows the last two.
        let shown = if places.moved.is_some() { 1 } else { 3 };
        words.extend(
            [3, 0, 1]
                .into_iter()
                .take(shown)
                .flat_map(|part| cm.part(part)),
        );
        // The path's siblings and sides: the root they lead to is the anchor, or the note holds nothing. The first
        // sibling is `cm2`, always on the right, and a move opens it.
        let leaf = (LEVELS + 1) * note;
        if places.moved.is_none() {
            words.extend(port(places.nodes(), leaf, 1));
        }
        for level in leaf + 1..leaf + LEVELS {
            words.extend(
                [1, 2]
                    .into_iter()
                    .flat_map(|side| port(places.nodes(), level, side)),
            );
        }
        // What a note made holds and its `inner`: in its `cm`. A move does not choose them.
        if places.moved.is_none() {
            let made = places.output(note, 1);
            words.extend([0, 1, 4].into_iter().flat_map(|part| made.part(part)));
        }
        // `inner2`: in the second commitment, which who receives the note checks. A move chooses the old note's
        // second owner tag, which is in that note's second commitment, beside its `cm` in the leaf.
        match places.inner2(0, Port::Input(1)) {
            Some(owner2) => words.extend(owner2),
            None => words.extend(port(places.rest[10], note, 5)),
        }
    }
    // The thing paid: every note with an amount holds it, and so does what crosses.
    words.extend(port(places.rest[6], 0, 4 * N + 5));
    // The random gates, which no link names.
    let blinds = (0..1 << blind::LOG_COPIES).flat_map(|copy| inputs(places.rest[7], copy));
    words.extend(blinds.flatten());
    words.extend(places.rule.iter().flat_map(Rule::chosen));
    words.extend(places.check.iter().flat_map(Signature::chosen));
    words
}

/// The links that settle no word and refuse a payment that is none, by their words.
#[cfg(test)]
pub(super) fn refusals<const N: usize>(payment: &Circuit) -> Vec<Vec<usize>> {
    let places = Places::<N>::of(payment);
    let balance = places.rest[6];
    // What the two sums differ by.
    let sums = [0, 1].map(|sum| balance.kind().port(Port::Output(sum)).expect("a sum"));
    let sums = sums.into_iter().flatten();
    let mut words: Vec<Vec<usize>> = sums.map(|word| vec![balance.word(0, word)]).collect();
    for note in 0..N {
        // What a root differs from the anchor by, and whether the lock refuses.
        words.extend((0..DIGEST).map(|word| vec![places.dummy(note, Port::Output(0), word)]));
        words.push(vec![places.lock(note, Port::Output(0), 0)]);
    }
    if places.moved.is_some() {
        // The thing the balance gives either note is the one it holds: a move shows the old note's, and the new note
        // takes it from there.
        for (at, cm) in [places.input(0, 3), places.output(0, 1)].iter().enumerate() {
            words.extend(
                places
                    .asset(at)
                    .zip(cm.part(2))
                    .map(|(given, held)| vec![given, held]),
            );
        }
    }
    words.extend(places.rule.iter().flat_map(Rule::refusals));
    words.extend(places.check.iter().flat_map(Signature::refusals));
    words
}

/// The word that has the yes of a contract's program, and those its orders have the list in, over and over.
#[cfg(test)]
pub(super) fn told<const N: usize>(payment: &Circuit) -> (usize, Vec<usize>) {
    let rule = Places::<N>::of(payment).rule;
    rule.expect("a payment that can call").told()
}

/// Each part's copies that are in use, the parts as they stand in the circuit.
#[cfg(test)]
pub(super) fn used<const N: usize>(payment: &Circuit) -> Vec<usize> {
    let places = Places::<N>::of(payment);
    let parts = payment.parts().iter();
    let mut used: Vec<usize> = parts.map(|part| 1 << part.log_copies()).collect();
    // The rule's kinds come after a payment's own, and the check's or a move's after those.
    let mut own = places.pieces.len() + places.rest.len();
    if let Some(rule) = &places.rule {
        for (kind, copies) in rule.used() {
            used[places.at[own + kind]] = copies;
        }
        own += rule::kinds().len();
    }
    used[places.at[places.pieces.len()]] = N * (LEVELS + 1);
    used[places.at[places.pieces.len() + 1 + 3]] = 2 * N + usize::from(sells::<N>());
    if places.moved.is_some() {
        let blocks: usize = MOVED.iter().map(|parts| sponge::blocks(parts)).sum();
        used[places.at[own]] = PIECES * blocks;
    }
    for (kind, copies) in places.check.iter().flat_map(|_| signature::used()) {
        used[places.at[own + kind]] = copies;
    }
    used
}

/// The words of each input port of copy `copy` of `part`.
#[cfg(test)]
pub(super) fn inputs(part: &Part, copy: usize) -> impl Iterator<Item = Vec<usize>> + '_ {
    let ports = (0..).map_while(|port| part.kind().port(Port::Input(port)));
    ports.map(move |words| words.map(|word| part.word(copy, word)).collect())
}

/// The words of the root input `note`'s path ends in.
#[cfg(test)]
pub(super) fn root<const N: usize>(payment: &Circuit, note: usize) -> core::ops::Range<usize> {
    Places::<N>::of(payment).digest(note, 0)
}

/// The words of a move's old note's second commitment, as its circuit works it out.
#[cfg(test)]
pub(super) fn opened(moving: &Circuit) -> core::ops::Range<usize> {
    let from = Places::<1>::of(moving).shadow(1, Port::Output(0), 0);
    from..from + DIGEST
}

/// The words of a move that hold the hash of the note a note for sale is sold for.
#[cfg(test)]
pub(super) fn sold_for(moving: &Circuit) -> core::ops::Range<usize> {
    let from = Places::<1>::of(moving).lock(0, Port::Input(9), 0);
    from..from + DIGEST
}

/// The parts a commitment hashes.
fn committed(
    value: u64,
    amount: u64,
    asset: &[u8; 64],
    rho: Vec<u8>,
    inner: Vec<u8>,
) -> Vec<Vec<u8>> {
    let word = |word: u64| word.to_le_bytes().to_vec();
    vec![word(value), word(amount), asset.to_vec(), rho, inner]
}

/// Bytes of a digest as its lanes.
fn lanes(bytes: &[u8]) -> [u64; DIGEST] {
    core::array::from_fn(|lane| {
        u64::from_le_bytes(core::array::from_fn(|byte| bytes[8 * lane + byte]))
    })
}

/// A digest's lanes as its bytes.
fn bytes(lanes: [u64; DIGEST]) -> Vec<u8> {
    lanes.iter().flat_map(|lane| lane.to_le_bytes()).collect()
}

/// The witness of one payment per instance, with `2^blind::LOG_COPIES` parts of random gates for each.
///
/// # Panics
///
/// - The circuit is not a payment's of `N` notes, the payments are not a power of two, or a key, a path or
///   the random parts have another length.
#[must_use]
pub fn witness<const N: usize>(
    payment: &Circuit,
    payments: &[Payment<N>],
    blinds: &[Blind],
    starts: &Starts,
) -> Witness {
    witness_with(payment, payments, blinds, starts, None)
}

/// The witness of one payment of [`signed`]: as [`witness`], with the first input's key's `signature` over the
/// transaction `id`.
///
/// # Panics
///
/// As [`witness`], or the circuit does not check the signature.
#[must_use]
pub fn signed_witness<const N: usize>(
    payment: &Circuit,
    of: &Payment<N>,
    blinds: &[Blind],
    starts: &Starts,
    id: &[u8; 64],
    signature: &[u8; signature::SIGNATURE],
) -> Witness {
    witness_with(
        payment,
        core::slice::from_ref(of),
        blinds,
        starts,
        Some((id, signature)),
    )
}

/// The witness of [`witness`], with the signature's check if the circuit has it.
fn witness_with<const N: usize>(
    payment: &Circuit,
    payments: &[Payment<N>],
    blinds: &[Blind],
    starts: &Starts,
    signature: Option<(&[u8; 64], &[u8; signature::SIGNATURE])>,
) -> Witness {
    let places = Places::<N>::of(payment);
    let nodes = places.nodes();
    assert!(
        payments.len().is_power_of_two(),
        "a power of two of payments"
    );
    assert_eq!(
        blinds.len(),
        payments.len() << blind::LOG_COPIES,
        "the random parts"
    );
    let log_payments = payments.len().ilog2() as usize;
    let (mut levels, mut sums, mut dummies, mut locks) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    let mut rounds: Vec<Vec<KeccakRounds>> = vec![Vec::new(); places.pieces.len()];
    let mut packed: [Vec<Vec<u64>>; 5] = Default::default();
    let (mut moved, mut remade): (Vec<KeccakRounds>, [Vec<Vec<u64>>; 2]) = Default::default();
    let (mut shadows, mut inners, mut called) = (Vec::new(), Vec::new(), Vec::new());
    for of in payments {
        let call = of.call.clone().unwrap_or_default();
        // Each item's pieces, then every item at its place.
        let mut made: Vec<Vec<KeccakRounds>> = vec![Vec::new(); places.items.len()];
        let mut hashed = |hash: usize, message: Vec<Vec<u8>>, rounds: &mut Vec<KeccakRounds>| {
            let (of, input, out) = sponge::rows(HASHES[hash], &message, &starts.hashes[hash]);
            *rounds = of;
            packed[hash].push(input);
            bytes(out)
        };
        // The packing of `cm` holds the inputs' copies, then the outputs', then that of `sold_for`.
        let (mut first_nf, mut paid, of_anchor) = (Vec::new(), Vec::new(), of.anchor);
        let (mut first, own_locks) = (Vec::new(), locks.len());
        for (at, note) in of.inputs.iter().enumerate() {
            assert_eq!(note.siblings.len(), DEPTH, "a sibling per level");
            let item = ITEMS * at;
            let nk_cm = hashed(0, vec![note.nk.to_vec()], &mut made[item + 2]);
            let index = note.index.to_le_bytes().to_vec();
            let owner = hashed(
                1,
                vec![
                    note.ml_dsa.clone(),
                    note.slh_dsa.clone(),
                    nk_cm,
                    index,
                    note.enroll_cm.to_vec(),
                    note.move_cm.to_vec(),
                ],
                &mut made[item + 3],
            );
            let paid_to = note.owner.map_or(owner.clone(), |owner| owner.to_vec());
            if at == 0 {
                paid.clone_from(&paid_to);
            }
            let inner = hashed(
                2,
                vec![paid_to.clone(), note.r.to_vec(), note.lock.to_vec()],
                &mut made[item + 4],
            );
            // A locked note that holds anything has its nullifier under `r`, and one that a rule takes.
            let which = call.which.get(at).map_or(0, |&which| which);
            let holds = some(note.value | note.amount | which & 1);
            let locked = some(note.lock.iter().fold(0, |any, &byte| any | u64::from(byte)));
            let under_r = some(which & 1) | holds & locked;
            locks.push(Lock {
                lock: note.lock,
                spender: lanes(&owner),
                owner: lanes(&paid_to),
                reveal: of.reveal,
                not_before: of.not_before,
                nk: lanes(&note.nk),
                r: lanes(&note.r),
                value: note.value,
                amount: note.amount,
                sold_for: [0; DIGEST], // once the outputs are made, if any may be bought
                taken: which,
            });
            let cm = hashed(
                3,
                committed(
                    note.value,
                    note.amount,
                    &note.asset,
                    note.rho.to_vec(),
                    inner,
                ),
                &mut made[item + 5],
            );
            let pair = |left, right, start| {
                let siblings = vec![right];
                merkle::rows(
                    &MerklePath {
                        leaf: left,
                        index: 0,
                        siblings,
                    },
                    start,
                )
            };
            // The leaf, the path above it, then the nullifier.
            let (first, below, leaf) = pair(lanes(&cm), note.cm2, &starts.leaf);
            let path = MerklePath {
                leaf,
                index: note.position as usize,
                siblings: note.siblings.clone(),
            };
            let (above, on, root) = merkle::rows(&path, &starts.node);
            made[item] = [first, above].concat();
            levels.extend(below.into_iter().chain(on));
            dummies.push(Dummy {
                value: note.value,
                amount: note.amount,
                root,
                anchor: of_anchor,
                other: core::array::from_fn(|lane| starts.nf[lane] ^ starts.dummy[lane]),
                taken: which,
            });
            let (r, nk) = (lanes(&note.r), lanes(&note.nk));
            let key = core::array::from_fn(|lane| choose(under_r, r[lane], nk[lane]));
            let name = |lane: usize| choose(holds, starts.nf[lane], starts.dummy[lane]);
            let (of, on, nf) = pair(key, lanes(&note.rho), &core::array::from_fn(name));
            made[item + 1] = of;
            levels.extend(on);
            if at == 0 {
                first_nf = bytes(nf);
            }
        }
        // A move's output is the old note again under a new `r`.
        let mut again = None;
        if let Some([pieces, ..]) = places.moved {
            let old = &of.inputs[0];
            let (rounds, fresh, r) = sponge::rows(
                MOVED[0],
                &[old.nk.to_vec(), first_nf.clone()],
                &starts.moved,
            );
            let message = [paid.clone(), bytes(r), old.lock.to_vec()];
            let (more, inner, out) = sponge::rows(MOVED[1], &message, &starts.hashes[2]);
            let filler = rounds[0];
            moved.extend(rounds.into_iter().chain(more));
            moved.resize(
                moved.len().next_multiple_of(1 << pieces.log_copies()),
                filler,
            );
            remade[0].push(fresh);
            remade[1].push(inner);
            let second = |r: [u64; DIGEST]| {
                let inner = Inner {
                    start: starts.inner2,
                    owner: lanes(&old.owner2),
                    r,
                    lock: old.lock,
                };
                (inner, inner.native())
            };
            let [before, after] = [lanes(&old.r), r].map(second);
            inners.extend([before.0, after.0]);
            again = Some((bytes(out), before.1, after.1));
        }
        let mut commitments = Vec::with_capacity(N);
        for (at, note) in of.outputs.iter().enumerate() {
            let item = ITEMS * N + 2 * at;
            let rho = hashed(
                4,
                vec![first_nf.clone(), (at as u32).to_le_bytes().to_vec()],
                &mut made[item],
            );
            shadows.push(Shadow {
                start: starts.shadow,
                value: note.value,
                amount: note.amount,
                asset: lanes(&note.asset),
                rho: lanes(&rho),
                inner: again
                    .as_ref()
                    .map_or(lanes(&note.inner2), |&(.., inner2)| inner2),
            });
            let inner = again
                .as_ref()
                .map_or(note.inner.to_vec(), |(inner, ..)| inner.clone());
            if at == 0 {
                let inner2 = bytes(shadows[shadows.len() - 1].inner);
                first = committed(note.value, note.amount, &note.asset, inner.clone(), inner2);
            }
            let cm = hashed(
                3,
                committed(note.value, note.amount, &note.asset, rho, inner),
                &mut made[item + 1],
            );
            commitments.push(lanes(&cm));
        }
        if sells::<N>() {
            let (sale, input, sold_for) = sponge::rows(HASHES[3], &first, &starts.sale);
            made[(ITEMS + 2) * N] = sale;
            for lock in &mut locks[own_locks..] {
                lock.sold_for = sold_for;
            }
            let copies = packed[3].len() + 1;
            packed[3].resize(
                copies.next_multiple_of(1 << places.sale().packed.log_copies()),
                input,
            );
        }
        if let Some((_, inner2, _)) = again {
            let old = &of.inputs[0];
            shadows.push(Shadow {
                start: starts.shadow,
                value: old.value,
                amount: old.amount,
                asset: lanes(&old.asset),
                rho: lanes(&old.rho),
                inner: inner2,
            });
        }
        for (bin, rounds) in rounds.iter_mut().enumerate() {
            let from = rounds.len();
            rounds.resize(from + (1 << places.pieces[bin].log_copies()), made[0][0]);
            for (item, of) in made
                .iter()
                .enumerate()
                .filter(|&(item, _)| places.items[item].0 == bin)
            {
                rounds[from + PIECES * places.items[item].1..][..of.len()].copy_from_slice(of);
            }
        }
        levels.resize(
            levels.len().next_multiple_of(1 << nodes.log_copies()),
            levels[0],
        );
        // The one thing the payment moves: that of a note with an amount, or what crosses.
        let spent = of.inputs.iter().map(|note| (note.amount, &note.asset));
        let held = spent.chain(of.outputs.iter().map(|note| (note.amount, &note.asset)));
        let (mut asset, mut still) = ([0; DIGEST], !0);
        for (amount, thing) in held {
            let first = still & some(amount);
            for (word, thing) in asset.iter_mut().zip(lanes(thing)) {
                *word |= thing & first;
            }
            still &= !first;
        }
        let crossing = lanes(&of.crossing).map(|word| word & still);
        let asset: [u64; DIGEST] = core::array::from_fn(|word| asset[word] | crossing[word]);
        if let Some(rule) = &places.rule {
            assert_eq!(payments.len(), 1, "one payment that can call");
            let (inputs, of_note) = (&locks[own_locks..], |note: usize| &of.outputs[note]);
            let held = |note: &Lock| [note.value, note.amount];
            let caller = &inputs[rule::PLACES];
            let given = Given {
                taken: core::array::from_fn(|note| {
                    let note = &inputs[note];
                    (note.lock, note.owner, held(note))
                }),
                caller: Caller {
                    spender: caller.spender,
                    owner: caller.owner,
                    held: held(caller),
                    lock: rule::lanes(&caller.lock),
                },
                made: core::array::from_fn(|note| {
                    let note = of_note(note);
                    ([note.value, note.amount], lanes(&note.inner))
                }),
                on: core::array::from_fn(|note| {
                    let (cm, note) = (commitments[note], of_note(note));
                    [cm, lanes(&note.inner2), lanes(&note.asset)]
                }),
                asset: asset.map(|word| word & (!still | some(of.crosses[0] | of.crosses[1]))),
                not_before: of.not_before,
            };
            let own = (&starts.hashes[2], &starts.inner2);
            called = rule.rows(&call, &given, &of.seals, &starts.rule, own);
        }
        sums.push(Balance::<N> {
            notes_in: core::array::from_fn(|note| of.inputs[note].value),
            t_in: of.t_in,
            notes_out: core::array::from_fn(|note| of.outputs[note].value),
            t_out: of.t_out,
            fee: of.fee,
            amounts_in: core::array::from_fn(|note| of.inputs[note].amount),
            enters: of.crosses[0],
            amounts_out: core::array::from_fn(|note| of.outputs[note].amount),
            leaves: of.crosses[1],
            asset,
        });
    }
    let rows = |part: &Part, rows: &Vec<Vec<u64>>| {
        Witness::generate(
            part.kind(),
            log_payments + part.log_copies(),
            rows,
            &rows[0],
            |row, words| {
                words.copy_from_slice(row);
            },
        )
    };
    let log = |part: &Part| log_payments + part.log_copies();
    let mut kinds: Vec<Witness> = (places.pieces.iter().zip(&rounds))
        .map(|(part, rounds)| KeccakRounds::witness(part.kind(), log(part), rounds, &rounds[0]))
        .collect();
    kinds.push(MerkleNode::witness(
        nodes.kind(),
        log(nodes),
        &levels,
        &levels[0],
    ));
    kinds.extend((0..5).map(|hash| rows(places.rest[1 + hash], &packed[hash])));
    kinds.push(Balance::witness(
        places.rest[6].kind(),
        log_payments,
        &sums,
        &sums[0],
    ));
    kinds.push(Blind::witness(
        places.rest[7].kind(),
        log(places.rest[7]),
        blinds,
        &blinds[0],
    ));
    kinds.push(Dummy::witness(
        places.rest[8].kind(),
        log(places.rest[8]),
        &dummies,
        &dummies[0],
    ));
    kinds.push(Lock::witness(
        places.rest[9].kind(),
        log(places.rest[9]),
        &locks,
        &locks[0],
    ));
    kinds.push(Shadow::witness(
        places.rest[10].kind(),
        log(places.rest[10]),
        &shadows,
        &shadows[0],
    ));
    kinds.extend(called);
    if let Some((id, signature)) = signature {
        let check = places
            .check
            .as_ref()
            .expect("a payment that checks the signature");
        assert_eq!(payments.len(), 1, "one signed payment");
        let key = payments[0].inputs[0]
            .ml_dsa
            .as_slice()
            .try_into()
            .expect("a key's length");
        kinds.extend(check.rows(key, id, signature));
    }
    if let Some([pieces, fresh, inner, inner2]) = places.moved {
        kinds.push(KeccakRounds::witness(
            pieces.kind(),
            log(pieces),
            &moved,
            &moved[0],
        ));
        kinds.extend([rows(fresh, &remade[0]), rows(inner, &remade[1])]);
        kinds.push(Inner::witness(
            inner2.kind(),
            log(inner2),
            &inners,
            &inners[0],
        ));
    }
    // In the order of the circuit's parts.
    let mut kinds: Vec<Option<Witness>> = kinds.into_iter().map(Some).collect();
    let mut ordered: Vec<Witness> = (0..places.at.len())
        .map(|place| {
            let kind = places
                .at
                .iter()
                .position(|&of| of == place)
                .expect("a part");
            kinds[kind].take().expect("each part once")
        })
        .collect();
    let whole = Witness::composite(payment, &ordered);
    // Each part is a copy of the whole's words.
    ordered.iter_mut().for_each(Zeroize::zeroize);
    whole
}

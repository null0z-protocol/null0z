//! One input of a spend as constraints (spec: "Transaction and spend circuit", steps 2 to 4): its nullifier, its
//! commitment and the commitment's place in the tree.
//!
//! The trace is a run of Keccak-f[1600] permutations, 24 rows each on Plonky3's Keccak constraints: two for `inner`
//! and two for the commitment (`hash::hash` of 245 and of 147 bytes), one for the nullifier (`hash::pair`), then one
//! for each of the 40 tree nodes. Beside them a row holds the block being absorbed as bits, since a sponge XORs it
//! into its state; which hash the permutation belongs to; and, in the tree, the side the path comes in by and the
//! nodes left. The rows after the root hash on, tied to nothing.
//!
//! Still open here: the owner tag and the lock inside `inner` are the witness's to choose, and the nullifier is that
//! of a note with no lock.

use std::borrow::Borrow;

use hash::{Digest, Tag, hash_start, pair_start};
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing};
use p3_goldilocks::Goldilocks;
use p3_keccak::KeccakF;
use p3_keccak_air::{KeccakAir, KeccakCols, NUM_KECCAK_COLS, NUM_ROUNDS, generate_trace_rows};
use p3_matrix::dense::RowMajorMatrix;
use p3_symmetric::Permutation;
use tree::DEPTH;

/// Rows of the trace: the power of two that holds an input's 45 permutations.
pub const ROWS: usize = 2048;
/// Numbers a digest is to the constraints: 16 bits each.
pub const LIMBS: usize = 32;
/// Bytes a permutation absorbs: SHAKE256's rate.
const RATE: usize = 136;
/// Bytes of a lock in `inner`: all zero when the note has none.
pub const LOCK: usize = 105;
/// Permutations before the tree's: two for `inner`, the nullifier's, two for the commitment.
const BEFORE: usize = 5;

/// The columns after Keccak's.
#[rustfmt::skip]
mod at {
    use super::{LIMBS, NUM_KECCAK_COLS, RATE};
    /// The block being absorbed, as bits. On the last row of a hash's first permutation of two: its output.
    pub const BLOCK:     usize = NUM_KECCAK_COLS;
    /// Whether the path comes in as the right child: a bit of the note's position.
    pub const RIGHT:     usize = BLOCK + 8 * RATE;
    /// The child the path comes in by.
    pub const NODE:      usize = RIGHT + 1;
    /// Tree nodes still to hash, this one counted.
    pub const TO_GO:     usize = NODE + LIMBS;
    /// What shows `TO_GO - 1` is not zero.
    pub const INVERSE:   usize = TO_GO + 1;
    /// Whether this node is the root.
    pub const TOP:       usize = INVERSE + 1;
    /// `inner`, the same on every row: hashed early, absorbed by the commitment later.
    pub const INNER_IS:  usize = TOP + 1;
    /// Whether this is the last row of the commitment's first permutation, where its two blocks join.
    pub const JOIN:      usize = INNER_IS + LIMBS;
    /// Whether the commitment the next row starts has a value that is not zero.
    pub const HAS_VALUE: usize = JOIN + 1;
    /// What shows it: the inverse of how many bits of the value are set.
    pub const SET:       usize = HAS_VALUE + 1;
    /// Whether the permutation is the first of `inner`. Each hash of two has its second in the next column.
    pub const INNER:     usize = SET + 1;
    /// Whether it is the second of `inner`.
    pub const INNER_END: usize = INNER + 1;
    /// Whether it is the nullifier's, of a note with value.
    pub const NF:        usize = INNER_END + 1;
    /// Whether it is the nullifier's, of a note of value 0.
    pub const DUMMY:     usize = NF + 1;
    /// Whether it is the commitment's first.
    pub const CM:        usize = DUMMY + 1;
    /// Whether it is the commitment's second.
    pub const CM_END:    usize = CM + 1;
    /// Whether it is a tree node's.
    pub const IN_TREE:   usize = CM_END + 1;
    /// Columns in all.
    pub const WIDTH:     usize = IN_TREE + 1;
}

/// A block as its hash lays it out: the bytes the hash fixes, and `None` where the witness's go.
type Layout = [Option<u8>; RATE];

/// The layout with `fixed` bytes at their places, cSHAKE's padding from `end` on if the message ends in this block,
/// and the witness's bytes everywhere else before `end`.
fn layout(fixed: &[(usize, &[u8])], end: Option<usize>) -> Layout {
    let mut block = [None; RATE];
    for &(at, bytes) in fixed {
        for (place, &byte) in block[at..].iter_mut().zip(bytes) {
            *place = Some(byte);
        }
    }
    if let Some(end) = end {
        block[end..].fill(Some(0));
        block[end] = Some(4);
        block[RATE - 1] = Some(block[RATE - 1].unwrap_or(0) | 0x80);
    }
    block
}

/// `hash::pair`: two digests, then the padding.
fn pair_block() -> Layout {
    layout(&[], Some(128))
}

/// `inner = hash(inner, owner tag, r, lock)` up to the rate: each part behind its length in bits, the lock's cut short.
fn inner_block() -> Layout {
    layout(&[(0, &[2, 2, 0]), (67, &[2, 2, 0]), (134, &[2, 3])], None)
}

/// The rest of it: the lock, the output length in bits, the padding.
fn inner_end_block() -> Layout {
    layout(&[(0, &[72]), (1 + LOCK, &[2, 0, 2])], Some(4 + LOCK))
}

/// `cm = hash(cm, value, rho, inner)` up to the rate: each part behind its length in bits, `inner` cut at 56 bytes.
fn cm_block() -> Layout {
    layout(&[(0, &[1, 64]), (10, &[2, 2, 0]), (77, &[2, 2, 0])], None)
}

/// The rest of it: 8 bytes of `inner`, the output length in bits, the padding.
fn cm_end_block() -> Layout {
    layout(&[(8, &[2, 0, 2])], Some(11))
}

/// The constraints. Public values: `nf` then the root, as limbs.
pub struct Input;

impl<F> BaseAir<F> for Input {
    fn width(&self) -> usize {
        at::WIDTH
    }

    fn num_public_values(&self) -> usize {
        2 * LIMBS
    }
}

impl<AB: AirBuilder> Air<AB> for Input {
    fn eval(&self, builder: &mut AB) {
        KeccakAir {}.eval(&mut Keccak(builder));
        let main = builder.main();
        let (row, next) = (main.current_slice(), main.next_slice());
        let keccak: &KeccakCols<AB::Var> = row[..NUM_KECCAK_COLS].borrow();
        let after: &KeccakCols<AB::Var> = next[..NUM_KECCAK_COLS].borrow();
        let public = builder.public_values().to_vec();
        let (bits, next_bits) = (&row[at::BLOCK..at::RIGHT], &next[at::BLOCK..at::RIGHT]);
        let number = |bits: &[AB::Var]| bits.iter().rev().fold(AB::Expr::ZERO, |sum, &bit| sum.double() + bit);
        let last: AB::Expr = keccak.step_flags[NUM_ROUNDS - 1].into();
        let not_last = AB::Expr::ONE - last.clone();
        let ends = |kind: usize| last.clone() * row[kind];
        let out = |limb: usize| keccak.a_prime_prime_prime(limb / 20, limb / 4 % 5, limb % 4);

        for &bit in &row[at::BLOCK..=at::RIGHT] {
            builder.assert_bool(bit);
        }
        // A hash's first permutation takes the state its tag gives with the block XORed in: a bit kept or flipped.
        // Where a second follows, its last row is left out: there the bits are its output, for the next block to be
        // XORed into.
        let starts = [
            (row[at::INNER] * not_last.clone(), hash_start(Tag::Inner), inner_block()),
            (row[at::NF].into(), pair_start(Tag::Nf), pair_block()),
            (row[at::DUMMY].into(), pair_start(Tag::Dummy), pair_block()),
            (row[at::CM] * not_last.clone(), hash_start(Tag::Cm), cm_block()),
            (row[at::IN_TREE].into(), pair_start(Tag::Node), pair_block()),
        ];
        for (kind, state, block) in starts {
            for limb in 0..100 {
                let (lane, shift) = (limb / 4, 16 * (limb % 4));
                let input = (0..16).rev().fold(AB::Expr::ZERO, |sum, i| {
                    let (at, flip) = (64 * lane + shift + i, state[lane] >> (shift + i) & 1 == 1);
                    let bit = match block.get(at / 8) {
                        Some(None) if flip => AB::Expr::ONE - bits[at],
                        Some(None) => bits[at].into(),
                        Some(&Some(byte)) => AB::Expr::from_bool(flip ^ (byte >> (at % 8) & 1 == 1)),
                        None => AB::Expr::from_bool(flip),
                    };
                    sum.double() + bit
                });
                builder.when(kind.clone()).assert_eq(keccak.preimage[lane / 5][lane % 5][limb % 4], input);
            }
        }
        // A second permutation takes the first's output with the rest of the message XORed in. Its bits are that
        // state: where the hash fixes the message they are the output's, kept or flipped, and where the witness
        // chooses it they are free.
        for (kind, block) in [(at::INNER, inner_end_block()), (at::CM, cm_end_block())] {
            for limb in 0..100 {
                let (lane, input) = (limb / 4, after.preimage[limb / 20][limb / 4 % 5][limb % 4]);
                if 8 * lane < RATE {
                    let state = number(&bits[16 * limb..][..16]);
                    builder.when(ends(kind)).assert_eq(out(limb), state.clone());
                    builder.when(row[kind + 1]).assert_eq(keccak.preimage[lane / 5][lane % 5][limb % 4], state);
                } else {
                    builder.when(ends(kind)).assert_eq(out(limb), input);
                }
            }
            for (at, byte) in block.iter().enumerate().flat_map(|(i, byte)| (0..8).map(move |bit| (8 * i + bit, byte)))
            {
                if let Some(byte) = byte {
                    let kept: AB::Expr = bits[at].into();
                    let mixed = if byte >> (at % 8) & 1 == 1 { AB::Expr::ONE - kept } else { kept };
                    builder.when(ends(kind)).assert_eq(next_bits[at], mixed);
                }
            }
        }
        // The commitment absorbs the `inner` that was hashed: 56 bytes in its first block, 8 in its second, where
        // they are the first's output and the second's input XORed.
        builder.assert_eq(row[at::JOIN], ends(at::CM));
        for limb in 0..LIMBS {
            let inner = row[at::INNER_IS + limb];
            builder.when_transition().assert_eq(next[at::INNER_IS + limb], inner);
            builder.when(ends(at::INNER_END)).assert_eq(out(limb), inner);
            if limb < 28 {
                let absorbed = number(&bits[8 * 80 + 16 * limb..][..16]);
                builder.when(row[at::CM] * not_last.clone()).assert_eq(absorbed, inner);
            } else {
                let from = 16 * (limb - 28);
                let absorbed = (from..from + 16)
                    .rev()
                    .fold(AB::Expr::ZERO, |sum, at| sum.double() + bits[at].into().xor(&next_bits[at].into()));
                builder.when(row[at::JOIN]).assert_eq(absorbed, inner);
            }
        }
        // The nullifier has the tag that goes with the value the commitment absorbs next, in bytes 2 to 9: a number
        // too wide for the field, so what is counted is its bits.
        let nullified = ends(at::NF) + ends(at::DUMMY);
        let set = next_bits[16..80].iter().fold(AB::Expr::ZERO, |sum, &bit| sum + bit);
        builder.assert_eq(set.clone() * row[at::SET], row[at::HAS_VALUE]);
        builder.when(ends(at::NF)).assert_one(row[at::HAS_VALUE]);
        builder.when(ends(at::DUMMY)).assert_zero(set);
        // One `rho` for the nullifier and the commitment: the second half of one block, bytes 13 to 76 of the next.
        for byte in 0..64 {
            let (nf, cm) = (&bits[8 * (64 + byte)..][..8], &next_bits[8 * (13 + byte)..][..8]);
            builder.when(nullified.clone()).assert_eq(number(nf), number(cm));
        }
        for limb in 0..LIMBS {
            let (left, right) = (number(&bits[16 * limb..][..16]), number(&bits[512 + 16 * limb..][..16]));
            let node = row[at::NODE + limb];
            builder.when(row[at::IN_TREE]).assert_eq(node, left.clone() + (right - left) * row[at::RIGHT]);
            builder.when(nullified.clone()).assert_eq(out(limb), public[limb]);
            builder
                .when(ends(at::CM_END) + ends(at::IN_TREE) - ends(at::TOP))
                .assert_eq(out(limb), next[at::NODE + limb]);
            builder.when(ends(at::TOP)).assert_eq(out(limb), public[LIMBS + limb]);
        }
        order(builder);
    }
}

/// The order of the hashes, and the count of the tree's.
fn order<AB: AirBuilder>(builder: &mut AB) {
    let main = builder.main();
    let (row, next) = (main.current_slice(), main.next_slice());
    let keccak: &KeccakCols<AB::Var> = row[..NUM_KECCAK_COLS].borrow();
    let last: AB::Expr = keccak.step_flags[NUM_ROUNDS - 1].into();
    let not_last = AB::Expr::ONE - last.clone();

    // The order of the hashes: `inner`, a nullifier of one kind or the other, the commitment, then tree nodes up to
    // the root, and nothing after.
    let then = [
        (next[at::INNER].into(), AB::Expr::ZERO),
        (next[at::INNER_END].into(), row[at::INNER].into()),
        (next[at::NF] + next[at::DUMMY], row[at::INNER_END].into()),
        (next[at::CM].into(), row[at::NF] + row[at::DUMMY]),
        (next[at::CM_END].into(), row[at::CM].into()),
        (next[at::IN_TREE].into(), row[at::CM_END] + row[at::IN_TREE] - row[at::TOP]),
    ];
    for (kind, follows) in then {
        builder.when(last.clone()).assert_eq(kind, follows);
    }
    for kind in at::INNER..at::WIDTH {
        builder.when_first_row().assert_eq(row[kind], AB::Expr::from_bool(kind == at::INNER));
        builder.when_transition().when(not_last.clone()).assert_eq(next[kind], row[kind]);
    }
    builder.assert_bool(row[at::NF]);
    builder.assert_bool(row[at::DUMMY]);
    // One node fewer after each of the tree's permutations; the root is the node with one to go.
    let to_go: AB::Expr = row[at::TO_GO].into();
    builder.when_first_row().assert_eq(to_go.clone(), AB::Expr::from_usize(DEPTH));
    builder.when_transition().assert_eq(next[at::TO_GO], to_go.clone() - last.clone() * row[at::IN_TREE]);
    builder.assert_eq((to_go.clone() - AB::Expr::ONE) * row[at::INVERSE], AB::Expr::ONE - row[at::TOP]);
    builder.assert_zero((to_go - AB::Expr::ONE) * row[at::TOP]);
}

/// One permutation of the trace: what goes in, the bits beside it, and its place among the tree's.
struct Step {
    input: [u64; 25],
    bits: [u8; RATE],
    /// The bits of its last row, where they are not `bits`.
    last: Option<[u8; RATE]>,
    kind: Option<usize>,
    right: bool,
}

/// What the spender of a note knows about it.
pub struct Witness {
    /// The spender's nullifier key.
    pub nk: Digest,
    /// Amount in smallest units.
    pub value: u64,
    /// The note's `rho`.
    pub rho: Digest,
    /// The owner tag the note was paid to.
    pub owner: Digest,
    /// The note's randomness.
    pub r: Digest,
    /// The note's lock as `inner` takes it.
    pub lock: [u8; LOCK],
    /// Where the note's commitment sits in the tree.
    pub position: u64,
    /// The siblings from that leaf up to the anchor.
    pub path: [Digest; DEPTH],
}

/// The trace of spending the note of `witness`, its nullifier, and the root its path leads to: the one `tree::holds`
/// accepts.
pub fn trace(witness: &Witness) -> (RowMajorMatrix<Goldilocks>, Digest, Digest) {
    let fresh = |kind, state, block: &[u8; RATE], right| Step {
        input: absorb(state, block),
        bits: *block,
        last: None,
        kind: Some(kind),
        right,
    };
    let pair = |kind, tag, a: &Digest, b: &Digest, right| {
        fresh(kind, pair_start(tag), &fill(&pair_block(), &mut a.iter().chain(b)), right)
    };
    let two = |kind, tag, blocks: [Layout; 2], message: &[u8]| {
        let mut message = message.iter();
        let mut first = fresh(kind, hash_start(tag), &fill(&blocks[0], &mut message), false);
        let state = KeccakF {}.permute(first.input);
        first.last = Some(rate(&state));
        let input = absorb(state, &fill(&blocks[1], &mut message));
        [first, Step { input, bits: rate(&input), last: None, kind: Some(kind + 1), right: false }]
    };
    let inner = two(
        at::INNER,
        Tag::Inner,
        [inner_block(), inner_end_block()],
        &[&witness.owner[..], &witness.r, &witness.lock].concat(),
    );
    let inner_is = digest(&inner[1].input);
    let cm = two(
        at::CM,
        Tag::Cm,
        [cm_block(), cm_end_block()],
        &[&witness.value.to_le_bytes()[..], &witness.rho, &inner_is].concat(),
    );
    let (kind, tag) = if witness.value == 0 { (at::DUMMY, Tag::Dummy) } else { (at::NF, Tag::Nf) };
    let nf = pair(kind, tag, &witness.nk, &witness.rho, false);

    let (nullifier, mut node) = (digest(&nf.input), digest(&cm[1].input));
    let [inner, inner_end] = inner;
    let [cm, cm_end] = cm;
    let mut steps = vec![inner, inner_end, nf, cm, cm_end];
    for (level, sibling) in witness.path.iter().enumerate() {
        let right = witness.position >> level & 1 == 1;
        let (a, b) = if right { (sibling, &node) } else { (&node, sibling) };
        steps.push(pair(at::IN_TREE, Tag::Node, a, b, right));
        node = digest(&steps[BEFORE + level].input);
    }
    steps.push(Step { input: [0; 25], bits: [0; RATE], last: None, kind: None, right: false });

    let keccak = generate_trace_rows::<Goldilocks>(steps.iter().map(|step| step.input).collect(), 0);
    let mut values = Vec::with_capacity(ROWS * at::WIDTH);
    for (row, i) in keccak.values.chunks(NUM_KECCAK_COLS).zip(0..) {
        let (index, step) = (i / NUM_ROUNDS, &steps[(i / NUM_ROUNDS).min(steps.len() - 1)]);
        let bits = step.last.filter(|_| i % NUM_ROUNDS == NUM_ROUNDS - 1).unwrap_or(step.bits);
        let to_go = Goldilocks::from_usize(DEPTH - index.saturating_sub(BEFORE).min(DEPTH));
        values.extend_from_slice(row);
        values.extend(bits.iter().flat_map(|byte| (0..8).map(move |i| Goldilocks::from_u8(byte >> i & 1))));
        values.push(Goldilocks::from_bool(step.right));
        values
            .extend(limbs(bits[if step.right { 64.. } else { 0.. }].first_chunk().expect("a block holds two digests")));
        values.extend([to_go, (to_go - Goldilocks::ONE).try_inverse().unwrap_or_default()]);
        values.push(Goldilocks::from_bool(index == BEFORE + DEPTH - 1));
        values.extend(limbs(&inner_is));
        values.push(Goldilocks::from_bool(step.kind == Some(at::CM) && step.last.is_some() && bits != step.bits));
        let has_value = step.kind == Some(at::NF) && i % NUM_ROUNDS == NUM_ROUNDS - 1;
        let set = Goldilocks::from_u32(witness.value.count_ones()).try_inverse().filter(|_| has_value);
        values.extend([Goldilocks::from_bool(has_value), set.unwrap_or_default()]);
        values.extend((at::INNER..at::WIDTH).map(|kind| Goldilocks::from_bool(step.kind == Some(kind))));
    }
    (RowMajorMatrix::new(values, at::WIDTH), nullifier, node)
}

/// A digest as the numbers the constraints take it as.
pub fn limbs(digest: &Digest) -> impl Iterator<Item = Goldilocks> {
    digest.as_chunks::<2>().0.iter().map(|&limb| Goldilocks::from_u16(u16::from_le_bytes(limb)))
}

/// The block `layout` describes, with the next of the witness's bytes in its free places.
fn fill<'a>(layout: &Layout, witness: &mut impl Iterator<Item = &'a u8>) -> [u8; RATE] {
    layout.map(|byte| byte.unwrap_or_else(|| *witness.next().expect("the witness fills the block")))
}

/// `state` with `block` mixed into its rate by XOR.
fn absorb(mut state: [u64; 25], block: &[u8; RATE]) -> [u64; 25] {
    for (lane, bytes) in state.iter_mut().zip(block.as_chunks::<8>().0) {
        *lane ^= u64::from_le_bytes(*bytes);
    }
    state
}

/// The rate of `state` as bytes.
fn rate(state: &[u64; 25]) -> [u8; RATE] {
    *state.map(u64::to_le_bytes).as_flattened().first_chunk().expect("a state holds its rate")
}

/// What a hash gives when `input` is its last permutation's.
fn digest(input: &[u64; 25]) -> Digest {
    *rate(&KeccakF {}.permute(*input)).first_chunk().expect("the rate holds a digest")
}

/// Shows Plonky3's Keccak constraints their own columns, the first of each row, and nothing else.
struct Keccak<'a, AB>(&'a mut AB);

#[derive(Clone)]
struct Head<W>(W);

impl<T, W: WindowAccess<T>> WindowAccess<T> for Head<W> {
    fn current_slice(&self) -> &[T] {
        &self.0.current_slice()[..NUM_KECCAK_COLS]
    }

    fn next_slice(&self) -> &[T] {
        &self.0.next_slice()[..NUM_KECCAK_COLS]
    }
}

impl<AB: AirBuilder> AirBuilder for Keccak<'_, AB> {
    type F = AB::F;
    type Expr = AB::Expr;
    type Var = AB::Var;
    type PreprocessedWindow = AB::PreprocessedWindow;
    type MainWindow = Head<AB::MainWindow>;
    type PublicVar = AB::PublicVar;
    type PeriodicVar = AB::PeriodicVar;

    fn main(&self) -> Self::MainWindow {
        Head(self.0.main())
    }

    fn preprocessed(&self) -> &Self::PreprocessedWindow {
        self.0.preprocessed()
    }

    fn is_first_row(&self) -> Self::Expr {
        self.0.is_first_row()
    }

    fn is_last_row(&self) -> Self::Expr {
        self.0.is_last_row()
    }

    fn is_transition(&self) -> Self::Expr {
        self.0.is_transition()
    }

    fn assert_zero<I: Into<Self::Expr>>(&mut self, x: I) {
        self.0.assert_zero(x);
    }

    fn public_values(&self) -> &[Self::PublicVar] {
        self.0.public_values()
    }

    fn periodic_values(&self) -> &[Self::PeriodicVar] {
        self.0.periodic_values()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hash::{hash, pair};
    use p3_air::check_all_constraints;

    /// The first row of each hash, and the last row of the tree's last permutation.
    const INNER_END: usize = NUM_ROUNDS;
    const NF: usize = 2 * NUM_ROUNDS;
    const CM: usize = 3 * NUM_ROUNDS;
    const CM_END: usize = 4 * NUM_ROUNDS;
    const NODE: usize = BEFORE * NUM_ROUNDS;
    const TOP: usize = (BEFORE + DEPTH) * NUM_ROUNDS - 1;

    fn note() -> Witness {
        Witness {
            nk: [9; 64],
            value: 5_000_000_000,
            rho: [8; 64],
            owner: [7; 64],
            r: [6; 64],
            lock: [0; LOCK],
            position: 0b1011,
            path: std::array::from_fn(|level| [2 + u8::try_from(level).unwrap(); 64]),
        }
    }

    /// The rows of a trace that break a constraint, with `nf` and `root` public.
    fn broken(values: Vec<Goldilocks>, nf: &Digest, root: &Digest) -> Vec<usize> {
        let public: Vec<Goldilocks> = limbs(nf).chain(limbs(root)).collect();
        let report = check_all_constraints(&Input, &RowMajorMatrix::new(values, at::WIDTH), &public, None);
        let mut rows: Vec<usize> = report.failures.iter().map(|failure| failure.row).collect();
        rows.dedup();
        rows
    }

    #[test]
    fn the_trace_meets_the_constraints_with_the_hashes_the_coin_uses() {
        let note = Witness { lock: [5; LOCK], ..note() };
        let (trace, nf, root) = trace(&note);
        assert_eq!(nf, pair(Tag::Nf, &note.nk, &note.rho));
        let inner = hash(Tag::Inner, &[&note.owner, &note.r, &note.lock]);
        let cm = hash(Tag::Cm, &[&note.value.to_le_bytes(), &note.rho, &inner]);
        assert!(tree::holds(&root, &cm, note.position, &note.path));
        assert_eq!(broken(trace.values.clone(), &nf, &root), []);
        assert_eq!(broken(trace.values.clone(), &nf, &[0; 64]), [TOP], "the root is public");
        assert_eq!(broken(trace.values, &[0; 64], &root), [CM - 1], "the nullifier is public");
    }

    #[test]
    fn a_note_of_value_0_has_its_nullifier_under_its_own_tag() {
        let note = Witness { value: 0, ..note() };
        let (dummy, nf, root) = trace(&note);
        assert_eq!(nf, pair(Tag::Dummy, &note.nk, &note.rho));
        assert_eq!(broken(dummy.values.clone(), &nf, &root), []);
        // Each kind of nullifier beside the other's commitment fails where the two meet.
        let (worth, plain, _) = trace(&self::note());
        let (from, to) = (NF * at::WIDTH, CM * at::WIDTH);
        let mut values = dummy.values.clone();
        values[from..to].copy_from_slice(&worth.values[from..to]);
        assert_eq!(broken(values, &plain, &root), [CM - 1], "value 0 under the tag of a note with value");
        let mut values = worth.values;
        values[from..to].copy_from_slice(&dummy.values[from..to]);
        let rows = broken(values, &nf, &trace(&self::note()).2);
        assert_eq!(rows, [CM - 1], "a value under the tag of a note of value 0");
    }

    #[test]
    fn each_hash_takes_up_the_one_before() {
        // Two traces joined between permutations: all that is wrong is the join.
        let (a, nf, _) = trace(&note());
        let joined = |b: &Witness, at: usize| {
            let (b, _, root) = trace(b);
            let join = at * at::WIDTH;
            broken([&a.values[..join], &b.values[join..]].concat(), &nf, &root)
        };
        let path = std::array::from_fn(|level| [3 + u8::try_from(level).unwrap(); 64]);
        assert_eq!(joined(&Witness { path, ..note() }, NODE + 48), [NODE + 47], "a node and its parent");
        assert_eq!(
            joined(&Witness { lock: [1; LOCK], ..note() }, INNER_END),
            [INNER_END - 1],
            "the two blocks of inner"
        );
        assert_eq!(joined(&Witness { rho: [1; 64], ..note() }, CM), [CM - 1], "one rho in both");
        assert_eq!(joined(&Witness { value: 1, ..note() }, NODE), [NODE - 1], "cm and its leaf");
        // Another `inner` from the commitment on shows where the hashed one is kept and where it is absorbed.
        let rows = joined(&Witness { r: [1; 64], ..note() }, CM);
        assert_eq!(rows, [CM - 1], "inner is one value throughout");
    }

    #[test]
    fn the_commitment_absorbs_the_inner_that_was_hashed() {
        let (honest, nf, _) = trace(&note());
        let (other, _, root) = trace(&Witness { r: [1; 64], ..note() });
        // The other note's commitment and tree, with the honest `inner` kept beside them.
        let mut values = [&honest.values[..CM * at::WIDTH], &other.values[CM * at::WIDTH..]].concat();
        for row in CM..ROWS {
            let kept = row * at::WIDTH + at::INNER_IS;
            values[kept..kept + LIMBS].copy_from_slice(&honest.values[at::INNER_IS..][..LIMBS]);
        }
        let rows = broken(values, &nf, &root);
        assert_eq!(rows, (CM..CM_END).collect::<Vec<_>>(), "in both blocks: {rows:?}");
    }

    #[test]
    fn the_witness_cannot_be_bent() {
        let (trace, nf, root) = trace(&Witness { position: 1, ..note() });
        let bent = |row: usize, column: usize, to: u8| {
            let mut values = trace.values.clone();
            values[row * at::WIDTH + column] = Goldilocks::from_u8(to);
            broken(values, &nf, &root)
        };
        let flipped = |row: usize, bit: usize| {
            let column = at::BLOCK + bit;
            bent(row, column, 1 - u8::from(trace.values[row * at::WIDTH + column] == Goldilocks::ONE))
        };
        assert_eq!(bent(NODE, at::BLOCK + 700, 2), [NODE], "a block is bits");
        assert_eq!(flipped(NODE, 0), [NODE], "and is what is hashed");
        assert_eq!(flipped(NF + 5, 3), [NF + 5], "in the nullifier");
        assert_eq!(flipped(5, 8 * 3), [5], "in inner");
        assert_eq!(flipped(INNER_END + 5, 8), [INNER_END + 5], "and in its second block");
        assert_eq!(flipped(INNER_END, 0), [INNER_END - 1, INNER_END], "whose fixed bytes are the hash's");
        assert_eq!(flipped(CM + 5, 8 * 2), [CM + 5], "in the commitment");
        assert_eq!(flipped(CM_END + 5, 8 * 20), [CM_END + 5], "and in its second block");
        assert_eq!(flipped(CM_END, 8 * 9), [CM_END - 1, CM_END], "whose fixed bytes are the hash's");
        assert_eq!(flipped(CM_END - 1, 8 * 20), [CM_END - 1], "on the output of the first");
        assert_eq!(bent(CM_END - 1, at::JOIN, 0), [CM_END - 1], "which is where the two join");
        assert_eq!(bent(NODE, at::RIGHT, 0), [NODE], "the side picks the child");
        assert_eq!(bent(NODE, at::RIGHT, 2), [NODE], "and is a bit");
        assert_eq!(bent(0, at::TO_GO, 39), [0], "all forty nodes are hashed");
        assert_eq!(bent(NODE + 100, at::TOP, 1), [NODE + 100], "the root is the last of them");
        assert_eq!(bent(TOP, at::TOP, 0), [TOP], "and cannot be skipped");
        assert_eq!(bent(0, at::INNER, 0), [0], "inner comes first");
        assert_eq!(bent(NF + 3, at::NF, 0), [NF + 2, NF + 3], "then the nullifier");
        assert_eq!(bent(NF + 3, at::DUMMY, 1), [NF + 2, NF + 3], "of one kind");
        assert_eq!(bent(CM - 1, at::HAS_VALUE, 0), [CM - 1], "the one its value calls for");
        assert_eq!(bent(CM + 3, at::CM, 0), [CM + 2, CM + 3], "then the commitment");
        assert_eq!(bent(NODE + 3, at::IN_TREE, 0), [NODE + 2, NODE + 3], "then the tree");
        assert_eq!(bent(TOP + 1, at::IN_TREE, 1), [TOP, TOP + 1], "and nothing after the root");
    }
}

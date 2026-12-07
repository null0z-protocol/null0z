//! One input of a spend as constraints (spec: "Transaction and spend circuit", steps 2 to 4): its nullifier, its
//! commitment and the commitment's place in the tree.
//!
//! The trace is a run of Keccak-f[1600] permutations, 24 rows each on Plonky3's Keccak constraints: one for the
//! nullifier (`hash::pair`), two for the commitment (`hash::hash` of 147 bytes), then one for each of the 40 tree
//! nodes. Beside them a row holds the block being absorbed as bits, since a sponge XORs it into its state; which
//! hash the permutation belongs to; and, in the tree, the side the path comes in by and the nodes left. The rows
//! after the root hash on, tied to nothing.
//!
//! Still open here: `inner` is the witness's to choose (the owner tag and the lock come next), and the nullifier
//! is the plain one, of a note that has value and no lock.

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

/// Rows of the trace: the power of two that holds an input's 43 permutations.
pub const ROWS: usize = 2048;
/// Numbers a digest is to the constraints: 16 bits each.
pub const LIMBS: usize = 32;
/// Bytes a permutation absorbs: SHAKE256's rate.
const RATE: usize = 136;
/// Permutations before the tree's: the nullifier's and the commitment's two.
const BEFORE: usize = 3;

/// The columns after Keccak's.
#[rustfmt::skip]
mod at {
    use super::{LIMBS, NUM_KECCAK_COLS, RATE};
    /// The block being absorbed, as bits. On the last row of the commitment's first permutation: its output.
    pub const BLOCK:   usize = NUM_KECCAK_COLS;
    /// Whether the path comes in as the right child: a bit of the note's position.
    pub const RIGHT:   usize = BLOCK + 8 * RATE;
    /// The child the path comes in by.
    pub const NODE:    usize = RIGHT + 1;
    /// Tree nodes still to hash, this one counted.
    pub const TO_GO:   usize = NODE + LIMBS;
    /// What shows `TO_GO - 1` is not zero.
    pub const INVERSE: usize = TO_GO + 1;
    /// Whether this node is the root.
    pub const TOP:     usize = INVERSE + 1;
    /// Whether the permutation is the nullifier's.
    pub const NF:      usize = TOP + 1;
    /// Whether it is the commitment's first.
    pub const CM:      usize = NF + 1;
    /// Whether it is the commitment's second.
    pub const CM_END:  usize = CM + 1;
    /// Whether it is a tree node's.
    pub const IN_TREE: usize = CM_END + 1;
    /// Columns in all.
    pub const WIDTH:   usize = IN_TREE + 1;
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
        let ends = |kind: usize| last.clone() * row[kind];
        let out = |limb: usize| keccak.a_prime_prime_prime(limb / 20, limb / 4 % 5, limb % 4);

        for &bit in &row[at::BLOCK..=at::RIGHT] {
            builder.assert_bool(bit);
        }
        // A hash's first permutation takes the state its tag gives with the block XORed in: a bit kept or flipped.
        // The commitment's last row is left out: there the bits are its output, for the next block to be XORed into.
        let starts = [
            (row[at::NF].into(), pair_start(Tag::Nf), pair_block()),
            (row[at::CM] * (AB::Expr::ONE - last.clone()), hash_start(Tag::Cm), cm_block()),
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
        // The commitment's second permutation takes the first's output with the rest of the message XORed in. Its
        // bits are that state: where the hash fixes the message they are the output's, kept or flipped, and where
        // the witness chooses it they are free.
        for limb in 0..100 {
            let (lane, input) = (limb / 4, after.preimage[limb / 20][limb / 4 % 5][limb % 4]);
            if 8 * lane < RATE {
                let limb_bits = 16 * limb..16 * limb + 16;
                builder.when(ends(at::CM)).assert_eq(out(limb), number(&bits[limb_bits.clone()]));
                builder
                    .when(row[at::CM_END])
                    .assert_eq(keccak.preimage[lane / 5][lane % 5][limb % 4], number(&bits[limb_bits]));
            } else {
                builder.when(ends(at::CM)).assert_eq(out(limb), input);
            }
        }
        for (at, byte) in
            cm_end_block().iter().enumerate().flat_map(|(i, byte)| (0..8).map(move |bit| (8 * i + bit, byte)))
        {
            if let Some(byte) = byte {
                let kept: AB::Expr = bits[at].into();
                let mixed = if byte >> (at % 8) & 1 == 1 { AB::Expr::ONE - kept } else { kept };
                builder.when(ends(at::CM)).assert_eq(next_bits[at], mixed);
            }
        }
        // One `rho` for the nullifier and the commitment: the second half of one block, bytes 13 to 76 of the next.
        for byte in 0..64 {
            let (nf, cm) = (&bits[8 * (64 + byte)..][..8], &next_bits[8 * (13 + byte)..][..8]);
            builder.when(ends(at::NF)).assert_eq(number(nf), number(cm));
        }
        for limb in 0..LIMBS {
            let (left, right) = (number(&bits[16 * limb..][..16]), number(&bits[512 + 16 * limb..][..16]));
            let node = row[at::NODE + limb];
            builder.when(row[at::IN_TREE]).assert_eq(node, left.clone() + (right - left) * row[at::RIGHT]);
            builder.when(ends(at::NF)).assert_eq(out(limb), public[limb]);
            builder
                .when(ends(at::CM_END) + ends(at::IN_TREE) - ends(at::TOP))
                .assert_eq(out(limb), next[at::NODE + limb]);
            builder.when(ends(at::TOP)).assert_eq(out(limb), public[LIMBS + limb]);
        }
        // The order of the hashes: nullifier, commitment, then tree nodes up to the root, and nothing after.
        let then = [
            (at::NF, AB::Expr::ZERO),
            (at::CM, row[at::NF].into()),
            (at::CM_END, row[at::CM].into()),
            (at::IN_TREE, row[at::CM_END] + row[at::IN_TREE] - row[at::TOP]),
        ];
        for (kind, follows) in then {
            builder.when_first_row().assert_eq(row[kind], AB::Expr::from_bool(kind == at::NF));
            builder.when_transition().when(AB::Expr::ONE - last.clone()).assert_eq(next[kind], row[kind]);
            builder.when(last.clone()).assert_eq(next[kind], follows);
        }
        // One node fewer after each of the tree's permutations; the root is the node with one to go.
        let to_go: AB::Expr = row[at::TO_GO].into();
        builder.when_first_row().assert_eq(to_go.clone(), AB::Expr::from_usize(DEPTH));
        builder.when_transition().assert_eq(next[at::TO_GO], to_go.clone() - ends(at::IN_TREE));
        builder.assert_eq((to_go.clone() - AB::Expr::ONE) * row[at::INVERSE], AB::Expr::ONE - row[at::TOP]);
        builder.assert_zero((to_go - AB::Expr::ONE) * row[at::TOP]);
    }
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

/// The trace of spending the note `(value, rho, inner)`, committed at `position` with `path`, by the owner of `nk`;
/// the nullifier; and the root the path leads to, the one `tree::holds` accepts.
pub fn trace(
    nk: &Digest,
    value: u64,
    rho: &Digest,
    inner: &Digest,
    position: u64,
    path: &[Digest; DEPTH],
) -> (RowMajorMatrix<Goldilocks>, Digest, Digest) {
    let fresh = |kind, state, block: &[u8; RATE], right| Step {
        input: absorb(state, block),
        bits: *block,
        last: None,
        kind: Some(kind),
        right,
    };
    let pair = |kind, tag, a: &Digest, b: &Digest, right| {
        fresh(kind, pair_start(tag), &fill(&pair_block(), &[&a[..], b].concat()), right)
    };
    let nf = pair(at::NF, Tag::Nf, nk, rho, false);
    let mut cm = fresh(
        at::CM,
        hash_start(Tag::Cm),
        &fill(&cm_block(), &[&value.to_le_bytes()[..], rho, &inner[..56]].concat()),
        false,
    );
    let state = KeccakF {}.permute(cm.input);
    cm.last = Some(rate(&state));
    let input = absorb(state, &fill(&cm_end_block(), &inner[56..]));
    let cm_end = Step { input, bits: rate(&input), last: None, kind: Some(at::CM_END), right: false };

    let (nullifier, mut node) = (digest(&nf.input), digest(&cm_end.input));
    let mut steps = vec![nf, cm, cm_end];
    for (level, sibling) in path.iter().enumerate() {
        let right = position >> level & 1 == 1;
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
        values.extend((at::NF..at::WIDTH).map(|kind| Goldilocks::from_bool(step.kind == Some(kind))));
    }
    (RowMajorMatrix::new(values, at::WIDTH), nullifier, node)
}

/// A digest as the numbers the constraints take it as.
pub fn limbs(digest: &Digest) -> impl Iterator<Item = Goldilocks> {
    digest.as_chunks::<2>().0.iter().map(|&limb| Goldilocks::from_u16(u16::from_le_bytes(limb)))
}

/// The block `layout` describes, with the witness's bytes in its free places.
fn fill(layout: &Layout, witness: &[u8]) -> [u8; RATE] {
    let mut witness = witness.iter();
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

    const NK: Digest = [9; 64];
    const RHO: Digest = [8; 64];
    const INNER: Digest = [7; 64];
    const VALUE: u64 = 5_000_000_000;
    /// The last row of the tree's last permutation.
    const TOP: usize = (BEFORE + DEPTH) * NUM_ROUNDS - 1;

    fn path(first: u8) -> [Digest; DEPTH] {
        std::array::from_fn(|level| [first + u8::try_from(level).unwrap(); 64])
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
        let (trace, nf, root) = trace(&NK, VALUE, &RHO, &INNER, 0b1011, &path(2));
        assert_eq!(nf, pair(Tag::Nf, &NK, &RHO));
        let cm = hash(Tag::Cm, &[&VALUE.to_le_bytes(), &RHO, &INNER]);
        assert!(tree::holds(&root, &cm, 0b1011, &path(2)));
        assert_eq!(broken(trace.values.clone(), &nf, &root), []);
        assert_eq!(broken(trace.values.clone(), &nf, &[0; 64]), [TOP], "the root is public");
        assert_eq!(broken(trace.values, &[0; 64], &root), [NUM_ROUNDS - 1], "the nullifier is public");
    }

    #[test]
    fn each_hash_takes_up_the_one_before() {
        // Two traces joined between permutations: all that is wrong is the join.
        let joined = |a: &[Goldilocks], b: &[Goldilocks], after: usize| {
            let join = after * NUM_ROUNDS * at::WIDTH;
            [&a[..join], &b[join..]].concat()
        };
        let (a, nf, _) = trace(&NK, VALUE, &RHO, &INNER, 0, &path(2));
        let (b, _, root) = trace(&NK, VALUE, &RHO, &INNER, 0, &path(3));
        assert_eq!(broken(joined(&a.values, &b.values, 8), &nf, &root), [8 * NUM_ROUNDS - 1], "a node and its parent");
        let (b, _, root) = trace(&NK, VALUE, &[1; 64], &INNER, 0, &path(2));
        assert_eq!(broken(joined(&a.values, &b.values, 1), &nf, &root), [NUM_ROUNDS - 1], "one rho in both");
        let (b, _, root) = trace(&NK, VALUE, &RHO, &[1; 64], 0, &path(2));
        assert_eq!(broken(joined(&a.values, &b.values, 2), &nf, &root), [2 * NUM_ROUNDS - 1], "the two blocks of cm");
        let (b, _, root) = trace(&NK, VALUE + 1, &RHO, &INNER, 0, &path(2));
        assert_eq!(broken(joined(&a.values, &b.values, 3), &nf, &root), [3 * NUM_ROUNDS - 1], "cm and its leaf");
    }

    #[test]
    fn the_witness_cannot_be_bent() {
        let (trace, nf, root) = trace(&NK, VALUE, &RHO, &INNER, 1, &path(2));
        let bent = |row: usize, column: usize, to: u8| {
            let mut values = trace.values.clone();
            values[row * at::WIDTH + column] = Goldilocks::from_u8(to);
            broken(values, &nf, &root)
        };
        let flipped = |row: usize, bit: usize| {
            let column = at::BLOCK + bit;
            bent(row, column, 1 - u8::from(trace.values[row * at::WIDTH + column] == Goldilocks::ONE))
        };
        let (cm, cm_end, node) = (NUM_ROUNDS, 2 * NUM_ROUNDS, 4 * NUM_ROUNDS);
        assert_eq!(bent(node, at::BLOCK + 700, 2), [node], "a block is bits");
        assert_eq!(flipped(node, 0), [node], "and is what is hashed");
        assert_eq!(flipped(5, 3), [5], "in the nullifier");
        assert_eq!(flipped(cm + 5, 8 * 2), [cm + 5], "in the commitment");
        assert_eq!(flipped(cm_end + 5, 0), [cm_end + 5], "and in its second block");
        assert_eq!(flipped(cm_end, 8 * 9), [cm_end - 1, cm_end], "whose fixed bytes are the hash's");
        assert_eq!(flipped(cm_end - 1, 0), [cm_end - 1], "on the output of the first");
        assert_eq!(bent(node, at::RIGHT, 1), [node], "the side picks the child");
        assert_eq!(bent(node, at::RIGHT, 2), [node], "and is a bit");
        assert_eq!(bent(0, at::TO_GO, 39), [0], "all forty nodes are hashed");
        assert_eq!(bent(node + 100, at::TOP, 1), [node + 100], "the root is the last of them");
        assert_eq!(bent(TOP, at::TOP, 0), [TOP], "and cannot be skipped");
        assert_eq!(bent(0, at::NF, 0), [0], "the nullifier comes first");
        assert_eq!(bent(cm + 3, at::CM, 0), [cm + 2, cm + 3], "then the commitment");
        assert_eq!(bent(node + 3, at::IN_TREE, 0), [node + 2, node + 3], "then the tree");
        assert_eq!(bent(TOP + 1, at::IN_TREE, 1), [TOP, TOP + 1], "and nothing after the root");
    }
}

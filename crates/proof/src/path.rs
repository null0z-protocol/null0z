//! Membership in the commitment tree as constraints: `tree::holds`, the path check of the spend statement (spec:
//! "Transaction and spend circuit", step 3).
//!
//! Every tree node is one Keccak-f[1600] permutation (`hash::pair`), 24 rows on Plonky3's Keccak constraints. Beside
//! them a row holds the node's two children as bits, since cSHAKE XORs them into a constant state; which child the
//! path came in by; and how many nodes are left. The rows after the root hash on, tied to nothing.

use std::borrow::Borrow;

use hash::{Digest, Tag, pair, pair_start};
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing};
use p3_goldilocks::Goldilocks;
use p3_keccak_air::{KeccakAir, KeccakCols, NUM_KECCAK_COLS, NUM_ROUNDS, generate_trace_rows};
use p3_matrix::dense::RowMajorMatrix;
use tree::DEPTH;

/// Rows of the trace: the power of two that holds the tree's 40 nodes.
pub const ROWS: usize = 1024;
/// Numbers a digest is to the constraints: 16 bits each.
pub const LIMBS: usize = 32;

/// The columns after Keccak's.
#[rustfmt::skip]
mod at {
    use super::{LIMBS, NUM_KECCAK_COLS};
    /// The node's children as bits: 512 of the left, 512 of the right.
    pub const CHILDREN: usize = NUM_KECCAK_COLS;
    /// Whether the path comes in as the right child: a bit of the note's position.
    pub const RIGHT:    usize = CHILDREN + 1024;
    /// The child the path comes in by.
    pub const NODE:     usize = RIGHT + 1;
    /// Nodes still to hash, this one counted.
    pub const TO_GO:    usize = NODE + LIMBS;
    /// What shows `TO_GO - 1` is not zero.
    pub const INVERSE:  usize = TO_GO + 1;
    /// Whether this node is the root.
    pub const TOP:      usize = INVERSE + 1;
    /// Columns in all.
    pub const WIDTH:    usize = TOP + 1;
}

/// The constraints. Public values: `cm` then the root, as limbs.
pub struct Path;

impl<F> BaseAir<F> for Path {
    fn width(&self) -> usize {
        at::WIDTH
    }

    fn num_public_values(&self) -> usize {
        2 * LIMBS
    }
}

impl<AB: AirBuilder> Air<AB> for Path {
    fn eval(&self, builder: &mut AB) {
        KeccakAir {}.eval(&mut Keccak(builder));
        let main = builder.main();
        let (row, next) = (main.current_slice(), main.next_slice());
        let keccak: &KeccakCols<AB::Var> = row[..NUM_KECCAK_COLS].borrow();
        let public = builder.public_values().to_vec();
        let last_round = keccak.step_flags[NUM_ROUNDS - 1];
        let number = |bits: &[AB::Var]| bits.iter().rev().fold(AB::Expr::ZERO, |sum, &bit| sum.double() + bit);

        for &bit in &row[at::CHILDREN..=at::RIGHT] {
            builder.assert_bool(bit);
        }
        // What Keccak permutes is the starting state with the children XORed in: a bit kept or flipped.
        for (lane, start) in start().into_iter().enumerate() {
            for limb in 0..4 {
                let flips = start >> (16 * limb);
                let input = if lane < 16 {
                    let bits = &row[at::CHILDREN + 64 * lane + 16 * limb..][..16];
                    (0..16).rev().fold(AB::Expr::ZERO, |sum, i| {
                        sum.double() + if flips >> i & 1 == 1 { AB::Expr::ONE - bits[i] } else { bits[i].into() }
                    })
                } else {
                    AB::Expr::from_u64(flips & 0xffff)
                };
                builder.assert_eq(keccak.preimage[lane / 5][lane % 5][limb], input);
            }
        }
        for limb in 0..LIMBS {
            let children = &row[at::CHILDREN + 16 * limb..];
            let (left, right) = (number(&children[..16]), number(&children[512..][..16]));
            let (node, out) = (row[at::NODE + limb], keccak.a_prime_prime_prime(limb / 20, limb / 4 % 5, limb % 4));
            builder.assert_eq(node, left.clone() + (right - left) * row[at::RIGHT]);
            builder.when_first_row().assert_eq(node, public[limb]);
            builder.when_transition().when(last_round).assert_eq(out, next[at::NODE + limb]);
            builder.when(last_round).when(row[at::TOP]).assert_eq(out, public[LIMBS + limb]);
        }
        // One node fewer after each permutation; the root is the node with one to go.
        let to_go: AB::Expr = row[at::TO_GO].into();
        builder.when_first_row().assert_eq(to_go.clone(), AB::Expr::from_usize(DEPTH));
        builder.when_transition().assert_eq(next[at::TO_GO], to_go.clone() - last_round);
        builder.assert_eq((to_go.clone() - AB::Expr::ONE) * row[at::INVERSE], AB::Expr::ONE - row[at::TOP]);
        builder.assert_zero((to_go - AB::Expr::ONE) * row[at::TOP]);
    }
}

/// The trace of `cm` at `position` with its `path`, and the root it leads to: the one `tree::holds` accepts.
pub fn trace(cm: &Digest, position: u64, path: &[Digest; DEPTH]) -> (RowMajorMatrix<Goldilocks>, Digest) {
    let mut node = *cm;
    let nodes: Vec<(Digest, Digest, bool)> = (0..ROWS.div_ceil(NUM_ROUNDS))
        .map(|level| {
            let right = level < DEPTH && position >> level & 1 == 1;
            let sibling = path.get(level).copied().unwrap_or([0; 64]);
            let (a, b) = if right { (sibling, node) } else { (node, sibling) };
            node = pair(Tag::Node, &a, &b);
            (a, b, right)
        })
        .collect();
    let states = nodes.iter().map(|(a, b, _)| {
        let mut state = start();
        for (lane, bytes) in state.iter_mut().zip([*a, *b].as_flattened().as_chunks::<8>().0) {
            *lane ^= u64::from_le_bytes(*bytes);
        }
        state
    });
    let keccak = generate_trace_rows::<Goldilocks>(states.collect(), 0);
    let mut values = Vec::with_capacity(ROWS * at::WIDTH);
    for (row, level) in keccak.values.chunks(NUM_KECCAK_COLS).zip((0..ROWS).map(|i| i / NUM_ROUNDS)) {
        let (a, b, right) = &nodes[level];
        let to_go = Goldilocks::from_usize(DEPTH) - Goldilocks::from_usize(level);
        values.extend_from_slice(row);
        values.extend(a.iter().chain(b).flat_map(|byte| (0..8).map(move |i| Goldilocks::from_u8(byte >> i & 1))));
        values.push(Goldilocks::from_bool(*right));
        values.extend(limbs(if *right { b } else { a }));
        values.extend([to_go, (to_go - Goldilocks::ONE).try_inverse().unwrap_or_default()]);
        values.push(Goldilocks::from_bool(level == DEPTH - 1));
    }
    let (a, b, _) = &nodes[DEPTH - 1];
    (RowMajorMatrix::new(values, at::WIDTH), pair(Tag::Node, a, b))
}

/// A digest as the numbers the constraints take it as.
pub fn limbs(digest: &Digest) -> impl Iterator<Item = Goldilocks> {
    digest.as_chunks::<2>().0.iter().map(|&limb| Goldilocks::from_u16(u16::from_le_bytes(limb)))
}

/// The state a node's permutation starts from, cSHAKE's padding after the two children included.
fn start() -> [u64; 25] {
    let mut state = pair_start(Tag::Node);
    state[16] ^= 0x8000_0000_0000_0004;
    state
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
    use p3_air::check_all_constraints;

    const CM: Digest = [1; 64];

    fn path(first: u8) -> [Digest; DEPTH] {
        std::array::from_fn(|level| [first + u8::try_from(level).unwrap(); 64])
    }

    /// The rows of a trace that break a constraint, with `CM` and `root` public.
    fn broken(values: Vec<Goldilocks>, root: &Digest) -> Vec<usize> {
        let public: Vec<Goldilocks> = limbs(&CM).chain(limbs(root)).collect();
        let report = check_all_constraints(&Path, &RowMajorMatrix::new(values, at::WIDTH), &public, None);
        let mut rows: Vec<usize> = report.failures.iter().map(|failure| failure.row).collect();
        rows.dedup();
        rows
    }

    #[test]
    fn the_trace_meets_the_constraints_with_the_root_the_tree_has() {
        let (trace, root) = trace(&CM, 0b1011, &path(2));
        assert!(tree::holds(&root, &CM, 0b1011, &path(2)));
        assert_eq!(broken(trace.values.clone(), &root), []);
        assert_eq!(broken(trace.values, &[0; 64]), [DEPTH * NUM_ROUNDS - 1], "the root is public");
        let (other, root) = super::trace(&[2; 64], 0b1011, &path(2));
        assert_eq!(broken(other.values, &root), [0], "the commitment is public");
    }

    #[test]
    fn each_node_is_the_hash_of_the_one_below() {
        // Two traces that part at the first sibling, joined after five nodes: all that is wrong is the join.
        let ((a, _), (b, root)) = (trace(&CM, 0, &path(2)), trace(&CM, 0, &path(3)));
        let join = 5 * NUM_ROUNDS * at::WIDTH;
        assert_eq!(broken([&a.values[..join], &b.values[join..]].concat(), &root), [5 * NUM_ROUNDS - 1]);
    }

    #[test]
    fn the_witness_cannot_be_bent() {
        let (trace, root) = trace(&CM, 1, &path(2));
        let bent = |row: usize, column: usize, to: u8| {
            let mut values = trace.values.clone();
            values[row * at::WIDTH + column] = Goldilocks::from_u8(to);
            broken(values, &root)
        };
        assert_eq!(bent(48, at::CHILDREN + 700, 2), [48], "children are bits");
        assert_eq!(
            bent(48, at::CHILDREN, 1 - u8::from(trace.values[48 * at::WIDTH + at::CHILDREN] == Goldilocks::ONE)),
            [48],
            "and are what is hashed"
        );
        assert_eq!(bent(0, at::RIGHT, 0), [0], "the side picks the child");
        assert_eq!(bent(0, at::RIGHT, 2), [0], "and is a bit");
        assert_eq!(bent(0, at::TO_GO, 39), [0], "all forty nodes are hashed");
        assert_eq!(bent(100, at::TOP, 1), [100], "the root is the last of them");
        assert_eq!(bent(DEPTH * NUM_ROUNDS - 1, at::TOP, 0), [DEPTH * NUM_ROUNDS - 1], "and cannot be skipped");
    }
}

//! A salted tree that does not hold its leaves. The codeword under it is made a coset at a time, hashed and
//! dropped, and the cosets its openings lie in are made again, as are the salts. Held are the codeword's message,
//! the salts' seed and the digests from layer [`KEPT`] up. The commitment and the openings are those of the tree
//! that holds all.

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use itertools::Itertools;
use p3_commit::EncodeCoset;
use p3_field::PackedValue;
use p3_matrix::Matrix;
use p3_matrix::dense::{RowMajorMatrix, RowMajorMatrixView};
use p3_matrix::stack::HorizontalPair;
use p3_symmetric::{CryptographicHasher, PseudoCompressionFunction};
use p3_util::log2_strict_usize;
use rand::distr::{Distribution, StandardUniform};

use crate::MerkleTree;
use crate::pruning::{PrunedMerklePaths, walk_frontier};
use crate::salts::Salts;

/// The lowest layer of digests held: what lies under it is made again, `2^KEPT` leaves at a time.
const KEPT: usize = 4;

/// Rows of a coset from which holding less is worth the work.
pub(crate) const LEAST: usize = 1 << 10;

/// The rows opened, each with its salt, and the paths they share.
type Opened<F, W, const DIGEST_ELEMS: usize> =
    (Vec<(Vec<F>, Vec<F>)>, PrunedMerklePaths<W, DIGEST_ELEMS>);

/// A codeword held as its message, which may be a secret.
pub(crate) struct Cosets<F> {
    message: RowMajorMatrix<F>,
    encode: EncodeCoset<F>,
}

impl<F: Copy + Send + Sync> Cosets<F> {
    /// The codeword of `message` whose cosets `encode` makes.
    pub(crate) fn new(message: RowMajorMatrixView<'_, F>, encode: EncodeCoset<F>) -> Self {
        Self {
            message: RowMajorMatrix::new(message.values.to_vec(), message.width),
            encode,
        }
    }

    /// Coset `at`, in the allocation of `buffer`.
    fn coset(&self, at: usize, mut buffer: Vec<F>) -> RowMajorMatrix<F> {
        buffer.clear();
        buffer.extend_from_slice(&self.message.values);
        (self.encode)(RowMajorMatrix::new(buffer, self.message.width), at)
    }
}

/// A binary tree over the salted rows of a codeword that is not held.
pub struct LeanTree<F, W, const DIGEST_ELEMS: usize> {
    codeword: Cosets<F>,
    salts: Salts,
    /// Values of a leaf's salt.
    salt: usize,
    /// The layers of digests, from the leaves' own to the root, those under [`KEPT`] empty.
    layers: Vec<Vec<[W; DIGEST_ELEMS]>>,
}

impl<F, W, const DIGEST_ELEMS: usize> LeanTree<F, W, DIGEST_ELEMS> {
    /// Overwrite with zeros what the leaves are made of.
    pub(crate) fn wipe(&mut self) {
        p3_util::wipe(&mut self.codeword.message.values);
        self.salts.wipe();
    }
}

impl<F, W, const DIGEST_ELEMS: usize> Drop for LeanTree<F, W, DIGEST_ELEMS> {
    fn drop(&mut self) {
        self.wipe();
    }
}

impl<F, W, const DIGEST_ELEMS: usize> LeanTree<F, W, DIGEST_ELEMS>
where
    F: Copy + Default + Send + Sync,
    W: Copy + Eq,
    StandardUniform: Distribution<F>,
{
    /// The tree over `2^log_cosets` cosets of `codeword`, each leaf hashed with its salt, `salt` values of `salts`.
    ///
    /// `N`, the arity, must be two, a coset's rows a power of two and [`LEAST`] or more.
    pub(crate) fn new<P, PW, H, C, const N: usize>(
        h: &H,
        c: &C,
        codeword: Cosets<F>,
        log_cosets: usize,
        (salts, salt): (Salts, usize),
    ) -> Self
    where
        P: PackedValue<Value = F>,
        PW: PackedValue<Value = W>,
        H: CryptographicHasher<F, [W; DIGEST_ELEMS]>
            + CryptographicHasher<P, [PW; DIGEST_ELEMS]>
            + Sync,
        C: PseudoCompressionFunction<[W; DIGEST_ELEMS], N>
            + PseudoCompressionFunction<[PW; DIGEST_ELEMS], N>
            + Sync,
    {
        let rows = codeword.message.height();
        let mut layers = vec![Vec::new(); log2_strict_usize(rows) + log_cosets + 1];
        let mut buffer = Vec::new();
        for at in 0..1 << log_cosets {
            let salts = salts.rows(at * rows..(at + 1) * rows, salt);
            let leaves = HorizontalPair::new(codeword.coset(at, buffer), salts);
            let mut tree =
                MerkleTree::<F, W, _, N, DIGEST_ELEMS>::new::<P, PW, H, C>(h, c, vec![leaves]);
            for (layer, part) in layers.iter_mut().zip(tree.digest_layers).skip(KEPT) {
                layer.extend(part);
            }
            let HorizontalPair { left, mut right } = tree.leaves.swap_remove(0);
            p3_util::wipe(&mut right.values);
            buffer = left.values;
        }
        p3_util::wipe(&mut buffer);
        for level in log2_strict_usize(rows)..layers.len() - 1 {
            layers[level + 1] = (layers[level].chunks_exact(N))
                .map(|children| c.compress(core::array::from_fn(|i| children[i])))
                .collect();
        }
        Self {
            codeword,
            salts,
            salt,
            layers,
        }
    }

    /// The root.
    pub(crate) fn root(&self) -> [W; DIGEST_ELEMS] {
        self.layers[self.layers.len() - 1][0]
    }

    /// Open the leaves at `indices`, the cosets they lie in made again one after another: none of them, if a
    /// coset does not come out as it was committed to.
    pub(crate) fn open<P, PW, H, C, const N: usize>(
        &self,
        h: &H,
        c: &C,
        indices: &[usize],
    ) -> Opened<F, W, DIGEST_ELEMS>
    where
        P: PackedValue<Value = F>,
        PW: PackedValue<Value = W>,
        H: CryptographicHasher<F, [W; DIGEST_ELEMS]>
            + CryptographicHasher<P, [PW; DIGEST_ELEMS]>
            + Sync,
        C: PseudoCompressionFunction<[W; DIGEST_ELEMS], N>
            + PseudoCompressionFunction<[PW; DIGEST_ELEMS], N>
            + Sync,
    {
        let rows = self.codeword.message.height();
        let sorted: Vec<usize> = indices.iter().copied().sorted_unstable().dedup().collect();
        // The leaves under each digest of layer `KEPT` that an opening needs, with their own small tree.
        let (mut groups, mut buffer) = (BTreeMap::new(), Vec::new());
        for queried in sorted.chunk_by(|a, b| a / rows == b / rows) {
            let coset = self.codeword.coset(queried[0] / rows, buffer);
            for group in queried.iter().map(|index| index >> KEPT).dedup() {
                let first = group << KEPT;
                let width = coset.width;
                let some = coset.values[first % rows * width..][..width << KEPT].to_vec();
                let leaves = HorizontalPair::new(
                    RowMajorMatrix::new(some, width),
                    self.salts.rows(first..first + (1 << KEPT), self.salt),
                );
                let tree =
                    MerkleTree::<F, W, _, N, DIGEST_ELEMS>::new::<P, PW, H, C>(h, c, vec![leaves]);
                groups.insert(group, tree);
            }
            buffer = coset.values;
        }
        p3_util::wipe(&mut buffer);

        let same = (groups.iter())
            .all(|(&group, tree)| tree.digest_layers[KEPT][0] == self.layers[KEPT][group]);
        let within =
            |index: usize, level: usize| (index >> (KEPT - level), index % (1 << (KEPT - level)));
        let (mut opened, mut sibling_hashes) = (Vec::new(), Vec::new());
        if same {
            walk_frontier(
                &sorted,
                &vec![N; self.layers.len() - 1],
                |level, _, _, _, index| {
                    sibling_hashes.push(if level < KEPT {
                        let (group, index) = within(index, level);
                        groups[&group].digest_layers[level][index]
                    } else {
                        self.layers[level][index]
                    });
                },
            );
            opened.extend(indices.iter().map(|&index| {
                let (group, index) = within(index, 0);
                let HorizontalPair { left, right } = &groups[&group].leaves[0];
                let row =
                    |of: &RowMajorMatrix<F>| of.values[index * of.width..][..of.width].to_vec();
                (row(left), row(right))
            }));
        }
        // The rows beside those opened stay secret.
        groups.values_mut().for_each(|tree| tree.leaves[0].wipe());
        (opened, PrunedMerklePaths { sibling_hashes })
    }
}

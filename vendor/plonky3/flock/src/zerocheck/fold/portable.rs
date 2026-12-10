//! The fold by one 256-entry subset-sum table per byte of a row: the reference.

use alloc::vec::Vec;

use p3_binary_field::Poly320;
use p3_binary_field::byteslice::{BLOCK, subset_sums};
use p3_field::PrimeCharacteristicRing;

/// One 256-entry subset-sum table per byte of a row.
#[derive(Clone, Debug)]
pub(crate) struct Tables {
    /// Entry `[j][v]` sums the weights of the set bits of `v` at byte `j`.
    tables: Vec<[Poly320; 256]>,
}

impl Tables {
    /// The tables of one weight per bit.
    pub(crate) fn new(weights: &[Poly320]) -> Self {
        Self {
            tables: weights.as_chunks::<8>().0.iter().map(subset_sums).collect(),
        }
    }

    /// The fold of one row.
    #[inline(always)]
    pub(crate) fn fold_row<const CHUNKS: usize>(&self, row: &[u8; CHUNKS]) -> Poly320 {
        row.iter()
            .zip(&self.tables)
            .fold(Poly320::ZERO, |acc, (&v, sums)| acc + sums[usize::from(v)])
    }

    /// Fold up to 64 rows.
    #[inline]
    pub(crate) fn fold_block<const CHUNKS: usize>(
        &self,
        rows: &[[u8; CHUNKS]],
        out: &mut [Poly320; BLOCK],
    ) {
        for (o, row) in out.iter_mut().zip(rows) {
            *o = self.fold_row(row);
        }
    }
}

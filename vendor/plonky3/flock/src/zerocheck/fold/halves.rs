//! The fold by each byte's halves, 64 rows at a time: no table is read at a place the witness says.

use alloc::vec::Vec;

use p3_binary_field::Poly320;
use p3_binary_field::byteslice::{BLOCK, Halves, OUT_BYTES, values};

/// The map of each byte of a row.
#[derive(Clone, Debug)]
pub(crate) struct Fold(Vec<Halves<OUT_BYTES>>);

impl Fold {
    /// The maps of one weight per bit.
    pub(crate) fn new(weights: &[Poly320]) -> Self {
        Self(weights.as_chunks().0.iter().map(Halves::weighted).collect())
    }

    /// Fold up to 64 rows.
    #[inline]
    pub(crate) fn fold_block<const CHUNKS: usize>(
        &self,
        rows: &[[u8; CHUNKS]],
        out: &mut [Poly320; BLOCK],
    ) {
        let mut block = [[0; CHUNKS]; BLOCK];
        block[..rows.len()].copy_from_slice(rows);
        let columns = columns(block);
        let mut sums = [[0; BLOCK]; OUT_BYTES];
        for (map, column) in self.0.iter().zip(columns.as_flattened().as_chunks().0) {
            map.add(column, &mut sums);
        }
        *out = values(&sums);
    }
}

/// The bytes of 64 rows by column: byte `j` of row `r` at place `64 j + r`, for rows of a power of two of bytes.
fn columns<const CHUNKS: usize>(mut rows: [[u8; CHUNKS]; BLOCK]) -> [[u8; CHUNKS]; BLOCK] {
    // The lowest bit of a byte's place goes to the top at each step, the column's bits one after another.
    for _ in 0..CHUNKS.ilog2() {
        let mut next = [[0; CHUNKS]; BLOCK];
        let (even, odd) = next.as_flattened_mut().split_at_mut(BLOCK / 2 * CHUNKS);
        let pairs = rows.as_flattened().as_chunks::<2>().0;
        for ((pair, even), odd) in pairs.iter().zip(even).zip(odd) {
            [*even, *odd] = *pair;
        }
        rows = next;
    }
    rows
}

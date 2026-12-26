//! The convert by each byte's halves, one map per medium position: no table is read at a place the witness says.

use alloc::vec::Vec;

use p3_binary_field::Poly320;
use p3_binary_field::byteslice::{Halves, OUT_BYTES, values};
use p3_field::PrimeCharacteristicRing;

use crate::skip::{SKIP_SIZE, phi8};
use crate::zerocheck::fixed::{MEDIUM_VALUES, gamma_powers};

/// The map `v` to `g^b phi8(v)` for every medium position `b`.
pub(crate) struct ConvertTables(Vec<Halves<OUT_BYTES>>);

impl ConvertTables {
    /// The tables, built once per sweep.
    pub(crate) fn new() -> Self {
        Self(
            gamma_powers()
                .iter()
                .map(|&g| Halves::weighted(&core::array::from_fn(|bit| g * phi8(1 << bit))))
                .collect(),
        )
    }
}

/// One worker's per-lane sums for `a b` and for `c`.
pub(crate) struct Convert {
    /// The `a b` sums.
    ab: [Poly320; SKIP_SIZE],
    /// The `c` sums.
    c: [Poly320; SKIP_SIZE],
}

impl Convert {
    /// Empty sums.
    pub(crate) const fn new() -> Self {
        Self {
            ab: [Poly320::ZERO; SKIP_SIZE],
            c: [Poly320::ZERO; SKIP_SIZE],
        }
    }

    /// Add one window's medium rows at weight `eq_lo`.
    #[inline(always)]
    pub(crate) fn accumulate(
        &mut self,
        tables: &ConvertTables,
        ab: &[[u8; 64]],
        c: &[[u8; 64]],
        eq_lo: Poly320,
    ) {
        debug_assert!(ab.len() <= MEDIUM_VALUES);
        for (lanes, rows) in [(&mut self.ab, ab), (&mut self.c, c)] {
            let mut sums = [[0; SKIP_SIZE]; OUT_BYTES];
            for (map, row) in tables.0.iter().zip(rows) {
                map.add(row, &mut sums);
            }
            for (lane, value) in lanes.iter_mut().zip(values(&sums)) {
                *lane += value * eq_lo;
            }
        }
    }

    /// The `a b` and `c` sums.
    pub(crate) const fn values(&self) -> ([Poly320; SKIP_SIZE], [Poly320; SKIP_SIZE]) {
        (self.ab, self.c)
    }
}

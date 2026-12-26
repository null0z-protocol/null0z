//! Eight rows of bits at once, extended from `S` to `Lambda`: no table is read at a place the rows say.

use core::array::from_fn;

use p3_binary_dft::RijndaelLde;
use p3_binary_field::byteslice::{Halves, across};
use p3_binary_field::{PackedRijndael8b, Rijndael8b, RijndaelPowerAccumulator};
use p3_field::{PackedValue, PrimeCharacteristicRing};

use super::MEDIUM_BYTES;
use crate::skip::SKIP_SIZE;

/// What a row's first byte gives at each point of `Lambda`. Byte `b` gives at point `i` what it would give as the first
/// one at point `i ^ 8b`.
#[derive(Clone, Debug)]
pub(crate) struct Extension(Halves<SKIP_SIZE>);

impl Extension {
    /// The extension of `lde`, for rows of 64 bits.
    pub(crate) fn new(lde: &RijndaelLde) -> Self {
        Self(Halves::new(&from_fn(|bit| {
            let mut given = [Rijndael8b::ZERO; SKIP_SIZE];
            lde.apply(&(1u64 << bit).to_le_bytes(), &mut given);
            given.map(Rijndael8b::to_byte)
        })))
    }

    /// The values of eight rows of eight bytes, row `k` at point `i` at place `64 k + i`.
    #[inline]
    fn rows(&self, rows: &[u8; MEDIUM_BYTES]) -> [u8; 8 * SKIP_SIZE] {
        let mut given = [[0; MEDIUM_BYTES]; SKIP_SIZE];
        self.0.add(rows, &mut given);
        across(&from_fn(|low| {
            // By the point's three high bits: what each byte of each row gives there, were it the first. Two of them
            // that differ in one bit are added with the bytes that differ in it changed over, and that bit of the
            // place in a row is then the point's and no longer the byte's.
            let mut high: [[u8; MEDIUM_BYTES]; 8] = from_fn(|high| given[8 * high + low]);
            for bit in [4, 2, 1] {
                for at in 0..bit {
                    high[at] = from_fn(|place| high[at][place] ^ high[at + bit][place ^ bit]);
                }
            }
            high[0]
        }))
    }

    /// At each point, `sum_k x^k a_k b_k` over the eight rows.
    #[inline]
    pub(crate) fn product_sum(
        &self,
        a: &[u8; MEDIUM_BYTES],
        b: &[u8; MEDIUM_BYTES],
    ) -> [u8; SKIP_SIZE] {
        let [a, b] = [a, b].map(|rows| self.rows(rows).map(Rijndael8b::from_byte));
        let mut sum = RijndaelPowerAccumulator::<SKIP_SIZE>::new();
        for (power, (a, b)) in (a.as_chunks().0.iter().zip(b.as_chunks().0)).enumerate() {
            let [a, b]: [PackedRijndael8b<SKIP_SIZE>; 2] =
                [a, b].map(|row: &[_; SKIP_SIZE]| *PackedRijndael8b::from_slice(row));
            sum.add_power(a * b, power as u8);
        }
        let sum = sum.finish();
        from_fn(|point| sum.as_slice()[point].to_byte())
    }
}

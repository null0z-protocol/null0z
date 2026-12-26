//! Packed bit rows folded under one weight each: `out[i] = sum_o weights[o] * row_o[i]`.
//!
//! The bits of rows `8s .. 8s + 8` at position `i` form the stripe byte `(s, i)`.
//!
//! The fold is GF(2)-linear in each stripe byte, so every kernel maps stripe bytes through a GFNI matrix or, half a
//! byte at a time, through 16-entry tables read by a shuffle. A 256-entry table serves other fields than the
//! prover's, and is the reference.

#[cfg(any(
    test,
    all(
        target_arch = "x86_64",
        target_feature = "avx512f",
        target_feature = "avx512bw",
        target_feature = "avx512vbmi",
        target_feature = "gfni",
        target_feature = "vpclmulqdq"
    )
))]
mod gfni;
mod halves;
#[cfg_attr(
    all(
        target_arch = "x86_64",
        target_feature = "avx512f",
        target_feature = "avx512bw",
        target_feature = "avx512vbmi",
        target_feature = "gfni",
        target_feature = "vpclmulqdq"
    ),
    allow(dead_code)
)]
mod portable;

use alloc::vec::Vec;

#[allow(
    unused_imports,
    reason = "used by the 512-bit kernels and the tests, not the portable build"
)]
use p3_field::PrimeCharacteristicRing;

use crate::byteslice::transpose_bits;
use crate::{PackedGf2x64, Poly320};

/// Bits of one packed word, as a base-two logarithm.
const LOG_WORD_BITS: usize = 6;

/// The instance-major witness, read as stripes of eight instances.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Stripes<'a> {
    /// The witness, `words` packed words per instance.
    z: &'a [u64],
    /// Packed words per instance.
    words: usize,
}

impl<'a> Stripes<'a> {
    /// The stripes of `z`, whose instances are `2^k_log` bits each.
    ///
    /// # Panics
    ///
    /// - An instance is not whole words, or the words are not whole instances.
    pub(crate) fn new(z: &'a [u64], k_log: usize) -> Self {
        assert!(k_log >= LOG_WORD_BITS, "an instance is whole words");
        let words = 1 << (k_log - LOG_WORD_BITS);
        assert!(z.len().is_multiple_of(words), "whole instances");
        Self { z, words }
    }

    /// Stripes, one per eight instances. The last may have fewer, and has zeros for the others.
    pub(crate) const fn len(&self) -> usize {
        self.z.len().div_ceil(8 * self.words)
    }

    /// Positions per instance.
    pub(crate) const fn positions(&self) -> usize {
        64 * self.words
    }

    /// Stripe `s`'s bytes at positions `64g ..`: byte `i`, bit `r` is bit `64g + i` of instance `8s + r`.
    #[inline(always)]
    pub(crate) fn bytes(&self, s: usize, g: usize) -> [u8; 64] {
        let first = 8 * s * self.words + g;
        let rows: [u64; 8] = core::array::from_fn(|r| {
            let word = self.z.get(first + r * self.words);
            word.copied().unwrap_or(0)
        });
        let bytes = PackedGf2x64::as_bytes(PackedGf2x64::from_bits_slice(&rows));
        transpose_bits(&bytes.as_chunks::<64>().0[0])
    }
}

/// The weighted sum over rows of every position, each row `2^log_row_bits` bits of whole words.
///
/// Positions from `useful_bits` on must be zero in every row, so they fold to zero unread.
///
/// # Panics
///
/// - There is not one weight per row, or a row is not whole words.
#[must_use]
pub fn fold_rows<F: p3_field::Field>(
    words: &[u64],
    log_row_bits: usize,
    useful_bits: usize,
    weights: &[F],
) -> Vec<F> {
    assert!(log_row_bits >= LOG_WORD_BITS, "a row is whole words");
    // The output holds one value per position of a row.
    assert!(
        log_row_bits < usize::BITS as usize,
        "a row's positions fit usize"
    );
    // Count in words: the bit count of a valid input can overflow a 32-bit usize.
    let row_words = 1 << (log_row_bits - LOG_WORD_BITS);
    assert_eq!(
        weights.len().checked_mul(row_words),
        Some(words.len()),
        "one weight per row"
    );
    assert!(useful_bits <= 1 << log_row_bits, "useful bits fit a row");
    // Groups of 64 positions holding a useful bit; a straddling group folds its zeros harmlessly. Rows that fill no
    // stripe are folded whole.
    let groups = if weights.len() < 8 {
        row_words
    } else {
        useful_bits.div_ceil(64)
    };
    // The rows that the last stripe lacks weigh nothing.
    let mut weights = weights.to_vec();
    weights.resize(weights.len().next_multiple_of(8), F::ZERO);
    let stripes = Stripes::new(words, log_row_bits);
    // These kernels are written for the 320-bit field only, which the witness of a proof is folded into.
    if core::any::TypeId::of::<F>() == core::any::TypeId::of::<Poly320>() {
        // SAFETY: `F` is `Poly320`, so both casts are between identical types.
        let weights = unsafe { &*(core::ptr::from_ref(&weights[..]) as *const [Poly320]) };
        let same = |v: Vec<Poly320>| unsafe { core::mem::transmute::<Vec<Poly320>, Vec<F>>(v) };
        #[cfg(all(
            target_arch = "x86_64",
            target_feature = "avx512f",
            target_feature = "avx512bw",
            target_feature = "avx512vbmi",
            target_feature = "gfni",
            target_feature = "vpclmulqdq"
        ))]
        {
            use crate::byteslice::Native;
            if gfni::fits(&stripes, gfni::WIDE_TILE) {
                return same(gfni::partial_fold::<Native, { gfni::WIDE_TILE }>(
                    stripes, groups, weights,
                ));
            }
            if gfni::fits(&stripes, gfni::NARROW_TILE) {
                return same(gfni::partial_fold::<Native, { gfni::NARROW_TILE }>(
                    stripes, groups, weights,
                ));
            }
        }
        return same(halves::fold(&stripes, groups, weights));
    }
    portable::fold_tables(stripes, groups, &weights)
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use proptest::prelude::*;
    use rand::rngs::SmallRng;
    use rand::{Rng, RngExt, SeedableRng};

    use super::*;
    use crate::byteslice::{Model, SliceRegister, transpose_rows};

    /// The definition, bit by bit.
    fn fold_bits<F: p3_field::Field>(z: &[u64], k_log: usize, eq_outer: &[F]) -> Vec<F> {
        let mut out = vec![F::ZERO; 1 << k_log];
        for (o, &eq) in eq_outer.iter().enumerate() {
            for (i, out) in out.iter_mut().enumerate() {
                let bit = (o << k_log) + i;
                if (z[bit / 64] >> (bit % 64)) & 1 == 1 {
                    *out += eq;
                }
            }
        }
        out
    }

    /// A random witness of `2^n_log` instances, zero from `useful` on in each.
    fn witness(rng: &mut SmallRng, k_log: usize, n_log: usize, useful: usize) -> Vec<u64> {
        let words = 1usize << (k_log - 6);
        let mut z: Vec<u64> = (0..words << n_log).map(|_| rng.next_u64()).collect();
        for instance in z.chunks_exact_mut(words) {
            for (w, word) in instance.iter_mut().enumerate() {
                let keep = useful.saturating_sub(64 * w).min(64);
                *word &= u64::MAX.checked_shr(64 - keep as u32).unwrap_or(0);
            }
        }
        z
    }

    #[test]
    fn every_kernel_is_the_definition() {
        // Fixture state, (k_log, n_log, useful): part of a stripe, a few stripes, narrow and wide tiles, padded
        // instances.
        let cases = [
            (6, 0, 64),
            (6, 2, 40),
            (6, 3, 64),
            (7, 5, 100),
            (6, 6, 64),
            (8, 7, 256),
            (9, 6, 300),
            (10, 8, 597),
            (14, 6, 16_000),
            (12, 9, 2_336),
        ];
        let mut rng = SmallRng::seed_from_u64(0xF01D);
        for (k_log, n_log, useful) in cases {
            let z = witness(&mut rng, k_log, n_log, useful);
            let eq: Vec<Poly320> = (0..1 << n_log).map(|_| rng.random()).collect();
            let want = fold_bits(&z, k_log, &eq);
            assert_eq!(
                fold_rows(&z, k_log, useful, &eq),
                want,
                "dispatch {k_log} {n_log} {useful}"
            );
            let mut eq = eq;
            eq.resize(eq.len().next_multiple_of(8), Poly320::ZERO);
            let stripes = Stripes::new(&z, k_log);
            let groups = useful.div_ceil(64);
            assert_eq!(
                portable::fold_tables(stripes, groups, &eq),
                want,
                "tables {k_log} {n_log} {useful}"
            );
            assert_eq!(
                halves::fold(&stripes, groups, &eq),
                want,
                "halves {k_log} {n_log} {useful}"
            );
            assert_eq!(
                portable::fold_by_positions(&stripes, groups, &eq),
                want,
                "by positions {k_log} {n_log} {useful}"
            );
            if gfni::fits(&stripes, gfni::NARROW_TILE) {
                let got = gfni::partial_fold::<Model, { gfni::NARROW_TILE }>(stripes, groups, &eq);
                assert_eq!(got, want, "narrow {k_log} {n_log} {useful}");
            }
            if gfni::fits(&stripes, gfni::WIDE_TILE) {
                let got = gfni::partial_fold::<Model, { gfni::WIDE_TILE }>(stripes, groups, &eq);
                assert_eq!(got, want, "wide {k_log} {n_log} {useful}");
            }
        }
    }

    #[test]
    fn a_partial_last_stripe_folds_its_rows() {
        // Rows past a multiple of eight fill no whole stripe, but still count.
        //
        //     9 rows    one stripe, then one row
        //     15 rows   one stripe, then seven rows
        //     17 rows   two stripes of eight-word rows, then one row
        //     263 rows  a wide tile of stripes, then seven rows
        let mut rng = SmallRng::seed_from_u64(0xF01E);
        for (k_log, rows) in [(6, 9), (6, 15), (9, 17), (9, 263)] {
            let words = rows << (k_log - 6);
            let z: Vec<u64> = (0..words).map(|_| rng.next_u64()).collect();
            let eq: Vec<Poly320> = (0..rows).map(|_| rng.random()).collect();
            assert_eq!(
                fold_rows(&z, k_log, 1 << k_log, &eq),
                fold_bits(&z, k_log, &eq),
                "{k_log} {rows}"
            );
        }
    }

    #[test]
    #[cfg(target_pointer_width = "32")]
    fn a_partial_last_stripe_splits_in_words_on_32_bit_targets() {
        // 65,537 rows of 2^16 bits: the stripes cover 65,536 rows, then one row remains.
        //
        //     stripe prefix in bits:   65,536 * 2^16 = 2^32  ->  wraps to 0 on 32-bit
        //     stripe prefix in words:  65,536 * 2^10 = 2^26  ->  fits
        let (log_row_bits, rows) = (16, 65_537);
        let mut z = vec![0u64; rows << (log_row_bits - 6)];
        // Only row 0 has a set bit, but its weight is zero.
        z[0] = 1;
        let mut eq = vec![Poly320::ZERO; rows];
        // Only the last row has a nonzero weight, but its bits are zero.
        eq[rows - 1] = Poly320::ONE;

        // Every product is zero, so the fold is zero at every position.
        let folded = fold_rows(&z, log_row_bits, 1, &eq);
        assert!(folded.iter().all(|&x| x == Poly320::ZERO));
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(16))]

        #[test]
        fn stripe_bytes_are_eight_instances_bits(seed in any::<u64>()) {
            // Invariant: stripe byte (s, i), bit r is bit i of instance 8s + r.
            let mut rng = SmallRng::seed_from_u64(seed);
            let (k_log, n_log) = (7, 4);
            let z = witness(&mut rng, k_log, n_log, 1 << k_log);
            let stripes = Stripes::new(&z, k_log);
            for s in 0..stripes.len() {
                for g in 0..2 {
                    for (i, byte) in stripes.bytes(s, g).into_iter().enumerate() {
                        for r in 0..8 {
                            let bit = ((8 * s + r) << k_log) + 64 * g + i;
                            prop_assert_eq!(u64::from(byte >> r & 1), (z[bit / 64] >> (bit % 64)) & 1);
                        }
                    }
                }
            }
        }

        #[test]
        fn the_dispatched_fold_is_the_definition(seed in any::<u64>(), k_log in 6usize..11, n_log in 0usize..9) {
            let mut rng = SmallRng::seed_from_u64(seed);
            let useful = rng.random_range(1..=1usize << k_log);
            let z = witness(&mut rng, k_log, n_log, useful);
            let eq: Vec<Poly320> = (0..1 << n_log).map(|_| rng.random()).collect();
            prop_assert_eq!(fold_rows(&z, k_log, useful, &eq), fold_bits(&z, k_log, &eq));
        }

        #[test]
        fn the_model_transposes_are_the_stripe_bytes(seed in any::<u64>()) {
            // Eight instances of eight words: register r is instance r's line.
            let mut rng = SmallRng::seed_from_u64(seed);
            let z: Vec<u64> = (0..64).map(|_| rng.next_u64()).collect();
            let stripes = Stripes::new(&z, 9);
            // SAFETY: each line is eight words of the witness.
            let lines: [Model; 8] = core::array::from_fn(|r| unsafe { Model::load(z[8 * r..].as_ptr().cast()) });
            for (g, register) in Model::transpose_qwords(lines).map(transpose_rows).into_iter().enumerate() {
                let mut bytes = [0u8; 64];
                // SAFETY: the array is 64 bytes.
                unsafe { Model::store(bytes.as_mut_ptr(), register) };
                prop_assert_eq!(bytes, stripes.bytes(0, g));
            }
        }
    }
}

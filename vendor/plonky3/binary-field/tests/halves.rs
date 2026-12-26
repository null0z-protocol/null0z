//! The maps of a byte by its halves, and the fold of rows on them, are the sums over the bits.

use p3_binary_field::byteslice::{BLOCK, Halves, OUT_BYTES, values};
use p3_binary_field::{Poly320, fold_rows};
use p3_field::PrimeCharacteristicRing;
use rand::rngs::SmallRng;
use rand::{Rng, RngExt, SeedableRng};

/// The sum of the weights whose bit is set.
fn sum(bits: impl Iterator<Item = bool>, weights: &[Poly320]) -> Poly320 {
    let set = weights.iter().zip(bits).filter(|(_, bit)| *bit);
    set.map(|(weight, _)| *weight).sum()
}

#[test]
fn a_byte_gives_the_sum_of_its_bits_weights() {
    let mut rng = SmallRng::seed_from_u64(0x4A1F);
    for _ in 0..16 {
        let weights: [Poly320; 8] = core::array::from_fn(|_| rng.random());
        let map = Halves::weighted(&weights);
        // Every byte there is, each with another added to it.
        for first in (0..256).step_by(BLOCK) {
            let bytes: [u8; BLOCK] = core::array::from_fn(|at| (first + at) as u8);
            let other: [u8; BLOCK] = core::array::from_fn(|_| rng.random());
            let mut sums = [[0; BLOCK]; OUT_BYTES];
            map.add(&bytes, &mut sums);
            map.add(&other, &mut sums);
            for (at, value) in values(&sums).into_iter().enumerate() {
                let given = |byte: u8| sum((0..8).map(|bit| byte >> bit & 1 == 1), &weights);
                assert_eq!(value, given(bytes[at]) + given(other[at]), "byte {at}");
            }
        }
    }
}

#[test]
fn rows_fold_to_the_sums_of_their_weights() {
    let mut rng = SmallRng::seed_from_u64(0xF01E);
    // (log bits of a row, rows, useful bits): rows that fill no stripe, that fill some and a part, and more groups
    // than one task takes.
    let cases = [
        (6, 1, 64),
        (6, 4, 40),
        (7, 8, 100),
        (6, 11, 64),
        (9, 67, 300),
        (12, 512, 2_336),
        (15, 24, 32_768),
    ];
    for (log_bits, rows, useful) in cases {
        let words = 1 << (log_bits - 6);
        let z: Vec<u64> = (0..rows * words)
            .map(|at| {
                let kept = usize::saturating_sub(useful, 64 * (at % words)).min(64);
                rng.next_u64() & u64::MAX.checked_shr(64 - kept as u32).unwrap_or(0)
            })
            .collect();
        let weights: Vec<Poly320> = (0..rows).map(|_| rng.random()).collect();
        let folded = fold_rows(&z, log_bits, useful, &weights);
        assert_eq!(folded.len(), 1 << log_bits);
        for (at, value) in folded.into_iter().enumerate() {
            let column = (0..rows).map(|row| z[row * words + at / 64] >> (at % 64) & 1 == 1);
            assert_eq!(value, sum(column, &weights), "{log_bits} {rows}: bit {at}");
        }
    }
    assert_eq!(fold_rows(&[0], 6, 64, &[Poly320::ONE]), [Poly320::ZERO; 64]);
}

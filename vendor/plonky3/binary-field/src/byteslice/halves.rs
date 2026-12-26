//! Linear maps of a byte by its two halves: tables of sixteen bytes, held in registers and read by a shuffle.
//!
//! The bytes are a witness's, a spender's secrets among them. A table in memory read at such a byte shows in the
//! cache which of its lines was read. Here every table is read whole, whatever the bytes are.

use super::{BLOCK, OUT_BYTES};
use crate::{Poly64, Poly320};

/// 64 values of `OUT` bytes, byte `o` of each in row `o`.
pub type Planes<const OUT: usize> = [[u8; BLOCK]; OUT];

/// A GF(2)-linear map of a byte to `OUT` bytes: each of them by the byte's low half, and by its high one.
#[derive(Clone, Debug)]
pub struct Halves<const OUT: usize>([[[u8; 16]; 2]; OUT]);

impl Halves<OUT_BYTES> {
    /// The map of a byte to the sum of the weights of its set bits.
    pub fn weighted(weights: &[Poly320; 8]) -> Self {
        Self::new(&weights.map(|weight| {
            let words = weight
                .coefficients()
                .map(|word| word.to_bits().to_le_bytes());
            core::array::from_fn(|o| words[o / 8][o % 8])
        }))
    }
}

impl<const OUT: usize> Halves<OUT> {
    /// The map that takes each bit alone to its image.
    pub fn new(images: &[[u8; OUT]; 8]) -> Self {
        let sum = |o: usize, first: usize, half: usize| {
            let set = (0..4).filter(|bit| half >> bit & 1 == 1);
            set.fold(0, |sum, bit| sum ^ images[first + bit][o])
        };
        Self(core::array::from_fn(|o| {
            [0, 4].map(|first| core::array::from_fn(|half| sum(o, first, half)))
        }))
    }

    /// Adds what the map gives for each of 64 bytes to the sums.
    #[inline(always)]
    pub fn add(&self, bytes: &[u8; BLOCK], sums: &mut Planes<OUT>) {
        #[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
        self.add_avx2(bytes, sums);
        #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
        self.add_neon(bytes, sums);
        #[cfg(not(any(
            all(target_arch = "x86_64", target_feature = "avx2"),
            all(target_arch = "aarch64", target_feature = "neon")
        )))]
        self.add_masked(bytes, sums);
    }

    /// The definition, with no table read at all: every bit's weight is added, masked by the bit.
    #[cfg_attr(
        any(
            all(target_arch = "x86_64", target_feature = "avx2"),
            all(target_arch = "aarch64", target_feature = "neon")
        ),
        allow(dead_code)
    )]
    fn add_masked(&self, bytes: &[u8; BLOCK], sums: &mut Planes<OUT>) {
        for (tables, sums) in self.0.iter().zip(sums) {
            for bit in 0..8 {
                let weight = tables[bit / 4][1 << (bit % 4)];
                for (sum, byte) in sums.iter_mut().zip(bytes) {
                    *sum ^= weight & (byte >> bit & 1).wrapping_neg();
                }
            }
        }
    }

    /// The shuffles of 32 bytes at a time.
    #[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
    #[inline(always)]
    fn add_avx2(&self, bytes: &[u8; BLOCK], sums: &mut Planes<OUT>) {
        use core::arch::x86_64::*;
        // SAFETY: AVX2 is on for the whole build; every load and store is 16 or 32 bytes within an array.
        unsafe {
            let low = _mm256_set1_epi8(15);
            let halves: [[__m256i; 2]; 2] = core::array::from_fn(|i| {
                let bytes = _mm256_loadu_si256(bytes[32 * i..].as_ptr().cast());
                [bytes, _mm256_srli_epi16::<4>(bytes)].map(|half| _mm256_and_si256(half, low))
            });
            for (tables, sums) in self.0.iter().zip(sums) {
                let [first, second] = tables.each_ref().map(|table| {
                    _mm256_broadcastsi128_si256(_mm_loadu_si128(table.as_ptr().cast()))
                });
                for ([low, high], sums) in halves.iter().zip(sums.as_chunks_mut::<32>().0) {
                    let given = _mm256_xor_si256(
                        _mm256_shuffle_epi8(first, *low),
                        _mm256_shuffle_epi8(second, *high),
                    );
                    let sum = _mm256_loadu_si256(sums.as_ptr().cast());
                    _mm256_storeu_si256(sums.as_mut_ptr().cast(), _mm256_xor_si256(sum, given));
                }
            }
        }
    }

    /// The shuffles of 16 bytes at a time.
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    #[inline(always)]
    fn add_neon(&self, bytes: &[u8; BLOCK], sums: &mut Planes<OUT>) {
        use core::arch::aarch64::*;
        // SAFETY: NEON is on for the whole build; every load and store is 16 bytes within an array.
        unsafe {
            let halves: [[uint8x16_t; 2]; 4] = core::array::from_fn(|i| {
                let bytes = vld1q_u8(bytes[16 * i..].as_ptr());
                [vandq_u8(bytes, vdupq_n_u8(15)), vshrq_n_u8::<4>(bytes)]
            });
            for (tables, sums) in self.0.iter().zip(sums) {
                let [first, second] = tables.each_ref().map(|table| vld1q_u8(table.as_ptr()));
                for ([low, high], sums) in halves.iter().zip(sums.as_chunks_mut::<16>().0) {
                    let given = veorq_u8(vqtbl1q_u8(first, *low), vqtbl1q_u8(second, *high));
                    vst1q_u8(sums.as_mut_ptr(), veorq_u8(vld1q_u8(sums.as_ptr()), given));
                }
            }
        }
    }
}

/// Byte `i` of row `r` at place `8 i + r`.
#[inline(always)]
pub fn across(rows: &[[u8; BLOCK]; 8]) -> [u8; 8 * BLOCK] {
    let mut bytes = [0; 8 * BLOCK];
    bytes.copy_from_slice(rows.as_flattened());
    // The highest bit of a byte's place goes to the bottom at each step, the row's three one after another.
    for _ in 0..3 {
        let mut next = [0; 8 * BLOCK];
        let (low, high) = bytes.split_at(4 * BLOCK);
        for ((pair, low), high) in next.as_chunks_mut().0.iter_mut().zip(low).zip(high) {
            *pair = [*low, *high];
        }
        bytes = next;
    }
    bytes
}

/// The 64 values whose bytes the planes hold.
#[inline]
pub fn values(planes: &Planes<OUT_BYTES>) -> [Poly320; BLOCK] {
    let (words, _) = planes.as_chunks::<8>();
    let words: [_; OUT_BYTES / 8] = core::array::from_fn(|word| across(&words[word]));
    core::array::from_fn(|at| {
        Poly320::new(
            words
                .each_ref()
                .map(|bytes| Poly64::new(u64::from_le_bytes(bytes.as_chunks().0[at]))),
        )
    })
}

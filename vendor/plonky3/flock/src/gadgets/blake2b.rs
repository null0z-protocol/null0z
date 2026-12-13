//! BLAKE2b's compression (RFC 7693, section 3.2) on 64-bit words: the coin's second hash since protocol 14, under
//! each output's second commitment ([`super::shadow`]). Its additions are the ones SHA-512's were made of.

use alloc::vec::Vec;

use crate::circuit::{Builder, Word};

/// BLAKE2b's initial words, SHA-512's.
#[rustfmt::skip]
pub const IV: [u64; 8] = [
    0x6a09_e667_f3bc_c908, 0xbb67_ae85_84ca_a73b, 0x3c6e_f372_fe94_f82b, 0xa54f_f53a_5f1d_36f1,
    0x510e_527f_ade6_82d1, 0x9b05_688c_2b3e_6c1f, 0x1f83_d9ab_fb41_bd6b, 0x5be0_cd19_137e_2179,
];

/// The order a round reads the message's words in (RFC 7693, section 2.7).
#[rustfmt::skip]
const SIGMA: [[usize; 16]; 10] = [
    [ 0,  1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14, 15],
    [14, 10,  4,  8,  9, 15, 13,  6,  1, 12,  0,  2, 11,  7,  5,  3],
    [11,  8, 12,  0,  5,  2, 15, 13, 10, 14,  3,  6,  7,  1,  9,  4],
    [ 7,  9,  3,  1, 13, 12, 11, 14,  2,  6,  5, 10,  4,  0, 15,  8],
    [ 9,  0,  5,  7,  2,  4, 10, 15, 14,  1, 11, 12,  6,  8,  3, 13],
    [ 2, 12,  6, 10,  0, 11,  8,  3,  4, 13,  7,  5, 15, 14,  1,  9],
    [12,  5,  1, 15, 14, 13,  4, 10,  0,  7,  6,  3,  9,  2,  8, 11],
    [13, 11,  7, 14, 12,  1,  3,  9,  5,  0, 15,  4,  8,  6,  2, 10],
    [ 6, 15, 14,  9, 11,  3,  0,  8, 12,  2, 13,  7,  1,  4, 10,  5],
    [10,  2,  8,  4,  7,  6,  1,  5, 15, 11,  9, 14,  3, 12, 13,  0],
];

/// The four state words each of a round's eight mixings works on: the columns, then the diagonals.
#[rustfmt::skip]
const LANES: [[usize; 4]; 8] = [
    [0, 4, 8, 12], [1, 5, 9, 13], [2, 6, 10, 14], [3, 7, 11, 15],
    [0, 5, 10, 15], [1, 6, 11, 12], [2, 7, 8, 13], [3, 4, 9, 14],
];

/// The state after the message words `m`, from `h`, with `t` bytes taken in all and `last` for the final block.
pub fn compress(c: &mut Builder, h: &[Word], m: &[Word], t: u64, last: bool) -> Vec<Word> {
    let mut v: [Word; 16] = core::array::from_fn(|i| {
        if i < 8 {
            h[i].clone()
        } else {
            let flags = match i {
                12 => t,
                14 if last => u64::MAX,
                _ => 0,
            };
            c.literal(IV[i - 8] ^ flags, 64)
        }
    });
    for s in SIGMA.iter().cycle().take(12) {
        for (g, &[a, b, cc, d]) in LANES.iter().enumerate() {
            for (m, r1, r2) in [(&m[s[2 * g]], 32, 24), (&m[s[2 * g + 1]], 16, 63)] {
                v[a] = c.wrapping_sum(&[&v[a], &v[b], m]);
                v[d] = c.xor_word(&v[d], &v[a]).rotate_right(r1);
                v[cc] = c.wrapping_sum(&[&v[cc], &v[d]]);
                v[b] = c.xor_word(&v[b], &v[cc]).rotate_right(r2);
            }
        }
    }
    (0..8)
        .map(|i| {
            let x = c.xor_word(&h[i], &v[i]);
            c.xor_word(&x, &v[i + 8])
        })
        .collect()
}

/// [`compress`] on words, for who knows the values.
#[must_use]
pub fn native(h: &[u64; 8], m: &[u64; 16], t: u64, last: bool) -> [u64; 8] {
    let mut v = [0; 16];
    v[..8].copy_from_slice(h);
    v[8..].copy_from_slice(&IV);
    v[12] ^= t;
    if last {
        v[14] = !v[14];
    }
    for s in SIGMA.iter().cycle().take(12) {
        for (g, &[a, b, c, d]) in LANES.iter().enumerate() {
            for (x, r1, r2) in [(m[s[2 * g]], 32, 24), (m[s[2 * g + 1]], 16, 63)] {
                v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
                v[d] = (v[d] ^ v[a]).rotate_right(r1);
                v[c] = v[c].wrapping_add(v[d]);
                v[b] = (v[b] ^ v[c]).rotate_right(r2);
            }
        }
    }
    core::array::from_fn(|i| h[i] ^ v[i] ^ v[i + 8])
}

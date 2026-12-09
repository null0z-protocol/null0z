//! The parts of ML-DSA-87's check that are neither hashing nor the transform (FIPS 204, algorithm 8): the
//! response unpacked and bounded, the hints unpacked, the hints used and `w1` packed, and the challenge sampled.
//! Part of the signature the coin's spend proof checks (spec: "Transaction and spend circuit", step 4).
//!
//! Each part ends in a bit that says the signature is malformed there, which the caller's wiring fixes to zero.

use alloc::vec::Vec;

use super::Gadget;
use super::modq::{self, BITS, N, Q};
use crate::circuit::{Builder, Circuit, Wire};

/// The response's bound, `2^19`.
const GAMMA1: u64 = 1 << 19;

/// `(q - 1) / 32`: half the step `w` is rounded to.
const GAMMA2: u64 = (Q - 1) / 32;

/// The challenge's coefficients that are not zero.
const TAU: usize = 60;

/// `TAU` times the secret's bound: what the response must keep below `GAMMA1` by.
const BETA: u64 = 120;

/// The hints a signature may hold.
const OMEGA: usize = 75;

/// Rows of the matrix.
pub const K: usize = 8;

/// Whether `x` is above the constant `than`.
fn above(c: &mut Builder, x: &[Wire], than: u64) -> Wire {
    // `x + (2^n - 1 - than)` carries out of `n` bits exactly then.
    let n = x.len();
    let less = c.literal((1 << n) - 1 - than, n + 1).to_vec();
    modq::sum(c, &[x.to_vec(), less], n + 1)[n]
}

/// Whether `x` is below `y`, numbers of one width: decided by the highest bit they differ in.
fn below(c: &mut Builder, x: &[Wire], y: &[Wire]) -> Wire {
    x.iter().zip(y).fold(Wire::ZERO, |below, (&x, &y)| {
        let differs = c.xor(x, y);
        c.mux(differs, y, below)
    })
}

/// Whether any of `bits` is set.
fn any(c: &mut Builder, bits: &[Wire]) -> Wire {
    bits.iter().fold(Wire::ZERO, |any, &bit| c.or(any, bit))
}

/// A wire for each value of `bits`, set at the value they hold.
fn one_hot(c: &mut Builder, bits: &[Wire]) -> Vec<Wire> {
    if let [bit] = bits {
        return [c.not(*bit), *bit].to_vec();
    }
    let (low, high) = bits.split_at(bits.len() / 2);
    let (low, high) = (one_hot(c, low), one_hot(c, high));
    high.iter()
        .flat_map(|&high| low.iter().map(move |&low| (low, high)))
        .map(|(low, high)| c.and(low, high))
        .collect()
}

/// Sixteen coefficients of the response as the signature packs them, 20 bits each (algorithm 27).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Response(pub [u64; 5]);

impl Gadget for Response {
    /// The packed bits.
    const INPUT_WORDS: usize = 5;

    /// The coefficients modulo `q`, and whether one is out of bounds.
    type Output = ([u64; 16], u64);

    fn circuit() -> Circuit {
        let outputs: Vec<usize> = core::iter::repeat_n(BITS, 16).chain([1]).collect();
        let mut c = Builder::new(&[320], &outputs);
        let (packed, mut out, mut bad) = (c.input(0).to_vec(), Vec::new(), Wire::ZERO);
        let bound = c.literal(GAMMA1, BITS).to_vec();
        for at in 0..16 {
            // The coefficient is `2^19` less the packed number, and below `2^19 - BETA` either way.
            let number = &packed[20 * at..][..20];
            let (low, high) = (
                above(&mut c, number, BETA),
                above(&mut c, number, 2 * GAMMA1 - BETA - 1),
            );
            let low = c.not(low);
            let outside = c.or(low, high);
            bad = c.or(bad, outside);
            out.push(modq::sub(&mut c, &bound, &modq::wide(number, BITS)));
        }
        out.push([bad].to_vec());
        modq::outputs(&mut c, &out);
        c.finish()
    }

    fn write_input(&self, words: &mut [u64]) {
        words.copy_from_slice(&self.0);
    }

    fn decode_output(words: &[u64]) -> Self::Output {
        (core::array::from_fn(|at| words[at]), words[16])
    }

    fn write_output(output: &Self::Output, words: &mut [u64]) {
        words[..16].copy_from_slice(&output.0);
        words[16] = output.1;
    }
}

/// The hints as the signature packs them (algorithm 21): 75 places, then each row's count so far.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hints(pub [u8; OMEGA + K]);

impl Gadget for Hints {
    /// The 83 bytes.
    const INPUT_WORDS: usize = (OMEGA + K).div_ceil(8);

    /// A bit a coefficient, a row after another, and whether the packing is malformed.
    type Output = ([[u64; 4]; K], u64);

    fn circuit() -> Circuit {
        let outputs: Vec<usize> = core::iter::repeat_n(N, K).chain([1]).collect();
        let mut c = Builder::new(&[8 * (OMEGA + K)], &outputs);
        let bytes: Vec<Vec<Wire>> = c.input(0).chunks(8).map(<[Wire]>::to_vec).collect();
        let (places, counts) = bytes.split_at(OMEGA);
        // The counts do not fall, and end at no more than the places there are.
        let mut bad = above(&mut c, &counts[K - 1], OMEGA as u64);
        for row in 1..K {
            let falls = below(&mut c, &counts[row], &counts[row - 1]);
            bad = c.or(bad, falls);
        }
        let mut rows = [[Wire::ZERO; N]; K];
        let mut before = [Wire::ZERO; K];
        for (at, place) in places.iter().enumerate() {
            // Place `at` is a row's whose count is above it and the row before's is not.
            let under: [Wire; K] =
                core::array::from_fn(|row| above(&mut c, &counts[row], at as u64));
            let used = under[K - 1];
            // A place not used is zero; one that goes on a row is above the place before it.
            let set = any(&mut c, place);
            let idle = c.not(used);
            let stray = c.and(idle, set);
            bad = c.or(bad, stray);
            if at > 0 {
                let starts = (0..K).fold(Wire::ZERO, |starts, row| {
                    let here = c.xor(under[row], before[row]);
                    c.or(starts, here)
                });
                let (goes_on, rises) = (c.not(starts), below(&mut c, &places[at - 1], place));
                let (goes_on, falls) = (c.and(used, goes_on), c.not(rises));
                let wrong = c.and(goes_on, falls);
                bad = c.or(bad, wrong);
            }
            let hot = one_hot(&mut c, place);
            for row in 0..K {
                let mine = if row == 0 {
                    under[0]
                } else {
                    c.xor(under[row], under[row - 1])
                };
                for (bit, &hot) in rows[row].iter_mut().zip(&hot) {
                    let hint = c.and(mine, hot);
                    *bit = c.xor(*bit, hint);
                }
            }
            before = under;
        }
        let mut out: Vec<Vec<Wire>> = rows.iter().map(|row| row.to_vec()).collect();
        out.push([bad].to_vec());
        modq::outputs(&mut c, &out);
        c.finish()
    }

    fn write_input(&self, words: &mut [u64]) {
        for (word, bytes) in words.iter_mut().zip(self.0.chunks(8)) {
            *word = bytes
                .iter()
                .rev()
                .fold(0, |word, &byte| word << 8 | u64::from(byte));
        }
    }

    fn decode_output(words: &[u64]) -> Self::Output {
        (
            core::array::from_fn(|row| core::array::from_fn(|word| words[4 * row + word])),
            words[4 * K],
        )
    }

    fn write_output(output: &Self::Output, words: &mut [u64]) {
        for (word, &value) in words
            .iter_mut()
            .zip(output.0.iter().flatten().chain([&output.1]))
        {
            *word = value;
        }
    }
}

/// Sixty-four coefficients of `w` with their hints: the high bits the hints correct (algorithm 40).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UseHint {
    /// The coefficients, below `q`.
    pub w: [u64; 64],
    /// A hint a coefficient.
    pub hints: u64,
}

impl Gadget for UseHint {
    /// The coefficients, then the hints.
    const INPUT_WORDS: usize = 65;

    /// `w1`, four bits a coefficient, as the challenge's hash reads it (algorithm 28).
    type Output = [u64; 4];

    fn circuit() -> Circuit {
        let inputs: Vec<usize> = core::iter::repeat_n(BITS, 64).chain([64]).collect();
        let mut c = Builder::new(&inputs, &[256]);
        for at in 0..64 {
            let (w, hint) = (c.input(at).to_vec(), c.input(64)[at]);
            // How many multiples of `GAMMA2` the number is above, from zero up: the high bits are half of
            // that, and the low part is above zero when it is odd.
            let over: Vec<Wire> = (0..32)
                .map(|step| above(&mut c, &w, step * GAMMA2))
                .collect();
            let odd = over.iter().fold(Wire::ZERO, |odd, &bit| c.xor(odd, bit));
            let high: Vec<Wire> = (0..4)
                .map(|bit| {
                    (1..=16usize)
                        .filter(|k| k.trailing_zeros() as usize >= bit)
                        .fold(Wire::ZERO, |sum, k| c.xor(sum, over[2 * k - 1]))
                })
                .collect();
            // A hint moves the high bits one up if the low part is above zero, one down if not, around 16.
            let even = c.not(odd);
            let down = c.and(hint, even);
            let moved = modq::sum(&mut c, &[high, [hint, down, down, down].to_vec()], 4);
            for (bit, &wire) in moved.iter().enumerate() {
                c.output(0, 4 * at + bit, wire);
            }
        }
        c.finish()
    }

    fn write_input(&self, words: &mut [u64]) {
        words[..64].copy_from_slice(&self.w);
        words[64] = self.hints;
    }

    fn decode_output(words: &[u64]) -> [u64; 4] {
        core::array::from_fn(|at| words[at])
    }

    fn write_output(output: &[u64; 4], words: &mut [u64]) {
        words.copy_from_slice(output);
    }
}

/// The first block of SHAKE256 of the challenge's hash: the signs, then the places (algorithm 29).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ball(pub [u64; 17]);

impl Gadget for Ball {
    /// The block.
    const INPUT_WORDS: usize = 17;

    /// The challenge's coefficients modulo `q`, and whether the block was too short for them.
    type Output = ([u64; N], u64);

    fn circuit() -> Circuit {
        let outputs: Vec<usize> = core::iter::repeat_n(BITS, N).chain([1]).collect();
        let mut c = Builder::new(&[64 * 17], &outputs);
        let block = c.input(0).to_vec();
        let (signs, places) = block.split_at(64);
        // Each coefficient as whether it is set and whether it is -1; and the step, one wire set: step `k`
        // fills coefficient `256 - TAU + k`, and the last wire says all are filled.
        let (mut set, mut minus) = ([Wire::ZERO; N], [Wire::ZERO; N]);
        let mut step: Vec<Wire> = core::iter::once(c.one())
            .chain(core::iter::repeat_n(Wire::ZERO, TAU))
            .collect();
        for place in places.chunks(8) {
            let hot = one_hot(&mut c, place);
            // The byte is taken if it is not above the coefficient being filled.
            let (mut within, mut taken, mut sign) = (Wire::ZERO, Wire::ZERO, Wire::ZERO);
            for (at, &hot) in hot.iter().enumerate() {
                within = c.xor(within, hot);
                if let Some(k) = at.checked_sub(N - TAU) {
                    let (fits, signed) = (c.and(step[k], within), c.and(step[k], signs[k]));
                    (taken, sign) = (c.xor(taken, fits), c.xor(sign, signed));
                }
            }
            // The coefficient filled takes the one at the byte's place, which takes the sign.
            let (mut was_set, mut was_minus) = (Wire::ZERO, Wire::ZERO);
            for at in 0..N {
                let (a, b) = (c.and(hot[at], set[at]), c.and(hot[at], minus[at]));
                (was_set, was_minus) = (c.xor(was_set, a), c.xor(was_minus, b));
            }
            for k in 0..TAU {
                let (at, fill) = (N - TAU + k, c.and(taken, step[k]));
                (set[at], minus[at]) = (
                    c.mux(fill, was_set, set[at]),
                    c.mux(fill, was_minus, minus[at]),
                );
            }
            for at in 0..N {
                let write = c.and(taken, hot[at]);
                (set[at], minus[at]) = (c.or(set[at], write), c.mux(write, sign, minus[at]));
            }
            step = (0..=TAU)
                .map(|k| {
                    let from = if k == 0 { Wire::ZERO } else { step[k - 1] };
                    c.mux(taken, from, step[k])
                })
                .collect();
        }
        // 1 is the low bit alone; -1 is `q - 1 = 2^23 - 2^13`, the ten high bits.
        let mut out: Vec<Vec<Wire>> = (0..N)
            .map(|at| {
                let plus = c.xor(set[at], minus[at]);
                (0..BITS)
                    .map(|bit| {
                        if bit == 0 {
                            plus
                        } else if bit >= 13 {
                            minus[at]
                        } else {
                            Wire::ZERO
                        }
                    })
                    .collect()
            })
            .collect();
        out.push([c.not(step[TAU])].to_vec());
        modq::outputs(&mut c, &out);
        c.finish()
    }

    fn write_input(&self, words: &mut [u64]) {
        words.copy_from_slice(&self.0);
    }

    fn decode_output(words: &[u64]) -> Self::Output {
        (core::array::from_fn(|at| words[at]), words[N])
    }

    fn write_output(output: &Self::Output, words: &mut [u64]) {
        words[..N].copy_from_slice(&output.0);
        words[N] = output.1;
    }
}

/// A polynomial of the key's `t1` as the key packs it, 10 bits a coefficient (algorithm 23).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct T1(pub [u64; 40]);

impl Gadget for T1 {
    /// The packed bits.
    const INPUT_WORDS: usize = 40;

    /// The coefficients times `2^13`, which are below `q` as they stand.
    type Output = [u64; N];

    fn circuit() -> Circuit {
        let mut c = Builder::new(&[10 * N], &[BITS; N]);
        for at in 0..10 * N {
            let wire = c.input(0)[at];
            c.output(at / 10, 13 + at % 10, wire);
        }
        c.finish()
    }

    fn write_input(&self, words: &mut [u64]) {
        words.copy_from_slice(&self.0);
    }

    fn decode_output(words: &[u64]) -> [u64; N] {
        core::array::from_fn(|at| words[at])
    }

    fn write_output(output: &[u64; N], words: &mut [u64]) {
        words.copy_from_slice(output);
    }
}

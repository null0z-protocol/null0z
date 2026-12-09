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

/// Copies of [`Places`] the hints' 75 places take, eight a copy.
pub const PLACES: usize = OMEGA.div_ceil(8);

/// Copies of [`Picks`] a block's 128 bytes of places take.
pub const PICKS: usize = 16;

/// The step [`Picks`] starts at, and the one it must end at: all sixty coefficients filled.
pub const PICKED: [u64; 2] = [1, 1 << TAU];

/// Eight places of the hints as the signature packs them (algorithm 21): 75 places, then each row's count so
/// far. A copy a word of the packing, each taking the rows the one before made, so that who checks a proof
/// walks eight places' gates and not 75's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Places {
    /// A bit a coefficient, a row after another, as the copies before left them.
    pub rows: [[u64; 4]; K],
    /// This copy's word of the packing, and the word before it.
    pub word: [u64; 2],
    /// The packing's last two words, which hold the counts.
    pub counts: [u64; 2],
    /// Which copy this is.
    pub copy: u64,
}

impl Gadget for Places {
    /// The rows, then the five words.
    const INPUT_WORDS: usize = 4 * K + 5;

    /// The rows with this copy's hints, and whether the packing is malformed.
    type Output = ([[u64; 4]; K], u64);

    fn circuit() -> Circuit {
        let inputs: Vec<usize> = core::iter::repeat_n(N, K)
            .chain([64, 64, 64, 24, 4])
            .collect();
        let outputs: Vec<usize> = core::iter::repeat_n(N, K).chain([1]).collect();
        let mut c = Builder::new(&inputs, &outputs);
        let mut rows: Vec<Vec<Wire>> = (0..K).map(|row| c.input(row).to_vec()).collect();
        let (word, last) = (c.input(K).to_vec(), c.input(K + 1)[56..].to_vec());
        let counts: Vec<Vec<Wire>> = c.input(K + 2)[8 * (OMEGA % 8)..]
            .chunks(8)
            .chain(c.input(K + 3).chunks(8))
            .map(<[Wire]>::to_vec)
            .collect();
        let copy = c.input(K + 4).to_vec();
        let which = one_hot(&mut c, &copy);
        // The counts do not fall, and end at no more than the places there are.
        let mut bad = above(&mut c, &counts[K - 1], OMEGA as u64);
        for row in 1..K {
            let falls = below(&mut c, &counts[row], &counts[row - 1]);
            bad = c.or(bad, falls);
        }
        for byte in 0..8 {
            // The last copy's word runs on into the counts.
            let (place, there) = (&word[8 * byte..][..8], byte < OMEGA % 8);
            let at: Vec<Wire> = c
                .literal(byte as u64, 3)
                .iter()
                .chain(&copy)
                .copied()
                .chain([Wire::ZERO])
                .collect();
            // The place is a row's whose count is above it and the row before's is not.
            let under: Vec<Wire> = (0..K).map(|row| below(&mut c, &at, &counts[row])).collect();
            // A place not used is zero; one that goes on a row is above the place before it, and a row
            // starts where a count is the place's number.
            let (set, idle) = (any(&mut c, place), c.not(under[K - 1]));
            let stray = c.and(idle, set);
            let stray = if there {
                stray
            } else {
                let past = c.not(which[PLACES - 1]);
                c.and(stray, past)
            };
            bad = c.or(bad, stray);
            let mut starts = if byte == 0 { which[0] } else { Wire::ZERO };
            for count in &counts {
                let differs: Vec<Wire> =
                    count.iter().zip(&at).map(|(&a, &b)| c.xor(a, b)).collect();
                let differs = any(&mut c, &differs);
                let same = c.not(differs);
                starts = c.or(starts, same);
            }
            let before = if byte == 0 {
                &last[..]
            } else {
                &word[8 * (byte - 1)..][..8]
            };
            let (goes_on, rises) = (c.not(starts), below(&mut c, before, place));
            let (goes_on, falls) = (c.and(under[K - 1], goes_on), c.not(rises));
            let wrong = c.and(goes_on, falls);
            bad = c.or(bad, wrong);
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
        }
        rows.push([bad].to_vec());
        for (port, row) in rows.iter().enumerate() {
            for (bit, &wire) in row.iter().enumerate() {
                c.output(port, bit, wire);
            }
        }
        c.finish()
    }

    fn write_input(&self, words: &mut [u64]) {
        let all = self
            .rows
            .iter()
            .flatten()
            .chain(&self.word)
            .chain(&self.counts)
            .chain([&self.copy]);
        words
            .iter_mut()
            .zip(all)
            .for_each(|(word, &value)| *word = value);
    }

    fn decode_output(words: &[u64]) -> Self::Output {
        (
            core::array::from_fn(|row| core::array::from_fn(|word| words[4 * row + word])),
            words[4 * K],
        )
    }

    fn write_output(output: &Self::Output, words: &mut [u64]) {
        let all = output.0.iter().flatten().chain([&output.1]);
        words
            .iter_mut()
            .zip(all)
            .for_each(|(word, &value)| *word = value);
    }
}

/// Sixteen coefficients of `w` with their hints: the high bits the hints correct (algorithm 40).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UseHint {
    /// The coefficients, below `q`.
    pub w: [u64; 16],
    /// A hint a coefficient, for sixty-four of them.
    pub hints: u64,
    /// Which sixteen of the hints are these coefficients'.
    pub quarter: u64,
}

impl Gadget for UseHint {
    /// The coefficients, the hints, and the quarter.
    const INPUT_WORDS: usize = 18;

    /// `w1`, four bits a coefficient, as the challenge's hash reads it (algorithm 28).
    type Output = u64;

    fn circuit() -> Circuit {
        let inputs: Vec<usize> = core::iter::repeat_n(BITS, 16).chain([64, 2]).collect();
        let mut c = Builder::new(&inputs, &[64]);
        let quarter = c.input(17).to_vec();
        let quarter = one_hot(&mut c, &quarter);
        for at in 0..16 {
            let w = c.input(at).to_vec();
            let hint = (0..4).fold(Wire::ZERO, |hint, part| {
                let mine = c.and(quarter[part], c.input(16)[16 * part + at]);
                c.xor(hint, mine)
            });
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
        words[..16].copy_from_slice(&self.w);
        (words[16], words[17]) = (self.hints, self.quarter);
    }

    fn decode_output(words: &[u64]) -> u64 {
        words[0]
    }

    fn write_output(output: &u64, words: &mut [u64]) {
        words[0] = *output;
    }
}

/// Eight bytes of places from the first block of SHAKE256 of the challenge's hash (algorithm 29), a copy a
/// word of the block after its signs, each taking what the one before left.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Picks {
    /// Whether each coefficient is set, and whether it is -1.
    pub filled: [[u64; 4]; 2],
    /// The step, one bit set: step `k` fills coefficient `256 - TAU + k`, and bit `TAU` says all are filled.
    pub step: u64,
    /// The block's signs.
    pub signs: u64,
    /// The eight places.
    pub places: u64,
}

impl Gadget for Picks {
    /// The coefficients, the step, the signs and the places.
    const INPUT_WORDS: usize = 11;

    /// The coefficients and the step after these places.
    type Output = ([[u64; 4]; 2], u64);

    fn circuit() -> Circuit {
        let mut c = Builder::new(&[N, N, 64, 64, 64], &[N, N, 64]);
        let (mut set, mut minus) = (c.input(0).to_vec(), c.input(1).to_vec());
        let (mut step, signs) = (c.input(2)[..=TAU].to_vec(), c.input(3).to_vec());
        let places = c.input(4).to_vec();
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
        for (port, wires) in [set, minus, step].iter().enumerate() {
            for (bit, &wire) in wires.iter().enumerate() {
                c.output(port, bit, wire);
            }
        }
        c.finish()
    }

    fn write_input(&self, words: &mut [u64]) {
        let all = self
            .filled
            .iter()
            .flatten()
            .chain([&self.step, &self.signs, &self.places]);
        words
            .iter_mut()
            .zip(all)
            .for_each(|(word, &value)| *word = value);
    }

    fn decode_output(words: &[u64]) -> Self::Output {
        (
            core::array::from_fn(|half| core::array::from_fn(|word| words[4 * half + word])),
            words[8],
        )
    }

    fn write_output(output: &Self::Output, words: &mut [u64]) {
        let all = output.0.iter().flatten().chain([&output.1]);
        words
            .iter_mut()
            .zip(all)
            .for_each(|(word, &value)| *word = value);
    }
}

/// The challenge as [`Picks`] leaves it: whether each coefficient is set, and whether it is -1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ball(pub [[u64; 4]; 2]);

impl Gadget for Ball {
    /// A bit a coefficient, twice.
    const INPUT_WORDS: usize = 8;

    /// The challenge's coefficients modulo `q`.
    type Output = [u64; N];

    fn circuit() -> Circuit {
        let mut c = Builder::new(&[N, N], &[BITS; N]);
        // 1 is the low bit alone; -1 is `q - 1 = 2^23 - 2^13`, the ten high bits.
        for at in 0..N {
            let (set, minus) = (c.input(0)[at], c.input(1)[at]);
            let plus = c.xor(set, minus);
            c.output(at, 0, plus);
            (13..BITS).for_each(|bit| c.output(at, bit, minus));
        }
        c.finish()
    }

    fn write_input(&self, words: &mut [u64]) {
        words
            .iter_mut()
            .zip(self.0.iter().flatten())
            .for_each(|(word, &value)| *word = value);
    }

    fn decode_output(words: &[u64]) -> [u64; N] {
        core::array::from_fn(|at| words[at])
    }

    fn write_output(output: &[u64; N], words: &mut [u64]) {
        words.copy_from_slice(output);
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

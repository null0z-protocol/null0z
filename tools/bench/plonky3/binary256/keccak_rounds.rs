//! Three rounds of Keccak-f\[1600\] (FIPS 202, Section 3.3), their round constants an input.
//!
//! Eight instances wired in a chain, each with its rounds' constants pinned, are one permutation.
//!
//! A verifier checks this circuit's gate list in place of the whole permutation's, an eighth of the work.

use alloc::vec;

use super::Gadget;
use super::keccak::{RC, round};
use crate::circuit::{Builder, Circuit, Wire, Word};

/// Rounds per instance.
pub const ROUNDS: usize = 3;

/// The bits a round constant can set: `2^j - 1` (FIPS 202, Section 3.2.5).
const RC_BITS: [usize; 7] = [0, 1, 3, 7, 15, 31, 63];

/// A state of 25 lanes and the constants of the rounds to run on it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KeccakRounds {
    /// The lanes, lane `x + 5 y` at index `x + 5 y`.
    pub state: [u64; 25],
    /// The rounds' constants, from [`KeccakRounds::constants`].
    pub constants: u64,
}

impl KeccakRounds {
    /// The constants of the rounds from `first` on: seven bits a round, the first round lowest.
    #[must_use]
    pub fn constants(first: usize) -> u64 {
        let bits = |rc: u64| {
            RC_BITS
                .iter()
                .enumerate()
                .fold(0, |k, (j, &bit)| k | (rc >> bit & 1) << j)
        };
        RC[first..first + ROUNDS]
            .iter()
            .enumerate()
            .fold(0, |k, (i, &rc)| k | bits(rc) << (7 * i))
    }
}

impl Gadget for KeccakRounds {
    /// The lanes, then the constants.
    const INPUT_WORDS: usize = 26;

    /// The lanes after the rounds.
    type Output = [u64; 25];

    fn circuit() -> Circuit {
        let mut c = Builder::new(&[1600, 7 * ROUNDS], &[1600]);
        let input = c.input(0);
        let mut a: [Word; 25] = core::array::from_fn(|i| Word::from(&input[64 * i..64 * (i + 1)]));
        for i in 0..ROUNDS {
            let mut k = vec![Wire::ZERO; 64];
            for (j, &bit) in RC_BITS.iter().enumerate() {
                k[bit] = c.input(1)[7 * i + j];
            }
            round(&mut c, &mut a, &Word::from(&k[..]));
        }
        for (i, lane) in a.iter().enumerate() {
            for (bit, &wire) in lane.iter().enumerate() {
                c.output(0, 64 * i + bit, wire);
            }
        }
        c.finish()
    }

    fn write_input(&self, words: &mut [u64]) {
        words[..25].copy_from_slice(&self.state);
        words[25] = self.constants;
    }

    fn decode_output(words: &[u64]) -> [u64; 25] {
        core::array::from_fn(|i| words[i])
    }

    fn write_output(output: &[u64; 25], words: &mut [u64]) {
        words.copy_from_slice(output);
    }
}

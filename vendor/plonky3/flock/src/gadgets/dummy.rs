//! A note of value 0: the coin's spec, "Transaction and spend circuit", "A dummy input of value 0 skips the
//! membership check", and step 5, its nullifier's own name.
//!
//! One part an input. It is given the note's value, the root its path ends in, the payment's anchor, and the
//! difference of the two states a nullifier's hash may start from. It gives the root's difference from the
//! anchor where the value is not zero, which the caller's wiring fixes to zero, and the states' difference
//! where the value is zero, which the wiring adds to the nullifier's start. So which name a nullifier has is
//! the value's doing and nothing the prover picks.

use super::Gadget;
use super::merkle::DIGEST;
use crate::circuit::{Builder, Circuit};

/// What one input's part is given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Dummy {
    /// The note's value.
    pub value: u64,
    /// The root the note's path ends in.
    pub root: [u64; DIGEST],
    /// The payment's anchor.
    pub anchor: [u64; DIGEST],
    /// The start of a real note's nullifier, added to that of a dummy's.
    pub other: [u64; 25],
}

impl Gadget for Dummy {
    /// The value, the root, the anchor, then the starts' difference.
    const INPUT_WORDS: usize = 1 + 2 * DIGEST + 25;

    /// The root's difference from the anchor if the note has a value; the starts' difference if it has none.
    type Output = ([u64; DIGEST], [u64; 25]);

    fn circuit() -> Circuit {
        let mut c = Builder::new(
            &[64, 64 * DIGEST, 64 * DIGEST, 64 * 25],
            &[64 * DIGEST, 64 * 25],
        );
        let mut valued = c.input(0)[0];
        for bit in 1..64 {
            let next = c.input(0)[bit];
            valued = c.or(valued, next);
        }
        let none = c.not(valued);
        for bit in 0..64 * DIGEST {
            let differs = c.xor(c.input(1)[bit], c.input(2)[bit]);
            c.and_output(0, bit, differs, valued);
        }
        for bit in 0..64 * 25 {
            let other = c.input(3)[bit];
            c.and_output(1, bit, other, none);
        }
        c.finish()
    }

    fn write_input(&self, words: &mut [u64]) {
        words[0] = self.value;
        words[1..=DIGEST].copy_from_slice(&self.root);
        words[1 + DIGEST..=2 * DIGEST].copy_from_slice(&self.anchor);
        words[1 + 2 * DIGEST..].copy_from_slice(&self.other);
    }

    fn decode_output(words: &[u64]) -> Self::Output {
        (
            core::array::from_fn(|word| words[word]),
            core::array::from_fn(|word| words[DIGEST + word]),
        )
    }

    fn write_output(output: &Self::Output, words: &mut [u64]) {
        words[..DIGEST].copy_from_slice(&output.0);
        words[DIGEST..].copy_from_slice(&output.1);
    }
}

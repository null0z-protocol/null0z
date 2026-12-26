//! A note that holds nothing: the coin's spec, "Transaction and spend circuit", "A dummy input skips the
//! membership check", and step 5, its nullifier's own name.
//!
//! One part an input. It is given the note's value and amount, the root its path ends in, the payment's anchor,
//! the difference of the two states a nullifier's hash may start from, and whether a contract's rule takes the note,
//! which then counts as holding something whatever it holds. It gives the root's difference from
//! the anchor where either is not zero, which the caller's wiring fixes to zero, and the states' difference
//! where both are zero, which the wiring adds to the nullifier's start. So which name a nullifier has is what the
//! note holds and nothing the prover picks.

use super::Gadget;
use super::merkle::DIGEST;
use crate::circuit::{Builder, Circuit};

/// What one input's part is given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Dummy {
    /// The note's value.
    pub value: u64,
    /// How much it holds of a thing beside its coins.
    pub amount: u64,
    /// The root the note's path ends in.
    pub root: [u64; DIGEST],
    /// The payment's anchor.
    pub anchor: [u64; DIGEST],
    /// The start of a real note's nullifier, added to that of a dummy's.
    pub other: [u64; 25],
    /// Whether a contract's rule takes the note, by the lowest bit.
    pub taken: u64,
}

impl Gadget for Dummy {
    /// The value and the amount, the root, the anchor, the starts' difference, then whether a rule takes the note.
    const INPUT_WORDS: usize = 2 + 2 * DIGEST + 25 + 1;

    /// The root's difference from the anchor if the note holds anything; the starts' difference if nothing.
    type Output = ([u64; DIGEST], [u64; 25]);

    fn circuit() -> Circuit {
        let mut c = Builder::new(
            &[128, 64 * DIGEST, 64 * DIGEST, 64 * 25, 64],
            &[64 * DIGEST, 64 * 25],
        );
        let mut holds = c.input(4)[0];
        for bit in 0..128 {
            let next = c.input(0)[bit];
            holds = c.or(holds, next);
        }
        let none = c.not(holds);
        for bit in 0..64 * DIGEST {
            let differs = c.xor(c.input(1)[bit], c.input(2)[bit]);
            c.and_output(0, bit, differs, holds);
        }
        for bit in 0..64 * 25 {
            let other = c.input(3)[bit];
            c.and_output(1, bit, other, none);
        }
        c.finish()
    }

    fn write_input(&self, words: &mut [u64]) {
        words[..2].copy_from_slice(&[self.value, self.amount]);
        words[2..2 + DIGEST].copy_from_slice(&self.root);
        words[2 + DIGEST..2 + 2 * DIGEST].copy_from_slice(&self.anchor);
        words[2 + 2 * DIGEST..][..25].copy_from_slice(&self.other);
        words[2 + 2 * DIGEST + 25] = self.taken;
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

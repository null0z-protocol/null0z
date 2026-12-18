//! Random gates: the part of a hidden proof's circuit that moves the zerocheck's three last values (the coin's
//! `docs/zero-knowledge-binary.md`, point 2).
//!
//! Those values are sums over the gates' rows, which random words that no gate reads do not reach. So the
//! circuit carries gates of its own on random bits: `s * 0`, which moves the left value, `0 * t`, which moves the
//! right, and the input rows of `s` and `t`, which move the output's. The zeros are a free input the prover
//! leaves at zero; any value of it satisfies the gates.
//!
//! The part also holds random words no gate reads, whose input rows move the output's value apart from the gates.
//! What makes the three values uniform together is where these rows lie, not how many there are: each kind of row
//! fills aligned blocks of whole words across the copies, so its weights at the zerocheck's point span the
//! challenge field for all but a negligible set of points (the coin's `docs/zero-knowledge-binary.md`, "The
//! zerocheck's last values"; tested at the payment's layout in `hidden.rs`). A part is kept no larger than a
//! tree node, the order a composite circuit wants.

use super::Gadget;
use crate::circuit::{Builder, Circuit};
use zeroize::Zeroize;

/// Words of random bits on each side: whole words, so each kind of gate fills aligned blocks across the copies.
pub const WORDS: usize = 6;

/// Random words no gate reads, in one part.
pub const PAD: usize = 32;

/// Parts in an instance of a hidden circuit, as a power of two.
pub const LOG_COPIES: usize = 8;

/// The random bits of one part.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Blind {
    /// The left factors of the gates `s * 0`.
    pub left: [u64; WORDS],
    /// The right factors of the gates `0 * t`.
    pub right: [u64; WORDS],
    /// The words no gate reads.
    pub pad: [u64; PAD],
}

impl Zeroize for Blind {
    fn zeroize(&mut self) {
        (
            self.left.zeroize(),
            self.right.zeroize(),
            self.pad.zeroize(),
        );
    }
}

impl Gadget for Blind {
    /// The left factors, the right factors, the zeros, then the unread words.
    const INPUT_WORDS: usize = 3 * WORDS + PAD;

    /// Nothing: the part has no output port.
    type Output = ();

    fn circuit() -> Circuit {
        let mut c = Builder::new(&[64 * WORDS, 64 * WORDS, 64 * WORDS, 64 * PAD], &[]);
        for bit in 0..64 * WORDS {
            let (s, t, zero) = (c.input(0)[bit], c.input(1)[bit], c.input(2)[bit]);
            c.and(s, zero);
            c.and(zero, t);
        }
        c.finish()
    }

    fn write_input(&self, words: &mut [u64]) {
        words[..WORDS].copy_from_slice(&self.left);
        words[WORDS..2 * WORDS].copy_from_slice(&self.right);
        words[2 * WORDS..3 * WORDS].fill(0);
        words[3 * WORDS..].copy_from_slice(&self.pad);
    }

    fn decode_output(_: &[u64]) {}

    fn write_output((): &(), _: &mut [u64]) {}
}

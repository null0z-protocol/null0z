//! An output's second commitment: the coin's spec, "Changing a primitive quickly", the shadow commitment.
//!
//! ```text
//!     cm2 = SHA-512(the name's block, value, rho, inner2)
//! ```
//!
//! One part an output: two blocks of SHA-512 from the state the name's block leaves, which the caller's wiring
//! fixes. The value and `rho` are the wires the first commitment hashes, so the two commit to one note.

use alloc::vec::Vec;

use super::Gadget;
use super::merkle::DIGEST;
use super::sha512::compress;
use crate::circuit::{Builder, Circuit, Word};

/// The bytes hashed before the message: one block, which holds the name.
pub const NAMED: usize = 128;

/// What one output's part is given: lanes are bytes in order, low byte first, as the coin's hashes have them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shadow {
    /// The state after the name's block.
    pub start: [u64; DIGEST],
    /// The note's value.
    pub value: u64,
    /// The note's `rho`.
    pub rho: [u64; DIGEST],
    /// `inner2`, the prover's to give.
    pub inner: [u64; DIGEST],
}

/// A lane as the big-endian word SHA-512 reads, or back: its bytes turned, which needs no gate.
fn turned(lane: &[crate::circuit::Wire]) -> Word {
    lane.chunks(8).rev().flatten().copied().collect()
}

impl Gadget for Shadow {
    /// The start, the value, `rho`, then `inner2`.
    const INPUT_WORDS: usize = 1 + 3 * DIGEST;

    /// The second commitment, as lanes.
    type Output = [u64; DIGEST];

    fn circuit() -> Circuit {
        let mut c = Builder::new(&[512, 64, 512, 512], &[512]);
        let state = Word::split_u64(c.input(0));
        let message: Vec<Word> = (1..4)
            .flat_map(|port| c.input(port).chunks(64).map(turned).collect::<Vec<_>>())
            .collect();
        // The 17 words, the padding's first bit, and the length in bits of all that was hashed.
        let bits = 8 * (NAMED + 8 * message.len()) as u64;
        let mut last: Vec<Word> = (0..16).map(|_| c.literal(0, 64)).collect();
        (last[0], last[1], last[15]) = (
            message[16].clone(),
            c.literal(1 << 63, 64),
            c.literal(bits, 64),
        );
        let first = compress(&mut c, &state, message[..16].to_vec());
        for (i, out) in compress(&mut c, &first, last).iter().enumerate() {
            for (bit, &wire) in turned(out).iter().enumerate() {
                c.output(0, 64 * i + bit, wire);
            }
        }
        c.finish()
    }

    fn write_input(&self, words: &mut [u64]) {
        words[..DIGEST].copy_from_slice(&self.start);
        words[DIGEST] = self.value;
        words[DIGEST + 1..=2 * DIGEST].copy_from_slice(&self.rho);
        words[2 * DIGEST + 1..].copy_from_slice(&self.inner);
    }

    fn decode_output(words: &[u64]) -> Self::Output {
        core::array::from_fn(|i| words[i])
    }

    fn write_output(output: &Self::Output, words: &mut [u64]) {
        words[..DIGEST].copy_from_slice(output);
    }
}

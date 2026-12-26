//! An output's second commitment: the coin's spec, "Changing a primitive quickly", the shadow commitment.
//!
//! ```text
//!     cm2 = BLAKE2b-512(the name's block, value, amount, asset, rho, inner2)
//! ```
//!
//! One part an output: two compressions of BLAKE2b from the state the name's block leaves, which the caller's
//! wiring fixes (protocol 14; SHA-512 before). All but `inner2` are the wires the first commitment hashes, so the
//! two commit to one note. BLAKE2b reads words low byte first, as the coin's lanes are, so no byte is turned.
//!
//! A move, which makes its output itself, works `inner2` out too ([`Inner`]):
//!
//! ```text
//!     inner2 = BLAKE2b-512(the name's block, owner2, r, lock)
//! ```

use alloc::vec::Vec;

use super::Gadget;
use super::blake2b::{compress, native};
use super::lock;
use super::merkle::DIGEST;
use crate::circuit::{Builder, Circuit, Word};

/// The bytes hashed before the message: one block, which holds the name.
pub const NAMED: usize = 128;

/// Words of a lock's bytes.
const LOCK: usize = lock::BYTES.div_ceil(8);

/// BLAKE2b-512 of `bytes` bytes after a name's block, which left `state`: two blocks, the second filled with zeros.
fn hash(c: &mut Builder, state: &[Word], message: &[Word], bytes: usize) -> Vec<Word> {
    let mut last: Vec<Word> = (0..16).map(|_| c.literal(0, 64)).collect();
    last[..message.len() - 16].clone_from_slice(&message[16..]);
    let first = compress(c, state, &message[..16], NAMED as u64 + 128, false);
    compress(c, &first, &last, (NAMED + bytes) as u64, true)
}

/// Gives `words` out at port 0.
fn give(c: &mut Builder, words: &[Word]) {
    for (i, out) in words.iter().enumerate() {
        for (bit, &wire) in out.iter().enumerate() {
            c.output(0, 64 * i + bit, wire);
        }
    }
}

/// What one output's part is given: lanes are bytes in order, low byte first, as the coin's hashes have them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shadow {
    /// The state after the name's block.
    pub start: [u64; DIGEST],
    /// The note's value.
    pub value: u64,
    /// How much it holds of a thing beside its coins.
    pub amount: u64,
    /// What that thing is.
    pub asset: [u64; DIGEST],
    /// The note's `rho`.
    pub rho: [u64; DIGEST],
    /// `inner2`, the prover's to give.
    pub inner: [u64; DIGEST],
}

impl Gadget for Shadow {
    /// The start, the value, the amount, the asset, `rho`, then `inner2`.
    const INPUT_WORDS: usize = 2 + 4 * DIGEST;

    /// The second commitment, as lanes.
    type Output = [u64; DIGEST];

    fn circuit() -> Circuit {
        let mut c = Builder::new(&[512, 64, 64, 512, 512, 512], &[512]);
        let state = Word::split_u64(c.input(0));
        let message: Vec<Word> = (1..6)
            .flat_map(|port| {
                c.input(port)
                    .chunks(64)
                    .map(|lane| lane.iter().copied().collect())
                    .collect::<Vec<_>>()
            })
            .collect();
        let out = hash(&mut c, &state, &message, 8 * message.len());
        give(&mut c, &out);
        c.finish()
    }

    fn write_input(&self, words: &mut [u64]) {
        words[..DIGEST].copy_from_slice(&self.start);
        words[DIGEST..DIGEST + 2].copy_from_slice(&[self.value, self.amount]);
        for (at, digest) in [self.asset, self.rho, self.inner].iter().enumerate() {
            words[DIGEST * (at + 1) + 2..][..DIGEST].copy_from_slice(digest);
        }
    }

    fn decode_output(words: &[u64]) -> Self::Output {
        core::array::from_fn(|i| words[i])
    }

    fn write_output(output: &Self::Output, words: &mut [u64]) {
        words[..DIGEST].copy_from_slice(output);
    }
}

/// What `inner2` is worked out from, lanes as in [`Shadow`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Inner {
    /// The state after the name's block.
    pub start: [u64; DIGEST],
    /// The second owner tag.
    pub owner: [u64; DIGEST],
    /// The note's randomness.
    pub r: [u64; DIGEST],
    /// The note's lock, zero for none.
    pub lock: [u8; lock::BYTES],
}

impl Inner {
    /// `inner2`, for who knows what it is of.
    #[must_use]
    pub fn native(&self) -> [u64; DIGEST] {
        let mut words = [0; Self::INPUT_WORDS + 2];
        self.write_input(&mut words[..Self::INPUT_WORDS]);
        let block = |at: usize| core::array::from_fn(|word| words[DIGEST + 16 * at + word]);
        let first = native(&self.start, &block(0), NAMED as u64 + 128, false);
        let bytes = (NAMED + 16 * DIGEST + lock::BYTES) as u64;
        native(&first, &block(1), bytes, true)
    }
}

impl Gadget for Inner {
    /// The start, the owner tag, `r`, then the lock.
    const INPUT_WORDS: usize = 3 * DIGEST + LOCK;

    /// `inner2`, as lanes.
    type Output = [u64; DIGEST];

    fn circuit() -> Circuit {
        let mut c = Builder::new(&[512, 512, 512, 8 * lock::BYTES], &[512]);
        let state = Word::split_u64(c.input(0));
        let zero = c.literal(0, 64);
        let message: Vec<Word> = (1..4)
            .flat_map(|port| {
                c.input(port)
                    .chunks(64)
                    .map(|lane| {
                        let rest = zero.iter().skip(lane.len());
                        lane.iter().chain(rest).copied().collect()
                    })
                    .collect::<Vec<_>>()
            })
            .collect();
        let out = hash(&mut c, &state, &message, 16 * DIGEST + lock::BYTES);
        give(&mut c, &out);
        c.finish()
    }

    fn write_input(&self, words: &mut [u64]) {
        for (at, digest) in [self.start, self.owner, self.r].iter().enumerate() {
            words[DIGEST * at..][..DIGEST].copy_from_slice(digest);
        }
        for (word, bytes) in words[3 * DIGEST..].iter_mut().zip(self.lock.chunks(8)) {
            *word = bytes
                .iter()
                .rev()
                .fold(0, |word, &byte| word << 8 | u64::from(byte));
        }
    }

    fn decode_output(words: &[u64]) -> Self::Output {
        core::array::from_fn(|i| words[i])
    }

    fn write_output(output: &Self::Output, words: &mut [u64]) {
        words[..DIGEST].copy_from_slice(output);
    }
}

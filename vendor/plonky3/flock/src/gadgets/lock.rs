//! Who may spend a note, and under which key its nullifier is made: the coin's spec, "Transaction and spend
//! circuit", steps 5 and 6, and "Swaps".
//!
//! One part an input. A note without a lock (105 zero bytes) is spent by its owner. A locked one is spent by
//! its owner if the lock's hash is the hash of the transaction's `reveal`, or by the lock's refund owner once
//! the transaction's `not_before` has reached the lock's height. `reveal` is public, so its two hashes
//! (SHA-256, Keccak-256) are the verifier's to work out, and the part only compares. A locked note of value
//! has its nullifier under `r`, any other under `nk`.
//!
//! The lock as the coin writes it: the hash (32 bytes), the height (8, little-endian), the refund owner's tag
//! (64), then which hash (0 SHA-256, 1 Keccak-256).

use alloc::vec::Vec;

use super::Gadget;
use super::merkle::DIGEST;
use crate::circuit::{Builder, Circuit, Wire};

/// Bytes of a lock.
pub const BYTES: usize = 105;

/// Words of a lock.
const WORDS: usize = BYTES.div_ceil(8);

/// What one input's part is given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lock {
    /// The note's lock, zero for none.
    pub lock: [u8; BYTES],
    /// The spender's owner tag.
    pub spender: [u64; DIGEST],
    /// The owner tag the note was paid to.
    pub owner: [u64; DIGEST],
    /// SHA-256 and Keccak-256 of the transaction's `reveal`.
    pub reveal: [[u64; 4]; 2],
    /// The transaction's `not_before`.
    pub not_before: u64,
    /// The spender's nullifier key.
    pub nk: [u64; DIGEST],
    /// The note's randomness.
    pub r: [u64; DIGEST],
    /// The note's value.
    pub value: u64,
}

/// Whether any of `bits` is set.
fn any(c: &mut Builder, bits: &[Wire]) -> Wire {
    bits.iter().fold(Wire::ZERO, |any, &bit| c.or(any, bit))
}

/// Whether `x` and `y` are the same bits.
fn same(c: &mut Builder, x: &[Wire], y: &[Wire]) -> Wire {
    let differs = c.xor_word(x, y);
    let differs = any(c, &differs);
    c.not(differs)
}

impl Gadget for Lock {
    /// The lock, the spender's tag, the note's owner tag, the two hashes of `reveal`, `not_before`, `nk`, `r`,
    /// then the value.
    const INPUT_WORDS: usize = WORDS + 2 * DIGEST + 2 * 4 + 1 + 2 * DIGEST + 1;

    /// Whether the spend is refused, which the caller's wiring fixes to zero, and the nullifier's key.
    type Output = (u64, [u64; DIGEST]);

    fn circuit() -> Circuit {
        let tag = 64 * DIGEST;
        let mut c = Builder::new(
            &[8 * BYTES, tag, tag, 256, 256, 64, tag, tag, 64],
            &[1, tag],
        );
        let port = |c: &Builder, port: usize| c.input(port).to_vec();
        let (lock, spender, owner) = (port(&c, 0), port(&c, 1), port(&c, 2));
        let (hash, height, refund, with) =
            (&lock[..256], &lock[256..320], &lock[320..832], &lock[832..]);
        let value = port(&c, 8);
        let (locked, valued) = (any(&mut c, &lock), any(&mut c, &value));

        // The owner's way: the lock's hash is `reveal`'s under the lock's function, one of the two.
        let (sha, keccak) = (port(&c, 3), port(&c, 4));
        let opened: Vec<Wire> = (0..256)
            .map(|bit| c.mux(with[0], keccak[bit], sha[bit]))
            .collect();
        let (opened, other) = (same(&mut c, hash, &opened), any(&mut c, &with[1..]));
        let other = c.not(other);
        let (mine, opened) = (same(&mut c, &spender, &owner), c.and(opened, other));
        let claimed = c.and(mine, opened);

        // The refund owner's way: `not_before` is not below the height, compared from the low bit up.
        let not_before = port(&c, 5);
        let below = (0..64).fold(Wire::ZERO, |below, bit| {
            let differs = c.xor(not_before[bit], height[bit]);
            c.mux(differs, height[bit], below)
        });
        let (theirs, reached) = (same(&mut c, &spender, refund), c.not(below));
        let refunded = c.and(theirs, reached);

        let either = c.or(claimed, refunded);
        let allowed = c.mux(locked, either, mine);
        let refused = c.not(allowed);
        c.output(0, 0, refused);

        let (nk, r, under_r) = (port(&c, 6), port(&c, 7), c.and(locked, valued));
        for bit in 0..tag {
            let key = c.mux(under_r, r[bit], nk[bit]);
            c.output(1, bit, key);
        }
        c.finish()
    }

    fn write_input(&self, words: &mut [u64]) {
        let mut lock = [0; 8 * WORDS];
        lock[..BYTES].copy_from_slice(&self.lock);
        let lock = lock
            .chunks_exact(8)
            .map(|word| u64::from_le_bytes(word.try_into().expect("eight bytes")));
        let digests = self.spender.into_iter().chain(self.owner);
        let public = self.reveal.into_iter().flatten().chain([self.not_before]);
        let keys = self.nk.into_iter().chain(self.r).chain([self.value]);
        for (word, value) in words
            .iter_mut()
            .zip(lock.chain(digests).chain(public).chain(keys))
        {
            *word = value;
        }
    }

    fn decode_output(words: &[u64]) -> Self::Output {
        (words[0], core::array::from_fn(|word| words[1 + word]))
    }

    fn write_output(output: &Self::Output, words: &mut [u64]) {
        words[0] = output.0;
        words[1..].copy_from_slice(&output.1);
    }
}

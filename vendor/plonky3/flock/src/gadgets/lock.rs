//! Who may spend a note, and under which key its nullifier is made: the coin's spec, "Transaction and spend
//! circuit", steps 5 and 6, "Swaps" and "Private sales".
//!
//! One part an input. A note without a lock (105 zero bytes) is spent by its owner. A locked one is spent by
//! its owner if the lock's hash is the hash of the transaction's `reveal`, or by the lock's refund owner once
//! the transaction's `not_before` has reached the lock's height. `reveal` is public, so its two hashes
//! (SHA-256, Keccak-256) are the verifier's to work out, and the part only compares. A note for sale is its
//! owner's as if it had no lock, and anybody's whose payment makes, first of its outputs, the note the lock names.
//! A contract's note is spent as the contract's rule says ([`super::rule`]), which is not this part's to check, or by
//! the person it goes back to, as a refund is. A locked note that holds anything and one that a rule takes have their
//! nullifiers under `r`, any other under `nk`.
//!
//! The lock as the coin writes it: the hash (32 bytes), the height (8, little-endian), the refund owner's tag
//! (64), then which kind it is (0 SHA-256, 1 Keccak-256, 2 a sale, 3 a contract's). A sale's names in the refund
//! owner's place the hash of the note it is sold for, a contract's in the hash's place the secret of the seal for whom
//! the note goes back to.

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
    /// How much it holds of a thing beside its coins.
    pub amount: u64,
    /// The hash of the first note the payment makes, as a sale's lock names it.
    pub sold_for: [u64; DIGEST],
    /// Whether a contract's rule takes the note, by the lowest bit.
    pub taken: u64,
}

/// Whether any of `bits` is set.
pub(super) fn any(c: &mut Builder, bits: &[Wire]) -> Wire {
    bits.iter().fold(Wire::ZERO, |any, &bit| c.or(any, bit))
}

/// Whether `x` and `y` are the same bits.
pub(super) fn same(c: &mut Builder, x: &[Wire], y: &[Wire]) -> Wire {
    let differs = c.xor_word(x, y);
    let differs = any(c, &differs);
    c.not(differs)
}

impl Gadget for Lock {
    /// The lock, the spender's tag, the note's owner tag, the two hashes of `reveal`, `not_before`, `nk`, `r`,
    /// the value and the amount, the hash of the first note made, then whether a rule takes the note.
    const INPUT_WORDS: usize = WORDS + 2 * DIGEST + 2 * 4 + 1 + 2 * DIGEST + 2 + DIGEST + 1;

    /// Whether the spend is refused, which the caller's wiring fixes to zero, and the nullifier's key.
    type Output = (u64, [u64; DIGEST]);

    fn circuit() -> Circuit {
        let tag = 64 * DIGEST;
        let mut c = Builder::new(
            &[8 * BYTES, tag, tag, 256, 256, 64, tag, tag, 128, tag, 64],
            &[1, tag],
        );
        let port = |c: &Builder, port: usize| c.input(port).to_vec();
        let (lock, spender, owner) = (port(&c, 0), port(&c, 1), port(&c, 2));
        let (hash, height, refund, with) =
            (&lock[..256], &lock[256..320], &lock[320..832], &lock[832..]);
        let held = port(&c, 8);
        // Whether the lock has a hash or a height, a refund owner, a kind.
        let [early, names, kind] = [&lock[..320], refund, with].map(|bits| any(&mut c, bits));
        let (locked, holds) = (any(&mut c, &[early, names, kind]), any(&mut c, &held));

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

        // A sale's way: the owner's, or that of who makes the note the lock names. A lock that names none is nobody
        // else's: a move, which has no such note, is given zeros for it. And a sale's lock has no hash and no height.
        let made = port(&c, 9);
        let (not_keccak, paid) = (c.not(with[0]), same(&mut c, refund, &made));
        let paid = c.and(paid, names);
        let more = any(&mut c, &with[2..]);
        let (no_more, second) = (c.not(more), c.and(with[1], not_keccak));
        let (sale, kept_or_paid) = (c.and(second, no_more), c.or(mine, paid));
        let whole = c.not(early);
        let sold = c.and(sale, kept_or_paid);
        let sold = c.and(sold, whole);

        // A sale's lock has no refund owner, and a kind there is not has nobody.
        let refunds = c.xor(no_more, sale);
        let refunded = c.and(refunded, refunds);
        let swapped = c.or(claimed, refunded);
        let either = c.or(swapped, sold);
        let (allowed, taken) = (c.mux(locked, either, mine), c.input(10)[0]);
        let allowed = c.or(allowed, taken);
        let refused = c.not(allowed);
        c.output(0, 0, refused);

        let (nk, r, under_r) = (port(&c, 6), port(&c, 7), c.and(locked, holds));
        let under_r = c.or(under_r, taken);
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
        let keys = self
            .nk
            .into_iter()
            .chain(self.r)
            .chain([self.value, self.amount])
            .chain(self.sold_for)
            .chain([self.taken]);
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

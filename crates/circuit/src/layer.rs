//! A hop's layer on a cell's body (`docs/network.md`, "The layer"): a wide-block cipher, so that every bit out depends
//! on every bit in, and a key that moves on with each cell.
//!
//! The cipher is LIONESS (Anderson and Biham, 1996; the body cipher of Sphinx): four Feistel rounds over a left part
//! of 32 bytes and the rest, the odd rounds masking the rest with AES-256 in counter mode under a key hashed from the
//! left, the even ones masking the left with a hash of the rest. Its keys are the layer's key of the moment; after
//! each cell that key is hashed into the next and forgotten. So a layer opens each cell once, in order: a cell
//! dropped, repeated, moved or changed leaves noise for every hop after it, and a key read from a relay's memory
//! opens nothing that passed before.
//!
//! Each end also keeps a running hash of every body this layer carried, as it was before sealing and after opening,
//! the same at both ends. A Sendme carries a hash of it with the key ([`Layer::digest`]), so the far end can answer
//! only for bodies it took: with the key alone it could answer for bodies still on the way (Tor's proposal 289 binds
//! the same way, to the cells' running digest).
//!
//! A body is sent with its first 32 bytes zero ([`recognized`]): under a wide-block cipher, noise shows them zero
//! once in 2^256, so they authenticate the body to the hop it is for (encode, then encipher).

use aes::Aes256;
use ctr::Ctr128BE;
use ctr::cipher::{KeyIvInit, StreamCipher};
use hash::{Tag, hash};
use zeroize::Zeroizing;

/// Bytes of a cell's body.
pub const BODY: usize = 1008;
/// Bytes of the left part: an AES-256 key's worth.
const LEFT: usize = 32;

/// One way of one hop: the key of the next cell, and the running hash of the bodies so far. Wiped when dropped.
pub struct Layer {
    key: Zeroizing<[u8; 32]>,
    seen: Zeroizing<[u8; 32]>,
}

/// Whether `body` is for the one who just took a layer off it: its first 32 bytes are zero.
#[must_use]
pub fn recognized(body: &[u8; BODY]) -> bool {
    body[..LEFT].iter().all(|byte| *byte == 0)
}

impl Layer {
    /// A layer from 32 bytes of a hop's keys.
    pub(crate) fn new(key: &[u8]) -> Self {
        Self { key: Zeroizing::new(key.try_into().expect("32 bytes")), seen: Zeroizing::new([0; 32]) }
    }

    /// Puts this layer on `body`, then moves to the next cell's key.
    pub fn seal(&mut self, body: &mut [u8; BODY]) {
        self.saw(body);
        let (left, right) = body.split_at_mut(LEFT);
        self.stream(1, left, right);
        self.mask(2, right, left);
        self.stream(3, left, right);
        self.mask(4, right, left);
        self.step();
    }

    /// Takes this layer off `body`, then moves to the next cell's key.
    pub fn open(&mut self, body: &mut [u8; BODY]) {
        let (left, right) = body.split_at_mut(LEFT);
        self.mask(4, right, left);
        self.stream(3, left, right);
        self.mask(2, right, left);
        self.stream(1, left, right);
        self.step();
        self.saw(body);
    }

    /// What an authenticated Sendme carries: a hash of every body so far and of the next cell's key, which only the
    /// two ends of this layer hold, and which tells nothing of the key.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        let mut digest = [0; 32];
        digest.copy_from_slice(&hash(Tag::Cell, &[&*self.seen, &*self.key, b"sendme"])[..32]);
        digest
    }

    /// Takes `body`, as it is on this layer's inner side, into the running hash.
    fn saw(&mut self, body: &[u8; BODY]) {
        let seen = Zeroizing::new(hash(Tag::Cell, &[&*self.seen, b"body", body]));
        self.seen.copy_from_slice(&seen[..32]);
    }

    /// A stream round: `right` masked by AES-256-CTR under a key hashed from the round's key and `left`.
    fn stream(&self, round: u8, left: &[u8], right: &mut [u8]) {
        let key = Zeroizing::new(hash(Tag::Cell, &[&*self.key, &[round], left]));
        let mut cipher = Ctr128BE::<Aes256>::new_from_slices(&key[..32], &[0; 16]).expect("32-byte key, 16-byte IV");
        cipher.apply_keystream(right);
    }

    /// A hash round: `left` masked by the hash of the round's key and `right`.
    fn mask(&self, round: u8, right: &[u8], left: &mut [u8]) {
        let pad = Zeroizing::new(hash(Tag::Cell, &[&*self.key, &[round], right]));
        left.iter_mut().zip(pad.iter()).for_each(|(byte, pad)| *byte ^= pad);
    }

    /// The next cell's key: the hash of this one, which is forgotten.
    fn step(&mut self) {
        let next = Zeroizing::new(hash(Tag::Cell, &[&*self.key, b"next"]));
        self.key.copy_from_slice(&next[..32]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_layer_comes_off_as_it_went_on_and_a_bit_changed_spreads_over_the_body() {
        let body: [u8; BODY] = std::array::from_fn(|i| u8::try_from(i % 251).unwrap());
        let (mut on, mut off) = (Layer::new(&[7; 32]), Layer::new(&[7; 32]));
        for _ in 0..3 {
            let mut sealed = body;
            on.seal(&mut sealed);
            assert_ne!(sealed, body);
            let mut opened = sealed;
            off.open(&mut opened);
            assert_eq!(opened, body);
        }
        // A bit changed anywhere, left or right part, changes about half of every byte after the layer comes off.
        for at in [0, LEFT, BODY - 1] {
            let (mut on, mut off) = (Layer::new(&[8; 32]), Layer::new(&[8; 32]));
            let mut sealed = body;
            on.seal(&mut sealed);
            sealed[at] ^= 0x10;
            off.open(&mut sealed);
            let bits: u32 = sealed.iter().zip(body).map(|(a, b)| (a ^ b).count_ones()).sum();
            let half = u32::try_from(BODY * 4).unwrap();
            assert!(bits.abs_diff(half) < half / 10, "{bits} bits of {} changed", 2 * half);
            assert!(sealed[..LEFT] != body[..LEFT] && sealed[LEFT..] != body[LEFT..]);
        }
    }

    #[test]
    fn a_digest_answers_only_for_the_bodies_taken() {
        let (mut on, mut off, mut guess) = (Layer::new(&[9; 32]), Layer::new(&[9; 32]), Layer::new(&[9; 32]));
        for at in 0..100u8 {
            let mut body = [at; BODY];
            on.seal(&mut body);
            off.open(&mut body);
            // One who holds the key but not the bodies steps it as far, over bodies it made up.
            guess.open(&mut [0; BODY]);
        }
        assert_eq!(on.digest(), off.digest(), "both ends of a layer agree");
        assert_ne!(guess.digest(), on.digest(), "the key alone does not give the digest");
    }
}

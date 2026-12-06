//! Notes: what a payment carries, and how it is sealed to its recipient (spec: "Payment" and "Transaction").
//!
//! The payer encapsulates to the recipient's ML-KEM key. The shared secret gives the AES-256-GCM key and nonce and the
//! note's randomness `r`, so each key seals exactly one note. The recipient finds their notes by trying to open every
//! output: ML-KEM hands a wrong key a random secret, and GCM then refuses to decrypt.

use aes_gcm::Aes256Gcm;
use aes_gcm::aead::{Aead, KeyInit, Nonce};
use hash::{Digest, Tag, hash, pair};
use keys::Address;
use libcrux_ml_kem::mlkem1024::{self, MlKem1024Ciphertext, MlKem1024KeyPair};
use zeroize::Zeroizing;

/// Memo bytes in every note, used or not, so all notes look alike.
pub const MEMO: usize = 512;

/// A coin: its amount, its `rho` (which fixes its nullifier) and a memo for the recipient.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Note {
    /// Amount in smallest units.
    pub value: u64,
    /// Unique per note: `rho(first nullifier, output index)`.
    pub rho: Digest,
    /// Free text for the recipient, zero-padded.
    pub memo: [u8; MEMO],
}

/// One output as it goes on chain.
pub struct Output {
    /// The note commitment.
    pub cm: Digest,
    /// The ML-KEM-1024 ciphertext that carries the shared secret.
    pub kem: MlKem1024Ciphertext,
    /// The note, AES-256-GCM encrypted.
    pub sealed: Vec<u8>,
}

/// Seals `note` to `to`. `randomness` must be fresh and secret: it fixes the ML-KEM secret.
///
/// # Panics
/// Never: AES-GCM refuses only plaintexts over 64 GB.
#[must_use]
pub fn send(note: &Note, to: &Address, randomness: [u8; 32]) -> Output {
    let (kem, secret) = mlkem1024::encapsulate(&to.kem, randomness);
    let (cipher, nonce, r) = derive(&secret);
    let sealed = cipher.encrypt(&nonce, plain(note).as_slice()).expect("a note is far below the GCM limit");
    Output { cm: commit(note, &to.owner, &r), kem, sealed }
}

/// Opens `output` with the view key of the address whose owner tag is `owner`. `None` if the note is not ours.
/// Returns the note and its randomness `r`, the rest of the opening the spend proof needs.
#[must_use]
pub fn receive(output: &Output, view: &MlKem1024KeyPair, owner: &Digest) -> Option<(Note, Zeroizing<Digest>)> {
    let secret = mlkem1024::decapsulate(view.private_key(), &output.kem);
    let (cipher, nonce, r) = derive(&secret);
    let note = read(&Zeroizing::new(cipher.decrypt(&nonce, output.sealed.as_slice()).ok()?))?;
    (commit(&note, owner, &r) == output.cm).then_some((note, r))
}

/// The nullifier that marks the note with this `rho` spent.
#[must_use]
pub fn nullifier(nk: &Digest, rho: &Digest) -> Digest {
    pair(Tag::Nf, nk, rho)
}

/// The `rho` of output `index`, tied to the transaction's first nullifier so no two notes share one.
#[must_use]
pub fn rho(first_nullifier: &Digest, index: u32) -> Digest {
    hash(Tag::Rho, &[first_nullifier, &index.to_le_bytes()])
}

/// `cm = hash(cm, value, owner tag, rho, r)`.
#[must_use]
pub fn commit(note: &Note, owner: &Digest, r: &Digest) -> Digest {
    hash(Tag::Cm, &[&note.value.to_le_bytes(), owner, &note.rho, r])
}

/// From the ML-KEM secret: the cipher, its nonce and the note randomness `r`.
fn derive(secret: &[u8]) -> (Aes256Gcm, Nonce<Aes256Gcm>, Zeroizing<Digest>) {
    let aead = Zeroizing::new(hash(Tag::Enc, &[b"aead", secret]));
    let cipher = Aes256Gcm::new_from_slice(&aead[..32]).expect("32 bytes is an AES-256 key");
    let nonce = Nonce::<Aes256Gcm>::try_from(&aead[32..44]).expect("12 bytes is a GCM nonce");
    (cipher, nonce, Zeroizing::new(hash(Tag::Enc, &[b"r", secret])))
}

fn plain(note: &Note) -> Zeroizing<Vec<u8>> {
    Zeroizing::new([&note.value.to_le_bytes()[..], &note.rho, &note.memo].concat())
}

fn read(bytes: &[u8]) -> Option<Note> {
    let (value, rest) = bytes.split_first_chunk::<8>()?;
    let (rho, memo) = rest.split_first_chunk::<64>()?;
    Some(Note { value: u64::from_le_bytes(*value), rho: *rho, memo: memo.try_into().ok()? })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALICE: keys::Seed = [1; 32];
    const BOB: keys::Seed = [2; 32];

    fn note() -> Note {
        Note { value: 12_345, rho: rho(&[3; 64], 0), memo: [b'm'; MEMO] }
    }

    #[test]
    fn recipient_opens_it() {
        let to = keys::address(&BOB, 0);
        let output = send(&note(), &to, [4; 32]);
        let (opened, _) = receive(&output, &keys::view(&BOB, 0), &to.owner).unwrap();
        assert_eq!(opened, note());
    }

    #[test]
    fn nobody_else_does() {
        let output = send(&note(), &keys::address(&BOB, 0), [4; 32]);
        let alice = keys::address(&ALICE, 0);
        assert!(receive(&output, &keys::view(&ALICE, 0), &alice.owner).is_none());
        assert!(receive(&output, &keys::view(&BOB, 1), &keys::address(&BOB, 1).owner).is_none());
    }

    #[test]
    fn a_ciphertext_to_one_owner_cannot_claim_another() {
        let mut to = keys::address(&BOB, 0);
        to.owner = keys::address(&ALICE, 0).owner;
        let output = send(&note(), &to, [4; 32]);
        assert!(receive(&output, &keys::view(&BOB, 0), &keys::address(&BOB, 0).owner).is_none());
    }

    #[test]
    fn output_is_the_size_the_spec_counts() {
        let output = send(&note(), &keys::address(&BOB, 0), [4; 32]);
        assert_eq!(output.kem.as_slice().len() + output.sealed.len(), 1_568 + 8 + 64 + MEMO + 16);
    }

    #[test]
    fn rho_and_nullifiers_differ() {
        assert_ne!(rho(&[3; 64], 0), rho(&[3; 64], 1));
        assert_ne!(nullifier(&[5; 64], &[6; 64]), nullifier(&[5; 64], &[7; 64]));
    }
}

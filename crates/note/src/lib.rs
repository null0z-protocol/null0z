//! Notes: what a payment carries, and how it is sealed to its recipient (spec: "Payment", "Transaction", "Swaps").
//!
//! The payer encapsulates to the recipient's ML-KEM key. The shared secret gives the AES-256-GCM key and nonce and the
//! note's randomness `r`, so each key seals exactly one note. The recipient finds their notes by trying to open every
//! output: ML-KEM hands a wrong key a random secret, and GCM then refuses to decrypt.
//!
//! A note may carry a swap lock. Its owner spends it by revealing a SHA-256 preimage; after a height, the refund
//! owner may spend it instead. Locked and plain notes look the same on chain.

use aes_gcm::Aes256Gcm;
use aes_gcm::aead::{Aead, KeyInit, Nonce};
use hash::{Digest, Second, Tag, hash, pair, second};
use keys::Address;
use libcrux_ml_kem::mlkem1024::{self, MlKem1024Ciphertext, MlKem1024KeyPair};
use sha2::{Digest as _, Sha256};
use sha3::Keccak256;
use zeroize::{Zeroize, Zeroizing};

/// Memo bytes in every note, used or not, so all notes look alike.
pub const MEMO: usize = 512;
/// Bytes of a lock in a note: hash, height, refund owner tag, which hash. All zero when the note has none.
pub const LOCK: usize = 32 + 8 + 64 + 1;
/// Bytes of a sealed note: value, rho, memo, lock and the GCM tag.
pub const SEALED: usize = 8 + 64 + MEMO + LOCK + 16;

/// A coin: its amount, its `rho` (which fixes its nullifier), a memo and perhaps a swap lock.
#[derive(Clone, PartialEq, Eq)]
pub struct Note {
    /// Amount in smallest units.
    pub value: u64,
    /// Unique per note: `rho(first nullifier, output index)`.
    pub rho: Digest,
    /// Free text for the recipient, zero-padded.
    pub memo: [u8; MEMO],
    /// A swap condition, if any.
    pub lock: Option<Lock>,
}

/// A hash lock and a time lock (spec: "Swaps").
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lock {
    /// The hash of the swap secret. The owner spends by revealing the secret.
    pub hash: [u8; 32],
    /// From this block height on, the refund owner may spend instead.
    pub height: u64,
    /// The owner tag that receives the refund.
    pub refund: Digest,
    /// Which hash the other chain checks.
    pub with: LockHash,
}

/// The hash a lock uses: whichever the chain on the other side of the swap can check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockHash {
    /// SHA-256: Bitcoin and Litecoin scripts (`OP_SHA256`), and Ethereum's SHA-256 precompile.
    Sha256 = 0,
    /// Keccak-256 as Ethereum defines it (not SHA3-256): the EVM's own hash, and QRL 2.0's.
    Keccak256 = 1,
}

/// One output as it goes on chain.
pub struct Output {
    /// The note commitment.
    pub cm: Digest,
    /// The second commitment, to the same value and `rho` under BLAKE2b-512. Nothing reads it today: if SHAKE256
    /// falls, a later proof version opens it instead of `cm` (spec: "Changing a primitive quickly").
    pub cm2: Digest,
    /// The ML-KEM-1024 ciphertext that carries the shared secret.
    pub kem: MlKem1024Ciphertext,
    /// The note, AES-256-GCM encrypted.
    pub sealed: Vec<u8>,
}

/// Seals `note` to `to`. `randomness` should be fresh and secret. The ML-KEM seed also hashes the whole note and the
/// owner tag (audit #27): `rho` alone repeats, in each payment of a shielded channel and each rebuilt transaction,
/// so a repeated `randomness` would reuse a GCM key and nonce on two notes; with them, it repeats only for the same
/// note to the same address, which seals to the same bytes.
#[must_use]
pub fn send(note: &Note, to: &Address, randomness: [u8; 32]) -> Output {
    seal(note, to, randomness).0
}

/// [`send`], also returning the note's `inner` and `inner2`: what a coinbase publishes so anyone can check its
/// value, and what a spend's proof is given.
///
/// # Panics
/// Never: AES-GCM refuses only plaintexts over 64 GB.
#[must_use]
pub fn seal(note: &Note, to: &Address, randomness: [u8; 32]) -> (Output, Digest, Digest) {
    let seed = kem_seed(note, to, &randomness);
    let (kem, secret) = mlkem1024::encapsulate(&to.kem, std::array::from_fn(|i| seed[i]));
    let (cipher, nonce, r) = derive(&Zeroizing::new(secret));
    let sealed = cipher.encrypt(&nonce, plain(note).as_slice()).expect("a note is far below the GCM limit");
    let (inner, inner2) = (inner(&to.owner, &r, note.lock.as_ref()), inner2(&to.owner2, &r, note.lock.as_ref()));
    let (cm, cm2) = (commitment(note.value, &note.rho, &inner), commitment2(note.value, &note.rho, &inner2));
    (Output { cm, cm2, kem, sealed }, inner, inner2)
}

/// The randomness `r` of the note [`seal`] makes of `note` for `to` with `randomness`: what its sender must keep
/// to take back a note it locked to another (a swap's refund), which it cannot open.
#[must_use]
pub fn opening(note: &Note, to: &Address, randomness: [u8; 32]) -> Zeroizing<Digest> {
    let seed = kem_seed(note, to, &randomness);
    let (_, secret) = mlkem1024::encapsulate(&to.kem, std::array::from_fn(|i| seed[i]));
    derive(&Zeroizing::new(secret)).2
}

/// Opens `output` with the view key of the address whose owner tags are `owner` and `owner2`. `None` if the note is not
/// that address's, or if its second commitment is not to its second tag: the proof holds `cm2` to the note's value and
/// `rho` but takes `inner2` from the payer, so only the receiver can tell that it was made honestly, and a note without
/// it would be lost if SHAKE256 fell. Returns the note and its randomness `r`, the rest of the opening the spend proof
/// needs.
#[must_use]
pub fn receive(
    output: &Output,
    view: &MlKem1024KeyPair,
    owner: &Digest,
    owner2: &Digest,
) -> Option<(Note, Zeroizing<Digest>)> {
    let secret = Zeroizing::new(mlkem1024::decapsulate(view.private_key(), &output.kem));
    let (cipher, nonce, r) = derive(&secret);
    let note = read(&Zeroizing::new(cipher.decrypt(&nonce, output.sealed.as_slice()).ok()?))?;
    let second = commitment2(note.value, &note.rho, &inner2(owner2, &r, note.lock.as_ref()));
    (commit(&note, owner, &r) == output.cm && second == output.cm2).then_some((note, r))
}

/// The nullifier that marks `note` spent. A plain note's comes from the owner's `nk`, so only the owner can tell
/// when it is spent. A locked note's comes from its `r`, which both swap parties know, so the claim and the refund
/// give the same nullifier and only one of them can ever be spent.
///
/// A note of value 0 is spent without being shown in the tree, so its `rho` is whatever the spender likes. Its
/// nullifier has a tag of its own: under the real one, a swap party, who knows a locked note's `r` and `rho`, could
/// publish that note's nullifier with a made-up note of no value and leave the real one unspendable.
#[must_use]
pub fn nullifier(note: &Note, nk: &Digest, r: &Digest) -> Digest {
    match (note.value, &note.lock) {
        (0, _) => pair(Tag::Dummy, nk, &note.rho),
        (_, None) => pair(Tag::Nf, nk, &note.rho),
        (_, Some(_)) => pair(Tag::Nf, r, &note.rho),
    }
}

/// Whether `secret` opens the hash lock: what the proof checks against the transaction's public `reveal`.
#[must_use]
pub fn unlocks(lock: &Lock, secret: &[u8; 32]) -> bool {
    locked_by(lock.with, secret) == lock.hash
}

/// The hash a lock of kind `with` holds for `secret`. The secret a transaction reveals is public, so a proof's
/// verifier works this out itself and the proof only compares.
#[must_use]
pub fn locked_by(with: LockHash, secret: &[u8; 32]) -> [u8; 32] {
    match with {
        LockHash::Sha256 => Sha256::digest(secret).into(),
        LockHash::Keccak256 => Keccak256::digest(secret).into(),
    }
}

/// Whether the refund owner may spend: the transaction's public `not_before` has reached the lock's height.
#[must_use]
pub fn refundable(lock: &Lock, not_before: u64) -> bool {
    not_before >= lock.height
}

/// The `rho` of output `index`, tied to the transaction's first nullifier so no two notes share one.
#[must_use]
pub fn rho(first_nullifier: &Digest, index: u32) -> Digest {
    hash(Tag::Rho, &[first_nullifier, &index.to_le_bytes()])
}

/// The commitment of `note` to `owner` with randomness `r`.
#[must_use]
pub fn commit(note: &Note, owner: &Digest, r: &Digest) -> Digest {
    commitment(note.value, &note.rho, &inner(owner, r, note.lock.as_ref()))
}

/// `cm = hash(cm, value, rho, inner)`. Value and `rho` stay hidden because `inner` holds the secret `r`; a coinbase
/// publishes all three, so anyone can check its value without learning its owner (spec: "Coinbase").
#[must_use]
pub fn commitment(value: u64, rho: &Digest, inner: &Digest) -> Digest {
    hash(Tag::Cm, &[&value.to_le_bytes(), rho, inner])
}

/// `inner = hash(inner, owner tag, r, lock)`, the lock as `LOCK` bytes, zero when there is none.
#[must_use]
pub fn inner(owner: &Digest, r: &Digest, lock: Option<&Lock>) -> Digest {
    hash(Tag::Inner, &[owner, r, &lock_bytes(lock)])
}

/// `cm2 = second(cm2, value, rho, inner2)`: the commitment again under BLAKE2b-512.
#[must_use]
pub fn commitment2(value: u64, rho: &Digest, inner2: &Digest) -> Digest {
    second(Second::Cm, &[&value.to_le_bytes(), rho, inner2])
}

/// `inner2 = second(inner2, second owner tag, r, lock)`: `inner` again under BLAKE2b-512.
#[must_use]
pub fn inner2(owner2: &Digest, r: &Digest, lock: Option<&Lock>) -> Digest {
    second(Second::Inner, &[owner2, r, &lock_bytes(lock)])
}

impl std::fmt::Debug for Note {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Note { .. }") // value and rho are private
    }
}

impl Drop for Note {
    fn drop(&mut self) {
        self.value.zeroize();
        self.rho.zeroize();
        self.memo.zeroize();
    }
}

/// From the ML-KEM secret: the cipher, its nonce and the note randomness `r`.
fn derive(secret: &[u8; 32]) -> (Aes256Gcm, Nonce<Aes256Gcm>, Zeroizing<Digest>) {
    let aead = Zeroizing::new(hash(Tag::Enc, &[b"aead", secret]));
    let cipher = Aes256Gcm::new_from_slice(&aead[..32]).expect("32 bytes is an AES-256 key");
    let nonce = Nonce::<Aes256Gcm>::try_from(&aead[32..44]).expect("12 bytes is a GCM nonce");
    (cipher, nonce, Zeroizing::new(hash(Tag::Enc, &[b"r", secret])))
}

/// A lock as the `LOCK` bytes `inner` absorbs: hash, height, refund owner tag, which hash. All zero for none.
#[must_use]
pub fn lock_bytes(lock: Option<&Lock>) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(
        lock.map_or(vec![0; LOCK], |l| [&l.hash[..], &l.height.to_le_bytes(), &l.refund, &[l.with as u8]].concat()),
    )
}

/// The lock [`lock_bytes`] wrote, or `None` if `bytes` are not one. All zero reads as a lock, though it stands for
/// none: the caller looks first.
#[must_use]
pub fn lock_from(bytes: &[u8]) -> Option<Lock> {
    let (hash, rest) = bytes.split_first_chunk::<32>()?;
    let (height, rest) = rest.split_first_chunk::<8>()?;
    let (refund, with) = rest.split_first_chunk::<64>()?;
    let with = match with {
        [0] => LockHash::Sha256,
        [1] => LockHash::Keccak256,
        _ => return None,
    };
    Some(Lock { hash: *hash, height: u64::from_le_bytes(*height), refund: *refund, with })
}

/// What ML-KEM's encapsulation is seeded with for `note` to `to`.
fn kem_seed(note: &Note, to: &Address, randomness: &[u8; 32]) -> Zeroizing<Digest> {
    Zeroizing::new(hash(Tag::Enc, &[b"kem", randomness, &plain(note), &to.owner]))
}

fn plain(note: &Note) -> Zeroizing<Vec<u8>> {
    let lock = lock_bytes(note.lock.as_ref());
    Zeroizing::new([&note.value.to_le_bytes()[..], &note.rho, &note.memo, &lock].concat())
}

fn read(bytes: &[u8]) -> Option<Note> {
    let (value, rest) = bytes.split_first_chunk::<8>()?;
    let (rho, rest) = rest.split_first_chunk::<64>()?;
    let (memo, lock) = rest.split_first_chunk::<MEMO>()?;
    let lock = if lock.iter().any(|&b| b != 0) { Some(lock_from(lock)?) } else { None };
    Some(Note { value: u64::from_le_bytes(*value), rho: *rho, memo: *memo, lock })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALICE: keys::Seed = [1; 32];
    const BOB: keys::Seed = [2; 32];

    fn note() -> Note {
        Note { value: 12_345, rho: rho(&[3; 64], 0), memo: [b'm'; MEMO], lock: None }
    }

    fn locked() -> Note {
        let lock = Lock {
            hash: Sha256::digest([42; 32]).into(),
            height: 1_000,
            refund: keys::address(&ALICE, 0).owner,
            with: LockHash::Sha256,
        };
        let mut n = note();
        n.lock = Some(lock);
        n
    }

    #[test]
    fn recipient_opens_it() {
        let to = keys::address(&BOB, 0);
        for n in [note(), locked()] {
            let output = send(&n, &to, [4; 32]);
            let (opened, _) = receive(&output, &keys::view(&BOB, 0), &to.owner, &to.owner2).unwrap();
            assert_eq!(opened, n);
        }
    }

    #[test]
    fn nobody_else_does() {
        let output = send(&note(), &keys::address(&BOB, 0), [4; 32]);
        let alice = keys::address(&ALICE, 0);
        assert!(receive(&output, &keys::view(&ALICE, 0), &alice.owner, &alice.owner2).is_none());
        let other = keys::address(&BOB, 1);
        assert!(receive(&output, &keys::view(&BOB, 1), &other.owner, &other.owner2).is_none());
    }

    #[test]
    fn a_ciphertext_to_one_owner_cannot_claim_another() {
        let mut to = keys::address(&BOB, 0);
        to.owner = keys::address(&ALICE, 0).owner;
        let output = send(&note(), &to, [4; 32]);
        let bob = keys::address(&BOB, 0);
        assert!(receive(&output, &keys::view(&BOB, 0), &bob.owner, &bob.owner2).is_none());
    }

    /// `cm2` is BLAKE2b-512 of the name's block, the value, `rho` and `inner2` (value from Python's hashlib), and a
    /// note whose second commitment is to another's second tag is not received.
    #[test]
    fn the_second_commitment_is_checked_by_the_receiver() {
        assert_eq!(
            commitment2(12_345, &[7; 64], &[9; 64])[..16],
            [0xb3, 0xde, 0xe8, 0xec, 0xf0, 0xb4, 0x4b, 0xc7, 0x2a, 0x16, 0x6c, 0xa5, 0xa6, 0xcb, 0xca, 0xc7]
        );
        let bob = keys::address(&BOB, 0);
        let (output, _, inner2) = seal(&note(), &bob, [4; 32]);
        assert_eq!(output.cm2, commitment2(12_345, &note().rho, &inner2));
        let mut to = bob.clone();
        to.owner2 = keys::address(&ALICE, 0).owner2;
        let output = send(&note(), &to, [4; 32]);
        assert!(receive(&output, &keys::view(&BOB, 0), &bob.owner, &bob.owner2).is_none());
        assert_ne!(commitment2(1, &[7; 64], &[9; 64]), commitment(1, &[7; 64], &[9; 64]));
    }

    #[test]
    fn repeated_randomness_still_gives_fresh_keys() {
        let to = keys::address(&BOB, 0);
        let mut other = note();
        other.rho = rho(&[3; 64], 1);
        let (a, b) = (send(&note(), &to, [4; 32]), send(&other, &to, [4; 32]));
        assert_ne!(a.kem.as_slice(), b.kem.as_slice());
        // Audit #27: the same `rho` with another value or memo, as a channel's payments have, or to another address.
        let mut more = note();
        more.value += 1;
        let c = send(&more, &to, [4; 32]);
        let d = send(&note(), &keys::address(&BOB, 1), [4; 32]);
        assert!([c.kem.as_slice(), d.kem.as_slice()].iter().all(|kem| *kem != a.kem.as_slice()));
    }

    #[test]
    fn output_is_the_size_the_spec_counts() {
        let output = send(&note(), &keys::address(&BOB, 0), [4; 32]);
        assert_eq!(output.kem.as_slice().len() + output.sealed.len(), 1_568 + 8 + 64 + MEMO + LOCK + 16);
        assert_eq!(output.cm.len() + output.cm2.len(), 128);
    }

    #[test]
    fn the_lock_is_committed() {
        assert_ne!(commit(&note(), &[1; 64], &[2; 64]), commit(&locked(), &[1; 64], &[2; 64]));
    }

    #[test]
    fn claim_and_refund_share_one_nullifier() {
        let n = locked();
        let (bob_nk, alice_nk, r) = ([5; 64], [6; 64], [7; 64]);
        assert_eq!(nullifier(&n, &bob_nk, &r), nullifier(&n, &alice_nk, &r));
        assert_ne!(nullifier(&note(), &bob_nk, &r), nullifier(&note(), &alice_nk, &r));
    }

    #[test]
    fn lock_conditions() {
        let lock = locked().lock.clone().unwrap();
        assert!(unlocks(&lock, &[42; 32]));
        assert!(!unlocks(&lock, &[43; 32]));
        assert!(!refundable(&lock, 999));
        assert!(refundable(&lock, 1_000));
    }

    /// Keccak-256 of the empty string, as Ethereum defines it (not SHA3-256, which differs).
    #[test]
    fn keccak_lock_is_ethereums() {
        let empty = Lock { hash: [0; 32], height: 0, refund: [0; 64], with: LockHash::Keccak256 };
        assert_eq!(
            Keccak256::digest(b"").as_slice(),
            [
                0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c, 0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7, 0x03, 0xc0, 0xe5,
                0x00, 0xb6, 0x53, 0xca, 0x82, 0x27, 0x3b, 0x7b, 0xfa, 0xd8, 0x04, 0x5d, 0x85, 0xa4, 0x70
            ]
        );
        let lock = Lock { hash: Keccak256::digest([42; 32]).into(), ..empty };
        assert!(unlocks(&lock, &[42; 32]));
        assert!(!unlocks(&Lock { with: LockHash::Sha256, ..lock }, &[42; 32]), "the hash kind is part of the lock");
    }

    #[test]
    fn a_keccak_locked_note_round_trips() {
        let to = keys::address(&BOB, 0);
        let mut n = locked();
        if let Some(lock) = n.lock.as_mut() {
            lock.with = LockHash::Keccak256;
        }
        let (opened, _) = receive(&send(&n, &to, [4; 32]), &keys::view(&BOB, 0), &to.owner, &to.owner2).unwrap();
        assert_eq!(opened.lock.as_ref().map(|l| l.with), Some(LockHash::Keccak256));
    }

    #[test]
    fn debug_hides_the_note() {
        assert_eq!(format!("{:?}", note()), "Note { .. }");
    }

    #[test]
    fn rho_differs_by_index() {
        assert_ne!(rho(&[3; 64], 0), rho(&[3; 64], 1));
    }
}

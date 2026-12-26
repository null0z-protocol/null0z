//! Notes: what a payment carries, and how it is sealed to its recipient (spec: "Payment", "Transaction", "Swaps",
//! "Private sales", "Private contracts").
//!
//! The payer encapsulates to the recipient's ML-KEM key. The shared secret gives the AES-256-GCM key and nonce and the
//! note's randomness `r`, so each key seals exactly one note. The recipient finds their notes by trying to open every
//! output: ML-KEM hands a wrong key a random secret, and GCM then refuses to decrypt.
//!
//! Beside its coins a note may hold an amount of one token, or an object (spec: "Tokens and objects in a note").
//!
//! A note may carry a swap lock. Its owner spends it by revealing a SHA-256 preimage; after a height, the refund
//! owner may spend it instead. Or it may be for sale: whoever makes the note it is sold for, in the same transaction,
//! spends it. Or a private contract may own it (`crates/rule`). Locked and plain notes look the same on chain.

use aes_gcm::Aes256Gcm;
use aes_gcm::aead::{Aead, KeyInit, Nonce};
use hash::{Digest, Second, Tag, hash, pair, second};
use keys::Address;
use libcrux_ml_kem::mlkem1024::{self, MlKem1024Ciphertext};
use sha2::{Digest as _, Sha256};
use sha3::Keccak256;
use zeroize::{Zeroize, Zeroizing};

/// Memo bytes in every note, used or not, so all notes look alike.
pub const MEMO: usize = 512;
/// Bytes of a lock in a note: hash, height, refund owner tag, which kind it is. All zero when the note has none.
pub const LOCK: usize = 32 + 8 + 64 + 1;
/// Bytes of a sealed note: value, the amount of the other thing and what it is, rho, memo, lock and the GCM tag.
pub const SEALED: usize = 8 + 8 + 64 + 64 + MEMO + LOCK + 16;

/// What a note holds beside its coins: an amount of one token, or an object, of which there is one.
#[derive(Clone, PartialEq, Eq)]
pub struct Thing {
    /// How much of it: 0 for nothing, 1 for an object.
    pub amount: u64,
    /// What it is (`tx::Asset::id`), all zeros for nothing.
    pub asset: Digest,
}

impl Thing {
    /// Nothing beside the coins: what every note made in the open holds.
    pub const NONE: Thing = Thing { amount: 0, asset: [0; 64] };

    /// Whether it is written as the proof asks: an amount, or all zeros.
    #[must_use]
    pub fn stated(&self) -> bool {
        self.amount > 0 || *self == Thing::NONE
    }
}

/// A coin: its amount, what else it holds, its `rho` (which fixes its nullifier), a memo and perhaps a lock.
#[derive(Clone, PartialEq, Eq)]
pub struct Note {
    /// Amount in smallest units.
    pub value: u64,
    /// What it holds beside its coins.
    pub thing: Thing,
    /// Unique per note: `rho(first nullifier, output index)`.
    pub rho: Digest,
    /// Free text for the recipient, zero-padded.
    pub memo: [u8; MEMO],
    /// What it is spent under beside its owner's keys, if anything.
    pub lock: Option<Terms>,
}

/// Who may spend a locked note.
#[derive(Clone, PartialEq, Eq)]
pub enum Terms {
    /// Its owner with a secret, or another from a height.
    Swap(Lock),
    /// Its owner as if it had no lock, or whoever makes the note of this hash ([`sold_for`]) first of a
    /// transaction's outputs.
    Sale(Digest),
    /// Whoever calls the private contract that owns it, as its program says, or the person it goes back to.
    Rule(Back),
}

/// The way back of a private contract's note: a program nobody can call any more keeps nothing for ever.
#[derive(Clone, PartialEq, Eq)]
pub struct Back {
    /// What the note's second seal is under, which the person keeps.
    pub secret: [u8; 32],
    /// From this block height on, the person may spend the note, whatever the program says.
    pub height: u64,
    /// The person's owner tag.
    pub person: Digest,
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
    /// The second commitment, to the same note under BLAKE2b-512. Nothing reads it today: if SHAKE256
    /// falls, a later proof version opens it instead of `cm` (spec: "Changing a primitive quickly").
    pub cm2: Digest,
    /// The ML-KEM-1024 ciphertext that carries the shared secret.
    pub kem: MlKem1024Ciphertext,
    /// The note, AES-256-GCM encrypted.
    pub sealed: Vec<u8>,
}

/// Seals `note` to `to`. `randomness` should be fresh and secret. The ML-KEM seed also hashes the whole note and the
/// owner tag: `rho` alone repeats, in each payment of a shielded channel and each rebuilt transaction,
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
    let (cm, cm2) = (
        commitment(note.value, &note.thing, &note.rho, &inner),
        commitment2(note.value, &note.thing, &note.rho, &inner2),
    );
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
/// that address's, or if its second commitment is not to its second tag: the proof holds `cm2` to what the note holds
/// and its `rho` but takes `inner2` from the payer, so only the receiver can tell that it was made honestly, and a note
/// without it would be lost if SHAKE256 fell. Returns the note and its randomness `r`, the rest of the opening the
/// spend proof needs.
#[must_use]
pub fn receive(
    output: &Output,
    view: &keys::View,
    owner: &Digest,
    owner2: &Digest,
) -> Option<(Note, Zeroizing<Digest>)> {
    receive_at(output, view, |_| (*owner, *owner2))
}

/// [`receive`], the owner tags given by `tags` once the note is open: a wallet that put one up for sale paid it to tags
/// made for that sale alone.
#[must_use]
pub fn receive_at(
    output: &Output,
    view: &keys::View,
    tags: impl FnOnce(&Note) -> (Digest, Digest),
) -> Option<(Note, Zeroizing<Digest>)> {
    let secret = Zeroizing::new(mlkem1024::decapsulate(view.private_key(), &output.kem));
    let (cipher, nonce, r) = derive(&secret);
    let note = read(&Zeroizing::new(cipher.decrypt(&nonce, output.sealed.as_slice()).ok()?))?;
    let (owner, owner2) = tags(&note);
    let second = commitment2(note.value, &note.thing, &note.rho, &inner2(&owner2, &r, note.lock.as_ref()));
    (commit(&note, &owner, &r) == output.cm && second == output.cm2).then_some((note, r))
}

/// The nullifier that marks `note` spent. A plain note's comes from the owner's `nk`, so only the owner can tell
/// when it is spent. A locked note's comes from its `r`, which both swap parties know, so the claim and the refund
/// give the same nullifier and only one of them can ever be spent.
///
/// A note of nothing ([`Note::empty`]) is spent without being shown in the tree, so its `rho` is whatever the spender
/// likes. Its nullifier has a tag of its own: under the real one, a swap party, who knows a locked note's `r` and
/// `rho`, could publish that note's nullifier with a made-up note of nothing and leave the real one unspendable.
#[must_use]
pub fn nullifier(note: &Note, nk: &Digest, r: &Digest) -> Digest {
    match &note.lock {
        _ if note.empty() => pair(Tag::Dummy, nk, &note.rho),
        None => pair(Tag::Nf, nk, &note.rho),
        Some(_) => pair(Tag::Nf, r, &note.rho),
    }
}

/// The nullifier of `note` when the rule of the private contract that owns it takes it: as any locked note's, also where
/// it holds nothing, for its state is something. The way back gives the same one to a note that holds something.
#[must_use]
pub fn taken(note: &Note, r: &Digest) -> Digest {
    pair(Tag::Nf, r, &note.rho)
}

impl Note {
    /// Its swap lock, if it has one.
    #[must_use]
    pub fn swap(&self) -> Option<&Lock> {
        match &self.lock {
            Some(Terms::Swap(lock)) => Some(lock),
            Some(Terms::Sale(_) | Terms::Rule(_)) | None => None,
        }
    }

    /// Whether it holds nothing, no coins and nothing beside them. One of no coins and five tokens does: taken for
    /// empty, it would be spent without ever having been in the tree.
    #[must_use]
    pub fn empty(&self) -> bool {
        self.value == 0 && self.thing.amount == 0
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

/// What a sale's lock names of the note it is sold for: all of it but its `rho`, which the buyer's transaction makes.
/// Its two hidden halves are the seller's own, so whoever makes that note pays the seller, and the seller, who has the
/// rest, works the note out from the transaction alone.
#[must_use]
pub fn sold_for(value: u64, thing: &Thing, inner: &Digest, inner2: &Digest) -> Digest {
    hash(Tag::Sale, &[&value.to_le_bytes(), &thing.amount.to_le_bytes(), &thing.asset, inner, inner2])
}

/// The `rho` of output `index`, tied to the transaction's first nullifier so no two notes share one.
#[must_use]
pub fn rho(first_nullifier: &Digest, index: u32) -> Digest {
    hash(Tag::Rho, &[first_nullifier, &index.to_le_bytes()])
}

/// The commitment of `note` to `owner` with randomness `r`.
#[must_use]
pub fn commit(note: &Note, owner: &Digest, r: &Digest) -> Digest {
    commitment(note.value, &note.thing, &note.rho, &inner(owner, r, note.lock.as_ref()))
}

/// `cm = hash(cm, value, amount, asset, rho, inner)`. All stay hidden because `inner` holds the secret `r`; a coinbase
/// publishes its value, `rho` and `inner` and holds nothing else, so anyone can check it without learning its owner
/// (spec: "Coinbase"). What a note holds is not in `inner`, which whoever makes the note gives as they like: there a
/// token could come from nothing.
#[must_use]
pub fn commitment(value: u64, thing: &Thing, rho: &Digest, inner: &Digest) -> Digest {
    hash(Tag::Cm, &[&value.to_le_bytes(), &thing.amount.to_le_bytes(), &thing.asset, rho, inner])
}

/// `inner = hash(inner, owner tag, r, lock)`, the lock as `LOCK` bytes, zero when there is none.
#[must_use]
pub fn inner(owner: &Digest, r: &Digest, lock: Option<&Terms>) -> Digest {
    hash(Tag::Inner, &[owner, r, &lock_bytes(lock)])
}

/// `cm2 = second(cm2, value, amount, asset, rho, inner2)`: the commitment again under BLAKE2b-512.
#[must_use]
pub fn commitment2(value: u64, thing: &Thing, rho: &Digest, inner2: &Digest) -> Digest {
    second(Second::Cm, &[&value.to_le_bytes(), &thing.amount.to_le_bytes(), &thing.asset, rho, inner2])
}

/// `inner2 = second(inner2, second owner tag, r, lock)`: `inner` again under BLAKE2b-512.
#[must_use]
pub fn inner2(owner2: &Digest, r: &Digest, lock: Option<&Terms>) -> Digest {
    second(Second::Inner, &[owner2, r, &lock_bytes(lock)])
}

impl std::fmt::Debug for Note {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Note { .. }") // what it holds and rho are private
    }
}

impl Drop for Note {
    fn drop(&mut self) {
        self.value.zeroize();
        self.thing.amount.zeroize();
        self.thing.asset.zeroize();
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

/// The kind of a sale's lock, beside a swap's two ([`LockHash`]), and of a contract's.
const SALE: u8 = 2;
const RULE: u8 = 3;

/// A lock as the `LOCK` bytes `inner` absorbs: hash, height, refund owner tag, which hash. A sale's are zeros but the
/// hash of the note it is sold for, where the refund owner stands, and its kind. A contract's are the secret, the
/// height, the person and its kind. All zero for none.
#[must_use]
pub fn lock_bytes(lock: Option<&Terms>) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(match lock {
        None => vec![0; LOCK],
        Some(Terms::Swap(l)) => [&l.hash[..], &l.height.to_le_bytes(), &l.refund, &[l.with as u8]].concat(),
        Some(Terms::Sale(sold_for)) => [&[0; 40][..], sold_for, &[SALE]].concat(),
        Some(Terms::Rule(back)) => [&back.secret[..], &back.height.to_le_bytes(), &back.person, &[RULE]].concat(),
    })
}

/// The lock [`lock_bytes`] wrote, or `None` if `bytes` are not one. All zero reads as a lock, though it stands for
/// none: the caller looks first.
#[must_use]
pub fn lock_from(bytes: &[u8]) -> Option<Terms> {
    let (hash, rest) = bytes.split_first_chunk::<32>()?;
    let (height, rest) = rest.split_first_chunk::<8>()?;
    let (refund, with) = rest.split_first_chunk::<64>()?;
    let with = match with {
        [0] => LockHash::Sha256,
        [1] => LockHash::Keccak256,
        [SALE] if *hash == [0; 32] && *height == [0; 8] => return Some(Terms::Sale(*refund)),
        [RULE] => {
            let height = u64::from_le_bytes(*height);
            return Some(Terms::Rule(Back { secret: *hash, height, person: *refund }));
        }
        _ => return None,
    };
    Some(Terms::Swap(Lock { hash: *hash, height: u64::from_le_bytes(*height), refund: *refund, with }))
}

/// What ML-KEM's encapsulation is seeded with for `note` to `to`.
fn kem_seed(note: &Note, to: &Address, randomness: &[u8; 32]) -> Zeroizing<Digest> {
    Zeroizing::new(hash(Tag::Enc, &[b"kem", randomness, &plain(note), &to.owner]))
}

fn plain(note: &Note) -> Zeroizing<Vec<u8>> {
    let lock = lock_bytes(note.lock.as_ref());
    let thing = [&note.thing.amount.to_le_bytes()[..], &note.thing.asset].concat();
    Zeroizing::new([&note.value.to_le_bytes()[..], &Zeroizing::new(thing), &note.rho, &note.memo, &lock].concat())
}

fn read(bytes: &[u8]) -> Option<Note> {
    let (value, rest) = bytes.split_first_chunk::<8>()?;
    let (amount, rest) = rest.split_first_chunk::<8>()?;
    let (asset, rest) = rest.split_first_chunk::<64>()?;
    let (rho, rest) = rest.split_first_chunk::<64>()?;
    let (memo, lock) = rest.split_first_chunk::<MEMO>()?;
    let lock = if lock.iter().any(|&b| b != 0) { Some(lock_from(lock)?) } else { None };
    let thing = Thing { amount: u64::from_le_bytes(*amount), asset: *asset };
    Some(Note { value: u64::from_le_bytes(*value), thing, rho: *rho, memo: *memo, lock })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALICE: keys::Seed = [1; 32];
    const BOB: keys::Seed = [2; 32];

    fn note() -> Note {
        Note { value: 12_345, thing: Thing::NONE, rho: rho(&[3; 64], 0), memo: [b'm'; MEMO], lock: None }
    }

    /// Five of a token and no coins.
    fn tokens() -> Note {
        let mut n = note();
        (n.value, n.thing) = (0, Thing { amount: 5, asset: [8; 64] });
        n
    }

    fn locked() -> Note {
        let lock = Lock {
            hash: Sha256::digest([42; 32]).into(),
            height: 1_000,
            refund: keys::address(&ALICE, 0).owner,
            with: LockHash::Sha256,
        };
        let mut n = note();
        n.lock = Some(Terms::Swap(lock));
        n
    }

    /// Five of a token, for sale for seven coins to Alice.
    fn for_sale() -> Note {
        let (alice, mut n) = (keys::address(&ALICE, 0), tokens());
        let (inner, inner2) = (inner(&alice.owner, &[6; 64], None), inner2(&alice.owner2, &[6; 64], None));
        n.lock = Some(Terms::Sale(sold_for(7, &Thing::NONE, &inner, &inner2)));
        n
    }

    #[test]
    fn recipient_opens_it() {
        let to = keys::address(&BOB, 0);
        for n in [note(), locked(), tokens(), for_sale()] {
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

    /// `cm2` is BLAKE2b-512 of the name's block, the value, the amount, the asset, `rho` and `inner2` (value from
    /// Python's hashlib), and a note whose second commitment is to another's second tag is not received.
    #[test]
    fn the_second_commitment_is_checked_by_the_receiver() {
        assert_eq!(
            commitment2(12_345, &Thing { amount: 6, asset: [5; 64] }, &[7; 64], &[9; 64])[..16],
            [0x3d, 0xc9, 0x6f, 0xb6, 0xf5, 0x78, 0x2a, 0xd4, 0xf7, 0x3e, 0x51, 0x6a, 0x78, 0x15, 0x97, 0x68]
        );
        let bob = keys::address(&BOB, 0);
        let (output, _, inner2) = seal(&note(), &bob, [4; 32]);
        assert_eq!(output.cm2, commitment2(12_345, &Thing::NONE, &note().rho, &inner2));
        let mut to = bob.clone();
        to.owner2 = keys::address(&ALICE, 0).owner2;
        let output = send(&note(), &to, [4; 32]);
        assert!(receive(&output, &keys::view(&BOB, 0), &bob.owner, &bob.owner2).is_none());
        let none = &Thing::NONE;
        assert_ne!(commitment2(1, none, &[7; 64], &[9; 64]), commitment(1, none, &[7; 64], &[9; 64]));
    }

    #[test]
    fn repeated_randomness_still_gives_fresh_keys() {
        let to = keys::address(&BOB, 0);
        let mut other = note();
        other.rho = rho(&[3; 64], 1);
        let (a, b) = (send(&note(), &to, [4; 32]), send(&other, &to, [4; 32]));
        assert_ne!(a.kem.as_slice(), b.kem.as_slice());
        // The same `rho` with another value or memo, as a channel's payments have, or to another address.
        let mut more = note();
        more.value += 1;
        let c = send(&more, &to, [4; 32]);
        let d = send(&note(), &keys::address(&BOB, 1), [4; 32]);
        // Or with another amount of a thing, or of another.
        let (mut six, mut other) = (tokens(), tokens());
        (six.thing.amount, other.thing.asset) = (6, [9; 64]);
        let things = [tokens(), six, other].map(|holds| send(&holds, &to, [4; 32]));
        let kems: Vec<_> = [&a, &c, &d].into_iter().chain(&things).map(|output| output.kem.as_slice()).collect();
        assert!((1..kems.len()).all(|i| !kems[..i].contains(&kems[i])));
    }

    #[test]
    fn output_is_the_size_the_spec_counts() {
        let output = send(&note(), &keys::address(&BOB, 0), [4; 32]);
        assert_eq!(output.kem.as_slice().len() + output.sealed.len(), 1_568 + 8 + 8 + 64 + 64 + MEMO + LOCK + 16);
        assert_eq!(output.cm.len() + output.cm2.len(), 128);
    }

    #[test]
    fn what_a_note_holds_is_in_both_commitments() {
        let (five, six) = (tokens().thing.clone(), Thing { amount: 6, asset: [8; 64] });
        let other = Thing { amount: 5, asset: [9; 64] };
        let cms = [&Thing::NONE, &five, &six, &other].map(|thing| commitment(1, thing, &[1; 64], &[2; 64]));
        let seconds = [&Thing::NONE, &five, &six, &other].map(|thing| commitment2(1, thing, &[1; 64], &[2; 64]));
        assert!((1..4).all(|i| !cms[..i].contains(&cms[i]) && !seconds[..i].contains(&seconds[i])));
        assert!(five.stated() && Thing::NONE.stated() && !Thing { amount: 0, asset: [8; 64] }.stated());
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
        // Of no coins and five tokens it is a note like any other, not an empty one with a nullifier for each party.
        let (mut held, mut empty) = (locked(), locked());
        (held.value, held.thing, empty.value) = (0, tokens().thing.clone(), 0);
        assert!(!held.empty() && empty.empty());
        assert_eq!(nullifier(&held, &bob_nk, &r), nullifier(&held, &alice_nk, &r));
        assert_eq!(nullifier(&held, &bob_nk, &r), nullifier(&n, &bob_nk, &r));
        assert_ne!(nullifier(&empty, &r, &r), nullifier(&held, &bob_nk, &r));
    }

    #[test]
    fn lock_conditions() {
        let note = locked();
        let lock = note.swap().unwrap();
        assert!(unlocks(lock, &[42; 32]));
        assert!(!unlocks(lock, &[43; 32]));
        assert!(!refundable(lock, 999));
        assert!(refundable(lock, 1_000));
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
        if let Some(Terms::Swap(lock)) = n.lock.as_mut() {
            lock.with = LockHash::Keccak256;
        }
        let (opened, _) = receive(&send(&n, &to, [4; 32]), &keys::view(&BOB, 0), &to.owner, &to.owner2).unwrap();
        assert_eq!(opened.swap().map(|l| l.with), Some(LockHash::Keccak256));
    }

    /// Two forms of one lock would be two commitments of one note.
    #[test]
    fn a_sales_lock_has_one_form_and_names_all_that_the_note_it_is_sold_for_holds() {
        let lock = for_sale().lock.clone();
        let bytes = lock_bytes(lock.as_ref());
        assert!(lock_from(&bytes) == lock);
        for at in [0, 31, 32, 39] {
            let mut other = bytes.clone();
            other[at] = 1;
            assert!(lock_from(&other).is_none(), "a hash or a height, at byte {at}");
        }
        let name = |value, amount, asset| sold_for(value, &Thing { amount, asset }, &[1; 64], &[2; 64]);
        let others = [name(8, 5, [3; 64]), name(7, 6, [3; 64]), name(7, 5, [4; 64])];
        assert!(!others.contains(&name(7, 5, [3; 64])));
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

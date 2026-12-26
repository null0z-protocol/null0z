//! Savings a backup wallet can recover (spec: "Protection for holders"): a note locked for a year with a pointer that
//! the backup's words open.

use crate::{Owned, POINTER, RENEW, SAVE};
use hash::{Digest, Tag, hash};
use keys::{Address, Seed};
use note::{Lock, LockHash, Note, Output, Terms};
use zeroize::Zeroizing;

/// A saved note as its backup wallet knows it: all it needs to spend the note from the lock's height on.
pub struct Saved {
    /// The note, its lock naming one of the backup wallet's addresses for the refund.
    pub note: Note,
    /// The owner tag of the saving wallet's address.
    pub owner: Digest,
    /// The note's randomness.
    pub r: Zeroizing<Digest>,
    /// Its commitment, to be found in the tree.
    pub cm: Digest,
    /// Its nullifier, the same whichever wallet spends it.
    pub nullifier: Digest,
}

/// Savings a second wallet can recover (spec: "Protection for holders"), as two outputs of one transaction with
/// the `rho`s their places give them. The first holds `value` at the wallet's own address `index`, locked as a swap
/// is: the wallet spends it at any time by revealing [`secret`], and the wallet of `backup` may from `height + SAVE`
/// on. The second is a note of value 0 to `backup` whose memo opens the first, so the backup wallet finds it with
/// nothing but its words.
///
/// # Panics
/// Never: a note opens with the keys of the address it was sealed to.
#[must_use]
pub fn save(
    seed: &Seed,
    index: u32,
    backup: &Address,
    value: u64,
    rhos: &[Digest; 2],
    height: u64,
    randomness: [u8; 32],
) -> [Output; 2] {
    let [saved, pointer] = saving(seed, index, backup, value, rhos, height, randomness);
    [note::send(&saved, &keys::address(seed, index), randomness), note::send(&pointer, backup, randomness)]
}

/// The two notes of [`save`], before they are sealed: the saved one and the pointer to it.
pub(crate) fn saving(
    seed: &Seed,
    index: u32,
    backup: &Address,
    value: u64,
    rhos: &[Digest; 2],
    height: u64,
    randomness: [u8; 32],
) -> [Note; 2] {
    let own = keys::address(seed, index);
    let hash = note::locked_by(LockHash::Sha256, &secret(seed, &rhos[0]));
    let lock = Lock { hash, height: height.saturating_add(SAVE), refund: backup.owner, with: LockHash::Sha256 };
    let saved =
        Note { value, thing: note::Thing::NONE, rho: rhos[0], memo: [0; note::MEMO], lock: Some(Terms::Swap(lock)) };
    let sealed = note::send(&saved, &own, randomness);
    let opened = note::receive(&sealed, &keys::view(seed, index), &own.owner, &own.owner2);
    let (_, r) = opened.expect("sealed to this address");
    let mut pointer = pointer(&saved, &r, &own.owner);
    pointer.rho = rhos[1];
    [saved, pointer]
}

/// A note of value 0 whose memo opens the locked note `locked`, of randomness `r` and owner tag `owner`, to the
/// wallet its lock refunds: how that wallet's view finds a note it cannot open (`Viewer::saved`). The rest of the
/// memo carries the front of the locked note's own, which a trade's terms fit in.
pub(crate) fn pointer(locked: &Note, r: &Digest, owner: &Digest) -> Note {
    let (value, lock) = (locked.value.to_le_bytes(), note::lock_bytes(locked.lock.as_ref()));
    let opening = Zeroizing::new([POINTER, &value, &locked.rho, &r[..], owner, &lock].concat());
    let mut pointer = Note { value: 0, thing: note::Thing::NONE, rho: [0; 64], memo: [0; note::MEMO], lock: None };
    let (front, back) = pointer.memo.split_at_mut(opening.len());
    front.copy_from_slice(&opening);
    back.copy_from_slice(&locked.memo[..back.len()]);
    pointer
}

/// The secret that spends the wallet's saved note of this `rho`, as its transaction's `reveal`. Each note has its
/// own, so two spends show nothing that ties them.
#[must_use]
pub fn secret(seed: &Seed, rho: &Digest) -> Zeroizing<[u8; 32]> {
    opens(&secrets(seed), rho)
}

/// What a wallet's saving secrets come from: kept by its [`Viewer`], which then knows a note the wallet saved
/// from one a stranger locked, and can spend nothing with it.
pub(crate) fn secrets(seed: &Seed) -> Zeroizing<Digest> {
    Zeroizing::new(hash(Tag::Key, &[b"backup", seed]))
}

pub(crate) fn opens(saving: &Digest, rho: &Digest) -> Zeroizing<[u8; 32]> {
    let digest = Zeroizing::new(hash(Tag::Key, &[b"backup", saving, rho]));
    Zeroizing::new(std::array::from_fn(|i| digest[i]))
}

/// Whether `note` is a saved note due to be saved again at `height`: its lock opens to the backup wallet within
/// `RENEW` blocks.
#[must_use]
pub fn stale(note: &Owned, height: u64) -> bool {
    note.note.swap().is_some_and(|lock| height.saturating_add(RENEW) >= lock.height)
}

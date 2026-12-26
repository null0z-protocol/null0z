//! Private escrow (spec: "Swaps"): a buyer's payment held under a swap's lock with an arbiter, the amount and the
//! three parties hidden. The seller's note is the seller's with a secret and the buyer's again from a height; the
//! buyer's words make the secret again from the note's `rho`, and a note of the least value brings it to the arbiter
//! in its memo. Whoever holds it releases the payment by sending it to the seller the same way: the buyer when
//! content, the arbiter when the seller is right. Silence returns the payment to the buyer at the height.

use crate::{Ledger, MEMO, Owned, Received};
use hash::{Digest, Tag, hash};
use keys::Seed;
use note::LockHash;
use zeroize::Zeroizing;

/// The value of a note that carries a secret: the least a wallet keeps, since one of value 0 it does not.
pub const LEAST: u64 = 1;

/// What a memo carrying an escrow's secret starts with; the secret follows as text.
const MARK: &[u8] = b"escrow ";

/// The secret of the escrow this wallet paid in the note of this `rho`. Made from the words, it comes back with
/// them, and each escrow has its own.
#[must_use]
pub fn secret(seed: &Seed, rho: &Digest) -> Zeroizing<[u8; 32]> {
    opens(&key(seed), rho)
}

/// What the secrets of the wallet's escrows come from: kept by its viewer, which then knows the escrows it paid and
/// can spend nothing with it.
pub(crate) fn key(seed: &Seed) -> Zeroizing<Digest> {
    Zeroizing::new(hash(Tag::Key, &[b"escrow", seed]))
}

fn opens(key: &Digest, rho: &Digest) -> Zeroizing<[u8; 32]> {
    let digest = Zeroizing::new(hash(Tag::Key, &[b"escrow", key, rho]));
    Zeroizing::new(std::array::from_fn(|i| digest[i]))
}

/// A memo that carries `secret`.
#[must_use]
pub fn memo(secret: &[u8; 32]) -> [u8; MEMO] {
    let text = [MARK, crate::lock_text('s', secret).as_bytes()].concat();
    let mut memo = [0; MEMO];
    memo[..text.len()].copy_from_slice(&text);
    memo
}

/// The secret `memo` carries, if it carries one. Anyone can send any memo: a secret only counts where it opens a
/// lock.
#[must_use]
pub fn carried(memo: &[u8; MEMO]) -> Option<[u8; 32]> {
    let text = memo.strip_prefix(MARK)?.split(|byte| *byte == 0).next()?;
    crate::lock_parse('s', std::str::from_utf8(text).ok()?)
}

/// An escrow the wallet is in, as `escrow-list` shows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Escrow {
    /// The place of the locked note, or of the note that brought an arbiter the secret.
    pub place: u64,
    /// Who this wallet is in it.
    pub role: Role,
    /// The value held. An arbiter does not see it.
    pub value: Option<u64>,
    /// The hash of the secret: a seller and an arbiter compare it.
    pub lock: [u8; 32],
    /// The hash it is under, compared with it: a note locked under Keccak-256 to SHA-256's hash of the arbiter's
    /// secret shows the same bytes and is never opened by it.
    pub with: LockHash,
    /// The height from which the payment is the buyer's again. An arbiter does not see it.
    pub height: Option<u64>,
    /// Whether a memo this wallet sent or received carries the secret: a release made or brought.
    pub released: bool,
}

/// Who a wallet is in an escrow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// It paid, and takes the payment back from the height.
    Buyer,
    /// The payment is its with the secret. A swap's note locked to the wallet is shown so too.
    Seller,
    /// It holds the secret and gives it to the seller if the seller is right.
    Arbiter,
}

impl Ledger {
    /// The secrets memos brought this wallet, each with the place of its note: an arbiter's, and a seller's once
    /// released. A note spent since keeps its memo in `received`, so a secret outlives the note that brought it.
    pub fn carried(&self) -> impl Iterator<Item = (u64, [u8; 32])> + '_ {
        let held = self.notes.iter().map(|(coin, _)| (coin.position, &coin.note.memo));
        let gone = self.received.iter().map(|Received { position, memo, .. }| (*position, memo));
        held.chain(gone).filter_map(|(place, memo)| Some((place, carried(memo)?)))
    }

    /// Each escrow the wallet is in: those it paid, the notes locked to it, and the secrets it holds of others.
    #[must_use]
    pub fn escrows(&self) -> Vec<Escrow> {
        let given: Vec<[u8; 32]> = self.carried().map(|(_, secret)| secret).chain(self.sent_secrets()).collect();
        let released = |coin: &Owned| given.iter().any(|secret| unlocks(coin, secret));
        let held = |coin: &Owned, role| {
            let lock = coin.note.swap()?;
            let (value, height) = (Some(coin.note.value), Some(lock.height));
            let (place, with) = (coin.position, lock.with);
            Some(Escrow { place, role, value, lock: lock.hash, with, height, released: released(coin) })
        };
        let coins = self.notes.iter().map(|(coin, _)| coin);
        let paid = coins.clone().filter(|coin| self.bought(coin)).filter_map(|coin| held(coin, Role::Buyer));
        let sold = coins.clone().filter(|coin| self.swapped(coin)).filter_map(|coin| held(coin, Role::Seller));
        let mut escrows: Vec<Escrow> = paid.chain(sold).collect();
        // A secret that opens a note the wallet holds is a seller's release, not an arbiter's.
        let arbiter = self.carried().filter(|(_, secret)| !coins.clone().any(|coin| unlocks(coin, secret)));
        escrows.extend(arbiter.map(|(place, secret)| Escrow {
            place,
            role: Role::Arbiter,
            value: None,
            lock: note::locked_by(LockHash::Sha256, &secret),
            with: LockHash::Sha256,
            height: None,
            released: self.sent_secrets().any(|sent| sent == secret),
        }));
        escrows
    }

    /// The secret of the escrow at `place` that this wallet holds, with the seller's owner tag where the wallet knows
    /// it: one it paid, made again from its words, or one a memo brought it as arbiter.
    #[must_use]
    pub fn escrow_secret(&self, place: u64) -> Option<(Zeroizing<[u8; 32]>, Option<Digest>)> {
        let coins = self.notes.iter().map(|(coin, _)| coin);
        if let Some(coin) = coins.filter(|coin| coin.position == place).find(|coin| self.bought(coin)) {
            return Some((opens(&self.viewer.escrow, &coin.note.rho), Some(coin.owner)));
        }
        let (_, secret) = self.carried().find(|(at, _)| *at == place)?;
        Some((Zeroizing::new(secret), None))
    }

    /// Whether `coin` is the locked note of an escrow this wallet paid: another's, under a lock its words open.
    fn bought(&self, coin: &Owned) -> bool {
        !self.own(coin) && unlocks(coin, &opens(&self.viewer.escrow, &coin.note.rho))
    }

    /// The secrets the memos of payments this wallet sent carried: its releases.
    fn sent_secrets(&self) -> impl Iterator<Item = [u8; 32]> + '_ {
        self.paid.iter().filter_map(|paid| carried(&paid.memo))
    }
}

/// Whether `secret` opens the lock of `coin`.
#[must_use]
pub fn unlocks(coin: &Owned, secret: &[u8; 32]) -> bool {
    coin.note.swap().is_some_and(|lock| note::locked_by(lock.with, secret) == lock.hash)
}

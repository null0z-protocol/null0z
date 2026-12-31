//! The wallet: the 24-word backup, finding the wallet's notes and transparent coins, following a node's chain,
//! spending notes, disclosing payments, and savings a second wallet can recover (spec: "Keys and addresses",
//! "Wallets", "Transparent pool", "Transaction and spend circuit", "Disclosure", "Protection for holders").
//!
//! The 24 words use the standard BIP39 English list and checksum, so they are easy to write down and check, but they
//! encode the 256-bit seed itself; keys come from it as `crates/keys` derives them. They restore only in this coin's
//! wallets, never in a Bitcoin wallet.

pub mod arriving;
mod backup;
pub mod calling;
pub mod deed;
mod disclosure;
pub mod escrow;
mod fees;
mod ledger;
mod node;
pub mod offer;
mod public;
mod ran;
mod relays;
pub mod ruled;
pub mod sale;
mod savings;
mod spending;
mod text;
pub mod told;
pub mod trade;

pub use backup::{Unlocked, lock, seed, unlock, words};
pub use disclosure::{Disclosure, report};
pub use fees::{
    at_most, choose, crumbs, fee, fee_alone, fee_at, fullest, gather, gather_beside, holding, parts, public_parts,
    shield_fee, shieldings, spread,
};
pub use ledger::{AHEAD, BONDS, CHANGE, Kept, Ledger, Move, SITES, Sites, forms, store, store_key, stored};
#[cfg(feature = "ask-times")]
pub use node::unix;
pub use node::{
    ASKED, AWAY, Checkpoint, Keep, Level, Node, Reads, SPOILT, UNDER, arrives, birthday, birthday_file, born_now,
    checkers, checkpoint, clock, hand, outdated,
};
pub use public::{Came, Public, carry, give, held, pay, transparent};
pub use ran::{Ran, Stand};
pub use relays::{
    FIRSTS, KEPT, KNOWN, REFUSED, TERM, TOO_LARGE, UNTAKEN, UNWRAPPED, another, apart, backed, cover, draw, first,
    kept_firsts, known, left_out,
};
pub use savings::{Saved, save, secret, stale};
pub use spending::{prove, spend, total};
pub use text::{claim_parse, lock_parse, lock_text, parse, text};

use hash::Digest;
use keys::{Address, Seed};
use note::{LockHash, MEMO, Note, Output, Terms};
use public::mark;
use savings::{opens, secrets};
use std::panic::resume_unwind;
use std::thread;
use tree::DEPTH;
use tx::{Asset, TOutput, Tx, take};
use zeroize::Zeroizing;

/// Blocks a saved note is its wallet's alone, about a year (a day on the public test network). From then on
/// the backup wallet may spend it too.
pub const SAVE: u64 = if cfg!(feature = "test-network") {
    40
} else if cfg!(feature = "public-test-network") {
    1_440
} else {
    105_120
};
/// A saved note is saved again once its lock is this near, about three months (six hours on the public test
/// network).
pub const RENEW: u64 = if cfg!(feature = "test-network") {
    10
} else if cfg!(feature = "public-test-network") {
    360
} else {
    26_280
};
/// Blocks before the end of what a node gave at which the view is saved: a chain that changes its last blocks
/// leaves the saved view good. Provisional.
pub const SETTLED: usize = 20;
/// Blocks a payment may go unmined before the wallet sends it again: wrapped for a path of nodes, it is lost
/// if one of them drops it, and nothing says so. One in the open can be cancelled from then on. Provisional.
pub const AGAIN: u64 = 2;
/// Blocks between the views a long reading hands over as it goes ([`Node::part`]), a multiple of `STEP`: a
/// reading that is stopped, by a lock or with the program, goes on from the last of them. Provisional.
pub const PART: u64 = 5 * STEP;
/// The view is saved only at a block whose height is a multiple of this, so the root a payment made before the
/// chain is read names is one of few every wallet shares, and tells nothing of when the wallet last read.
pub const STEP: u64 = 60;

/// The height of the block whose view is saved when a read ends at block `last`: the last multiple of `STEP` at
/// least `SETTLED` blocks under it, `None` for a chain shorter than that.
#[must_use]
pub fn saved_at(last: u64) -> Option<u64> {
    last.checked_sub(SETTLED as u64).map(|height| height - height % STEP)
}

/// The fewest outputs a thread of its own tries ([`Viewer::each`]). Provisional.
const SHARE: usize = 32;

/// Whether `ledger`'s last block is one a view is saved at, so a payment may name its root before the chain is
/// read on.
#[must_use]
pub fn rounded(ledger: &Ledger) -> bool {
    ledger.end.height.checked_sub(1).is_some_and(|last| last % STEP == 0)
}
/// Bytes of a note in a saved view: its place, address, owner tag, `r`, nullifier, whether a bond's return and path,
/// then the note.
const COIN: usize = 4 + 8 + 8 + 4 + 64 + 64 + 64 + 64 + 1 + DEPTH * 64 + 8 + 8 + 64 + 64 + MEMO + note::LOCK;
/// Bytes of a sent payment in a saved view.
const PAID: usize = 64 + 64 + 4 * 8 + MEMO;
/// The bytes of a move in the store: its transaction, index, address, value, height and whether it was spent.
const MOVE: usize = 64 + 4 + 4 + 8 + 8 + 1;
/// Bytes of a note received and spent in the store: its place, height, value, whether mined, and memo.
const RECEIVED: usize = 3 * 8 + 1 + MEMO;
/// Bytes of a transparent coin in a saved view: its transaction, its place there, its address and its value.
const PUBLIC: usize = 64 + 4 + 4 + 8;
/// Bytes of a bond's return in a saved view: its entry, which of the two it is, its address, owner tag, `r` and
/// nullifier, then the note.
const RETURN: usize = 64 + 1 + 4 + 64 + 64 + 64 + 8 + 64 + MEMO + note::LOCK;
/// What opens the memo of a note that points a backup wallet to a saved one.
const POINTER: &[u8] = b"backup 1";

/// The smallest units of an amount written in coins, as "2.5" is. `None` if the text is not an amount, has more
/// decimal places than a coin has units, or does not fit.
#[must_use]
pub fn amount(text: &str) -> Option<u64> {
    let (whole, part) = text.split_once('.').unwrap_or((text, ""));
    let digits = |text: &str| text.bytes().all(|byte| byte.is_ascii_digit());
    let written = !whole.is_empty() && part.len() <= PLACES && digits(whole) && digits(part);
    let part = written.then(|| format!("{part:0<PLACES$}").parse::<u64>().ok())??;
    whole.parse::<u64>().ok()?.checked_mul(money::COIN)?.checked_add(part)
}

/// `units` written in coins, with no more decimal places than it needs.
#[must_use]
pub fn coins(units: u64) -> String {
    let text = format!("{}.{:0PLACES$}", units / money::COIN, units % money::COIN);
    text.trim_end_matches('0').trim_end_matches('.').to_string()
}

/// Decimal places of a coin: the digits of `money::COIN`'s units.
const PLACES: usize = money::COIN.ilog10() as usize;

/// A note the wallet may spend: its own, or one another wallet saved with this one as its backup.
pub struct Owned {
    /// The pool whose tree holds it (spec: "The pool schedule").
    pub pool: u32,
    /// Its place in that pool's tree.
    pub position: u64,
    /// The block it came in: for a mining reward, the block that mined it, not the one it matured in.
    pub height: u64,
    /// The wallet's address that spends it: the one it was paid to, or the one its lock names for the refund.
    pub address: u32,
    /// The owner tag it was paid to: another wallet's if this one is its backup.
    pub owner: Digest,
    /// The note itself.
    pub note: Note,
    /// Its randomness, the rest of the opening the spend proof needs.
    pub r: Zeroizing<Digest>,
    /// Its second commitment, which its leaf in the tree holds beside the first.
    pub cm2: Digest,
    /// The nullifier that will mark it spent.
    pub nullifier: Digest,
    /// Whether it is a bond's return, whose value the chain shows as a reward's.
    pub returned: bool,
}

/// What scanning needs, made once: each address's view key and two owner tags, and `nk`. Nothing in it spends.
#[derive(Clone)]
pub struct Viewer {
    addresses: Vec<(keys::View, Digest, Digest)>,
    nk: Zeroizing<Digest>,
    /// What the secrets of the wallet's saved notes come from.
    saving: Zeroizing<Digest>,
    /// What the secrets of the escrows it paid come from.
    escrow: Zeroizing<Digest>,
    /// What its private sales and what it paid into private contracts are found by; `None` in a view read with no words,
    /// which finds nothing.
    sales: Option<sale::Sales>,
    /// The key of transparent address 0 as contracts know it, which takes the wallet's offers back.
    selling: Digest,
}

impl Viewer {
    /// Watches addresses `0..count` of `seed`.
    #[must_use]
    pub fn new(seed: &Seed, count: u32) -> Viewer {
        let tags = keys::Tags::new(seed);
        let watched = |index| {
            let (owner, owner2) = tags.of(index);
            (keys::view(seed, index), owner, owner2)
        };
        let addresses = (0..count).map(watched).collect();
        let selling = contract::kit::key(&keys::t_ml_dsa(seed, 0));
        let (saving, escrow, sales) = (secrets(seed), escrow::key(seed), Some(sale::Sales::new(seed, tags)));
        Viewer { addresses, nk: keys::nk(seed), saving, escrow, sales, selling }
    }

    /// The addresses watched, as a payer is given them.
    #[must_use]
    pub fn addresses(&self) -> Vec<Address> {
        let address = |(view, owner, owner2): &(keys::View, Digest, Digest)| Address {
            kem: view.public_key().clone(),
            owner: *owner,
            owner2: *owner2,
        };
        self.addresses.iter().map(address).collect()
    }

    /// Whether the note is the wallet's to spend: under no lock, or under one the wallet made when it saved the
    /// note or put it up for sale. Anyone can pay an address a note under a lock of their own choosing and take it back
    /// when they like, so such a note is no part of a balance.
    fn spendable(&self, note: &Note) -> bool {
        match &note.lock {
            // Found only where the wallet itself pays one ([`Viewer::scan`]).
            None | Some(Terms::Sale(_)) => true,
            Some(Terms::Rule(_)) => false,
            Some(Terms::Swap(lock)) => lock.hash == note::locked_by(lock.with, &opens(&self.saving, &note.rho)),
        }
    }

    /// The wallet's notes among `outputs`, given with their tree positions. Each output costs one ML-KEM
    /// decapsulation per watched address (spec: "Receiving"). A note for sale is the wallet's only at the owner tags made
    /// for that sale, which its words alone tell.
    #[must_use]
    pub fn scan<'a>(&self, outputs: impl IntoIterator<Item = (u64, &'a Output)>) -> Vec<Owned> {
        let mut found = Vec::new();
        for (position, output) in outputs {
            for (address, (view, owner, owner2)) in (0u32..).zip(&self.addresses) {
                let mut at = (address, *owner, *owner2);
                let tags = |note: &Note| {
                    if let (Some(Terms::Sale(_)), Some(sales)) = (&note.lock, &self.sales) {
                        at = sales.at(&note.rho);
                    }
                    (at.1, at.2)
                };
                // With no words, one for sale could as well be a stranger's lock on a note paid to the address.
                let known = |(note, _): &(Note, _)| self.sales.is_some() || !matches!(note.lock, Some(Terms::Sale(_)));
                if let Some((note, r)) = note::receive_at(output, view, tags).filter(known) {
                    let nullifier = note::nullifier(&note, &self.nk, &r);
                    let ((address, owner, _), cm2) = (at, output.cm2);
                    let (pool, height, returned) = (0, 0, false);
                    found.push(Owned { pool, position, height, address, owner, note, r, cm2, nullifier, returned });
                }
            }
        }
        found
    }

    /// [`Viewer::scan`] of each of `outputs` apart, their positions left 0: on half the processors where they are many, or
    /// a full block's take longer than its work.
    pub(crate) fn each(&self, outputs: &[&Output]) -> Vec<Vec<Owned>> {
        let threads = thread::available_parallelism().map_or(1, usize::from).div_ceil(2);
        let share = outputs.len().div_ceil(threads).max(SHARE);
        let one = |outputs: &[&Output]| outputs.iter().map(|output| self.scan([(0, *output)])).collect::<Vec<_>>();
        if outputs.len() <= share {
            return one(outputs);
        }
        thread::scope(|scope| {
            let parts: Vec<_> = outputs.chunks(share).map(|part| scope.spawn(move || one(part))).collect();
            parts.into_iter().flat_map(|part| part.join().unwrap_or_else(|e| resume_unwind(e))).collect()
        })
    }

    /// The notes saved with this wallet as their backup, from the pointers among `found`. Anyone can send a
    /// pointer, so each is good only once the chain holds its `cm`, and unspent while it lacks its `nullifier`.
    #[must_use]
    pub fn saved(&self, found: &[Owned]) -> Vec<Saved> {
        found.iter().filter(|owned| owned.note.empty()).filter_map(|owned| self.pointed(&owned.note.memo)).collect()
    }

    /// The saved note a pointer's memo opens, if the memo is one and the note comes back to this wallet.
    fn pointed(&self, memo: &[u8]) -> Option<Saved> {
        let b = &mut memo.strip_prefix(POINTER)?;
        let value = u64::from_le_bytes(*tx::take(b)?);
        let (rho, r, owner) = (*tx::take(b)?, Zeroizing::new(*tx::take(b)?), *tx::take(b)?);
        let Terms::Swap(lock) = note::lock_from(tx::take::<{ note::LOCK }>(b)?)? else { return None };
        let ours = self.addresses.iter().any(|(_, tag, _)| *tag == lock.refund);
        let mut memo = [0; note::MEMO];
        memo[..b.len()].copy_from_slice(b);
        let note = Note { value, thing: note::Thing::NONE, rho, memo, lock: Some(Terms::Swap(lock)) };
        // A locked note's nullifier comes from `r`, whoever spends it: no `nk` goes in. Not so at value 0.
        let (cm, nullifier) = (note::commit(&note, &owner, &r), note::nullifier(&note, &r, &r));
        (ours && value > 0).then_some(Saved { note, owner, r, cm, nullifier })
    }
}

/// What one shielded transaction spends and pays.
#[derive(Default)]
pub struct Payment<'a> {
    /// The wallet's notes to spend, each with its path under the anchor.
    pub coins: &'a [Spent<'a>],
    /// The wallet's transparent coins to shield.
    pub public: &'a [Public],
    /// Each address paid, with the value and the memo.
    pub to: &'a [(Address, u64, [u8; MEMO])],
    /// Transparent outputs: value leaving the shielded pool, in the open.
    pub t_to: Vec<TOutput>,
    /// The fee: [`fee`] for these coins and payments, a saving counted as two payments.
    pub fee: u64,
    /// A swap's lock on the one payment, an escrow's on the first of two, or the secret that claims the locked coin
    /// spent (spec: "Swaps").
    pub swap: Option<Swap>,
    /// Savings to make, as [`save`] does: the backup wallet's address and the value.
    pub save: Option<(&'a Address, u64)>,
    /// A relay's bond to post.
    pub bond: Option<Posting>,
    /// What of the one token or object the coins hold goes on: the rest stays with the wallet.
    pub passing: Option<Passing>,
}

/// Where a payment takes a token or an object (spec: "Tokens and objects in a note").
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Passing {
    /// This amount of what the notes hold, to the first address paid.
    Paid(u64),
    /// What the one transparent coin spent carries, into the pool.
    Entering(Asset),
    /// This of what the notes hold, out of the pool on the first transparent output.
    Leaving(Asset),
}

/// A relay's bond to post, whose returns come back to the wallet's address 0.
#[derive(Clone)]
pub struct Posting {
    /// The relay's word that the address `address` may hold its bond.
    pub claim: tx::Claim,
    /// The owner's address, whose key signs the posting and the changes: one of the wallet's `BONDS`.
    pub address: u32,
    /// The coins bonded.
    pub value: u64,
}

/// The swap side of a [`Payment`] (spec: "Swaps").
#[derive(Clone, Copy)]
pub enum Swap {
    /// The one payment is locked to `hash`, the payee's with its secret, and this wallet's again from `height`.
    /// A pointer note of value 0 comes back to this wallet so its view keeps the locked note to take back:
    /// counted as a second payment.
    Lock {
        /// The hash of the secret, under `with`.
        hash: [u8; 32],
        /// The hash the other chain checks.
        with: LockHash,
        /// The height from which this wallet takes it back.
        height: u64,
    },
    /// The secret that opens the lock of the one locked coin spent, as the transaction's `reveal`.
    Claim([u8; 32]),
    /// An escrow ([`escrow`]): the first of two payments is locked as [`Swap::Lock`] locks one, to the hash of a secret
    /// the wallet's words make from its `rho`, and the second, the arbiter's, carries that secret in its memo.
    Escrow {
        /// The height from which this wallet takes it back.
        height: u64,
    },
    /// A trade's payment ([`trade`]): the one payment is locked as [`Swap::Lock`] locks one, to the hash of a secret
    /// the wallet's words make from its `rho`, which the seller learns when this wallet takes the item.
    Trade {
        /// The height from which this wallet takes it back.
        height: u64,
    },
    /// Puts what the one payment passes on up for sale ([`sale`]): it goes to an address of this wallet's made for the
    /// sale, whichever is named, under a lock that opens to whoever pays the price.
    Sale {
        /// The price.
        price: u64,
    },
    /// Pays the price of an [`Offer`](sale::Offer) at its place, in the transaction's first output, which lets the note
    /// for sale among the coins go. It stands for a payment: there is no other.
    Buy {
        /// The price.
        price: u64,
        /// The place.
        place: sale::Place,
    },
}

/// A note with its path under the newest root.
pub type Coin = (Owned, [Digest; DEPTH]);
/// A note to spend, with its path under the anchor.
pub type Spent<'a> = (&'a Owned, [Digest; DEPTH]);

/// A payment the wallet sent, as its list keeps it. The chain shows no one what a wallet paid, the wallet itself
/// included: the list is in the wallet's store alone, and the 24 words do not bring it back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Paid {
    /// The transaction's first nullifier. Another made of the same note, once this one's time ran out, has it too.
    pub nullifier: Digest,
    /// The transaction's ID: the payment is mined once a block holds it. `None` in a store from before it was kept,
    /// and of one paid in the open, whose `nullifier` it is.
    pub id: Option<Digest>,
    /// The owner tag of the address paid.
    pub owner: Digest,
    /// The amount paid.
    pub amount: u64,
    /// The fee paid with it.
    pub fee: u64,
    /// The height it was sent at.
    pub at: u64,
    /// The height of the block that mined it.
    pub mined: Option<u64>,
    /// The memo sent with it.
    pub memo: [u8; MEMO],
    /// Whether public coins paid it: a shielding, or relay pay taken in. A payment to the wallet's own address 0
    /// from its notes pays the same owner tag and is not one.
    pub public: bool,
    /// Whether the wallet's public coins paid it in the open (`pay-public`): its `nullifier` is then the
    /// transaction's ID, which no nullifier is.
    pub open: bool,
    /// Whether a block gave a coin of one paid in the open to another transaction, as its cancel: it can be mined no
    /// longer. One not mined only because its block is on another chain is not ended.
    pub ended: bool,
    /// What it did beside paying, if anything.
    pub deed: Option<deed::Deed>,
}

/// A transaction the wallet sent that can still be mined, and what it spends: none of that pays for another before
/// this one is mined, something it spends is spent elsewhere, or its anchor or pool is too old. A payment called lost
/// sooner and made again from other notes could be mined twice over.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sent {
    /// What its payments in [`Ledger::paid`] name it by: its first nullifier, or its ID when it has none.
    pub key: Digest,
    /// The height it was sent at.
    pub at: u64,
    /// The pool its anchor is a root of; `None` with no anchor, when it holds until what it spends is spent.
    pub pool: Option<u32>,
    /// The height from which no block takes its anchor, known once that pool's root is another.
    pub ends: Option<u64>,
    /// The height from which no block takes it: its pool is too old for what it does, since only notes leave a pool older
    /// than the one before the newest, or it is a call past its last block ([`tx::Full::until`]). `None` if it is neither.
    pub aged: Option<u64>,
    /// What it spends: notes by their nullifier, transparent coins by [`Public::mark`].
    pub spends: Vec<Digest>,
    /// Its ID, which says whether a block that spends its first note holds it or another made from the same note;
    /// `None` in a store from before it was kept.
    pub id: Option<Digest>,
}

/// In [`Sent::encode`]'s count of what a payment spends: its ID follows.
const IDENTIFIED: u64 = 1 << 63;

impl Sent {
    /// `tx`, sent at `at`.
    #[must_use]
    pub fn of(tx: &Tx, at: u64) -> Sent {
        let coins = tx.t_inputs.iter().map(|input| mark(input.tx, input.index));
        let only = tx.t_inputs.is_empty() && tx.t_outputs.is_empty() && tx.bond.is_none();
        let pool = tx.shielded().then_some(tx.pool);
        let sealed = pool.filter(|_| !only).and_then(|pool| Some(money::OPENINGS.get(pool as usize)?.1));
        Sent {
            key: tx.nullifiers.first().copied().unwrap_or_else(|| tx.id()),
            at,
            pool,
            ends: None,
            aged: tx.full.as_ref().map(|full| full.until.saturating_add(1)).or(sealed),
            spends: tx.nullifiers.iter().copied().chain(coins).collect(),
            id: Some(tx.id()),
        }
    }

    /// As [`Ledger::encode`] keeps it.
    fn encode(&self) -> Vec<u8> {
        let [ends, aged] = [self.ends, self.aged].map(|height| height.unwrap_or(u64::MAX));
        // The count's top bit says an ID follows the spends, so a store from before reads as it was written.
        let count = self.spends.len() as u64 | self.id.map_or(0, |_| IDENTIFIED);
        let numbers = [self.at, ends, aged, count].map(u64::to_le_bytes);
        let pool = self.pool.unwrap_or(u32::MAX).to_le_bytes();
        let id = self.id.as_ref().map_or(&[][..], |id| &id[..]);
        [&self.key[..], numbers.as_flattened(), &pool, self.spends.as_flattened(), id].concat()
    }

    /// The ID of `paid`, at `place` in the list, as the store keeps it: among what was sent, as one that ended at block 0,
    /// which none has. A program from before IDs were kept reads it, and lets go of it at the next block.
    fn named(place: usize, paid: &Paid) -> Option<Sent> {
        let (key, pool) = (paid.id?, Some(u32::try_from(place).ok()?));
        Some(Sent { key, at: 0, pool, ends: Some(0), aged: Some(paid.at), spends: vec![], id: None })
    }

    /// Those [`Sent::encode`] wrote one after another in `b`.
    fn decode(mut b: &[u8]) -> Option<Vec<Sent>> {
        let (b, mut sent) = (&mut b, vec![]);
        while !b.is_empty() {
            let key = *take(b)?;
            let [at, ends, aged, count] = take::<32>(b)?.as_chunks().0.first_chunk()?.map(u64::from_le_bytes);
            let pool = u32::from_le_bytes(*take(b)?);
            let spends = (0..count & !IDENTIFIED).map(|_| take(b).copied()).collect::<Option<_>>()?;
            let id = if count & IDENTIFIED == 0 { None } else { Some(*take(b)?) };
            let [ends, aged] = [ends, aged].map(|height| (height != u64::MAX).then_some(height));
            sent.push(Sent { key, at, pool: (pool != u32::MAX).then_some(pool), ends, aged, spends, id });
        }
        Some(sent)
    }
}

impl Paid {
    /// A payment sent at `at` with `amount` and `fee`, not mined yet: neither a shielding nor paid in the open.
    #[must_use]
    pub fn sent(nullifier: Digest, owner: Digest, (amount, fee, at): (u64, u64, u64), memo: [u8; MEMO]) -> Paid {
        let (public, open, ended) = (false, false, false);
        Paid { nullifier, owner, amount, fee, at, id: None, mined: None, memo, public, open, ended, deed: None }
    }

    /// Whether `sent` is its transaction.
    fn by(&self, sent: &Sent) -> bool {
        sent.key == self.nullifier && (self.id.is_none() || self.id == sent.id)
    }

    /// Whether one of `paid` was made later of the same note, so this one's time had run out: what a store from before
    /// IDs were kept tells the two by.
    fn outdated(&self, paid: &[Paid]) -> bool {
        self.id.is_none() && paid.iter().any(|later| later.nullifier == self.nullifier && later.at > self.at)
    }

    /// A payment as [`Ledger::encode`] wrote it, before its kind (`public`, `open`) and its deed are read from their own chunk.
    fn decode(b: &[u8; PAID]) -> Option<Paid> {
        let b = &mut &b[..];
        let (nullifier, owner) = (*take(b)?, *take(b)?);
        let [amount, fee, at, mined] = take::<32>(b)?.as_chunks().0.first_chunk()?.map(u64::from_le_bytes);
        let mined = (mined != u64::MAX).then_some(mined);
        Some(Paid { mined, ..Paid::sent(nullifier, owner, (amount, fee, at), *take(b)?) })
    }
}

/// A note paid to the wallet and since spent: what the history shows of it once it is gone from the notes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Received {
    /// Its place in its pool's tree.
    pub position: u64,
    /// The height of the block that made it.
    pub height: u64,
    /// Amount in smallest units.
    pub value: u64,
    /// Whether it was a mining reward.
    pub mined: bool,
    /// The memo it came with.
    pub memo: [u8; MEMO],
}

/// How many rewards a block pays at most, for telling a reward from a payment by its `rho`.
pub const REWARDS: u32 = 4;

/// Whether `coin` is a mining reward: its `rho` is one its block's height fixes (`coinbase::rho`).
#[must_use]
pub fn mined(coin: &Owned) -> bool {
    (0..REWARDS).any(|index| coinbase::rho(coin.height, index) == coin.note.rho)
}

pub use tx::address::{t_parse, t_text, u_parse, u_text};

#[cfg(test)]
mod tests;

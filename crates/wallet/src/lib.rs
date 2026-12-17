//! The wallet: the 24-word backup, finding the wallet's notes and transparent coins, following a node's chain,
//! spending notes, disclosing payments, and savings a second wallet can recover (spec: "Keys and addresses",
//! "Wallets", "Transparent pool", "Transaction and spend circuit", "Disclosure", "Protection for holders").
//!
//! The 24 words use the standard BIP39 English list and checksum, so they are easy to write down and check, but they
//! encode the 256-bit seed itself; keys come from it as `crates/keys` derives them. They restore only in this coin's
//! wallets, never in a Bitcoin wallet.

pub mod arriving;

use aes_gcm::Aes256Gcm;
use aes_gcm::aead::{Aead, KeyInit, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use bip39::Mnemonic;
use chain::End;
use channel::public::{CHANNEL, Channel, Held};
use coinbase::Coinbase;
use hash::{Digest, Tag, hash};
use keys::{Address, Seed, TAddr};
use libcrux_ml_kem::mlkem1024::{self, MlKem1024PublicKey};
use link::{Open, Seal};
use note::{Lock, LockHash, MEMO, Note, Output};
use peer::{Message, Notice};
use spend::{Input, Witness};
use state::Block;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::io::{self, Error, ErrorKind, Read, Write};
use std::iter::{once, repeat};
use std::net::TcpStream;
use std::ops::Range;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tree::{DEPTH, Tree};
use tx::{TInput, TOutput, Tx, take};
use zeroize::Zeroizing;

/// Bytes of an ML-KEM-1024 key.
const KEM: usize = 1568;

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
/// Blocks a relay's bond may wait to be mined without falling short of its term. Provisional.
pub const PENDING: u64 = 24;
/// Blocks before the end of what a node gave at which the view is saved: a chain that changes its last blocks
/// leaves the saved view good. Provisional.
pub const SETTLED: usize = 20;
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

/// Whether `ledger`'s last block is one a view is saved at, so a payment may name its root before the chain is
/// read on.
#[must_use]
pub fn rounded(ledger: &Ledger) -> bool {
    ledger.end.height.checked_sub(1).is_some_and(|last| last % STEP == 0)
}
/// Bytes of a note in a saved view: its place, address, owner tag, `r`, nullifier and path, then the note.
const COIN: usize = 4 + 8 + 8 + 4 + 64 + 64 + 64 + DEPTH * 64 + 8 + 64 + MEMO + note::LOCK;
/// Bytes of a sent payment in a saved view.
const PAID: usize = 64 + 64 + 4 * 8 + MEMO;
/// The bytes of a move in the store: its transaction, index, address, value, height and whether it was spent.
const MOVE: usize = 64 + 4 + 4 + 8 + 8 + 1;
/// Bytes of a note received and spent in the store: its place, height, value, whether mined, and memo.
const RECEIVED: usize = 3 * 8 + 1 + MEMO;
/// Bytes of a transparent coin in a saved view: its transaction, its place there, its address and its value.
const PUBLIC: usize = 64 + 4 + 4 + 8;
/// Bytes of a held coin in the store: a public coin and the term and name of its bond.
const HELD: usize = PUBLIC + 8 + 32;
/// Bytes of a registered relay as the view keeps it.
const BOND: usize = 64 + 4 + 32 + keys::T_ADDR + 8 + 8;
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

/// The 24 words that back up `seed`, separated by spaces.
///
/// # Panics
/// Never: 32 bytes is a valid BIP39 entropy length.
#[must_use]
pub fn words(seed: &Seed) -> Zeroizing<String> {
    let mnemonic = Mnemonic::from_entropy(seed).expect("32 bytes is 24 words");
    Zeroizing::new(mnemonic.words().collect::<Vec<_>>().join(" "))
}

/// The seed from its 24 words, or `None` if a word is unknown, there are not 24, or the checksum fails (a word
/// written down wrong).
#[must_use]
pub fn seed(words: &str) -> Option<Zeroizing<Seed>> {
    let joined = Zeroizing::new(words.split_whitespace().collect::<Vec<_>>().join(" ")); // audit #98
    let mnemonic = Mnemonic::parse_normalized(&joined).ok()?;
    let (entropy, len) = mnemonic.to_entropy_array();
    let entropy = Zeroizing::new(entropy);
    (len == 32).then(|| Zeroizing::new(std::array::from_fn(|i| entropy[i])))
}

/// Argon2id's memory in KiB and its passes: RFC 9106's second recommended choice, 64 MiB and three passes.
const STRETCH: (u32, u32) = (64 * 1024, 3);
/// The bytes of a seed sealed under a passphrase: the salt, the nonce, the seed and AES-GCM's tag.
const LOCKED: usize = 16 + 12 + 32 + 16;

/// The cipher a passphrase gives with `salt`: AES-256-GCM under Argon2id's key, so that each guess at the
/// passphrase costs its memory and time.
fn stretched(passphrase: &str, salt: &[u8; 16]) -> Aes256Gcm {
    let params = Params::new(STRETCH.0, STRETCH.1, 1, Some(32)).expect("RFC 9106's parameters");
    let mut key = Zeroizing::new([0; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(passphrase.as_bytes(), salt, &mut key[..])
        .expect("a salt of 16 bytes and a key of 32");
    Aes256Gcm::new_from_slice(&key[..]).expect("32 bytes is an AES-256 key")
}

/// `seed` sealed under `passphrase`, as text for a file: what lies on a disk in place of the 24 words (spec:
/// "Wallets"). `randomness` must be fresh: it is the salt and the nonce.
///
/// # Panics
/// Never: the parameters are fixed and a seed is far below the GCM limit.
#[must_use]
pub fn lock(seed: &Seed, passphrase: &str, randomness: [u8; 28]) -> String {
    let (salt, nonce) = randomness.split_first_chunk::<16>().expect("28 bytes");
    let nonce = Nonce::<Aes256Gcm>::try_from(nonce).expect("12 bytes");
    let sealed = stretched(passphrase, salt).encrypt(&nonce, &seed[..]).expect("a seed is far below the GCM limit");
    coded('w', &[&randomness[..], &sealed].concat())
}

/// The seed [`lock`] sealed in `text`, or `None` if the text is not one or the passphrase is not its own.
#[must_use]
pub fn unlock(text: &str, passphrase: &str) -> Option<Zeroizing<Seed>> {
    let bytes = decoded('w', LOCKED, text)?;
    let (salt, rest) = bytes.split_first_chunk::<16>()?;
    let (nonce, sealed) = rest.split_first_chunk::<12>()?;
    let seed = Zeroizing::new(stretched(passphrase, salt).decrypt(&Nonce::<Aes256Gcm>::from(*nonce), sealed).ok()?);
    Some(Zeroizing::new(*seed.first_chunk()?))
}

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
    /// The nullifier that will mark it spent.
    pub nullifier: Digest,
}

/// What scanning needs, made once: each address's view key and two owner tags, and `nk`. Nothing in it spends.
#[derive(Clone)]
pub struct Viewer {
    addresses: Vec<(keys::View, Digest, Digest)>,
    nk: Zeroizing<Digest>,
    /// What the secrets of the wallet's saved notes come from.
    saving: Zeroizing<Digest>,
}

impl Viewer {
    /// Watches addresses `0..count` of `seed`.
    #[must_use]
    pub fn new(seed: &Seed, count: u32) -> Viewer {
        let watched = |(index, to): (u32, Address)| (keys::view(seed, index), to.owner, to.owner2);
        let addresses = (0..).zip(keys::addresses(seed, 0..count)).map(watched).collect();
        Viewer { addresses, nk: keys::nk(seed), saving: secrets(seed) }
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
    /// note. Anyone can pay an address a note under a lock of their own choosing and take it back when they
    /// like, so such a note is no part of a balance.
    fn spendable(&self, note: &Note) -> bool {
        note.lock.as_ref().is_none_or(|lock| lock.hash == note::locked_by(lock.with, &opens(&self.saving, &note.rho)))
    }

    /// The wallet's notes among `outputs`, given with their tree positions. Each output costs one ML-KEM
    /// decapsulation per watched address (spec: "Receiving").
    #[must_use]
    pub fn scan<'a>(&self, outputs: impl IntoIterator<Item = (u64, &'a Output)>) -> Vec<Owned> {
        let mut found = Vec::new();
        for (position, output) in outputs {
            for (address, (view, owner, owner2)) in (0u32..).zip(&self.addresses) {
                if let Some((note, r)) = note::receive(output, view, owner, owner2) {
                    let nullifier = note::nullifier(&note, &self.nk, &r);
                    found.push(Owned { pool: 0, position, height: 0, address, owner: *owner, note, r, nullifier });
                }
            }
        }
        found
    }

    /// The notes saved with this wallet as their backup, from the pointers among `found`. Anyone can send a
    /// pointer, so each is good only once the chain holds its `cm`, and unspent while it lacks its `nullifier`.
    #[must_use]
    pub fn saved(&self, found: &[Owned]) -> Vec<Saved> {
        found.iter().filter(|owned| owned.note.value == 0).filter_map(|owned| self.pointed(&owned.note.memo)).collect()
    }

    /// The saved note a pointer's memo opens, if the memo is one and the note comes back to this wallet.
    fn pointed(&self, memo: &[u8]) -> Option<Saved> {
        let b = &mut memo.strip_prefix(POINTER)?;
        let value = u64::from_le_bytes(*tx::take(b)?);
        let (rho, r, owner) = (*tx::take(b)?, Zeroizing::new(*tx::take(b)?), *tx::take(b)?);
        let lock = note::lock_from(b.get(..note::LOCK)?)?;
        let ours = self.addresses.iter().any(|(_, tag, _)| *tag == lock.refund);
        let note = Note { value, rho, memo: [0; note::MEMO], lock: Some(lock) };
        // A locked note's nullifier comes from `r`, whoever spends it: no `nk` goes in. Not so at value 0.
        let (cm, nullifier) = (note::commit(&note, &owner, &r), note::nullifier(&note, &r, &r));
        (ours && value > 0).then_some(Saved { note, owner, r, cm, nullifier })
    }
}

/// What one shielded transaction spends and pays.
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
    /// A swap's lock on the one payment, or the secret that claims the locked coin spent (spec: "Swaps").
    pub swap: Option<Swap>,
    /// Savings to make, as [`save`] does: the backup wallet's address and the value.
    pub save: Option<(&'a Address, u64)>,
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
}

/// The smallest standard shape for `coins` notes spent and `pays` payments beside the change.
fn shape(coins: usize, pays: usize) -> Option<(usize, usize)> {
    tx::SHAPES.iter().find(|(ins, outs)| coins <= *ins && pays < *outs).copied()
}

/// The fee a transaction of `coins` notes and `pays` payments pays: the floor of its shape. `None` if no shape is
/// large enough.
#[must_use]
pub fn fee(coins: usize, pays: usize) -> Option<u64> {
    shape(coins, pays).map(|(_, outs)| tx::fee_floor(outs))
}

/// That fee at `scale` times the floor (`Ledger::scale`).
#[must_use]
pub fn fee_at(coins: usize, pays: usize, scale: u64) -> Option<u64> {
    fee(coins, pays)?.checked_mul(scale)
}

/// The fee of a payment to no one of `coins` notes worth `sum` with the transparent coins it shields, at `scale`: the
/// floor of the shape with room for a note for each digit of what is left (audit #147). The coins' values are the
/// chain's to see, rewards' or public coins', so no note of the change may hold a rest that, with the fee, gives
/// their sum back. The change depends on the fee and the fee on the shape, so each shape is tried in turn.
#[must_use]
pub fn spread(coins: usize, sum: u64, scale: u64) -> Option<u64> {
    (0..tx::SHAPES[tx::SHAPES.len() - 1].1).find_map(|pays| {
        let fee = fee_at(coins, pays, scale)?;
        (shape(coins, digits(sum.checked_sub(fee)?).saturating_sub(1)) == shape(coins, pays)).then_some(fee)
    })
}

/// The fee of shielding `amount` at `scale`, paid beside it, so the notes hold the amount whole: the floor of the shape
/// with room for a note for each of its digits. What a person is told and what the payment pays are both this.
#[must_use]
pub fn shield_fee(amount: u64, scale: u64) -> Option<u64> {
    fee_at(0, digits(amount).clamp(1, tx::SHAPES[tx::SHAPES.len() - 1].1) - 1, scale)
}

/// How many digits of `value` are not 0: the notes of common values it is written as.
fn digits(value: u64) -> usize {
    std::iter::successors(Some(value), |left| Some(left / 10).filter(|left| *left > 0)).filter(|v| v % 10 > 0).count()
}

/// The blocks whose fullness sets the fee (`Ledger::scale`).
const SEEN: usize = 12;

/// About how many payments fill a block: the proofs' limit, `tx::PROOFS`, holds about 98 with their merge.
const FULL: usize = 96;

/// A note with its path under the newest root.
pub type Coin = (Owned, [Digest; DEPTH]);
/// A note to spend, with its path under the anchor.
pub type Spent<'a> = (&'a Owned, [Digest; DEPTH]);

/// The fewest of `notes`, largest first, that hold `amount` for `pays` payments and the fee of the shape they
/// take at `scale` times the floor (`Ledger::scale`), and that fee. A locked note is left out: a saved note is
/// spent on purpose. `None` if they hold too little.
#[must_use]
pub fn choose<'a>(
    notes: impl IntoIterator<Item = &'a Coin>,
    pays: usize,
    amount: u64,
    scale: u64,
) -> Option<(Vec<Spent<'a>>, u64)> {
    let plain = notes.into_iter().filter(|(coin, _)| coin.note.lock.is_none() && coin.note.value > 0);
    let mut plain: Vec<Spent> = plain.map(|(coin, path)| (coin, *path)).collect();
    plain.sort_by_key(|(coin, _)| (Reverse(coin.pool), Reverse(coin.note.value)));
    // One pool's notes in a transaction, the newest pool's first, then the pool before's: a payment from that pool
    // keeps all its notes there, change included, so nothing of it shows; they move later alone, as any note there
    // does.
    let mut pools: Vec<u32> = plain.iter().map(|(coin, _)| coin.pool).collect();
    pools.dedup();
    pools.into_iter().find_map(|pool| {
        let these: Vec<Spent> = plain.iter().filter(|(coin, _)| coin.pool == pool).copied().collect();
        (0..=these.len()).find_map(|count| {
            let (fee, coins) = (fee_at(count, pays, scale)?, &these[..count]);
            let held = coins.iter().try_fold(0u64, |sum, (coin, _)| sum.checked_add(coin.note.value))?;
            (held >= amount.checked_add(fee)?).then(|| (coins.to_vec(), fee))
        })
    })
}

/// A payment the wallet sent, as its list keeps it. The chain shows no one what a wallet paid, the wallet itself
/// included: the list is in the wallet's store alone, and the 24 words do not bring it back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Paid {
    /// The transaction's first nullifier: the payment is mined once a block holds it.
    pub nullifier: Digest,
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
    /// The height from which its pool is too old for what it does: only notes leave a pool older than the one before
    /// the newest. `None` if it does nothing else.
    pub aged: Option<u64>,
    /// What it spends: notes by their nullifier, transparent coins by [`Public::mark`].
    pub spends: Vec<Digest>,
}

impl Sent {
    /// `tx`, sent at `at`.
    #[must_use]
    pub fn of(tx: &Tx, at: u64) -> Sent {
        let coins = tx.t_inputs.iter().map(|input| mark(input.tx, input.index));
        let only = tx.t_inputs.is_empty() && tx.t_outputs.is_empty() && tx.relay.is_none();
        let pool = tx.shielded().then_some(tx.pool);
        Sent {
            key: tx.nullifiers.first().copied().unwrap_or_else(|| tx.id()),
            at,
            pool,
            ends: None,
            aged: pool.filter(|_| !only).map(|pool| (u64::from(pool) + 2).saturating_mul(money::PERIOD)),
            spends: tx.nullifiers.iter().copied().chain(coins).collect(),
        }
    }

    /// As [`Ledger::encode`] keeps it.
    fn encode(&self) -> Vec<u8> {
        let [ends, aged] = [self.ends, self.aged].map(|height| height.unwrap_or(u64::MAX));
        let numbers = [self.at, ends, aged, self.spends.len() as u64].map(u64::to_le_bytes);
        let pool = self.pool.unwrap_or(u32::MAX).to_le_bytes();
        [&self.key[..], numbers.as_flattened(), &pool, self.spends.as_flattened()].concat()
    }

    /// Those [`Sent::encode`] wrote one after another in `b`.
    fn decode(mut b: &[u8]) -> Option<Vec<Sent>> {
        let (b, mut sent) = (&mut b, vec![]);
        while !b.is_empty() {
            let key = *take(b)?;
            let [at, ends, aged, count] = take::<32>(b)?.as_chunks().0.first_chunk()?.map(u64::from_le_bytes);
            let pool = u32::from_le_bytes(*take(b)?);
            let spends = (0..count).map(|_| take(b).copied()).collect::<Option<_>>()?;
            let [ends, aged] = [ends, aged].map(|height| (height != u64::MAX).then_some(height));
            sent.push(Sent { key, at, pool: (pool != u32::MAX).then_some(pool), ends, aged, spends });
        }
        Some(sent)
    }
}

impl Paid {
    /// A payment sent at `at` with `amount` and `fee`, not mined yet: neither a shielding nor paid in the open.
    #[must_use]
    pub fn sent(nullifier: Digest, owner: Digest, (amount, fee, at): (u64, u64, u64), memo: [u8; MEMO]) -> Paid {
        Paid { nullifier, owner, amount, fee, at, mined: None, memo, public: false, open: false }
    }

    /// A payment as [`Ledger::encode`] wrote it, before its kind (`public`, `open`) is read from its own chunk.
    fn decode(b: &[u8; PAID]) -> Option<Paid> {
        let b = &mut &b[..];
        let (nullifier, owner) = (*take(b)?, *take(b)?);
        let [amount, fee, at, mined] = take::<32>(b)?.as_chunks().0.first_chunk()?.map(u64::from_le_bytes);
        let (mined, memo) = ((mined != u64::MAX).then_some(mined), *take(b)?);
        Some(Paid { nullifier, owner, amount, fee, at, mined, memo, public: false, open: false })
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

/// The wallet's view of a chain, made block by block from the first: the commitment tree, and the wallet's unspent
/// notes with their paths under its newest root (spec: "Wallets"). Of what a node checks it checks each header (its
/// parent, time, difficulty and proof of work) and that the block is the one the header names, so a node that lies
/// about the chain must do the chain's work; it checks no transaction.
pub struct Ledger {
    viewer: Viewer,
    /// Each pool's tree, the first pool's first.
    trees: Vec<Tree>,
    /// The coinbases of the last blocks, whose rewards are not yet in the tree: `money::MATURITY` at most.
    maturing: VecDeque<Coinbase>,
    /// The end of the chain taken: its last block's ID (zeros for none), the number of blocks, and its work.
    pub end: End,
    /// The unspent notes of value, a mined reward among them once it has matured.
    pub notes: Vec<Coin>,
    /// The transactions the wallet sent that can still be mined, oldest first.
    pub sent: Vec<Sent>,
    /// Every payment the wallet sent, oldest first.
    pub paid: Vec<Paid>,
    /// The wallet's transparent addresses, `keys::t_address` of each index from 0, kept because making one is
    /// slow. Empty until the wallet sets them: then no transparent coin is looked for.
    pub t_addrs: Vec<TAddr>,
    /// The unspent transparent coins paid to `t_addrs`.
    pub public: Vec<Public>,
    /// Commitments still looked for, each at its place in the tree: one is dropped when the tree takes it there.
    /// What a disclosure shows is checked so. Not kept in a saved view.
    pub sought: Vec<(u64, Digest)>,
    /// The secrets that claims of locked transparent coins showed in the blocks taken since this view was made
    /// or read: what one who paid on through a hub is paid back with. Not saved.
    pub shown: Vec<[u8; 32]>,
    /// The relays registered on the chain whose bonds are unspent, whoever's: what the wallet draws its paths
    /// from, so no node chooses them for it.
    pub relays: Vec<Bond>,
    /// Coins set aside for the relays and not yet paid to them, as a node counts them (`state::State::relay_pool`).
    pub relay_pool: u64,
    /// The bond of the period, as a node sets it (`state::State::bond`).
    pub bond: u64,
    /// Who checks whom and each relay's count of the period, as a node counts them (`state::State::checks`): what
    /// the relays' pay follows.
    pub checks: coinbase::Checks,
    /// The transparent addresses the wallet's bonds come back to, `keys::t_address` of each of `BONDS`: a relay's
    /// pay is looked for at them. Empty until the wallet sets them.
    pub bond_addrs: Vec<TAddr>,
    /// The relay pay earned by the wallet's bonds, each held a quarter at an address of its relay's and its owner's
    /// from `bond`'s height on (`coinbase::pay_at`): `relay-end` takes what is released.
    pub held: Vec<Public>,
    /// Every transparent coin a transaction paid to `t_addrs` and every one a transaction spent, oldest first: what
    /// an exchange's calls list (`wallet rpc`).
    pub moves: Vec<Move>,
    /// Every transparent coin the blocks read spent, anyone's, with its block's height, for as long as a relay's word
    /// holds (`peer::ENDS`): a payment on its way that spends one will not come. Not kept in the store, whose view is
    /// blocks behind the chain's end.
    pub gone: Vec<(u64, (Digest, u32))>,
    /// The notes paid to the wallet, change and others' saved notes aside, that a block since spent, oldest
    /// first: unspent ones are in `notes`.
    pub received: Vec<Received>,
    /// How many transactions each of the last `SEEN` blocks read held, newest last.
    busy: VecDeque<usize>,
}

/// A transparent coin of the wallet's, paid to it or spent, in a block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Move {
    /// The transaction that paid it or spent it.
    pub tx: Digest,
    /// Which of the paying transaction's transparent outputs it is, or was.
    pub index: u32,
    /// Which of the wallet's transparent addresses it was paid to.
    pub address: u32,
    /// Amount in smallest units.
    pub value: u64,
    /// The block's height.
    pub height: u64,
    /// Whether it was spent: then `tx` spent it.
    pub spent: bool,
}

/// The transparent addresses a wallet's bonds come back to, one a bond, used for nothing else, so bonds name no
/// address the wallet is paid at; a relay's pay comes to its bond's.
pub const BONDS: std::ops::Range<u32> = 1000..1016;

/// A relay registered on the chain, by its bond (spec: "Network", relays registered on the chain).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bond {
    /// The bond: a transaction's ID and which of its transparent outputs.
    pub at: (Digest, u32),
    /// The relay's name.
    pub name: [u8; 32],
    /// The transparent address the bond comes back to.
    pub owner: TAddr,
    /// The height its term ends at: it is a relay below it, and its owner may take the bond back from it.
    pub until: u64,
    /// The coins bonded.
    pub value: u64,
    /// Whether it is a channel the relay's hub opened, shared with a receiver, and no bond: its owner takes it
    /// back as a channel, not with `relay-end`.
    pub channel: bool,
    /// The term chosen when the bond was posted, in blocks: its term weight (`coinbase::weight`).
    pub term: u64,
    /// The bond its registration had to post: the relay is registered while its bond's address and its own channels
    /// hold half of it together (`coinbase::kept`).
    pub posted: u64,
}

/// Sets each of `relays`' channel mark, term and what it had to post from `marks`, a store's chunk of them, and
/// says whether the chunk was one: a view kept before terms holds the mark alone, one kept before audit #149 the
/// mark and the term.
fn marked(relays: &mut [Bond], marks: &[u8]) -> bool {
    let each = [1, 9, 17].into_iter().find(|each| marks.len() == each * relays.len()).unwrap_or(17);
    for (bond, mark) in relays.iter_mut().zip(marks.chunks(each)) {
        bond.channel = mark[0] == 1;
        let number = |at: usize| mark.get(at..at + 8).and_then(|n| n.try_into().ok()).map(u64::from_le_bytes);
        (bond.term, bond.posted) = (number(1).unwrap_or(money::TERM), number(9).unwrap_or(money::BOND));
    }
    marks.len() == each * relays.len()
}

/// The transparent coins a store lists as come and gone (`Ledger::moves`), and whether bytes were left over.
fn moves(b: &[u8]) -> Option<(Vec<Move>, bool)> {
    let (moves, worn) = b.as_chunks::<MOVE>();
    let moves = moves.iter().map(|b| {
        let b = &mut &b[..];
        let (tx, index, address) = (*take(b)?, u32::from_le_bytes(*take(b)?), u32::from_le_bytes(*take(b)?));
        let (value, height, [gone]) = (u64::from_le_bytes(*take(b)?), u64::from_le_bytes(*take(b)?), *take(b)?);
        Some(Move { tx, index, address, value, height, spent: gone == 1 })
    });
    Some((moves.collect::<Option<_>>()?, !worn.is_empty()))
}

/// The notes received and spent as [`Ledger::encode`] wrote them, after marking each of `paid` public as `kinds`
/// says: `None` if either is torn.
fn received(paid: &mut [Paid], kinds: &[u8], b: &[u8]) -> Option<Vec<Received>> {
    if kinds.len() != paid.len() {
        return None;
    }
    for (paid, kind) in paid.iter_mut().zip(kinds) {
        (paid.public, paid.open) = (*kind == 1, *kind == 2);
    }
    let (each, torn) = b.as_chunks::<RECEIVED>();
    let each = each.iter().map(|b| {
        let b = &mut &b[..];
        let [position, height, value] = take::<24>(b)?.as_chunks().0.first_chunk()?.map(u64::from_le_bytes);
        let [mined] = *take(b)?;
        Some(Received { position, height, value, mined: mined == 1, memo: *take(b)? })
    });
    each.collect::<Option<_>>().filter(|_| torn.is_empty())
}

impl Ledger {
    /// A view of no blocks yet, for the notes `viewer` finds.
    #[must_use]
    pub fn new(viewer: Viewer) -> Ledger {
        let end = End::new([0; 64], 0, 0, (0, (0, 0)), vec![], [[0; 64]; 2]);
        let (trees, maturing) = (vec![Tree::default()], VecDeque::new());
        let (notes, sent, paid) = (vec![], vec![], vec![]);
        Ledger {
            viewer,
            trees,
            maturing,
            end,
            notes,
            sent,
            paid,
            t_addrs: vec![],
            public: vec![],
            sought: vec![],
            shown: vec![],
            relays: vec![],
            relay_pool: 0,
            bond: money::BOND,
            checks: coinbase::Checks::default(),
            bond_addrs: vec![],
            held: vec![],
            moves: vec![],
            gone: vec![],
            received: vec![],
            busy: VecDeque::new(),
        }
    }

    /// The bonds and hub channels that count at the end of the chain taken: unspent, term not out, and their
    /// relay registered (`coinbase::registered`).
    pub fn registered(&self) -> impl Iterator<Item = &Bond> {
        let names: Vec<[u8; 32]> = self.reckoned(self.end.height).into_iter().map(|(relay, _)| relay.1).collect();
        self.relays.iter().filter(move |bond| bond.until > self.end.height && names.contains(&bond.name))
    }

    /// How many times the floor a payment's fee should be, from how full the last blocks read were, as Bitcoin's
    /// wallets estimate it: a node drops and a miner passes over the lowest fee per byte when blocks fill, so a
    /// floor fee waits while they are full. The floor below half full, then twice it for each eighth fuller, up
    /// to 16 times when full. Provisional (the owner's wish 2026-12-12 that fees follow congestion; no rule of
    /// the chain changes).
    #[must_use]
    pub fn scale(&self) -> u64 {
        let average = self.busy.iter().sum::<usize>() / self.busy.len().max(1);
        1 << (8 * average / FULL).saturating_sub(4).min(4)
    }

    /// Every relay registered at the end of the chain taken, once each, with the coins it counts, as a node has them
    /// (`state::State::bonded`): what its word on a payment weighs.
    #[must_use]
    pub fn bonded_now(&self) -> Vec<([u8; 32], u64)> {
        self.reckoned(self.end.height).into_iter().map(|((_, name, ..), coins)| (name, coins)).collect()
    }

    /// The relays registered as block `height` comes, once each, as a node reckons them.
    fn reckoned(&self, height: u64) -> Vec<(coinbase::Registration, u64)> {
        let outputs = self.relays.iter().map(|bond| {
            ((bond.at, bond.name, bond.until, bond.owner, bond.term, bond.posted), bond.value, !bond.channel)
        });
        coinbase::registered(height, outputs)
    }

    /// A view of no blocks yet, or of the release's checkpoint for a wallet born after it, that keeps this one's
    /// transparent addresses, its list of payments sent, none of them mined, and what they spend: for a chain that is not the one
    /// this view followed.
    #[must_use]
    pub fn again(self, birthday: Option<u64>) -> Ledger {
        let paid = self.paid.into_iter().map(|paid| Paid { mined: None, ..paid }).collect();
        // What was sent may be mined on that chain too, and its anchor's end there is yet to be seen.
        let sent = self.sent.into_iter().map(|sent| Sent { ends: None, ..sent }).collect();
        let (t_addrs, bond_addrs) = (self.t_addrs, self.bond_addrs);
        Ledger { sent, paid, t_addrs, bond_addrs, ..Ledger::born(self.viewer, birthday) }
    }

    /// The view a wallet starts from: the release's state at its checkpoint if `birthday` is at or above the
    /// checkpoint and the state is the one the release names, else none, from the first block. Any doubt reads
    /// from the first block.
    #[must_use]
    pub fn born(viewer: Viewer, birthday: Option<u64>) -> Ledger {
        Self::from_state(viewer.clone(), birthday, chain::CHECKPOINT, STATE).unwrap_or_else(|| Ledger::new(viewer))
    }

    /// The view `state` holds, if it is the one `checkpoint` names and `birthday` is at or above its height.
    fn from_state(
        viewer: Viewer,
        birthday: Option<u64>,
        checkpoint: Option<Checkpoint>,
        state: &[u8],
    ) -> Option<Ledger> {
        let (height, id, _, hashed) = checkpoint?;
        if birthday? < height || hash(Tag::State, &[state]) != hashed {
            return None;
        }
        let ledger = Ledger::decode(viewer, state)?;
        (ledger.end.height == height + 1 && ledger.end.id == id).then(|| ledger.chained())
    }

    /// This view's chain-wide parts alone, the wallet's own left empty: what every view of one chain shares.
    #[must_use]
    pub fn chained(&self) -> Ledger {
        Ledger {
            trees: self.trees.clone(),
            // A coinbase is copied by its bytes: it holds notes, which are not copied otherwise.
            maturing: self.maturing.iter().filter_map(|coinbase| Coinbase::decode(&coinbase.encode())).collect(),
            end: self.end.clone(),
            relays: self.relays.clone(),
            relay_pool: self.relay_pool,
            bond: self.bond,
            checks: self.checks.clone(),
            busy: self.busy.clone(),
            ..Ledger::new(self.viewer.clone())
        }
    }

    /// The root of the newest pool's tree after the last block: the anchor for a transaction made now.
    #[must_use]
    pub fn anchor(&self) -> Digest {
        self.anchor_of(self.newest())
    }

    /// The root of `pool`'s tree after the last block: the anchor for spending its notes.
    #[must_use]
    pub fn anchor_of(&self, pool: u32) -> Digest {
        self.trees.get(pool as usize).map_or_else(|| Tree::default().root(), Tree::root)
    }

    /// The pool the next block makes notes in.
    #[must_use]
    pub fn newest(&self) -> u32 {
        money::pool_at(self.end.height)
    }

    /// The notes to move to the newest pool by a block at the next height: each in a pool before the newest, at a
    /// height drawn for it in the period so a wallet's moves do not go together; and any older at once. The draw is
    /// under `nk`: a move shows its nullifier, and a draw from that alone would tell anyone how late each move
    /// came, which sets a wallet catching up apart from the rest (audit #113). A note a transaction still
    /// waiting spends is not due again, nor one worth no more than a move's fee (audit #161).
    #[must_use]
    pub fn due(&self) -> Vec<&Coin> {
        self.movable().filter(|(coin, _)| self.due_at(coin) <= self.end.height).collect()
    }

    /// The height from which the last of the notes a payment cannot spend, of pools older than the one before, can
    /// move, and how many moves it takes until that one has, one at a time in the order they come due, those of the pool
    /// before among them and the rewards that press first: what a person waiting to spend them is told. `None` with
    /// none.
    #[must_use]
    pub fn moved_by(&self) -> Option<(u64, usize)> {
        let older = |coin: &Owned| coin.pool + 1 < self.newest();
        let mut queue: Vec<(u64, bool)> =
            self.movable().map(|(coin, _)| (self.due_at(coin).max(self.end.height), older(coin))).collect();
        queue.sort_by_key(|(at, _)| *at);
        let last = queue.iter().rposition(|(_, older)| *older)?;
        Some((queue[last].0, last + 1 + usize::from(self.pressing())))
    }

    /// Takes into this ledger what `kept`, the wallet's store as a payment just left it, has sent that this one does
    /// not list yet, so the payment shows before the chain is followed again. One sent more than `SETTLED` blocks
    /// below this view's end was in the store it was read from: if it is not listed, its time ran out, which the
    /// store, of an earlier block, may not show. So a payment is never made from a view further below one that is
    /// open and read than that.
    pub fn sent_since(&mut self, kept: &Ledger) {
        let ended = |key: &Digest| self.paid.iter().any(|paid| paid.nullifier == *key && paid.mined.is_some());
        let listed = |key: &Digest| self.sent.iter().any(|sent| sent.key == *key);
        let late = |sent: &&Sent| sent.at + SETTLED as u64 >= self.end.height;
        let news = kept.sent.iter().filter(late).filter(|sent| !listed(&sent.key) && !ended(&sent.key));
        let sent: Vec<_> = news.cloned().collect();
        self.sent.extend(sent);
        let known = |paid: &Paid| self.paid.iter().any(|of| (of.nullifier, of.owner) == (paid.nullifier, paid.owner));
        let paid: Vec<Paid> = kept.paid.iter().filter(|paid| paid.mined.is_none() && !known(paid)).cloned().collect();
        self.paid.extend(paid);
    }

    /// The height from which `coin` is due to move (`Ledger::due`): its drawn height in the period after its
    /// pool's, or now once that period is past. A note made in its pool after that pool was the newest (a payment
    /// from the pool before keeps its notes there) is drawn over what is left of the period it came in, so it moves
    /// while a payment can still spend it; with less than `LAST` left, in the period after, not close behind the
    /// payment that made it. The draw is the note's own, the same whenever it is asked for.
    fn due_at(&self, coin: &Owned) -> u64 {
        let made = money::pool_at(coin.height);
        let period = made.max(coin.pool).saturating_add(1);
        let turn = u64::from(period).saturating_mul(money::PERIOD);
        let late = made > coin.pool && turn - coin.height >= LAST;
        let (from, span) = if late { (coin.height + 1, turn - coin.height - 1) } else { (turn, money::PERIOD) };
        if from + span <= self.end.height {
            return self.end.height;
        }
        let lot = hash::hash(hash::Tag::Lot, &[&*self.viewer.nk, &coin.nullifier, &period.to_le_bytes()]);
        from + u64::from_le_bytes(*lot.first_chunk().unwrap_or(&[0; 8])) % span.max(1)
    }

    /// The notes a move may take: in any pool before the newest, however old (no pool closes, spec: "The pool
    /// schedule"), plain, spent by no transaction still waiting, and worth more than a move's fee: a
    /// note that cannot pay it, first among the due, stopped every move behind it (audit #161). Not a reward that
    /// matured after its pool was the newest, while that is the pool before: a payment spends it there, and it is
    /// re-noted there, not moved as it was minted, `wallet move now` included.
    pub fn movable(&self) -> impl Iterator<Item = &Coin> {
        let (newest, pays) = (self.newest(), fee_at(1, 0, self.scale()).unwrap_or(u64::MAX));
        let plain =
            move |coin: &Owned| coin.note.lock.is_none() && coin.note.value > pays && self.unsent(&coin.nullifier);
        let renoted = move |coin: &Owned| coin.pool + 1 == newest && late(coin);
        self.notes.iter().filter(move |(coin, _)| coin.pool < newest && plain(coin) && !renoted(coin))
    }

    /// The wallet's mining rewards to pay to itself in common values (spec: "The pool schedule"):
    /// matured, in the newest pool, and each past a wait drawn for it under `nk` of up
    /// to an eighth of a period, so a wallet's re-notings come at no time a block fixes. A reward moved later shows
    /// a block's payout to the unit; re-noted while its pool is the newest, it never moves as it was minted. One
    /// that matured after its pool was the newest is re-noted in that pool while it is the one before, as
    /// [`spend`] does a payment to no one of such rewards alone: those first, since their pool turns sooner. At most
    /// `RENOTED` at once, the oldest first.
    #[must_use]
    pub fn renotable(&self) -> Vec<&Coin> {
        let (newest, height) = (self.newest(), self.end.height);
        let reward =
            |coin: &Owned| (0u32..).take(coinbase::OUTPUTS).any(|i| coinbase::rho(coin.height, i) == coin.note.rho);
        let waited = |coin: &Owned| {
            let lot = hash::hash(hash::Tag::Lot, &[&*self.viewer.nk, &coin.nullifier, b"renote"]);
            // Within what the pool has left, so one maturing in its last eighth is re-noted before it turns.
            let left =
                (u64::from(newest) + 1).saturating_mul(money::PERIOD).saturating_sub(coinbase::matures_at(coin.height));
            let wait = u64::from_le_bytes(*lot.first_chunk().unwrap_or(&[0; 8])) % LAST.min(left).max(1);
            height >= coinbase::matures_at(coin.height).saturating_add(wait)
        };
        let unsent = |coin: &Owned| self.unsent(&coin.nullifier);
        let plain = |coin: &Owned| coin.note.lock.is_none() && coin.note.value > 0 && unsent(coin) && self.own(coin);
        let mut due: Vec<&Coin> = self
            .notes
            .iter()
            .filter(|(coin, _)| coin.pool + 1 == newest && plain(coin) && late(coin) && waited(coin))
            .collect();
        if due.is_empty() {
            due = self
                .notes
                .iter()
                .filter(|(coin, _)| coin.pool == newest && plain(coin) && reward(coin) && waited(coin))
                .collect();
        }
        due.sort_by_key(|(coin, _)| coin.height);
        due.truncate(RENOTED);
        due
    }

    /// Whether the rewards due to re-note go before a move that is due: a full lot of them, or any in the last
    /// eighth of their pool's time as the newest. A move can wait, since no pool closes; a reward not re-noted by
    /// then moves as it was minted. A wallet that mines had a move due at every run, so moves first left none
    /// re-noted.
    #[must_use]
    pub fn pressing(&self) -> bool {
        let (rewards, left) = (self.renotable().len(), money::PERIOD - self.end.height % money::PERIOD);
        rewards == RENOTED || rewards > 0 && left <= LAST
    }

    /// Whether `coin` is locked to this wallet under another's lock, as a swap pays: this wallet's with the
    /// secret, the payer's again from the lock's height, and no part of the balance until claimed.
    #[must_use]
    pub fn swapped(&self, coin: &Owned) -> bool {
        self.own(coin) && !self.viewer.spendable(&coin.note)
    }

    /// Whether `coin` was paid to this wallet: if not, another wallet saved it with this one as its backup.
    #[must_use]
    pub fn own(&self, coin: &Owned) -> bool {
        self.viewer.addresses.iter().any(|(_, tag, _)| *tag == coin.owner)
    }

    /// Whether `coin` is change: an output of a payment this wallet sent, as its `rho` shows (audit #22). A report
    /// leaves it out, since it would show the payer's own transaction.
    #[must_use]
    pub fn change(&self, coin: &Owned) -> bool {
        let most = tx::SHAPES[tx::SHAPES.len() - 1].1;
        self.paid.iter().any(|paid| (0..).take(most).any(|index| note::rho(&paid.nullifier, index) == coin.note.rho))
    }

    /// The wallet's mining rewards not yet in the tree, each with its value and the height it can be spent from.
    #[must_use]
    pub fn ripening(&self) -> Vec<(u64, u64)> {
        let each = self.maturing.iter().flat_map(|coinbase| {
            let found = self.viewer.scan(coinbase.rewards.iter().map(|reward| (0, &reward.output)));
            found.into_iter().map(|coin| (coin.note.value, coinbase::matures_at(coinbase.height)))
        });
        each.collect()
    }

    /// Whether no transaction still waiting spends the note or coin `mark` names.
    #[must_use]
    pub fn unsent(&self, mark: &Digest) -> bool {
        self.sent.iter().all(|sent| !sent.spends.contains(mark))
    }

    /// Whether `paid` can still be mined: until it is, or can be no longer, it counts as waiting.
    #[must_use]
    pub fn waits(&self, paid: &Paid) -> bool {
        paid.mined.is_none() && self.sent.iter().any(|sent| sent.key == paid.nullifier)
    }

    /// The transparent coins no payment sent and not yet mined spends: a second payment of one would never be mined.
    pub fn loose(&self) -> impl Iterator<Item = &Public> {
        self.public.iter().filter(|coin| self.unsent(&coin.mark()))
    }

    /// The notes a payment may spend: in the newest pool or the one before, and spent by no transaction still
    /// waiting. One in an older pool moves first ([`Ledger::due`]): until then it counts as not
    /// yet received.
    pub fn free(&self) -> impl Iterator<Item = &Coin> {
        let oldest = self.newest().saturating_sub(1);
        self.notes.iter().filter(move |(coin, _)| coin.pool >= oldest && self.unsent(&coin.nullifier))
    }

    /// The view as bytes, for the wallet to keep. They hold its notes: [`store`] seals them.
    #[must_use]
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        // Each part wiped, and the whole made at its size: a buffer that grows leaves its old copies (audit #98).
        let trees: Vec<u8> = self.trees.iter().flat_map(Tree::encode).collect();
        let mut parts = vec![Zeroizing::new(chunk(&trees))];
        let mut put =
            |bytes: &[u8]| parts.push(Zeroizing::new([&(bytes.len() as u64).to_le_bytes()[..], bytes].concat()));
        put(&self.end.encode());
        // Where a view kept what was sent before each transaction was kept whole: in a chunk of its own, further on.
        put(&[]);
        let paid = self.paid.iter().flat_map(|paid| {
            let numbers = [paid.amount, paid.fee, paid.at, paid.mined.unwrap_or(u64::MAX)].map(u64::to_le_bytes);
            [&paid.nullifier[..], &paid.owner, numbers.as_flattened(), &paid.memo].concat()
        });
        put(&Zeroizing::new(paid.collect::<Vec<_>>()));
        put(&self.maturing.iter().flat_map(|coinbase| chunk(&coinbase.encode())).collect::<Vec<_>>());
        put(self.t_addrs.as_flattened());
        let public = self.public.iter().flat_map(|coin| {
            [&coin.tx[..], &coin.index.to_le_bytes(), &coin.address.to_le_bytes(), &coin.value.to_le_bytes()].concat()
        });
        put(&public.collect::<Vec<_>>());
        let relays = self.relays.iter().flat_map(|bond| {
            let (index, until, value) = (bond.at.1.to_le_bytes(), bond.until.to_le_bytes(), bond.value.to_le_bytes());
            [&bond.at.0[..], &index, &bond.name, &bond.owner, &until, &value].concat()
        });
        put(&relays.collect::<Vec<_>>());
        // The checks share the pool's chunk: a view kept before them reads as one with none.
        put(&[&self.relay_pool.to_le_bytes()[..], &self.checks.encode()].concat());
        put(self.bond_addrs.as_flattened());
        let held = self.held.iter().flat_map(|coin| {
            let (until, name) = coin.bond.unwrap_or_default();
            let numbers = [&coin.index.to_le_bytes()[..], &coin.address.to_le_bytes(), &coin.value.to_le_bytes()];
            [&coin.tx[..], &numbers.concat(), &until.to_le_bytes(), &name].concat()
        });
        put(&held.collect::<Vec<_>>());
        // Each relay's channel mark, term and what it had to post share a chunk: a view kept before terms holds the
        // mark alone, one kept before audit #149 the mark and the term.
        put(&self
            .relays
            .iter()
            .flat_map(|bond| {
                [&[u8::from(bond.channel)][..], &bond.term.to_le_bytes(), &bond.posted.to_le_bytes()].concat()
            })
            .collect::<Vec<_>>());
        let moves = self.moves.iter().flat_map(|m| {
            let numbers = [&m.index.to_le_bytes()[..], &m.address.to_le_bytes(), &m.value.to_le_bytes()];
            [&m.tx[..], &numbers.concat(), &m.height.to_le_bytes(), &[u8::from(m.spent)]].concat()
        });
        put(&moves.collect::<Vec<_>>());
        put(&self.bond.to_le_bytes());
        // 1 a shielding, 2 paid in the open: a wallet from before reads 2 as neither, and keeps it.
        put(&self.paid.iter().map(|paid| u8::from(paid.public) | (u8::from(paid.open) << 1)).collect::<Vec<_>>());
        let received = self.received.iter().flat_map(|r| {
            let numbers = [r.position, r.height, r.value].map(u64::to_le_bytes);
            [numbers.as_flattened(), &[u8::from(r.mined)], &r.memo].concat()
        });
        put(&Zeroizing::new(received.collect::<Vec<_>>()));
        put(&self.sent.iter().flat_map(Sent::encode).collect::<Vec<_>>());
        let busy = self.busy.iter().map(|held| u32::try_from(*held).unwrap_or(u32::MAX).to_le_bytes());
        put(busy.collect::<Vec<_>>().as_flattened());
        for (coin, path) in &self.notes {
            let (note, lock) = (&coin.note, note::lock_bytes(coin.note.lock.as_ref()));
            let (place, value) = (coin.position.to_le_bytes(), note.value.to_le_bytes());
            let (pool, height, address) =
                (coin.pool.to_le_bytes(), coin.height.to_le_bytes(), coin.address.to_le_bytes());
            let opening = [&pool[..], &place, &height, &address, &coin.owner, &coin.r[..], &coin.nullifier];
            let opening = Zeroizing::new(opening.concat());
            parts.push(Zeroizing::new(
                [&opening[..], path.as_flattened(), &value, &note.rho, &note.memo, &lock].concat(),
            ));
        }
        let mut b = Zeroizing::new(Vec::with_capacity(parts.iter().map(|part| part.len()).sum()));
        for part in &parts {
            b.extend_from_slice(part);
        }
        b
    }

    /// This view again, by its bytes: it holds notes, which are not copied otherwise. `sought` and `shown` stay here.
    #[must_use]
    pub fn copied(&self) -> Option<Ledger> {
        let copy = Ledger::decode(self.viewer.clone(), &self.encode())?;
        Some(Ledger { gone: self.gone.clone(), ..copy })
    }

    /// The view [`Ledger::encode`] wrote, for the notes `viewer` finds, or `None` if the bytes are not one.
    #[must_use]
    pub fn decode(viewer: Viewer, b: &[u8]) -> Option<Ledger> {
        // A view kept before relay pay was held has no list of it, nor of which relays' outputs are channels; one
        // kept before the moves has none of them; one kept before the spent notes received none of those, and a
        // payment to address 0 in it is taken for a shielding: each reads as one with none. One kept before what was
        // sent was kept whole has each thing spent by itself, and one before how full blocks were pays the floor.
        let (parts, mut ledger) = (0..=6).rev().find_map(|parts| Some((parts, Self::read(b, parts)?)))?;
        let home = viewer.addresses.first().map(|(_, tag, _)| *tag);
        for paid in ledger.paid.iter_mut().filter(|paid| parts < 4 && Some(paid.owner) == home) {
            paid.public = true;
        }
        Some(Ledger { viewer, ..ledger })
    }

    fn read(mut b: &[u8], parts: u8) -> Option<Ledger> {
        let held_too = parts >= 1;
        let b = &mut b;
        let (trees, frame) = chunked(b)?.as_chunks::<{ tree::ENCODED }>();
        let trees: Vec<Tree> = trees.iter().map(Tree::decode).collect();
        let end = End::decode(chunked(b)?)?;
        let (sent, rest) = chunked(b)?.as_chunks::<72>();
        // The anchor was a root of the newest pool then or of the one before: the newest ends no sooner.
        let sent = sent.iter().map(|b| {
            let (key, at) = (*b.first_chunk()?, u64::from_le_bytes(*b.last_chunk()?));
            Some(Sent { key, at, pool: Some(money::pool_at(at)), ends: None, aged: None, spends: vec![key] })
        });
        let mut sent = sent.collect::<Option<Vec<_>>>()?;
        let (paid, odd) = chunked(b)?.as_chunks::<PAID>();
        let paid = paid.iter().map(Paid::decode);
        let (mut paid, mut coinbases, mut maturing) = (paid.collect::<Option<Vec<_>>>()?, chunked(b)?, VecDeque::new());
        while !coinbases.is_empty() {
            maturing.push_back(Coinbase::decode(chunked(&mut coinbases)?)?);
        }
        let (t_addrs, part) = chunked(b)?.as_chunks::<{ keys::T_ADDR }>();
        let (public, torn) = chunked(b)?.as_chunks::<PUBLIC>();
        let public = public.iter().map(|b| {
            let b = &mut &b[..];
            let (tx, index, address) = (*take(b)?, u32::from_le_bytes(*take(b)?), u32::from_le_bytes(*take(b)?));
            Some(Public { tx, index, address, value: u64::from_le_bytes(*take(b)?), bond: None })
        });
        let (t_addrs, public) = (t_addrs.to_vec(), public.collect::<Option<_>>()?);
        let (bonds, cut) = chunked(b)?.as_chunks::<BOND>();
        let bonds = bonds.iter().map(|b| {
            let b = &mut &b[..];
            let (tx, index, name, owner) = (*take(b)?, u32::from_le_bytes(*take(b)?), *take(b)?, *take(b)?);
            let (until, value) = (u64::from_le_bytes(*take(b)?), u64::from_le_bytes(*take(b)?));
            Some(Bond {
                at: (tx, index),
                name,
                owner,
                until,
                value,
                channel: false,
                term: money::TERM,
                posted: money::BOND,
            })
        });
        let mut relays: Vec<Bond> = bonds.collect::<Option<_>>()?;
        let (relay_pool, checks) = chunked(b)?.split_first_chunk()?;
        let (relay_pool, mut checks) = (u64::from_le_bytes(*relay_pool), checks);
        let checks =
            if checks.is_empty() { coinbase::Checks::default() } else { coinbase::Checks::decode(&mut checks)? };
        let (bond_addrs, shred) = chunked(b)?.as_chunks::<{ keys::T_ADDR }>();
        let (held, frayed) = if held_too { chunked(b)? } else { &[] }.as_chunks::<HELD>();
        let held = held.iter().map(|b| {
            let b = &mut &b[..];
            let (tx, index, address) = (*take(b)?, u32::from_le_bytes(*take(b)?), u32::from_le_bytes(*take(b)?));
            let (value, until) = (u64::from_le_bytes(*take(b)?), u64::from_le_bytes(*take(b)?));
            Some(Public { tx, index, address, value, bond: Some((until, *take(b)?)) })
        });
        let held = held.collect::<Option<_>>()?;
        let channels = if held_too { chunked(b)? } else { &[] };
        if !marked(&mut relays, channels) && held_too {
            return None;
        }
        let (moves, worn) = moves(if parts >= 2 { chunked(b)? } else { &[] })?;
        let bond = if parts >= 3 { u64::from_le_bytes(*chunked(b)?.first_chunk()?) } else { money::BOND };
        let received = if parts >= 4 { received(&mut paid, chunked(b)?, chunked(b)?)? } else { vec![] };
        sent.extend(if parts >= 5 { Sent::decode(chunked(b)?)? } else { vec![] });
        let (busy, bent) = if parts >= 6 { chunked(b)? } else { &[] }.as_chunks::<4>();
        if busy.len() > SEEN || !bent.is_empty() {
            return None;
        }
        let (coins, left) = b.as_chunks::<COIN>();
        let notes: Vec<Coin> = coins.iter().map(|b| read_coin(&mut &b[..])).collect::<Option<_>>()?;
        for one in sent.iter_mut().filter(|_| parts < 5) {
            let note = notes.iter().find(|(coin, _)| coin.nullifier == one.key);
            one.pool = note.map_or(one.pool, |(coin, _)| Some(coin.pool));
        }
        let whole = rest.is_empty() && odd.is_empty() && part.is_empty() && torn.is_empty() && left.is_empty();
        let none = Viewer { addresses: vec![], nk: Zeroizing::new([0; 64]), saving: Zeroizing::new([0; 64]) };
        let whole = whole && frame.is_empty() && !trees.is_empty();
        (whole && cut.is_empty() && shred.is_empty() && frayed.is_empty() && !worn).then_some(Ledger {
            viewer: none,
            trees,
            maturing,
            end,
            notes,
            sent,
            paid,
            t_addrs,
            public,
            sought: vec![],
            shown: vec![],
            relays,
            relay_pool,
            bond,
            checks,
            bond_addrs: bond_addrs.to_vec(),
            held,
            moves,
            gone: vec![],
            received,
            busy: busy.iter().map(|held| u32::from_le_bytes(*held) as usize).collect(),
        })
    }

    /// Takes the chain's next block, with `now` and `work` as for `forks::Forks::add`. Returns whether its header
    /// follows the chain with the work it claims, the block is the header's, and the tree is then the one the
    /// header names; if not, this is not the chain from its first block and the view is of no use: it may be
    /// half changed, and is dropped (`Node::follow` errs, and the ledger is read again from the first block).
    pub fn add(&mut self, block: Block, now: u64, work: impl Fn(&[u8; 32], &[u8]) -> [u8; 32]) -> bool {
        // The header's cheap rules first, so a bad header costs no RandomX.
        let fits = self.end.clone().push(&block.header, now);
        fits && chain::worked(&block.header, &self.end.key(), &work) && self.trusted(block, now)
    }

    /// [`Ledger::add`] without the work: for a block the built-in checkpoint fixes, its header bare.
    fn trusted(&mut self, block: Block, now: u64) -> bool {
        let (header, mut end) = (&block.header, self.end.clone());
        if !end.push(header, now) || !block.rooted() {
            return false; // and the view is as it was
        }
        self.end = end;
        self.busy.push_back(block.txs.len());
        self.busy.drain(..self.busy.len().saturating_sub(SEEN));
        // What the block sets aside for the relays, and pays them at a period's end, as a node works it out.
        let Some(registered) = self.checked(&block) else { return false };
        let bonds = coinbase::bonds(header.height, &registered, &self.checks);
        // A proved wrong takes back its relay's pay still held, this wallet's too (`state` checks `taken`).
        let Some(taken) = block.wrongs.iter().try_fold(0u64, |sum, wrong| sum.checked_add(wrong.taken)) else {
            return false;
        };
        let wronged: Vec<[u8; 32]> = block.wrongs.iter().map(coinbase::wrong::Wrong::name).collect();
        self.held.retain(|coin| {
            coin.bond.is_none_or(|(release, name)| release <= header.height || !wronged.contains(&name))
        });
        // A block's numbers are the node's to give: a sum that overflows is a chain that is not one (audit #94).
        let Some(pool) =
            self.relay_pool.checked_add(money::relay_share(header.height)).and_then(|p| p.checked_add(taken))
        else {
            return false;
        };
        let (pay, relay_pool) = coinbase::relay_pay(header.height, pool, self.bond, &bonds, &self.checks);
        let in_force = self.bond;
        (self.relay_pool, self.bond) = (relay_pool, coinbase::next_bond(header.height, self.bond, &bonds));
        let newest = money::pool_at(header.height);
        if self.trees.len() <= newest as usize {
            self.trees.resize_with(newest as usize + 1, Tree::default);
        }
        let roots = if self.sent.is_empty() { vec![] } else { self.trees.iter().map(Tree::root).collect() };
        let due = self.maturing.len() as u64 == money::MATURITY;
        let matured = self.maturing.pop_front_if(|_| due);
        let mined = matured.as_ref().map_or_default(coinbase::public);
        let mined_at = matured.as_ref().map_or(header.height, |coinbase| coinbase.height);
        let at = matured.as_ref().map_or(newest, |coinbase| money::pool_at(coinbase.height));
        let matured = matured.map_or_default(|coinbase| coinbase.rewards);
        let matured: Vec<Output> = matured.into_iter().map(|reward| reward.output).collect();
        // In a node's order (`state`): the rewards to the pool they were mined in, then each transaction's notes to
        // its pool and its moves to the newest.
        let made = block.txs.iter().flat_map(|tx| {
            let moved = tx.moves.iter().map(move |made| (newest, &made.output, header.height));
            tx.outputs.iter().map(|output| (tx.pool, output, header.height)).chain(moved)
        });
        let mut pointed: Option<Saved> = None;
        for (pool, output, height) in matured.iter().map(|output| (at, output, mined_at)).chain(made) {
            let Some(tree) = self.trees.get_mut(pool as usize) else { return false };
            let Some(position) = tree.append(output.cm) else { return false };
            self.sought.retain(|sought| *sought != (position, output.cm));
            for (coin, path) in self.notes.iter_mut().filter(|(coin, _)| coin.pool == pool) {
                tree::follow(path, coin.position, tree, &output.cm);
            }
            let found = self.viewer.scan([(position, output)]);
            // A pointer counts if the chain holds what it opens, which a saving puts next to it. A note the
            // wallet saved with itself as the backup is found as its own.
            let backed = pointed.take().filter(|saved| saved.cm == output.cm && found.is_empty());
            let backed = backed.and_then(|Saved { note, owner, r, nullifier, .. }| {
                let address = self
                    .viewer
                    .addresses
                    .iter()
                    .position(|(_, tag, _)| Some(tag) == note.lock.as_ref().map(|lock| &lock.refund));
                Some(Owned { pool, position, height, address: address?.try_into().ok()?, owner, note, r, nullifier })
            });
            pointed = self.viewer.saved(&found).pop();
            let found = found.into_iter().filter(|coin| coin.note.value > 0).map(|coin| Owned { pool, height, ..coin });
            self.notes.extend(found.chain(backed).map(|coin| (coin, tree.path())));
        }
        let spent: HashSet<&Digest> = block.txs.iter().flat_map(|tx| &tx.nullifiers).collect();
        self.spent(&spent);
        self.notes.retain(|(coin, _)| !spent.contains(&coin.nullifier));
        self.waited(&block, &roots);
        self.mined(&block, &spent);
        let (spent, height) = (self.spending(&block), header.height);
        self.public.retain(|coin| !spent.contains(&(coin.tx, coin.index)));
        self.held.retain(|coin| !spent.contains(&(coin.tx, coin.index)));
        self.bonded(&block.txs, (header.height, in_force), &spent, &mined);
        let paid = transparent(&self.t_addrs, &block.txs);
        self.moves.extend(paid.iter().map(|coin| {
            let (tx, index, address, value) = (coin.tx, coin.index, coin.address, coin.value);
            Move { tx, index, address, value, height, spent: false }
        }));
        self.public.extend(paid);
        let locked = block.txs.iter().flat_map(|tx| &tx.t_inputs).filter_map(|input| input.locked.as_ref());
        self.shown.extend(locked.filter_map(|locked| locked.secret.ok()));
        // And every shielded `reveal`: a swap's claim shows its secret there, among random bytes.
        self.shown.extend(block.txs.iter().filter(|tx| tx.shielded()).map(|tx| tx.reveal));
        // The treasury's coin that vests at the block, if this is the treasury's wallet.
        let ours = |t_addr: &TAddr| (0u32..).zip(&self.t_addrs).find(|(_, own)| *own == t_addr).map(|(index, _)| index);
        let share = coinbase::vested(header.height).and_then(|(at, coin)| Some((at, coin.value, ours(&coin.t_addr)?)));
        self.public.extend(share.map(|((tx, index), value, address)| Public { tx, index, address, value, bond: None }));
        // A reward in the open that matures here, if this wallet mined it (`coinbase::public`).
        for ((tx, index), coin) in mined {
            let Some(address) = ours(&coin.t_addr) else { continue };
            self.public.push(Public { tx, index, address, value: coin.value, bond: None });
        }
        // The relays' pay to the wallet's relays, held a quarter (`coinbase::pay_at`). The owner is one of the
        // bonds' addresses, or for a hub's channel the wallet's own.
        let bonded = |t_addr: &TAddr| (BONDS).zip(&self.bond_addrs).find(|(_, own)| *own == t_addr).map(|(i, _)| i);
        let own = |t_addr: &TAddr| bonded(t_addr).or_else(|| ours(t_addr));
        let release = header.height.saturating_add(money::HOLD);
        for (((tx, index), coin), name) in pay {
            let owner = registered.iter().find(|(relay, _)| relay.1 == name).map(|(relay, _)| relay.3);
            let Some(address) = owner.and_then(|owner| own(&owner)) else { continue };
            self.held.push(Public { tx, index, address, value: coin.value, bond: Some((release, name)) });
        }
        self.maturing.push_back(block.coinbase);
        tree::over(&self.trees.iter().map(Tree::root).collect::<Vec<_>>()) == block.header.tree
    }

    /// The relays registered as `block` comes, as a node reckons them, once the checks have taken its reports and
    /// what each relay counts (`coinbase::Checks::hold`); `None` if a report does not count.
    fn checked(&mut self, block: &Block) -> Option<Vec<(coinbase::Registration, u64)>> {
        let (header, registered) = (&block.header, self.reckoned(block.header.height));
        let names: Vec<_> = registered.iter().map(|(relay, _)| relay.1).collect();
        self.checks.take(header.height, &header.id(), &names, &block.reports).then_some(())?;
        self.checks.hold(header.height, &registered);
        Some(registered)
    }

    /// Follows the relays' outputs through a block at `height` with `txs`, which spent the transparent outputs
    /// `spent`, as a node does (`state`): registrations, and coins that come to a bond's address, `mined` too. `now` is
    /// the block's height and the bond in force in it.
    fn bonded(&mut self, txs: &[Tx], now: (u64, u64), spent: &HashSet<(Digest, u32)>, mined: &[coinbase::Made]) {
        let (gone, kept): (Vec<Bond>, Vec<Bond>) = self.relays.iter().partition(|bond| spent.contains(&bond.at));
        self.relays = kept;
        let (mut rekeyed, mut made) = (Vec::new(), Vec::new());
        for tx in txs {
            let Some(relay) = &tx.relay else { continue };
            let index = u32::from(relay.bond);
            let value = tx.t_outputs.get(usize::from(relay.bond)).map_or(0, |out| out.value);
            let (name, owner, until) = (relay.name, relay.owner, relay.until);
            // A channel by where it is paid, as a node goes by address: one at the bond's own address is a bond.
            let home = coinbase::home(&name, until, &owner);
            let channel = tx.t_outputs.get(usize::from(relay.bond)).is_none_or(|out| out.t_addr != home);
            let spends = |bond: &&Bond| tx.t_inputs.iter().any(|input| (input.tx, input.index) == bond.at);
            // Split off a bond it spends, a channel keeps that bond's term and what it had to post, as a node
            // reckons it (`state`); a rekey keeps what it had to post, and its term starts again. Of several, the
            // strictest, as a node takes it (audit #171).
            let split = gone.iter().filter(spends).filter(|bond| (bond.name, bond.until) == (name, until));
            let rekey = gone.iter().filter(spends).filter(|bond| {
                !bond.channel && bond.name != name && coinbase::carries((bond.name, bond.until, bond.owner), relay)
            });
            let (split, rekey) = (split.max_by_key(|b| (b.posted, b.term)), rekey.max_by_key(|b| (b.posted, b.term)));
            let fresh = |posted| (until.saturating_sub(now.0), posted);
            let (term, posted) = match (rekey, split) {
                (Some(bond), _) => fresh(bond.posted),
                (None, Some(bond)) => (bond.term, bond.posted),
                (None, None) => fresh(now.1),
            };
            rekeyed.extend(rekey.map(|bond| (bond.name, bond.owner)));
            made.push((tx.id(), index));
            self.relays.push(Bond { at: (tx.id(), index), name, owner, until, value, channel, term, posted });
        }
        // A rekeyed name ends with its channels, as a node ends it, all but what this block registered (audit #172).
        let ended = |bond: &Bond| rekeyed.contains(&(bond.name, bond.owner));
        self.relays.retain(|bond| !ended(bond) || made.contains(&bond.at));
        // Coins that come to a bond's address are the bond's (`coinbase::home`), as a node counts them: a bond spent
        // here counts too, raised in place; relay pay does not. Of several at one address, the strictest (#171).
        let mut homes: HashMap<TAddr, Bond> = HashMap::new();
        for bond in gone.iter().filter(|bond| !ended(bond)).chain(&self.relays) {
            let held = homes.entry(coinbase::home(&bond.name, bond.until, &bond.owner)).or_insert(*bond);
            if (bond.posted, bond.term) > (held.posted, held.term) {
                *held = *bond;
            }
        }
        let made = txs.iter().flat_map(|tx| (0u32..).zip(&tx.t_outputs).map(move |(i, out)| ((tx.id(), i), out)));
        for (at, out) in mined.iter().map(|(at, coin)| (*at, coin)).chain(made) {
            if let Some(bond) = homes.get(&out.t_addr).filter(|_| !self.relays.iter().any(|bond| bond.at == at)) {
                self.relays.push(Bond { at, value: out.value, channel: false, ..*bond });
            }
        }
    }
}

impl Ledger {
    /// Follows what was sent through `block`, before which the pools' roots were `roots`: a transaction waits no
    /// more once it, or another that spends something of it, is mined, or once its anchor or its pool is too old. A node
    /// takes an anchor for `state::ANCHORS` blocks after the pool's root is another; `SETTLED` more stand for a
    /// chain that goes back a little.
    fn waited(&mut self, block: &Block, roots: &[Digest]) {
        if self.sent.is_empty() {
            return;
        }
        let coins = block.txs.iter().flat_map(|tx| &tx.t_inputs).map(|input| mark(input.tx, input.index));
        let spent: HashSet<Digest> = block.txs.iter().flat_map(|tx| &tx.nullifiers).copied().chain(coins).collect();
        let now: Vec<Digest> = self.trees.iter().map(Tree::root).collect();
        let height = block.header.height;
        let other = |pool: u32| now.get(pool as usize) != roots.get(pool as usize);
        for sent in self.sent.iter_mut().filter(|sent| sent.ends.is_none() && sent.at <= height) {
            let ends = height.saturating_add((state::ANCHORS + SETTLED) as u64);
            sent.ends = sent.pool.filter(|pool| other(*pool)).map(|_| ends);
        }
        let over = |sent: &Sent| {
            let aged = sent.aged.map(|aged| aged.saturating_add(SETTLED as u64));
            [sent.ends, aged].into_iter().flatten().any(|end| end <= height)
        };
        self.sent.retain(|sent| !over(sent) && !sent.spends.iter().any(|mark| spent.contains(mark)));
    }

    /// Marks mined the payments `block` holds: by their first nullifier among those it `spent`, or, paid in the
    /// open, by their transaction's ID, hashed only while one waits.
    fn mined(&mut self, block: &Block, spent: &HashSet<&Digest>) {
        let waits = self.paid.iter().any(|paid| paid.open && paid.mined.is_none());
        let ids: HashSet<Digest> = block.txs.iter().filter(|_| waits).map(Tx::id).collect();
        let found = |paid: &Paid| spent.contains(&paid.nullifier) || paid.open && ids.contains(&paid.nullifier);
        for paid in self.paid.iter_mut().filter(|paid| paid.mined.is_none() && found(paid)) {
            paid.mined = Some(block.header.height);
        }
    }

    /// Keeps in `received` what was paid to the wallet of the notes `spent` takes: its history once they are gone.
    fn spent(&mut self, spent: &HashSet<&Digest>) {
        let gone = self.notes.iter().filter(|(coin, _)| spent.contains(&coin.nullifier));
        let gone: Vec<Received> = gone
            .filter(|(coin, _)| self.own(coin) && !self.change(coin))
            .map(|(coin, _)| Received {
                position: coin.position,
                height: coin.height,
                value: coin.note.value,
                mined: mined(coin),
                memo: coin.note.memo,
            })
            .collect();
        self.received.extend(gone);
    }

    /// The transparent coins `block` spends, each kept as gone and the wallet's among them as a move.
    fn spending(&mut self, block: &Block) -> HashSet<(Digest, u32)> {
        let by: HashMap<(Digest, u32), Digest> = (block.txs.iter())
            .flat_map(|tx| {
                let id = tx.id();
                tx.t_inputs.iter().map(move |input| ((input.tx, input.index), id))
            })
            .collect();
        let height = block.header.height;
        for coin in self.public.iter().filter(|coin| coin.bond.is_none()) {
            let Some(tx) = by.get(&(coin.tx, coin.index)) else { continue };
            let (index, address, value) = (coin.index, coin.address, coin.value);
            self.moves.push(Move { tx: *tx, index, address, value, height, spent: true });
        }
        self.gone.retain(|(at, _)| at + peer::ENDS > height);
        self.gone.extend(by.keys().map(|coin| (height, *coin)));
        by.into_keys().collect()
    }
}

/// A note of the wallet's as [`Ledger::encode`] wrote it, with its path.
fn read_coin(b: &mut &[u8]) -> Option<Coin> {
    let pool = u32::from_le_bytes(*take(b)?);
    let (position, height) = (u64::from_le_bytes(*take(b)?), u64::from_le_bytes(*take(b)?));
    let address = u32::from_le_bytes(*take(b)?);
    let (owner, r, nullifier) = (*take(b)?, Zeroizing::new(*take(b)?), *take(b)?);
    let path = *take::<{ DEPTH * 64 }>(b)?.as_chunks().0.first_chunk()?;
    let (value, rho, memo) = (u64::from_le_bytes(*take(b)?), *take(b)?, *take(b)?);
    let lock = if b.iter().all(|byte| *byte == 0) { None } else { Some(note::lock_from(b)?) };
    Some((Owned { pool, position, height, address, owner, note: Note { value, rho, memo, lock }, r, nullifier }, path))
}

/// `bytes` as a list item: after their length.
fn chunk(bytes: &[u8]) -> Vec<u8> {
    [&(bytes.len() as u64).to_le_bytes()[..], bytes].concat()
}

/// Takes the next list item from the front of `b`.
fn chunked<'a>(b: &mut &'a [u8]) -> Option<&'a [u8]> {
    let len = usize::try_from(u64::from_le_bytes(*take(b)?)).ok()?;
    let (item, rest) = b.split_at_checked(len)?;
    *b = rest;
    Some(item)
}

/// The cipher for what the wallet keeps on its own disk: AES-256-GCM under a key from the seed.
fn cipher(key: &Digest) -> Aes256Gcm {
    Aes256Gcm::new_from_slice(&key[..32]).expect("32 bytes is an AES-256 key")
}

/// The key the wallet's own files are sealed under ([`store`]): what reading them takes in place of the seed, so a
/// wallet that only reads (`wallet serve` between payments) holds no key that spends.
#[must_use]
pub fn store_key(seed: &Seed) -> Zeroizing<Digest> {
    Zeroizing::new(hash(Tag::Key, &[b"store", seed]))
}

/// `bytes` sealed for the wallet's own disk, so that a file found there shows nothing without the 24 words.
/// `randomness` must be fresh each time: it is the nonce, and goes first.
///
/// # Panics
/// Never: AES-GCM refuses only plaintexts over 64 GB.
#[must_use]
pub fn store(key: &Digest, bytes: &[u8], randomness: [u8; 12]) -> Vec<u8> {
    let sealed = cipher(key).encrypt(&Nonce::<Aes256Gcm>::from(randomness), bytes);
    [&randomness[..], &sealed.expect("a wallet's view is far below the GCM limit")].concat()
}

/// What [`store`] sealed, or `None` if the bytes are not this wallet's or were changed.
#[must_use]
pub fn stored(key: &Digest, sealed: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let (nonce, sealed) = sealed.split_first_chunk::<12>()?;
    cipher(key).decrypt(&Nonce::<Aes256Gcm>::from(*nonce), sealed).ok().map(Zeroizing::new)
}

/// The most blocks asked for in one packet through relays.
const LIGHTS: usize = 64;
/// The most questions sent to a node before the first is answered: few enough that they fit the buffers of a link
/// whose other end is still sending its answers, about 8 kB. A larger number is first measured against the smallest
/// socket buffer a wallet or a node runs with. An error part way leaves questions unanswered on the link, which
/// every caller then drops.
const AHEAD: usize = 16;

/// The wallet's link to the one node it asks for the chain: the encrypted link of `crates/link`, speaking the
/// messages of `crates/peer` as a peer that has no chain to give. The node sees that every block is fetched and
/// when a transaction is sent, not which notes are the wallet's. With a `path`, the node is the path's first relay
/// and the questions go wrapped through it: the relay sees the wallet and not what it reads, and the path's last
/// sees what is read and not by whom (spec: "The wallet program and a node").
pub struct Node<S> {
    stream: S,
    seal: Seal,
    open: Open,
    /// The relays the questions go by, each its name and key for packets, this link's own node first; none to ask
    /// the node.
    pub path: Vec<route::Hop>,
    /// The secret each packet's randomness is drawn from, with the packets wrapped so far.
    lot: Zeroizing<Digest>,
    asked: u64,
    /// The protocol the node said it runs, 0 until it says.
    protocol: u32,
    /// The relays registered on the chain as the wallet followed it: when there are three or more with notices,
    /// a payment goes by three of them, drawn here, and not by the node's peers.
    pub relays: Vec<Bond>,
    /// The relays' notices the node gave as the wallet followed it, which a payment's path is drawn from: asked for
    /// again just before sending, they would tell the node a payment goes now (audit #143).
    pub notices: Vec<Notice>,
    /// The chain's time as the wallet followed it (`chain::End::earliest`), the launch rule's clock (`peer::launch`):
    /// the machine's clock can be set ahead, the chain's cannot without work.
    pub time: u64,
    /// The SOCKS5 proxy a link to the first relay goes by, if the wallet's links do.
    pub proxy: Option<String>,
    /// The names of the relays the last transaction sent went by, in order; none if it went by the node.
    pub by: Vec<[u8; 32]>,
    /// Whether a transaction goes to the node as it is, not by relays: only when the one sending asked for it
    /// (`wallet --direct`), or for a hub's own transactions, a relay's already (audit #86).
    pub direct: bool,
    /// True when the wallet locks while it follows the chain, or a payment asks to go first: following stops at
    /// the next block, so the keys it reads with go at once and not when a long read ends.
    pub halt: Option<fn() -> bool>,
    /// Set to each block's height as `follow` takes it, for a program that shows how far a long read has come.
    pub reached: Option<&'static std::sync::atomic::AtomicU64>,
    /// Told the height a ledger has once it took the last header the node gave, or 0 while the node's answer was
    /// full and more are to come: with `reached`, how far a reading is.
    pub end: Option<&'static std::sync::atomic::AtomicU64>,
    /// The checkpoint the chain is read to bare, `chain::CHECKPOINT` but in tests.
    pub checkpoint: Option<Checkpoint>,
    /// The last height `follow` takes, if not the node's last: for `wallet checkpoint`.
    pub until: Option<u64>,
    /// Handed the view to save every `PART` blocks of a reading, while the answer it is read from goes `SETTLED`
    /// blocks past it: a reading that does not end leaves what it took.
    pub part: Option<Keep>,
    /// The work a view must pass to be handed to `part`: that of the view the store holds, or of a chain another
    /// node gave, so a node on a chain with less work leaves the store as it is.
    pub floor: u128,
}

/// What a reading hands a view to, to be saved: [`Node::part`].
pub type Keep = Box<dyn Fn(&[u8]) + Send>;

/// A block's height, its ID, what the chain had shown of Monero by it and the hash of the state after it:
/// `chain::CHECKPOINT`.
pub type Checkpoint = (u64, Digest, [u8; chain::monero::Seen::LEN], Digest);

/// The state a wallet with no notes has after the checkpoint block, as `Ledger::state` gives it: on the public test
/// network the file the release carries, empty elsewhere until a release sets one.
const STATE: &[u8] =
    if cfg!(feature = "public-test-network") { include_bytes!("../../../release/public-test.state") } else { &[] };

/// The file beside a wallet's `store` that holds its birthday: the height below which it was paid nothing, which
/// only a new wallet's maker writes (spec: "Wallets"). A restore has none unless the person gives one.
#[must_use]
pub fn birthday_file(store: &Path) -> std::path::PathBuf {
    store.with_extension("birthday")
}

/// The birthday kept beside `store`, if there is one.
#[must_use]
pub fn birthday(store: &Path) -> Option<u64> {
    std::fs::read_to_string(birthday_file(store)).ok()?.trim().parse().ok()
}

/// The time now, in seconds since 1970: the clock a chain is followed by.
#[must_use]
pub fn clock() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |since| since.as_secs())
}

/// How far under a chain's last block a release's checkpoint lies: as deep as a node reorganizes by itself
/// (`forks::DEEPEST`), a day on the main network (provisional).
pub const UNDER: u64 = 288;

/// A release's checkpoint from the chain the nodes `link` reaches give (spec: "Wallets"): the view at the block
/// [`UNDER`] below the last as `viewer` sees it, and the state there, which every view of the chain shares. The
/// chain is read from the first block with every header's work, whatever checkpoint the program carries: a state
/// made over blocks taken bare would rest on the work of the last. Then it is read again to the checkpoint, and
/// from the state there alone on to the same last block, which must come to the same chain-wide state.
///
/// # Errors
///
/// A reading's, or that the chain is shorter than [`UNDER`] blocks or the state does not read on to the chain's.
pub fn checkpoint<S: Read + Write>(
    link: impl Fn() -> io::Result<Node<S>>,
    viewer: &Viewer,
    now: impl Fn() -> u64 + Copy,
    work: impl Fn(&[u8; 32], &[u8]) -> [u8; 32],
) -> io::Result<(Ledger, Zeroizing<Vec<u8>>)> {
    let read = |ledger: &mut Ledger, until| {
        let mut node = link()?;
        (node.checkpoint, node.until) = (None, until);
        node.follow(ledger, now, &work).map(|_| ())
    };
    let mut whole = Ledger::new(viewer.clone());
    read(&mut whole, None)?;
    let last = whole.end.height.saturating_sub(1);
    let height = last.checked_sub(UNDER).ok_or_else(|| Error::other("the chain is shorter than 288 blocks"))?;
    let mut there = Ledger::new(viewer.clone());
    read(&mut there, Some(height))?;
    let state = there.chained().encode();
    let mut on = Ledger::decode(viewer.clone(), &state).ok_or(ErrorKind::InvalidData)?;
    read(&mut on, Some(last))?;
    if on.chained().encode() != whole.chained().encode() {
        return Err(Error::other("the state does not read on to the chain's: nothing written"));
    }
    Ok((there, state))
}

/// The birthday a wallet made now has: the release's checkpoint height, as no wallet this program makes was paid
/// before the program was built; none without a checkpoint.
#[must_use]
pub fn born_now() -> Option<u64> {
    chain::CHECKPOINT.map(|(height, ..)| height)
}

/// Hands `packet` to the relay at `place` as a client, by the SOCKS5 proxy `proxy` if there is one, over a link of
/// its own, and waits for an answer to a question so the link is not closed under the packet. `randomness` must be
/// fresh and secret.
///
/// # Errors
/// If the relay cannot be reached or ends the link before it answers.
pub fn hand(place: std::net::SocketAddr, proxy: Option<&str>, packet: Vec<u8>, randomness: Digest) -> io::Result<()> {
    let stream = match proxy {
        Some(proxy) => link::proxied(proxy, &place.to_string())?,
        None => TcpStream::connect_timeout(&place, Duration::from_secs(30))?,
    };
    stream.set_read_timeout(Some(Duration::from_secs(60)))?;
    let mut first = Node::connect(stream, randomness)?;
    // A client, not a peer: a relay whose places for peers from this part of the network are full still takes
    // it, so a few nodes in one home or provider do not stop its payments (`node`'s `GROUP`).
    first.seal.send(&mut first.stream, &Message::Client.encode())?;
    first.seal.send(&mut first.stream, &Message::Packet(packet).encode())?;
    first.ask(&Message::GetBlock([0; 64]), |answer| matches!(answer, Message::Missing(_)).then_some(()))
}

impl<S: Read + Write> Node<S> {
    /// Opens the link over `stream`. `randomness` must be fresh and secret.
    ///
    /// # Errors
    /// If the stream fails.
    pub fn connect(mut stream: S, randomness: [u8; 64]) -> io::Result<Self> {
        let (seal, open) = link::connect(&mut stream, randomness)?;
        let lot = Zeroizing::new(hash(Tag::Route, &[&randomness, b"asks"]));
        Ok(Node {
            stream,
            seal,
            open,
            path: vec![],
            lot,
            asked: 0,
            protocol: 0,
            relays: vec![],
            notices: vec![],
            time: 0,
            proxy: None,
            by: vec![],
            direct: false,
            halt: None,
            reached: None,
            end: None,
            checkpoint: chain::CHECKPOINT,
            until: None,
            part: None,
            floor: 0,
        })
    }

    /// The link, once the node at the other end has shown it is the one named `name` (`keys::node_name` of its
    /// key) by the signature over the link's name every node sends first (audit #56): one in the middle of the
    /// link cannot make it, so it cannot pose as the node to hide payments or drop the wallet's.
    ///
    /// # Errors
    /// If the stream fails or the node is another.
    pub fn pinned(mut self, name: &[u8; 32]) -> io::Result<Self> {
        match Message::decode(&self.open.receive(&mut self.stream)?) {
            Some(Message::Am(key, signature, protocol))
                if keys::node_verify(&key, self.seal.name(), &signature) && keys::node_name(&key) == *name =>
            {
                self.speaks(protocol);
                Ok(self)
            }
            _ => Err(io::Error::new(ErrorKind::PermissionDenied, "the node is not the one named")),
        }
    }

    /// Brings `ledger` up to the node's chain, block by block from the last it took, each checked by
    /// [`Ledger::add`] with `work` and `now`, the clock, read for each answer of headers: the first may take longer
    /// to check than a block may be ahead of the clock, and the next holds blocks mined meanwhile. Returns the view
    /// to save, if it took enough blocks for one: the ledger as it was `SETTLED` blocks before the end of what the
    /// node gave last.
    ///
    /// # Errors
    /// `WouldBlock` if the node's chain does not hold the ledger's last block and is shorter than the ledger's:
    /// the node is behind it, and another is asked or this one later. Otherwise if the stream fails, the node talks
    /// nonsense or lacks a block, or its chain is not the one the ledger followed so far: then a new ledger must
    /// follow it from the first block.
    pub fn follow(
        &mut self,
        ledger: &mut Ledger,
        now: impl Fn() -> u64,
        work: impl Fn(&[u8; 32], &[u8]) -> [u8; 32],
    ) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
        if let Some(checkpoint) = self.checkpoint.filter(|(height, ..)| ledger.end.height <= *height) {
            self.bare(ledger, now(), checkpoint)?;
        }
        if ledger.end.height > 0 && self.behind_it(ledger)? {
            return Err(io::Error::new(ErrorKind::WouldBlock, "the node is behind this wallet's view of the chain"));
        }
        let mut settled = None;
        loop {
            let Some(Message::Headers(headers)) = self.fetch(&[Message::GetHeaders(vec![ledger.end.id])])?.pop() else {
                return Err(ErrorKind::InvalidData.into());
            };
            settled = self.bodies(ledger, &headers, now(), Some(&work))?.or(settled);
            if !peer::full(&headers) || self.until.is_some_and(|until| ledger.end.height > until) {
                return Ok(settled);
            }
        }
    }

    /// The ID of the node's block at `height`, `None` if its chain is shorter: what a wallet that reads again from
    /// the first block says of the node that set it off. Bare headers from the first block, so only for that.
    ///
    /// # Errors
    /// If the stream fails or the node talks nonsense.
    pub fn at_height(&mut self, height: u64) -> io::Result<Option<Digest>> {
        let mut ask = vec![];
        loop {
            let Some(Message::Headers(headers)) = self.fetch(&[Message::GetBare(ask)])?.pop() else {
                return Err(ErrorKind::InvalidData.into());
            };
            if let Some(found) = headers.iter().find(|header| header.height == height) {
                return Ok(Some(found.id()));
            }
            match headers.last() {
                Some(last) if peer::full(&headers) && last.height < height => ask = vec![last.id()],
                _ => return Ok(None),
            }
        }
    }

    /// Whether the node's chain lacks `ledger`'s last block and ends below it: a node still catching up, not a
    /// chain that left the ledger's. Asked bare, so a node that agrees costs only its new headers' bytes.
    fn behind_it(&mut self, ledger: &Ledger) -> io::Result<bool> {
        let mut ask = ledger.end.id;
        loop {
            let Some(Message::Headers(headers)) = self.fetch(&[Message::GetBare(vec![ask])])?.pop() else {
                return Err(ErrorKind::InvalidData.into());
            };
            // On the ledger's chain: it holds the last block, or the walk found it ends below.
            let Some(last) = headers.last() else { return Ok(ask != ledger.end.id) };
            if ask == ledger.end.id && headers[0].prev == ledger.end.id {
                return Ok(false);
            }
            if last.height + 1 >= ledger.end.height {
                return Ok(false);
            }
            if !peer::full(&headers) {
                return Ok(true);
            }
            ask = last.id();
        }
    }

    /// Takes the blocks up to the built-in checkpoint without their work: first every header to it, bare, which
    /// must chain to its ID before any body is asked for, then the bodies. A node whose chain does not reach it is
    /// one to leave; there is no reading without it.
    fn bare(&mut self, ledger: &mut Ledger, now: u64, (height, id, seen, _): Checkpoint) -> io::Result<()> {
        let want = usize::try_from(height + 1 - ledger.end.height).map_err(|_| ErrorKind::InvalidData)?;
        let (mut headers, mut prev) = (Vec::<chain::Header>::new(), ledger.end.id);
        while headers.len() < want {
            let Some(Message::Headers(more)) = self.fetch(&[Message::GetBare(vec![prev])])?.pop() else {
                return Err(ErrorKind::InvalidData.into());
            };
            if more.is_empty() {
                return Err(ErrorKind::InvalidData.into());
            }
            for header in more.into_iter().take(want - headers.len()) {
                if header.height != 0 && header.prev != prev {
                    return Err(ErrorKind::InvalidData.into());
                }
                prev = header.id();
                headers.push(header);
            }
        }
        if prev != id {
            return Err(io::Error::new(ErrorKind::InvalidData, "the node's chain is not the one this program knows"));
        }
        self.bodies(ledger, &headers, now, None::<&fn(&[u8; 32], &[u8]) -> [u8; 32]>)?;
        ledger.end = ledger.end.clone().seen(chain::monero::Seen::decode(&seen));
        Ok(())
    }

    /// Takes the bodies of `headers`, each matched to its header by ID, the header's `aux` kept: with `work`, each
    /// header's work is checked; without, the headers are bare under the checkpoint. What to save, if the block
    /// [`saved_at`] the last of `headers` is among them.
    fn bodies(
        &mut self,
        ledger: &mut Ledger,
        headers: &[chain::Header],
        now: u64,
        work: Option<&impl Fn(&[u8; 32], &[u8]) -> [u8; 32]>,
    ) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
        let (mut at, mut settled) = (0, None);
        let kept = headers.last().and_then(|last| saved_at(last.height));
        // Under the checkpoint the headers end at it, not at the node's last.
        if let (Some(end), Some(last), true) = (self.end, headers.last(), work.is_some()) {
            let known = if headers.len() < peer::BATCH { last.height + 1 } else { 0 };
            end.store(known, std::sync::atomic::Ordering::Relaxed);
        }
        while at < headers.len() {
            let asks: Vec<_> = headers[at..].iter().take(LIGHTS).map(|h| Message::GetBody(h.id())).collect();
            for answer in self.fetch(&asks)? {
                if self.halt.is_some_and(|halt| halt()) {
                    return Err(ErrorKind::Interrupted.into());
                }
                if self.until.is_some_and(|until| ledger.end.height > until) {
                    return Ok(settled);
                }
                if kept.is_some_and(|kept| headers[at].height == kept + 1) {
                    settled = Some(ledger.encode());
                } else if let Some(part) = self.part.as_ref().filter(|_| {
                    let under = headers[at].height.saturating_sub(1);
                    let above = ledger.end.total > self.floor;
                    above && under > 0 && under.is_multiple_of(PART) && kept.is_some_and(|kept| under < kept)
                }) {
                    part(&ledger.encode());
                }
                // The body comes without the header's `aux`, which the header brought and the ID leaves out.
                let Message::Light(mut block) = answer else { return Err(ErrorKind::InvalidData.into()) };
                if block.header.id() != headers[at].id() {
                    return Err(ErrorKind::InvalidData.into());
                }
                block.header.aux.clone_from(&headers[at].aux);
                let taken = match work {
                    Some(work) => ledger.add(*block, now, work),
                    None => ledger.trusted(*block, now),
                };
                if !taken {
                    return Err(ErrorKind::InvalidData.into());
                }
                if let Some(reached) = self.reached {
                    reached.store(ledger.end.height, std::sync::atomic::Ordering::Relaxed);
                }
                at += 1;
            }
        }
        Ok(settled)
    }

    /// How many blocks the node's chain has after `ledger`'s last, `None` if more than one answer holds or the
    /// node does not have that block.
    ///
    /// # Errors
    /// If the stream fails.
    pub fn behind(&mut self, ledger: &Ledger) -> io::Result<Option<usize>> {
        // Bare: only how many there are is wanted, not each Monero block.
        let Some(Message::Headers(headers)) = self.fetch(&[Message::GetBare(vec![ledger.end.id])])?.pop() else {
            return Ok(None);
        };
        let follows = headers.first().is_none_or(|first| first.prev == ledger.end.id);
        Ok((follows && !peer::full(&headers)).then_some(headers.len()))
    }

    /// The notices of the relays registered now, as the node, or the path's last, has them.
    ///
    /// # Errors
    /// If the stream fails or the answer is not one.
    pub fn notices(&mut self) -> io::Result<Vec<Notice>> {
        match self.fetch(&[Message::GetRelays])?.pop() {
            Some(Message::Relays(notices)) => Ok(notices),
            _ => Err(ErrorKind::InvalidData.into()),
        }
    }

    /// The answers to `asks`, questions about the chain, in order: from the node one by one, or through the path
    /// in one packet, whose last answers as many as fit and at least one.
    fn fetch(&mut self, asks: &[Message]) -> io::Result<Vec<Message>> {
        // Every loop of a following asks through here, so a lock stops it within one network wait.
        if self.halt.is_some_and(|halt| halt()) {
            return Err(ErrorKind::Interrupted.into());
        }
        if !self.path.is_empty() {
            return self.through(asks);
        }
        let answer = |answer| match answer {
            Message::Headers(_) | Message::Light(_) | Message::Missing(_) | Message::Relays(_) => Some(answer),
            _ => None,
        };
        // A few at a time are sent before the first is answered: a node answers in the order it is asked, and one
        // answer awaited before the next question cost a block a round trip, most of a first reading's time.
        let mut answers = Vec::with_capacity(asks.len());
        for asks in asks.chunks(AHEAD) {
            for ask in asks {
                self.seal.send(&mut self.stream, &ask.encode())?;
            }
            for _ in asks {
                let asked = std::time::Instant::now();
                answers.push(loop {
                    if let Some(answer) = self.heard()?.and_then(&answer) {
                        break answer;
                    }
                    timely(asked)?;
                });
            }
        }
        Ok(answers)
    }

    /// `asks` wrapped for the path, and the answers its last sends back, which only this end can open.
    fn through(&mut self, asks: &[Message]) -> io::Result<Vec<Message>> {
        self.asked += 1;
        let lot = hash(Tag::Route, &[&self.lot[..], &self.asked.to_le_bytes()]);
        let mut count = 0_u8;
        let fresh = || {
            count += 1;
            std::array::from_fn(|i| hash(Tag::Route, &[&lot, &[count]])[i])
        };
        let (packet, backs) =
            route::wrap(&self.path, &peer::joined(asks), route::Kind::Ask, fresh).ok_or(ErrorKind::InvalidData)?;
        let id = u64::from_le_bytes(std::array::from_fn(|i| lot[i]));
        self.seal.send(&mut self.stream, &Message::Ask(id, packet).encode())?;
        let (mut chunks, mut all, asked) = (vec![], None, std::time::Instant::now());
        loop {
            let (n, chunk) = match self.heard()? {
                Some(Message::Back(back, n, chunk)) if back == id => (n, chunk),
                _ => {
                    timely(asked)?;
                    continue;
                }
            };
            all = all.or_else(|| route::chunks(&backs, &chunk));
            // A chunk past the answer's length, or one number twice, no honest path sends: the path is at fault, and
            // is dropped rather than waited on (audit #45).
            if all.is_some_and(|all| usize::try_from(n).map_or(true, |n| n >= all))
                || chunks.iter().any(|(m, _)| *m == n)
            {
                return Err(ErrorKind::InvalidData.into());
            }
            chunks.push((n, chunk));
            if chunks.len() >= all.ok_or(ErrorKind::InvalidData)? {
                let answers = route::read(&backs, &chunks).and_then(|bytes| peer::parted(&bytes));
                return answers
                    .filter(|answers| !answers.is_empty() && answers.len() <= asks.len())
                    .ok_or(ErrorKind::InvalidData.into());
            }
        }
    }

    /// Stamps `tx` for relay, which takes about a second, and sends it to the node, wrapped for a path if the
    /// node names one: `randomness` must be fresh and secret. The node does not say whether
    /// it took it: the transaction shows in the chain once it is mined. So that the link is not closed under a
    /// transaction still on its way, this then asks for a block there is not and waits for the answer.
    ///
    /// # Errors
    /// If the stream fails, as it does when the node drops the sender of a transaction no honest wallet makes.
    pub fn send(&mut self, tx: Tx, randomness: [u8; 32]) -> io::Result<()> {
        let nonce = mempool::stamp(&tx);
        self.stamped(tx, nonce, randomness)
    }

    /// As [`Node::send`], with the stamp found already: finding it takes seconds, in which a link says nothing.
    ///
    /// # Errors
    /// As for [`Node::send`].
    pub fn stamped(&mut self, tx: Tx, nonce: u64, randomness: [u8; 32]) -> io::Result<()> {
        let id = tx.id();
        let stem = Message::Stem(Box::new(tx), nonce).encode();
        self.by.clear();
        // By three relays the chain registers, drawn by the wallet and joined by it: no node it talks to picks the
        // path, and a key no bond stands for is no relay. There is no quiet second way: a path the node named could
        // be its own, and a transaction sent to it as it is ties the payment to this wallet's address (audit #86).
        if self.direct {
            self.seal.send(&mut self.stream, &stem)?;
            // A node that does not take it says so before it answers the question after it.
            let answer = self.ask(&Message::GetBlock([0; 64]), |answer| match answer {
                Message::Missing(_) => Some(None),
                Message::Refused(refused, why) if refused == id => Some(Some(why)),
                _ => None,
            })?;
            // The node's words are printed: printable ASCII alone, so they write no line or escape of their own.
            let why = |why: String| why.chars().filter(|c| c.is_ascii_graphic() || *c == ' ').collect::<String>();
            let refused =
                |text| Error::other(format!("the node did not take the payment, which may still be sent: {text}"));
            return answer.map_or(Ok(()), |text| Err(refused(why(text))));
        }
        let path = self.drawn(&randomness)?;
        let keys: Vec<route::Hop> = path.iter().map(|notice| (keys::node_name(&notice.key), notice.route)).collect();
        let mut count = 100_u8;
        let fresh = || {
            count += 1;
            hash::hash(hash::Tag::Route, &[&randomness, &[count]])[..32].try_into().unwrap_or([0; 32])
        };
        let (packet, _) = route::wrap(&keys, &stem, route::Kind::Packet, fresh).ok_or(ErrorKind::InvalidData)?;
        let link = hash::hash(hash::Tag::Route, &[&randomness, b"link"]);
        hand(path[0].place, self.proxy.as_deref(), packet, link)
            .map_err(|e| Error::other(format!("{REFUSED} ({e})")))?;
        self.by = path.iter().map(|notice| keys::node_name(&notice.key)).collect();
        Ok(())
    }

    /// Three registered relays, drawn at random from the notices the node gave as the wallet followed it that the
    /// chain stands behind, the
    /// first a launch guard while the launch rule holds (`peer::launch`). An error if there are not three, or no
    /// launch guard among them while it holds.
    ///
    /// # Errors
    /// [`UNWRAPPED`] if no such three are known.
    pub fn drawn(&mut self, randomness: &[u8; 32]) -> io::Result<Vec<Notice>> {
        let path = launched(backed(self.notices.clone(), &self.relays), randomness, self.time);
        if path.len() == 3 { Ok(path) } else { Err(Error::other(UNWRAPPED)) }
    }

    /// Sends `message` and waits for the answer `wanted` picks; anything else the node says meanwhile is passed
    /// over.
    fn ask<T>(&mut self, message: &Message, wanted: impl Fn(Message) -> Option<T>) -> io::Result<T> {
        self.seal.send(&mut self.stream, &message.encode())?;
        let asked = std::time::Instant::now();
        loop {
            if let Some(wanted) = self.heard()?.and_then(&wanted) {
                return Ok(wanted);
            }
            timely(asked)?;
        }
    }

    /// The node's next message, or `None` for one this end answers itself: its question about this side's chain,
    /// answered with no headers, and the protocol it runs.
    fn heard(&mut self) -> io::Result<Option<Message>> {
        match Message::decode(&self.open.receive(&mut self.stream)?).ok_or(ErrorKind::InvalidData)? {
            Message::GetHeaders(_) => self.seal.send(&mut self.stream, &Message::Headers(vec![]).encode())?,
            Message::Am(_, _, protocol) => self.speaks(protocol),
            answer => return Ok(Some(answer)),
        }
        Ok(None)
    }

    /// Takes the protocol the node runs. One that reads padded messages gets them: what the wallet sends, a payment
    /// above all, shows only its size class.
    fn speaks(&mut self, protocol: u32) {
        self.protocol = protocol;
        if protocol >= peer::PADS {
            self.seal.pad();
            if protocol >= peer::STEPS {
                self.seal.steps();
            }
        }
    }
}

/// How long a question waits for its answer while the node says other things, each of which starts the stream's own
/// limit again.
const ANSWER: Duration = Duration::from_secs(60);

/// # Errors
/// `TimedOut` once a question asked at `asked` has waited `ANSWER`.
fn timely(asked: std::time::Instant) -> io::Result<()> {
    if asked.elapsed() < ANSWER { Ok(()) } else { Err(ErrorKind::TimedOut.into()) }
}

impl Node<TcpStream> {
    /// Asks the node for the relays' words on public payments and hands `then` all it says from there on, until
    /// `then` gives `None`; what it gives otherwise are payments the node is asked for. Ends at once with a node of a
    /// protocol before them.
    ///
    /// # Errors
    /// If the stream fails, or the node says nothing for `SILENT`.
    pub fn listen(&mut self, mut then: impl FnMut(Message) -> Option<Vec<Digest>>) -> io::Result<()> {
        if self.protocol < peer::LOCKS {
            return Ok(());
        }
        self.stream.set_read_timeout(Some(SILENT))?;
        self.seal.send(&mut self.stream, &Message::GetLocks.encode())?;
        let mut said = std::time::Instant::now();
        loop {
            let heard = self.heard()?;
            // A node drops a link that says nothing. Looked at whenever it speaks: at each block, or its own quiet.
            if said.elapsed() >= QUIET {
                self.seal.send(&mut self.stream, &Message::Quiet.encode())?;
                said = std::time::Instant::now();
            }
            let Some(message) = heard else { continue };
            let Some(asks) = then(message) else { return Ok(()) };
            for id in asks {
                self.seal.send(&mut self.stream, &Message::GetTx(id).encode())?;
            }
        }
    }
}

/// How long a node listened to may say nothing: four times as long as it lets pass between two messages.
const SILENT: Duration = Duration::from_mins(20);
/// How long this end says nothing to a node it listens to.
const QUIET: Duration = Duration::from_secs(60);

/// Why a transaction was not sent: fewer than three registered relays answered, and it would have reached the node
/// as it is, tied to the address that sent it. It starts `relays:`, for a program reading it.
pub const UNWRAPPED: &str = "relays: fewer than three registered relays answered, so the payment would reach the node \
    unwrapped and tied to this computer's address: it was not sent (--direct sends it to the node as it is)";

/// What a payment ends with when the first relay of its path did not answer as it should. The payment left this
/// machine and may go through: its notes are kept as sent (audit #163). It starts `relay:`, for a program reading it.
pub const REFUSED: &str = "relay: the first relay did not answer as it should, so the payment may have been sent; \
    its notes wait as sent, and it is sent again or let go once its wait is out";

/// The notices among `notices` that the chain stands behind, one for each relay: the bond is one of `relays`,
/// registered for the key's name, the key signed the notice, and it names a hub (a relay always runs one).
#[must_use]
pub fn backed(notices: Vec<Notice>, relays: &[Bond]) -> Vec<Notice> {
    let backed = |notice: &Notice| {
        let name = keys::node_name(&notice.key);
        notice.hub != 0
            && relays.iter().any(|bond| bond.at == notice.bond && bond.name == name)
            && keys::notice_verify(&notice.key, &notice.signed(), &notice.signature)
    };
    let mut good: Vec<Notice> = notices.into_iter().filter(backed).collect();
    good.sort_by_key(|notice| keys::node_name(&notice.key));
    good.dedup_by_key(|notice| keys::node_name(&notice.key));
    good
}

/// A path of three of `notices` drawn by `randomness`, no two near (`peer::apart`): while the launch rule holds at
/// `now`, its first a launch guard and none if no launch guard is among them, so the wallet never hands a packet to
/// another first relay.
#[must_use]
pub fn launched(mut notices: Vec<Notice>, randomness: &[u8; 32], now: u64) -> Vec<Notice> {
    if !peer::launch::on(now) {
        return draw(notices, 3, randomness);
    }
    let names: Vec<[u8; 32]> = notices.iter().map(|notice| keys::node_name(&notice.key)).collect();
    let lot = hash(Tag::Route, &[randomness, b"launch"]);
    let Some(first) = peer::launch::drawn(&names, u64::from_le_bytes(std::array::from_fn(|at| lot[at]))) else {
        return Vec::new();
    };
    let Some(at) = names.iter().position(|name| *name == first) else { return Vec::new() };
    let first = notices.swap_remove(at);
    notices.retain(|notice| peer::apart(notice, &first));
    let mut path = vec![first];
    path.extend(draw(notices, 2, randomness));
    path
}

/// `count` of `notices` drawn at random by `randomness`, no two near (`peer::apart`), or as many as there are.
#[must_use]
pub fn draw(mut notices: Vec<Notice>, count: u8, randomness: &[u8; 32]) -> Vec<Notice> {
    let mut path: Vec<Notice> = vec![];
    for draw in 0..count {
        let lot = hash(Tag::Route, &[randomness, b"draw", &[draw]]);
        notices.retain(|notice| path.iter().all(|on| peer::apart(notice, on)));
        if !notices.is_empty() {
            path.push(notices.swap_remove(usize::from(u16::from_le_bytes([lot[0], lot[1]])) % notices.len()));
        }
    }
    path
}

/// The note `value` moved to the newest pool by a transaction whose first nullifier is `nf`, back to `own`.
fn moved(value: u64, nf: &Digest, own: &Address, randomness: [u8; 32]) -> tx::Minted {
    let note = Note { value, rho: tx::moved_rho(nf, 0), memo: [0; MEMO], lock: None };
    let (output, inner, inner2) = note::seal(&note, own, randomness);
    tx::Minted { value, inner, inner2, output }
}

/// The proof's input for one of the wallet's notes and its path.
fn input((coin, path): &(&Owned, [Digest; DEPTH])) -> Input {
    Input {
        note: coin.note.clone(),
        owner: coin.owner,
        r: coin.r.clone(),
        position: coin.position,
        path: *path,
        index: coin.address,
    }
}

/// Whether `coin` is a mining reward that matured after its pool was the newest, so could not be re-noted there
/// then.
fn late(coin: &Owned) -> bool {
    let reward = (0u32..).take(coinbase::OUTPUTS).any(|i| coinbase::rho(coin.height, i) == coin.note.rho);
    reward && coinbase::matures_at(coin.height) >= (u64::from(coin.pool) + 1).saturating_mul(money::PERIOD)
}

/// The last part of a pool's period, an eighth of it, in blocks: the longest a reward waits to be re-noted, and what
/// has to be left of the period for a note made in the pool before to move within it.
const LAST: u64 = money::PERIOD / 8;

/// The most rewards one re-noting spends: the largest shape's inputs.
pub const RENOTED: usize = 16;

/// `change` as notes of common values, d x 10^k with d from 1 to 9, one for each digit that is not 0, the largest
/// first, in the room a shape of `outs` outputs has beside `wanted` (spec: "The pool schedule"): the
/// last holds what the room leaves, and a payment in a shape of 2 keeps its change whole. A note moved later then
/// shows a value any wallet's change has, not the odd sum of one wallet's coins. A payment to no one, a move or a
/// re-noted reward, splits its change in a shape of 2 too: whole, one reward less the fee is the block's payout.
fn denominated(change: u64, outs: usize, wanted: usize) -> Vec<u64> {
    let room = if outs > 2 || wanted == 0 { outs - wanted } else { 1 };
    let (mut parts, mut place, mut left) = (Vec::new(), 1u64, change);
    while left > 0 {
        parts.push(left % 10 * place);
        (left, place) = (left / 10, place.saturating_mul(10));
    }
    parts.retain(|part| *part > 0);
    parts.reverse();
    let keep = room.max(1) - 1;
    if parts.len() > keep + 1 {
        let rest = parts[keep..].iter().sum();
        parts.truncate(keep);
        parts.push(rest);
    }
    parts
}

/// A shielded transaction, its proof still to make, and the witness that proof needs. The payment's notes, each
/// with its path under `anchor`, and its transparent coins pay each address its value and memo, the transparent
/// outputs and the fee; what is left comes back to the wallet's address 0. Notes of value 0 fill inputs and outputs
/// up to the smallest standard shape. A saved note among the coins is spent with its [`secret`]. Each transparent
/// coin's address makes its keys and signs, which is slow.
///
/// The notes are of one pool, and `anchor` is a root of it; with none, the pool is the newest at `height`. A
/// payment's notes stay in its pool, change included: a move would show the change's value beside the payment. A
/// payment to no one from a pool before the newest is the move of its notes there (spec: "The pool schedule").
///
/// `None` if the coins hold too little or are of two pools, no shape is large enough, more than one coin is locked
/// (a transaction reveals one secret), or the statement does not hold: a path that does not lead to the anchor, or
/// a locked coin that is not a saved note of this wallet.
#[must_use]
pub fn spend(seed: &Seed, pay: Payment, anchor: Digest, height: u64, randomness: [u8; 32]) -> Option<(Tx, Witness)> {
    let Payment { coins, public, to, t_to, fee, swap, save } = pay;
    let locking = match swap {
        Some(Swap::Lock { hash, with, height }) if to.len() == 1 && save.is_none() => Some((hash, with, height)),
        Some(Swap::Lock { .. }) => return None,
        _ => None,
    };
    let paid = to.iter().map(|(_, value, _)| *value).chain(t_to.iter().map(|out| out.value));
    let paid = paid.chain(save.map(|(_, value)| value)).try_fold(fee, u64::checked_add)?;
    let t_in = total(public)?;
    let change = coins.iter().try_fold(t_in, |sum, (coin, _)| sum.checked_add(coin.note.value))?.checked_sub(paid)?;
    let (newest, pool) = (money::pool_at(height), coins.first().map_or(money::pool_at(height), |(coin, _)| coin.pool));
    coins.iter().all(|(coin, _)| coin.pool == pool).then_some(())?;
    let wanted = to.len() + 2 * usize::from(save.is_some()) + usize::from(locking.is_some());
    // A payment to no one in the newest pool, a re-noting or a shielding, takes room for every digit (`spread`).
    // So does one in the pool before of rewards that matured after it was the newest: their re-noting.
    let renoting = pool + 1 == newest && !coins.is_empty() && coins.iter().all(|(coin, _)| late(coin));
    let spread = wanted == 0 && t_to.is_empty() && (pool == newest || renoting);
    let (ins, outs) = shape(coins.len(), if spread { digits(change).saturating_sub(1) } else { wanted })?;
    let addresses = keys::addresses(seed, once(0).chain(coins.iter().map(|(coin, _)| coin.address)));
    let own = &addresses[0];
    let random = |what: &[u8], i: u32| hash(Tag::Rho, &[what, &randomness, &i.to_le_bytes()]);
    let nk = keys::nk(seed);
    // A note of value 0 is not in the tree, so its `rho` and `r` are whatever the spender likes: drawn under `nk` from
    // the first thing the payment spends and the note's place. Made again from the same, the payment shows the same
    // nullifiers; drawn anew, those that changed would be the notes of value 0, and the rest the count of real ones.
    let first = coins.first().map_or_else(|| public.first().map(Public::mark), |(coin, _)| Some(coin.nullifier))?;
    let filler = |what: &[u8], i: u32| hash(Tag::Rho, &[what, &*nk, &first, &i.to_le_bytes()]);
    let dummy = |i: u32| Input {
        note: Note { value: 0, rho: filler(b"dummy rho", i), memo: [0; note::MEMO], lock: None },
        owner: own.owner,
        r: Zeroizing::new(filler(b"dummy r", i)),
        position: 0,
        path: [[0; 64]; DEPTH],
        index: 0,
    };
    let inputs: Vec<Input> = coins.iter().map(input).chain((0..).map(dummy).skip(coins.len())).take(ins).collect();
    let nullifiers: Vec<Digest> = inputs.iter().map(|input| note::nullifier(&input.note, &nk, &input.r)).collect();
    // A locked coin paid to this wallet is its own saved note. One paid to another is spent as its backup, with
    // no secret.
    let locked = coins.iter().zip(&addresses[1..]);
    let mut locked = locked
        .filter(|((coin, _), address)| coin.note.lock.is_some() && coin.owner == address.owner)
        .map(|(coin, _)| coin);
    let reveal = match (locked.next(), locked.next()) {
        (None, _) => std::array::from_fn(|i| random(b"reveal", 0)[i]),
        (Some(_), None) if let Some(Swap::Claim(secret)) = swap => secret,
        (Some((coin, _)), None) => *secret(seed, &coin.note.rho),
        _ => return None,
    };
    let rho = |i| note::rho(&nullifiers[0], i);
    let moving = pool < newest && change > 0 && wanted == 0 && t_to.is_empty() && !renoting;
    let moves: Vec<_> = moving.then(|| moved(change, &nullifiers[0], own, randomness)).into_iter().collect();
    let change = if moves.is_empty() { change } else { 0 };
    // The pointer goes first and the saved note next to it: the backup wallet looks for it there.
    let saved = save.map(|(backup, value)| {
        let [saved, pointer] = saving(seed, 0, backup, value, &[rho(1), rho(0)], height, randomness);
        [(backup, pointer), (own, saved)]
    });
    let plain = |(address, value, memo)| (address, Note { value, rho: [0; 64], memo, lock: None });
    let pays = to.iter().map(|(address, value, memo)| (address, *value, *memo));
    // A swap's pointer back to this wallet goes first and its locked payment next to it, as a saving's do.
    let lock = |(hash, with, height)| Lock { hash, height, refund: own.owner, with };
    let pointer = locking.map(|locked| {
        // The very note locked, its memo too, so the pointer opens it (audit #91).
        let (address, value, memo) = &to[0];
        let note = Note { value: *value, rho: rho(1), memo: *memo, lock: Some(lock(locked)) };
        (own, pointer(&note, &note::opening(&note, address, randomness), &address.owner))
    });
    let (outputs, made) = saved
        .into_iter()
        .flatten()
        .chain(pointer)
        .chain(
            pays.chain(denominated(change, outs, wanted).into_iter().map(|value| (own, value, [0; MEMO])))
                .chain(repeat((own, 0, [0; MEMO])))
                .map(plain),
        )
        .zip(0..)
        .take(outs)
        .map(|((address, mut note), i)| {
            if let Some(locked) = locking.filter(|_| i == 1) {
                note.lock = Some(lock(locked));
            }
            note.rho = rho(i);
            let value = note.value;
            let (output, inner, inner2) = note::seal(&note, address, randomness);
            (output, spend::Output { value, inner, inner2 })
        })
        .unzip();
    let tx = Tx {
        version: tx::VERSION,
        anchor,
        not_before: height,
        reveal,
        pool,
        nullifiers,
        outputs,
        moves,
        t_inputs: vec![],
        t_outputs: t_to,
        fee,
        proof: vec![],
        relay: None,
    };
    let tx = funded(seed, public, tx, randomness);
    let keys = keys::spend(seed);
    let ((ml_dsa, slh_dsa), signature) = (keys::public(&keys), keys::sign(&keys, &tx.id(), randomness));
    let beside = [keys::enroll_cm(&keys), keys::moving(seed)[0]];
    let witness = Witness { ml_dsa, slh_dsa, beside, nk, signature, inputs, outputs: made };
    spend::holds(&tx, t_in, &witness).then_some((tx, witness))
}

/// `tx` with its proof, made from the `witness` [`spend`] gave with it, where `t_in` is the total of the
/// transparent coins it shields: seconds of work on every thread. A witness that does not make `tx` a spend gives no
/// proof, and the transaction is then taken by no node.
#[must_use]
pub fn prove(mut tx: Tx, t_in: u64, witness: &Witness) -> Tx {
    tx.proof = proof::prove(&tx, t_in, witness).unwrap_or_default();
    tx
}

/// The total of transparent `coins`, if it fits.
#[must_use]
pub fn total(coins: &[Public]) -> Option<u64> {
    coins.iter().try_fold(0u64, |sum, coin| sum.checked_add(coin.value))
}

/// `tx` with the transparent `coins` as inputs, each signed by its address's keys over the transaction's ID.
fn funded(seed: &Seed, coins: &[Public], mut tx: Tx, randomness: [u8; 32]) -> Tx {
    let addresses: BTreeSet<u32> = coins.iter().map(|coin| coin.address).collect();
    let keys: BTreeMap<u32, keys::Spend> = addresses.into_iter().map(|i| (i, keys::transparent(seed, i))).collect();
    let input = |coin: &Public| TInput {
        tx: coin.tx,
        index: coin.index,
        key: *keys[&coin.address].ml_dsa.verification_key.as_ref(),
        other: keys::t_other(&keys[&coin.address]),
        signature: [0; keys::T_SIGNATURE],
        shared: coin.bond.map(|(height, name)| tx::Shared {
            height,
            receiver: keys::relay_receiver(&name),
            second: None,
        }),
        locked: None,
        fallback: None,
        multi: None,
    };
    tx.t_inputs = coins.iter().map(input).collect();
    let id = tx.id();
    // Each key signs with its SLH-DSA key as well (protocol 14): seconds an address, its leave carried by the
    // first of its coins alone (`TInput::authorized_after`).
    let mut signed = BTreeSet::new();
    for (input, coin) in tx.t_inputs.iter_mut().zip(coins) {
        let keys = &keys[&coin.address];
        input.signature = keys::t_sign(keys, &id, randomness);
        if signed.insert(coin.address) {
            input.fallback = Some(tx::Fallback::sign(keys, &id, randomness));
        }
    }
    tx
}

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
fn saving(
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
    let saved = Note { value, rho: rhos[0], memo: [0; note::MEMO], lock: Some(lock.clone()) };
    let sealed = note::send(&saved, &own, randomness);
    let opened = note::receive(&sealed, &keys::view(seed, index), &own.owner, &own.owner2);
    let (_, r) = opened.expect("sealed to this address");
    let mut pointer = pointer(&saved, &r, &own.owner);
    pointer.rho = rhos[1];
    [saved, pointer]
}

/// A note of value 0 whose memo opens the locked note `locked`, of randomness `r` and owner tag `owner`, to the
/// wallet its lock refunds: how that wallet's view finds a note it cannot open (`Viewer::saved`).
fn pointer(locked: &Note, r: &Digest, owner: &Digest) -> Note {
    let (value, lock) = (locked.value.to_le_bytes(), note::lock_bytes(locked.lock.as_ref()));
    let opening = Zeroizing::new([POINTER, &value, &locked.rho, &r[..], owner, &lock].concat());
    let mut pointer = Note { value: 0, rho: [0; 64], memo: [0; note::MEMO], lock: None };
    pointer.memo[..opening.len()].copy_from_slice(&opening);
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
fn secrets(seed: &Seed) -> Zeroizing<Digest> {
    Zeroizing::new(hash(Tag::Key, &[b"backup", seed]))
}

fn opens(saving: &Digest, rho: &Digest) -> Zeroizing<[u8; 32]> {
    let digest = Zeroizing::new(hash(Tag::Key, &[b"backup", saving, rho]));
    Zeroizing::new(std::array::from_fn(|i| digest[i]))
}

/// Whether `note` is a saved note due to be saved again at `height`: its lock opens to the backup wallet within
/// `RENEW` blocks.
#[must_use]
pub fn stale(note: &Owned, height: u64) -> bool {
    note.note.lock.as_ref().is_some_and(|lock| height.saturating_add(RENEW) >= lock.height)
}

/// What shows someone else one payment the wallet received: the opening of the note's commitment (spec:
/// "Disclosure"). It shows the amount, the owner tag paid and, by `rho`, the transaction that paid it. It cannot
/// spend the note, opens no other note and, without `nk`, does not tell when this one is spent.
#[derive(Clone, PartialEq, Eq)]
pub struct Disclosure {
    /// The commitment's place in the tree: where the one shown it looks on the chain.
    pub position: u64,
    /// The amount paid.
    pub value: u64,
    /// The owner tag of the address paid.
    pub owner: Digest,
    /// The note's `rho`: [`note::rho`] of the paying transaction's first nullifier and the output's place in it.
    pub rho: Digest,
    r: Zeroizing<Digest>,
}

impl Disclosure {
    /// Discloses `note`, one of `seed`'s wallet. `None` for a locked note: its `r` gives away its nullifier,
    /// and it is half of a swap, not a payment received.
    #[must_use]
    pub fn of(seed: &Seed, note: &Owned) -> Option<Disclosure> {
        let (owner, rho) = (keys::address(seed, note.address).owner, note.note.rho);
        let disclosure = Disclosure { position: note.position, value: note.note.value, owner, rho, r: note.r.clone() };
        note.note.lock.is_none().then_some(disclosure)
    }

    /// The commitment this opens. The payment is shown when the chain holds it at `position`.
    #[must_use]
    pub fn cm(&self) -> Digest {
        note::commitment(self.value, &self.rho, &note::inner(&self.owner, &self.r, None))
    }

    /// As text: `d`, then position, value, owner tag, `rho`, `r` and a four-byte checksum in hex. Provisional.
    #[must_use]
    pub fn text(&self) -> Zeroizing<String> {
        let numbers = [self.position.to_le_bytes(), self.value.to_le_bytes()].concat();
        Zeroizing::new(coded('d', &Zeroizing::new([&numbers[..], &self.owner, &self.rho, &self.r[..]].concat())))
    }

    /// The disclosure in `text`, or `None` if it is not one or its checksum fails.
    #[must_use]
    pub fn parse(text: &str) -> Option<Disclosure> {
        let bytes = Zeroizing::new(decoded('d', 16 + 3 * 64, text)?);
        let b = &mut bytes.as_slice();
        Some(Disclosure {
            position: u64::from_le_bytes(*tx::take(b)?),
            value: u64::from_le_bytes(*tx::take(b)?),
            owner: *tx::take(b)?,
            rho: *tx::take(b)?,
            r: Zeroizing::new(*tx::take(b)?),
        })
    }
}

/// A period's payments received, for a tax return or an audit: the disclosure of every plain note among `notes`
/// whose place in the tree is in `positions`, one text a line. The period is given as the tree's sizes before its
/// first block and after its last.
#[must_use]
pub fn report<'a>(
    seed: &Seed,
    notes: impl IntoIterator<Item = &'a Owned>,
    positions: &Range<u64>,
) -> Zeroizing<String> {
    let mut report = Zeroizing::new(String::new());
    let period = notes.into_iter().filter(|note| positions.contains(&note.position));
    for shown in period.filter_map(|note| Disclosure::of(seed, note)) {
        report.push_str(&shown.text());
        report.push('\n');
    }
    report
}

/// A transparent output paid to the wallet: public coins, to be shielded before they are spent on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Public {
    /// The transaction that made it.
    pub tx: Digest,
    /// Which of that transaction's transparent outputs.
    pub index: u32,
    /// The transparent address it was paid to.
    pub address: u32,
    /// Amount in smallest units.
    pub value: u64,
    /// For a relay's bond: the height its term ends and the relay's name, which the input that takes it back
    /// shows (`tx::Shared`). Never kept in the store: a bond is found again on the chain.
    pub bond: Option<(u64, [u8; 32])>,
}

impl Public {
    /// What names the coin among those a sent payment spends (`Ledger::sent`): its transaction's ID with its place
    /// there over the last bytes. An ID is a hash, so no two coins and no nullifier share one.
    #[must_use]
    pub fn mark(&self) -> Digest {
        mark(self.tx, self.index)
    }
}

/// [`Public::mark`] of output `index` of the transaction `tx`.
fn mark(tx: Digest, index: u32) -> Digest {
    let mut mark = tx;
    mark[60..].copy_from_slice(&index.to_le_bytes());
    mark
}

/// The wallet's transparent outputs among those of `txs`. `t_addrs[i]` is transparent address `i`
/// (`keys::t_address`), which the wallet keeps because making one is slow. Whether an output is still unspent is
/// for the chain to say.
#[must_use]
pub fn transparent<'a>(t_addrs: &[TAddr], txs: impl IntoIterator<Item = &'a Tx>) -> Vec<Public> {
    let mut found = Vec::new();
    for tx in txs {
        for (index, out) in (0u32..).zip(&tx.t_outputs) {
            let address = (0u32..).zip(t_addrs).find(|(_, t_addr)| **t_addr == out.t_addr);
            found.extend(address.map(|(address, _)| Public {
                tx: tx.id(),
                index,
                address,
                value: out.value,
                bond: None,
            }));
        }
    }
    found
}

/// A signed transaction spending the wallet's transparent `coins` to `to`, in the open, or `None` unless the coins
/// are exactly the outputs plus the fee (change is an output like any other, to a new address). Makes each paying
/// address's keys, which is slow. The default is to shield received coins instead (spec: "Transparent pool").
#[must_use]
pub fn pay(seed: &Seed, coins: &[Public], to: Vec<TOutput>, fee: u64, height: u64, randomness: [u8; 32]) -> Option<Tx> {
    let out = to.iter().try_fold(fee, |sum, out| sum.checked_add(out.value))?;
    let tx = Tx {
        version: tx::VERSION,
        anchor: [0; 64],
        not_before: height,
        reveal: [0; 32],
        pool: 0,
        moves: vec![],
        nullifiers: vec![],
        outputs: vec![],
        t_inputs: vec![],
        t_outputs: to,
        fee,
        proof: vec![],
        relay: None,
    };
    (total(coins)? == out).then(|| funded(seed, coins, tx, randomness))
}

/// An address as text: the network's prefix (`nlz`, `nlzt1` on the public test network), `s`, then the ML-KEM key,
/// the two owner tags and an eight-byte checksum, jumbled (`hash::jumble`) and in hex (3,414 characters on a test
/// network: it is passed as a file or a QR code, not typed). Provisional.
#[must_use]
pub fn text(address: &Address) -> String {
    named('s', &[&address.kem.as_slice()[..], &address.owner, &address.owner2].concat())
}

/// The address in `text`, or `None` if it is not one, its checksum fails or its key is not an ML-KEM key. A unified
/// address gives its shielded receiver: this wallet always pays shielded where it can.
#[must_use]
pub fn parse(text: &str) -> Option<Address> {
    if let Some((_, address)) = u_parse(text) {
        return Some(address);
    }
    let bytes = unnamed('s', KEM + 128, text)?;
    let b = &mut &bytes[..];
    let kem = MlKem1024PublicKey::from(*tx::take::<KEM>(b)?);
    let address = Address { kem, owner: *tx::take(b)?, owner2: *tx::take(b)? };
    mlkem1024::validate_public_key(&address.kem).then_some(address)
}

pub use tx::address::{t_parse, t_text, u_parse, u_text};

/// A channel in the transparent pool as text, for its payer to hand its receiver: `c`, then the channel and a
/// checksum in hex. Nothing in it is secret.
#[must_use]
pub fn channel_text(channel: &Channel) -> String {
    coded('c', &channel.encode())
}

/// The channel in `text`, or `None` if it is not one or its checksum fails.
#[must_use]
pub fn channel_parse(text: &str) -> Option<Channel> {
    if let Some(bytes) = decoded('c', CHANNEL, text) {
        return Channel::decode(&bytes);
    }
    // A channel written before it named its home (2026-12-12): what comes back goes to the payer's own address.
    let old = decoded('c', CHANNEL - keys::T_ADDR, text)?;
    let mut channel = Channel::decode(&[&old[..], &[0; keys::T_ADDR]].concat())?;
    channel.home = channel.payer();
    Some(channel)
}

/// A payment in a channel as text: `p`, then the total paid so far, the payer's signature and a checksum in hex.
#[must_use]
pub fn payment_text(total: u64, signature: &[u8; keys::T_SIGNATURE]) -> String {
    coded('p', &[&total.to_le_bytes()[..], signature].concat())
}

/// The total and the signature in `text`, or `None` if it is not a payment or its checksum fails.
#[must_use]
pub fn payment_parse(text: &str) -> Option<(u64, [u8; keys::T_SIGNATURE])> {
    let bytes = decoded('p', 8 + keys::T_SIGNATURE, text)?;
    let b = &mut &bytes[..];
    Some((u64::from_le_bytes(*take(b)?), *take(b)?))
}

/// A payment with coins held beside it as text: `h`, then the total paid so far, each hold (the amount, the lock
/// and the height it ends at), the payer's signature and a checksum in hex.
#[must_use]
pub fn held_text(total: u64, held: &[Held], signature: &[u8; keys::T_SIGNATURE]) -> String {
    let each = |held: &Held| [&held.amount.to_le_bytes()[..], &held.lock, &held.height.to_le_bytes()].concat();
    let held: Vec<u8> = held.iter().flat_map(each).collect();
    coded('h', &[&total.to_le_bytes()[..], &held, signature].concat())
}

/// The total, what is held and the signature in `text`, or `None` if it is not such a payment or its checksum
/// fails. How many holds there are is told by its length.
#[must_use]
pub fn held_parse(text: &str) -> Option<(u64, Vec<Held>, [u8; keys::T_SIGNATURE])> {
    let fixed = 8 + keys::T_SIGNATURE;
    let count = (text.len() / 2).checked_sub(fixed + 4)? / 48;
    let bytes = decoded('h', fixed + 48 * count, text)?;
    let b = &mut &bytes[..];
    let total = u64::from_le_bytes(*take(b)?);
    let held = |b: &mut &[u8]| {
        let (amount, lock, height) = (*take(b)?, *take(b)?, *take(b)?);
        Some(Held { amount: u64::from_le_bytes(amount), lock, height: u64::from_le_bytes(height) })
    };
    let held = (0..count).map(|_| held(b)).collect::<Option<Vec<_>>>()?;
    Some((total, held, *take(b)?))
}

/// What one to be paid through a hub gives the payer, as text: `i`, then the lock, the channel the hub pays it
/// in (transaction and index), the amount and a checksum in hex.
#[must_use]
pub fn invoice_text(lock: &[u8; 32], (tx, index): &(Digest, u32), amount: u64) -> String {
    coded('i', &[&lock[..], tx, &index.to_le_bytes(), &amount.to_le_bytes()].concat())
}

/// The lock, the channel and the amount in `text`, or `None` if it is not an invoice or its checksum fails.
#[must_use]
pub fn invoice_parse(text: &str) -> Option<([u8; 32], (Digest, u32), u64)> {
    let bytes = decoded('i', 32 + 64 + 4 + 8, text)?;
    let b = &mut &bytes[..];
    Some((*take(b)?, (*take(b)?, u32::from_le_bytes(*take(b)?)), u64::from_le_bytes(*take(b)?)))
}

/// A hub payment's secret (`s`) or its lock (`k`) as text: 32 bytes and a checksum in hex.
#[must_use]
pub fn lock_text(kind: char, bytes: &[u8; 32]) -> String {
    coded(kind, bytes)
}

/// The secret (`s`) or lock (`k`) in `text`, or `None` if it is not one or its checksum fails.
#[must_use]
pub fn lock_parse(kind: char, text: &str) -> Option<[u8; 32]> {
    decoded(kind, 32, text)?.try_into().ok()
}

/// The start of an address's text on this network: `nlz`, then `t` and its number on a test network.
fn prefix() -> String {
    let test = tx::NETWORK.strip_prefix(b"null0z testnet ").map(String::from_utf8_lossy);
    format!("nlz{}", test.map_or(String::new(), |number| format!("t{number}")))
}

/// An address as people compare it: the network's prefix and `kind`, then `bytes` and an eight-byte checksum over
/// them, the network and the kind, all jumbled, in hex.
fn named(kind: char, bytes: &[u8]) -> String {
    let mut all = [bytes, &named_check(kind, bytes)].concat();
    hash::jumble(&mut all, false);
    let hex = all.iter().map(|byte| format!("{byte:02x}"));
    std::iter::once(format!("{}{kind}", prefix())).chain(hex).collect()
}

/// The `len` bytes [`named`] wrote, if the prefix and checksum hold. The older form, `kind` and the bytes with a
/// four-byte checksum, is still read on the test networks, so files written before keep working.
fn unnamed(kind: char, len: usize, text: &str) -> Option<Vec<u8>> {
    let Some(hex) = text.strip_prefix(&prefix()).and_then(|rest| rest.strip_prefix(kind)) else {
        return decoded(kind, len, text);
    };
    let mut all = unhex(hex, len + 8)?;
    hash::jumble(&mut all, true);
    let check = all.split_off(len);
    (check == named_check(kind, &all)).then_some(all)
}

fn named_check(kind: char, bytes: &[u8]) -> [u8; 8] {
    let digest = hash(Tag::Check, &[tx::NETWORK, kind.to_string().as_bytes(), bytes]);
    std::array::from_fn(|i| digest[i])
}

/// `count` bytes from `hex`, if it is that many in lower-case hex.
fn unhex(hex: &str, count: usize) -> Option<Vec<u8>> {
    let hex =
        Some(hex).filter(|hex| hex.len() == 2 * count && hex.bytes().all(|b| b"0123456789abcdef".contains(&b)))?;
    (0..count).map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()).collect()
}

/// `kind`, then `bytes` and their checksum in hex.
fn coded(kind: char, bytes: &[u8]) -> String {
    let check = checksum(bytes);
    let hex = bytes.iter().chain(&check).map(|byte| format!("{byte:02x}"));
    std::iter::once(kind.to_string()).chain(hex).collect()
}

/// The `len` bytes [`coded`] wrote after `kind`, if the checksum holds.
fn decoded(kind: char, len: usize, text: &str) -> Option<Vec<u8>> {
    let mut bytes = unhex(text.strip_prefix(kind)?, len + 4)?;
    let check = bytes.split_off(len);
    (check == checksum(&bytes)).then_some(bytes)
}

fn checksum(bytes: &[u8]) -> [u8; 4] {
    let digest = hash(Tag::Check, &[tx::NETWORK, bytes]);
    [digest[0], digest[1], digest[2], digest[3]]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_channel_written_before_it_named_its_home_sends_what_comes_back_to_the_payer() {
        let (key, other, receiver) = ([1; keys::T_KEY], [2; keys::T_ADDR], [3; keys::T_ADDR]);
        let channel =
            Channel { tx: [4; 64], index: 1, value: 900, key, other, receiver, height: 500, home: [5; keys::T_ADDR] };
        assert_eq!(channel_parse(&channel_text(&channel)).unwrap().home, [5; keys::T_ADDR]);
        let old = coded('c', &channel.encode()[..CHANNEL - keys::T_ADDR]);
        assert_eq!(channel_parse(&old).unwrap().home, channel.payer());
    }
    use note::send;

    const SEED: Seed = [5; 32];

    #[test]
    fn the_fee_is_the_floor_until_blocks_are_half_full_then_doubles_each_eighth() {
        let mut ledger = Ledger::new(Viewer::new(&[0; 32], 0));
        let at = |ledger: &mut Ledger, held: usize| {
            ledger.busy = std::iter::repeat_n(held, SEEN).collect();
            ledger.scale()
        };
        assert_eq!(ledger.scale(), 1, "no block read yet");
        assert_eq!(
            [0, FULL / 2, FULL * 5 / 8, FULL * 3 / 4, FULL, 3 * FULL].map(|held| at(&mut ledger, held)),
            [1, 1, 2, 4, 16, 16]
        );
        // A view read back, or copied to pay by, asks the fee the one it came from shows.
        let kept = Ledger::decode(Viewer::new(&[0; 32], 0), &ledger.encode()).unwrap();
        assert_eq!((kept.scale(), &kept.busy), (16, &ledger.busy));
        ledger.gone = vec![(3, ([1; 64], 0))];
        let copy = ledger.copied().unwrap();
        assert!(copy.scale() == 16 && copy.gone == ledger.gone && copy.encode() == ledger.encode());
        // One kept before it has no such chunk, the last of a view with no notes.
        let bytes = ledger.encode();
        let old = Ledger::decode(Viewer::new(&[0; 32], 0), &bytes[..bytes.len() - 8 - 4 * SEEN]).unwrap();
        assert!(old.busy.is_empty() && old.scale() == 1);
    }

    #[test]
    fn a_seed_locked_opens_only_under_its_passphrase() {
        let seed: Seed = [7; 32];
        let text = lock(&seed, "correct horse", [3; 28]);
        assert_eq!(unlock(&text, "correct horse").as_deref(), Some(&seed));
        // Invariant: another passphrase, changed text or cut text gives no seed, and the text does not hold it.
        assert!(unlock(&text, "correct horsf").is_none() && unlock(&text, "").is_none());
        let bent = text.replacen(&text[40..41], if &text[40..41] == "0" { "1" } else { "0" }, 1);
        assert!(bent == text || unlock(&bent, "correct horse").is_none());
        assert!(unlock(&text[..text.len() - 2], "correct horse").is_none());
        assert!(!text.contains(&"07".repeat(8)));
        // Fresh randomness gives another text for the same seed and passphrase.
        assert_ne!(lock(&seed, "correct horse", [4; 28]), text);
    }

    #[test]
    fn words_round_trip() {
        let words = words(&SEED);
        assert_eq!(words.split(' ').count(), 24);
        assert_eq!(*seed(&words).unwrap(), SEED);
        assert_eq!(*seed(&format!("  {}\n", words.replace(' ', "   "))).unwrap(), SEED, "spacing does not matter");
    }

    /// The BIP39 English vector for 32 bytes of 0x7f (trezor/python-mnemonic vectors.json).
    #[test]
    fn standard_vector() {
        let expected = "legal winner thank year wave sausage worth useful legal winner thank year wave sausage \
                        worth useful legal winner thank year wave sausage worth title";
        assert_eq!(*words(&[0x7f; 32]), expected);
    }

    #[test]
    fn a_wrong_word_is_caught() {
        let words = words(&SEED);
        let mut list: Vec<&str> = words.split(' ').collect();
        list.swap(0, 1);
        assert!(seed(&list.join(" ")).is_none() || list[0] == list[1], "two words swapped breaks the checksum");
        assert!(seed(&words.replacen(list[2], "zzzz", 1)).is_none(), "an unknown word");
        assert!(seed("legal winner").is_none(), "too few words");
    }

    #[test]
    fn scanning_finds_only_our_notes() {
        let ours = keys::addresses(&SEED, [0, 1]);
        let theirs = keys::address(&[6; 32], 0);
        let note = |value, rho: u8| Note { value, rho: [rho; 64], memo: [0; note::MEMO], lock: None };
        let outputs = [
            send(&note(5, 1), &ours[1], [1; 32]),
            send(&note(6, 2), &theirs, [1; 32]),
            send(&note(7, 3), &ours[0], [1; 32]),
        ];
        let found = Viewer::new(&SEED, 2).scan((10u64..).zip(&outputs));
        let summary: Vec<(u64, u32, u64)> = found.iter().map(|o| (o.position, o.address, o.note.value)).collect();
        assert_eq!(summary, [(10, 1, 5), (12, 0, 7)]);
        assert_eq!(found[0].nullifier, note::nullifier(&found[0].note, &keys::nk(&SEED), &found[0].r));
    }

    #[test]
    fn a_disclosure_opens_one_payment_and_no_other() {
        let to = keys::addresses(&SEED, [0, 1]);
        let note = |value, rho: u8, lock| Note { value, rho: [rho; 64], memo: [0; note::MEMO], lock };
        let lock = note::Lock { hash: [1; 32], height: 9, refund: [2; 64], with: note::LockHash::Sha256 };
        let outputs = [
            send(&note(5, 1, None), &to[1], [1; 32]),
            send(&note(5, 2, None), &to[1], [1; 32]),
            send(&note(7, 3, Some(lock)), &to[0], [1; 32]),
        ];
        let found = Viewer::new(&SEED, 2).scan((10u64..).zip(&outputs));
        let shown = Disclosure::of(&SEED, &found[0]).unwrap();
        assert_eq!((shown.position, shown.value, shown.owner, shown.rho), (10, 5, to[1].owner, [1; 64]));
        assert_eq!(shown.cm(), outputs[0].cm);
        assert_ne!(shown.cm(), outputs[1].cm, "the same amount to the same address is another payment");
        assert!(Disclosure::of(&SEED, &found[2]).is_none(), "a locked note is not disclosed");
        // A changed amount or address opens nothing.
        assert_ne!(Disclosure { value: 6, ..shown.clone() }.cm(), outputs[0].cm);
        assert_ne!(Disclosure { owner: to[0].owner, ..shown.clone() }.cm(), outputs[0].cm);
        let text = shown.text();
        assert_eq!(text.len(), 1 + 2 * (16 + 3 * 64 + 4));
        assert!(Disclosure::parse(&text) == Some(shown));
        assert!(Disclosure::parse(&text.replacen('0', "1", 1)).is_none(), "a wrong digit");
        assert!(Disclosure::parse(&text.replacen('d', "t", 1)).is_none(), "another kind of text");
    }

    #[test]
    fn a_report_discloses_the_plain_notes_of_its_period() {
        let to = keys::address(&SEED, 0);
        let note = |value: u8, lock| Note { value: value.into(), rho: [value; 64], memo: [0; note::MEMO], lock };
        let lock = Lock { hash: [1; 32], height: 9, refund: [2; 64], with: LockHash::Sha256 };
        let notes = [note(1, None), note(2, None), note(3, Some(lock)), note(4, None), note(5, None)];
        let outputs = notes.map(|note| send(&note, &to, [1; 32]));
        let found = Viewer::new(&SEED, 1).scan((10u64..).zip(&outputs));
        let report = report(&SEED, &found, &(11..14));
        let shown: Vec<Disclosure> = report.lines().map(|line| Disclosure::parse(line).unwrap()).collect();
        let summary: Vec<(u64, u64)> = shown.iter().map(|d| (d.position, d.value)).collect();
        assert_eq!(summary, [(11, 2), (13, 4)], "the period's notes, but for the locked one");
        assert_eq!(shown[1].cm(), outputs[3].cm);
    }

    #[test]
    fn a_node_named_must_show_it_is_that_node() {
        // Audit #56: the name given with a node's place is checked against the signature it sends first.
        let (right, wrong) = (keys::Identity::new([1; 32]), keys::Identity::new([2; 32]));
        let name = keys::node_name(right.key());
        for (identity, holds) in [(right, true), (wrong, false)] {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let at = listener.local_addr().unwrap();
            let node = std::thread::spawn(move || {
                let mut stream = listener.accept().unwrap().0;
                let (mut seal, _open) = link::accept(&mut stream, std::array::from_fn(|_| 3)).unwrap();
                let signature = identity.sign(seal.name(), [4; 32]);
                let am = Message::Am(Box::new(*identity.key()), Box::new(signature), peer::PROTOCOL);
                seal.send(&mut stream, &am.encode()).unwrap();
            });
            let wallet = Node::connect(TcpStream::connect(at).unwrap(), [5; 64]).unwrap();
            assert_eq!(wallet.pinned(&name).is_ok(), holds);
            node.join().unwrap();
        }
    }

    #[test]
    fn change_is_known_by_its_rho_and_left_out_of_a_report() {
        // Audit #22: an output of the wallet's own payment, whose `rho` points to it, is not a payment received.
        let (to, sent) = (keys::address(&SEED, 0), [7; 64]);
        let note = |rho| Note { value: 5, rho, memo: [0; note::MEMO], lock: None };
        let outputs = [note(note::rho(&sent, 1)), note([8; 64])].map(|note| send(&note, &to, [1; 32]));
        let found = Viewer::new(&SEED, 1).scan((0u64..).zip(&outputs));
        let mut ledger = Ledger::new(Viewer::new(&SEED, 1));
        let paid = Paid {
            nullifier: sent,
            owner: [0; 64],
            amount: 1,
            fee: 0,
            at: 0,
            mined: None,
            memo: [0; MEMO],
            public: false,
            open: false,
        };
        ledger.paid.push(paid);
        assert_eq!(found.iter().map(|coin| ledger.change(coin)).collect::<Vec<_>>(), [true, false]);
    }

    #[test]
    fn a_backup_wallet_finds_and_may_later_spend_what_was_saved() {
        const HEIR: Seed = [6; 32];
        let (own, backup) = (keys::address(&SEED, 1), keys::address(&HEIR, 0));
        let rhos = [[1; 64], [2; 64]];
        let outputs = save(&SEED, 1, &backup, 70, &rhos, 1_000, [1; 32]);
        // The saving wallet finds its note and spends it with its secret, at any time.
        let mine = Viewer::new(&SEED, 2).scan((20u64..).zip(&outputs));
        let lock = mine[0].note.lock.clone().unwrap();
        assert_eq!((mine.len(), mine[0].address, mine[0].note.value), (1, 1, 70));
        assert!(note::unlocks(&lock, &secret(&SEED, &rhos[0])) && !note::unlocks(&lock, &secret(&SEED, &rhos[1])));
        assert!(!stale(&mine[0], 1_000 + SAVE - RENEW - 1) && stale(&mine[0], 1_000 + SAVE - RENEW));
        // The backup wallet, from its words alone, finds the same note and may spend it from the lock's height.
        let heir = Viewer::new(&HEIR, 1);
        let found = heir.scan((20u64..).zip(&outputs));
        let saved = heir.saved(&found);
        assert_eq!((found.len(), saved.len(), saved[0].note.value, saved[0].owner), (1, 1, 70, own.owner));
        assert_eq!((saved[0].cm, saved[0].nullifier), (outputs[0].cm, mine[0].nullifier));
        assert_eq!(saved[0].note.lock, Some(lock.clone()));
        assert!(!note::refundable(&lock, 1_000 + SAVE - 1) && note::refundable(&lock, 1_000 + SAVE));
        // A pointer to a note that comes back to someone else is not this wallet's, nor is a memo that is not one.
        let other = save(&SEED, 1, &keys::address(&[7; 32], 0), 70, &rhos, 1_000, [1; 32]);
        let mut pointer = Note { value: 0, rho: [3; 64], memo: found[0].note.memo, lock: None };
        let stranger = heir.scan([(0, &other[1])]);
        assert!(stranger.is_empty() && heir.saved(&mine).is_empty());
        pointer.memo[0] ^= 1;
        assert!(heir.saved(&heir.scan([(0, &send(&pointer, &backup, [1; 32]))])).is_empty());
    }

    /// `outputs` in a new tree: its root, and the path of each.
    fn planted(outputs: &[Output]) -> (Digest, Vec<[Digest; DEPTH]>) {
        let (mut tree, mut paths) = (tree::Tree::default(), Vec::new());
        for output in outputs {
            tree.append(output.cm);
            for (position, path) in (0..).zip(&mut paths) {
                tree::follow(path, position, &tree, &output.cm);
            }
            paths.push(tree.path());
        }
        (tree.root(), paths)
    }

    #[test]
    fn change_is_made_of_common_values_in_the_room_the_shape_has() {
        assert_eq!(denominated(0, 4, 1), Vec::<u64>::new());
        assert_eq!(denominated(4_070_301, 2, 1), [4_070_301], "a payment in a shape of 2: the change whole");
        assert_eq!(denominated(4_070_301, 2, 0), [4_000_000, 70_301], "a payment to no one: split, never the sum");
        assert_eq!(denominated(4_070_301, 4, 1), [4_000_000, 70_000, 301]);
        assert_eq!(denominated(4_070_301, 16, 1), [4_000_000, 70_000, 300, 1]);
    }

    #[test]
    fn a_spend_pays_gives_change_and_fills_the_shape() {
        const THEM: Seed = [6; 32];
        let (ours, theirs) = (keys::addresses(&SEED, [0, 1]), keys::address(&THEM, 0));
        let note = |value, rho: u8| Note { value, rho: [rho; 64], memo: [0; note::MEMO], lock: None };
        let outputs = [
            send(&note(40, 1), &ours[1], [1; 32]),
            send(&note(9, 2), &theirs, [1; 32]),
            send(&note(60, 3), &ours[0], [1; 32]),
            send(&note(5, 4), &ours[0], [1; 32]),
        ];
        let (anchor, paths) = planted(&outputs);
        let found = Viewer::new(&SEED, 2).scan((0u64..).zip(&outputs));
        let coins: Vec<_> = found.iter().map(|coin| (coin, paths[usize::try_from(coin.position).unwrap()])).collect();
        let memo = std::array::from_fn(|i| b"rent"[i % 4]);
        let pay = |coins, value, fee, anchor| {
            let to = [(theirs.clone(), value, memo)];
            spend(
                &SEED,
                Payment { coins, public: &[], to: &to, t_to: vec![], fee, swap: None, save: None },
                anchor,
                8,
                [2; 32],
            )
        };
        let (tx, witness) = pay(&coins[..2], 70, 3, anchor).unwrap();
        assert_eq!((tx.nullifiers.len(), tx.outputs.len(), tx.fee, tx.not_before), (2, 2, 3, 8));
        assert_eq!(tx.nullifiers, [found[0].nullifier, found[1].nullifier]);
        assert!(spend::holds(&tx, 0, &witness));
        let values = |seed, outputs: &[Output]| -> Vec<u64> {
            Viewer::new(seed, 1).scan((0u64..).zip(outputs)).iter().map(|o| o.note.value).collect()
        };
        assert_eq!((values(&THEM, &tx.outputs), values(&SEED, &tx.outputs)), (vec![70], vec![27]));
        assert_eq!(Viewer::new(&THEM, 1).scan((0u64..).zip(&tx.outputs))[0].note.memo, memo);
        // With its proof it crosses the wire and a node's check passes, for these amounts only.
        let mut proven = Tx::decode(&prove(tx, 0, &witness).encode()).unwrap();
        assert!(proof::checks(&proven, 0) && !proof::checks(&proven, 1));
        proven.fee += 1;
        assert!(!proof::checks(&proven, 0), "another fee");
        // Three coins take the next shape, filled with a dummy input and outputs of value 0.
        let (tx, _) = pay(&coins, 100, 5, anchor).unwrap();
        assert_eq!((tx.nullifiers.len(), tx.outputs.len()), (4, 4));
        assert_eq!(values(&SEED, &tx.outputs), [0, 0, 0]);
        assert!(pay(&coins, 101, 5, anchor).is_none(), "too little");
        assert!(pay(&coins[..2], 70, 3, [9; 64]).is_none(), "another root");
        let far = [(coins[0].0, paths[1]), coins[1]];
        assert!(pay(&far, 70, 3, anchor).is_none(), "another note's path");
        // From the pool before, a payment keeps its change there; a payment to no one is the move of its notes.
        let later = |to: &[(keys::Address, u64, [u8; MEMO])]| {
            let pay = Payment { coins: &coins[..2], public: &[], to, t_to: vec![], fee: 3, swap: None, save: None };
            spend(&SEED, pay, anchor, money::PERIOD, [2; 32]).unwrap().0
        };
        let paying = later(&[(theirs.clone(), 70, memo)]);
        assert!(paying.pool == 0 && paying.moves.is_empty() && values(&SEED, &paying.outputs) == [27]);
        let moving = later(&[]);
        assert_eq!((moving.pool, moving.moves.len(), moving.moves[0].value), (0, 1, 97));
    }

    #[test]
    fn the_fewest_largest_notes_are_chosen_with_the_fee_of_their_shape() {
        let step = tx::STEP;
        let address = keys::address(&SEED, 0);
        let note = |value, rho: u8| Note { value, rho: [rho; 64], memo: [0; MEMO], lock: None };
        let values = [step, 5 * step, 0, 3 * step, 2 * step];
        let mut outputs: Vec<Output> =
            (1..).zip(values).map(|(i, value)| send(&note(value, i), &address, [1; 32])).collect();
        outputs.extend(save(&SEED, 0, &keys::address(&[6; 32], 0), 90 * step, &[[8; 64], [9; 64]], 1, [1; 32]));
        let found = Viewer::new(&SEED, 1).scan((0u64..).zip(&outputs));
        let found: Vec<Coin> = found.into_iter().map(|coin| (coin, [[0; 64]; DEPTH])).collect();
        let chosen = |pays, amount| {
            let (coins, fee) = choose(&found, pays, amount, 1)?;
            Some((coins.iter().map(|(coin, _)| coin.note.value / step).collect::<Vec<_>>(), fee / step))
        };
        assert_eq!(chosen(1, 4 * step), Some((vec![5], 1)));
        assert_eq!(chosen(1, 4 * step + 1), Some((vec![5, 3], 1)), "the fee is held too");
        assert_eq!(chosen(1, 8 * step), Some((vec![5, 3, 2], 2)), "three notes take the next shape");
        assert_eq!(chosen(2, 4 * step), Some((vec![5, 3], 2)), "two payments and the change take it too");
        assert_eq!(chosen(1, 9 * step), Some((vec![5, 3, 2, 1], 2)));
        assert_eq!(chosen(1, 9 * step + 1), None, "the saved note and the empty one are left alone");
        assert_eq!((fee(16, 15), fee(17, 1), fee(1, 16)), (Some(8 * step), None, None));
        // With the largest in the next pool, a transaction takes one pool's notes, the newest pool's first.
        let mut found = found;
        found[1].0.pool = 1;
        let chosen = |pays, amount| {
            let (coins, fee) = choose(&found, pays, amount, 1)?;
            Some((coins.iter().map(|(coin, _)| coin.note.value / step).collect::<Vec<_>>(), fee / step))
        };
        assert_eq!(chosen(1, 4 * step), Some((vec![5], 1)), "the newest pool first");
        assert_eq!(chosen(1, 6 * step), None, "never two pools in one");
    }

    /// The next block on `state`, its reward to `miner`, also applied to `state`.
    #[test]
    #[cfg(feature = "public-test-network")]
    fn the_release_carries_the_state_its_checkpoint_names() {
        let (height, id, ..) = chain::CHECKPOINT.unwrap();
        let ledger = Ledger::from_state(Viewer::new(&SEED, 1), Some(height), chain::CHECKPOINT, STATE).unwrap();
        assert_eq!((ledger.end.height, ledger.end.id), (height + 1, id));
    }

    #[test]
    fn a_wallet_born_after_the_checkpoint_starts_from_the_state_any_view_makes() {
        let (mut state, miner) = (state::State::default(), keys::address(&SEED, 0));
        let mut views = [[1; 32], [2; 32], SEED].map(|seed| Ledger::new(Viewer::new(&seed, 2)));
        for _ in 0..4 {
            let made = block(&mut state, &miner, vec![]);
            assert!(views.iter_mut().all(|view| view.add(Block::decode(&made.encode()).unwrap(), NOW, WORK)));
        }
        let [one, two, mut whole] = views;
        let made = one.chained().encode();
        assert!(made == two.chained().encode(), "the same bytes from any view that owns nothing");
        assert!(made == whole.chained().encode(), "and from one that mined every block");
        let (height, id, named) = (3, one.end.id, hash(Tag::State, &[&made]));
        let born = |birthday, checkpoint, bytes: &[u8]| {
            Ledger::from_state(Viewer::new(&SEED, 2), birthday, Some(checkpoint), bytes)
        };
        let mut started = born(Some(3), (height, id, [0; 80], named), &made).unwrap();
        assert!(born(Some(2), (height, id, [0; 80], named), &made).is_none(), "born before it");
        assert!(born(None, (height, id, [0; 80], named), &made).is_none(), "no birthday");
        assert!(born(Some(3), (height, id, [0; 80], named), &made[1..]).is_none(), "not the state named");
        assert!(born(Some(3), (height, [1; 64], [0; 80], named), &made).is_none(), "not the checkpoint's block");
        assert!(Ledger::born(Viewer::new(&SEED, 2), Some(3)).end.height == 0, "no checkpoint built in: block 0");
        // It reads on as the view that read from the first block.
        let next = block(&mut state, &miner, vec![]);
        assert!(started.add(Block::decode(&next.encode()).unwrap(), NOW, WORK) && whole.add(next, NOW, WORK));
        assert!(started.chained().encode() == whole.chained().encode());
    }

    fn block(state: &mut state::State, miner: &Address, txs: Vec<Tx>) -> Block {
        let height = state.height();
        if height == 0 {
            let block = state::genesis(); // every chain's first
            state.apply(&block, &[0; 32], block.header.time, |_| true).unwrap();
            return block;
        }
        let fees: u64 = txs.iter().map(|tx| tx.fee).sum();
        let header = chain::Header {
            aux: vec![],
            version: state::VERSION,
            height,
            prev: state.tip(),
            time: chain::GENESIS_TIME + height * chain::TARGET,
            difficulty: state.difficulty(chain::GENESIS_TIME + height * chain::TARGET),
            tree: state.tree_after(&txs).unwrap(),
            txs: [0; 64],
            nonce: 0,
        };
        let coinbase = coinbase::pay(height, &[(miner.clone(), money::reward(height) + fees)], [1; 32]);
        let mut block = Block { header, coinbase, reports: vec![], wrongs: vec![], txs, merge: vec![] };
        block.header.txs = block.txs_root();
        state.apply(&block, &[0; 32], block.header.time, |_| true).unwrap();
        Block::decode(&block.encode()).unwrap()
    }

    /// A clock no header is ahead of, and work that meets any difficulty.
    const NOW: u64 = u64::MAX;
    const WORK: fn(&[u8; 32], &[u8]) -> [u8; 32] = |_, _| [0; 32];

    #[test]
    fn a_ledger_follows_rewards_as_they_mature_and_a_payment_from_one_wallet_to_another() {
        const THEM: Seed = [6; 32];
        let (mut state, miner, theirs) = (state::State::default(), keys::address(&SEED, 1), keys::address(&THEM, 0));
        let (mut ours, mut them) = (Ledger::new(Viewer::new(&SEED, 2)), Ledger::new(Viewer::new(&THEM, 1)));
        for _ in 0..=money::MATURITY + 1 {
            let next = block(&mut state, &miner, vec![]);
            assert!(them.add(Block::decode(&next.encode()).unwrap(), NOW, WORK) && ours.add(next, NOW, WORK));
        }
        let held = |ledger: &Ledger| ledger.notes.iter().map(|(coin, _)| coin.note.value).sum::<u64>();
        assert_eq!((ours.notes.len(), held(&ours)), (1, money::reward(1)), "the first block pays nothing");
        assert_eq!((ours.end.height, ours.anchor()), (state.height(), state.tree().root()));

        let (coins, fee) = choose(&ours.notes, 1, 7, 1).unwrap();
        let pay = Payment {
            coins: &coins,
            public: &[],
            to: &[(theirs, 7, [0; MEMO])],
            t_to: vec![],
            fee,
            swap: None,
            save: None,
        };
        let (mut tx, _) = spend(&SEED, pay, ours.anchor(), ours.end.height, [2; 32]).unwrap();
        tx.proof = vec![1];
        // The list of payments sent: a payment in it is marked once a block spends its note.
        let (nullifier, owner, at) = (tx.nullifiers[0], keys::address(&THEM, 0).owner, ours.end.height);
        let paid =
            Paid { nullifier, owner, amount: 7, fee, at, mined: None, memo: [4; MEMO], public: false, open: false };
        let open = Paid { nullifier: [6; 64], open: true, ..paid.clone() };
        ours.paid = vec![paid.clone(), Paid { nullifier: [5; 64], public: true, ..paid.clone() }, open.clone()];
        let ours_tx = tx.encode();
        let paying = block(&mut state, &miner, vec![tx]);
        assert!(them.add(Block::decode(&paying.encode()).unwrap(), NOW, WORK) && ours.add(paying, NOW, WORK));
        assert_eq!(held(&ours), money::reward(1) + money::reward(2) - 7 - fee, "another reward, less what was paid");
        assert_eq!((ours.paid[0].mined, ours.paid[1].mined), (Some(at), None));
        // The reward it spent stays in the history; the change is no payment received.
        let got = ours.received.iter().map(|got| (got.height, got.value, got.mined)).collect::<Vec<_>>();
        assert_eq!(got, [(1, money::reward(1), true)]);
        let mut late = Ledger::new(Viewer::new(&THEM, 1));
        let third = block(&mut state, &miner, vec![]);
        assert!(!late.add(Block::decode(&third.encode()).unwrap(), NOW, WORK), "a block that is not the first");
        assert!(ours.add(third, NOW, WORK));

        // The view is kept sealed, and read back it goes on where it stopped.
        let (key, theirs) = (store_key(&SEED), store_key(&THEM));
        let sealed = store(&key, &ours.encode(), [3; 12]);
        assert!(stored(&theirs, &sealed).is_none() && stored(&key, &sealed[1..]).is_none());
        let mut kept = Ledger::decode(Viewer::new(&SEED, 2), &stored(&key, &sealed).unwrap()).unwrap();
        assert!(kept.encode() == ours.encode() && Ledger::decode(Viewer::new(&SEED, 2), &sealed).is_none());
        assert_eq!(kept.paid, ours.paid);
        let again = Ledger::decode(Viewer::new(&SEED, 2), &ours.encode()).unwrap().again(None);
        assert_eq!(
            (again.end.height, again.notes.len(), &again.paid[..]),
            (0, 0, &[paid.clone(), ours.paid[1].clone(), open][..])
        );
        let after = block(&mut state, &miner, vec![]);
        assert!(kept.add(Block::decode(&after.encode()).unwrap(), NOW, WORK) && ours.add(after, NOW, WORK));
        assert!(kept.encode() == ours.encode() && held(&kept) == held(&ours));
        // A note in a transaction sent is not chosen again for as long as a node would take its anchor, and a coin sent
        // in the open never is until it is spent.
        let spent = kept.notes.iter().max_by_key(|(coin, _)| coin.note.value).unwrap().0.nullifier;
        let largest = |ledger: &Ledger| choose(ledger.free(), 1, 7, 1).unwrap().0[0].0.nullifier;
        kept.sent = vec![sending(1, &kept, Some(0), spent), sending(2, &kept, None, [8; 64])];
        assert_ne!(largest(&kept), spent);
        for _ in 0..=PENDING {
            assert!(kept.add(block(&mut state, &miner, vec![]), NOW, WORK));
        }
        assert_eq!((kept.sent.len(), kept.unsent(&spent)), (2, false), "it can still be mined");
        let mut next = block(&mut state, &miner, vec![]);
        let whole = Block::decode(&next.encode()).unwrap();
        next.txs = vec![Tx::decode(&ours_tx).unwrap()];
        assert!(!kept.add(next, NOW, WORK), "a block that is not its header's");
        assert!(kept.add(whole, NOW, WORK), "a block refused leaves the view as it was");
        assert_eq!((them.notes.len(), held(&them)), (1, 7));
        // Re-noted are rewards alone, in the newest pool, each once its drawn wait is past (audit #147).
        assert!(them.renotable().is_empty(), "a payment received is no reward");
        let reward =
            |coin: &Owned| (0u32..).take(coinbase::OUTPUTS).any(|i| coinbase::rho(coin.height, i) == coin.note.rho);
        assert!(kept.renotable().iter().all(|(coin, _)| reward(coin) && coin.pool == kept.newest()));
        assert!(kept.notes.iter().any(|(coin, _)| reward(coin)), "the wallet holds rewards to re-note in time");
        // One reward re-noted alone leaves no rest that, with the fee and a digit, gives the payout back: every
        // note it makes is d x 10^k.
        let one = kept.notes.iter().find(|(coin, _)| reward(coin)).map(|(coin, path)| (coin, *path)).unwrap();
        let fee = spread(1, one.0.note.value, 1).unwrap();
        let renote = Payment { coins: &[one], public: &[], to: &[], t_to: vec![], fee, swap: None, save: None };
        let (tx, _) = spend(&SEED, renote, kept.anchor(), kept.end.height, [4; 32]).unwrap();
        let made = Viewer::new(&SEED, 2).scan((0u64..).zip(&tx.outputs));
        assert_eq!(made.iter().map(|coin| coin.note.value).sum::<u64>(), one.0.note.value - fee);
        assert!(
            made.iter().all(|coin| common(coin.note.value)),
            "{:?}",
            made.iter().map(|c| c.note.value).collect::<Vec<_>>()
        );
    }

    #[test]
    fn a_payment_sent_waits_for_as_long_as_a_block_can_take_it() {
        let (mut state, miner, theirs) = (state::State::default(), keys::address(&SEED, 0), keys::address(&[6; 32], 0));
        let mut ledger = Ledger::new(Viewer::new(&SEED, 1));
        let grow = |ledger: &mut Ledger, state: &mut state::State, to: u64| {
            while ledger.end.height < to {
                assert!(ledger.add(block(state, &miner, vec![]), NOW, WORK));
            }
        };
        let held = |ledger: &Ledger| ledger.sent.iter().map(|sent| sent.key[0]).collect::<Vec<_>>();
        grow(&mut ledger, &mut state, money::MATURITY + 5);
        // A payment from the newest pool and its notes, one in the open, and one from a pool nothing is paid into.
        let (to, at) = ([(theirs, 7, [0; MEMO])], ledger.end.height);
        let (coins, fee) = choose(ledger.free(), 1, 7, 1).unwrap();
        let pay = Payment { coins: &coins, public: &[], to: &to, t_to: vec![], fee, swap: None, save: None };
        let (tx, _) = spend(&SEED, pay, ledger.anchor(), at, [2; 32]).unwrap();
        let sent = Sent::of(&tx, at);
        assert_eq!((sent.key, sent.pool, sent.aged), (tx.nullifiers[0], Some(tx.pool), None));
        assert_eq!(sent.spends, tx.nullifiers);
        let leaves =
            Tx { t_outputs: vec![TOutput { value: 1, t_addr: keys::t_address(&keys::transparent(&SEED, 0)) }], ..tx };
        assert_eq!(Sent::of(&leaves, at).aged, Some((u64::from(leaves.pool) + 2) * money::PERIOD));
        let ours = sent.key[0];
        ledger.sent = vec![sent, sending(1, &ledger, None, [1; 64]), sending(2, &ledger, Some(9), [2; 64])];
        let last = at + (state::ANCHORS + SETTLED) as u64;
        grow(&mut ledger, &mut state, last);
        assert_eq!(held(&ledger), [ours, 1, 2], "its anchor may still be taken, if the chain goes back a little");
        grow(&mut ledger, &mut state, last + 1);
        assert_eq!(held(&ledger), [1, 2], "the two others can be mined still");
        ledger.sent[1].aged = Some(last);
        grow(&mut ledger, &mut state, last + SETTLED as u64 + 1);
        assert_eq!(held(&ledger), [1], "its pool is too old for it");
    }

    #[test]
    fn a_reward_that_matures_after_its_pool_is_re_noted_in_that_pool_not_moved_as_minted() {
        let (mut state, ours, theirs) = (state::State::default(), keys::address(&SEED, 0), keys::address(&[6; 32], 0));
        let mut ledger = Ledger::new(Viewer::new(&SEED, 1));
        // Ours is the block before the first of pool 1, so it matures when pool 0 is the one before.
        for height in 1..money::PERIOD {
            let miner = if height == money::PERIOD - 1 { &ours } else { &theirs };
            assert!(ledger.add(block(&mut state, miner, vec![]), NOW, WORK));
        }
        while ledger.renotable().is_empty() {
            assert!(ledger.newest() <= 1, "re-noted while its pool is the one before");
            assert!(ledger.movable().next().is_none(), "not moved as minted meanwhile, by `move now` either");
            assert!(ledger.add(block(&mut state, &theirs, vec![]), NOW, WORK));
        }
        let coins: Vec<Spent<'_>> = ledger.renotable().into_iter().map(|(coin, path)| (coin, *path)).collect();
        assert_eq!((coins.len(), coins[0].0.pool), (1, 0));
        let value = coins[0].0.note.value;
        let fee = spread(1, value, ledger.scale()).unwrap();
        let pay = Payment { coins: &coins, public: &[], to: &[], t_to: vec![], fee, swap: None, save: None };
        let (mut tx, _) = spend(&SEED, pay, ledger.anchor_of(0), ledger.end.height, [2; 32]).unwrap();
        assert!(tx.moves.is_empty() && tx.pool == 0, "its change stays in pool 0, written in common values");
        tx.proof = vec![1];
        let renoted = block(&mut state, &theirs, vec![tx]);
        assert!(ledger.add(renoted, NOW, WORK), "the chain takes it");
        let kept: u64 = ledger.notes.iter().filter(|(coin, _)| coin.pool == 0).map(|(coin, _)| coin.note.value).sum();
        assert_eq!(kept, value - fee);
        assert!(ledger.renotable().is_empty() && ledger.due().iter().all(|(coin, _)| !late(coin)));
    }

    #[test]
    fn audit_205_rewards_about_to_miss_their_pool_go_before_a_move() {
        let mut ledger = Ledger::new(Viewer::new(&SEED, 1));
        let note = |pool, height, rho| {
            let (r, nullifier) = (Zeroizing::new([0; 64]), rho);
            let note = Note { value: 1_000_000, rho, memo: [0; MEMO], lock: None };
            let owner = ledger.viewer.addresses[0].1;
            (Owned { pool, position: 0, height, address: 0, owner, note, r, nullifier }, [[0; 64]; DEPTH])
        };
        let old = note(0, 1, [1; 64]);
        let first = 2 * money::PERIOD;
        let reward = note(2, first, coinbase::rho(first, 0));
        let lot: Vec<_> =
            (0..u32::try_from(coinbase::OUTPUTS).unwrap()).map(|i| note(2, first, coinbase::rho(first, i))).collect();
        ledger.notes = vec![old, reward];
        ledger.end.height = first + money::PERIOD - money::PERIOD / 8 - 1;
        assert!(!ledger.due().is_empty() && ledger.renotable().len() == 1 && !ledger.pressing(), "one reward can wait");
        ledger.end.height += 1;
        assert!(ledger.pressing(), "in its pool's last eighth it cannot");
        ledger.notes.pop();
        assert!(!ledger.due().is_empty() && !ledger.pressing(), "a move alone presses nothing");
        ledger.notes = lot;
        ledger.end.height -= 1;
        assert!(ledger.renotable().len() == RENOTED && ledger.pressing(), "a full lot goes at once");
    }

    #[test]
    fn audit_161_a_note_worth_no_more_than_its_moves_fee_is_no_move() {
        let mut ledger = Ledger::new(Viewer::new(&SEED, 1));
        ledger.end.height = 2 * money::PERIOD;
        let fee = fee_at(1, 0, ledger.scale()).unwrap();
        let note = |value, nullifier| {
            let note = Note { value, rho: [nullifier; 64], memo: [0; MEMO], lock: None };
            let (r, nullifier) = (Zeroizing::new([0; 64]), [nullifier; 64]);
            (
                Owned { pool: 0, position: 0, height: 1, address: 0, owner: [0; 64], note, r, nullifier },
                [[0; 64]; DEPTH],
            )
        };
        ledger.notes = vec![note(fee, 1), note(fee + 1, 2)];
        let due: Vec<u64> = ledger.due().iter().map(|(coin, _)| coin.note.value).collect();
        assert_eq!(due, [fee + 1], "the dust first in the notes stops nothing behind it");
    }

    #[test]
    fn wallets_that_last_read_at_different_blocks_of_one_step_save_the_same_block() {
        let step = STEP;
        let saved: Vec<_> = (2 * step + SETTLED as u64..3 * step + SETTLED as u64).map(saved_at).collect();
        assert!(saved.iter().all(|at| *at == Some(2 * step)), "one step, one block");
        assert_eq!(saved_at(3 * step + SETTLED as u64), Some(3 * step));
        assert_eq!((saved_at(SETTLED as u64 - 1), saved_at(SETTLED as u64)), (None, Some(0)));
        let mut ledger = Ledger::new(Viewer::new(&SEED, 1));
        ledger.end.height = 2 * step + 1;
        assert!(rounded(&ledger));
        ledger.end.height += 1;
        assert!(!rounded(&ledger));
    }

    /// A ledger at `height` with a note of pool 0 for each of `made`, the height it came in at.
    fn aged(height: u64, made: &[u64]) -> Ledger {
        let mut ledger = Ledger::new(Viewer::new(&SEED, 1));
        ledger.end.height = height;
        let notes = made.iter().zip(0u64..).map(|(height, n)| {
            let note = Note { value: 1_000_000, rho: [3; 64], memo: [0; MEMO], lock: None };
            let (r, nullifier) = (Zeroizing::new([0; 64]), hash::hash(hash::Tag::Lot, &[&n.to_le_bytes()]));
            let coin = Owned { pool: 0, position: n, height: *height, address: 0, owner: [0; 64], note, r, nullifier };
            (coin, [[0; 64]; DEPTH])
        });
        ledger.notes = notes.collect();
        ledger
    }

    #[test]
    fn audit_141_a_note_a_payment_made_in_the_pool_before_moves_in_what_is_left_of_the_period() {
        // Paid from pool 0 while pool 1 is the newest: the notes stay in pool 0, made in period 1.
        let (start, turn) = (money::PERIOD, 2 * money::PERIOD);
        for made in [start, start + 1, turn - LAST - 1, turn - LAST, turn - LAST + 1, turn - 1] {
            let mut ledger = aged(made, &[made; 64]);
            let drawn: Vec<u64> = ledger.notes.iter().map(|(coin, _)| ledger.due_at(coin)).collect();
            let within = if turn - made >= LAST { made + 1..turn.max(made + 2) } else { turn..turn + money::PERIOD };
            assert!(drawn.iter().all(|at| within.contains(at)), "made at {made}: {drawn:?}");
            // Drawn once: as the chain goes on, the height stays.
            for height in (0..20).map(|n| made + (within.end - made) * n / 20) {
                ledger.end.height = height;
                assert!(ledger.notes.iter().zip(&drawn).all(|((coin, _), at)| ledger.due_at(coin) == *at));
                assert_eq!(ledger.due().len(), drawn.iter().filter(|at| **at <= height).count());
            }
            ledger.end.height = within.end;
            assert_eq!(ledger.due().len(), 64, "all at once when their time is past");
        }
        // Spread over what is left, not all close behind the payment.
        let ledger = aged(start, &[start; 64]);
        let late = ledger.notes.iter().filter(|(coin, _)| ledger.due_at(coin) >= start + money::PERIOD / 2).count();
        assert!((16..=48).contains(&late), "{late} of 64 in the second half");
    }

    #[test]
    fn a_person_is_told_when_the_last_aged_note_can_move_and_after_how_many_moves() {
        // In the pool before, a payment spends them as they are: no one waits.
        assert_eq!(aged(money::PERIOD, &[1, 2]).moved_by(), None);
        // Closed while they aged: both due now, one move each.
        assert_eq!(aged(2 * money::PERIOD, &[1, 2]).moved_by(), Some((2 * money::PERIOD, 2)));
        // Made in the last block of the period after: drawn in the next, and told as drawn, not as about to move.
        let ledger = aged(2 * money::PERIOD, &[1, 2 * money::PERIOD - 1]);
        let drawn = ledger.due_at(&ledger.notes[1].0);
        assert_eq!(ledger.moved_by(), Some((drawn, 2)));
    }

    /// A transaction sent at the end of `ledger` with its anchor in `pool`, named `key`, that spends `mark`.
    fn sending(key: u8, ledger: &Ledger, pool: Option<u32>, mark: Digest) -> Sent {
        Sent { key: [key; 64], at: ledger.end.height, pool, ends: None, aged: None, spends: vec![mark] }
    }

    #[test]
    fn what_was_sent_reads_back_whole_and_from_a_view_that_kept_each_note_by_itself() {
        let ledger = Ledger::new(Viewer::new(&SEED, 1));
        let ended = Sent { ends: Some(9), spends: vec![[4; 64], [5; 64]], ..sending(2, &ledger, Some(3), [0; 64]) };
        let sent = [sending(1, &ledger, None, [3; 64]), ended];
        let bytes = sent.iter().flat_map(Sent::encode).collect::<Vec<_>>();
        assert_eq!(Sent::decode(&bytes).unwrap(), sent);
        assert!(Sent::decode(&bytes[..bytes.len() - 1]).is_none());
        // Before, a chunk of the notes alone, each with its height, and none of how full blocks were either
        // after the notes received.
        let new = ledger.encode();
        let mut rest = &new[..];
        let head = [chunked(&mut rest).unwrap(), chunked(&mut rest).unwrap()].map(chunk).concat();
        assert_eq!((chunked(&mut rest).unwrap().len(), &rest[rest.len() - 16..]), (0, &[0; 16][..]));
        let old = chunk(&[&[7; 64][..], &5u64.to_le_bytes()].concat());
        let old = [&head[..], &old, &rest[..rest.len() - 16]].concat();
        let read = Ledger::decode(Viewer::new(&SEED, 1), &old).unwrap();
        assert_eq!(read.sent, [Sent { at: 5, ..sending(7, &ledger, Some(0), [7; 64]) }]);
    }

    #[test]
    fn a_payment_the_store_lists_and_the_view_does_not_is_taken_in_once() {
        let paid = |n: u8, mined| Paid { mined, ..Paid::sent([n; 64], [n; 64], (10, 1, 99), [0; MEMO]) };
        let (mut view, mut kept) = (Ledger::new(Viewer::new(&SEED, 1)), Ledger::new(Viewer::new(&SEED, 1)));
        view.end.height = 100;
        view.paid = vec![paid(1, Some(50))];
        kept.end.height = view.end.height - SETTLED as u64;
        // The store is of an earlier block: what the view saw mined may still wait there. One payment to two of one
        // address is listed twice.
        kept.paid = vec![paid(1, None), paid(2, None), paid(2, None)];
        kept.sent = vec![sending(1, &kept, Some(0), [5; 64]), sending(2, &kept, Some(0), [6; 64])];
        for _ in 0..2 {
            view.sent_since(&kept);
            assert_eq!(view.paid, [paid(1, Some(50)), paid(2, None), paid(2, None)]);
            assert_eq!(view.sent, kept.sent[1..], "one the view saw mined waits no more");
            assert!(view.waits(&view.paid[1]) && !view.waits(&view.paid[0]));
        }
        // One sent longer ago that the view does not list ran out since the store's block, and holds nothing.
        kept.end.height -= 1;
        kept.sent = vec![sending(3, &kept, Some(0), [7; 64])];
        view.sent_since(&kept);
        assert_eq!(view.sent.len(), 1);
    }

    #[test]
    fn a_shieldings_fee_goes_by_the_amounts_digits_and_is_beside_it() {
        let (two, four, most) = (fee(0, 1).unwrap(), fee(0, 3).unwrap(), fee(0, 15).unwrap());
        // 0.1 was told at the fee of 0.09999, whose digits take a shape of 4.
        assert_eq!((shield_fee(10_000_000, 1), spread(0, 10_000_000, 1)), (Some(two), Some(four)));
        assert_eq!((shield_fee(12_300_000, 1), shield_fee(12_300_000, 16)), (Some(four), Some(16 * four)));
        assert_eq!(shield_fee(u64::MAX, 1), Some(most), "more digits than notes: the last note holds the rest");
        // Told one fee and paid another where the sum with the fee has fewer digits than the amount.
        assert_eq!(shield_fee(9_999_000, 1), Some(four));
    }

    /// Whether `value` is d x 10^k, or 0: a value any wallet's notes have.
    fn common(value: u64) -> bool {
        digits(value) <= 1
    }

    #[test]
    fn a_note_a_stranger_locked_is_no_part_of_the_balance() {
        let (viewer, rho) = (Viewer::new(&SEED, 1), [5; 64]);
        let locked = |hash| {
            let lock = Lock { hash, height: 0, refund: [9; 64], with: LockHash::Sha256 };
            Note { value: 70, rho, memo: [0; note::MEMO], lock: Some(lock) }
        };
        // The payer can take such a note back at any height: the wallet must not show it as received.
        assert!(!viewer.spendable(&locked([7; 32])));
        assert!(viewer.spendable(&locked(note::locked_by(LockHash::Sha256, &secret(&SEED, &rho)))));
        assert!(viewer.spendable(&Note { lock: None, ..locked([7; 32]) }));
    }

    #[test]
    fn a_backup_wallets_ledger_holds_what_was_saved_and_takes_it_once_the_lock_opens() {
        const HEIR: Seed = [6; 32];
        fn saved(ledger: &Ledger) -> &Coin {
            ledger.notes.iter().find(|(coin, _)| coin.note.lock.is_some()).unwrap()
        }
        let (mut state, miner, backup) = (state::State::default(), keys::address(&SEED, 0), keys::address(&HEIR, 0));
        let (mut ours, mut heir) = (Ledger::new(Viewer::new(&SEED, 1)), Ledger::new(Viewer::new(&HEIR, 1)));
        let mut mine = |txs, ours: &mut Ledger, heir: &mut Ledger| {
            let next = block(&mut state, &miner, txs);
            assert!(heir.add(Block::decode(&next.encode()).unwrap(), NOW, WORK) && ours.add(next, NOW, WORK));
        };
        (0..=money::MATURITY + 1).for_each(|_| mine(vec![], &mut ours, &mut heir));
        let (coins, fee) = choose(&ours.notes, 2, 70, 1).unwrap();
        let pay =
            Payment { coins: &coins, public: &[], to: &[], t_to: vec![], fee, swap: None, save: Some((&backup, 70)) };
        let (mut tx, _) = spend(&SEED, pay, ours.anchor(), ours.end.height, [2; 32]).unwrap();
        let opens = ours.end.height + SAVE;
        tx.proof = vec![1];
        mine(vec![tx], &mut ours, &mut heir);
        // The saver holds its saved note. The backup holds the same note, as another wallet's.
        let (kept, backed) = (saved(&ours), saved(&heir));
        assert_eq!((heir.notes.len(), backed.0.note.value, backed.0.nullifier), (1, 70, kept.0.nullifier));
        assert!(ours.own(&kept.0) && !heir.own(&backed.0) && backed.0.owner == miner.owner);
        assert!(choose(&heir.notes, 1, 1, 1).is_none(), "a locked note is not chosen for a payment");
        assert_eq!(choose(&ours.notes, 2, 70, 4).unwrap().1, 4 * fee, "a busy chain's fee is the floor's multiple");
        // The view is kept with whose note it is.
        let read = Ledger::decode(Viewer::new(&HEIR, 1), &heir.encode()).unwrap();
        assert!(read.encode() == heir.encode() && !read.own(&read.notes[0].0));
        // The backup takes it from the lock's height, not before: no secret, its own keys.
        let take = |height| {
            let coins = [(&backed.0, backed.1)];
            let pay = Payment { coins: &coins, public: &[], to: &[], t_to: vec![], fee: 1, swap: None, save: None };
            spend(&HEIR, pay, heir.anchor(), height, [3; 32])
        };
        assert!(take(opens - 1).is_none(), "the lock is not open");
        let (taken, witness) = take(opens).unwrap();
        assert_eq!(taken.nullifiers[0], kept.0.nullifier);
        assert!(proof::checks(&prove(taken, 0, &witness), 0));
        // The saver takes it back first: the backup's view lets go of it.
        let back =
            Payment { coins: &[(&kept.0, kept.1)], public: &[], to: &[], t_to: vec![], fee: 1, swap: None, save: None };
        let (mut tx, _) = spend(&SEED, back, ours.anchor(), ours.end.height, [4; 32]).unwrap();
        tx.proof = vec![1];
        mine(vec![tx], &mut ours, &mut heir);
        assert!(heir.notes.is_empty() && ours.notes.iter().all(|(coin, _)| coin.note.lock.is_none()));
    }

    #[test]
    fn a_swap_note_is_the_payees_with_the_secret_and_the_payers_again_from_its_height() {
        const BOB: Seed = [8; 32];
        fn locked(ledger: &Ledger) -> &Coin {
            ledger.notes.iter().find(|(coin, _)| coin.note.lock.is_some()).unwrap()
        }
        let (mut state, miner, bob) = (state::State::default(), keys::address(&SEED, 0), keys::address(&BOB, 0));
        let (mut alice, mut bobs) = (Ledger::new(Viewer::new(&SEED, 1)), Ledger::new(Viewer::new(&BOB, 1)));
        let mut mine = |txs, alice: &mut Ledger, bobs: &mut Ledger| {
            let next = block(&mut state, &miner, txs);
            assert!(bobs.add(Block::decode(&next.encode()).unwrap(), NOW, WORK) && alice.add(next, NOW, WORK));
        };
        (0..=money::MATURITY + 1).for_each(|_| mine(vec![], &mut alice, &mut bobs));
        let x = [9; 32];
        let (hash, height) = (note::locked_by(LockHash::Keccak256, &x), alice.end.height + 10);
        let swap = Some(Swap::Lock { hash, with: LockHash::Keccak256, height });
        let to = [(bob.clone(), 70, [0; MEMO])];
        let (coins, fee) = choose(&alice.notes, 2, 70, 1).unwrap();
        let pay = Payment { coins: &coins, public: &[], to: &to, t_to: vec![], fee, swap, save: None };
        let (mut tx, _) = spend(&SEED, pay, alice.anchor(), alice.end.height, [2; 32]).unwrap();
        tx.proof = vec![1];
        mine(vec![tx], &mut alice, &mut bobs);
        // Bob holds the note as his. Alice's view holds it as another's, by the pointer she sent herself.
        let (his, hers) = (locked(&bobs), locked(&alice));
        assert!(bobs.own(&his.0) && !alice.own(&hers.0) && his.0.nullifier == hers.0.nullifier);
        assert_eq!((his.0.note.value, hers.0.note.lock.as_ref().map(|lock| lock.height)), (70, Some(height)));
        // Bob claims with the secret and no other: the claim shows it, and the chain reads it.
        let claim = |secret| {
            let pay = Payment {
                coins: &[(&his.0, his.1)],
                public: &[],
                to: &[],
                t_to: vec![],
                fee: 1,
                swap: Some(Swap::Claim(secret)),
                save: None,
            };
            spend(&BOB, pay, bobs.anchor(), bobs.end.height, [3; 32])
        };
        assert!(claim([8; 32]).is_none());
        let (claimed, witness) = claim(x).unwrap();
        assert_eq!(claimed.reveal, x);
        let nullifier = claimed.nullifiers[0];
        let claimed = prove(claimed, 0, &witness);
        assert!(proof::checks(&claimed, 0));
        // Alice takes it back from the height, not before, with no secret.
        let refund = |at| {
            let pay = Payment {
                coins: &[(&hers.0, hers.1)],
                public: &[],
                to: &[],
                t_to: vec![],
                fee: 1,
                swap: None,
                save: None,
            };
            spend(&SEED, pay, alice.anchor(), at, [4; 32])
        };
        assert!(refund(height - 1).is_none());
        assert_eq!(refund(height).unwrap().0.nullifiers[0], nullifier, "one of the two, never both");
        mine(vec![claimed], &mut alice, &mut bobs);
        assert!(alice.shown.contains(&x) && alice.notes.iter().all(|(coin, _)| coin.note.lock.is_none()));
    }

    /// The placeholder treasury's wallet (`coinbase::TREASURY`): its share of each block is a public coin of its
    /// own, which it shields like any other.
    #[test]
    fn the_treasurys_wallet_finds_its_share_and_shields_it() {
        const TREASURY: Seed = [0x69; 32];
        let (mut state, miner) = (state::State::default(), keys::address(&SEED, 0));
        let mut theirs = Ledger::new(Viewer::new(&TREASURY, 1));
        theirs.t_addrs = vec![coinbase::TREASURY];
        let mut add = |theirs: &mut Ledger, txs| assert!(theirs.add(block(&mut state, &miner, txs), NOW, WORK));
        (0..=coinbase::vests(2)).for_each(|_| add(&mut theirs, vec![]));
        let shares: Vec<u64> = theirs.public.iter().map(|coin| coin.value).collect();
        assert_eq!(shares, [money::treasury(1), money::treasury(2)], "genesis pays no one; each vests in turn");
        let fee = fee(0, 0).unwrap();
        let shield = Payment { coins: &[], public: &theirs.public, to: &[], t_to: vec![], fee, swap: None, save: None };
        let (mut tx, _) = spend(&TREASURY, shield, theirs.anchor(), theirs.end.height, [3; 32]).unwrap();
        tx.proof = vec![1];
        add(&mut theirs, vec![tx]);
        assert_eq!(theirs.public.len(), 1, "the two shielded, the next block's coin vested in their place");
        // Shielded in common values, so no later spend shows the two coins' sum (audit #147).
        assert_eq!(theirs.notes.iter().map(|(coin, _)| coin.note.value).sum::<u64>(), 2 * money::treasury(1) - fee);
    }

    #[test]
    fn a_ledger_follows_public_coins_and_finds_what_a_disclosure_shows() {
        let (mut state, miner) = (state::State::default(), keys::address(&SEED, 0));
        let t_addr = keys::t_address(&keys::transparent(&SEED, 0));
        let (mut ours, mut blocks) = (Ledger::new(Viewer::new(&SEED, 1)), vec![]);
        ours.t_addrs = vec![t_addr];
        let mut add = |ours: &mut Ledger, txs| {
            let next = block(&mut state, &miner, txs);
            blocks.push(next.encode());
            assert!(ours.add(next, NOW, WORK));
        };
        (0..=money::MATURITY + 1).for_each(|_| add(&mut ours, vec![]));
        let (coins, fee) = choose(&ours.notes, 0, 3 * money::COIN, 1).unwrap();
        let t_to = vec![TOutput { value: 3 * money::COIN, t_addr }];
        let leave = Payment { coins: &coins, public: &[], to: &[], t_to, fee, swap: None, save: None };
        let (mut tx, _) = spend(&SEED, leave, ours.anchor(), ours.end.height, [2; 32]).unwrap();
        tx.proof = vec![1];
        let id = tx.id();
        add(&mut ours, vec![tx]);
        assert_eq!(ours.public, [Public { tx: id, index: 0, address: 0, value: 3 * money::COIN, bond: None }]);
        let kept = Ledger::decode(Viewer::new(&SEED, 1), &ours.encode()).unwrap();
        assert!(kept.public == ours.public && kept.t_addrs == ours.t_addrs && kept.encode() == ours.encode());
        let mut sent = Ledger::decode(Viewer::new(&SEED, 1), &ours.encode()).unwrap();
        sent.sent.push(sending(1, &ours, None, ours.public[0].mark()));
        let sent = Ledger::decode(Viewer::new(&SEED, 1), &sent.encode()).unwrap();
        assert_eq!((sent.loose().count(), sent.public.len()), (0, 1), "a coin a payment sent spends waits with it");
        let mut view = Ledger::decode(Viewer::new(&SEED, 1), &ours.encode()).unwrap();
        assert_eq!(view.loose().count(), 1);
        view.sent_since(&sent);
        assert_eq!(view.loose().count(), 0, "at once in the view the app is shown");
        let other = Public { index: 1, ..ours.public[0].clone() };
        assert_ne!(other.mark(), ours.public[0].mark());
        view.bond_addrs = vec![[7; keys::T_ADDR]];
        let again = view.again(None);
        assert_eq!(again.bond_addrs, [[7; keys::T_ADDR]], "its bonds' addresses are looked for there too");
        assert!(again.t_addrs == ours.t_addrs && again.sent == sent.sent, "on another chain it may be mined too");

        let shield =
            || Payment { coins: &[], public: &ours.public, to: &[], t_to: vec![], fee, swap: None, save: None };
        let made = |randomness| spend(&SEED, shield(), ours.anchor(), ours.end.height, randomness).unwrap().0;
        let mut tx = made([3; 32]);
        let twice = made([4; 32]);
        assert_eq!(twice.nullifiers, tx.nullifiers, "made again, it shows no new notes of value 0 (audit #215)");
        assert!(twice.outputs[0].cm != tx.outputs[0].cm && tx.nullifiers[0] != tx.nullifiers[1]);
        tx.proof = vec![1];
        ours.sent = sent.sent;
        let (first, made_by) = (tx.nullifiers[0], u32::try_from(tx.outputs.len()).unwrap());
        add(&mut ours, vec![tx]);
        assert!(ours.public.is_empty(), "spent, so no longer the wallet's");
        // In common values: the notes the shielding made are its coins less the fee.
        let made = ours.notes.iter().filter(|(coin, _)| (0..made_by).any(|i| note::rho(&first, i) == coin.note.rho));
        assert_eq!(made.map(|(coin, _)| coin.note.value).sum::<u64>(), 3 * money::COIN - fee, "shielded");

        // Someone shown a payment reads the chain for its commitment, at its place.
        let shown = Disclosure::of(&SEED, &ours.notes.last().unwrap().0).unwrap();
        let mut reader = Ledger::new(Viewer::new(&SEED, 0));
        reader.sought = vec![(shown.position, shown.cm()), (shown.position + 1, shown.cm())];
        assert!(blocks.iter().all(|bytes| reader.add(Block::decode(bytes).unwrap(), NOW, WORK)));
        assert_eq!(reader.sought, [(shown.position + 1, shown.cm())]);
    }

    #[test]
    fn amounts_are_written_in_coins() {
        #[rustfmt::skip]
        let written = [
            ("0",          Some(0)),
            ("2.5",        Some(250_000_000)),
            ("0.00000001", Some(1)),
            ("25",         Some(25 * money::COIN)),
            ("3.",         Some(3 * money::COIN)),
            ("",           None),
            (".5",         None),
            ("1.000000001", None),
            ("-1",         None),
            ("1e3",        None),
            ("184467440738", None),
        ];
        for (text, units) in written {
            assert_eq!(amount(text), units, "{text}");
        }
        assert_eq!(
            (coins(250_000_000), coins(1), coins(25 * money::COIN), coins(0)),
            ("2.5".into(), "0.00000001".into(), "25".into(), "0".into())
        );
        assert_eq!(amount(&coins(u64::MAX)), Some(u64::MAX));
    }

    #[test]
    fn transparent_coins_are_shielded_and_notes_leave_in_the_open() {
        let t_addr = keys::t_address(&keys::transparent(&SEED, 3));
        let public = [Public { tx: [5; 64], index: 1, address: 3, value: 50, bond: None }];
        let shield = Payment { coins: &[], public: &public, to: &[], t_to: vec![], fee: 4, swap: None, save: None };
        let (tx, witness) = spend(&SEED, shield, [0; 64], 8, [2; 32]).unwrap();
        assert!(tx.t_inputs[0].authorized(&t_addr, &tx.id(), 0, 0) && tx.nullifiers.len() == 2);
        let found = Viewer::new(&SEED, 1).scan((0u64..).zip(&tx.outputs));
        assert_eq!(found.iter().map(|coin| coin.note.value).collect::<Vec<_>>(), [40, 6], "in common values");
        assert_eq!(spread(0, 5_600, 1), fee(0, 1), "4,600 left, two digits: a shape of 2");
        assert_eq!(spread(0, 4_070_301 + fee(0, 3).unwrap(), 1), fee(0, 3), "three digits, a shape of 4");
        let proven = prove(tx, 50, &witness);
        assert!(proof::checks(&proven, 50) && !proof::checks(&proven, 51));

        let (anchor, paths) = planted(&proven.outputs);
        let t_to = vec![TOutput { value: 30, t_addr }];
        let leave =
            Payment { coins: &[(&found[0], paths[0])], public: &[], to: &[], t_to, fee: 4, swap: None, save: None };
        let (tx, witness) = spend(&SEED, leave, anchor, 9, [3; 32]).unwrap();
        let change = Viewer::new(&SEED, 1).scan((0u64..).zip(&tx.outputs));
        assert_eq!((tx.t_out(), change[0].note.value), (30, 6), "the note of 40 less 30 and the fee");
        assert!(proof::checks(&prove(tx, 0, &witness), 0));
    }

    #[test]
    fn a_saved_note_is_spent_with_its_secret() {
        let backup = keys::address(&[6; 32], 0);
        let rhos = [[1; 64], [2; 64]];
        let outputs = save(&SEED, 0, &backup, 70, &rhos, 1_000, [1; 32]);
        let (anchor, paths) = planted(&outputs);
        let found = Viewer::new(&SEED, 1).scan((0u64..).zip(&outputs));
        let pay = Payment {
            coins: &[(&found[0], paths[0])],
            public: &[],
            to: &[(backup, 50, [0; MEMO])],
            t_to: vec![],
            fee: 1,
            swap: None,
            save: None,
        };
        let (tx, witness) = spend(&SEED, pay, anchor, 1_001, [2; 32]).unwrap();
        assert_eq!(tx.reveal, *secret(&SEED, &rhos[0]));
        assert_eq!(tx.nullifiers[0], found[0].nullifier);
        let mut proven = prove(tx, 0, &witness);
        assert!(proof::checks(&proven, 0));
        proven.reveal[0] ^= 1;
        assert!(!proof::checks(&proven, 0), "another secret");
    }

    #[test]
    fn a_transparent_payment_is_signed_by_each_coins_address() {
        let t_addrs = [0, 1].map(|index| keys::t_address(&keys::transparent(&SEED, index)));
        let coin =
            |address: u32, value| Public { tx: [address.to_le_bytes()[0]; 64], index: 0, address, value, bond: None };
        let (coins, to) = ([coin(0, 40), coin(1, 60)], || vec![TOutput { value: 95, t_addr: [9; keys::T_ADDR] }]);
        let tx = pay(&SEED, &coins, to(), 5, 7, [1; 32]).unwrap();
        let back = Tx::decode(&tx.encode()).unwrap();
        assert!(back.t_inputs[0].authorized(&t_addrs[0], &back.id(), 0, 0));
        assert!(back.t_inputs[1].authorized(&t_addrs[1], &back.id(), 0, 0));
        assert!(pay(&SEED, &coins, to(), 6, 7, [1; 32]).is_none(), "more than the coins hold");
        assert!(pay(&SEED, &coins, to(), 4, 7, [1; 32]).is_none(), "coins left over");
    }

    #[test]
    fn a_transparent_address_survives_text_and_typos_do_not() {
        // One hex digit changed at `at`.
        let slip = |text: &str, at: usize| {
            let digit = if &text[at..=at] == "0" { "1" } else { "0" };
            format!("{}{digit}{}", &text[..at], &text[at + 1..])
        };
        let t_addr = [0xab; keys::T_ADDR];
        let text = t_text(&t_addr);
        // The network's prefix, `rnlz` on the test network, `tnlz` on the public one, then 85 characters.
        let cut = text.find('1').unwrap();
        assert_eq!((&text[cut - 3..cut + 2], text.len() - cut, t_parse(&text)), ("nlz1q", 85, Some(t_addr)));
        for at in [6, 40, 88] {
            assert_eq!(t_parse(&slip(&text, at)), None, "one character wrong");
        }
        assert_eq!(t_parse(&text.to_uppercase()), Some(t_addr));
        assert_eq!(t_parse(&text[4..]), None, "no network");
        let other = if text.starts_with('r') { text.replacen("rnlz", "tnlz", 1) } else { format!("r{}", &text[1..]) };
        assert_eq!(t_parse(&other), None, "another network");
        assert_eq!(t_parse(&format!("rnlz1{}", "é".repeat(84))), None, "no panic on byte boundaries");
        let address = keys::address(&SEED, 3);
        let long = super::text(&address);
        let parsed = parse(&long).unwrap();
        assert_eq!((long.len(), parsed.kem.as_slice(), parsed.owner), (3414, address.kem.as_slice(), address.owner));
        assert_eq!(parsed.owner2, address.owner2);
        assert!(parse(&slip(&long, 3000)).is_none(), "one digit wrong");
        // `nlzt0s` on the test network, `nlzt1s` on the public one: the network's digit, then the kind.
        let (network, kind) = (&long[..5], &long[..6]);
        let elsewhere = if network.ends_with('0') { "nlzt1" } else { "nlzt0" };
        assert!(parse(&long.replacen(kind, &format!("{network}t"), 1)).is_none(), "the other kind of address");
        assert!(parse(&long.replacen(network, elsewhere, 1)).is_none(), "another network");
        let unified = u_text(&t_addr, &address);
        assert_eq!(parse(&unified).map(|a| a.owner), Some(address.owner), "a unified address pays its shielded one");
        assert_eq!(t_parse(&unified), None, "and is not taken for a transparent one");
    }

    #[test]
    fn a_hub_payment_and_its_lock_are_text_that_refuses_a_slip() {
        let held = [Held { amount: 7, lock: [3; 32], height: 9 }, Held { amount: 8, lock: [5; 32], height: 6 }];
        for held in [&held[..1], &held[..], &[]] {
            let (total, back, signature) = held_parse(&held_text(5, held, &[4; keys::T_SIGNATURE])).unwrap();
            assert!(total == 5 && back == held && signature[0] == 4);
        }
        let text = held_text(5, &held, &[4; keys::T_SIGNATURE]);
        assert!(held_parse(&text[..text.len() - 2]).is_none() && held_parse(&format!("{text}00")).is_none());
        assert!(held_parse(&text.replacen('3', "4", 1)).is_none() && payment_parse(&text).is_none());
        let (secret, lock) = (lock_text('s', &[1; 32]), lock_text('k', &[1; 32]));
        assert!(lock_parse('s', &secret) == Some([1; 32]) && lock_parse('k', &lock) == Some([1; 32]));
        assert!(lock_parse('k', &secret).is_none(), "a secret is not taken for a lock");
        let invoice = invoice_text(&[1; 32], &([2; 64], 3), 4);
        assert!(invoice_parse(&invoice) == Some(([1; 32], ([2; 64], 3), 4)) && invoice_parse(&invoice[1..]).is_none());
    }

    #[test]
    fn audit_172_a_rekey_and_a_fresh_registration_of_the_old_name_in_one_block_both_hold() {
        let keys = keys::transparent(&SEED, 0);
        let owner = keys::t_address(&keys);
        let registers = |name: [u8; 32], inputs: Vec<(Digest, u32)>| Tx {
            version: tx::VERSION,
            anchor: [0; 64],
            not_before: 0,
            reveal: [name[0]; 32],
            pool: 0,
            moves: vec![],
            nullifiers: vec![],
            outputs: vec![],
            t_inputs: inputs
                .into_iter()
                .map(|(tx, index)| tx::TInput {
                    tx,
                    index,
                    key: *keys.ml_dsa.verification_key.as_ref(),
                    other: keys::t_other(&keys),
                    signature: [0; keys::T_SIGNATURE],
                    shared: None,
                    locked: None,
                    fallback: None,
                    multi: None,
                })
                .collect(),
            t_outputs: vec![tx::TOutput { value: money::BOND, t_addr: coinbase::home(&name, 500, &owner) }],
            fee: 0,
            proof: vec![],
            relay: Some(tx::Relay { bond: 0, name, owner, until: 500, receiver: None }),
        };
        let (old, new) = ([1; 32], [2; 32]);
        let mut ledger = Ledger::new(Viewer::new(&SEED, 1));
        let bond = Bond {
            at: ([5; 64], 0),
            name: old,
            owner,
            until: 500,
            value: money::BOND,
            channel: false,
            term: 400,
            posted: money::BOND,
        };
        ledger.relays = vec![bond];
        // The old name rekeyed to a new one, and registered again afresh, in one block: a node keeps both.
        let txs = [registers(new, vec![bond.at]), registers(old, vec![])];
        ledger.bonded(&txs, (100, money::BOND), &HashSet::from([bond.at]), &[]);
        let names: Vec<[u8; 32]> = ledger.relays.iter().map(|bond| bond.name).collect();
        assert_eq!(names, [new, old]);
        // A coin any block spends is known as gone, the wallet's or not, for as long as a relay's word holds.
        let mut spends = state::genesis();
        spends.txs = vec![registers(new, vec![bond.at])];
        ledger.spending(&spends);
        assert_eq!(ledger.gone, [(0, bond.at)]);
        for (height, held) in [(peer::ENDS - 1, 1), (peer::ENDS, 0)] {
            (spends.header.height, spends.txs) = (height, vec![]);
            ledger.spending(&spends);
            assert_eq!(ledger.gone.len(), held);
        }
        assert!(ledger.relays.iter().all(|bond| !bond.channel), "each paid at its own bond's address");
    }

    #[test]
    fn transparent_coins_are_found_by_address() {
        let t_addrs = [0, 1].map(|index| keys::t_address(&keys::transparent(&SEED, index)));
        let pays = |value, t_addr| tx::TOutput { value, t_addr };
        let tx = Tx {
            version: tx::VERSION,
            anchor: [0; 64],
            not_before: 0,
            reveal: [0; 32],
            pool: 0,
            moves: vec![],
            nullifiers: vec![],
            outputs: vec![],
            t_inputs: vec![],
            t_outputs: vec![pays(7, t_addrs[1]), pays(8, [9; keys::T_ADDR]), pays(9, t_addrs[0])],
            fee: 0,
            proof: vec![],
            relay: None,
        };
        let found = transparent(&t_addrs, [&tx]);
        let (first, second) = (Public { tx: tx.id(), index: 0, address: 1, value: 7, bond: None }, (2, 0, 9));
        assert_eq!(found[0], first);
        assert_eq!((found[1].index, found[1].address, found[1].value), second);
        assert_eq!(found.len(), 2, "someone else's output is not ours");
    }
}

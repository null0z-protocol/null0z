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
use coinbase::bonds::{Held, Return};
use coinbase::{Bonds, Coinbase, Registry};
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
use tx::{Entry, TInput, TOutput, Tx, take};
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
/// Bytes of a note in a saved view: its place, address, owner tag, `r`, nullifier, whether a bond's return and path,
/// then the note.
const COIN: usize = 4 + 8 + 8 + 4 + 64 + 64 + 64 + 1 + DEPTH * 64 + 8 + 64 + MEMO + note::LOCK;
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
    let joined = Zeroizing::new(words.split_whitespace().collect::<Vec<_>>().join(" "));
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
                    let owner = *owner;
                    let (pool, height, returned) = (0, 0, false);
                    found.push(Owned { pool, position, height, address, owner, note, r, nullifier, returned });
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
    /// A relay's bond to post.
    pub bond: Option<Posting>,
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
}

/// The smallest standard shape for `coins` notes spent and `pays` payments beside the change.
fn shape(coins: usize, pays: usize) -> Option<(usize, usize)> {
    tx::SHAPES.iter().find(|(ins, outs)| coins <= *ins && pays < *outs).copied()
}

/// The fee a transaction of `coins` notes and `pays` payments with `open` public bytes (`tx::open_bytes`) pays: the
/// floor. `None` if no shape is large enough.
#[must_use]
pub fn fee(coins: usize, pays: usize, open: usize) -> Option<u64> {
    shape(coins, pays).map(|(_, outs)| tx::fee_floor(outs, open))
}

/// That fee at `scale` times the floor (`Ledger::scale`).
#[must_use]
pub fn fee_at(coins: usize, pays: usize, open: usize, scale: u64) -> Option<u64> {
    fee(coins, pays, open)?.checked_mul(scale)
}

/// The fee of a payment to no one of `coins` notes worth `sum` with the transparent coins it shields, at `scale`: the
/// floor of the shape with room for a note for each digit of what is left. The coins' values are the
/// chain's to see, rewards' or public coins', so no note of the change may hold a rest that, with the fee, gives
/// their sum back. The change depends on the fee and the fee on the shape, so each shape is tried in turn.
#[must_use]
pub fn spread(coins: usize, sum: u64, open: usize, scale: u64) -> Option<u64> {
    (0..tx::SHAPES[tx::SHAPES.len() - 1].1).find_map(|pays| {
        let fee = fee_at(coins, pays, open, scale)?;
        (shape(coins, digits(sum.checked_sub(fee)?).saturating_sub(1)) == shape(coins, pays)).then_some(fee)
    })
}

/// The fee of shielding `amount` from coins of `open` public bytes at `scale`, paid beside it, so the notes hold the
/// amount whole: the floor of the shape with room for a note for each of its digits. What a person is told and what
/// the payment pays are both this.
#[must_use]
pub fn shield_fee(amount: u64, open: usize, scale: u64) -> Option<u64> {
    fee_at(0, digits(amount).clamp(1, tx::SHAPES[tx::SHAPES.len() - 1].1) - 1, open, scale)
}

/// The most coins of one public address spent together: a quarter of a block's room for public bytes.
const TOGETHER: usize = 128;

/// The public coins at the wallet's address `address` that are worth their place at `scale`, the largest first: all of
/// them, or the `TOGETHER` largest. A spend shows the address's key, so it leaves nothing there worth taking if it
/// can. A coin takes most of a step, so one of less than a step is left: anyone may pay an address many of them.
#[must_use]
pub fn together(coins: &[Public], address: u32, scale: u64) -> Vec<Public> {
    let worth = |coin: &&Public| coin.address == address && coin.value >= tx::STEP.saturating_mul(scale);
    let mut coins: Vec<Public> = coins.iter().filter(worth).cloned().collect();
    coins.sort_by_key(|coin| Reverse(coin.value));
    coins.truncate(TOGETHER);
    coins
}

/// The address whose public coins, [`together`] at `scale`, hold the most: the one a shielding takes when none is named.
/// `None` if no address holds any worth their place.
#[must_use]
pub fn fullest(coins: &[Public], scale: u64) -> Option<u32> {
    let addresses: BTreeSet<u32> = coins.iter().map(|coin| coin.address).collect();
    let held = addresses.into_iter().map(|address| (total(&together(coins, address, scale)), address));
    held.filter(|(sum, _)| sum.is_some_and(|sum| sum > 0)).max_by_key(|(sum, _)| *sum).map(|(_, address)| address)
}

/// The public coins that pay `amount` in the open in the block at height `block`, and the fee at `scale`: every coin
/// of an address [`together`], from the address that pays it alone with the fewest, or from those that hold most.
/// What is left is change, for an address never used ([`Ledger::next`]). `None` if they hold too little, or too
/// little in one block's room.
#[must_use]
pub fn gather(coins: &[Public], amount: u64, block: u64, scale: u64) -> Option<(Vec<Public>, u64)> {
    let addresses: BTreeSet<u32> = coins.iter().map(|coin| coin.address).collect();
    let mut held: Vec<Vec<Public>> = addresses.into_iter().map(|address| together(coins, address, scale)).collect();
    let pays = |coins: &[Public], addresses: usize| {
        let open = tx::open_bytes(coins.len(), addresses, 2, block);
        let fee = fee_at(0, 0, open, scale)?;
        (open <= tx::TRANSPARENT && total(coins)? >= amount.checked_add(fee)?).then_some(fee)
    };
    let alone = held.iter().filter_map(|these| Some((these, pays(these, 1)?)));
    if let Some((these, fee)) = alone.min_by_key(|(these, _)| these.len()) {
        return Some((these.clone(), fee));
    }
    held.sort_by_key(|these| Reverse(total(these)));
    let mut taken = vec![];
    held.into_iter().zip(1..).find_map(|(these, addresses)| {
        taken.extend(these);
        pays(&taken, addresses).map(|fee| (taken.clone(), fee))
    })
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
/// take, with `open` public bytes, at `scale` times the floor (`Ledger::scale`), and that fee. A locked note is left
/// out: a saved note is spent on purpose. `None` if they hold too little.
#[must_use]
pub fn choose<'a>(
    notes: impl IntoIterator<Item = &'a Coin>,
    pays: usize,
    amount: u64,
    open: usize,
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
            let (fee, coins) = (fee_at(count, pays, open, scale)?, &these[..count]);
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
        let only = tx.t_inputs.is_empty() && tx.t_outputs.is_empty() && tx.bond.is_none();
        let pool = tx.shielded().then_some(tx.pool);
        Sent {
            key: tx.nullifiers.first().copied().unwrap_or_else(|| tx.id()),
            at,
            pool,
            ends: None,
            aged: pool.filter(|_| !only).and_then(|pool| Some(money::OPENINGS.get(pool as usize)?.1)),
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
    /// The addresses the change of public payments goes to, `keys::t_address` of each index from `CHANGE`, each used
    /// once: the wallet adds to them as they are used ([`Ledger::next`]).
    pub change_addrs: Vec<TAddr>,
    /// How many of `change_addrs` the wallet has sent change to, mined or not.
    pub given: u32,
    /// The unspent transparent coins paid to `t_addrs` and `change_addrs`.
    pub public: Vec<Public>,
    /// Commitments still looked for, each at its place in the tree: one is dropped when the tree takes it there.
    /// What a disclosure shows is checked so. Not kept in a saved view.
    pub sought: Vec<(u64, Digest)>,
    /// The secrets that claims of locked transparent coins showed in the blocks taken since this view was made
    /// or read: what `swap-watch` looks in. Not saved.
    pub shown: Vec<[u8; 32]>,
    /// The relays' part of the chain's state, kept as a node keeps it: what the wallet draws its paths from, so no
    /// node chooses them for it, and what the returns of its bonds come out of.
    pub relays: Registry,
    /// The returns of bonds that come to this wallet, each with its entry and which of the two it is, from the posting
    /// that sealed it until it is minted. Its value is the one posted: the chain gives the one minted.
    pub returns: Vec<(Entry, u8, Owned)>,
    /// The addresses whose keys sign the changes of the wallet's bonds, `keys::t_address` of each of `BONDS`. Empty
    /// until the wallet sets them.
    pub bond_addrs: Vec<TAddr>,
    /// The unspent coins at `bond_addrs`, put there by a posting: a change of the bond spends one.
    pub signs: Vec<Public>,
    /// Every transparent coin a transaction paid to `t_addrs` or `change_addrs` and every one a transaction spent,
    /// oldest first: what an exchange's calls list (`wallet rpc`).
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

/// The transparent addresses whose keys sign the changes of a wallet's bonds, one a bond, used for nothing else, so
/// bonds name no address the wallet is paid at: far past those an exchange gives out, one a customer from 0 up.
pub const BONDS: std::ops::Range<u32> = 1 << 30..(1 << 30) + 16;

/// The index of the first transparent address that change goes to: far from those given out, so that no one who was
/// given an address is paid a wallet's change.
pub const CHANGE: u32 = 1 << 31;

/// The most change addresses given out past the last one paid: payments that wait, and some never mined.
pub const AHEAD: usize = 32;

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
            change_addrs: vec![],
            given: 0,
            public: vec![],
            sought: vec![],
            shown: vec![],
            relays: Registry::default(),
            returns: vec![],
            bond_addrs: vec![],
            signs: vec![],
            moves: vec![],
            gone: vec![],
            received: vec![],
            busy: VecDeque::new(),
        }
    }

    /// The wallet's own bonds: those whose owner's key and returns are both this wallet's. One with another's returns
    /// was posted by them in its name.
    pub fn bonds(&self) -> impl Iterator<Item = (&Entry, &Held)> {
        let returns = |at: &Entry| self.returns.iter().any(|(entry, ..)| entry == at);
        self.relays.bonds.iter().filter(move |(at, bond)| self.bond_addrs.contains(&bond.owner) && returns(at))
    }

    /// How many of `change_addrs` there are up to the last one a block paid.
    fn paid_to(&self) -> usize {
        let used = self.moves.iter().filter_map(|coin| coin.address.checked_sub(CHANGE)).max();
        used.map_or(0, |last| last as usize + 1)
    }

    /// Which change address a payment made now uses, where the caller knows of `given` given before: one after every
    /// address given, mined or not, and fewer than `AHEAD` past the last one a block paid, so a wallet read back from
    /// its words finds it. With `AHEAD` payments waiting, the last is used again.
    #[must_use]
    pub fn next(&self, given: u32) -> usize {
        let paid = self.paid_to();
        paid.max(self.given.max(given) as usize).min(paid + AHEAD - 1)
    }

    /// Whether the chain may hold change at addresses after `change_addrs`, which were not looked for: a payment uses
    /// one fewer than `AHEAD` past the last paid. Of a wallet read back from its words alone, as one that pays keeps
    /// twice as many ahead.
    #[must_use]
    pub fn worn(&self) -> bool {
        self.change_addrs.len() < self.paid_to() + AHEAD
    }

    /// The address of `bond_addrs` that `coin`, one of `signs`, is at.
    #[must_use]
    pub fn signer(&self, coin: &Public) -> Option<&TAddr> {
        self.bond_addrs.get(coin.address.checked_sub(BONDS.start)? as usize)
    }

    /// Each relay registered now with its bond's owner and the height its name has been registered since
    /// (`coinbase::Held::since`): what a first relay's age and group are read from.
    #[must_use]
    pub fn since(&self) -> Vec<([u8; 32], TAddr, u64)> {
        self.relays.bonds.registered().iter().map(|(_, bond)| (bond.name, bond.owner, bond.since)).collect()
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
        self.relays.bonds.counts()
    }

    /// A view of no blocks yet, or of the release's checkpoint for a wallet born after it, that keeps this one's
    /// transparent addresses of each kind, its list of payments sent, none of them mined, and what they spend: for a
    /// chain that is not the one this view followed.
    #[must_use]
    pub fn again(self, birthday: Option<u64>) -> Ledger {
        let paid = self.paid.into_iter().map(|paid| Paid { mined: None, ..paid }).collect();
        // What was sent may be mined on that chain too, and its anchor's end there is yet to be seen.
        let sent = self.sent.into_iter().map(|sent| Sent { ends: None, ..sent }).collect();
        let (t_addrs, change_addrs, bond_addrs) = (self.t_addrs, self.change_addrs, self.bond_addrs);
        Ledger {
            sent,
            paid,
            t_addrs,
            change_addrs,
            bond_addrs,
            given: self.given,
            ..Ledger::born(self.viewer, birthday)
        }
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
    /// height drawn for it between the next pool's opening and its own sealing, so a wallet's moves do not go
    /// together; and any sealed before at once. The draw is
    /// under `nk`: a move shows its nullifier, and a draw from that alone would tell anyone how late each move
    /// came, which sets a wallet catching up apart from the rest. A note a transaction still
    /// waiting spends is not due again, nor one worth no more than a move's fee.
    #[must_use]
    pub fn due(&self) -> Vec<&Coin> {
        self.movable().filter(|(coin, _)| self.due_at(coin) <= self.end.height).collect()
    }

    /// The height from which the last of the notes a payment cannot spend, of sealed pools, can move, and how many
    /// moves it takes until that one has, one at a time in the order they come due, those of pools not yet sealed
    /// among them: what a person waiting to spend them is told. `None` with
    /// none.
    #[must_use]
    pub fn moved_by(&self) -> Option<(u64, usize)> {
        let older = |coin: &Owned| money::sealed(coin.pool, self.end.height);
        let mut queue: Vec<(u64, bool)> =
            self.movable().map(|(coin, _)| (self.due_at(coin).max(self.end.height), older(coin))).collect();
        queue.sort_by_key(|(at, _)| *at);
        let last = queue.iter().rposition(|(_, older)| *older)?;
        Some((queue[last].0, last + 1))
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

    /// The height from which `coin` is due to move (`Ledger::due`): its drawn height between the opening of the pool
    /// after its own and its own pool's sealing (`money::OPENINGS`), a `PERIOD` at least, or now once that is past; never while its pool
    /// is the newest. A note made in its pool after the next opened (a payment from the pool before keeps its notes
    /// there) is drawn over what is left before the sealing, so it moves while a payment can still spend it; with less
    /// than `LAST` left, in the `PERIOD` after, not close behind the payment that made it. The draw is the note's own,
    /// the same whenever it is asked for.
    fn due_at(&self, coin: &Owned) -> u64 {
        let Some(&(opens, sealed)) = money::OPENINGS.get(coin.pool as usize) else { return u64::MAX };
        let made_after = coin.height >= opens;
        let (from, span) = match sealed.checked_sub(coin.height) {
            // At least a `PERIOD`: an opening sealed at once, as in an emergency, would have every wallet move all its
            // notes in one block, which ties them together by their time.
            _ if !made_after => (opens, (sealed - opens).max(money::PERIOD)),
            Some(left) if left > LAST => (coin.height + 1, left - 1),
            _ => (sealed.max(coin.height + 1), money::PERIOD),
        };
        if from + span <= self.end.height {
            return self.end.height;
        }
        let lot = hash::hash(hash::Tag::Lot, &[&*self.viewer.nk, &coin.nullifier, &coin.pool.to_le_bytes()]);
        from + u64::from_le_bytes(*lot.first_chunk().unwrap_or(&[0; 8])) % span.max(1)
    }

    /// The notes a move may take: in any pool before the newest, however old (no pool closes, spec: "The pool
    /// schedule"), plain, spent by no transaction still waiting, and worth more than a move's fee: a
    /// note that cannot pay it, first among the due, stopped every move behind it.
    pub fn movable(&self) -> impl Iterator<Item = &Coin> {
        let (newest, pays) = (self.newest(), fee_at(1, 0, 0, self.scale()).unwrap_or(u64::MAX));
        let plain =
            move |coin: &Owned| coin.note.lock.is_none() && coin.note.value > pays && self.unsent(&coin.nullifier);
        self.notes.iter().filter(move |(coin, _)| coin.pool < newest && plain(coin))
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

    /// Whether `coin` is change: an output of a payment this wallet sent, as its `rho` shows. A report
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

    /// The notes a payment may spend: in a pool not sealed, and spent by no transaction still waiting. One in a
    /// sealed pool moves first ([`Ledger::due`]): until then it counts as not yet received.
    pub fn free(&self) -> impl Iterator<Item = &Coin> {
        let height = self.end.height;
        self.notes.iter().filter(move |(coin, _)| !money::sealed(coin.pool, height) && self.unsent(&coin.nullifier))
    }

    /// The view as bytes, for the wallet to keep. They hold its notes: [`store`] seals them.
    #[must_use]
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        // Each part wiped, and the whole made at its size: a buffer that grows leaves its old copies.
        let trees: Vec<u8> = self.trees.iter().flat_map(Tree::encode).collect();
        let mut parts = vec![Zeroizing::new(chunk(&trees))];
        let mut put =
            |bytes: &[u8]| parts.push(Zeroizing::new([&(bytes.len() as u64).to_le_bytes()[..], bytes].concat()));
        put(&self.end.encode());
        let paid = self.paid.iter().flat_map(|paid| {
            let numbers = [paid.amount, paid.fee, paid.at, paid.mined.unwrap_or(u64::MAX)].map(u64::to_le_bytes);
            [&paid.nullifier[..], &paid.owner, numbers.as_flattened(), &paid.memo].concat()
        });
        put(&Zeroizing::new(paid.collect::<Vec<_>>()));
        put(&self.maturing.iter().flat_map(|coinbase| chunk(&coinbase.encode())).collect::<Vec<_>>());
        put(self.t_addrs.as_flattened());
        put(&kept(&self.public));
        put(&self.relays.encode());
        put(self.bond_addrs.as_flattened());
        put(&kept(&self.signs));
        put(self.change_addrs.as_flattened());
        put(&self.given.to_le_bytes());
        let moves = self.moves.iter().flat_map(|m| {
            let numbers = [&m.index.to_le_bytes()[..], &m.address.to_le_bytes(), &m.value.to_le_bytes()];
            [&m.tx[..], &numbers.concat(), &m.height.to_le_bytes(), &[u8::from(m.spent)]].concat()
        });
        put(&moves.collect::<Vec<_>>());
        // 1 a shielding, 2 paid in the open.
        put(&self.paid.iter().map(|paid| u8::from(paid.public) | (u8::from(paid.open) << 1)).collect::<Vec<_>>());
        let received = self.received.iter().flat_map(|r| {
            let numbers = [r.position, r.height, r.value].map(u64::to_le_bytes);
            [numbers.as_flattened(), &[u8::from(r.mined)], &r.memo].concat()
        });
        put(&Zeroizing::new(received.collect::<Vec<_>>()));
        put(&self.sent.iter().flat_map(Sent::encode).collect::<Vec<_>>());
        let busy = self.busy.iter().map(|held| u32::try_from(*held).unwrap_or(u32::MAX).to_le_bytes());
        put(busy.collect::<Vec<_>>().as_flattened());
        parts.push(Zeroizing::new(((self.returns.len() * RETURN) as u64).to_le_bytes().to_vec()));
        for (entry, index, coin) in &self.returns {
            let (note, lock) = (&coin.note, note::lock_bytes(coin.note.lock.as_ref()));
            let opening =
                [&entry[..], &[*index], &coin.address.to_le_bytes(), &coin.owner, &coin.r[..], &coin.nullifier];
            let opening = Zeroizing::new(opening.concat());
            let value = note.value.to_le_bytes();
            parts.push(Zeroizing::new([&opening[..], &value, &note.rho, &note.memo, &lock].concat()));
        }
        for (coin, path) in &self.notes {
            let (note, lock) = (&coin.note, note::lock_bytes(coin.note.lock.as_ref()));
            let (place, value) = (coin.position.to_le_bytes(), note.value.to_le_bytes());
            let (pool, height, address) =
                (coin.pool.to_le_bytes(), coin.height.to_le_bytes(), coin.address.to_le_bytes());
            let opening = [
                &pool[..],
                &place,
                &height,
                &address,
                &coin.owner,
                &coin.r[..],
                &coin.nullifier,
                &[u8::from(coin.returned)],
            ];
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
        Some(Ledger { viewer, ..Self::read(b)? })
    }

    fn read(mut b: &[u8]) -> Option<Ledger> {
        let b = &mut b;
        let (trees, frame) = chunked(b)?.as_chunks::<{ tree::ENCODED }>();
        let trees: Vec<Tree> = trees.iter().map(Tree::decode).collect();
        let end = End::decode(chunked(b)?)?;
        let (paid, odd) = chunked(b)?.as_chunks::<PAID>();
        let paid = paid.iter().map(Paid::decode);
        let (mut paid, mut coinbases, mut maturing) = (paid.collect::<Option<Vec<_>>>()?, chunked(b)?, VecDeque::new());
        while !coinbases.is_empty() {
            maturing.push_back(Coinbase::decode(chunked(&mut coinbases)?)?);
        }
        let (t_addrs, part) = chunked(b)?.as_chunks::<{ keys::T_ADDR }>();
        let (t_addrs, public) = (t_addrs.to_vec(), coins_in(chunked(b)?)?);
        let registry = &mut chunked(b)?;
        let relays = Registry::decode(registry).filter(|_| registry.is_empty())?;
        let (bond_addrs, shred) = chunked(b)?.as_chunks::<{ keys::T_ADDR }>();
        let signs = coins_in(chunked(b)?)?;
        let (change_addrs, scrap) = chunked(b)?.as_chunks::<{ keys::T_ADDR }>();
        let given = u32::from_le_bytes(chunked(b)?.try_into().ok()?);
        let (moves, worn) = moves(chunked(b)?)?;
        let received = received(&mut paid, chunked(b)?, chunked(b)?)?;
        let sent = Sent::decode(chunked(b)?)?;
        let (busy, bent) = chunked(b)?.as_chunks::<4>();
        if busy.len() > SEEN || !bent.is_empty() {
            return None;
        }
        let (returns, frayed) = chunked(b)?.as_chunks::<RETURN>();
        let returns = returns.iter().map(|b| read_return(&mut &b[..])).collect::<Option<_>>()?;
        let (coins, left) = b.as_chunks::<COIN>();
        let notes = coins.iter().map(|b| read_coin(&mut &b[..])).collect::<Option<_>>()?;
        let whole = odd.is_empty() && part.is_empty() && left.is_empty();
        let none = Viewer { addresses: vec![], nk: Zeroizing::new([0; 64]), saving: Zeroizing::new([0; 64]) };
        let whole = whole && frame.is_empty() && !trees.is_empty();
        (whole && shred.is_empty() && scrap.is_empty() && frayed.is_empty() && !worn).then_some(Ledger {
            viewer: none,
            trees,
            maturing,
            end,
            notes,
            sent,
            paid,
            t_addrs,
            change_addrs: change_addrs.to_vec(),
            given,
            public,
            sought: vec![],
            shown: vec![],
            relays,
            returns,
            bond_addrs: bond_addrs.to_vec(),
            signs,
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
        // The returns the last block minted go in with this one, so they are read before it changes the registry.
        let returned = self.relays.returned.clone();
        let (height, id) = (header.height, header.id());
        if self.relays.next((height, &id), &block.txs, &block.reports, &block.wrongs).is_none() {
            return false;
        }
        let newest = money::pool_at(header.height);
        if self.trees.len() <= newest as usize {
            self.trees.resize_with(newest as usize + 1, Tree::default);
        }
        let roots = if self.sent.is_empty() { vec![] } else { self.trees.iter().map(Tree::root).collect() };
        let due = self.maturing.len() as u64 == money::MATURITY;
        let matured = self.maturing.pop_front_if(|_| due);
        let mined = matured.as_ref().map_or_default(coinbase::public);
        let mined_at = matured.as_ref().map_or(header.height, |coinbase| coinbase.height);
        let at = newest;
        let matured = matured.map_or_default(|coinbase| coinbase.rewards);
        let matured: Vec<Output> = matured.into_iter().map(|reward| reward.output).collect();
        // In a node's order (`state`): the rewards that mature and the bonds the last block returned to the newest
        // pool, then each transaction's notes to its pool and its moves to the newest.
        let made = block.txs.iter().flat_map(|tx| {
            let moved = tx.moves.iter().map(move |made| (newest, &made.output, header.height));
            tx.outputs.iter().map(|output| (tx.pool, output, header.height)).chain(moved)
        });
        let mut pointed = None;
        let whole = matured.iter().all(|output| self.taken((at, mined_at), output, &mut pointed))
            && returned.iter().all(|ret| self.returned(ret, height))
            && made.into_iter().all(|(pool, output, height)| self.taken((pool, height), output, &mut pointed));
        if !whole {
            return false;
        }
        self.posted(&block.txs);
        let spent: HashSet<&Digest> = block.txs.iter().flat_map(|tx| &tx.nullifiers).collect();
        self.spent(&spent);
        self.notes.retain(|(coin, _)| !spent.contains(&coin.nullifier));
        self.waited(&block, &roots);
        self.mined(&block, &spent);
        let spent = self.spending(&block);
        self.public.retain(|coin| !spent.contains(&(coin.tx, coin.index)));
        self.signs.retain(|coin| !spent.contains(&(coin.tx, coin.index)));
        let signs = transparent(&self.bond_addrs, &block.txs).into_iter();
        self.signs.extend(signs.map(|coin| Public { address: BONDS.start + coin.address, ..coin }));
        let mut paid = transparent(&self.t_addrs, &block.txs);
        let change = transparent(&self.change_addrs, &block.txs).into_iter();
        paid.extend(change.map(|coin| Public { address: CHANGE + coin.address, ..coin }));
        self.moves.extend(paid.iter().map(|coin| {
            let (tx, index, address, value) = (coin.tx, coin.index, coin.address, coin.value);
            Move { tx, index, address, value, height, spent: false }
        }));
        self.public.extend(paid);
        let locked = block.txs.iter().flat_map(|tx| &tx.t_inputs).filter_map(|input| input.locked.as_ref());
        self.shown.extend(locked.filter_map(|locked| locked.secret.ok()));
        // And every shielded `reveal`: a swap's claim shows its secret there, among random bytes.
        self.shown.extend(block.txs.iter().filter(|tx| tx.shielded()).map(|tx| tx.reveal));
        // The treasury's coins that vest at the block, if this is the treasury's wallet.
        let ours = |t_addr: &TAddr| (0u32..).zip(&self.t_addrs).find(|(_, own)| *own == t_addr).map(|(index, _)| index);
        let share = coinbase::vested(header.height).into_iter().filter_map(|((tx, index), coin)| {
            Some(Public { tx, index, address: ours(&coin.t_addr)?, value: coin.value })
        });
        self.public.extend(share);
        // A reward in the open that matures here, if this wallet mined it (`coinbase::public`).
        for ((tx, index), coin) in mined {
            let Some(address) = ours(&coin.t_addr) else { continue };
            self.public.push(Public { tx, index, address, value: coin.value });
        }
        self.maturing.push_back(block.coinbase);
        tree::over(&self.trees.iter().map(Tree::root).collect::<Vec<_>>()) == block.header.tree
    }

    /// Puts `cm` in the tree of `pool`, and follows it there for what the wallet holds. Its place, or `None` if the tree
    /// takes no more.
    fn grown(&mut self, pool: u32, cm: &Digest) -> Option<u64> {
        let tree = self.trees.get_mut(pool as usize)?;
        let position = tree.append(*cm)?;
        self.sought.retain(|sought| *sought != (position, *cm));
        for (coin, path) in self.notes.iter_mut().filter(|(coin, _)| coin.pool == pool) {
            tree::follow(path, coin.position, tree, cm);
        }
        Some(position)
    }

    /// Takes `output`, made at `height`, into the tree of `pool` and, if it is the wallet's, its notes. `pointed` is the
    /// saved note the output before pointed to. Says whether the tree took it.
    fn taken(&mut self, (pool, height): (u32, u64), output: &Output, pointed: &mut Option<Saved>) -> bool {
        let Some(position) = self.grown(pool, &output.cm) else { return false };
        let found = self.viewer.scan([(position, output)]);
        // A pointer counts if the chain holds what it opens, which a saving puts next to it. A note the wallet saved
        // with itself as the backup is found as its own.
        let backed = pointed.take().filter(|saved| saved.cm == output.cm && found.is_empty());
        let backed = backed.and_then(|Saved { note, owner, r, nullifier, .. }| {
            let refund = note.lock.as_ref().map(|lock| lock.refund);
            let address = self.viewer.addresses.iter().position(|(_, tag, _)| Some(*tag) == refund);
            let (address, returned) = (address?.try_into().ok()?, false);
            Some(Owned { pool, position, height, address, owner, note, r, nullifier, returned })
        });
        *pointed = self.viewer.saved(&found).pop();
        let found = found.into_iter().filter(|coin| coin.note.value > 0).map(|coin| Owned { pool, height, ..coin });
        let path = self.trees[pool as usize].path();
        self.notes.extend(found.chain(backed).map(|coin| (coin, path)));
        true
    }

    /// Takes a bond's return the block before minted, as the block at `height` puts it in its pool: the wallet's is a
    /// note like any other from here, at the value the chain gave it. Says whether the tree took it.
    fn returned(&mut self, ret: &Return, height: u64) -> bool {
        let Some(position) = self.grown(ret.pool, &ret.cm) else { return false };
        if let Some(i) = self.returns.iter().position(|(entry, index, _)| (entry, *index) == (&ret.entry, ret.index)) {
            let (.., mut coin) = self.returns.swap_remove(i);
            (coin.pool, coin.position, coin.height, coin.note.value) = (ret.pool, position, height, ret.value);
            coin.returned = true;
            let path = self.trees[ret.pool as usize].path();
            self.notes.push((coin, path));
        }
        true
    }

    /// Finds the returns to this wallet among the bonds `txs` post, and forgets those of entries now gone.
    fn posted(&mut self, txs: &[Tx]) {
        for tx in txs {
            let Some(tx::Bond::Post { returns, .. }) = &tx.bond else { continue };
            let sealed = (0u8..).zip(returns.iter());
            let found = sealed.flat_map(|(index, ret)| {
                self.viewer.scan([(0, &ret.output)]).into_iter().map(move |coin| (tx.id(), index, coin))
            });
            let found: Vec<_> = found.collect();
            self.returns.extend(found);
        }
        let (bonds, minted) = (&self.relays.bonds, &self.relays.returned);
        self.returns.retain(|(at, ..)| bonds.get(at).is_some() || minted.iter().any(|ret| ret.entry == *at));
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
        for coin in &self.public {
            let Some(tx) = by.get(&(coin.tx, coin.index)) else { continue };
            let (index, address, value) = (coin.index, coin.address, coin.value);
            self.moves.push(Move { tx: *tx, index, address, value, height, spent: true });
        }
        self.gone.retain(|(at, _)| at + peer::ENDS > height);
        self.gone.extend(by.keys().map(|coin| (height, *coin)));
        by.into_keys().collect()
    }
}

/// Transparent coins as a saved view lists them.
fn kept(coins: &[Public]) -> Vec<u8> {
    let each = coins.iter().flat_map(|coin| {
        [&coin.tx[..], &coin.index.to_le_bytes(), &coin.address.to_le_bytes(), &coin.value.to_le_bytes()].concat()
    });
    each.collect()
}

/// The transparent coins [`kept`] wrote.
fn coins_in(b: &[u8]) -> Option<Vec<Public>> {
    let (coins, torn) = b.as_chunks::<PUBLIC>();
    let coins = coins.iter().map(|b| {
        let b = &mut &b[..];
        let (tx, index, address) = (*take(b)?, u32::from_le_bytes(*take(b)?), u32::from_le_bytes(*take(b)?));
        Some(Public { tx, index, address, value: u64::from_le_bytes(*take(b)?) })
    });
    coins.collect::<Option<_>>().filter(|_| torn.is_empty())
}

/// A bond's return as [`Ledger::encode`] wrote it.
fn read_return(b: &mut &[u8]) -> Option<(Entry, u8, Owned)> {
    let (entry, [index], address) = (*take(b)?, *take::<1>(b)?, u32::from_le_bytes(*take(b)?));
    let (owner, r, nullifier) = (*take(b)?, Zeroizing::new(*take(b)?), *take(b)?);
    let (value, rho, memo) = (u64::from_le_bytes(*take(b)?), *take(b)?, *take(b)?);
    let lock = if b.iter().all(|byte| *byte == 0) { None } else { Some(note::lock_from(b)?) };
    let note = Note { value, rho, memo, lock };
    let (pool, position, height, returned) = (0, 0, 0, true);
    Some((entry, index, Owned { pool, position, height, address, owner, note, r, nullifier, returned }))
}

/// A note of the wallet's as [`Ledger::encode`] wrote it, with its path.
fn read_coin(b: &mut &[u8]) -> Option<Coin> {
    let pool = u32::from_le_bytes(*take(b)?);
    let (position, height) = (u64::from_le_bytes(*take(b)?), u64::from_le_bytes(*take(b)?));
    let address = u32::from_le_bytes(*take(b)?);
    let (owner, r, nullifier) = (*take(b)?, Zeroizing::new(*take(b)?), *take(b)?);
    let returned = take::<1>(b)?[0] == 1;
    let path = *take::<{ DEPTH * 64 }>(b)?.as_chunks().0.first_chunk()?;
    let (value, rho, memo) = (u64::from_le_bytes(*take(b)?), *take(b)?, *take(b)?);
    let lock = if b.iter().all(|byte| *byte == 0) { None } else { Some(note::lock_from(b)?) };
    let note = Note { value, rho, memo, lock };
    Some((Owned { pool, position, height, address, owner, note, r, nullifier, returned }, path))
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
const ASKED: usize = 16;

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
    /// The relays a question may go by besides the path's first, each apart from it (`peer::apart`): one unanswered
    /// for `SLOW` is asked once more by the first and two of these drawn anew.
    pub others: Vec<Notice>,
    /// Whether an answer is coming on the stream within a time, read with none of it taken ([`arrives`]): `None`
    /// asks each question once.
    pub arrives: Option<fn(&S, Duration) -> io::Result<bool>>,
    /// When the link to the first relay stood and when the path was last drawn, as Unix times, for the times each
    /// question tells.
    #[cfg(feature = "ask-times")]
    pub stood: (f64, f64),
    /// The secret each packet's randomness is drawn from, with the packets wrapped so far.
    lot: Zeroizing<Digest>,
    asked: u64,
    /// The protocol the node said it runs, 0 until it says.
    protocol: u32,
    /// The relays registered on the chain as the wallet followed it: when there are three or more with notices,
    /// a payment goes by three of them, drawn here, and not by the node's peers.
    pub relays: Bonds,
    /// The relays' notices the node gave as the wallet followed it, which a payment's path is drawn from: asked for
    /// again just before sending, they would tell the node a payment goes now.
    pub notices: Vec<Notice>,
    /// Each registered relay with its bond's owner and the height its name has been registered since, as the wallet
    /// followed the chain ([`Ledger::since`]): how old a relay is and whose, for the first relay's draw ([`first`]).
    pub since: Vec<([u8; 32], TAddr, u64)>,
    /// The height the wallet followed the chain to: the first relay's age is reckoned at it.
    pub height: u64,
    /// The first relays this wallet keeps ([`kept_firsts`]), in the order they are tried; with none, each path's first is
    /// drawn anew.
    pub firsts: Vec<[u8; 32]>,
    /// The SOCKS5 proxy a link to the first relay goes by, if the wallet's links do.
    pub proxy: Option<String>,
    /// The names of the relays the last transaction sent went by, in order; none if it went by the node.
    pub by: Vec<[u8; 32]>,
    /// Whether a transaction goes to the node as it is, not by relays: only when the one sending asked for it
    /// (`wallet --direct`).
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

/// The state a wallet with no notes has after the checkpoint block, as `wallet checkpoint` writes it: on the public
/// test network the file the release carries, empty elsewhere until a release sets one.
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
/// [`UNDER`] below the last as `viewer` sees it, the chain's total work at the last, and the state there, which every
/// view of the chain shares. The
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
) -> io::Result<(Ledger, u128, Zeroizing<Vec<u8>>)> {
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
    Ok((there, whole.end.total, state))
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
/// `NotConnected` if the relay cannot be reached and nothing was written to it; `ResourceBusy` if it has no room for the
/// packet, which then is on no way; another error if the link ends after the packet went, which may be on its way.
pub fn hand(place: std::net::SocketAddr, proxy: Option<&str>, packet: Vec<u8>, randomness: Digest) -> io::Result<()> {
    let reached = || -> io::Result<Node<TcpStream>> {
        let stream = match proxy {
            Some(proxy) => link::proxied(proxy, &place.to_string())?,
            None => TcpStream::connect_timeout(&place, Duration::from_secs(30))?,
        };
        stream.set_read_timeout(Some(Duration::from_secs(60)))?;
        let mut first = Node::connect(stream, randomness)?;
        // A client, not a peer: a relay whose places for peers from this part of the network are full still takes
        // it, so a few nodes in one home or provider do not stop its payments (`node`'s `GROUP`).
        first.seal.send(&mut first.stream, &Message::Client.encode())?;
        Ok(first)
    };
    let mut first = reached().map_err(|e| Error::new(ErrorKind::NotConnected, e))?;
    first.seal.send(&mut first.stream, &Message::Packet(packet).encode())?;
    let held = first.ask(&Message::GetBlock([0; 64]), |answer| match answer {
        Message::Missing(_) => Some(true),
        Message::Refused([0, ..], _) => Some(false),
        _ => None,
    })?;
    if held { Ok(()) } else { Err(ErrorKind::ResourceBusy.into()) }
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
            others: vec![],
            arrives: None,
            #[cfg(feature = "ask-times")]
            stood: (0.0, 0.0),
            lot,
            asked: 0,
            protocol: 0,
            relays: Bonds::default(),
            notices: vec![],
            since: vec![],
            height: 0,
            firsts: vec![],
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
    /// key) by the signature over the link's name every node sends first: one in the middle of the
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
    /// node does not have that block. The relays' notices come in the same answer and are kept: through a path each
    /// question is a round trip by three relays, and asking them apart doubled a level wallet's wait to pay.
    ///
    /// # Errors
    /// If the stream fails.
    pub fn behind(&mut self, ledger: &Ledger) -> io::Result<Option<usize>> {
        // Bare: only how many there are is wanted, not each Monero block.
        let mut answers = self.fetch(&[Message::GetBare(vec![ledger.end.id]), Message::GetRelays])?.into_iter();
        let Some(Message::Headers(headers)) = answers.next() else { return Ok(None) };
        if let Some(Message::Relays(notices)) = answers.next() {
            self.notices = notices;
        }
        let follows = headers.first().is_none_or(|first| first.prev == ledger.end.id);
        Ok((follows && !peer::full(&headers)).then_some(headers.len()))
    }

    /// The place the node sees this computer at, with `port`, and whether a connection the node made to it there was
    /// taken: whether a relay at that port could be reached from outside.
    ///
    /// # Errors
    /// If the stream fails or no answer comes in time: a node of a build before the question drops the link.
    pub fn reach(&mut self, port: u16) -> io::Result<(std::net::SocketAddr, bool)> {
        self.ask(&Message::Reach(port), |answer| match answer {
            Message::Reached(place, open) => Some((place, open)),
            _ => None,
        })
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
        for asks in asks.chunks(ASKED) {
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

    /// `asks` wrapped for the path, and the answers its last sends back, which only this end can open. Unanswered for
    /// `SLOW`, they go once more by the same first relay and two others drawn anew, which stand as the path from
    /// then on, and the first answer to come whole is taken: a stalled relay stalls one way, not the following.
    fn through(&mut self, asks: &[Message]) -> io::Result<Vec<Message>> {
        let mut tries = vec![self.by_path(asks)?];
        let answered = self.answered(asks, &mut tries);
        #[cfg(feature = "ask-times")]
        for asked in &tries {
            asked.tell(self.stood.0);
        }
        answered
    }

    /// The answers to the questions `tries` sent, asking again once the first is `SLOW`.
    fn answered(&mut self, asks: &[Message], tries: &mut Vec<Asked>) -> io::Result<Vec<Message>> {
        let (asked, mut again) = (std::time::Instant::now(), self.arrives.filter(|_| !self.others.is_empty()));
        loop {
            // Waited for with none of it taken, so a stall that ends the wait leaves no message half read.
            if let Some(arrives) = again.filter(|_| !tries[0].asking.begun())
                && !arrives(&self.stream, SLOW.saturating_sub(asked.elapsed()))?
            {
                again = None;
                if let Some(path) = self.redrawn() {
                    self.path = path;
                    tries.push(self.by_path(asks)?);
                }
                continue;
            }
            let (at, said) = match self.heard()? {
                Some(said @ Message::Back(back, ..))
                    if let Some(at) = tries.iter().position(|of| of.asking.id() == back) =>
                {
                    (at, said)
                }
                #[cfg(feature = "ask-times")]
                Some(Message::Back(back, ..)) => {
                    eprintln!("ASKTIMES late {back} {:.2}", unix());
                    timely(asked)?;
                    continue;
                }
                _ => {
                    timely(asked)?;
                    continue;
                }
            };
            // A chunk no honest path sends puts that way out; the question fails once no way is left.
            match tries[at].take(said) {
                Ok(Some(answers)) => return Ok(answers),
                Ok(None) => {}
                Err(e) => {
                    tries[at].faulty = true;
                    if tries.iter().all(|of| of.faulty) {
                        return Err(e);
                    }
                }
            }
        }
    }

    /// Sends `asks` wrapped for the path as it stands.
    fn by_path(&mut self, asks: &[Message]) -> io::Result<Asked> {
        self.asked += 1;
        let lot = hash(Tag::Route, &[&self.lot[..], &self.asked.to_le_bytes()]);
        let (asking, packet) = peer::Asking::new(&self.path, asks, &lot).ok_or(ErrorKind::InvalidData)?;
        self.seal.send(&mut self.stream, &packet.encode())?;
        Ok(Asked {
            asking,
            faulty: false,
            #[cfg(feature = "ask-times")]
            times: Times {
                path: self.path.iter().map(|(name, _)| *name).collect(),
                drawn: self.stood.1,
                left: unix(),
                came: None,
            },
        })
    }

    /// The path's first relay, a middle the stalled path did not have, and a last other than the stalled path's
    /// middle; `None` if no such two are known. So the second shares no link with the first, either way, and no relay
    /// sees both ends across the two: the stalled middle, which knew the first relay, never takes the last place, where
    /// the question is read, and the last may stay last, where it learns nothing new.
    fn redrawn(&mut self) -> Option<Vec<route::Hop>> {
        let named = |notice: &Notice| keys::node_name(&notice.key);
        let [first, stalled, last] = <[route::Hop; 3]>::try_from(self.path.clone()).ok()?;
        let lot = |of: &[u8]| -> [u8; 32] {
            let lot = hash(Tag::Route, &[&self.lot[..], &self.asked.to_le_bytes(), b"again", of]);
            std::array::from_fn(|i| lot[i])
        };
        let (for_middle, for_last) = (lot(b"middle"), lot(b"last"));
        let [middle, end] = again(&self.others, &self.since, (stalled.0, last.0), &for_middle, &for_last)?;
        #[cfg(feature = "ask-times")]
        {
            self.stood.1 = unix();
        }
        Some(vec![first, (named(&middle), middle.route), (named(&end), end.route)])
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
        let (id, private) = (tx.id(), tx.shielded());
        let stem = Message::Stem(Box::new(tx), nonce).encode();
        self.by.clear();
        // By three relays the chain registers, drawn by the wallet and joined by it: no node it talks to picks the
        // path, and a key no bond stands for is no relay. There is no quiet second way: a path the node named could
        // be its own, and a transaction sent to it as it is ties the payment to this wallet's address.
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
        // A first relay that has no room for it, or is not reached, took nothing: another path is drawn without it.
        let mut passed = vec![];
        loop {
            let tries = u8::try_from(passed.len()).unwrap_or(u8::MAX);
            let lot = hash(Tag::Route, &[&randomness, b"first", &[tries]])[..32].try_into().unwrap_or(randomness);
            let path = self.drawn_but(&lot, &passed)?;
            match went(&path, &stem, private, &lot, self.proxy.as_deref()) {
                Err(e) if untaken(&e) && passed.len() + 1 < FIRSTS => passed.push(keys::node_name(&path[0].key)),
                Err(e) if untaken(&e) => return Err(Error::other(format!("{UNTAKEN} ({e})"))),
                Err(e) => return Err(e),
                Ok(()) => {
                    self.by = path.iter().map(|notice| keys::node_name(&notice.key)).collect();
                    return Ok(());
                }
            }
        }
    }

    /// Three registered relays, drawn at random from the notices the node gave as the wallet followed it that the
    /// chain stands behind, the first by its age ([`first`]). An error if there are not three.
    ///
    /// # Errors
    /// [`UNWRAPPED`] if no such three are known.
    pub fn drawn(&mut self, randomness: &[u8; 32]) -> io::Result<Vec<Notice>> {
        self.drawn_but(randomness, &[])
    }

    /// As [`Node::drawn`], with none of the relays named `but`.
    fn drawn_but(&self, randomness: &[u8; 32], but: &[[u8; 32]]) -> io::Result<Vec<Notice>> {
        let mut notices = backed(self.notices.clone(), &self.relays);
        notices.retain(|notice| !but.contains(&keys::node_name(&notice.key)));
        let path = first(notices, &self.firsts, &self.since, self.height, randomness);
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
/// How long a question by relays waits for the first of its answer before it is asked again by another way.
const SLOW: Duration = Duration::from_secs(3);

/// Whether bytes from the other end arrive on `stream` within `within`, none of them taken: a wait that a stalled
/// answer ends without leaving half a message read.
///
/// # Errors
/// If the stream fails or the other end closed it.
pub fn arrives(stream: &TcpStream, within: Duration) -> io::Result<bool> {
    let before = stream.read_timeout()?;
    stream.set_read_timeout(Some(within.max(Duration::from_millis(1))))?;
    let peeked = stream.peek(&mut [0]);
    stream.set_read_timeout(before)?;
    match peeked {
        Ok(0) => Err(ErrorKind::UnexpectedEof.into()),
        Ok(_) => Ok(true),
        Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => Ok(false),
        Err(e) => Err(e),
    }
}

/// One asking of a question by one path: what opens its answer, and what of it came.
struct Asked {
    asking: peer::Asking,
    faulty: bool,
    #[cfg(feature = "ask-times")]
    times: Times,
}

impl Asked {
    /// Takes what the first relay said of this question's answer ([`peer::Asking::take`]): nothing more once the way
    /// was found faulty.
    fn take(&mut self, said: Message) -> io::Result<Option<Vec<Message>>> {
        if self.faulty {
            return Ok(None);
        }
        #[cfg(feature = "ask-times")]
        {
            let now = unix();
            self.times.came = Some((self.times.came.map_or(now, |(first, _)| first), now));
        }
        self.asking.take(said)
    }

    /// One line on standard error, its first word in no other: the relays in path order, when they were drawn, when
    /// the link to the first stood, when the question left and when its answer's first and last chunk came, as Unix
    /// times, or `-` for what did not come.
    #[cfg(feature = "ask-times")]
    fn tell(&self, stood: f64) {
        let hex = |name: &route::Name| {
            name.iter().fold(String::new(), |mut text, byte| {
                let _ = std::fmt::Write::write_fmt(&mut text, format_args!("{byte:02x}"));
                text
            })
        };
        let names: Vec<String> = self.times.path.iter().map(hex).collect();
        let (first, last) = self
            .times
            .came
            .map_or(("-".into(), "-".into()), |(first, last)| (format!("{first:.2}"), format!("{last:.2}")));
        let Times { drawn, left, .. } = self.times;
        eprintln!(
            "ASKTIMES {} {} drawn {drawn:.2} stood {stood:.2} left {left:.2} first {first} last {last}",
            self.asking.id(),
            names.join(" ")
        );
    }
}

/// What [`Asked::tell`] tells.
#[cfg(feature = "ask-times")]
struct Times {
    path: Vec<route::Name>,
    drawn: f64,
    left: f64,
    came: Option<(f64, f64)>,
}

/// Now, as a Unix time.
#[cfg(feature = "ask-times")]
#[must_use]
pub fn unix() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0.0, |since| since.as_secs_f64())
}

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

/// Why a transaction was not sent: no first relay offered it had room, or none was reached; nothing left this machine.
/// It starts `relays:`, so its notes are free again at once.
pub const UNTAKEN: &str = "relays: no first relay offered the payment took it, so it was not sent";

/// What a payment ends with when the first relay of its path did not answer as it should. The payment left this
/// machine and may go through: its notes are kept as sent. It starts `relay:`, for a program reading it.
pub const REFUSED: &str = "relay: the first relay did not answer as it should, so the payment may have been sent; \
    its notes wait as sent, and it is sent again or let go once its wait is out";

/// Hands `message` to the first of `path`, wrapped for its three; a `private` one waits at each, among others, and one
/// in the open goes at once, with nothing to hide.
fn went(path: &[Notice], message: &[u8], private: bool, randomness: &[u8; 32], proxy: Option<&str>) -> io::Result<()> {
    let keys: Vec<route::Hop> = path.iter().map(|notice| (keys::node_name(&notice.key), notice.route)).collect();
    let mut count = 100_u8;
    let fresh = || {
        count += 1;
        hash(Tag::Route, &[randomness, &[count]])[..32].try_into().unwrap_or([0; 32])
    };
    let seed = hash(Tag::Route, &[randomness, b"waits"])[..32].try_into().unwrap_or([0; 32]);
    let waits = if private { route::waits(&seed).to_vec() } else { vec![] };
    let (packet, _) = route::wrap(&keys, &waits, message, route::Kind::Packet, fresh).ok_or(ErrorKind::InvalidData)?;
    let link = hash(Tag::Route, &[randomness, b"link"]);
    hand(path[0].place, proxy, packet, link)
        .map_err(|e| if untaken(&e) { e } else { Error::other(format!("{REFUSED} ({e})")) })
}

/// Whether the first relay took nothing: it had no room, or it was not reached and nothing was written to it.
fn untaken(e: &Error) -> bool {
    matches!(e.kind(), ErrorKind::ResourceBusy | ErrorKind::NotConnected)
}

/// The most first relays a payment is offered to before it is given up as not sent.
pub const FIRSTS: usize = 3;

/// Sends a packet that holds no payment as a private payment goes: by three of `notices` the chain stands behind, of
/// its size, held at each as long. Only the last of the three can tell, and it drops it; with one on its way now and
/// then, a payment among them is not told by its coming. The first is a payment's ([`first`]): of those `kept`, or
/// drawn from `since` at `height`, and the next when one takes nothing, [`FIRSTS`] at most.
///
/// # Errors
/// If there are not three relays for a path, or the first is not reached or has no room.
pub fn cover(
    notices: Vec<Notice>,
    relays: &Bonds,
    kept: &[[u8; 32]],
    since: &[([u8; 32], TAddr, u64)],
    height: u64,
    randomness: &[u8; 32],
    proxy: Option<&str>,
) -> io::Result<()> {
    // A first relay that takes nothing is passed over as a payment's is, so the cover goes where the payments go: a
    // reserve that saw payments and no cover would know each packet it got for one.
    let (notices, mut passed) = (backed(notices, relays), vec![]);
    loop {
        let open = notices.iter().filter(|notice| !passed.contains(&keys::node_name(&notice.key))).cloned();
        let path = first(open.collect(), kept, since, height, randomness);
        if path.len() < 3 {
            return Err(ErrorKind::NotFound.into());
        }
        // More than the size under a private payment's holds, so the packet takes that of a payment.
        match went(&path, &vec![0; route::SIZES[1]], true, randomness, proxy) {
            Err(e) if untaken(&e) && passed.len() + 1 < FIRSTS => passed.push(keys::node_name(&path[0].key)),
            sent => return sent,
        }
    }
}

/// The notices among `notices` that the chain stands behind, one for each relay: its bond is live among `bonds` under
/// the key's name, and the key signed the notice.
#[must_use]
pub fn backed(notices: Vec<Notice>, bonds: &Bonds) -> Vec<Notice> {
    let backed = |notice: &Notice| {
        let name = keys::node_name(&notice.key);
        bonds.get(&notice.bond).is_some_and(|bond| bond.live() && bond.name == name)
            && keys::notice_verify(&notice.key, &notice.signed(), &notice.signature)
    };
    let mut good: Vec<Notice> = notices.into_iter().filter(backed).collect();
    good.sort_by_key(|notice| keys::node_name(&notice.key));
    good.dedup_by_key(|notice| keys::node_name(&notice.key));
    good
}

/// A path of three of `notices`, which bonds stand behind, drawn by `randomness`. The first sees this computer's
/// address: a wallet that keeps its first relays goes by the first of `kept` that has a notice, and with none of them
/// draws no other, since whoever can cut its line to them would otherwise make it draw until it drew theirs. One that
/// keeps none draws it from relays registered (`since`: each one's name, owner and height) for two pay periods at
/// `height`, or, while
/// fewer than three groups have, from those registered by the least height at which the relays then registered are
/// three groups: a relay bonded later is never first until it ages. A group is drawn evenly, then one of its relays:
/// relays of one owner or one part of the network are one group, so a party counts once however many relays it puts in
/// one place. The other two are drawn by [`draw`].
#[must_use]
pub fn first(
    mut notices: Vec<Notice>,
    kept: &[[u8; 32]],
    since: &[([u8; 32], TAddr, u64)],
    height: u64,
    randomness: &[u8; 32],
) -> Vec<Notice> {
    if !kept.is_empty() {
        let named = |name: &[u8; 32]| notices.iter().position(|notice| keys::node_name(&notice.key) == *name);
        let Some(at) = kept.iter().find_map(named) else { return Vec::new() };
        let first = notices.swap_remove(at);
        return onward(first, notices, since, randomness);
    }
    let ages: Vec<Option<u64>> = notices
        .iter()
        .map(|notice| keys::node_name(&notice.key))
        .map(|name| since.iter().find(|(of, ..)| *of == name).map(|(.., since)| *since))
        .collect();
    let by = |cutoff: u64| -> Vec<usize> {
        (0..notices.len()).filter(|at| ages[*at].is_some_and(|age| age <= cutoff)).collect()
    };
    let groups_of = |members: &[usize]| grouped(&members.iter().map(|at| &notices[*at]).collect::<Vec<_>>(), since);
    // Each prefix is grouped among itself alone: a relay registered later can join none of its groups, so it cannot
    // move the cutoff by bridging two early ones.
    let mut heights: Vec<u64> = ages.iter().flatten().copied().collect();
    heights.sort_unstable();
    heights.dedup();
    let third = heights.into_iter().find(|at| {
        let mut groups = groups_of(&by(*at));
        groups.sort_unstable();
        groups.dedup();
        groups.len() >= 3
    });
    let may = by(third.map_or(u64::MAX, |third| third.max(height.saturating_sub(2 * money::WEEK))));
    // The admitted alone are grouped for the draw, so no relay left out joins two of their groups into one.
    let groups = groups_of(&may);
    let mut drawn = groups.clone();
    drawn.sort_unstable();
    drawn.dedup();
    let lot = hash(Tag::Route, &[randomness, b"first"]);
    let number = |from: usize| u64::from_le_bytes(std::array::from_fn(|at| lot[from + at]));
    let Some(group) = drawn.get(usize::try_from(number(0) % drawn.len().max(1) as u64).unwrap_or(0)) else {
        return Vec::new();
    };
    let members: Vec<usize> = may.iter().zip(&groups).filter(|(_, of)| *of == group).map(|(at, _)| *at).collect();
    let at = members[usize::try_from(number(8) % members.len() as u64).unwrap_or(0)];
    let first = notices.swap_remove(at);
    onward(first, notices, since, randomness)
}

/// `first`, then two of `notices` apart from it drawn by [`draw`].
fn onward(
    first: Notice,
    mut notices: Vec<Notice>,
    since: &[([u8; 32], TAddr, u64)],
    randomness: &[u8; 32],
) -> Vec<Notice> {
    notices.retain(|notice| apart(notice, &first, since));
    let mut path = vec![first];
    path.extend(draw(notices, 2, since, randomness));
    path
}

/// First relays a wallet keeps: one in use and two in reserve, as Tor keeps its guards.
pub const KEPT: usize = 3;
/// How long a wallet keeps a first relay from when it drew it: 60 days.
pub const TERM: u64 = 60 * 86_400;

/// The first relays a wallet keeps at `now`, each its name and when it was drawn: `kept` less those past their
/// [`TERM`] or that the chain no longer registers (`since`), never one for being down, then new ones drawn among
/// `notices` as [`first`] draws at `height`, each of another owner than those kept and apart from those that have a
/// notice, until there are
/// [`KEPT`]. The time drawn is moved back by up to a tenth of the term, so what is kept does not say when the wallet
/// first ran.
#[must_use]
pub fn kept_firsts(
    mut kept: Vec<([u8; 32], u64)>,
    notices: &[Notice],
    since: &[([u8; 32], TAddr, u64)],
    height: u64,
    now: u64,
    randomness: &[u8; 32],
) -> Vec<([u8; 32], u64)> {
    kept.retain(|(name, drawn)| now < drawn.saturating_add(TERM) && since.iter().any(|(of, ..)| of == name));
    kept.truncate(KEPT);
    let owner = |name: &[u8; 32]| since.iter().find(|(of, ..)| of == name).map(|(_, owner, _)| *owner);
    while kept.len() < KEPT {
        let had = |notice: &Notice| kept.iter().any(|(name, _)| *name == keys::node_name(&notice.key));
        let held: Vec<&Notice> = notices.iter().filter(|notice| had(notice)).collect();
        // A kept relay with no notice now is still kept apart from by its owner, which the chain names.
        let owners: Vec<TAddr> = kept.iter().filter_map(|(name, _)| owner(name)).collect();
        let free = |notice: &&Notice| owner(&keys::node_name(&notice.key)).is_none_or(|of| !owners.contains(&of));
        let open = notices.iter().filter(|notice| !had(notice) && held.iter().all(|one| apart(notice, one, since)));
        let open = open.filter(free);
        let lot = hash(Tag::Route, &[randomness, b"kept", &[u8::try_from(kept.len()).unwrap_or(0)]]);
        let lot: [u8; 32] = lot[..32].try_into().unwrap_or(*randomness);
        let Some(drawn) = first(open.cloned().collect(), &[], since, height, &lot).into_iter().next() else { break };
        let back = u64::from_le_bytes(std::array::from_fn(|at| lot[at])) % (TERM / 10);
        kept.push((keys::node_name(&drawn.key), now.saturating_sub(back)));
    }
    kept
}

/// Each of `notices`' group, as the least index of the relays it is joined to: by one owner among `registered`, or
/// one part of the network (`peer::group`), through any chain of such links.
fn grouped(notices: &[&Notice], registered: &[([u8; 32], TAddr, u64)]) -> Vec<usize> {
    let marks: Vec<Vec<Vec<u8>>> = notices
        .iter()
        .map(|notice| {
            let name = keys::node_name(&notice.key);
            let owner =
                registered.iter().find(|(of, ..)| *of == name).map(|(_, owner, _)| [&b"owner"[..], owner].concat());
            let place =
                (!notice.place.ip().is_loopback()).then(|| [&b"place"[..], &peer::group(&notice.place)].concat());
            [owner, place].into_iter().flatten().collect()
        })
        .collect();
    let mut groups: Vec<usize> = (0..notices.len()).collect();
    loop {
        let mut least: HashMap<&[u8], usize> = HashMap::new();
        for (marks, group) in marks.iter().zip(&groups) {
            for mark in marks {
                least.entry(mark).and_modify(|least| *least = (*least).min(*group)).or_insert(*group);
            }
        }
        let next: Vec<usize> = marks
            .iter()
            .zip(&groups)
            .map(|(marks, group)| marks.iter().fold(*group, |g, mark| g.min(least[&mark[..]])))
            .collect();
        if next == groups {
            return groups;
        }
        groups = next;
    }
}

/// `count` of `notices` drawn at random by `randomness`, no two near ([`apart`] by `registered`), or as many as there
/// are.
#[must_use]
pub fn draw(
    mut notices: Vec<Notice>,
    count: u8,
    registered: &[([u8; 32], TAddr, u64)],
    randomness: &[u8; 32],
) -> Vec<Notice> {
    let mut path: Vec<Notice> = vec![];
    for draw in 0..count {
        let lot = hash(Tag::Route, &[randomness, b"draw", &[draw]]);
        notices.retain(|notice| path.iter().all(|on| apart(notice, on, registered)));
        if !notices.is_empty() {
            path.push(notices.swap_remove(usize::from(u16::from_le_bytes([lot[0], lot[1]])) % notices.len()));
        }
    }
    path
}

/// The middle and last of a question's second asking, from `others` (each apart from the first relay): a middle apart
/// from both of the stalled path's relays, `stalled` and `last`, and a last apart from `stalled`, by [`apart`] with
/// the owners in `registered`, so neither one owner nor one part of the network holds both ends across the two
/// askings. `None` if `others` has no such two.
fn again(
    others: &[Notice],
    registered: &[([u8; 32], TAddr, u64)],
    (stalled, last): (route::Name, route::Name),
    for_middle: &[u8; 32],
    for_last: &[u8; 32],
) -> Option<[Notice; 2]> {
    let named = |notice: &Notice| keys::node_name(&notice.key);
    // Whether `notice` is the relay named `name`, or shares its owner or its part of the network.
    let near = |notice: &Notice, name: route::Name| {
        let of = others.iter().find(|other| named(other) == name);
        named(notice) == name || of.is_some_and(|other| !apart(notice, other, registered))
    };
    let on: Vec<Notice> = others.iter().filter(|notice| !near(notice, stalled)).cloned().collect();
    let middle = on.iter().filter(|notice| !near(notice, last)).cloned().collect();
    let middle = draw(middle, 1, registered, for_middle).pop()?;
    let end = on.into_iter().filter(|notice| apart(notice, &middle, registered)).collect();
    let end = draw(end, 1, registered, for_last).pop()?;
    Some([middle, end])
}

/// Whether two relays may share a path: apart by `peer::apart`, and not of one owner, which the chain names for each
/// relay registered (`registered`: name, owner, height), so no owner holds two places of one path.
#[must_use]
pub fn apart(a: &Notice, b: &Notice, registered: &[([u8; 32], TAddr, u64)]) -> bool {
    let owner = |notice: &Notice| {
        let name = keys::node_name(&notice.key);
        registered.iter().find(|(of, ..)| *of == name).map(|(_, owner, _)| *owner)
    };
    peer::apart(a, b) && (owner(a).is_none() || owner(a) != owner(b))
}

/// The note `value` moved to the newest pool by a transaction whose first nullifier is `nf`, back to `own`.
fn moved(value: u64, nf: &Digest, own: &Address, randomness: [u8; 32]) -> tx::Minted {
    let note = Note { value, rho: tx::moved_rho(nf, 0), memo: [0; MEMO], lock: None };
    let (output, inner, inner2) = note::seal(&note, own, randomness);
    tx::Minted { value, inner, inner2, output }
}

/// `bond` as `tx` posts it, its returns sealed to `own` at the value posted: what each is minted at the chain says.
/// Its owner's keys beside it sign it once the transaction is whole ([`funded`]).
fn posted(seed: &Seed, bond: Posting, tx: &Tx, own: &Address, randomness: [u8; 32]) -> Option<(tx::Bond, keys::Spend)> {
    let Posting { claim, address, value } = bond;
    let owner = keys::transparent(seed, address);
    let sealed = |index| {
        let note = Note { value, rho: tx::Bond::rho(tx, index)?, memo: [0; MEMO], lock: None };
        let (output, inner, inner2) = note::seal(&note, own, randomness);
        Some(tx::Minted { value, inner, inner2, output })
    };
    Some((tx::Bond::post(claim, &owner, [sealed(0)?, sealed(1)?]), owner))
}

/// The proof's input `i` where a payment spends fewer notes than its shape: a note of value 0 of the wallet's address
/// `own`. It is not in the tree, so its `rho` and `r` are whatever the spender likes: drawn under `nk` from `first`, the
/// first thing the payment spends, and its place. Made again from the same, the payment shows the same nullifiers;
/// drawn anew, those that changed would be the notes of value 0, and the rest the count of real ones.
fn dummy(own: &Address, nk: &Digest, first: &Digest, i: u32) -> Input {
    let filler = |what: &[u8]| hash(Tag::Rho, &[what, nk, first, &i.to_le_bytes()]);
    Input {
        note: Note { value: 0, rho: filler(b"dummy rho"), memo: [0; note::MEMO], lock: None },
        owner: own.owner,
        r: Zeroizing::new(filler(b"dummy r")),
        position: 0,
        path: [[0; 64]; DEPTH],
        index: 0,
    }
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

/// An eighth of `money::PERIOD`, in blocks: the longest a reward waits to be re-noted, and what has to be left before
/// a pool's sealing for a note made in it after the next opened to move before it.
const LAST: u64 = money::PERIOD / 8;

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
    let Payment { coins, public, to, t_to, fee, swap, save, bond } = pay;
    let locking = match swap {
        Some(Swap::Lock { hash, with, height }) if to.len() == 1 && save.is_none() => Some((hash, with, height)),
        Some(Swap::Lock { .. }) => return None,
        _ => None,
    };
    let beside = [save.map(|(_, value)| value), bond.as_ref().map(|bond| bond.value)].into_iter().flatten();
    let mut paid = to.iter().map(|(_, value, _)| *value).chain(t_to.iter().map(|out| out.value)).chain(beside);
    let paid = paid.try_fold(fee, u64::checked_add)?;
    let t_in = total(public)?;
    let change = coins.iter().try_fold(t_in, |sum, (coin, _)| sum.checked_add(coin.note.value))?.checked_sub(paid)?;
    let (newest, pool) = (money::pool_at(height), coins.first().map_or(money::pool_at(height), |(coin, _)| coin.pool));
    coins.iter().all(|(coin, _)| coin.pool == pool).then_some(())?;
    let wanted = to.len() + 2 * usize::from(save.is_some()) + usize::from(locking.is_some());
    // A payment to no one in the newest pool, a shielding, takes room for every digit (`spread`).
    let spread = wanted == 0 && t_to.is_empty() && bond.is_none() && pool == newest;
    let (ins, outs) = shape(coins.len(), if spread { digits(change).saturating_sub(1) } else { wanted })?;
    let addresses = keys::addresses(seed, once(0).chain(coins.iter().map(|(coin, _)| coin.address)));
    let own = &addresses[0];
    let random = |what: &[u8], i: u32| hash(Tag::Rho, &[what, &randomness, &i.to_le_bytes()]);
    let nk = keys::nk(seed);
    let first = coins.first().map_or_else(|| public.first().map(Public::mark), |(coin, _)| Some(coin.nullifier))?;
    let dummy = |i| dummy(own, &nk, &first, i);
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
    let moving = pool < newest && change > 0 && wanted == 0 && t_to.is_empty() && bond.is_none();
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
        // The very note locked, its memo too, so the pointer opens it.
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
        bond: None,
    };
    let bond = bond.and_then(|bond| posted(seed, bond, &tx, own, randomness));
    let tx = funded(seed, public, tx, bond, randomness);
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

/// `tx` with the transparent `coins` as inputs and the `bond` it posts, each signed by its address's keys over the
/// transaction's ID.
fn funded(
    seed: &Seed,
    coins: &[Public],
    mut tx: Tx,
    bond: Option<(tx::Bond, keys::Spend)>,
    randomness: [u8; 32],
) -> Tx {
    let addresses: BTreeSet<u32> = coins.iter().map(|coin| coin.address).collect();
    let keys: BTreeMap<u32, keys::Spend> = addresses.into_iter().map(|i| (i, keys::transparent(seed, i))).collect();
    let input = |coin: &Public| TInput {
        tx: coin.tx,
        index: coin.index,
        key: *keys[&coin.address].ml_dsa.verification_key.as_ref(),
        other: keys::t_other(&keys[&coin.address]),
        signature: [0; keys::T_SIGNATURE],
        locked: None,
        fallback: None,
        multi: None,
    };
    tx.t_inputs = coins.iter().map(input).collect();
    if let Some((bond, owner)) = bond {
        tx.bond = Some(bond);
        tx.own(&owner, randomness);
    }
    let id = tx.id();
    // From `tx::BOTH_FROM` each key signs with its SLH-DSA key as well: seconds an address, its leave carried by the
    // first of its coins alone (`TInput::authorized_after`).
    let mut signed = BTreeSet::new();
    for (input, coin) in tx.t_inputs.iter_mut().zip(coins) {
        let keys = &keys[&coin.address];
        input.signature = keys::t_sign(keys, &id, randomness);
        if tx::both_at(tx.not_before) && signed.insert(coin.address) {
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
            found.extend(address.map(|(address, _)| Public { tx: tx.id(), index, address, value: out.value }));
        }
    }
    found
}

/// A signed transaction spending the wallet's transparent `coins` to `to`, in the open, or `None` unless the coins
/// are exactly the outputs plus the fee (change is an output like any other, to a new address). Makes each paying
/// address's keys, which is slow. The default is to shield received coins instead (spec: "Transparent pool"). `bond` is
/// the change of a relay's bond it carries: one of the coins is then at the bond's `owner`.
#[must_use]
pub fn pay(
    seed: &Seed,
    coins: &[Public],
    to: Vec<TOutput>,
    bond: Option<tx::Bond>,
    fee: u64,
    height: u64,
    randomness: [u8; 32],
) -> Option<Tx> {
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
        bond,
    };
    (total(coins)? == out).then(|| funded(seed, coins, tx, None, randomness))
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

/// A swap's secret (`s`) or its lock (`k`) as text: 32 bytes and a checksum in hex.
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
    fn a_second_asking_shares_no_link_with_the_first_and_gives_no_relay_both_ends() {
        let notice = |i: u8| Notice {
            key: Box::new([i; peer::AM_KEY]),
            bond: [i; 64],
            place: std::net::SocketAddr::from(([10, i, 0, 1], 1)),
            route: [i; route::KEY],
            time: 0,
            signature: Box::new([0; peer::AM_SIGNATURE]),
        };
        let name = |notice: &Notice| keys::node_name(&notice.key);
        for count in 3..=6_u8 {
            let others: Vec<Notice> = (1..=count).map(notice).collect();
            for (a, b, lot) in (0..usize::from(count))
                .flat_map(|a| (0..usize::from(count)).map(move |b| (a, b)))
                .filter(|(a, b)| a != b)
                .flat_map(|(a, b)| (0..5_u8).map(move |lot| (a, b, lot)))
            {
                let (stalled, last) = (name(&others[a]), name(&others[b]));
                let [middle, end] =
                    again(&others, &[], (stalled, last), &[lot; 32], &[!lot; 32]).expect("three others suffice");
                let (middle, end) = (name(&middle), name(&end));
                assert!(middle != stalled && middle != last && end != stalled && end != middle);
            }
        }
        // A relay in the stalled middle's part of the network, and one in the stalled last's, are kept off the places
        // where they would join the two ends: the first is never last, the second never the middle.
        let (mut kin, mut near) = (notice(5), notice(6));
        kin.place = std::net::SocketAddr::from(([10, 1, 9, 9], 1));
        near.place = std::net::SocketAddr::from(([10, 2, 9, 9], 1));
        let others = [notice(1), notice(2), notice(3), notice(4), kin, near];
        let (kin, near) = (name(&others[4]), name(&others[5]));
        for lot in 0..20_u8 {
            let [middle, end] =
                again(&others, &[], (name(&others[0]), name(&others[1])), &[lot; 32], &[!lot; 32]).unwrap();
            assert!(![name(&others[0]), name(&others[1]), kin, near].contains(&name(&middle)));
            assert!(![name(&others[0]), kin].contains(&name(&end)));
        }
        // With two others there is none: the only pair is the stalled one.
        let two = [notice(1), notice(2)];
        assert!(again(&two, &[], (name(&two[0]), name(&two[1])), &[0; 32], &[0; 32]).is_none());
    }

    #[test]
    fn no_owner_holds_two_places_of_a_path() {
        let notice = |i: u8| Notice {
            key: Box::new([i; peer::AM_KEY]),
            bond: [i; 64],
            place: std::net::SocketAddr::from(([10, i, 0, 1], 1)),
            route: [i; route::KEY],
            time: 0,
            signature: Box::new([0; peer::AM_SIGNATURE]),
        };
        let name = |notice: &Notice| keys::node_name(&notice.key);
        // Relays 1, 2 and 3 are one owner's, each in a part of the network of its own.
        let notices: Vec<Notice> = (1..=6).map(notice).collect();
        let owners = [7, 7, 7, 4, 5, 6].map(|owner| [owner; keys::T_ADDR]);
        let registered: Vec<_> = notices.iter().zip(owners).map(|(notice, owner)| (name(notice), owner, 1)).collect();
        let ones =
            |path: &[Notice]| path.iter().filter(|notice| owners[usize::from(notice.key[0]) - 1] == owners[0]).count();
        for lot in 0..64_u8 {
            let path = first(notices.clone(), &[], &registered, 10 * money::WEEK, &[lot; 32]);
            assert_eq!((path.len(), ones(&path) <= 1), (3, true));
            let (stalled, last) = (name(&notices[3]), name(&notices[4]));
            let both = again(&notices, &registered, (stalled, last), &[lot; 32], &[!lot; 32]).unwrap();
            assert!(ones(&both) <= 1, "nor both ends of a second asking");
        }
    }

    #[test]
    fn a_wallet_keeps_three_first_relays_apart_goes_by_them_in_turn_and_never_draws_a_fourth() {
        let notice = |i: u8| Notice {
            key: Box::new([i; peer::AM_KEY]),
            bond: [i; 64],
            place: std::net::SocketAddr::from(([10, i, 0, 1], 1)),
            route: [i; route::KEY],
            time: 0,
            signature: Box::new([0; peer::AM_SIGNATURE]),
        };
        let name = |notice: &Notice| keys::node_name(&notice.key);
        let notices: Vec<Notice> = (1..=6).map(notice).collect();
        let registered: Vec<_> =
            notices.iter().map(|notice| (name(notice), [notice.key[0]; keys::T_ADDR], 1)).collect();
        let (height, now, day) = (10 * money::WEEK, 2_000_000_000, 86_400);
        let held = kept_firsts(vec![], &notices, &registered, height, now, &[1; 32]);
        let names: Vec<[u8; 32]> = held.iter().map(|(name, _)| *name).collect();
        assert_eq!((names.len(), names.iter().collect::<HashSet<_>>().len()), (KEPT, KEPT));
        assert!(held.iter().all(|(_, drawn)| *drawn <= now && *drawn > now - TERM / 10), "moved back, a tenth at most");
        assert_eq!(
            kept_firsts(held.clone(), &notices, &registered, height, now + day, &[2; 32]),
            held,
            "kept as they were"
        );
        // Every path goes by the first kept, and by the next only when the first has no notice; with none, by none.
        for lot in 0..16_u8 {
            let path = first(notices.clone(), &names, &registered, height, &[lot; 32]);
            assert_eq!((path.len(), name(&path[0])), (3, names[0]));
        }
        let without =
            |gone: &[[u8; 32]]| notices.iter().filter(|n| !gone.contains(&name(n))).cloned().collect::<Vec<_>>();
        assert_eq!(name(&first(without(&names[..1]), &names, &registered, height, &[0; 32])[0]), names[1]);
        assert!(first(without(&names), &names, &registered, height, &[0; 32]).is_empty(), "no fourth is drawn");
        // Down is no reason to drop one; its term's end, or the chain no longer registering it, is.
        assert_eq!(kept_firsts(held.clone(), &without(&names[..1]), &registered, height, now + day, &[2; 32]), held);
        let unregistered: Vec<_> = registered.iter().filter(|(of, ..)| *of != names[0]).copied().collect();
        let after = kept_firsts(held.clone(), &notices, &unregistered, height, now + day, &[2; 32]);
        assert_eq!((after.len(), after[..2] == held[1..]), (KEPT, true));
        assert!(!after.iter().any(|(name, _)| *name == names[0]));
        // A kept relay that is down keeps its owner's others out of a new draw: relays 1 and 4 are one owner's.
        let mut owned = registered.clone();
        owned[3].1 = owned[0].1;
        let one = vec![(name(&notices[0]), now)];
        for lot in 0..32_u8 {
            let drawn = kept_firsts(one.clone(), &notices[1..], &owned, height, now, &[lot; 32]);
            assert!(drawn.iter().all(|(of, _)| *of != name(&notices[3])), "one owner's relays are one first");
        }
        let ended = kept_firsts(held, &notices, &registered, height, now + TERM, &[2; 32]);
        assert!(ended.iter().all(|(_, drawn)| *drawn > now + TERM - TERM / 10), "at their term's end, drawn anew");
    }

    #[test]
    fn a_first_relay_is_one_aged_on_the_chain_or_among_the_earliest_and_a_group_counts_once() {
        let notice = |i: u8, place: [u8; 4]| Notice {
            key: Box::new([i; peer::AM_KEY]),
            bond: [i; 64],
            place: std::net::SocketAddr::from((place, 1)),
            route: [i; route::KEY],
            time: 0,
            signature: Box::new([0; peer::AM_SIGNATURE]),
        };
        let named =
            |notice: &Notice, owner: u8, since: u64| (keys::node_name(&notice.key), [owner; keys::T_ADDR], since);
        let firsts = |notices: &[Notice], registered: &[([u8; 32], TAddr, u64)], height: u64| {
            (0..64_u8)
                .map(|lot| first(notices.to_vec(), &[], registered, height, &[lot; 32]))
                .inspect(|path| assert_eq!(path.len(), 3))
                .map(|path| keys::node_name(&path[0].key))
                .collect::<Vec<_>>()
        };
        let week = money::WEEK;
        // Four relays apart, registered at 10, 10, 11 and 40; at 2 periods past 11, a late one has not aged.
        let notices: Vec<Notice> = (1..=4).map(|i| notice(i, [10, i, 0, 1])).collect();
        let name = |at: usize| keys::node_name(&notices[at].key);
        let mut registered: Vec<_> = notices
            .iter()
            .zip([(1, 10), (2, 10), (3, 11), (4, 40)])
            .map(|(n, (owner, at))| named(n, owner, at))
            .collect();
        let drawn = firsts(&notices, &registered, 11 + 2 * week);
        assert!(!drawn.contains(&name(3)), "a relay bonded later is not first before it ages");
        assert!((0..3).all(|at| drawn.contains(&name(at))));
        // Once it has aged it may be.
        assert!(firsts(&notices, &registered, 40 + 2 * week).contains(&name(3)));
        // Before any has aged, the earliest three groups: never the late one, even in an early one's /16 or family.
        assert!(!firsts(&notices, &registered, 41).contains(&name(3)));
        let (near, kin) = (notice(5, [10, 1, 7, 7]), notice(6, [10, 6, 0, 1]));
        registered.extend([named(&near, 9, 40), named(&kin, 1, 40)]);
        let (near_name, kin_name) = (keys::node_name(&near.key), keys::node_name(&kin.key));
        let more = [notices.clone(), vec![near, kin]].concat();
        let early = firsts(&more, &registered, 41);
        assert!(!early.contains(&near_name) && !early.contains(&kin_name));
        // Aged, seven relays in one /16 are one group of four: drawn about a quarter of the time, not seven of
        // eleven.
        let crowd: Vec<Notice> = (20..26).map(|i| notice(i, [10, 3, i, 1])).collect();
        registered.extend(crowd.iter().zip(20..).map(|(notice, owner)| named(notice, owner, 10)));
        let all = [more, crowd.clone()].concat();
        let drawn = firsts(&all, &registered, 40 + 2 * week);
        let of_crowd = drawn.iter().filter(|name| crowd.iter().any(|n| keys::node_name(&n.key) == **name)).count();
        assert!(of_crowd + drawn.iter().filter(|n| **n == name(2)).count() < 32, "the /16 of seven counts once");
        let groups = grouped(&all.iter().collect::<Vec<_>>(), &registered);
        assert_eq!(groups[0], groups[4], "a relay in another's /16 is its group");
        assert_eq!(groups[0], groups[5], "one owner's relays in two /16s are one group");
        assert_ne!(groups[0], groups[1]);
        // A late owner with one relay in the /16 of each of two early groups would join them and make the late one
        // third, the cutoff 40: grouped by registration, it joins nothing, and the cutoff stays 11.
        let late = 40;
        let (x, y) = (notice(30, [10, 1, 9, 9]), notice(31, [10, 2, 9, 9]));
        let notices = [notices.clone(), vec![x.clone(), y.clone()]].concat();
        let mut registered: Vec<_> = notices[..4]
            .iter()
            .zip([(1, 10), (2, 10), (3, 11), (4, late)])
            .map(|(n, (o, at))| named(n, o, at))
            .collect();
        registered.extend([named(&x, 30, late), named(&y, 30, late)]);
        let drawn = firsts(&notices, &registered, late + 1);
        assert!((0..3).all(|at| drawn.contains(&name(at))));
        assert!(drawn.iter().all(|first| [name(0), name(1), name(2)].contains(first)), "no late relay is first");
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
        // The name given with a node's place is checked against the signature it sends first.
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
        // An output of the wallet's own payment, whose `rho` points to it, is not a payment received.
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
                Payment { coins, public: &[], to: &to, t_to: vec![], fee, swap: None, save: None, bond: None },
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
            let pay = Payment {
                coins: &coins[..2],
                public: &[],
                to,
                t_to: vec![],
                fee: 3,
                swap: None,
                save: None,
                bond: None,
            };
            // The next pool's opening where a release names one; with none, the one pool stays the newest.
            spend(&SEED, pay, anchor, money::OPENINGS.first().map_or(money::PERIOD, |(opens, _)| *opens), [2; 32])
                .unwrap()
                .0
        };
        let paying = later(&[(theirs.clone(), 70, memo)]);
        assert!(paying.pool == 0 && paying.moves.is_empty() && values(&SEED, &paying.outputs) == [27]);
        let moving = later(&[]);
        let moved = moving.moves.iter().map(|made| made.value).collect::<Vec<_>>();
        assert_eq!((moving.pool, moved.is_empty()), (0, money::OPENINGS.is_empty()));
        assert!(moved.is_empty() || moved == [97]);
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
            let (coins, fee) = choose(&found, pays, amount, 0, 1)?;
            Some((coins.iter().map(|(coin, _)| coin.note.value / step).collect::<Vec<_>>(), fee / step))
        };
        assert_eq!(chosen(1, 4 * step), Some((vec![5], 1)));
        assert_eq!(chosen(1, 4 * step + 1), Some((vec![5, 3], 1)), "the fee is held too");
        assert_eq!(chosen(1, 8 * step), Some((vec![5, 3, 2], 2)), "three notes take the next shape");
        assert_eq!(chosen(2, 4 * step), Some((vec![5, 3], 2)), "two payments and the change take it too");
        assert_eq!(chosen(1, 9 * step), Some((vec![5, 3, 2, 1], 2)));
        assert_eq!(chosen(1, 9 * step + 1), None, "the saved note and the empty one are left alone");
        assert_eq!((fee(16, 15, 0), fee(17, 1, 0), fee(1, 16, 0)), (Some(8 * step), None, None));
        // With the largest in the next pool, a transaction takes one pool's notes, the newest pool's first.
        let mut found = found;
        found[1].0.pool = 1;
        let chosen = |pays, amount| {
            let (coins, fee) = choose(&found, pays, amount, 0, 1)?;
            Some((coins.iter().map(|(coin, _)| coin.note.value / step).collect::<Vec<_>>(), fee / step))
        };
        assert_eq!(chosen(1, 4 * step), Some((vec![5], 1)), "the newest pool first");
        assert_eq!(chosen(1, 6 * step), None, "never two pools in one");
    }

    /// The next block on `state`, its reward to `miner`, also applied to `state`.
    #[test]
    fn the_release_carries_the_state_its_checkpoint_names() {
        let Some((height, id, ..)) = chain::CHECKPOINT else {
            return assert_eq!(STATE.len(), 0, "a state of no block");
        };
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

        let (coins, fee) = choose(&ours.notes, 1, 7, 0, 1).unwrap();
        let pay = Payment {
            coins: &coins,
            public: &[],
            to: &[(theirs, 7, [0; MEMO])],
            t_to: vec![],
            fee,
            swap: None,
            save: None,
            bond: None,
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
        let mut unread = Ledger::new(Viewer::new(&THEM, 1));
        let third = block(&mut state, &miner, vec![]);
        assert!(!unread.add(Block::decode(&third.encode()).unwrap(), NOW, WORK), "a block that is not the first");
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
        let largest = |ledger: &Ledger| choose(ledger.free(), 1, 7, 0, 1).unwrap().0[0].0.nullifier;
        kept.sent = vec![sending(1, &kept, Some(0), spent), sending(2, &kept, None, [8; 64])];
        assert_ne!(largest(&kept), spent);
        for _ in 0..25 {
            assert!(kept.add(block(&mut state, &miner, vec![]), NOW, WORK));
        }
        assert_eq!((kept.sent.len(), kept.unsent(&spent)), (2, false), "it can still be mined");
        let mut next = block(&mut state, &miner, vec![]);
        let whole = Block::decode(&next.encode()).unwrap();
        next.txs = vec![Tx::decode(&ours_tx).unwrap()];
        assert!(!kept.add(next, NOW, WORK), "a block that is not its header's");
        assert!(kept.add(whole, NOW, WORK), "a block refused leaves the view as it was");
        assert_eq!((them.notes.len(), held(&them)), (1, 7));
    }

    /// Only with the test network's short term: 52,416 blocks elsewhere.
    #[test]
    #[cfg(feature = "test-network")]
    fn a_bond_is_posted_from_notes_and_comes_back_as_one_the_words_alone_find() {
        let (mut state, miner) = (state::State::default(), keys::address(&[8; 32], 0));
        let owner = keys::t_address(&keys::transparent(&SEED, BONDS.start));
        let claim =
            tx::Claim::new(&keys::Identity::new([7; 32]), &owner, chain::GENESIS_TIME + tx::Claim::LASTS / 2, [1; 32]);
        let view = || {
            let mut ledger = Ledger::new(Viewer::new(&SEED, 1));
            ledger.bond_addrs = vec![owner];
            ledger
        };
        let (mut ours, mut blocks) = (view(), vec![]);
        // Every block goes to the wallet as it comes, and its tree must be the header's.
        let mut next = |state: &mut state::State, ours: &mut Ledger, to: &Address, txs: Vec<Tx>| {
            let made = block(state, to, txs);
            blocks.push(made.encode());
            assert!(ours.add(made, NOW, WORK), "block {}", state.height() - 1);
            // The view saved and opened again goes on as it was, between a return's block and the next too.
            *ours = Ledger::decode(Viewer::new(&SEED, 1), &ours.encode()).unwrap();
        };
        let first = keys::address(&SEED, 0);
        (0..2).for_each(|_| next(&mut state, &mut ours, &first, vec![]));
        (0..=money::MATURITY).for_each(|_| next(&mut state, &mut ours, &miner, vec![]));

        let value = 5 * money::COIN;
        let (coins, fee) = choose(&ours.notes, 0, value + 9_000, 0, 1).unwrap();
        let t_to = vec![TOutput { value: 9_000, t_addr: owner }];
        let bond = Some(Posting { claim, address: BONDS.start, value });
        let pay_it = Payment { coins: &coins, public: &[], to: &[], t_to, fee, swap: None, save: None, bond };
        let (mut tx, _) = spend(&SEED, pay_it, ours.anchor(), ours.end.height, [2; 32]).unwrap();
        tx.proof = vec![1];
        let (at, change) = (tx.id(), money::reward(1) - value - 9_000 - fee);
        next(&mut state, &mut ours, &miner, vec![tx]);
        let held = |ledger: &Ledger| ledger.notes.iter().map(|(coin, _)| coin.note.value).sum::<u64>();
        assert_eq!((held(&ours), ours.returns.len()), (change, 2), "its coins are the chain's to hold");
        let end = ours.bonds().map(|(entry, bond)| (*entry == at).then_some(bond.end)).next().flatten().unwrap();

        // A coin at the owner's address signs the leave, and what the fee leaves comes back there.
        let (signs, leave) = (ours.signs.clone(), Some(tx::Bond::Leave(at)));
        let back = vec![TOutput { value: 9_000 - 1_000, t_addr: owner }];
        let tx = pay(&SEED, &signs, back, leave, 1_000, ours.end.height, [3; 32]).unwrap();
        next(&mut state, &mut ours, &miner, vec![tx]);
        assert_eq!(ours.signs.iter().map(|coin| coin.value).collect::<Vec<_>>(), [8_000]);
        assert!(ours.bonds().all(|(_, bond)| bond.leaving));

        while state.height() <= end {
            next(&mut state, &mut ours, &miner, vec![]);
        }
        assert_eq!(held(&ours), change, "minted in the term's last block, in a tree from the next");
        next(&mut state, &mut ours, &miner, vec![]);
        assert_eq!(held(&ours), change + value, "no pay came, so the first return is the whole");
        while state.height() <= end + money::HOLD + 1 {
            next(&mut state, &mut ours, &miner, vec![]);
        }
        assert_eq!((held(&ours), ours.returns.len(), ours.bonds().count()), (change + value, 0, 0));

        // The chain read again from the words gives the same, and the note that came back is spent like any other.
        let mut again = view();
        for bytes in &blocks {
            assert!(again.add(Block::decode(bytes).unwrap(), NOW, WORK));
        }
        assert_eq!(held(&again), held(&ours));
        let returned: Vec<_> = again.notes.iter().filter(|(coin, _)| coin.note.value == value).collect();
        let [(coin, path)] = returned[..] else { panic!("one note of the bond's value") };
        let coins = [(coin, *path)];
        let anchor = again.anchor_of(coin.pool);
        let to = [(miner.clone(), 7, [0; MEMO])];
        let pay =
            Payment { coins: &coins, public: &[], to: &to, t_to: vec![], fee, swap: None, save: None, bond: None };
        assert!(spend(&SEED, pay, anchor, again.end.height, [4; 32]).is_some());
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
        let (coins, fee) = choose(ledger.free(), 1, 7, 0, 1).unwrap();
        let pay =
            Payment { coins: &coins, public: &[], to: &to, t_to: vec![], fee, swap: None, save: None, bond: None };
        let (tx, _) = spend(&SEED, pay, ledger.anchor(), at, [2; 32]).unwrap();
        let sent = Sent::of(&tx, at);
        assert_eq!((sent.key, sent.pool, sent.aged), (tx.nullifiers[0], Some(tx.pool), None));
        assert_eq!(sent.spends, tx.nullifiers);
        let leaves =
            Tx { t_outputs: vec![TOutput { value: 1, t_addr: keys::t_address(&keys::transparent(&SEED, 0)) }], ..tx };
        let sealed = money::OPENINGS.get(leaves.pool as usize).map(|(_, sealed)| *sealed);
        assert_eq!(Sent::of(&leaves, at).aged, sealed, "too old once its pool is sealed, and never with one pool");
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
    #[cfg(feature = "test-network")]
    fn audit_161_a_note_worth_no_more_than_its_moves_fee_is_no_move() {
        let mut ledger = Ledger::new(Viewer::new(&SEED, 1));
        ledger.end.height = money::OPENINGS[0].1;
        let fee = fee_at(1, 0, 0, ledger.scale()).unwrap();
        let note = |value, nullifier| {
            let note = Note { value, rho: [nullifier; 64], memo: [0; MEMO], lock: None };
            let (r, nullifier) = (Zeroizing::new([0; 64]), [nullifier; 64]);
            (
                Owned {
                    pool: 0,
                    position: 0,
                    height: 1,
                    address: 0,
                    owner: [0; 64],
                    note,
                    r,
                    nullifier,
                    returned: false,
                },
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
            let coin = Owned {
                pool: 0,
                position: n,
                height: *height,
                address: 0,
                owner: [0; 64],
                note,
                r,
                nullifier,
                returned: false,
            };
            (coin, [[0; 64]; DEPTH])
        });
        ledger.notes = notes.collect();
        ledger
    }

    #[test]
    #[cfg(feature = "test-network")]
    fn audit_141_a_note_a_payment_made_in_the_pool_before_moves_in_what_is_left_before_its_sealing() {
        // Paid from pool 0 after pool 1 opened: the notes stay in pool 0, made before it is sealed.
        let (start, turn) = money::OPENINGS[0];
        for made in [start, start + 1, turn - LAST - 1, turn - LAST, turn - LAST + 1, turn - 1] {
            let mut ledger = aged(made, &[made; 64]);
            let drawn: Vec<u64> = ledger.notes.iter().map(|(coin, _)| ledger.due_at(coin)).collect();
            let within = if turn - made > LAST { made + 1..turn } else { turn..turn + money::PERIOD };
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
        let late = ledger.notes.iter().filter(|(coin, _)| ledger.due_at(coin) >= start + (turn - start) / 2).count();
        assert!((16..=48).contains(&late), "{late} of 64 in the second half");
    }

    #[test]
    #[cfg(feature = "test-network")]
    fn a_person_is_told_when_the_last_note_of_a_sealed_pool_can_move_and_after_how_many_moves() {
        let (opens, sealed) = money::OPENINGS[0];
        // Before its pool is sealed, a payment spends them as they are: no one waits.
        assert_eq!(aged(opens, &[1, 2]).moved_by(), None);
        // Sealed while they aged: both due now, one move each.
        assert_eq!(aged(sealed, &[1, 2]).moved_by(), Some((sealed, 2)));
        // Made in the last block before the sealing: drawn after it, and told as drawn, not as about to move.
        let ledger = aged(sealed, &[1, sealed - 1]);
        let drawn = ledger.due_at(&ledger.notes[1].0);
        assert_eq!(ledger.moved_by(), Some((drawn, 2)));
    }

    #[test]
    #[cfg(feature = "test-network")]
    fn notes_of_a_pool_sealed_as_the_next_opens_move_over_a_period_not_at_once() {
        let (opens, sealed) = money::OPENINGS[1];
        assert_eq!(opens, sealed, "the test network's second opening is an emergency's");
        let mut ledger = aged(opens, &[1, 2, 3, 4, 5, 6, 7, 8]);
        for (coin, _) in &mut ledger.notes {
            coin.pool = 1;
            coin.height = opens - 1;
        }
        let drawn: Vec<u64> = ledger.notes.iter().map(|(coin, _)| ledger.due_at(coin)).collect();
        assert!(drawn.iter().all(|at| (opens..opens + money::PERIOD).contains(at)), "{drawn:?}");
        let mut apart = drawn.clone();
        apart.sort_unstable();
        apart.dedup();
        let span = apart[apart.len() - 1] - apart[0];
        assert!(apart.len() >= 4 && span >= money::PERIOD / 2, "spread, not in one block: {drawn:?}");
    }

    #[test]
    fn a_first_relay_not_reached_took_nothing_and_the_payment_may_go_by_another() {
        let place = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let e = hand(place, None, vec![0; 8], [0; 64]).unwrap_err();
        assert!(untaken(&e), "{e}");
        assert!(!untaken(&Error::other(REFUSED)) && UNTAKEN.starts_with("relays:"));
    }

    #[test]
    fn with_one_pool_no_note_moves() {
        if money::OPENINGS.is_empty() {
            let ledger = aged(10 * money::PERIOD, &[1, 2]);
            assert!(ledger.due().is_empty() && ledger.moved_by().is_none() && ledger.movable().next().is_none());
        }
    }

    /// A transaction sent at the end of `ledger` with its anchor in `pool`, named `key`, that spends `mark`.
    fn sending(key: u8, ledger: &Ledger, pool: Option<u32>, mark: Digest) -> Sent {
        Sent { key: [key; 64], at: ledger.end.height, pool, ends: None, aged: None, spends: vec![mark] }
    }

    #[test]
    fn what_was_sent_reads_back_whole() {
        let ledger = Ledger::new(Viewer::new(&SEED, 1));
        let ended = Sent { ends: Some(9), spends: vec![[4; 64], [5; 64]], ..sending(2, &ledger, Some(3), [0; 64]) };
        let sent = [sending(1, &ledger, None, [3; 64]), ended];
        let bytes = sent.iter().flat_map(Sent::encode).collect::<Vec<_>>();
        assert_eq!(Sent::decode(&bytes).unwrap(), sent);
        assert!(Sent::decode(&bytes[..bytes.len() - 1]).is_none());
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
        let (two, four, most) = (fee(0, 1, 0).unwrap(), fee(0, 3, 0).unwrap(), fee(0, 15, 0).unwrap());
        // 0.1 was told at the fee of 0.09999, whose digits take a shape of 4.
        assert_eq!((shield_fee(10_000_000, 0, 1), spread(0, 10_000_000, 0, 1)), (Some(two), Some(four)));
        assert_eq!((shield_fee(12_300_000, 0, 1), shield_fee(12_300_000, 0, 16)), (Some(four), Some(16 * four)));
        assert_eq!(shield_fee(u64::MAX, 0, 1), Some(most), "more digits than notes: the last note holds the rest");
        // Told one fee and paid another where the sum with the fee has fewer digits than the amount.
        assert_eq!(shield_fee(9_999_000, 0, 1), Some(four));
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
        let (coins, fee) = choose(&ours.notes, 2, 70, 0, 1).unwrap();
        let pay = Payment {
            coins: &coins,
            public: &[],
            to: &[],
            t_to: vec![],
            fee,
            swap: None,
            save: Some((&backup, 70)),
            bond: None,
        };
        let (mut tx, _) = spend(&SEED, pay, ours.anchor(), ours.end.height, [2; 32]).unwrap();
        let opens = ours.end.height + SAVE;
        tx.proof = vec![1];
        mine(vec![tx], &mut ours, &mut heir);
        // The saver holds its saved note. The backup holds the same note, as another wallet's.
        let (kept, backed) = (saved(&ours), saved(&heir));
        assert_eq!((heir.notes.len(), backed.0.note.value, backed.0.nullifier), (1, 70, kept.0.nullifier));
        assert!(ours.own(&kept.0) && !heir.own(&backed.0) && backed.0.owner == miner.owner);
        assert!(choose(&heir.notes, 1, 1, 0, 1).is_none(), "a locked note is not chosen for a payment");
        assert_eq!(choose(&ours.notes, 2, 70, 0, 4).unwrap().1, 4 * fee, "a busy chain's fee is the floor's multiple");
        // The view is kept with whose note it is.
        let read = Ledger::decode(Viewer::new(&HEIR, 1), &heir.encode()).unwrap();
        assert!(read.encode() == heir.encode() && !read.own(&read.notes[0].0));
        // The backup takes it from the lock's height, not before: no secret, its own keys.
        let take = |height| {
            let coins = [(&backed.0, backed.1)];
            let pay = Payment {
                coins: &coins,
                public: &[],
                to: &[],
                t_to: vec![],
                fee: 1,
                swap: None,
                save: None,
                bond: None,
            };
            spend(&HEIR, pay, heir.anchor(), height, [3; 32])
        };
        assert!(take(opens - 1).is_none(), "the lock is not open");
        let (taken, witness) = take(opens).unwrap();
        assert_eq!(taken.nullifiers[0], kept.0.nullifier);
        assert!(proof::checks(&prove(taken, 0, &witness), 0));
        // The saver takes it back first: the backup's view lets go of it.
        let back = Payment {
            coins: &[(&kept.0, kept.1)],
            public: &[],
            to: &[],
            t_to: vec![],
            fee: 1,
            swap: None,
            save: None,
            bond: None,
        };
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
        let (coins, fee) = choose(&alice.notes, 2, 70, 0, 1).unwrap();
        let pay = Payment { coins: &coins, public: &[], to: &to, t_to: vec![], fee, swap, save: None, bond: None };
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
                bond: None,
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
                bond: None,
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
        (0..=coinbase::vests(2, 0)).for_each(|_| add(&mut theirs, vec![]));
        let shares: Vec<u64> = theirs.public.iter().map(|coin| coin.value).collect();
        let half = |h| money::treasury(h) / 2;
        assert_eq!(shares, [half(1), half(2)], "genesis pays no one; each first half vests in turn");
        let fee = fee(0, 0, tx::open_bytes(2, 1, 0, 0)).unwrap();
        let shield = Payment {
            coins: &[],
            public: &theirs.public,
            to: &[],
            t_to: vec![],
            fee,
            swap: None,
            save: None,
            bond: None,
        };
        let (mut tx, _) = spend(&TREASURY, shield, theirs.anchor(), theirs.end.height, [3; 32]).unwrap();
        tx.proof = vec![1];
        add(&mut theirs, vec![tx]);
        let next = coinbase::vested(theirs.end.height - 1).len();
        assert_eq!(theirs.public.len(), next, "the two shielded, the coin that block vests, if one, in their place");
        // Shielded in common values, so no later spend shows the two coins' sum.
        assert_eq!(theirs.notes.iter().map(|(coin, _)| coin.note.value).sum::<u64>(), half(1) + half(2) - fee);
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
        let (coins, fee) = choose(&ours.notes, 0, 3 * money::COIN, 0, 1).unwrap();
        let t_to = vec![TOutput { value: 3 * money::COIN, t_addr }];
        let leave = Payment { coins: &coins, public: &[], to: &[], t_to, fee, swap: None, save: None, bond: None };
        let (mut tx, _) = spend(&SEED, leave, ours.anchor(), ours.end.height, [2; 32]).unwrap();
        tx.proof = vec![1];
        let id = tx.id();
        add(&mut ours, vec![tx]);
        assert_eq!(ours.public, [Public { tx: id, index: 0, address: 0, value: 3 * money::COIN }]);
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

        let shield = || Payment {
            coins: &[],
            public: &ours.public,
            to: &[],
            t_to: vec![],
            fee,
            swap: None,
            save: None,
            bond: None,
        };
        let made = |randomness| spend(&SEED, shield(), ours.anchor(), ours.end.height, randomness).unwrap().0;
        let mut tx = made([3; 32]);
        let twice = made([4; 32]);
        assert_eq!(twice.nullifiers, tx.nullifiers, "made again, it shows no new notes of value 0");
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
        let public = [Public { tx: [5; 64], index: 1, address: 3, value: 50 }];
        let shield =
            Payment { coins: &[], public: &public, to: &[], t_to: vec![], fee: 4, swap: None, save: None, bond: None };
        let (tx, witness) = spend(&SEED, shield, [0; 64], 8, [2; 32]).unwrap();
        assert!(tx.t_inputs[0].authorized(&t_addr, &tx.id(), 0, 0) && tx.nullifiers.len() == 2);
        let found = Viewer::new(&SEED, 1).scan((0u64..).zip(&tx.outputs));
        assert_eq!(found.iter().map(|coin| coin.note.value).collect::<Vec<_>>(), [40, 6], "in common values");
        assert_eq!(spread(0, 5_600, 0, 1), fee(0, 1, 0), "4,600 left, two digits: a shape of 2");
        assert_eq!(spread(0, 4_070_301 + fee(0, 3, 0).unwrap(), 0, 1), fee(0, 3, 0), "three digits, a shape of 4");
        let proven = prove(tx, 50, &witness);
        assert!(proof::checks(&proven, 50) && !proof::checks(&proven, 51));

        let (anchor, paths) = planted(&proven.outputs);
        let t_to = vec![TOutput { value: 30, t_addr }];
        let leave = Payment {
            coins: &[(&found[0], paths[0])],
            public: &[],
            to: &[],
            t_to,
            fee: 4,
            swap: None,
            save: None,
            bond: None,
        };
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
            bond: None,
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
        let coin = |address: u32, value| Public { tx: [address.to_le_bytes()[0]; 64], index: 0, address, value };
        let (coins, to) = ([coin(0, 40), coin(1, 60)], || vec![TOutput { value: 95, t_addr: [9; keys::T_ADDR] }]);
        let tx = pay(&SEED, &coins, to(), None, 5, 7, [1; 32]).unwrap();
        let back = Tx::decode(&tx.encode()).unwrap();
        assert!(back.t_inputs[0].authorized(&t_addrs[0], &back.id(), 0, 0));
        assert!(back.t_inputs[1].authorized(&t_addrs[1], &back.id(), 0, 0));
        assert!(pay(&SEED, &coins, to(), None, 6, 7, [1; 32]).is_none(), "more than the coins hold");
        assert!(pay(&SEED, &coins, to(), None, 4, 7, [1; 32]).is_none(), "coins left over");
    }

    #[test]
    fn a_public_payment_takes_every_coin_of_an_address_and_pays_by_its_size() {
        let coin = |index, address, value| Public { tx: [1; 64], index, address, value };
        let coins = [coin(0, 0, 9_000), coin(1, 0, 1_000), coin(2, 1, 50_000), coin(3, 2, 30_000)];
        let paid = |amount, scale| {
            let (taken, fee) = gather(&coins, amount, 0, scale)?;
            Some((taken.iter().map(|coin| coin.index).collect::<Vec<_>>(), fee))
        };
        // A coin is 7,336 bytes: one step for one, two for two.
        assert_eq!(paid(5, 1), Some((vec![2], 1_000)), "the address that pays with the fewest coins");
        assert_eq!(paid(5, 4), Some((vec![0], 4_000)), "a busy chain: the coin of 1,000 is worth less than its place");
        assert_eq!(gather(&coins[..2], 5, 0, 1).unwrap().1, 2_000, "both coins of one address");
        assert_eq!(paid(60_000, 1), Some((vec![2, 3], 2_000)), "no address holds enough: those that hold most");
        assert_eq!(paid(86_000, 1), Some((vec![2, 3, 0, 1], 4_000)));
        assert_eq!(paid(86_001, 1), None);
        let many: Vec<Public> = (0..200).map(|i| coin(i, 7, 1_000 + u64::from(i))).collect();
        let most = together(&many, 7, 1);
        assert_eq!((most.len(), most[0].value, together(&many, 8, 1).len()), (TOGETHER, 1_199, 0), "the largest");
        // Coins worth less than their place cost their owner nothing.
        let mut dust: Vec<Public> = (0..200).map(|i| coin(i, 7, 1)).collect();
        dust.push(coin(200, 7, 50_000));
        let (taken, fee) = gather(&dust, 5, 0, 1).unwrap();
        assert_eq!((taken.len(), taken[0].index, fee), (1, 200, 1_000));
        assert_eq!(gather(&dust[..200], 5, 0, 1), None);
        assert_eq!((fullest(&dust[..200], 1), fullest(&dust, 1)), (None, Some(7)));
        assert_eq!((fullest(&coins, 1), fullest(&coins, 50)), (Some(1), Some(1)));
    }

    #[test]
    fn change_goes_to_an_address_never_given() {
        let mut ledger = Ledger::new(Viewer::new(&SEED, 1));
        ledger.change_addrs = vec![[1; keys::T_ADDR]; AHEAD];
        let paid = |address| Move { tx: [0; 64], index: 0, address, value: 1, height: 1, spent: false };
        ledger.moves.push(paid(3));
        assert!(ledger.next(0) == 0 && !ledger.worn(), "an address given out is none of them");
        // Two payments before a block go to two addresses.
        ledger.given = 1;
        assert_eq!((ledger.next(0), ledger.next(2)), (1, 2));
        // However many are never mined, one read back from the words looks far enough: at the last it may be.
        ledger.given = 1_000;
        assert_eq!(ledger.next(0), AHEAD - 1);
        ledger.moves.push(paid(CHANGE + u32::try_from(AHEAD).unwrap() - 1));
        assert!(ledger.worn(), "there may be more after those known");
        ledger.change_addrs.resize(2 * AHEAD, [1; keys::T_ADDR]);
        assert!(!ledger.worn());
        assert_eq!(ledger.next(0), 2 * AHEAD - 1);
        (ledger.given, ledger.bond_addrs) = (7, vec![[3; keys::T_ADDR]]);
        assert_eq!(ledger.next(0), AHEAD, "one past the last paid, though the count is behind");
        let kept = Ledger::decode(Viewer::new(&SEED, 1), &ledger.encode()).unwrap();
        assert!(kept.change_addrs == ledger.change_addrs && kept.encode() == ledger.encode());
        let again = kept.again(None);
        assert!(again.change_addrs == ledger.change_addrs && again.bond_addrs == ledger.bond_addrs);
        assert!(again.moves.is_empty() && again.given == 7);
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
    fn a_secret_and_its_lock_are_text_and_one_is_not_taken_for_the_other() {
        let (secret, lock) = (lock_text('s', &[1; 32]), lock_text('k', &[1; 32]));
        assert!(lock_parse('s', &secret) == Some([1; 32]) && lock_parse('k', &lock) == Some([1; 32]));
        assert!(lock_parse('k', &secret).is_none(), "a secret is not taken for a lock");
    }

    #[test]
    fn a_coin_any_block_spends_is_known_as_gone_while_a_relays_word_holds() {
        let (keys, coin) = (keys::transparent(&SEED, 0), ([5; 64], 0));
        let mut ledger = Ledger::new(Viewer::new(&SEED, 1));
        let mut spends = state::genesis();
        let signed = Public { tx: coin.0, index: coin.1, address: 0, value: 2_000 };
        let back = vec![TOutput { value: 1_000, t_addr: keys::t_address(&keys) }];
        spends.txs = vec![pay(&SEED, &[signed], back, None, 1_000, 0, [1; 32]).unwrap()];
        ledger.spending(&spends);
        assert_eq!(ledger.gone, [(0, coin)], "the wallet's or not");
        for (height, held) in [(peer::ENDS - 1, 1), (peer::ENDS, 0)] {
            (spends.header.height, spends.txs) = (height, vec![]);
            ledger.spending(&spends);
            assert_eq!(ledger.gone.len(), held);
        }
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
            bond: None,
        };
        let found = transparent(&t_addrs, [&tx]);
        let (first, second) = (Public { tx: tx.id(), index: 0, address: 1, value: 7 }, (2, 0, 9));
        assert_eq!(found[0], first);
        assert_eq!((found[1].index, found[1].address, found[1].value), second);
        assert_eq!(found.len(), 2, "someone else's output is not ours");
    }
}

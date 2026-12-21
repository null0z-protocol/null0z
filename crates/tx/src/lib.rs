//! Transactions: their fields, their ID, and their bytes on the wire (spec: "Transaction and spend circuit").
//!
//! A transaction is only ever built by `decode` from bytes that pass every shape rule, so a `Tx` in hand is well
//! formed. Whether it is valid (proof, anchor, unspent nullifiers) is for the chain to judge.
//!
//! A transaction has a shielded part (nullifiers, notes and a proof), a transparent part (spec: "Transparent pool"),
//! or both. With no shielded part there is no proof, and the chain checks the amounts itself.
//!
//! Wire format, little-endian: version u16 | anchor 64 | `not_before` u64 | reveal 32 | inputs u8 | nullifiers 64 each
//! | outputs u8 | (cm 64 | cm2 64 | ML-KEM ciphertext 1,568 | sealed note 704) each | transparent inputs u16 |
//! (transaction ID 64 | index u32 | ML-DSA-87 key 2,592 | what the address holds beside it 48 | signature 4,627) each |
//! transparent outputs u16 | (value u64 | `t_addr` 48) each | fee u64 | proof length u32 | proof | and, only in a
//! transaction that posts or changes a bond, its kind u8 and then: a posting (the relay's word | the owner's ML-DSA-87
//! key 2,592 | what its address holds beside it 48 | two returns, each value u64 | inner 64 | inner2 64 | cm 64 | cm2
//! 64 | ML-KEM ciphertext 1,568 | sealed note 704 | the owner's signature 4,627); a leave or revoke (the posting's ID
//! 64); a rename (the posting's ID 64 | the new relay's word). A relay's word is its ML-DSA-87 key 2,592 | its
//! signature 4,627. Before the bond, only in a transaction whose outputs carry tokens or objects: 4 u8 | their number
//! u16 | (the output's index u16 | what it carries, `asset::Asset::encode`) each. The ID leaves out the proof, the
//! inputs' signatures and a posting's owner's signature.

use hash::{Digest, Tag, hash};
use keys::{T_ADDR, T_FALLBACK, T_KEY, T_SIGNATURE, TAddr};
use libcrux_ml_kem::mlkem1024::MlKem1024Ciphertext;
use note::{LockHash, Output, SEALED};
use std::collections::HashSet;

pub mod address;
pub mod asset;

pub use asset::{ASSETS_FROM, Asset, FREEZABLE, PUBLIC_ONLY, Token};

/// The proof format this build understands.
pub const VERSION: u16 = 1;
/// The largest proof a transaction may carry: 1 MiB, about 1.8 times the largest measured (594 kB, 16 notes in and
/// 16 out at 256 bits). A proof's bytes grow up to 24 times as they decode, so a node spends at most about 24 MB on
/// one, where the bound before, what let the largest transaction fit a block when proofs counted in `BLOCK`, let one
/// take 0.5 GB (protocol 15).
pub const MAX_PROOF: usize = 1 << 20;
/// Most bytes of transparent inputs and outputs a block, and so a transaction, may hold: a fifth of a block
/// (protocol 14; a tenth before), so the shielded pool stays the main one. Out of the block's 20 MB, not added to it;
/// shielded payments are bounded by the proofs' own room (`PROOFS`), which this leaves alone. About 106 one-input
/// transparent payments.
pub const TRANSPARENT: usize = BLOCK / 5;
/// The network: in every transaction ID, so a transaction from one chain is invalid on any other (a fork, testnet).
pub const NETWORK: &[u8] =
    if cfg!(feature = "public-test-network") { b"null0z testnet 1" } else { b"null0z testnet 0" };

/// The only (inputs, outputs) shapes allowed, padded with dummies, so a shape says little. Provisional: benchmarks.
pub const SHAPES: [(usize, usize); 3] = [(2, 2), (4, 4), (16, 16)];
/// The fee floor of the smallest shielded shape, in the smallest units: 0.00001 coin (a relay rule; the owner's
/// number, 2026-12-12).
pub const STEP: u64 = 1_000;

/// The public bytes ([`Tx::transparent`]) a step pays for: a payment of one coin takes 7,448.
pub const STEP_BYTES: usize = 8_000;

/// The least fee relayed for a transaction with `outputs` shielded outputs and `open` public bytes: the larger of two
/// counts of steps. One is a step for 2 outputs, 2 for 4, 8 for 16, since every wallet scans every output and a proof
/// is about as large at any shape; a transaction with nothing shielded counts as the smallest shape, so giving up
/// privacy earns no discount. The other is a step for each `STEP_BYTES` begun, so the room a block has for public
/// bytes is not had for one step. Wallets pay exactly this.
#[must_use]
pub fn fee_floor(outputs: usize, open: usize) -> u64 {
    STEP * (outputs / 2).max(open.div_ceil(STEP_BYTES)).max(1) as u64
}

/// The public bytes of a transaction that spends `coins` from `addresses` ordinary addresses to `outputs` public
/// outputs in the block at height `block`: what [`Tx::transparent`] will count, for a fee set before it is signed.
#[must_use]
pub fn open_bytes(coins: usize, addresses: usize, outputs: usize, block: u64) -> usize {
    coins * T_INPUT + outputs * T_OUTPUT + if both_at(block) { addresses * FALLBACK } else { 0 }
}

const KEM: usize = 1_568;
/// Most bytes a block's coinbase and transactions may take, each proof and the merge counted as the 64 bytes of
/// its hash: what a node keeps of a block for good. Provisional (spec: "Blocks").
pub const BLOCK: usize = 20_000_000;
/// Most bytes a block's proofs and its merge may take beyond their hashes. They travel beside the block and a
/// node drops them after a day or two, so they have a limit of their own: about 70 payments with their own proofs and
/// no merge at 256 bits. Provisional.
pub const PROOFS: usize = 40_000_000;

const T_INPUT: usize = 64 + 4 + SIGNER + 1;
/// Bytes of a key, what its address holds beside it and its signature.
const SIGNER: usize = T_KEY + T_ADDR + T_SIGNATURE;
const T_OUTPUT: usize = 8 + T_ADDR;
/// The byte that opens what a transaction's outputs carry: none a bond's kind.
const CARRIED: u8 = 4;
/// The byte that opens the contracts a transaction calls: none a bond's kind.
const CALLS: u8 = 5;
/// The most contracts one transaction calls.
pub const CALLS_MOST: usize = 4;
/// The most bytes of a contract's code.
pub const CODE: usize = 16_384;
/// The most arguments of a call, and the most bytes of one.
pub const ARGS: usize = 16;
/// The most bytes of one argument.
pub const ARG: usize = 8_192;
/// What a call weighs in the transparent room beside its bytes: code of 70 bytes may work for a quarter of a
/// millisecond, and longer code for half of one, so a call is counted by its work, as a signed input is by its 7,336
/// bytes. A block's room then holds calls checked in under a second, and a call pays for its work in its fee.
pub const CALLED: usize = 8_192;
/// Bytes of a relay's word and of a return as a bond carries them.
const CLAIM: usize = T_KEY + T_SIGNATURE;
const MINTED: usize = 8 + 4 * 64 + KEM + SEALED;
/// The public bytes of a bond posted (`Bond::Post`).
pub const POST: usize = 1 + CLAIM + T_KEY + T_ADDR + 2 * MINTED + T_SIGNATURE;
/// Bytes of a key's second leave: the SLH-DSA key, the enroll secret's two commitments and the signature.
pub const FALLBACK: usize = 64 + 2 * 64 + T_FALLBACK;

/// The height from which a block may spend from a k-of-n address (`keys::t_multi`, protocol 9): block 1,000 on
/// the public test network, from the start elsewhere. A coin may be paid to one before; it stays there until then.
pub const MULTI_FROM: u64 = if cfg!(feature = "public-test-network") { 1_000 } else { 0 };

/// The height from which a block takes a spend of an ordinary address only with both its keys' signatures. Below it
/// ML-DSA-87 signs alone and a spend that carries the second is refused, so at each height a spend has one form. No
/// height is set: a release names one if ML-DSA is in doubt.
pub const BOTH_FROM: u64 = u64::MAX;

/// Whether a spend of an ordinary address in the block at height `block` carries both signatures.
#[must_use]
pub fn both_at(block: u64) -> bool {
    (BOTH_FROM..).contains(&block)
}

/// The most members a k-of-n address may have: a spend shows all of them, 48 bytes each, and the signatures of
/// `k`, 7,268 bytes each after the first, so an input of 16 of 16 is 117,127 bytes. Provisional.
pub const MULTI_MOST: usize = 16;

/// A transparent input: the output it spends, and its owner's leave to spend it.
pub struct TInput {
    /// ID of the transaction that made the output.
    pub tx: Digest,
    /// Which of that transaction's transparent outputs.
    pub index: u32,
    /// The address's ML-DSA-87 public key.
    pub key: [u8; T_KEY],
    /// What the address holds beside `key` (`keys::t_other`): its SLH-DSA key, which stays unseen unless ML-DSA
    /// is broken, and its enroll secret, under each hash.
    pub other: TAddr,
    /// By `key`, over the spending transaction's ID.
    pub signature: [u8; T_SIGNATURE],
    /// The rest of the address, when the output is under a hash lock.
    pub locked: Option<Locked>,
    /// The second leave of `key`: on the first input it signs in the transaction, where one is asked for
    /// ([`TInput::authorized`]).
    pub fallback: Option<Box<Fallback>>,
    /// The rest of the address, when the output is at a k-of-n address: never with `locked`. `key`,
    /// `other` and `signature` are then the first of its signers' (zeros while no one has signed).
    pub multi: Option<Multi>,
}

/// What spends an output at a k-of-n address (`keys::t_multi`) besides its first signer's key and signature.
pub struct Multi {
    /// How many of the members must sign.
    pub k: u8,
    /// Every member's transparent address, in the address's order: at most `MULTI_MOST`, no two alike.
    pub members: Vec<TAddr>,
    /// The signers after the first, in the members' order, each with its key's second leave (none while it is
    /// still to be made). Exactly `k - 1` in a block; fewer while it is still being signed.
    pub signers: Vec<(Box<Second>, Option<Box<Fallback>>)>,
}

impl Multi {
    /// The address this is the rest of.
    #[must_use]
    pub fn address(&self) -> TAddr {
        keys::t_multi(self.k, &self.members)
    }

    /// Where the key `key` with `other` beside it stands among the members.
    #[must_use]
    pub fn place(&self, key: &[u8; T_KEY], other: &TAddr) -> Option<usize> {
        let t_addr = keys::t_addr(key, other);
        self.members.iter().position(|member| *member == t_addr)
    }

    fn len(&self) -> usize {
        let signer = |(_, fallback): &(Box<Second>, Option<Box<Fallback>>)| {
            1 + SIGNER + fallback.as_ref().map_or(0, |_| FALLBACK)
        };
        3 + T_ADDR * self.members.len() + self.signers.iter().map(signer).sum::<usize>()
    }
}

/// A key's second leave to spend: the SLH-DSA key its address held unseen, the two commitments to its enroll
/// secret that stand beside that key in the address, and the key's signature over the transaction's ID.
#[derive(Clone)]
pub struct Fallback {
    /// The SLH-DSA-SHAKE-256s public key.
    pub key: [u8; 64],
    /// The enroll secret's commitment under SHAKE256, then under BLAKE2b-512.
    pub enroll: [Digest; 2],
    /// By `key`, over the spending transaction's ID.
    pub signature: Box<[u8; T_FALLBACK]>,
}

impl Fallback {
    /// The second leave of `keys` for the transaction `id`: seconds of signing. `randomness` must be fresh.
    #[must_use]
    pub fn sign(keys: &keys::Spend, id: &Digest, randomness: [u8; 32]) -> Box<Fallback> {
        let (key, enroll, signature) = keys::t_fallback(keys, id, randomness);
        Box::new(Fallback { key, enroll, signature })
    }

    /// Whether this is the leave of the key whose address holds `other` beside it, for the transaction `id`.
    /// Whether its key and enroll commitments are what the address `other` holds.
    fn binds(&self, other: &TAddr) -> bool {
        keys::t_other_of(&self.key, &self.enroll) == *other
    }

    fn signs(&self, id: &Digest) -> bool {
        keys::t_fallback_verify(&self.key, id, &self.signature)
    }

    fn encode(&self) -> Vec<u8> {
        [&self.key[..], &self.enroll[0], &self.enroll[1], &self.signature[..]].concat()
    }

    fn decode(b: &mut &[u8]) -> Option<Box<Fallback>> {
        Some(Box::new(Fallback { key: *take(b)?, enroll: [*take(b)?, *take(b)?], signature: Box::new(*take(b)?) }))
    }
}

/// What spends an output at a hash-locked address (`keys::t_locked`) besides the spender's key and signature.
pub struct Locked {
    /// The height from which the refund spends alone.
    pub height: u64,
    /// The other party's transparent address: the refund's when the owner claims, the owner's on a refund.
    pub other: TAddr,
    /// The owner's claim, good in a block below `height`: the secret, which the chain then shows to all. `Err`
    /// with the lock itself, its SHA-256, when the refund takes the coins back.
    pub secret: Result<[u8; 32], [u8; 32]>,
}

/// A signer's ML-DSA-87 key, what its address holds beside it and its signature over the spending transaction's ID.
pub type Second = ([u8; T_KEY], TAddr, [u8; T_SIGNATURE]);

impl TInput {
    /// Whether this input may spend an output paid to `t_addr`, in the transaction with this `id` and `not_before`,
    /// in a block at the height `block`. The address is compared whole: the keys shown must be the address's
    /// under SHAKE256 and under BLAKE2b-512.
    ///
    /// A locked output is its owner's with the secret only below the lock's height and the refund's only from it
    /// on, so that at no height can both spend it: a hold that ran out is worth nothing to the one it was for,
    /// whenever the secret comes.
    ///
    /// An ordinary address's key signs under ML-DSA-87 alone, and shows its SLH-DSA key only as the hash in `other`;
    /// from `BOTH_FROM` it signs with that key as well. The signers of a k-of-n address sign with both at every height, so
    /// that a break of either scheme alone spends nothing there.
    #[must_use]
    pub fn authorized(&self, t_addr: &TAddr, id: &Digest, not_before: u64, block: u64) -> bool {
        self.authorized_after(&[], t_addr, id, not_before, block, true)
    }

    /// [`TInput::authorized`] for an input after the transaction's inputs `before`, each of them authorized: a
    /// key's second leave is carried once a transaction, by the first input it signs, and a later input it
    /// signs carries none, so a spend of many coins from one address signs with SLH-DSA once. Without `verify`
    /// every rule but the signatures themselves, for an input whose signatures were verified under this `id` and
    /// address already: they depend on nothing else.
    #[must_use]
    pub fn authorized_after(
        &self,
        before: &[TInput],
        t_addr: &TAddr,
        id: &Digest,
        not_before: u64,
        block: u64,
        verify: bool,
    ) -> bool {
        type Signed<'a> = (&'a [u8; T_KEY], &'a TAddr, &'a [u8; T_SIGNATURE], &'a Option<Box<Fallback>>);
        let carried = |other: &TAddr| {
            let leaves = before.iter().flat_map(|input| {
                let signers = input.multi.iter().flat_map(|multi| multi.signers.iter().map(|(_, leave)| leave));
                std::iter::once(&input.fallback).chain(signers).flatten()
            });
            leaves.into_iter().any(|leave| keys::t_other_of(&leave.key, &leave.enroll) == *other)
        };
        let both = self.multi.is_some() || both_at(block);
        // ML-DSA first: a forged input costs a node the fast check alone. A second leave that an earlier input
        // carried for the key does no harm where none is asked for.
        let signed = |(key, other, signature, fallback): Signed<'_>| {
            (!verify || keys::t_verify(key, id, signature))
                && match (fallback, carried(other)) {
                    (Some(leave), false) => both && leave.binds(other) && (!verify || leave.signs(id)),
                    (None, carried) => carried || !both,
                    (Some(_), true) => false,
                }
        };
        if let Some(multi) = &self.multi {
            // Exactly `k` members sign, each once, in the members' order, so a spend has one form.
            let first = (&self.key, &self.other, &self.signature, &self.fallback);
            let rest = multi.signers.iter().map(|(second, fallback)| (&second.0, &second.1, &second.2, fallback));
            let mut last = None;
            let all = std::iter::once(first).chain(rest).all(|signer| {
                let place = multi.place(signer.0, signer.1);
                let rising = place.is_some() && (last.is_none() || place > last);
                last = place;
                rising && signed(signer)
            });
            return (MULTI_FROM..).contains(&block)
                && multi.address() == *t_addr
                && multi.signers.len() + 1 == usize::from(multi.k)
                && all;
        }
        let own = keys::t_addr(&self.key, &self.other);
        let (paid_to, agreed) = match &self.locked {
            None => (own, true),
            Some(Locked { height, other, secret: Ok(secret) }) => {
                (keys::t_locked(&own, other, *height, &note::locked_by(LockHash::Sha256, secret)), block < *height)
            }
            Some(Locked { height, other, secret: Err(lock) }) => {
                (keys::t_locked(other, &own, *height, lock), not_before >= *height)
            }
        };
        paid_to == *t_addr && agreed && signed((&self.key, &self.other, &self.signature, &self.fallback))
    }

    /// Whether it is a coin a contract holds: it shows no key and no signature, and is spent where the transaction
    /// calls the contract at its address and the code says yes (spec: "Contracts"). No key hashes to such an
    /// address, so nothing signs for it.
    #[must_use]
    pub fn held(&self) -> bool {
        let bare = self.locked.is_none() && self.fallback.is_none() && self.multi.is_none();
        bare && self.key == [0; T_KEY] && self.other == [0; T_ADDR] && self.signature == [0; T_SIGNATURE]
    }

    /// Its bytes on the wire.
    fn len(&self) -> usize {
        let rest = self.locked.as_ref().map_or(0, |_| 8 + T_ADDR + 32)
            + self.fallback.as_ref().map_or(0, |_| FALLBACK)
            + self.multi.as_ref().map_or(0, Multi::len);
        T_INPUT + rest
    }
}

/// A transparent output: public coins at a public address.
pub struct TOutput {
    /// Amount in smallest units.
    pub value: u64,
    /// Who may spend it.
    pub t_addr: TAddr,
}

/// A contract's code as a transaction brings it, with what the caller hands it (spec: "Contracts"). Like a
/// signature it is no part of the ID: it changes nothing the transaction does, only whether it may be so.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Called {
    /// The code: its hash is the contract's address.
    pub code: Vec<u8>,
    /// What the code reads beside the transaction: a signed word, a secret.
    pub args: Vec<Vec<u8>>,
}

/// A transaction: a shielded part, a transparent part, or both.
pub struct Tx {
    /// Proof format.
    pub version: u16,
    /// A recent tree root the inputs are proven under.
    pub anchor: Digest,
    /// No block below this height may include it: the time lock of a swap refund. Wallets set the current height.
    pub not_before: u64,
    /// A swap secret whose SHA-256 opens a hash lock, or random bytes; the two look alike (spec: "Swaps").
    pub reveal: [u8; 32],
    /// The pool its inputs are in and its outputs go to, whose tree the anchor is a root of (spec: "The pool
    /// schedule"); 0 when nothing is shielded.
    pub pool: u32,
    /// One per input; each may appear on chain once.
    pub nullifiers: Vec<Digest>,
    /// The new notes.
    pub outputs: Vec<Output>,
    /// Notes moved to the newest pool, each made in the open as a reward is: what leaves `pool` shows.
    pub moves: Vec<Minted>,
    /// Transparent outputs spent.
    pub t_inputs: Vec<TInput>,
    /// Transparent outputs made.
    pub t_outputs: Vec<TOutput>,
    /// Public, in smallest units.
    pub fee: u64,
    /// The spend's proof, relayed with the transaction. Empty when nothing is shielded.
    pub proof: Vec<u8>,
    /// A relay's bond this transaction posts, or a change its owner makes to one.
    pub bond: Option<Bond>,
    /// What its transparent outputs carry beside their coins, each by its output's index, in rising order.
    pub carried: Vec<(u16, Asset)>,
    /// The contracts it calls: those whose tokens and objects it makes, changes or destroys.
    pub calls: Vec<Called>,
}

/// A note made in the open, its value public and its commitments recomputed by anyone: a miner's reward, or a note
/// moved to the newest pool.
pub struct Minted {
    /// Amount in smallest units.
    pub value: u64,
    /// `hash(inner, owner tag, r, lock)`: hides the owner, lets anyone recompute `cm`.
    pub inner: Digest,
    /// The same of the second commitment, so anyone can recompute `cm2` too.
    pub inner2: Digest,
    /// The note as it goes on chain, sealed to its owner.
    pub output: Output,
}

impl Minted {
    /// The wire bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let out = &self.output;
        [&self.value.to_le_bytes()[..], &self.inner, &self.inner2, &out.cm, &out.cm2, out.kem.as_slice(), &out.sealed]
            .concat()
    }

    /// One from the front of `b`.
    pub fn decode(b: &mut &[u8]) -> Option<Minted> {
        let value = u64::from_le_bytes(*take(b)?);
        let (inner, inner2) = (*take(b)?, *take(b)?);
        Some(Minted { value, inner, inner2, output: output(b)? })
    }

    /// Whether both commitments open to the public value under `rho`, and the sealed note is of the standard size.
    #[must_use]
    pub fn opens(&self, rho: &Digest) -> bool {
        self.output.cm == note::commitment(self.value, rho, &self.inner)
            && self.output.cm2 == note::commitment2(self.value, rho, &self.inner2)
            && self.output.sealed.len() == SEALED
    }
}

/// The most bytes of a block, beside their proofs, that transactions moving no note take: three quarters, the rest
/// kept for moves (spec: "The pool schedule").
pub const UNMOVED: usize = BLOCK / 4 * 3;

/// The most bytes of proofs beside a block that transactions moving no note carry: three quarters again. A block
/// with no merge fills its proofs long before its bytes (about 70 payments of 568 kB), so without this the quarter
/// above would keep no move's place.
pub const UNMOVED_PROOFS: usize = PROOFS / 4 * 3;

/// The most notes one transaction moves.
pub const MOVES: usize = 16;

/// The `rho` of the `index`th note a transaction with first nullifier `nf` moves: past every output's, which the
/// proof fixes at `note::rho(nf, i)` for the first 16, so no moved note and output share one.
#[must_use]
pub fn moved_rho(nf: &Digest, index: u32) -> Digest {
    note::rho(nf, 0x8000_0000 | index)
}

/// A relay's bond as the chain holds it (spec: "How a relay is paid"): its posting, which its owner signs, or a change
/// its owner signs by spending an input whose own address is the owner's. None of the changes moves the end or the
/// returns.
pub enum Bond {
    /// Posts a bond for `name`: its value leaves the transaction in the open ([`Tx::t_out`]) and the state holds it
    /// in an entry, no coin of anyone's. `returns` are sealed to the owner's wallet at the value posted; the chain mints
    /// them at the end at what the entry then holds.
    Post {
        /// The relay, by its own word that the owner may hold its bond.
        claim: Claim,
        /// The owner's ML-DSA-87 key, which signs the changes too.
        key: Box<[u8; T_KEY]>,
        /// What the owner's address holds beside that key (`keys::t_other`).
        other: TAddr,
        /// The two returns: the bond less the pay a wrong may still take, then that pay `HOLD` later.
        returns: Box<[Minted; 2]>,
        /// The owner's signature over the transaction's ID, which leaves this out. Without it whoever read a relay's
        /// word in the chain could post with it, the returns sealed to themselves.
        signature: Box<[u8; T_SIGNATURE]>,
    },
    /// The entry is not renewed at its end.
    Leave(Entry),
    /// The entry is the new name's from this block on.
    Rename(Entry, Claim),
    /// The entry's name is registered no longer; its coins stay locked to the end.
    Revoke(Entry),
}

/// A relay's word that whoever holds the key of an address may register it by a bond, until a time. Without it one
/// could post for a name seen in a waiting posting, and the relay would work for another's bond; without the time an
/// owner the relay once named could take its name back whenever it was free.
#[derive(Clone)]
pub struct Claim {
    /// The relay's lasting key, whose hash is its name.
    pub key: Box<[u8; T_KEY]>,
    /// The last time, in seconds since 1970, of the chain's last block that the word may go in after.
    pub until: u64,
    /// Its signature over the owner's address and `until` ([`Claim::of`]).
    pub signature: Box<[u8; T_SIGNATURE]>,
}

impl Claim {
    /// Bytes on the wire.
    pub const LEN: usize = T_KEY + 8 + T_SIGNATURE;

    /// The longest a word lasts: a week.
    pub const LASTS: u64 = 7 * 24 * 60 * 60;

    /// What a relay signs for `owner` to hold its bond on this network until `until`.
    #[must_use]
    pub fn of(owner: &TAddr, until: u64) -> Digest {
        hash(Tag::Relay, &[NETWORK, b"owner", owner, &until.to_le_bytes()])
    }

    /// The word of the relay `relay` that `owner` may hold its bond until `until`. `randomness` must be fresh.
    #[must_use]
    pub fn new(relay: &keys::Identity, owner: &TAddr, until: u64, randomness: [u8; 32]) -> Claim {
        let signature = Box::new(relay.bond(&Claim::of(owner, until), randomness));
        Claim { key: Box::new(*relay.key()), until, signature }
    }

    /// Whether the word holds after a last block of time `time`: not past its `until`, which is no more than
    /// [`Claim::LASTS`] ahead.
    #[must_use]
    pub fn fresh(&self, time: u64) -> bool {
        time <= self.until && self.until <= time.saturating_add(Claim::LASTS)
    }

    /// The relay's name.
    #[must_use]
    pub fn name(&self) -> [u8; 32] {
        keys::node_name(&self.key)
    }

    /// Whether the relay named `owner`.
    #[must_use]
    pub fn holds(&self, owner: &TAddr) -> bool {
        keys::bond_verify(&self.key, &Claim::of(owner, self.until), &self.signature)
    }

    /// The claim as bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        [&self.key[..], &self.until.to_le_bytes(), &self.signature[..]].concat()
    }

    /// The claim [`Claim::encode`] wrote, from the front of `b`.
    #[must_use]
    pub fn decode(b: &mut &[u8]) -> Option<Claim> {
        let (key, until) = (Box::new(*take(b)?), u64::from_le_bytes(*take(b)?));
        Some(Claim { key, until, signature: Box::new(*take(b)?) })
    }
}

/// A bond entry, by the ID of the transaction that posted it.
pub type Entry = Digest;

impl Bond {
    /// The posting of a bond that the address of `keys` is to own, not signed yet ([`Tx::own`]).
    #[must_use]
    pub fn post(claim: Claim, keys: &keys::Spend, returns: [Minted; 2]) -> Bond {
        Bond::Post {
            claim,
            key: Box::new(*keys.ml_dsa.verification_key.as_ref()),
            other: keys::t_other(keys),
            returns: Box::new(returns),
            signature: Box::new([0; T_SIGNATURE]),
        }
    }

    /// The address that owns the bond it posts: none for a change, whose entry says it.
    #[must_use]
    pub fn owner(&self) -> Option<TAddr> {
        if let Bond::Post { key, other, .. } = self { Some(keys::t_addr(key, other)) } else { None }
    }

    /// Whether the owner signed it in the transaction `id`. A change is signed by an input.
    #[must_use]
    pub fn signed(&self, id: &Digest) -> bool {
        if let Bond::Post { key, signature, .. } = self { keys::owner_verify(key, id, signature) } else { true }
    }

    /// The `rho` of a posting's return `index`, from the transaction's first input: its first nullifier, or else the
    /// place of its first transparent input. Each is spent once, so no two returns share one, and none is of the
    /// posting's ID, which covers the sealed notes holding it.
    #[must_use]
    pub fn rho(tx: &Tx, index: u8) -> Option<Digest> {
        let (kind, first) = match (tx.nullifiers.first(), tx.t_inputs.first()) {
            (Some(nf), _) => (0u8, nf.to_vec()),
            (None, Some(input)) => (1, [&input.tx[..], &input.index.to_le_bytes()].concat()),
            (None, None) => return None,
        };
        Some(hash(Tag::Returned, &[&[kind], &first, &[index]]))
    }

    /// The relay it registers, by name: none for a change that names no new one.
    #[must_use]
    pub fn name(&self) -> Option<[u8; 32]> {
        match self {
            Bond::Post { claim, .. } | Bond::Rename(_, claim) => Some(claim.name()),
            Bond::Leave(_) | Bond::Revoke(_) => None,
        }
    }

    /// The value it posts, which both returns are sealed at: nothing for a change.
    #[must_use]
    pub fn posts(&self) -> u64 {
        if let Bond::Post { returns, .. } = self { returns[0].value } else { 0 }
    }

    /// Whether a posting in `tx` posts something and both its returns open to that value under their `rho`. Every
    /// other rule is the state's.
    fn opens(tx: &Tx) -> bool {
        let Some(Bond::Post { returns, .. }) = &tx.bond else { return true };
        let opens = |(ret, index): (&Minted, u8)| Bond::rho(tx, index).is_some_and(|rho| ret.opens(&rho));
        returns[0].value > 0 && returns[1].value == returns[0].value && returns.iter().zip(0..).all(opens)
    }

    /// The bond as a transaction carries it, signature and all.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let signature = if let Bond::Post { signature, .. } = self { &signature[..] } else { &[] };
        [&self.body()[..], signature].concat()
    }

    /// Its bytes but for the owner's signature.
    fn body(&self) -> Vec<u8> {
        match self {
            Bond::Post { claim, key, other, returns, .. } => {
                [&[0][..], &claim.encode(), &key[..], other, &returns[0].encode(), &returns[1].encode()].concat()
            }
            Bond::Leave(at) => [&[1][..], at].concat(),
            Bond::Rename(at, claim) => [&[2][..], at, &claim.encode()].concat(),
            Bond::Revoke(at) => [&[3][..], at].concat(),
        }
    }

    fn decode(mut b: &[u8]) -> Option<Bond> {
        let b = &mut b;
        let bond = match take::<1>(b)?[0] {
            0 => {
                let (claim, key, other) = (Claim::decode(b)?, Box::new(*take(b)?), *take(b)?);
                let returns = Box::new([Minted::decode(b)?, Minted::decode(b)?]);
                Bond::Post { claim, key, other, returns, signature: Box::new(*take(b)?) }
            }
            1 => Bond::Leave(*take(b)?),
            2 => Bond::Rename(*take(b)?, Claim::decode(b)?),
            3 => Bond::Revoke(*take(b)?),
            _ => return None,
        };
        b.is_empty().then_some(bond)
    }
}

/// The most payments of one shape a merge covers: its prover has a level for a merge of two payments and one for
/// a merge of two merges of two, and none yet for merges of four.
pub const MERGED_MOST: usize = 4;

/// Which of `txs` one merge can cover (`docs/block.md`): the first [`MERGED_MOST`] of each shape, when another
/// of them has it, since a merge is a tree for each shape and a tree is of two payments or more. The rest keep
/// their own proofs.
#[must_use]
pub fn merges(txs: &[&Tx]) -> Vec<bool> {
    let shape = |tx: &Tx| (tx.nullifiers.len(), tx.outputs.len());
    let twice = |of: (usize, usize)| txs.iter().filter(|tx| shape(tx) == of).count() > 1;
    let before = |at: usize| txs[..at].iter().filter(|tx| shape(tx) == shape(txs[at])).count();
    (0..txs.len())
        .map(|at| SHAPES.contains(&shape(txs[at])) && twice(shape(txs[at])) && before(at) < MERGED_MOST)
        .collect()
}

/// A transaction and `t_in`, the total its transparent inputs bring.
pub type Paid<'a> = (&'a Tx, u64);

/// What a node asks of what checks proofs for it (spec: "Proof versions", "Scalability").
#[derive(Clone, Copy)]
pub enum Proved<'a> {
    /// Whether the transaction, whose transparent inputs bring this much, carries a proof of its shielded part.
    Tx(&'a Tx, u64),
    /// Whether the bytes are one proof that each of these payments, in their order, has a proof of its shielded
    /// part.
    Merge(&'a [Paid<'a>], &'a [u8]),
}

impl Tx {
    /// Signs the bond it posts with the owner's `keys`, once all else but the inputs' signatures is in it. `randomness`
    /// must be fresh.
    pub fn own(&mut self, keys: &keys::Spend, randomness: [u8; 32]) {
        let id = self.id();
        if let Some(Bond::Post { signature, .. }) = &mut self.bond {
            **signature = keys::owner_sign(keys, &id, randomness);
        }
    }

    /// Every field but the proof, the transparent signatures and a bond's owner's, and the network: what the keys sign
    /// and the proof is bound to. No signature over it is in it, so nobody can change the ID of a transaction they did not
    /// make.
    #[must_use]
    pub fn id(&self) -> Digest {
        let (version, fee, not_before) =
            (self.version.to_le_bytes(), self.fee.to_le_bytes(), self.not_before.to_le_bytes());
        let counts = [self.nullifiers.len(), self.outputs.len(), self.t_inputs.len(), self.t_outputs.len()]
            .map(|n| count(n).to_le_bytes())
            .concat();
        let numbers: Vec<_> = self.t_inputs.iter().map(|input| input.index.to_le_bytes()).collect();
        let values: Vec<_> = self.t_outputs.iter().map(|out| out.value.to_le_bytes()).collect();
        // An input at a k-of-n address names the address, not who signs: the members sign one after another.
        let multis: Vec<Option<TAddr>> =
            self.t_inputs.iter().map(|input| input.multi.as_ref().map(Multi::address)).collect();
        let (pool, moves) = (self.pool.to_le_bytes(), [count(self.moves.len()).to_le_bytes()].concat());
        let mut parts: Vec<&[u8]> = vec![NETWORK, &version, &self.anchor, &not_before, &self.reveal, &counts];
        parts.extend([&pool[..], &moves]);
        parts.extend(self.nullifiers.iter().map(|nf| &nf[..]));
        for out in &self.outputs {
            parts.extend([&out.cm[..], &out.cm2, out.kem.as_slice(), &out.sealed]);
        }
        // Each move whole: a relay or miner who changed its `inner` would take the coins.
        let made: Vec<Vec<u8>> = self.moves.iter().map(Minted::encode).collect();
        parts.extend(made.iter().map(Vec::as_slice));
        for ((input, index), multi) in self.t_inputs.iter().zip(&numbers).zip(&multis) {
            match multi {
                Some(address) => parts.extend([&input.tx[..], index, address]),
                None => parts.extend([&input.tx[..], index, &input.key, &input.other]),
            }
        }
        for (out, value) in self.t_outputs.iter().zip(&values) {
            parts.extend([&value[..], &out.t_addr]);
        }
        parts.push(&fee);
        // A transaction that carries nothing has the ID it had before outputs carried anything.
        let carried = self.carried_bytes();
        parts.extend((!carried.is_empty()).then_some(&carried[..]));
        // A transaction with no bond has the ID it had before bonds were held.
        let bond = self.bond.as_ref().map(Bond::body);
        parts.extend(bond.as_deref());
        hash(Tag::Tx, &parts)
    }

    /// Whether it has a shielded part, and so an anchor and a proof to check.
    #[must_use]
    pub fn shielded(&self) -> bool {
        !self.nullifiers.is_empty()
    }

    /// The least fee it is relayed for ([`fee_floor`]).
    #[must_use]
    pub fn floor(&self) -> u64 {
        fee_floor(self.outputs.len(), self.transparent())
    }

    /// Bytes of transparent inputs and outputs, which a block may hold only `TRANSPARENT` of, and [`CALLED`] for each
    /// call.
    #[must_use]
    pub fn transparent(&self) -> usize {
        let bond = self.bond.as_ref().map_or(0, |bond| bond.encode().len());
        let carried = self.carried_bytes().len() + self.calls_bytes().len() + self.calls.len() * CALLED;
        self.t_inputs.iter().map(TInput::len).sum::<usize>() + self.t_outputs.len() * T_OUTPUT + bond + carried
    }

    /// The contracts it calls as the wire has them, or nothing where it calls none.
    fn calls_bytes(&self) -> Vec<u8> {
        let long = |bytes: &[u8]| [&count(bytes.len()).to_le_bytes()[..], bytes].concat();
        let each = self.calls.iter().flat_map(|call| {
            let args = call.args.iter().flat_map(|arg| long(arg));
            long(&call.code).into_iter().chain([u8::try_from(call.args.len()).unwrap_or(u8::MAX)]).chain(args)
        });
        let number = u8::try_from(self.calls.len()).unwrap_or(u8::MAX);
        if self.calls.is_empty() { Vec::new() } else { [CALLS, number].into_iter().chain(each).collect() }
    }

    /// What its outputs carry as the wire and the ID have it, or nothing where they carry nothing.
    fn carried_bytes(&self) -> Vec<u8> {
        let each =
            self.carried.iter().flat_map(|(output, asset)| [&output.to_le_bytes()[..], &asset.encode()].concat());
        let number = count(self.carried.len()).to_le_bytes();
        if self.carried.is_empty() { Vec::new() } else { [CARRIED].into_iter().chain(number).chain(each).collect() }
    }

    /// `t_out`: what leaves the pool in the open, the transparent outputs, the moves and a bond posted together: the
    /// statement's public total, which the proof balances the inputs against.
    #[must_use]
    pub fn t_out(&self) -> u64 {
        self.opened().sum() // `decode` checked that it fits
    }

    fn opened(&self) -> impl Iterator<Item = u64> {
        let moved = self.moves.iter().map(|made| made.value);
        self.t_outputs.iter().map(|out| out.value).chain(moved).chain(self.bond.as_ref().map(Bond::posts))
    }

    /// The wire bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        self.bytes(&self.proof)
    }

    /// The wire bytes with `proof` where the proof is.
    fn bytes(&self, proof: &[u8]) -> Vec<u8> {
        let head = [&self.version.to_le_bytes()[..], &self.anchor, &self.not_before.to_le_bytes(), &self.reveal];
        let mut b =
            [&head.concat()[..], &self.pool.to_le_bytes(), &count(self.nullifiers.len()).to_le_bytes()[..1]].concat();
        self.nullifiers.iter().for_each(|nf| b.extend(nf));
        b.push(count(self.outputs.len()).to_le_bytes()[0]);
        for out in &self.outputs {
            b.extend([&out.cm[..], &out.cm2, out.kem.as_slice(), &out.sealed].concat());
        }
        b.push(count(self.moves.len()).to_le_bytes()[0]);
        self.moves.iter().for_each(|made| b.extend(made.encode()));
        b.extend(count(self.t_inputs.len()).to_le_bytes());
        for input in &self.t_inputs {
            let index = input.index.to_le_bytes();
            b.extend([&input.tx[..], &index, &input.key, &input.other, &input.signature].concat());
            // 0 for an address of one key, 3 for a locked one claimed with its secret, 4 for a locked one taken back,
            // 5 for a k-of-n address; and 8 more when the key has its second leave after the rest.
            let locked = input.locked.as_ref().map_or(0, |locked| 3 + u8::from(locked.secret.is_err()));
            let kind = if input.multi.is_some() { 5 } else { locked };
            b.push(kind + 8 * u8::from(input.fallback.is_some()));
            if let Some(Locked { height, other, secret: Ok(hash) | Err(hash) }) = &input.locked {
                b.extend([&height.to_le_bytes()[..], other, hash].concat());
            }
            if let Some(leave) = &input.fallback {
                b.extend(leave.encode());
            }
            if let Some(multi) = &input.multi {
                let small = |n: usize| u8::try_from(n).unwrap_or(u8::MAX);
                b.extend([multi.k, small(multi.members.len()), small(multi.signers.len())]);
                b.extend(multi.members.concat());
                for ((key, other, signature), fallback) in
                    multi.signers.iter().map(|(second, fallback)| (&**second, fallback))
                {
                    b.push(u8::from(fallback.is_some()));
                    b.extend([&key[..], other, signature].concat());
                    b.extend(fallback.as_ref().map_or_else(Vec::new, |leave| leave.encode()));
                }
            }
        }
        b.extend(count(self.t_outputs.len()).to_le_bytes());
        for out in &self.t_outputs {
            b.extend([&out.value.to_le_bytes()[..], &out.t_addr].concat());
        }
        b.extend(self.fee.to_le_bytes());
        b.extend(u32::try_from(proof.len()).unwrap_or(u32::MAX).to_le_bytes());
        b.extend(proof);
        b.extend(self.carried_bytes());
        b.extend(self.calls_bytes());
        b.extend(self.bond.as_ref().map_or_else(Vec::new, Bond::encode));
        b
    }

    /// The wire bytes with the proof's hash where the proof is. A block commits to these, so a block is still its
    /// header's once its proofs are dropped, and a transaction read from these bytes is `pruned`.
    #[must_use]
    pub fn light(&self) -> Vec<u8> {
        if self.proof.is_empty() || self.pruned() {
            return self.encode();
        }
        self.bytes(&self.proof_hash())
    }

    /// The hash a block carries where the proof was once it is pruned.
    #[must_use]
    pub fn proof_hash(&self) -> Digest {
        hash(Tag::Light, &[&self.proof])
    }

    /// The bytes the proof takes beyond its hash: what counts against [`PROOFS`].
    #[must_use]
    pub fn beside(&self) -> usize {
        self.proof.len().saturating_sub(64)
    }

    /// Whether the proof's hash stands where the proof was. No proof is this short, so none is taken for one.
    #[must_use]
    pub fn pruned(&self) -> bool {
        self.proof.len() == 64
    }

    /// A transaction from wire bytes, or `None` unless every byte is used and every shape rule holds.
    #[must_use]
    pub fn decode(mut b: &[u8]) -> Option<Tx> {
        let version = u16::from_le_bytes(*take(&mut b)?);
        let anchor = *take(&mut b)?;
        let not_before = u64::from_le_bytes(*take(&mut b)?);
        let reveal = *take(&mut b)?;
        let pool = u32::from_le_bytes(*take(&mut b)?);
        let inputs = take::<1>(&mut b)?[0];
        let nullifiers = (0..inputs).map(|_| take(&mut b).copied()).collect::<Option<_>>()?;
        let outputs = take::<1>(&mut b)?[0];
        let outputs = (0..outputs).map(|_| output(&mut b)).collect::<Option<_>>()?;
        let moves = take::<1>(&mut b)?[0];
        let moves = (0..moves).map(|_| Minted::decode(&mut b)).collect::<Option<_>>()?;
        let t_inputs = u16::from_le_bytes(*take(&mut b)?);
        let t_inputs = (0..t_inputs).map(|_| t_input(&mut b)).collect::<Option<_>>()?;
        let t_outputs = u16::from_le_bytes(*take(&mut b)?);
        let t_outputs = (0..t_outputs).map(|_| t_output(&mut b)).collect::<Option<_>>()?;
        let fee = u64::from_le_bytes(*take(&mut b)?);
        let len = usize::try_from(u32::from_le_bytes(*take(&mut b)?)).ok()?;
        let (proof, mut rest) = (b.get(..len)?.to_vec(), &b[len..]);
        let carried = if rest.first() == Some(&CARRIED) { read_carried(&mut rest)? } else { Vec::new() };
        let calls = if rest.first() == Some(&CALLS) { read_calls(&mut rest)? } else { Vec::new() };
        let bond = if rest.is_empty() { None } else { Some(Bond::decode(rest)?) };
        let tx = Tx {
            version,
            anchor,
            not_before,
            reveal,
            pool,
            nullifiers,
            outputs,
            moves,
            t_inputs,
            t_outputs,
            fee,
            proof,
            bond,
            carried,
            calls,
        };
        tx.well_formed().then_some(tx)
    }

    fn well_formed(&self) -> bool {
        let unique = |list: &[&Digest]| list.iter().enumerate().all(|(i, x)| !list[..i].contains(x));
        let cms: Vec<&Digest> =
            self.outputs.iter().chain(self.moves.iter().map(|made| &made.output)).map(|out| &out.cm).collect();
        let spends: HashSet<_> = self.t_inputs.iter().map(|input| (input.tx, input.index)).collect();
        // Something is always spent, a nullifier or a transparent output, so no two transactions share an ID.
        let shape = match (self.nullifiers.len(), self.outputs.len()) {
            (0, 0) => !self.t_inputs.is_empty() && self.proof.is_empty(),
            shape => SHAPES.contains(&shape) && (1..=MAX_PROOF).contains(&self.proof.len()),
        };
        self.version == VERSION
            && shape
            && unique(&self.nullifiers.iter().collect::<Vec<_>>())
            && unique(&cms)
            && self.outputs.iter().all(|out| out.sealed.len() == SEALED)
            && spends.len() == self.t_inputs.len()
            && Bond::opens(self)
            && self.transparent() <= TRANSPARENT
            && self.opened().try_fold(self.fee, u64::checked_add).is_some()
            // A move spends a note, whose nullifier fixes its `rho`, and moves something.
            && self.moves.len() <= MOVES
            && (self.moves.is_empty() && self.pool == 0 || self.shielded())
            && self.moves.iter().all(|made| made.value > 0 && made.output.sealed.len() == SEALED)
            && self.carries()
            && self.calls()
    }

    /// Whether the contracts it calls are within their bounds, none twice, and nothing is shielded and no bond is
    /// posted or changed.
    fn calls(&self) -> bool {
        let within = |call: &Called| {
            (1..=CODE).contains(&call.code.len()) && call.args.len() <= ARGS && call.args.iter().all(|a| a.len() <= ARG)
        };
        let once = self.calls.iter().enumerate().all(|(i, call)| self.calls[..i].iter().all(|c| c.code != call.code));
        self.calls.is_empty()
            || !self.shielded()
                && self.bond.is_none()
                && self.calls.len() <= CALLS_MOST
                && once
                && self.calls.iter().all(within)
    }

    /// Whether what it carries is carried by outputs it has, one thing an output and in their order, each
    /// holding its deposit, and nothing is shielded and no bond is posted or changed.
    fn carries(&self) -> bool {
        let held = |(output, asset): &(u16, Asset)| {
            self.t_outputs.get(usize::from(*output)).is_some_and(|out| out.value >= asset.deposit())
        };
        let rising = self.carried.windows(2).all(|pair| pair[0].0 < pair[1].0);
        self.carried.is_empty() || !self.shielded() && self.bond.is_none() && rising && self.carried.iter().all(held)
    }
}

/// Reads one output (cm, cm2, ML-KEM ciphertext, sealed note) from the front of `b`.
pub fn output(b: &mut &[u8]) -> Option<Output> {
    let (cm, cm2) = (*take(b)?, *take(b)?);
    let kem = MlKem1024Ciphertext::from(*take::<KEM>(b)?);
    Some(Output { cm, cm2, kem, sealed: take::<SEALED>(b)?.to_vec() })
}

fn t_input(b: &mut &[u8]) -> Option<TInput> {
    let (tx, index) = (*take(b)?, u32::from_le_bytes(*take(b)?));
    let (key, other, signature) = (*take(b)?, *take(b)?, *take(b)?);
    let kind = take::<1>(b)?[0];
    let locked = match kind & 7 {
        _ if kind > 15 => return None,
        0 | 5 => None, // 5: a k-of-n address, its rest after the leaves
        kind @ (3 | 4) => {
            let (height, other, hash) = (u64::from_le_bytes(*take(b)?), *take(b)?, *take(b)?);
            Some(Locked { height, other, secret: if kind == 3 { Ok(hash) } else { Err(hash) } })
        }
        _ => return None,
    };
    let fallback = if kind & 8 == 0 { None } else { Some(Fallback::decode(b)?) };
    let multi = if kind & 7 == 5 { Some(multi(b)?) } else { None };
    Some(TInput { tx, index, key, other, signature, locked, fallback, multi })
}

/// The rest of an input at a k-of-n address: `k`, `n`, how many sign after the first, the members, the signers.
fn multi(b: &mut &[u8]) -> Option<Multi> {
    let [k, n, signing] = *take::<3>(b)?;
    let (k, n, signing) = (k, usize::from(n), usize::from(signing));
    if k == 0 || usize::from(k) > n || n > MULTI_MOST || signing >= usize::from(k) {
        return None;
    }
    let members: Vec<TAddr> = (0..n).map(|_| take(b).copied()).collect::<Option<_>>()?;
    if (1..n).any(|i| members[..i].contains(&members[i])) {
        return None;
    }
    let signer = |b: &mut &[u8]| {
        let fallback = match take::<1>(b)?[0] {
            0 => false,
            1 => true,
            _ => return None,
        };
        let second = Box::new((*take(b)?, *take(b)?, *take(b)?));
        Some((second, if fallback { Some(Fallback::decode(b)?) } else { None }))
    };
    let signers = (0..signing).map(|_| signer(b)).collect::<Option<_>>()?;
    Some(Multi { k, members, signers })
}

/// Reads what a transaction's outputs carry from the front of `b`, which begins with [`CARRIED`].
fn read_carried(b: &mut &[u8]) -> Option<Vec<(u16, Asset)>> {
    let number = u16::from_le_bytes(*take::<3>(b)?.last_chunk()?);
    (0..number)
        .map(|_| Some((u16::from_le_bytes(*take(b)?), Asset::decode(b)?)))
        .collect::<Option<Vec<_>>>()
        .filter(|all| !all.is_empty())
}

/// Reads the contracts a transaction calls from the front of `b`, which begins with [`CALLS`].
fn read_calls(b: &mut &[u8]) -> Option<Vec<Called>> {
    let long = |b: &mut &[u8]| {
        let long = usize::from(u16::from_le_bytes(*take(b)?));
        let (bytes, rest) = b.split_at_checked(long)?;
        *b = rest;
        Some(bytes.to_vec())
    };
    let number = take::<2>(b)?[1];
    (0..number)
        .map(|_| {
            let (code, args) = (long(b)?, take::<1>(b)?[0]);
            Some(Called { code, args: (0..args).map(|_| long(b)).collect::<Option<_>>()? })
        })
        .collect::<Option<Vec<_>>>()
        .filter(|all| !all.is_empty())
}

fn t_output(b: &mut &[u8]) -> Option<TOutput> {
    Some(TOutput { value: u64::from_le_bytes(*take(b)?), t_addr: *take(b)? })
}

/// Takes `N` bytes from the front of `b`, or `None` if there are fewer.
pub fn take<'a, const N: usize>(b: &mut &'a [u8]) -> Option<&'a [u8; N]> {
    let (head, rest) = b.split_first_chunk::<N>()?;
    *b = rest;
    Some(head)
}

/// A count as it goes on the wire: shielded ones are at most 16 and take its low byte. One that does not fit is too
/// many for `TRANSPARENT` or `SHAPES`, so the bytes fail to decode.
fn count(n: usize) -> u16 {
    u16::try_from(n).unwrap_or(u16::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use note::{Note, send};
    use std::collections::BTreeSet;

    fn tx() -> Tx {
        let to = keys::address(&[1; 32], 0);
        let note = |value: u8| Note { value: value.into(), rho: [value; 64], memo: [0; note::MEMO], lock: None };
        Tx {
            version: VERSION,
            anchor: [7; 64],
            not_before: 500,
            reveal: [8; 32],
            pool: 0,
            moves: vec![],
            nullifiers: vec![[1; 64], [2; 64]],
            outputs: vec![send(&note(5), &to, [3; 32]), send(&note(6), &to, [4; 32])],
            t_inputs: vec![],
            t_outputs: vec![],
            fee: 1_000,
            proof: vec![9; 100],
            bond: None,
            carried: vec![],
            calls: vec![],
        }
    }

    fn input() -> TInput {
        TInput {
            tx: [5; 64],
            index: 1,
            key: [0; T_KEY],
            other: [0; T_ADDR],
            signature: [0; T_SIGNATURE],
            locked: None,
            fallback: None,
            multi: None,
        }
    }

    /// Spends one transparent output of 100 to two addresses, signed by its owner.
    fn payment() -> Tx {
        let keys = keys::transparent(&[1; 32], 0);
        let mut tx = Tx {
            nullifiers: vec![],
            outputs: vec![],
            t_inputs: vec![TInput { key: *keys.ml_dsa.verification_key.as_ref(), ..input() }],
            t_outputs: vec![TOutput { value: 60, t_addr: [6; T_ADDR] }, TOutput { value: 30, t_addr: [7; T_ADDR] }],
            fee: 10,
            proof: vec![],
            ..tx()
        };
        tx.t_inputs[0].other = keys::t_other(&keys);
        tx.t_inputs[0].signature = keys::t_sign(&keys, &tx.id(), [2; 32]);
        tx
    }

    /// The second leave of `keys` over `id`, made once for each pair: SLH-DSA takes seconds.
    fn leave(keys: &keys::Spend, id: &Digest) -> Box<Fallback> {
        type Made = Vec<(Vec<u8>, Digest, Vec<u8>)>;
        static MADE: std::sync::Mutex<Made> = std::sync::Mutex::new(Vec::new());
        let whose = keys.ml_dsa.verification_key.as_ref().to_vec();
        let mut made = MADE.lock().unwrap();
        if !made.iter().any(|(k, i, _)| *k == whose && i == id) {
            made.push((whose.clone(), *id, Fallback::sign(keys, id, [3; 32]).encode()));
        }
        let (.., bytes) = made.iter().find(|(k, i, _)| *k == whose && i == id).unwrap();
        Fallback::decode(&mut &bytes[..]).unwrap()
    }

    fn claim() -> Claim {
        Claim::new(&keys::Identity::new([4; 32]), &[5; T_ADDR], 100, [1; 32])
    }

    /// A posting of `value` from `tx`'s first input, its returns sealed to an address of seed 1, signed by its owner.
    fn posted(mut tx: Tx, value: u64) -> Tx {
        let to = keys::address(&[1; 32], 0);
        let ret = |index: u8, tx: &Tx| {
            let note = Note { value, rho: Bond::rho(tx, index).unwrap(), memo: [0; note::MEMO], lock: None };
            let (output, inner, inner2) = note::seal(&note, &to, [index; 32]);
            Minted { value, inner, inner2, output }
        };
        let (returns, owner) = ([ret(0, &tx), ret(1, &tx)], keys::transparent(&[5; 32], 0));
        tx.bond = Some(Bond::post(claim(), &owner, returns));
        tx.own(&owner, [2; 32]);
        tx
    }

    #[test]
    fn a_bond_goes_on_the_wire_and_back_and_its_returns_must_open_at_one_value() {
        for tx in [posted(tx(), 70), posted(Tx { t_inputs: vec![input()], ..payment() }, 50)] {
            let back = Tx::decode(&tx.encode()).expect("a posting whose returns open is well formed");
            let paid: u64 = back.t_outputs.iter().map(|out| out.value).sum();
            assert!(back.bond.as_ref().unwrap().signed(&tx.id()), "by its owner");
            assert_eq!(back.t_out(), paid + back.bond.as_ref().unwrap().posts(), "it leaves the transaction");
            assert_eq!(
                (back.id(), back.bond.as_ref().map(Bond::encode)),
                (tx.id(), tx.bond.as_ref().map(Bond::encode))
            );
        }
        // The owner's signature is no part of the ID, and holds for that ID alone.
        let (mut spoiled, good) = (posted(tx(), 70), posted(tx(), 70));
        if let Some(Bond::Post { signature, .. }) = &mut spoiled.bond {
            signature[9] ^= 1;
        }
        assert!(spoiled.id() == good.id() && !spoiled.bond.as_ref().unwrap().signed(&good.id()));
        assert!(spoiled.encode() != good.encode(), "but of the bytes a block's header commits to");
        let t_outputs = vec![TOutput { value: 1, t_addr: [1; T_ADDR] }];
        for changed in [Tx { fee: 4_321, ..posted(tx(), 70) }, Tx { t_outputs, ..posted(tx(), 70) }] {
            assert!(changed.id() != good.id() && !changed.bond.as_ref().unwrap().signed(&changed.id()));
        }
        let (shielded, open) = (Bond::rho(&tx(), 0), Bond::rho(&payment(), 0));
        assert!(shielded != open && Bond::rho(&tx(), 0) != Bond::rho(&tx(), 1), "no two returns share a rho");
        // Nothing posted, a return that says another value, or one of the other's `rho`: refused at decoding.
        let none = posted(tx(), 0);
        let mut more = posted(tx(), 70);
        if let Some(Bond::Post { returns, .. }) = &mut more.bond {
            returns[1].value += 1;
        }
        let mut swapped = posted(tx(), 70);
        if let Some(Bond::Post { returns, .. }) = &mut swapped.bond {
            returns.swap(0, 1);
        }
        // One whose return differs in its second commitment alone, and one that overflows with the fee.
        let mut second = posted(tx(), 70);
        if let Some(Bond::Post { returns, .. }) = &mut second.bond {
            returns[1].inner2[0] ^= 1;
        }
        let over = posted(Tx { fee: 1, ..tx() }, u64::MAX);
        for bad in [none, more, swapped, second, over] {
            assert!(Tx::decode(&bad.encode()).is_none());
        }
        for change in [Bond::Leave([1; 64]), Bond::Rename([1; 64], claim()), Bond::Revoke([1; 64])] {
            let tx = Tx { bond: Some(change), ..payment() };
            let back = Tx::decode(&tx.encode()).unwrap();
            assert_eq!(back.bond.as_ref().map(Bond::encode), tx.bond.as_ref().map(Bond::encode));
        }
        let mut cut = Tx { bond: Some(Bond::Leave([1; 64])), ..payment() }.encode();
        cut.pop();
        assert!(Tx::decode(&cut).is_none(), "a change cut short");
        assert!(claim().holds(&[5; T_ADDR]) && !claim().holds(&[6; T_ADDR]), "its word is for one owner");
        let other = Claim { key: Box::new(*keys::Identity::new([6; 32]).key()), ..claim() };
        assert!(!other.holds(&[5; T_ADDR]), "and by the relay it names alone");
        assert!(!Claim { until: 101, ..claim() }.holds(&[5; T_ADDR]), "until the time it signed");
        let fresh = |time| claim().fresh(time);
        assert_eq!((fresh(0), fresh(100), fresh(101)), (true, true, false), "a word ends at its time");
        assert!(!Claim { until: Claim::LASTS + 1, ..claim() }.fresh(0), "and lasts a week at most");
    }

    #[test]
    fn a_merge_covers_the_shapes_that_two_payments_have() {
        let of = |notes: usize| Tx {
            nullifiers: vec![[0; 64]; notes],
            outputs: (0..notes).map(|_| tx().outputs.remove(0)).collect(),
            ..tx()
        };
        let txs = [of(2), of(4), of(2), of(16), of(0), of(0)];
        assert_eq!(merges(&txs.iter().collect::<Vec<_>>()), [true, false, true, false, false, false]);
        // Six of one shape among three of another: the first four of each are merged, the rest keep their proofs.
        let txs = [of(2), of(2), of(4), of(2), of(2), of(4), of(2), of(4), of(2)];
        let merged = [true, true, true, true, true, true, false, true, false];
        assert_eq!(merges(&txs.iter().collect::<Vec<_>>()), merged);
    }

    #[test]
    fn bytes_round_trip() {
        let (tx, bytes) = (tx(), tx().encode());
        let back = Tx::decode(&bytes).unwrap();
        assert_eq!(back.id(), tx.id());
        assert_eq!(back.encode(), bytes);
    }

    #[test]
    fn the_spec_size_holds() {
        let without_proof = tx().encode().len() - 4 - 100;
        assert_eq!(without_proof, 2 + 64 + 8 + 32 + 4 + 1 + 2 * 64 + 1 + 2 * (128 + KEM + SEALED) + 1 + 2 + 2 + 8);
        assert_eq!(payment().encode().len(), 2 + 64 + 8 + 32 + 4 + 1 + 1 + 1 + 2 + 7_336 + 2 + 2 * 56 + 8 + 4);
    }

    #[test]
    fn k_of_n_members_spend_from_their_address_each_once_in_its_order() {
        let keys: Vec<_> = (0..3).map(|i| keys::transparent(&[1; 32], i)).collect();
        let members: Vec<TAddr> = keys.iter().map(keys::t_address).collect();
        let address = keys::t_multi(2, &members);
        let multi = || Some(Multi { k: 2, members: members.clone(), signers: vec![] });
        let unsigned = Tx { t_inputs: vec![TInput { multi: multi(), ..input() }], ..payment() };
        let id = unsigned.id();
        let second = |i: usize| -> Second {
            (*keys[i].ml_dsa.verification_key.as_ref(), keys::t_other(&keys[i]), keys::t_sign(&keys[i], &id, [3; 32]))
        };
        let signed = |first: usize, then: &[usize]| {
            let mut tx = Tx::decode(&unsigned.encode()).unwrap();
            let input = &mut tx.t_inputs[0];
            (input.key, input.other, input.signature) = second(first);
            input.fallback = Some(leave(&keys[first], &id));
            input.multi.as_mut().unwrap().signers =
                then.iter().map(|&i| (Box::new(second(i)), Some(leave(&keys[i], &id)))).collect();
            tx
        };
        let spends = |tx: &Tx| {
            let tx = Tx::decode(&tx.encode()).unwrap();
            tx.t_inputs[0].authorized(&address, &tx.id(), 0, MULTI_FROM)
        };
        let two = signed(0, &[2]);
        assert_eq!(two.id(), id, "who signs is not in the ID");
        assert!(spends(&two) && spends(&signed(1, &[2])) && spends(&signed(0, &[1])));
        assert!(!two.t_inputs[0].authorized(&members[0], &id, 0, MULTI_FROM), "another address");
        assert!(!spends(&signed(2, &[0])), "out of the members' order");
        assert!(!spends(&signed(0, &[0])), "one member twice");
        assert!(!spends(&signed(0, &[])), "one of two");
        let mut bare = signed(0, &[2]);
        bare.t_inputs[0].multi.as_mut().unwrap().signers[0].1 = None;
        assert!(!spends(&bare), "a signer without its second leave");
        assert!(Tx::decode(&signed(0, &[1, 2]).encode()).is_none(), "more than k");
        // An address of one member, for who wants both signatures always.
        let mut one = signed(0, &[]);
        one.t_inputs[0].multi = Some(Multi { k: 1, members: vec![members[0]], signers: vec![] });
        let own = keys::t_multi(1, &members[..1]);
        assert!(one.t_inputs[0].authorized(&own, &id, 0, MULTI_FROM));
        one.t_inputs[0].fallback = None;
        assert!(!one.t_inputs[0].authorized(&own, &id, 0, MULTI_FROM), "at every height");
        let stranger = keys::transparent(&[2; 32], 0);
        let mut forged = signed(0, &[2]);
        *forged.t_inputs[0].multi.as_mut().unwrap().signers[0].0 = (
            *stranger.ml_dsa.verification_key.as_ref(),
            keys::t_other(&stranger),
            keys::t_sign(&stranger, &id, [3; 32]),
        );
        assert!(!spends(&forged), "a key not a member's");
        let size = two.encode().len() - unsigned.encode().len();
        assert_eq!(
            size,
            1 + 7_336 - 64 - 4 - 1 + 2 * FALLBACK,
            "the second signer is its key, what it holds beside it and its signature, and each its second leave"
        );
    }

    #[test]
    fn what_outputs_carry_goes_over_the_wire_and_into_the_id() {
        let (plain, token) = (payment(), Token { issuer: [6; T_ADDR], name: *b"points\0\0\0\0\0\0\0\0\0\0", marks: 0 });
        let object = Asset::Object { issuer: [6; T_ADDR], marks: 0, data: vec![7; 257] };
        let carrying = |carried: Vec<(u16, Asset)>| {
            let mut tx = Tx { carried, ..payment() };
            (tx.t_outputs[0].value, tx.t_outputs[1].value) = (asset::DEPOSIT, 2 * asset::DEPOSIT);
            tx
        };
        let full = carrying(vec![(0, Asset::Token(token, 9)), (1, object.clone())]);
        let read = Tx::decode(&full.encode()).unwrap();
        assert_eq!((&read.carried, read.id()), (&full.carried, full.id()));
        assert_ne!(full.id(), carrying(vec![(0, Asset::Token(token, 8)), (1, object.clone())]).id(), "the ID holds it");
        assert_eq!(full.transparent(), plain.transparent() + 3 + 2 * 2 + 74 + 309, "and its bytes are paid for");
        assert_eq!(Tx::decode(&plain.encode()).unwrap().carried, vec![], "a payment that carries nothing is as it was");
        // The contracts it calls cross with it and are no part of its ID, as a signature is none.
        let calling = |calls: Vec<Called>| Tx { calls, ..carrying(vec![(0, Asset::Token(token, 9))]) };
        let call = |code: &[u8], args: &[&[u8]]| Called {
            code: code.to_vec(),
            args: args.iter().map(|a| a.to_vec()).collect(),
        };
        let called = calling(vec![call(&[0, 1], &[b"word", b""]), call(&[0], &[])]);
        let read = Tx::decode(&called.encode()).unwrap();
        assert_eq!((&read.calls, read.id()), (&called.calls, calling(vec![]).id()));
        let bytes = 2 + (2 + 2) + 1 + (2 + 4) + 2 + (2 + 1) + 1;
        assert_eq!(
            called.transparent(),
            calling(vec![]).transparent() + bytes + 2 * CALLED,
            "each weighs its work too"
        );
        for (calls, why) in [
            (vec![call(&[], &[])], "no code"),
            (vec![call(&[0; CODE + 1], &[])], "code too long"),
            (vec![call(&[0], &[&[0; ARG + 1]])], "an argument too long"),
            (vec![call(&[0], &[&[][..]; ARGS + 1])], "too many arguments"),
            (vec![call(&[0], &[]), call(&[0], &[b"x"])], "one contract twice"),
            ((0..=4).map(|n| call(&[0, n], &[])).collect(), "too many contracts"),
        ] {
            assert!(Tx::decode(&calling(calls).encode()).is_none(), "{why}");
        }
        let plain = calling(vec![]);
        let empty = [&plain.encode()[..], &[CALLS, 0]].concat();
        assert!(Tx::decode(&plain.encode()).is_some() && Tx::decode(&empty).is_none(), "called and none: one form");

        for (carried, why) in [
            (vec![(2, Asset::Token(token, 9))], "no such output"),
            (vec![(1, object.clone()), (0, Asset::Token(token, 9))], "out of order"),
            (vec![(0, Asset::Token(token, 9)), (0, Asset::Token(token, 9))], "two things on one output"),
            (vec![(0, object.clone())], "less than its deposit"),
            (vec![(0, Asset::Token(token, 0))], "an amount of nothing"),
            (vec![(1, Asset::Object { issuer: [6; T_ADDR], marks: 0, data: vec![7; asset::DATA + 1] })], "too long"),
            (vec![(0, Asset::Token(Token { marks: FREEZABLE, ..token }, 9))], "freezable, yet not public only"),
            (vec![(0, Asset::Token(Token { marks: 4, ..token }, 9))], "a mark there is not"),
            (vec![(1, Asset::Object { issuer: [6; T_ADDR], marks: FREEZABLE, data: vec![7] })], "no object is frozen"),
        ] {
            assert!(Tx::decode(&carrying(carried).encode()).is_none(), "{why}");
        }
        let marked = carrying(vec![
            (0, Asset::Token(Token { marks: PUBLIC_ONLY | FREEZABLE, ..token }, 9)),
            (1, Asset::Object { issuer: [6; T_ADDR], marks: PUBLIC_ONLY, data: vec![7] }),
        ]);
        assert_eq!(Tx::decode(&marked.encode()).unwrap().carried, marked.carried, "the marks are carried");
        let plain =
            vec![(0, Asset::Token(token, 9)), (1, Asset::Object { issuer: [6; T_ADDR], marks: 0, data: vec![7] })];
        assert_ne!(marked.id(), carrying(plain).id(), "and are in the ID");
        let mut shielded = Tx { carried: vec![(0, Asset::Token(token, 9))], ..tx() };
        shielded.t_outputs = vec![TOutput { value: asset::DEPOSIT, t_addr: [6; T_ADDR] }];
        assert!(Tx::decode(&shielded.encode()).is_none(), "nothing shielded carries anything");
        shielded.carried = vec![];
        assert!(Tx::decode(&shielded.encode()).is_some());
    }

    #[test]
    fn an_issuer_s_leave_is_needed_for_what_changes() {
        let (ours, theirs) = (
            Token { issuer: [1; T_ADDR], name: [0; 16], marks: 0 },
            Token { issuer: [2; T_ADDR], name: [0; 16], marks: 0 },
        );
        let thing = |issuer, data: &[u8]| Asset::Object { issuer: [issuer; T_ADDR], marks: 0, data: data.to_vec() };
        let held = [Asset::Token(ours, 7), Asset::Token(theirs, 5), thing(3, b"a"), thing(3, b"a")];
        let split =
            [Asset::Token(ours, 3), Asset::Token(theirs, 5), thing(3, b"a"), Asset::Token(ours, 4), thing(3, b"a")];
        assert_eq!(
            asset::changes(&held, &split),
            (vec![], BTreeSet::new()),
            "moved, split and joined by their holders"
        );
        let made = [Asset::Token(ours, 8), Asset::Token(theirs, 5), thing(3, b"a"), thing(3, b"b"), thing(4, b"a")];
        let (changed, issuers) = asset::changes(&held, &made);
        assert_eq!(changed, vec![(ours, 7, 8)]);
        assert_eq!(issuers, BTreeSet::from([[1; T_ADDR], [3; T_ADDR], [4; T_ADDR]]));
        assert_eq!(asset::changes(&held, &[]).1.len(), 3, "nothing is dropped without its issuer");

        let marked = |marks| {
            [
                Asset::Token(Token { marks, ..ours }, 7),
                Asset::Object { issuer: [3; T_ADDR], marks, data: b"a".to_vec() },
            ]
        };
        let (changed, issuers) = asset::changes(&marked(0), &marked(PUBLIC_ONLY));
        assert_eq!(changed.len(), 2, "a token with a mark is another token");
        assert_eq!(issuers, BTreeSet::from([[1; T_ADDR], [3; T_ADDR]]), "so no holder adds or drops a mark");
    }

    #[test]
    fn a_transparent_payment_round_trips_and_is_signed() {
        let (tx, keys) = (payment(), keys::transparent(&[1; 32], 0));
        let back = Tx::decode(&tx.encode()).unwrap();
        assert_eq!((back.id(), back.encode()), (tx.id(), tx.encode()));
        assert_eq!((back.t_out(), back.transparent(), back.shielded()), (90, 7_336 + 2 * 56, false));
        let t_addr = keys::t_address(&keys);
        assert!(back.t_inputs[0].authorized(&t_addr, &tx.id(), 0, 0));
        assert!(!back.t_inputs[0].authorized(&[0; T_ADDR], &tx.id(), 0, 0), "another address");
        // An address is its keys' under both hashes: one half right is not enough.
        for half in [0, T_ADDR / 2] {
            let mut other = t_addr;
            other[half] ^= 1;
            assert!(!back.t_inputs[0].authorized(&other, &tx.id(), 0, 0));
            let mut shown = payment();
            shown.t_inputs[0].other[half] ^= 1;
            assert!(!shown.t_inputs[0].authorized(&t_addr, &shown.id(), 0, 0), "nor what the input shows of it");
        }
        assert!(!back.t_inputs[0].authorized(&t_addr, &[0; 64], 0, 0), "another transaction");

        let mut resigned = payment();
        resigned.t_inputs[0].signature = keys::t_sign(&keys, &tx.id(), [6; 32]);
        assert_eq!(resigned.id(), tx.id(), "a fresh signature leaves the ID alone");
        let mut redirected = payment();
        redirected.t_outputs[0].t_addr = [0; T_ADDR];
        assert_ne!(redirected.id(), tx.id());
        assert!(!redirected.t_inputs[0].authorized(&t_addr, &redirected.id(), 0, 0), "the outputs are signed");
    }

    #[test]
    fn a_key_signs_with_its_second_key_from_the_height_set_and_not_below() {
        let (keys, mut tx) = (keys::transparent(&[1; 32], 0), payment());
        let (t_addr, id) = (keys::t_address(&keys), tx.id());
        let ok = |tx: &Tx| [0, BOTH_FROM - 1, BOTH_FROM].map(|at| tx.t_inputs[0].authorized(&t_addr, &id, 0, at));
        assert_eq!(ok(&tx), [true, true, false], "ML-DSA alone");
        tx.t_inputs[0].fallback = Some(leave(&keys, &id));
        assert_eq!(ok(&tx), [false, false, true], "one form at each height");
        assert_eq!(tx.id(), id, "a leave is no part of the ID");
        // Another key's leave, and this key's spoiled.
        tx.t_inputs[0].fallback = Some(leave(&keys::transparent(&[1; 32], 1), &id));
        assert_eq!(ok(&tx), [false; 3]);
        tx.t_inputs[0].fallback = Some(leave(&keys, &id));
        tx.t_inputs[0].fallback.as_mut().unwrap().signature[100] ^= 1;
        assert_eq!(ok(&tx), [false; 3]);
    }

    #[test]
    fn the_fee_floor_goes_by_the_shape_and_by_the_public_bytes() {
        let steps = |outputs, open| fee_floor(outputs, open) / STEP;
        assert_eq!([steps(0, 0), steps(2, 0), steps(4, 0), steps(16, 0)], [1, 1, 2, 8]);
        assert_eq!([steps(0, STEP_BYTES), steps(0, STEP_BYTES + 1), steps(16, STEP_BYTES + 1)], [1, 2, 8]);
        assert_eq!(steps(0, TRANSPARENT), 500, "a block's whole public room");
        let mut tx = payment();
        assert_eq!((tx.transparent(), tx.floor()), (open_bytes(1, 1, 2, 0), STEP));
        tx.t_inputs[0].fallback = Some(leave(&keys::transparent(&[1; 32], 0), &tx.id()));
        assert_eq!((tx.transparent(), tx.floor()), (open_bytes(1, 1, 2, BOTH_FROM), 5 * STEP));
    }

    #[test]
    fn a_key_carries_its_second_leave_once_a_transaction() {
        let keys = keys::transparent(&[1; 32], 0);
        let mut tx = payment();
        tx.t_inputs.push(TInput { index: 2, ..input() });
        (tx.t_inputs[1].key, tx.t_inputs[1].other) = (tx.t_inputs[0].key, tx.t_inputs[0].other);
        let (t_addr, id) = (keys::t_address(&keys), tx.id());
        tx.t_inputs[0].signature = keys::t_sign(&keys, &id, [2; 32]);
        tx.t_inputs[1].signature = tx.t_inputs[0].signature;
        tx.t_inputs[0].fallback = Some(leave(&keys, &id));
        let ok = |tx: &Tx| {
            (0..2).all(|i| tx.t_inputs[i].authorized_after(&tx.t_inputs[..i], &t_addr, &id, 0, BOTH_FROM, true))
        };
        assert!(ok(&tx), "the second coin rides on the first's leave");
        // Without verifying, the signatures alone go unchecked: a pool's recheck at a new tip.
        let mut spoiled = Tx::decode(&tx.encode()).unwrap();
        spoiled.t_inputs[0].signature[0] ^= 1;
        let unverified = |tx: &Tx, t_addr: &TAddr| {
            (0..2).all(|i| tx.t_inputs[i].authorized_after(&tx.t_inputs[..i], t_addr, &id, 0, BOTH_FROM, false))
        };
        assert!(!ok(&spoiled) && unverified(&spoiled, &t_addr));
        assert!(!unverified(&spoiled, &[0; T_ADDR]), "but every other rule is");
        assert!(!tx.t_inputs[1].authorized(&t_addr, &id, 0, BOTH_FROM), "alone it has none");
        tx.t_inputs[1].fallback = Some(leave(&keys, &id));
        assert!(!ok(&tx), "carried twice: one form");
        let back = Tx::decode(&tx.encode()).unwrap();
        assert_eq!(back.encode().len(), tx.encode().len());
        tx.t_inputs[1].fallback = None;
        assert_eq!(tx.encode().len() + FALLBACK, back.encode().len(), "a second coin costs 7,336 bytes, not 37,320");
    }

    #[test]
    fn a_locked_input_round_trips_and_is_spent_by_one_side_at_a_time() {
        for secret in [Ok([4; 32]), Err([5; 32])] {
            let mut tx = payment();
            tx.t_inputs[0].locked = Some(Locked { height: 9, other: [3; T_ADDR], secret });
            let (bytes, back) = (tx.encode(), Tx::decode(&tx.encode()).unwrap());
            let locked = back.t_inputs[0].locked.as_ref().unwrap();
            assert!(back.encode() == bytes && bytes.len() == payment().encode().len() + 88);
            assert!((locked.height, locked.other, locked.secret) == (9, [3; T_ADDR], secret) && back.id() == tx.id());
            // Whose turn it is goes by the block's height alone: the claim below the lock's, the refund from it.
            let keys = keys::transparent(&[1; 32], 0);
            let mut signed = payment();
            signed.t_inputs[0].key = *keys.ml_dsa.verification_key.as_ref();
            signed.t_inputs[0].other = keys::t_other(&keys);
            signed.t_inputs[0].locked = Some(Locked { height: 9, other: [3; T_ADDR], secret });
            signed.not_before = if secret.is_ok() { 0 } else { 9 };
            signed.t_inputs[0].signature = keys::t_sign(&keys, &signed.id(), [2; 32]);
            let own = keys::t_address(&keys);
            let at = match secret {
                Ok(secret) => keys::t_locked(&own, &[3; T_ADDR], 9, &note::locked_by(LockHash::Sha256, &secret)),
                Err(lock) => keys::t_locked(&[3; T_ADDR], &own, 9, &lock),
            };
            let spends = |block| signed.t_inputs[0].authorized(&at, &signed.id(), signed.not_before, block);
            assert_eq!(
                [spends(8), spends(9), spends(10)],
                if secret.is_ok() { [true, false, false] } else { [true; 3] }
            );
            // The keys alone no longer spend their own address: the lock is part of where the coins are.
            assert!(!back.t_inputs[0].authorized(&keys::t_address(&keys::transparent(&[1; 32], 0)), &back.id(), 9, 9));
        }
    }

    #[test]
    fn bad_transparent_shapes_are_refused() {
        let spoiled = |spoil: fn(&mut Tx)| {
            let mut tx = payment();
            spoil(&mut tx);
            Tx::decode(&tx.encode()).is_none()
        };
        assert!(spoiled(|tx| tx.proof = vec![1]), "a proof with nothing shielded");
        assert!(spoiled(|tx| tx.t_inputs.clear()), "nothing spent");
        assert!(spoiled(|tx| tx.t_inputs.push(payment().t_inputs.remove(0))), "the same output twice");
        assert!(spoiled(|tx| tx.t_outputs[0].value = u64::MAX), "a total that overflows");
        let inputs = |n: u32| move |tx: &mut Tx| tx.t_inputs = (0..n).map(|i| TInput { index: i, ..input() }).collect();
        let mut none = payment();
        inputs(0)(&mut none);
        let most = u32::try_from((TRANSPARENT - none.transparent()) / input().len()).unwrap();
        let refused = |n| {
            let mut tx = payment();
            inputs(n)(&mut tx);
            Tx::decode(&tx.encode()).is_none()
        };
        assert!(refused(most + 1) && !refused(most), "the cap is {most} inputs");

        let mut mixed = tx();
        mixed.t_outputs = payment().t_outputs;
        assert!(Tx::decode(&mixed.encode()).is_some(), "unshielding");
        mixed.proof.clear();
        assert!(Tx::decode(&mixed.encode()).is_none(), "notes without a proof");
    }

    #[test]
    fn the_id_ignores_the_proof_but_not_the_fee() {
        let (mut a, b) = (tx(), tx());
        a.proof = vec![1; 5];
        assert_eq!(a.id(), b.id());
        a.fee += 1;
        assert_ne!(a.id(), b.id());
        let (mut c, d) = (tx(), tx());
        c.reveal[0] ^= 1;
        assert_ne!(c.id(), d.id(), "the reveal is signed");
        c.not_before += 1;
        assert_ne!(c.id(), d.id(), "the time lock is signed");
    }

    #[test]
    fn bad_shapes_are_refused() {
        let bytes = tx().encode();
        assert!(Tx::decode(&bytes[..bytes.len() - 1]).is_none(), "short");
        assert!(Tx::decode(&[&bytes[..], &[0]].concat()).is_none(), "trailing byte");

        let mut twice = tx();
        twice.nullifiers[1] = twice.nullifiers[0];
        assert!(Tx::decode(&twice.encode()).is_none(), "same nullifier twice");

        let mut one = tx();
        one.outputs.pop();
        assert!(Tx::decode(&one.encode()).is_none(), "one output");

        let mut copied = tx();
        copied.outputs[1].cm = copied.outputs[0].cm;
        assert!(Tx::decode(&copied.encode()).is_none(), "same commitment twice");

        let mut old = tx();
        old.version = 0;
        assert!(Tx::decode(&old.encode()).is_none(), "unknown version");

        let mut big = tx();
        big.proof = vec![9; MAX_PROOF];
        assert!(Tx::decode(&big.encode()).is_some(), "a proof of the largest size");
        big.proof.push(9);
        assert!(Tx::decode(&big.encode()).is_none(), "a proof over the largest size");
    }

    #[test]
    fn garbage_never_panics() {
        for len in 0..3_000 {
            let junk: Vec<u8> =
                std::iter::successors(Some(7u8), |x| Some(x.wrapping_mul(31).wrapping_add(11))).take(len).collect();
            assert!(Tx::decode(&junk).is_none());
        }
    }
}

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
//! (transaction ID 64 | index u32 | ML-DSA-87 key 2,592 | what the address holds beside it 48 | signature 4,627) each
//! | transparent outputs u16 | (value u64 | `t_addr` 48) each | fee u64 | proof length u32 | proof | and, only in
//! a transaction that registers a relay, (bond u16 | name 32 | owner 48 | until u64).

use hash::{Digest, Tag, hash};
use keys::{T_ADDR, T_FALLBACK, T_KEY, T_SIGNATURE, TAddr};
use libcrux_ml_kem::mlkem1024::MlKem1024Ciphertext;
use note::{LockHash, Output, SEALED};
use std::collections::HashSet;

pub mod address;

/// The proof format this build understands.
pub const VERSION: u16 = 1;
/// The largest proof a transaction may carry: 1 MiB, about 1.8 times the largest measured (594 kB, 16 notes in and
/// 16 out at 256 bits). A proof's bytes grow up to 24 times as they decode, so a node spends at most about 24 MB on
/// one, where the bound before, what let the largest transaction fit a block when proofs counted in `BLOCK`, let one
/// take 0.5 GB (protocol 15, audit #35).
pub const MAX_PROOF: usize = 1 << 20;
/// Most bytes of transparent inputs and outputs a block, and so a transaction, may hold: a fifth of a block (the
/// owner's decision 2026-12-13, protocol 14; a tenth before), so the shielded pool stays the main one. Out of the
/// block's 20 MB, not added to it; shielded payments are bounded by the proofs' own room (`PROOFS`), which this
/// leaves alone. About 106 one-input transparent payments.
pub const TRANSPARENT: usize = BLOCK / 5;
/// The network: in every transaction ID, so a transaction from one chain is invalid on any other (a fork, testnet).
pub const NETWORK: &[u8] =
    if cfg!(feature = "public-test-network") { b"null0z testnet 1" } else { b"null0z testnet 0" };

/// The only (inputs, outputs) shapes allowed, padded with dummies, so a shape says little. Provisional: benchmarks.
pub const SHAPES: [(usize, usize); 3] = [(2, 2), (4, 4), (16, 16)];
/// The fee floor of the smallest shielded shape, in the smallest units: 0.00001 coin (a relay rule; the owner's
/// number, 2026-12-12).
pub const STEP: u64 = 1_000;

/// The least fee relayed for a transaction with `outputs` shielded outputs: a step for 2, 2 for 4, 8 for 16, since
/// every wallet scans every output and a proof is about as large at any shape. A transaction with nothing shielded
/// pays the smallest shape's step, so giving up privacy earns no discount. Wallets pay exactly this.
#[must_use]
pub fn fee_floor(outputs: usize) -> u64 {
    STEP * (outputs as u64 / 2).max(1)
}
const KEM: usize = 1_568;
/// Most bytes a block's coinbase and transactions may take, each proof and the merge counted as the 64 bytes of
/// its hash: what a node keeps of a block for good. Provisional (spec: "Blocks").
pub const BLOCK: usize = 20_000_000;
/// Most bytes a block's proofs and its merge may take beyond their hashes. They travel beside the block and a
/// node drops them after a day or two, so they have a limit of their own: about 70 payments with their own proofs and
/// no merge at 256 bits. The chain settles, and opens and closes
/// channels; fast payments are the channels', so a block need not carry hundreds (spec: decisions log,
/// 2026-12-10). Provisional.
pub const PROOFS: usize = 40_000_000;

const T_INPUT: usize = 64 + 4 + SIGNER + 1;
/// Bytes of a key, what its address holds beside it and its signature.
const SIGNER: usize = T_KEY + T_ADDR + T_SIGNATURE;
const T_OUTPUT: usize = 8 + T_ADDR;
/// Bytes of a key's second leave: the SLH-DSA key, the enroll secret's two commitments and the signature.
pub const FALLBACK: usize = 64 + 2 * 64 + T_FALLBACK;

/// The height from which a block may spend from a k-of-n address (`keys::t_multi`, protocol 9): block 1,000 on
/// the public test network, from the start elsewhere. A coin may be paid to one before; it stays there until then.
pub const MULTI_FROM: u64 = if cfg!(feature = "public-test-network") { 1_000 } else { 0 };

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
    /// The rest of the address, when the output is one two keys share.
    pub shared: Option<Shared>,
    /// The rest of the address, when the output is under a hash lock: never with `shared`.
    pub locked: Option<Locked>,
    /// The second leave of `key`: always, but on a channel's close that both keys sign (`Shared::second`).
    pub fallback: Option<Box<Fallback>>,
    /// The rest of the address, when the output is at a k-of-n address: never with `shared` or `locked`. `key`,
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

/// What spends an output at a shared address (`keys::t_shared`) besides the payer's key and signature.
pub struct Shared {
    /// The height from which the payer spends alone.
    pub height: u64,
    /// The receiver's transparent address.
    pub receiver: TAddr,
    /// The receiver's leave: its ML-DSA-87 key, what its address holds beside it and its signature over the ID. Without
    /// it the payer is taking the coins back.
    pub second: Option<Box<Second>>,
}

/// A receiver's ML-DSA-87 key, what its address holds beside it and its signature over the spending
/// transaction's ID.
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
    /// Every key that signs signs with its SLH-DSA key as well, and so shows what its address held beside the
    /// ML-DSA key (protocol 14), so that a break of either scheme alone spends nothing. A channel's close that both
    /// keys sign is the one input without: each payment in a channel signs its close, and SLH-DSA takes seconds.
    #[must_use]
    pub fn authorized(&self, t_addr: &TAddr, id: &Digest, not_before: u64, block: u64) -> bool {
        self.authorized_after(&[], t_addr, id, not_before, block, true)
    }

    /// [`TInput::authorized`] for an input after the transaction's inputs `before`, each of them authorized: a
    /// key's second leave is carried once a transaction, by the first input it signs, and a later input it
    /// signs carries none, so a spend of many coins from one address signs with SLH-DSA once. Without `verify`
    /// every rule but the signatures themselves, for an input whose signatures were verified under this `id` and
    /// address already: they depend on nothing else (audit #69).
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
        let both = self.shared.as_ref().is_none_or(|shared| shared.second.is_none());
        let carried = |other: &TAddr| {
            let leaves = before.iter().flat_map(|input| {
                let signers = input.multi.iter().flat_map(|multi| multi.signers.iter().map(|(_, leave)| leave));
                std::iter::once(&input.fallback).chain(signers).flatten()
            });
            leaves.into_iter().any(|leave| keys::t_other_of(&leave.key, &leave.enroll) == *other)
        };
        // ML-DSA first: a forged input costs a node the fast check alone (audit #75). A cooperative close needs no
        // SLH-DSA signature, and one carried for its key by an earlier input does no harm (#74).
        let signed = |(key, other, signature, fallback): Signed<'_>| {
            (!verify || keys::t_verify(key, id, signature))
                && match (fallback, carried(other)) {
                    (Some(leave), false) => both && leave.binds(other) && (!verify || leave.signs(id)),
                    (None, carried) => !both || carried,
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
        let (paid_to, agreed) = match &self.shared {
            None => match &self.locked {
                None => (own, true),
                Some(Locked { height, other, secret: Ok(secret) }) => {
                    (keys::t_locked(&own, other, *height, &note::locked_by(LockHash::Sha256, secret)), block < *height)
                }
                Some(Locked { height, other, secret: Err(lock) }) => {
                    (keys::t_locked(other, &own, *height, lock), not_before >= *height)
                }
            },
            Some(shared) => (
                keys::t_shared(&own, &shared.receiver, shared.height),
                match shared.second.as_deref() {
                    None => not_before >= shared.height,
                    // Only below the height: from it on the payer's leave alone is the one form, so that a
                    // transaction's ID stands for one set of bytes and nobody can take the receiver's leave out.
                    Some((key, other, signature)) => {
                        not_before < shared.height
                            && keys::t_addr(key, other) == shared.receiver
                            && signed((key, other, signature, &None))
                    }
                },
            ),
        };
        paid_to == *t_addr && agreed && signed((&self.key, &self.other, &self.signature, &self.fallback))
    }

    /// Its bytes on the wire.
    fn len(&self) -> usize {
        let shared = |shared: &Shared| 8 + T_ADDR + shared.second.as_ref().map_or(0, |_| SIGNER);
        let rest = self.locked.as_ref().map_or(0, |_| 8 + T_ADDR + 32)
            + self.fallback.as_ref().map_or(0, |_| FALLBACK)
            + self.multi.as_ref().map_or(0, Multi::len);
        T_INPUT + self.shared.as_ref().map_or(0, shared) + rest
    }
}

/// A transparent output: public coins at a public address.
pub struct TOutput {
    /// Amount in smallest units.
    pub value: u64,
    /// Who may spend it.
    pub t_addr: TAddr,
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
    /// A relay this transaction registers (spec: "Network", relays registered on the chain).
    pub relay: Option<Relay>,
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

/// A relay registered on the chain: one of the transaction's transparent outputs is its bond, at
/// `keys::t_shared(owner, keys::relay_receiver(name), until)`, which the owner alone takes back from `until` on.
/// The relay names the bond in its signed notices, so nobody else's bond stands for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Relay {
    /// Which of the transaction's transparent outputs is the bond.
    pub bond: u16,
    /// The relay's name: the first half of the hash of its lasting key (`keys::node_name`).
    pub name: [u8; 32],
    /// The transparent address the bond comes back to.
    pub owner: TAddr,
    /// The height from which the owner may take the bond back, and the relay is registered no longer.
    pub until: u64,
    /// For a channel its hub opens: the receiver's address, which shares the output with the owner until
    /// `until`. None for a bond, which no key but the owner's opens, and that only from `until`.
    pub receiver: Option<TAddr>,
}

impl Relay {
    /// Bytes on the wire.
    #[must_use]
    pub fn bytes(&self) -> usize {
        2 + 32 + T_ADDR + 8 + self.receiver.map_or(0, |_| T_ADDR)
    }

    /// Whether `out` is the output this registration names: at the address it must be, a bond's or a channel's,
    /// and holding something. What a relay's outputs hold together is the state's to judge.
    #[must_use]
    pub fn bonds(&self, out: &TOutput) -> bool {
        let receiver = self.receiver.unwrap_or_else(|| keys::relay_receiver(&self.name));
        out.value > 0 && out.t_addr == keys::t_shared(&self.owner, &receiver, self.until)
    }

    fn encode(&self) -> Vec<u8> {
        let receiver = self.receiver.as_ref().map_or(&[][..], |receiver| &receiver[..]);
        [&self.bond.to_le_bytes()[..], &self.name, &self.owner, &self.until.to_le_bytes(), receiver].concat()
    }

    fn decode(mut b: &[u8]) -> Option<Relay> {
        let b = &mut b;
        let (bond, name, owner) = (u16::from_le_bytes(*take(b)?), *take(b)?, *take(b)?);
        let until = u64::from_le_bytes(*take(b)?);
        let receiver = if b.is_empty() { None } else { Some(*take(b)?) };
        b.is_empty().then_some(Relay { bond, name, owner, until, receiver })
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
    /// Every field but the proof and the transparent signatures, and the network: what the keys sign and the proof
    /// is bound to. No signature is in it, so nobody can change the ID of a transaction they did not make.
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
        // A transaction with no relay has the ID it had before relays were registered.
        let relay = self.relay.as_ref().map(Relay::encode);
        parts.extend(relay.as_deref());
        hash(Tag::Tx, &parts)
    }

    /// Whether it has a shielded part, and so an anchor and a proof to check.
    #[must_use]
    pub fn shielded(&self) -> bool {
        !self.nullifiers.is_empty()
    }

    /// Bytes of transparent inputs and outputs, which a block may hold only `TRANSPARENT` of.
    #[must_use]
    pub fn transparent(&self) -> usize {
        let relay = self.relay.as_ref().map_or(0, Relay::bytes);
        self.t_inputs.iter().map(TInput::len).sum::<usize>() + self.t_outputs.len() * T_OUTPUT + relay
    }

    /// `t_out`: what leaves the pool in the open, the transparent outputs and the moves together: the statement's
    /// public total, which the proof balances the inputs against.
    #[must_use]
    pub fn t_out(&self) -> u64 {
        let moved = self.moves.iter().map(|made| made.value);
        self.t_outputs.iter().map(|out| out.value).chain(moved).sum() // `decode` checked that it fits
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
            // 0 for an address of one key, 1 for a shared one taken back, 2 for one both sign for, 3 for a
            // locked one claimed with its secret, 4 for a locked one taken back; and 8 more when each key that
            // signs has its second leave after the rest.
            // 5 for a k-of-n address.
            let locked = input.locked.as_ref().map_or(0, |locked| 3 + u8::from(locked.secret.is_err()));
            let locked = if input.multi.is_some() { 5 } else { locked };
            let kind = input.shared.as_ref().map_or(locked, |shared| 1 + u8::from(shared.second.is_some()));
            b.push(kind + 8 * u8::from(input.fallback.is_some()));
            if let Some(Locked { height, other, secret: Ok(hash) | Err(hash) }) = &input.locked {
                b.extend([&height.to_le_bytes()[..], other, hash].concat());
            }
            if let Some(shared) = &input.shared {
                b.extend([&shared.height.to_le_bytes()[..], &shared.receiver].concat());
                if let Some((key, other, signature)) = shared.second.as_deref() {
                    b.extend([&key[..], other, signature].concat());
                }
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
        b.extend(self.relay.as_ref().map_or_else(Vec::new, Relay::encode));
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
        let (proof, rest) = (b.get(..len)?.to_vec(), &b[len..]);
        let relay = if rest.is_empty() { None } else { Some(Relay::decode(rest)?) };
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
            relay,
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
            && self.relay.is_none_or(|relay| usize::from(relay.bond) < self.t_outputs.len())
            && self.transparent() <= TRANSPARENT
            && self.t_outputs.iter().map(|out| out.value).chain(self.moves.iter().map(|made| made.value))
                .try_fold(self.fee, u64::checked_add).is_some()
            // A move spends a note, whose nullifier fixes its `rho`, and moves something.
            && self.moves.len() <= MOVES
            && (self.moves.is_empty() && self.pool == 0 || self.shielded())
            && self.moves.iter().all(|made| made.value > 0 && made.output.sealed.len() == SEALED)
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
    let (shared, locked) = match kind & 7 {
        _ if kind > 15 => return None,
        0 | 5 => (None, None), // 5: a k-of-n address, its rest after the leaves
        kind @ (1 | 2) => {
            let (height, receiver) = (u64::from_le_bytes(*take(b)?), *take(b)?);
            let second = if kind == 2 { Some(Box::new((*take(b)?, *take(b)?, *take(b)?))) } else { None };
            (Some(Shared { height, receiver, second }), None)
        }
        kind @ (3 | 4) => {
            let (height, other, hash) = (u64::from_le_bytes(*take(b)?), *take(b)?, *take(b)?);
            (None, Some(Locked { height, other, secret: if kind == 3 { Ok(hash) } else { Err(hash) } }))
        }
        _ => return None,
    };
    let fallback = if kind & 8 == 0 { None } else { Some(Fallback::decode(b)?) };
    let multi = if kind & 7 == 5 { Some(multi(b)?) } else { None };
    Some(TInput { tx, index, key, other, signature, shared, locked, fallback, multi })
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
            relay: None,
        }
    }

    fn input() -> TInput {
        TInput {
            tx: [5; 64],
            index: 1,
            key: [0; T_KEY],
            other: [0; T_ADDR],
            signature: [0; T_SIGNATURE],
            shared: None,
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
        tx.t_inputs[0].fallback = Some(leave(&keys, &tx.id()));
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
        assert_eq!(
            payment().encode().len(),
            2 + 64 + 8 + 32 + 4 + 1 + 1 + 1 + 2 + 7_336 + FALLBACK + 2 + 2 * 56 + 8 + 4
        );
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
    fn a_transparent_payment_round_trips_and_is_signed() {
        let (tx, keys) = (payment(), keys::transparent(&[1; 32], 0));
        let back = Tx::decode(&tx.encode()).unwrap();
        assert_eq!((back.id(), back.encode()), (tx.id(), tx.encode()));
        assert_eq!((back.t_out(), back.transparent(), back.shielded()), (90, 7_336 + FALLBACK + 2 * 56, false));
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
    fn each_key_signs_with_its_second_key_too_but_on_a_channel_close() {
        let (keys, mut tx) = (keys::transparent(&[1; 32], 0), payment());
        let (t_addr, id) = (keys::t_address(&keys), tx.id());
        let ok = |tx: &Tx, t_addr: &TAddr| tx.t_inputs[0].authorized(t_addr, &id, 0, 0);
        assert!(ok(&tx, &t_addr));
        tx.t_inputs[0].fallback = None;
        assert!(!ok(&tx, &t_addr), "ML-DSA alone");
        assert_eq!(tx.id(), id, "a leave is no part of the ID");
        // Another key's leave, and this key's spoiled.
        let other = keys::transparent(&[1; 32], 1);
        tx.t_inputs[0].fallback = Some(leave(&other, &id));
        assert!(!ok(&tx, &t_addr));
        tx.t_inputs[0].fallback = Some(leave(&keys, &id));
        tx.t_inputs[0].fallback.as_mut().unwrap().signature[100] ^= 1;
        assert!(!ok(&tx, &t_addr));
        // A channel's close, both keys signing: ML-DSA alone, and a leave beside it is refused.
        let theirs =
            (*other.ml_dsa.verification_key.as_ref(), keys::t_other(&other), keys::t_sign(&other, &id, [4; 32]));
        let receiver = keys::t_address(&other);
        let shared_at = keys::t_shared(&t_addr, &receiver, 50);
        tx.t_inputs[0].fallback = None;
        tx.t_inputs[0].shared = Some(Shared { height: 50, receiver, second: Some(Box::new(theirs)) });
        let back = Tx::decode(&tx.encode()).unwrap();
        assert!(back.encode() == tx.encode() && ok(&back, &shared_at));
        tx.t_inputs[0].fallback = Some(leave(&keys, &id));
        assert!(!ok(&tx, &shared_at), "one form for a close");
        // The payer taking it back alone, from the height, signs with both.
        let mut taken = payment();
        taken.not_before = 50;
        taken.t_inputs[0].shared = Some(Shared { height: 50, receiver, second: None });
        let id = taken.id();
        taken.t_inputs[0].signature = keys::t_sign(&keys, &id, [2; 32]);
        let back = |taken: &Tx| taken.t_inputs[0].authorized(&shared_at, &id, 50, 50);
        taken.t_inputs[0].fallback = None;
        assert!(!back(&taken));
        taken.t_inputs[0].fallback = Some(leave(&keys, &id));
        assert!(back(&taken));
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
        let ok = |tx: &Tx| (0..2).all(|i| tx.t_inputs[i].authorized_after(&tx.t_inputs[..i], &t_addr, &id, 0, 0, true));
        assert!(ok(&tx), "the second coin rides on the first's leave");
        // Without verifying, the signatures alone go unchecked (audit #69): a pool's recheck at a new tip.
        let mut spoiled = Tx::decode(&tx.encode()).unwrap();
        spoiled.t_inputs[0].signature[0] ^= 1;
        let unverified = |tx: &Tx, t_addr: &TAddr| {
            (0..2).all(|i| tx.t_inputs[i].authorized_after(&tx.t_inputs[..i], t_addr, &id, 0, 0, false))
        };
        assert!(!ok(&spoiled) && unverified(&spoiled, &t_addr));
        assert!(!unverified(&spoiled, &[0; T_ADDR]), "but every other rule is");
        assert!(!tx.t_inputs[1].authorized(&t_addr, &id, 0, 0), "alone it has none");
        tx.t_inputs[1].fallback = Some(leave(&keys, &id));
        assert!(!ok(&tx), "carried twice: one form");
        let back = Tx::decode(&tx.encode()).unwrap();
        assert_eq!(back.encode().len(), tx.encode().len());
        tx.t_inputs[1].fallback = None;
        assert_eq!(tx.encode().len() + FALLBACK, back.encode().len(), "a second coin costs 7,336 bytes, not 37,320");
    }

    #[test]
    fn a_locked_input_round_trips_and_no_input_is_both_shared_and_locked() {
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
            signed.t_inputs[0].fallback = Some(leave(&keys, &signed.id()));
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

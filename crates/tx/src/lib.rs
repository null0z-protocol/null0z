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
//! (transaction ID 64 | index u32 | ML-DSA-87 key 2,592 | what the address holds beside it 128 | signature 4,627) each
//! | transparent outputs u16 | (value u64 | `t_addr` 128) each | fee u64 | proof length u32 | proof | and, only in
//! a transaction that registers a relay, (bond u16 | name 32 | owner 128 | until u64).

use hash::{Digest, Tag, hash};
use keys::{T_FALLBACK, T_KEY, T_SIGNATURE, TAddr};
use libcrux_ml_kem::mlkem1024::MlKem1024Ciphertext;
use note::{LockHash, Output, SEALED};
use std::collections::HashSet;

/// The proof format this build understands.
pub const VERSION: u16 = 1;
/// The largest proof a transaction may carry: what let the largest transaction fit a block when proofs counted
/// in `BLOCK`, kept as the bound on one proof (spec: "Blocks").
pub const MAX_PROOF: usize =
    BLOCK - (2 + 64 + 8 + 32 + 1 + 16 * 64 + 1 + 16 * (128 + KEM + SEALED) + 2 + 2 + TRANSPARENT + 8 + 4);
/// Most bytes of transparent inputs and outputs a block, and so a transaction, may hold: a tenth of a block, so the
/// shielded pool stays the main one. Provisional.
pub const TRANSPARENT: usize = BLOCK / 10;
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
/// node drops them after a day or two, so they have a limit of their own: about 98 payments with their own
/// proofs and no merge, twice what counting them in `BLOCK` held. The chain settles, and opens and closes
/// channels; fast payments are the channels', so a block need not carry hundreds (spec: decisions log,
/// 2026-12-10). Provisional.
pub const PROOFS: usize = 40_000_000;

const T_INPUT: usize = 64 + 4 + SIGNER + 1;
/// Bytes of a key, what its address holds beside it and its signature.
const SIGNER: usize = T_KEY + 128 + T_SIGNATURE;
const T_OUTPUT: usize = 8 + 128;
/// Bytes of a key's second leave.
const FALLBACK: usize = 64 + 128 + T_FALLBACK;

/// The height from which every key that signs for a transparent input must sign with its SLH-DSA key as well
/// (spec: "Transparent pool"): none. A release that sets one is a fork, made if ML-DSA is broken.
pub const SWITCH: Option<u64> = None;

/// Whether a block at `height` is at the switch or above it.
#[must_use]
pub fn switched(height: u64) -> bool {
    SWITCH.is_some_and(|switch| height >= switch)
}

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
    /// The second leave of `key`: in a block at `SWITCH` or above, and in no other.
    pub fallback: Option<Box<Fallback>>,
}

/// A key's second leave to spend: the SLH-DSA key its address held unseen, the two commitments to its enroll
/// secret that stand beside that key in the address, and the key's signature over the transaction's ID.
pub struct Fallback {
    /// The SLH-DSA-SHAKE-256s public key.
    pub key: [u8; 64],
    /// The enroll secret's commitment under SHAKE256, then under SHA-512.
    pub enroll: [Digest; 2],
    /// By `key`, over the spending transaction's ID.
    pub signature: Box<[u8; T_FALLBACK]>,
}

impl Fallback {
    /// Whether this is the leave of the key whose address holds `other` beside it, for the transaction `id`.
    fn holds(&self, other: &TAddr, id: &Digest) -> bool {
        keys::t_other_of(&self.key, &self.enroll) == *other && keys::t_fallback_verify(&self.key, id, &self.signature)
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
    /// The second leave of the receiver's key: with `second`, when the input's own key has one.
    pub fallback: Option<Box<Fallback>>,
}

/// A receiver's ML-DSA-87 key, what its address holds beside it and its signature over the spending
/// transaction's ID.
pub type Second = ([u8; T_KEY], TAddr, [u8; T_SIGNATURE]);

impl TInput {
    /// Whether this input may spend an output paid to `t_addr`, in the transaction with this `id` and `not_before`,
    /// in a block at the height `block`. The address is compared whole: the keys shown must be the address's
    /// under SHAKE256 and under SHA-512.
    ///
    /// A locked output is its owner's with the secret only below the lock's height and the refund's only from it
    /// on, so that at no height can both spend it: a hold that ran out is worth nothing to the one it was for,
    /// whenever the secret comes.
    ///
    /// In a block at `SWITCH` or above every key that signs must sign with its SLH-DSA key as well, and so show
    /// what its address held beside the ML-DSA key; below, an input carries no such leave.
    #[must_use]
    pub fn authorized(&self, t_addr: &TAddr, id: &Digest, not_before: u64, block: u64) -> bool {
        self.leave(t_addr, id, (not_before, block), switched(block))
    }

    fn leave(&self, t_addr: &TAddr, id: &Digest, (not_before, block): (u64, u64), switched: bool) -> bool {
        type Signed<'a> = (&'a [u8; T_KEY], &'a TAddr, &'a [u8; T_SIGNATURE], &'a Option<Box<Fallback>>);
        let signed = |(key, other, signature, fallback): Signed<'_>| {
            let second = fallback.as_ref().map_or(!switched, |leave| switched && leave.holds(other, id));
            second && keys::t_verify(key, id, signature)
        };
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
                    None => not_before >= shared.height && shared.fallback.is_none(),
                    // Only below the height: from it on the payer's leave alone is the one form, so that a
                    // transaction's ID stands for one set of bytes and nobody can take the receiver's leave out.
                    Some((key, other, signature)) => {
                        not_before < shared.height
                            && keys::t_addr(key, other) == shared.receiver
                            && signed((key, other, signature, &shared.fallback))
                    }
                },
            ),
        };
        paid_to == *t_addr && agreed && signed((&self.key, &self.other, &self.signature, &self.fallback))
    }

    /// Its bytes on the wire.
    fn len(&self) -> usize {
        let shared = |shared: &Shared| {
            8 + 128 + shared.second.as_ref().map_or(0, |_| SIGNER) + shared.fallback.as_ref().map_or(0, |_| FALLBACK)
        };
        let rest = self.locked.as_ref().map_or(0, |_| 8 + 128 + 32) + self.fallback.as_ref().map_or(0, |_| FALLBACK);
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
    /// One per input; each may appear on chain once.
    pub nullifiers: Vec<Digest>,
    /// The new notes.
    pub outputs: Vec<Output>,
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
}

impl Relay {
    /// Bytes on the wire.
    pub const LEN: usize = 2 + 32 + 128 + 8;

    /// Whether `out` is the bond this registration names: at the address it must be, holding at least `least`.
    #[must_use]
    pub fn bonds(&self, out: &TOutput, least: u64) -> bool {
        out.value >= least && out.t_addr == keys::t_shared(&self.owner, &keys::relay_receiver(&self.name), self.until)
    }

    fn encode(&self) -> Vec<u8> {
        [&self.bond.to_le_bytes()[..], &self.name, &self.owner, &self.until.to_le_bytes()].concat()
    }

    fn decode(mut b: &[u8]) -> Option<Relay> {
        let b = &mut b;
        let (bond, name, owner) = (u16::from_le_bytes(*take(b)?), *take(b)?, *take(b)?);
        let relay = Relay { bond, name, owner, until: u64::from_le_bytes(*take(b)?) };
        b.is_empty().then_some(relay)
    }
}

/// Which of `txs` one merge can cover (`docs/block.md`): the shielded ones whose shape another of them has,
/// since a merge is a tree for each shape and a tree is of two payments or more.
#[must_use]
pub fn merges(txs: &[&Tx]) -> Vec<bool> {
    let shape = |tx: &Tx| (tx.nullifiers.len(), tx.outputs.len());
    let twice = |of: (usize, usize)| txs.iter().filter(|tx| shape(tx) == of).count() > 1;
    txs.iter().map(|tx| SHAPES.contains(&shape(tx)) && twice(shape(tx))).collect()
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
        let mut parts: Vec<&[u8]> = vec![NETWORK, &version, &self.anchor, &not_before, &self.reveal, &counts];
        parts.extend(self.nullifiers.iter().map(|nf| &nf[..]));
        for out in &self.outputs {
            parts.extend([&out.cm[..], &out.cm2, out.kem.as_slice(), &out.sealed]);
        }
        for (input, index) in self.t_inputs.iter().zip(&numbers) {
            parts.extend([&input.tx[..], index, &input.key, &input.other]);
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
        let relay = if self.relay.is_some() { Relay::LEN } else { 0 };
        self.t_inputs.iter().map(TInput::len).sum::<usize>() + self.t_outputs.len() * T_OUTPUT + relay
    }

    /// `t_out`: the total of the transparent outputs.
    #[must_use]
    pub fn t_out(&self) -> u64 {
        self.t_outputs.iter().map(|out| out.value).sum() // `decode` checked that it fits
    }

    /// The wire bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        self.bytes(&self.proof)
    }

    /// The wire bytes with `proof` where the proof is.
    fn bytes(&self, proof: &[u8]) -> Vec<u8> {
        let head = [&self.version.to_le_bytes()[..], &self.anchor, &self.not_before.to_le_bytes(), &self.reveal];
        let mut b = [&head.concat()[..], &count(self.nullifiers.len()).to_le_bytes()[..1]].concat();
        self.nullifiers.iter().for_each(|nf| b.extend(nf));
        b.push(count(self.outputs.len()).to_le_bytes()[0]);
        for out in &self.outputs {
            b.extend([&out.cm[..], &out.cm2, out.kem.as_slice(), &out.sealed].concat());
        }
        b.extend(count(self.t_inputs.len()).to_le_bytes());
        for input in &self.t_inputs {
            let index = input.index.to_le_bytes();
            b.extend([&input.tx[..], &index, &input.key, &input.other, &input.signature].concat());
            // 0 for an address of one key, 1 for a shared one taken back, 2 for one both sign for, 3 for a
            // locked one claimed with its secret, 4 for a locked one taken back; and 8 more when each key that
            // signs has its second leave after the rest.
            let locked = input.locked.as_ref().map_or(0, |locked| 3 + u8::from(locked.secret.is_err()));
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
            let second = input.shared.as_ref().and_then(|shared| shared.fallback.as_ref());
            for leave in input.fallback.iter().chain(second) {
                b.extend(leave.encode());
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
        self.bytes(&hash(Tag::Light, &[&self.proof]))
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
        let inputs = take::<1>(&mut b)?[0];
        let nullifiers = (0..inputs).map(|_| take(&mut b).copied()).collect::<Option<_>>()?;
        let outputs = take::<1>(&mut b)?[0];
        let outputs = (0..outputs).map(|_| output(&mut b)).collect::<Option<_>>()?;
        let t_inputs = u16::from_le_bytes(*take(&mut b)?);
        let t_inputs = (0..t_inputs).map(|_| t_input(&mut b)).collect::<Option<_>>()?;
        let t_outputs = u16::from_le_bytes(*take(&mut b)?);
        let t_outputs = (0..t_outputs).map(|_| t_output(&mut b)).collect::<Option<_>>()?;
        let fee = u64::from_le_bytes(*take(&mut b)?);
        let len = usize::try_from(u32::from_le_bytes(*take(&mut b)?)).ok()?;
        let (proof, rest) = (b.get(..len)?.to_vec(), &b[len..]);
        let relay = if rest.is_empty() { None } else { Some(Relay::decode(rest)?) };
        let tx =
            Tx { version, anchor, not_before, reveal, nullifiers, outputs, t_inputs, t_outputs, fee, proof, relay };
        tx.well_formed().then_some(tx)
    }

    fn well_formed(&self) -> bool {
        let unique = |list: &[&Digest]| list.iter().enumerate().all(|(i, x)| !list[..i].contains(x));
        let cms: Vec<&Digest> = self.outputs.iter().map(|out| &out.cm).collect();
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
            && self.t_outputs.iter().try_fold(self.fee, |sum, out| sum.checked_add(out.value)).is_some()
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
        0 => (None, None),
        kind @ (1 | 2) => {
            let (height, receiver) = (u64::from_le_bytes(*take(b)?), *take(b)?);
            let second = if kind == 2 { Some(Box::new((*take(b)?, *take(b)?, *take(b)?))) } else { None };
            (Some(Shared { height, receiver, second, fallback: None }), None)
        }
        kind @ (3 | 4) => {
            let (height, other, hash) = (u64::from_le_bytes(*take(b)?), *take(b)?, *take(b)?);
            (None, Some(Locked { height, other, secret: if kind == 3 { Ok(hash) } else { Err(hash) } }))
        }
        _ => return None,
    };
    let fallback = if kind & 8 == 0 { None } else { Some(Fallback::decode(b)?) };
    let shared = match shared {
        Some(shared) if kind == 10 => Some(Shared { fallback: Some(Fallback::decode(b)?), ..shared }),
        shared => shared,
    };
    Some(TInput { tx, index, key, other, signature, shared, locked, fallback })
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
            other: [0; 128],
            signature: [0; T_SIGNATURE],
            shared: None,
            locked: None,
            fallback: None,
        }
    }

    /// Spends one transparent output of 100 to two addresses, signed by its owner.
    fn payment() -> Tx {
        let keys = keys::transparent(&[1; 32], 0);
        let mut tx = Tx {
            nullifiers: vec![],
            outputs: vec![],
            t_inputs: vec![TInput { key: *keys.ml_dsa.verification_key.as_ref(), ..input() }],
            t_outputs: vec![TOutput { value: 60, t_addr: [6; 128] }, TOutput { value: 30, t_addr: [7; 128] }],
            fee: 10,
            proof: vec![],
            ..tx()
        };
        tx.t_inputs[0].other = keys::t_other(&keys);
        tx.t_inputs[0].signature = keys::t_sign(&keys, &tx.id(), [2; 32]);
        tx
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
        assert_eq!(without_proof, 2 + 64 + 8 + 32 + 1 + 2 * 64 + 1 + 2 * (128 + KEM + SEALED) + 2 + 2 + 8);
        assert_eq!(payment().encode().len(), 2 + 64 + 8 + 32 + 1 + 1 + 2 + 7_416 + 2 + 2 * 136 + 8 + 4);
    }

    #[test]
    fn a_transparent_payment_round_trips_and_is_signed() {
        let (tx, keys) = (payment(), keys::transparent(&[1; 32], 0));
        let back = Tx::decode(&tx.encode()).unwrap();
        assert_eq!((back.id(), back.encode()), (tx.id(), tx.encode()));
        assert_eq!((back.t_out(), back.transparent(), back.shielded()), (90, 7_416 + 2 * 136, false));
        let t_addr = keys::t_address(&keys);
        assert!(back.t_inputs[0].authorized(&t_addr, &tx.id(), 0, 0));
        assert!(!back.t_inputs[0].authorized(&[0; 128], &tx.id(), 0, 0), "another address");
        // An address is its keys' under both hashes: one half right is not enough.
        for half in [0, 64] {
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
        redirected.t_outputs[0].t_addr = [0; 128];
        assert_ne!(redirected.id(), tx.id());
        assert!(!redirected.t_inputs[0].authorized(&t_addr, &redirected.id(), 0, 0), "the outputs are signed");
    }

    #[test]
    fn from_the_switch_each_key_signs_with_its_second_key_too() {
        let (keys, mut tx) = (keys::transparent(&[1; 32], 0), payment());
        let (t_addr, id) = (keys::t_address(&keys), tx.id());
        let leave = |keys: &keys::Spend| {
            let (key, enroll, signature) = keys::t_fallback(keys, &id, [3; 32]);
            Some(Box::new(Fallback { key, enroll, signature }))
        };
        let ok = |tx: &Tx, switched| tx.t_inputs[0].leave(&t_addr, &id, (0, 0), switched);
        assert!(ok(&tx, false) && !ok(&tx, true), "one signature until the switch, and not after");
        tx.t_inputs[0].fallback = leave(&keys);
        assert!(ok(&tx, true) && !ok(&tx, false));
        assert_eq!(tx.id(), id, "a leave is no part of the ID");
        let back = Tx::decode(&tx.encode()).unwrap();
        assert!(back.encode() == tx.encode() && ok(&back, true));
        assert_eq!(tx.encode().len(), payment().encode().len() + FALLBACK);
        // Another key's leave, and this key's spoiled.
        let other = keys::transparent(&[1; 32], 1);
        tx.t_inputs[0].fallback = leave(&other);
        assert!(!ok(&tx, true));
        tx.t_inputs[0].fallback = leave(&keys);
        tx.t_inputs[0].fallback.as_mut().unwrap().signature[100] ^= 1;
        assert!(!ok(&tx, true));
        // A shared output both sign for: each key's leave, or the spend is not good.
        let theirs =
            (*other.ml_dsa.verification_key.as_ref(), keys::t_other(&other), keys::t_sign(&other, &id, [4; 32]));
        let (receiver, second) = (keys::t_address(&other), Some(Box::new(theirs)));
        let shared_at = keys::t_shared(&t_addr, &receiver, 50);
        tx.t_inputs[0].fallback = leave(&keys);
        tx.t_inputs[0].shared = Some(Shared { height: 50, receiver, second, fallback: None });
        let both = |tx: &Tx| tx.t_inputs[0].leave(&shared_at, &id, (0, 0), true);
        assert!(!both(&tx), "the receiver's key has no leave");
        tx.t_inputs[0].shared.as_mut().unwrap().fallback = leave(&other);
        assert!(both(&tx));
        let back = Tx::decode(&tx.encode()).unwrap();
        assert!(back.encode() == tx.encode() && both(&back));
        let mut bytes = tx.encode();
        let signed = |part: &[u8]| part == tx.t_inputs[0].signature;
        let kind = bytes.windows(T_SIGNATURE).position(signed).unwrap() + T_SIGNATURE;
        assert_eq!(bytes[kind], 10, "both sign, each with its leave");
        bytes[kind] = 26;
        assert!(Tx::decode(&bytes).is_none(), "no such kind");
    }

    #[test]
    fn a_locked_input_round_trips_and_no_input_is_both_shared_and_locked() {
        for secret in [Ok([4; 32]), Err([5; 32])] {
            let mut tx = payment();
            tx.t_inputs[0].locked = Some(Locked { height: 9, other: [3; 128], secret });
            let (bytes, back) = (tx.encode(), Tx::decode(&tx.encode()).unwrap());
            let locked = back.t_inputs[0].locked.as_ref().unwrap();
            assert!(back.encode() == bytes && bytes.len() == payment().encode().len() + 168);
            assert!((locked.height, locked.other, locked.secret) == (9, [3; 128], secret) && back.id() == tx.id());
            // Whose turn it is goes by the block's height alone: the claim below the lock's, the refund from it.
            let keys = keys::transparent(&[1; 32], 0);
            let mut signed = payment();
            signed.t_inputs[0].key = *keys.ml_dsa.verification_key.as_ref();
            signed.t_inputs[0].other = keys::t_other(&keys);
            signed.t_inputs[0].locked = Some(Locked { height: 9, other: [3; 128], secret });
            signed.not_before = if secret.is_ok() { 0 } else { 9 };
            signed.t_inputs[0].signature = keys::t_sign(&keys, &signed.id(), [2; 32]);
            let own = keys::t_address(&keys);
            let at = match secret {
                Ok(secret) => keys::t_locked(&own, &[3; 128], 9, &note::locked_by(LockHash::Sha256, &secret)),
                Err(lock) => keys::t_locked(&[3; 128], &own, 9, &lock),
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
        assert!(spoiled(|tx| tx.t_inputs = (0..270).map(|i| TInput { index: i, ..input() }).collect()), "over the cap");
        assert!(!spoiled(|tx| tx.t_inputs = (0..269).map(|i| TInput { index: i, ..input() }).collect()));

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

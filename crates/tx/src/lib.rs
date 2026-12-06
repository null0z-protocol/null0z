//! Transactions: their fields, their ID, and their bytes on the wire (spec: "Transaction and spend circuit").
//!
//! A transaction is only ever built by `decode` from bytes that pass every shape rule, so a `Tx` in hand is well
//! formed. Whether it is valid (proof, anchor, unspent nullifiers) is for the chain to judge.
//!
//! Wire format, little-endian: version u16 | anchor 64 | `not_before` u64 | reveal 32 | inputs u8 | nullifiers 64
//! each | outputs u8 | (cm 64 | ML-KEM ciphertext 1,568 | sealed note 704) each | fee u64 | proof length u32 | proof.

use hash::{Digest, Tag, hash};
use libcrux_ml_kem::mlkem1024::MlKem1024Ciphertext;
use note::{Output, SEALED};

/// The proof format this build understands.
pub const VERSION: u16 = 1;
/// The largest proof that still lets the largest transaction fit a block (spec: "Blocks").
pub const MAX_PROOF: usize = BLOCK - (2 + 64 + 8 + 32 + 1 + 16 * 64 + 1 + 16 * (64 + KEM + SEALED) + 8 + 4);
/// The network: in every transaction ID, so a transaction from one chain is invalid on any other (a fork, testnet).
pub const NETWORK: &[u8] = b"coin testnet 0";

/// The only (inputs, outputs) shapes allowed, padded with dummies, so a shape says little. Provisional: benchmarks.
const SHAPES: [(usize, usize); 3] = [(2, 2), (4, 4), (16, 16)];
const KEM: usize = 1_568;
const BLOCK: usize = 20_000_000;

/// A private transaction.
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
    /// Public, in smallest units.
    pub fee: u64,
    /// The STARK, relayed with the transaction.
    pub proof: Vec<u8>,
}

impl Tx {
    /// Every field but the proof, and the network: what the spend keys sign and the proof is bound to.
    #[must_use]
    pub fn id(&self) -> Digest {
        let (version, fee, not_before) =
            (self.version.to_le_bytes(), self.fee.to_le_bytes(), self.not_before.to_le_bytes());
        let counts = [count(self.nullifiers.len()), count(self.outputs.len())];
        let mut parts: Vec<&[u8]> = vec![NETWORK, &version, &self.anchor, &not_before, &self.reveal, &counts];
        parts.extend(self.nullifiers.iter().map(|nf| &nf[..]));
        for out in &self.outputs {
            parts.extend([&out.cm[..], out.kem.as_slice(), &out.sealed]);
        }
        parts.push(&fee);
        hash(Tag::Tx, &parts)
    }

    /// The wire bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let head = [&self.version.to_le_bytes()[..], &self.anchor, &self.not_before.to_le_bytes(), &self.reveal];
        let mut b = [&head.concat()[..], &[count(self.nullifiers.len())]].concat();
        self.nullifiers.iter().for_each(|nf| b.extend(nf));
        b.push(count(self.outputs.len()));
        for out in &self.outputs {
            b.extend([&out.cm[..], out.kem.as_slice(), &out.sealed].concat());
        }
        b.extend(self.fee.to_le_bytes());
        b.extend(u32::try_from(self.proof.len()).unwrap_or(u32::MAX).to_le_bytes());
        b.extend(&self.proof);
        b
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
        let fee = u64::from_le_bytes(*take(&mut b)?);
        let len = usize::try_from(u32::from_le_bytes(*take(&mut b)?)).ok()?;
        let proof = b.get(..len)?.to_vec();
        let tx = Tx { version, anchor, not_before, reveal, nullifiers, outputs, fee, proof };
        (b.len() == len && tx.well_formed()).then_some(tx)
    }

    fn well_formed(&self) -> bool {
        let unique = |list: &[&Digest]| list.iter().enumerate().all(|(i, x)| !list[..i].contains(x));
        let cms: Vec<&Digest> = self.outputs.iter().map(|out| &out.cm).collect();
        self.version == VERSION
            && SHAPES.contains(&(self.nullifiers.len(), self.outputs.len()))
            && unique(&self.nullifiers.iter().collect::<Vec<_>>())
            && unique(&cms)
            && self.outputs.iter().all(|out| out.sealed.len() == SEALED)
            && (1..=MAX_PROOF).contains(&self.proof.len())
    }
}

/// Reads one output (cm, ML-KEM ciphertext, sealed note) from the front of `b`.
pub fn output(b: &mut &[u8]) -> Option<Output> {
    let cm = *take(b)?;
    let kem = MlKem1024Ciphertext::from(*take::<KEM>(b)?);
    Some(Output { cm, kem, sealed: take::<SEALED>(b)?.to_vec() })
}

/// Takes `N` bytes from the front of `b`, or `None` if there are fewer.
pub fn take<'a, const N: usize>(b: &mut &'a [u8]) -> Option<&'a [u8; N]> {
    let (head, rest) = b.split_first_chunk::<N>()?;
    *b = rest;
    Some(head)
}

/// Counts are at most 16, so a byte holds them; anything else fails `SHAPES` when decoded.
fn count(n: usize) -> u8 {
    u8::try_from(n).unwrap_or(u8::MAX)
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
            fee: 1_000,
            proof: vec![9; 100],
        }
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
        assert_eq!(without_proof, 2 + 64 + 8 + 32 + 1 + 2 * 64 + 1 + 2 * (64 + KEM + SEALED) + 8);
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

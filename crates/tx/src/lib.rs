//! Transactions: their fields, their ID, and their bytes on the wire (spec: "Transaction and spend circuit").
//!
//! A transaction is only ever built by `decode` from bytes that pass every shape rule, so a `Tx` in hand is well
//! formed. Whether it is valid (proof, anchor, unspent nullifiers) is for the chain to judge.
//!
//! Wire format, little-endian: version u16 | anchor 64 | inputs u8 | nullifiers 64 each | outputs u8 |
//! (cm 64 | ML-KEM ciphertext 1,568 | sealed note 600) each | fee u64 | proof length u32 | proof.

use hash::{Digest, Tag, hash};
use libcrux_ml_kem::mlkem1024::MlKem1024Ciphertext;
use note::Output;

/// The proof format this build understands.
pub const VERSION: u16 = 1;
/// Bytes of a sealed note: value, rho, memo and the GCM tag.
pub const SEALED: usize = 8 + 64 + note::MEMO + 16;
/// The proof can never be larger than a block (spec: "Blocks").
pub const MAX_PROOF: usize = 800_000;

/// Inputs and outputs a transaction may have. Provisional: set with the proof benchmarks.
#[rustfmt::skip]
const INPUTS:  std::ops::RangeInclusive<usize> = 1..=16;
#[rustfmt::skip]
const OUTPUTS: std::ops::RangeInclusive<usize> = 2..=16;
const KEM: usize = 1_568;

/// A private transaction.
pub struct Tx {
    /// Proof format.
    pub version: u16,
    /// A recent tree root the inputs are proven under.
    pub anchor: Digest,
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
    /// Every field but the proof: what the spend keys sign and the proof is bound to.
    #[must_use]
    pub fn id(&self) -> Digest {
        let (version, fee) = (self.version.to_le_bytes(), self.fee.to_le_bytes());
        let counts = [count(self.nullifiers.len()), count(self.outputs.len())];
        let mut parts: Vec<&[u8]> = vec![&version, &self.anchor, &counts];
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
        let mut b = [&self.version.to_le_bytes()[..], &self.anchor, &[count(self.nullifiers.len())]].concat();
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
        let inputs = take::<1>(&mut b)?[0];
        let nullifiers = (0..inputs).map(|_| take(&mut b).copied()).collect::<Option<_>>()?;
        let outputs = take::<1>(&mut b)?[0];
        let outputs = (0..outputs).map(|_| output(&mut b)).collect::<Option<_>>()?;
        let fee = u64::from_le_bytes(*take(&mut b)?);
        let len = usize::try_from(u32::from_le_bytes(*take(&mut b)?)).ok()?;
        let proof = b.get(..len)?.to_vec();
        let tx = Tx { version, anchor, nullifiers, outputs, fee, proof };
        (b.len() == len && tx.well_formed()).then_some(tx)
    }

    fn well_formed(&self) -> bool {
        let unique = self.nullifiers.iter().enumerate().all(|(i, nf)| !self.nullifiers[..i].contains(nf));
        self.version == VERSION
            && INPUTS.contains(&self.nullifiers.len())
            && OUTPUTS.contains(&self.outputs.len())
            && unique
            && self.outputs.iter().all(|out| out.sealed.len() == SEALED)
            && (1..=MAX_PROOF).contains(&self.proof.len())
    }
}

fn output(b: &mut &[u8]) -> Option<Output> {
    let cm = *take(b)?;
    let kem = MlKem1024Ciphertext::from(*take::<KEM>(b)?);
    Some(Output { cm, kem, sealed: take::<SEALED>(b)?.to_vec() })
}

fn take<'a, const N: usize>(b: &mut &'a [u8]) -> Option<&'a [u8; N]> {
    let (head, rest) = b.split_first_chunk::<N>()?;
    *b = rest;
    Some(head)
}

/// Counts are at most 16, so a byte holds them; anything larger is refused by `well_formed` first.
fn count(n: usize) -> u8 {
    u8::try_from(n).unwrap_or(u8::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use note::{Note, send};

    fn tx() -> Tx {
        let to = keys::address(&[1; 32], 0);
        let note = |value: u8| Note { value: value.into(), rho: [value; 64], memo: [0; note::MEMO] };
        Tx {
            version: VERSION,
            anchor: [7; 64],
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
        assert_eq!(without_proof, 2 + 64 + 1 + 2 * 64 + 1 + 2 * (64 + KEM + SEALED) + 8);
    }

    #[test]
    fn the_id_ignores_the_proof_but_not_the_fee() {
        let (mut a, b) = (tx(), tx());
        a.proof = vec![1; 5];
        assert_eq!(a.id(), b.id());
        a.fee += 1;
        assert_ne!(a.id(), b.id());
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

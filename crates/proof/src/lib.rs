//! The proof system (spec: "Transaction and spend circuit"): a zerocheck of the spend's constraints over a trace
//! committed with Plonky3's hiding WHIR, over Goldilocks with a degree-5 extension (`docs/zero-knowledge.md`).
//!
//! It proves part of the spend statement so far: every input's owner tag, nullifier, commitment and tree path, and
//! what its lock asks; every output's commitment and `rho`; and the balance. Not the signature under the spend key.
//! What makes it hide the witness was designed here and no one else has reviewed it. Not for use until both change.

mod hide;
mod sign;
mod spend;

pub use sign::signed;

pub use spend::{Input, KEY, MOST, Output, Statement, Witness};

use hash::Tag;
use p3_challenger::{HashChallenger, SerializingChallenger64};
use p3_field::extension::BinomialExtensionField;
use p3_goldilocks::Goldilocks;
use p3_keccak::{KeccakF, VECTOR_LEN};
use p3_merkle_tree::MerkleTreeMmcs;
use p3_symmetric::{CompressionFunctionFromHasher, CryptographicHasher, PaddingFreeSponge, SerializingHasher};
use spend::Spend;
use std::panic::{AssertUnwindSafe, catch_unwind};
use tx::Tx;
use zeroize::Zeroizing;

/// Bits every part of a proof must be proven to: NIST category 3. Provisional (2026-12-08): the owner asked for
/// lighter payments, and at 256 a proof is 4.39 MB where at 192 it is 1.88 MB (`docs/benchmarks.md`). The keys,
/// signatures and hashes stay at category 5.
const BITS: usize = 192;
/// Variables WHIR folds a round: the smallest proof of those measured (`docs/benchmarks.md`).
const FOLD: usize = 6;
/// Bits of work the prover grinds at each of WHIR's query rounds, asked for on top of `BITS`.
const POW: usize = 16;
/// The code's rate at the start, as the log of its inverse: 1/4, which proves fastest of the rates near the
/// smallest proof (`docs/benchmarks.md`).
const RATE: usize = 2;

type F = Goldilocks;
type EF = BinomialExtensionField<F, 5>;
type Sponge = PaddingFreeSponge<KeccakF, 25, 17, 8>;
type Mmcs = MerkleTreeMmcs<
    [F; VECTOR_LEN],
    [u64; VECTOR_LEN],
    SerializingHasher<Sponge>,
    CompressionFunctionFromHasher<Sponge, 2, 8>,
    2,
    8,
>;
type Challenger = SerializingChallenger64<F, HashChallenger<u8, Transcript, 64>>;

/// A proof of what a transaction's shielded part must show.
pub struct Proof(hide::Proof);

impl Proof {
    /// The proof as wire bytes.
    ///
    /// # Panics
    /// Never: a proof has an encoding.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        postcard::to_allocvec(&self.0).expect("a proof has an encoding")
    }

    /// A proof from wire bytes, or `None` unless they are the one encoding of a proof: every byte used, every
    /// number in its shortest form and every field element below the modulus.
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let proof = Self(postcard::from_bytes(bytes).ok()?);
        (proof.encode() == bytes).then_some(proof)
    }
}

/// Whether `tx`, whose transparent inputs bring `t_in`, carries a proof of its shielded part.
#[must_use]
pub fn checks(tx: &Tx, t_in: u64) -> bool {
    shown(&Statement::of(tx, t_in), &tx.proof)
}

/// Whether `bytes` are a proof of `statement`. The bytes come from strangers and Plonky3's verifier is not yet
/// fuzzed, so if it panics on a proof whose parts have a shape it did not expect, that is a proof of nothing.
fn shown(statement: &Statement, bytes: &[u8]) -> bool {
    catch_unwind(AssertUnwindSafe(|| Proof::decode(bytes).is_some_and(|proof| verify(statement, &proof))))
        .unwrap_or(false)
}

/// Proves `statement` by one who knows `witness`: that each nullifier (under `nf`, or `dummy` if its value is 0) is
/// that of a note paid to an owner tag made with the one wallet's keys, whose commitment sits at its position under
/// the anchor (a note of value 0 need not be in the tree); that a note with a lock is spent with the secret the
/// transaction reveals, or by the lock's refund owner from its height on; that each output's commitment is of a
/// note with the `rho` its place gives it; and that the values in are the values out and the fee. The proof shows
/// nothing else of the witness, hidden with randomness the operating system gives.
///
/// # Panics
/// If the witness has no input, or the operating system gives no randomness. A witness that does not show the
/// statement gives a proof that does not verify.
#[must_use]
pub fn prove(witness: &Witness, statement: &Statement) -> Proof {
    let air = Spend { inputs: witness.inputs.len(), outputs: witness.outputs.len() };
    let (mut seed, mut trace) = (Zeroizing::new([0; 32]), spend::trace(witness, statement));
    getrandom::fill(&mut *seed).expect("the operating system gives randomness");
    let proof = hide::prove(&air, &trace, &spend::public(statement), &seed);
    hide::wipe(&mut trace.values);
    Proof(proof)
}

/// Whether `proof` shows `statement`. Never for a statement with no nullifier, or more than `MOST` of them or of
/// outputs.
#[must_use]
pub fn verify(statement: &Statement, proof: &Proof) -> bool {
    let air = Spend { inputs: statement.nullifiers.len(), outputs: statement.outputs.len() };
    (1..=MOST).contains(&air.inputs) && air.outputs <= MOST && hide::verify(&air, &spend::public(statement), &proof.0)
}

fn challenger() -> Challenger {
    Challenger::new(HashChallenger::new(vec![], Transcript))
}

/// The transcript's hash: ours, at 512 bits, so a proof's challenges are as hard to steer as a digest is to collide.
#[derive(Clone)]
struct Transcript;

impl CryptographicHasher<u8, [u8; 64]> for Transcript {
    fn hash_iter<I: IntoIterator<Item = u8>>(&self, input: I) -> [u8; 64] {
        hash::hash(Tag::Proof, &[&input.into_iter().collect::<Vec<u8>>()])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::spend::tests::spend;
    use p3_field::PrimeCharacteristicRing;

    #[test]
    fn a_spend_is_proven() {
        let (witness, mut statement) = spend(|_| ());
        let proof = prove(&witness, &statement);
        assert!(verify(&statement, &proof));
        statement.fee += 1;
        assert!(!verify(&statement, &proof), "another fee");
        statement.fee -= 1;
        statement.anchor[0] ^= 1;
        assert!(!verify(&statement, &proof), "another root");
        statement.anchor[0] ^= 1;
        statement.outputs[1][0] ^= 1;
        assert!(!verify(&statement, &proof), "another output");
        statement.outputs[1][0] ^= 1;
        statement.reveal[0] ^= 1;
        assert!(!verify(&statement, &proof), "another secret");
        statement.reveal[0] ^= 1;
        statement.not_before += 1;
        assert!(!verify(&statement, &proof), "another height");
        statement.not_before -= 1;
        statement.nullifiers.pop();
        assert!(!verify(&statement, &proof), "another shape");
        statement.nullifiers.clear();
        assert!(!verify(&statement, &proof), "no input");
    }

    #[test]
    fn a_proof_crosses_the_wire_and_bent_bytes_prove_nothing() {
        let (witness, statement) = spend(|_| ());
        let bytes = prove(&witness, &statement).encode();
        assert!(verify(&statement, &Proof::decode(&bytes).unwrap()));
        assert!(Proof::decode(&bytes[..bytes.len() - 1]).is_none(), "cut short");
        assert!(Proof::decode(&[&bytes[..], &[0]].concat()).is_none(), "a byte over");
        for at in (0..bytes.len()).step_by(bytes.len() / 100) {
            let mut bent = bytes.clone();
            bent[at] ^= 1 << (at % 8);
            assert!(!Proof::decode(&bent).is_some_and(|proof| verify(&statement, &proof)), "byte {at}");
        }
    }

    /// A proof of one shape offered for a statement of another has parts of sizes the verifier does not expect.
    #[test]
    fn a_proof_of_another_shape_or_of_no_shape_proves_nothing() {
        let (witness, statement) = spend(|_| ());
        let bytes = prove(&witness, &statement).encode();
        assert!(shown(&statement, &bytes));
        for shape in [1, 3, 4, MOST] {
            let mut other = spend(|_| ()).1;
            other.nullifiers.resize(shape, [7; 64]);
            other.outputs.resize(shape, [7; 64]);
            assert!(!shown(&other, &bytes), "shape {shape}");
        }
        for cut in [0, 1, 100, bytes.len() / 2] {
            assert!(!shown(&statement, &bytes[..cut]), "cut at {cut}");
            assert!(!shown(&statement, &[&bytes[..cut], &vec![0xff; 4_096][..]].concat()), "filled from {cut}");
        }
    }

    #[test]
    fn a_trace_that_breaks_a_constraint_proves_nothing() {
        let (witness, statement) = spend(|_| ());
        let mut trace = spend::trace(&witness, &statement);
        trace.values[137_872] += F::ONE;
        let proof = Proof(hide::prove(&Spend { inputs: 2, outputs: 2 }, &trace, &spend::public(&statement), &[1; 32]));
        assert!(!verify(&statement, &proof));
    }
}

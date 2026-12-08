//! The proof system (spec: "Transaction and spend circuit"): Plonky3's multilinear prover with the trace committed by
//! WHIR, over Goldilocks with a degree-5 extension, at the settings measured to prove 256 bits (`docs/benchmarks.md`).
//!
//! It proves part of the spend statement so far: every input's owner tag, nullifier, commitment and tree path, and
//! what its lock asks; every output's commitment and `rho`; and the balance. Not the signature under the spend key.
//! And it hides nothing: Plonky3's zero-knowledge WHIR is not wired into its prover yet. Not for use until both
//! change.

mod sign;
mod spend;

pub use sign::signed;

pub use spend::{Input, KEY, MOST, Output, Statement, Witness};

use hash::Tag;
use p3_air::BaseAir;
use p3_challenger::{HashChallenger, SerializingChallenger64};
use p3_dft::Radix2DFTSmallBatch;
use p3_field::extension::BinomialExtensionField;
use p3_goldilocks::Goldilocks;
use p3_keccak::{KeccakF, VECTOR_LEN};
use p3_matrix::dense::RowMajorMatrix;
use p3_merkle_tree::MerkleTreeMmcs;
use p3_multi_stark::config::MultiStarkConfig;
use p3_multi_stark::{
    MultiStarkProof, ProverInstance, ProverInstances, ProvingKey, VerifierInstance, VerifierInstances, VerifyingKey,
    setup,
};
use p3_sumcheck::layout::{Layout as _, PrefixProver, Table, Witness as Tables};
use p3_symmetric::{CompressionFunctionFromHasher, CryptographicHasher, PaddingFreeSponge, SerializingHasher};
use p3_whir::{FoldingFactor, ProtocolParameters, SecurityAssumption, WhirConfig, WhirProver, WhirProverData};
use spend::Spend;
use std::panic::{AssertUnwindSafe, catch_unwind};
use tx::Tx;

/// Bits every part of a proof must be proven to: NIST category 5.
const BITS: usize = 256;
/// Variables WHIR folds a round, and the least a table is padded to.
const FOLD: usize = 4;
/// Bits of work the prover grinds, which WHIR counts on.
const POW: usize = 16;
/// The code's rate at the start, as the log of its inverse: 1/4, the smallest proof that still proves in seconds.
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
type Layout = PrefixProver<F, EF>;
type Pcs = WhirProver<EF, F, Radix2DFTSmallBatch<F>, Mmcs, Challenger, Layout>;

/// A proof of what a transaction's shielded part must show.
pub struct Proof(MultiStarkProof<Config>);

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
/// note with the `rho` its place gives it; and that the values in are the values out and the fee.
///
/// # Panics
/// If the witness has no input, or does not show the statement: Plonky3's prover fails on a trace that does not meet
/// the constraints.
#[must_use]
pub fn prove(witness: &Witness, statement: &Statement) -> Proof {
    let air = Spend { inputs: witness.inputs.len(), outputs: witness.outputs.len() };
    seal(&air, &spend::trace(witness, statement), &spend::public(statement))
}

fn seal(air: &Spend, trace: &RowMajorMatrix<F>, public: &[F]) -> Proof {
    let (config, pk, _) = system(air);
    let instance = ProverInstance::new(air, Table::new(trace.transpose()), &pk, public);
    Proof(p3_multi_stark::prove(&config, ProverInstances::new(vec![instance]), 0, &mut challenger()).expect("proves"))
}

/// Whether `proof` shows `statement`. Never for a statement with no nullifier, or more than `MOST` of them or of
/// outputs.
#[must_use]
pub fn verify(statement: &Statement, proof: &Proof) -> bool {
    let air = Spend { inputs: statement.nullifiers.len(), outputs: statement.outputs.len() };
    if air.inputs == 0 || air.inputs > MOST || air.outputs > MOST {
        return false;
    }
    let (config, _, vk) = system(&air);
    let public = spend::public(statement);
    let instance = VerifierInstance::new(&air, &vk, air.rows().ilog2() as usize, &public);
    p3_multi_stark::verify(&config, VerifierInstances::new(vec![instance]), &proof.0, 0, &mut challenger()).is_ok()
}

/// The settings and the keys they give the constraints. Proven bounds only (Johnson), and WHIR is asked for four bits
/// over the target because one opening is batched over every column (`docs/benchmarks.md`).
fn system(air: &Spend) -> (Config, ProvingKey<Config>, VerifyingKey<Config>) {
    let variables = (air.rows() * BaseAir::<F>::width(air).next_power_of_two()).ilog2() as usize;
    let folding_factor = FoldingFactor::Constant(FOLD);
    let schedule = folding_factor.compute_folding_schedule(variables).expect("the table folds");
    let rates = schedule.iter().take(schedule.len() - 1).scan(RATE, |rate, fold| {
        *rate += fold - 1;
        Some(*rate)
    });
    let parameters = ProtocolParameters {
        security_level: BITS + 4,
        pow_bits: POW,
        round_log_inv_rates: rates.collect(),
        folding_factor,
        soundness_type: SecurityAssumption::JohnsonBound,
        starting_log_inv_rate: RATE,
    };
    let whir = WhirConfig::new(variables, parameters).expect("the settings are sound");
    let sponge = Sponge::new(KeccakF {});
    let mmcs = Mmcs::new(SerializingHasher::new(sponge), CompressionFunctionFromHasher::new(sponge), 0);
    let config = Config(Pcs::new(whir, Radix2DFTSmallBatch::default(), mmcs));
    let (pk, vk) = setup(&config, &[air], &mut challenger()).expect("the constraints are well formed");
    (config, pk, vk)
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

struct Config(Pcs);

impl MultiStarkConfig for Config {
    type Val = F;
    type Challenge = EF;
    type Challenger = Challenger;
    type Pcs = Pcs;

    fn pcs(&self) -> &Pcs {
        &self.0
    }

    /// The trees' digests and the transcript's are 512 bits.
    fn collision_resistance_bits(&self) -> Option<usize> {
        Some(BITS)
    }

    fn min_num_variables(&self) -> usize {
        FOLD
    }

    fn build_witness(&self, tables: Vec<Table<F>>) -> Tables<F> {
        Layout::new_witness(tables, FOLD)
    }

    fn committed_table<'a>(&self, data: &'a WhirProverData<F, EF, Mmcs, Layout>, index: usize) -> &'a Table<F> {
        data.table(index)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::spend::tests::spend;
    use p3_field::PrimeCharacteristicRing;
    use p3_multi_stark::security_report;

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
        trace.values[40_000] += F::ONE;
        let proof = seal(&Spend { inputs: 2, outputs: 2 }, &trace, &spend::public(&statement));
        assert!(!verify(&statement, &proof));
    }

    #[test]
    fn every_part_is_proven_to_256_bits_at_every_shape() {
        for shape in [2, 4, MOST] {
            let air = Spend { inputs: shape, outputs: shape };
            let (config, _, vk) = system(&air);
            let public = vec![F::ZERO; BaseAir::<F>::num_public_values(&air)];
            let instance = VerifierInstance::new(&air, &vk, air.rows().ilog2() as usize, &public);
            let report = security_report(&config, &VerifierInstances::new(vec![instance])).unwrap();
            assert_eq!(report.unassessed_components().len(), 0);
            for term in report.terms() {
                assert!(term.bits.bits() >= 256.0, "{shape}: {term:?}");
            }
        }
    }
}

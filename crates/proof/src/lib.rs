//! The proof system (spec: "Transaction and spend circuit"): Plonky3's multilinear prover with the trace committed by
//! WHIR, over Goldilocks with a degree-5 extension, at the settings measured to prove 256 bits (`docs/benchmarks.md`).
//!
//! It proves part of the spend statement so far: one input's owner tag, nullifier, `inner`, commitment and tree
//! path, for a note with no lock. And it hides nothing: Plonky3's zero-knowledge WHIR is not wired into its prover
//! yet. Not for use until both change.

mod input;

pub use input::{KEY, Witness};

use hash::{Digest, Tag};
use input::{Input, ROWS, limbs};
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

/// A proof that a nullifier is that of a note in the tree.
pub struct Proof(MultiStarkProof<Config>);

/// Proves that `note` is spent by one who knows it: that its nullifier (under `nf`, or `dummy` if its value is 0) is
/// that of a note with no lock, paid to an owner tag made with the spender's `nk`, whose commitment sits at its
/// position under `anchor`. A note of value 0 need not be in the tree.
///
/// # Panics
/// If Plonky3's prover fails, which it does not on a trace that meets the constraints.
#[must_use]
pub fn prove(note: &Witness, anchor: &Digest) -> Proof {
    let (trace, nf, _) = input::trace(note);
    seal(&trace, &public(anchor, &nf))
}

fn seal(trace: &RowMajorMatrix<F>, public: &[F]) -> Proof {
    let (config, pk, _) = system();
    let instance = ProverInstance::new(&Input, Table::new(trace.transpose()), &pk, public);
    Proof(p3_multi_stark::prove(&config, ProverInstances::new(vec![instance]), 0, &mut challenger()).expect("proves"))
}

/// Whether `proof` shows that `nf` is the nullifier of a note in the tree with root `anchor`.
#[must_use]
pub fn verify(anchor: &Digest, nf: &Digest, proof: &Proof) -> bool {
    let (config, _, vk) = system();
    let public = public(anchor, nf);
    let instance = VerifierInstance::new(&Input, &vk, ROWS.ilog2() as usize, &public);
    p3_multi_stark::verify(&config, VerifierInstances::new(vec![instance]), &proof.0, 0, &mut challenger()).is_ok()
}

/// What a proof is about, as the constraints take it.
fn public(anchor: &Digest, nf: &Digest) -> Vec<F> {
    limbs(nf).chain(limbs(anchor)).collect()
}

/// The settings and the keys they give the constraints. Proven bounds only (Johnson), and WHIR is asked for four bits
/// over the target because one opening is batched over every column (`docs/benchmarks.md`).
fn system() -> (Config, ProvingKey<Config>, VerifyingKey<Config>) {
    let variables = (ROWS * BaseAir::<F>::width(&Input).next_power_of_two()).ilog2() as usize;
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
    let (pk, vk) = setup(&config, &[&Input], &mut challenger()).expect("the constraints are well formed");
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
    use hash::pair;
    use p3_field::PrimeCharacteristicRing;
    use p3_multi_stark::security_report;

    fn digest(n: u8) -> Digest {
        std::array::from_fn(|i| n.wrapping_mul(31).wrapping_add(u8::try_from(i).unwrap()))
    }

    fn note() -> Witness {
        Witness {
            nk: digest(1),
            value: 7,
            rho: digest(2),
            ml_dsa: [3; KEY],
            slh_dsa: digest(3),
            index: 9,
            r: digest(4),
            position: 0b1001_1010_0101,
            path: std::array::from_fn(|level| digest(u8::try_from(level).unwrap() + 5)),
        }
    }

    #[test]
    fn an_input_is_proven() {
        let note = note();
        let owner = hash::hash(Tag::Owner, &[&note.ml_dsa, &note.slh_dsa, &note.nk, &note.index.to_le_bytes()]);
        let inner = hash::hash(Tag::Inner, &[&owner, &note.r, &[0; 105]]);
        let cm = hash::hash(Tag::Cm, &[&note.value.to_le_bytes(), &note.rho, &inner]);
        let anchor = note.path.iter().enumerate().fold(cm, |node, (level, sibling)| {
            let right = note.position >> level & 1 == 1;
            if right { pair(Tag::Node, sibling, &node) } else { pair(Tag::Node, &node, sibling) }
        });
        let nf = pair(Tag::Nf, &note.nk, &note.rho);

        let proof = prove(&note, &anchor);
        assert!(verify(&anchor, &nf, &proof));
        assert!(!verify(&digest(0), &nf, &proof), "another root");
        assert!(!verify(&anchor, &digest(0), &proof), "another nullifier");
    }

    #[test]
    fn a_trace_that_breaks_a_constraint_proves_nothing() {
        let (mut trace, nf, root) = input::trace(&note());
        trace.values[40_000] += F::ONE;
        assert!(!verify(&root, &nf, &seal(&trace, &public(&root, &nf))));
    }

    #[test]
    fn every_part_is_proven_to_256_bits() {
        let (config, _, vk) = system();
        let public = public(&[0; 64], &[0; 64]);
        let instance = VerifierInstance::new(&Input, &vk, ROWS.ilog2() as usize, &public);
        let report = security_report(&config, &VerifierInstances::new(vec![instance])).unwrap();
        assert_eq!(report.unassessed_components().len(), 0);
        for term in report.terms() {
            assert!(term.bits.bits() >= 256.0, "{term:?}");
        }
    }
}

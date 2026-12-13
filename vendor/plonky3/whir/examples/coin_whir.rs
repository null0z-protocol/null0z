//! Benchmark for the coin's spec: WHIR over Goldilocks with a degree-5 extension, Merkle trees hashed by a Keccak
//! sponge at SHAKE256's rate with 512-bit digests, at a given security level and soundness assumption. Commits one
//! multilinear polynomial of 2^VARS evaluations, opens it at one point, reports times and proof size.
//!
//! Env: VARS, LEVEL (security bits), SEC (UniqueDecoding | JohnsonBound | CapacityBound), RATE (starting log inverse
//! rate), FOLD (variables folded per round), POW (grinding bits).

use std::time::Instant;

use p3_challenger::{HashChallenger, SerializingChallenger64};
use p3_commit::MultilinearPcs;
use p3_dft::Radix2DFTSmallBatch;
use p3_field::extension::BinomialExtensionField;
use p3_goldilocks::Goldilocks;
use p3_keccak::{Keccak256Hash, KeccakF};
use p3_merkle_tree::MerkleTreeMmcs;
use p3_sumcheck::layout::{Layout as _, SuffixProver, Table};
use p3_sumcheck::{OpeningBatch, OpeningProtocol, PointSchedule, TableShape, TableSpec};
use p3_symmetric::{CompressionFunctionFromHasher, PaddingFreeSponge, SerializingHasher};
use p3_whir::parameters::{FoldingFactor, ProtocolParameters, SecurityAssumption, WhirConfig};
use p3_whir::pcs::prover::WhirProver;
use rand::SeedableRng;
use rand::rngs::SmallRng;

type F = Goldilocks;
type EF = BinomialExtensionField<F, 5>;
type U64Hash = PaddingFreeSponge<KeccakF, 25, 17, 8>;
type FieldHash = SerializingHasher<U64Hash>;
type Compress = CompressionFunctionFromHasher<U64Hash, 2, 8>;
type MyMmcs = MerkleTreeMmcs<
    [F; p3_keccak::VECTOR_LEN],
    [u64; p3_keccak::VECTOR_LEN],
    FieldHash,
    Compress,
    2,
    8,
>;
type MyChallenger = SerializingChallenger64<F, HashChallenger<u8, Keccak256Hash, 32>>;
type MyDft = Radix2DFTSmallBatch<F>;
type Layout = SuffixProver<F, EF>;
type MyPcs = WhirProver<EF, F, MyDft, MyMmcs, MyChallenger, Layout>;

fn env(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn main() {
    let (vars, level, rate, fold, pow) = (
        env("VARS", 19),
        env("LEVEL", 256),
        env("RATE", 1),
        env("FOLD", 4),
        env("POW", 16),
    );
    let sec: SecurityAssumption = std::env::var("SEC")
        .unwrap_or("JohnsonBound".into())
        .parse()
        .expect("SEC");
    let folding = FoldingFactor::Constant(fold);
    let (rounds, _) = folding
        .compute_number_of_rounds(vars)
        .expect("valid folding schedule");
    let round_log_inv_rates = (0..rounds).scan(rate, |r, round| {
        *r += folding.at_round(round) - 1;
        Some(*r)
    });
    let params = ProtocolParameters {
        security_level: level,
        pow_bits: pow,
        folding_factor: folding.clone(),
        soundness_type: sec,
        starting_log_inv_rate: rate,
        round_log_inv_rates: round_log_inv_rates.collect(),
    };

    let u64_hash = U64Hash::new(KeccakF {});
    let mmcs = MyMmcs::new(FieldHash::new(u64_hash), Compress::new(u64_hash), 0);
    let mut rng = SmallRng::seed_from_u64(0);
    let witness = Layout::new_witness(vec![Table::rand(&mut rng, 1, vars)], folding.at_round(0));
    let schedule: PointSchedule = vec![OpeningBatch::new(vec![0], Vec::new())]
        .into_iter()
        .collect();
    let protocol = OpeningProtocol::new(vec![TableSpec::new(TableShape::new(vars, 1), schedule)])
        .pad_to_min_num_variables(folding.at_round(0));
    let config = match WhirConfig::<EF, F, MyChallenger>::new(witness.num_variables(), params) {
        Ok(config) => config,
        Err(e) => {
            return println!(
                "vars {vars} level {level} {sec:?} rate {rate} fold {fold}: no configuration ({e:?})"
            );
        }
    };
    let pow_ok = config.check_pow_bits();
    let challenger = MyChallenger::from_hasher(vec![], Keccak256Hash {});
    let pcs = MyPcs::new(config, MyDft::new(1 << 22), mmcs);

    let mut prover = challenger.clone();
    let start = Instant::now();
    let (commitment, data) =
        <MyPcs as MultilinearPcs<EF, MyChallenger>>::commit(&pcs, witness, &mut prover).unwrap();
    let proof = <MyPcs as MultilinearPcs<EF, MyChallenger>>::open(
        &pcs,
        data,
        protocol.clone(),
        &mut prover,
    )
    .unwrap();
    let proving = start.elapsed();
    let size = postcard::to_allocvec(&proof).unwrap().len();
    let mut verifier = challenger;
    let start = Instant::now();
    <MyPcs as MultilinearPcs<EF, MyChallenger>>::verify(
        &pcs,
        &commitment,
        &proof,
        &mut verifier,
        protocol,
    )
    .unwrap();
    println!(
        "vars {vars} level {level} {sec:?} rate {rate} fold {fold} pow {pow} (enough: {pow_ok}) | prove {proving:.2?} | verify {:.2?} | proof {size} bytes",
        start.elapsed()
    );
}

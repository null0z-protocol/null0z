//! Benchmark for the coin's spec: what zero knowledge costs. Runs Plonky3's hiding WHIR (HVZK-WHIR, eprint 2026/391)
//! with the settings of `coin_whir.rs`: Goldilocks with a degree-5 extension, Keccak Merkle trees with 512-bit
//! digests. Commits one multilinear polynomial of 2^VARS evaluations, opens it at one point, reports times and proof
//! size. Honest-verifier zero knowledge; the library's hiding security reports are diagnostics, not a certificate.
//!
//! Env: VARS, LEVEL, SEC, RATE, FOLD, POW as in `coin_whir.rs`; MASK (mask message length, at least 3), MASK_RATE
//! (log inverse rate of the mask code); REPORT=1 prints the hiding base-case report.

use std::time::Instant;

use p3_challenger::{HashChallenger, SerializingChallenger64};
use p3_commit::MultilinearPcs;
use p3_dft::Radix2DFTSmallBatch;
use p3_field::extension::BinomialExtensionField;
use p3_goldilocks::Goldilocks;
use p3_keccak::{Keccak256Hash, KeccakF};
use p3_merkle_tree::MerkleTreeMmcs;
use p3_multilinear_util::point::Point;
use p3_multilinear_util::poly::Poly;
use p3_symmetric::{CompressionFunctionFromHasher, PaddingFreeSponge, SerializingHasher};
use p3_whir::parameters::{FoldingFactor, ProtocolParameters, SecurityAssumption};
use p3_whir::pcs::zk::{HidingWhirPcs, ZkParameters, ZkWhirConfig};
use rand::SeedableRng;
use rand::rngs::{SmallRng, StdRng};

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
type MyPcs = HidingWhirPcs<EF, F, MyDft, MyMmcs, MyChallenger, StdRng>;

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
        env("RATE", 2),
        env("FOLD", 4),
        env("POW", 16),
    );
    let (ell_zk, mask_log_inv_rate) = (env("MASK", 16), env("MASK_RATE", 5));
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
    let label = format!(
        "vars {vars} level {level} {sec:?} rate {rate} fold {fold} pow {pow} mask {ell_zk}/{mask_log_inv_rate}"
    );
    let config = match ZkWhirConfig::<EF, F, MyChallenger>::new(
        vars,
        params,
        ZkParameters {
            ell_zk,
            mask_log_inv_rate,
        },
    ) {
        Ok(config) => config,
        Err(e) => return println!("{label}: no configuration ({e:?})"),
    };
    if env("REPORT", 0) == 1 {
        println!("{:#?}", config.hiding_base_case_security_report());
    }
    println!(
        "  mask queries {}, oracle randomness {:?}",
        config.mask_queries(),
        config.oracle_randomness()
    );

    let u64_hash = U64Hash::new(KeccakF {});
    let mmcs = MyMmcs::new(FieldHash::new(u64_hash), Compress::new(u64_hash), 0);
    // A fixed seed so runs repeat; a real prover seeds from the operating system.
    let pcs = MyPcs::new(config, MyDft::new(1 << 22), mmcs, StdRng::seed_from_u64(4));
    let mut rng = SmallRng::seed_from_u64(0);
    let witness = Poly::<F>::rand(&mut rng, vars);
    let points = vec![Point::<EF>::rand(&mut rng, vars)];
    let challenger = MyChallenger::from_hasher(vec![], Keccak256Hash {});

    let mut prover = challenger.clone();
    let start = Instant::now();
    let (commitment, data) = pcs.commit(witness, &mut prover).unwrap();
    let proof = pcs.open(data, points.clone(), &mut prover).unwrap();
    let proving = start.elapsed();
    let size = postcard::to_allocvec(&proof).unwrap().len();
    let mut verifier = challenger;
    let start = Instant::now();
    pcs.verify(&commitment, &proof, &mut verifier, points)
        .unwrap();
    println!(
        "{label} | prove {proving:.2?} | verify {:.2?} | proof {size} bytes",
        start.elapsed()
    );
}

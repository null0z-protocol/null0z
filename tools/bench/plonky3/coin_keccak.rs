//! Benchmark for the coin's spec: prove N Keccak-f[1600] permutations over Goldilocks, with Merkle hashing done by a
//! Keccak sponge at SHAKE256's rate (17 lanes), and report prove time, verify time and proof size.
//!
//! Env: EXT = 2 | 5 (extension degree), DIGEST = 4 | 8 (Merkle digest in 64-bit lanes: 256 or 512 bits),
//! BLOWUP (log2), QUERIES, POW (query grinding bits), HASHES.

use std::time::Instant;

use p3_challenger::{HashChallenger, SerializingChallenger64};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::extension::BinomialExtensionField;
use p3_fri::{FriParameters, TwoAdicFriPcs};
use p3_goldilocks::Goldilocks;
use p3_keccak::{Keccak256Hash, KeccakF};
use p3_keccak_air::{KeccakAir, generate_trace_rows};
use p3_merkle_tree::MerkleTreeMmcs;
use p3_symmetric::{CompressionFunctionFromHasher, PaddingFreeSponge, SerializingHasher};
use p3_uni_stark::{StarkConfig, prove, verify};
use rand::rngs::SmallRng;
use rand::{RngExt, SeedableRng};

fn env(name: &str, default: usize) -> usize {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

macro_rules! bench {
    ($ext:literal, $digest:literal) => {{
        type Val = Goldilocks;
        type Challenge = BinomialExtensionField<Val, $ext>;
        type U64Hash = PaddingFreeSponge<KeccakF, 25, 17, $digest>;
        type FieldHash = SerializingHasher<U64Hash>;
        type MyCompress = CompressionFunctionFromHasher<U64Hash, 2, $digest>;
        type ValMmcs = MerkleTreeMmcs<[Val; p3_keccak::VECTOR_LEN], [u64; p3_keccak::VECTOR_LEN], FieldHash, MyCompress, 2, $digest>;
        type ChallengeMmcs = ExtensionMmcs<Val, Challenge, ValMmcs>;
        type Dft = Radix2DitParallel<Val>;
        type Challenger = SerializingChallenger64<Val, HashChallenger<u8, Keccak256Hash, 32>>;
        type Pcs = TwoAdicFriPcs<Val, Dft, ValMmcs, ChallengeMmcs>;
        type MyConfig = StarkConfig<Pcs, Challenge, Challenger>;

        let u64_hash = U64Hash::new(KeccakF {});
        let val_mmcs = ValMmcs::new(FieldHash::new(u64_hash), MyCompress::new(u64_hash), 3);
        let challenge_mmcs = ChallengeMmcs::new(val_mmcs.clone());
        let fri = FriParameters {
            log_blowup: env("BLOWUP", 1),
            log_final_poly_len: 0,
            max_log_arity: 1,
            num_queries: env("QUERIES", 100),
            batch_proof_of_work_bits: 0,
            commit_proof_of_work_bits: 0,
            query_proof_of_work_bits: env("POW", 16),
            mmcs: challenge_mmcs,
        };
        let mut rng = SmallRng::seed_from_u64(1);
        let inputs = (0..env("HASHES", 1365)).map(|_| rng.random()).collect::<Vec<_>>();
        let trace = generate_trace_rows::<Val>(inputs, fri.log_blowup);
        let config = MyConfig::new(Pcs::new(Dft::default(), val_mmcs, fri), Challenger::from_hasher(vec![], Keccak256Hash {}));

        let start = Instant::now();
        let proof = prove(&config, &KeccakAir {}, trace, &[]).unwrap();
        let proving = start.elapsed();
        let start = Instant::now();
        verify(&config, &KeccakAir {}, &proof, &[]).unwrap();
        let verifying = start.elapsed();
        let size = postcard::to_allocvec(&proof).unwrap().len();
        println!(
            "ext {} digest {} bits | blowup 2^{} queries {} pow {} | {} permutations | prove {:.2?} | verify {:.2?} | proof {} bytes",
            $ext, $digest * 64, env("BLOWUP", 1), env("QUERIES", 100), env("POW", 16), env("HASHES", 1365), proving, verifying, size
        );
    }};
}

fn main() {
    match (env("EXT", 2), env("DIGEST", 4)) {
        (2, 4) => bench!(2, 4),
        (2, 8) => bench!(2, 8),
        (5, 4) => bench!(5, 4),
        (5, 8) => bench!(5, 8),
        other => panic!("unsupported {other:?}"),
    }
}

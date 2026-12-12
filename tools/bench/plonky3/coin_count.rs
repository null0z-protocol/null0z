//! `coin_proof.rs` that also counts the Keccak permutations the verifier runs (tree hashing only, not the transcript):
//! the size of a circuit that would verify this proof. A whole proof over WHIR. Plonky3's multilinear STARK proves N Keccak-f[1600]
//! permutations over Goldilocks with a degree-5 extension; the trace is committed with WHIR, Merkle trees hashed by a
//! Keccak sponge at SHAKE256's rate with 512-bit digests. Prints the proof system's own security report, then prove
//! time, verify time and proof size. Not zero-knowledge: this prover hides nothing.
//!
//! Env: HASHES, LEVEL (security bits asked of WHIR), SEC (UniqueDecoding | JohnsonBound | CapacityBound), RATE
//! (starting log inverse rate), FOLD (variables folded per round), POW (grinding bits), TARGET (bits the whole proof
//! must reach, 0 to skip the check).

use std::time::Instant;

use p3_challenger::{HashChallenger, SerializingChallenger64};
use p3_dft::Radix2DFTSmallBatch;
use p3_field::extension::BinomialExtensionField;
use p3_goldilocks::Goldilocks;
use std::sync::atomic::{AtomicUsize, Ordering};

use p3_keccak::{Keccak256Hash, KeccakF};
use p3_symmetric::{CryptographicPermutation, Permutation};

static PERMUTATIONS: AtomicUsize = AtomicUsize::new(0);

/// Keccak-f that counts its calls, to size a circuit that would verify this proof.
#[derive(Clone, Copy)]
struct Counted;

impl Permutation<[u64; 25]> for Counted {
    fn permute_mut(&self, state: &mut [u64; 25]) {
        PERMUTATIONS.fetch_add(1, Ordering::Relaxed);
        KeccakF {}.permute_mut(state);
    }
}
impl CryptographicPermutation<[u64; 25]> for Counted {}

impl Permutation<[[u64; p3_keccak::VECTOR_LEN]; 25]> for Counted {
    fn permute_mut(&self, state: &mut [[u64; p3_keccak::VECTOR_LEN]; 25]) {
        PERMUTATIONS.fetch_add(p3_keccak::VECTOR_LEN, Ordering::Relaxed);
        KeccakF {}.permute_mut(state);
    }
}
impl CryptographicPermutation<[[u64; p3_keccak::VECTOR_LEN]; 25]> for Counted {}
use p3_keccak_air::{KeccakAir, generate_trace_rows};
use p3_matrix::Matrix;
use p3_merkle_tree::MerkleTreeMmcs;
use p3_multi_stark::config::MultiStarkConfig;
use p3_multi_stark::{
    ProverInstance, ProverInstances, VerifierInstance, VerifierInstances, prove, prove_with_security, security_report,
    setup, verify,
};
use p3_sumcheck::layout::{Layout as _, PrefixProver, Table, Witness};
use p3_symmetric::{CompressionFunctionFromHasher, PaddingFreeSponge, SerializingHasher};
use p3_util::{log2_ceil_usize, log2_strict_usize};
use p3_whir::{FoldingFactor, ProtocolParameters, SecurityAssumption, WhirConfig, WhirProver, WhirProverData};
use rand::rngs::SmallRng;
use rand::{RngExt, SeedableRng};

type F = Goldilocks;
type EF = BinomialExtensionField<F, 5>;
type U64Hash = PaddingFreeSponge<Counted, 25, 17, 8>;
type FieldHash = SerializingHasher<U64Hash>;
type Compress = CompressionFunctionFromHasher<U64Hash, 2, 8>;
type MyMmcs = MerkleTreeMmcs<[F; p3_keccak::VECTOR_LEN], [u64; p3_keccak::VECTOR_LEN], FieldHash, Compress, 2, 8>;
type MyChallenger = SerializingChallenger64<F, HashChallenger<u8, Keccak256Hash, 32>>;
type Layout = PrefixProver<F, EF>;
type MyPcs = WhirProver<EF, F, Radix2DFTSmallBatch<F>, MyMmcs, MyChallenger, Layout>;

struct Config {
    pcs: MyPcs,
    fold: usize,
}

impl MultiStarkConfig for Config {
    type Val = F;
    type Challenge = EF;
    type Challenger = MyChallenger;
    type Pcs = MyPcs;

    fn pcs(&self) -> &MyPcs {
        &self.pcs
    }

    // 512-bit tree digests give 256 collision bits. The stock transcript hash here is Keccak-256 (128 bits); the coin
    // would use SHAKE256 with a 512-bit state, which does not change the proof's size.
    fn collision_resistance_bits(&self) -> Option<usize> {
        Some(env("COLLISION", 256))
    }

    fn min_num_variables(&self) -> usize {
        self.fold
    }

    fn build_witness(&self, tables: Vec<Table<F>>) -> Witness<F> {
        Layout::new_witness(tables, self.fold)
    }

    fn committed_table<'a>(&self, data: &'a WhirProverData<F, EF, MyMmcs, Layout>, index: usize) -> &'a Table<F> {
        data.table(index)
    }
}

fn env(name: &str, default: usize) -> usize {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

fn bytes(part: &impl serde::Serialize) -> usize {
    postcard::to_allocvec(part).unwrap().len()
}

fn main() {
    let (hashes, level, rate, fold, pow, target) =
        (env("HASHES", 85), env("LEVEL", 256), env("RATE", 1), env("FOLD", 4), env("POW", 16), env("TARGET", 0));
    let sec: SecurityAssumption = std::env::var("SEC").unwrap_or("JohnsonBound".into()).parse().expect("SEC");

    let mut rng = SmallRng::seed_from_u64(1);
    let trace = generate_trace_rows::<F>((0..hashes).map(|_| rng.random()).collect(), 0);
    let log_height = log2_strict_usize(trace.height());
    let vars = log_height + log2_ceil_usize(trace.width());

    let folding = FoldingFactor::Constant(fold);
    let schedule = folding.compute_folding_schedule(vars).expect("valid folding schedule");
    let round_log_inv_rates = schedule.iter().take(schedule.len() - 1).scan(rate, |r, f| {
        *r += f - 1;
        Some(*r)
    });
    let params = ProtocolParameters {
        security_level: level,
        pow_bits: pow,
        round_log_inv_rates: round_log_inv_rates.collect(),
        folding_factor: folding,
        soundness_type: sec,
        starting_log_inv_rate: rate,
    };
    let whir = match WhirConfig::<EF, F, MyChallenger>::new(vars, params) {
        Ok(whir) => whir,
        Err(e) => return println!("{hashes} permutations, {vars} variables: no WHIR configuration ({e:?})"),
    };
    let u64_hash = U64Hash::new(Counted);
    let mmcs = MyMmcs::new(FieldHash::new(u64_hash), Compress::new(u64_hash), 0);
    let config = Config { pcs: MyPcs::new(whir, Radix2DFTSmallBatch::new(1 << 22), mmcs), fold };
    let challenger = || MyChallenger::from_hasher(vec![], Keccak256Hash {});

    let air = KeccakAir {};
    let (pk, vk) = setup(&config, &[&air], &mut challenger()).unwrap();
    let verifier = || VerifierInstances::new(vec![VerifierInstance::new(&air, &vk, log_height, &[])]);
    match security_report(&config, &verifier()) {
        Ok(report) => {
            for term in report.terms() {
                println!("  {term:?}");
            }
            println!(
                "  whole proof: {:?} bits, unassessed {:?}",
                report.security_bits(),
                report.unassessed_components()
            );
        }
        Err(e) => println!("  no security report: {e:?}"),
    }

    let prover = ProverInstances::new(vec![ProverInstance::new(&air, Table::new(trace.transpose()), &pk, &[])]);
    let start = Instant::now();
    let proof = if target == 0 {
        prove(&config, prover, 0, &mut challenger()).unwrap()
    } else {
        prove_with_security(&config, prover, 0, target, &mut challenger()).unwrap()
    };
    let proving = start.elapsed();
    let (size, sumcheck, opening) = (bytes(&proof), bytes(&proof.sumcheck), bytes(&proof.opening));
    PERMUTATIONS.store(0, Ordering::Relaxed);
    #[cfg(feature = "count")]
    let muls = [0, 1].map(|i| p3_field::extension::EXTENSION_MULS[i].load(Ordering::Relaxed));
    let start = Instant::now();
    verify(&config, verifier(), &proof, 0, &mut challenger()).unwrap();
    println!("  verifier Keccak permutations: {}", PERMUTATIONS.load(Ordering::Relaxed));
    #[cfg(feature = "count")]
    println!(
        "  verifier extension multiplications: {} by an extension element, {} by a base element",
        p3_field::extension::EXTENSION_MULS[0].load(Ordering::Relaxed) - muls[0],
        p3_field::extension::EXTENSION_MULS[1].load(Ordering::Relaxed) - muls[1]
    );
    println!(
        "{hashes} permutations, 2^{log_height} rows, {vars} variables | level {level} {sec:?} rate {rate} fold {fold} pow {pow} | prove {proving:.2?} | verify {:.2?} | proof {size} bytes (sumcheck {sumcheck}, opening {opening})",
        start.elapsed()
    );
}

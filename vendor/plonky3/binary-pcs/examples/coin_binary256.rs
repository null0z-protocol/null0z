//! The coin's 256-bit binary commitment: Plonky3's binary WHIR with challenges in GF(2^320) and 512-bit Keccak
//! Merkle digests. Commits to 2^VARS random bits, opens one multilinear claim, verifies. Prints times and proof size.
//!
//! Env: VARS (log2 of the committed bits), LEVEL (composed security bits), RATE, FOLD, POW, FIELD (192 or 320).

use std::time::Instant;

use p3_binary_field::{BinaryChallenger, Poly64, Poly192, Poly320};
use p3_binary_pcs::BitChallengeField;
use p3_binary_pcs::whir::{BitCommitment, CommitmentParams, WeightedClaim, WeightedOpening};
use p3_challenger::HashChallenger;
use p3_keccak::{KeccakF, Shake256Hash};
use p3_merkle_tree::MerkleTreeMmcs;
use p3_multilinear_util::point::Point;
use p3_multilinear_util::poly::Poly;
use p3_symmetric::{CompressionFunctionFromHasher, PaddingFreeSponge, SerializingHasher};
use rand::distr::{Distribution, StandardUniform};
use rand::rngs::SmallRng;
use rand::{Rng, RngExt, SeedableRng};

type U64Hash = PaddingFreeSponge<KeccakF, 25, 17, 8>;
type Mmcs = MerkleTreeMmcs<
    Poly64,
    u64,
    SerializingHasher<U64Hash>,
    CompressionFunctionFromHasher<U64Hash, 2, 8>,
    2,
    8,
>;
type Challenger = BinaryChallenger<Poly64, HashChallenger<u8, Shake256Hash, 64>>;

fn env(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn run<EF: BitChallengeField<Poly64>>(vars: usize, params: &CommitmentParams)
where
    StandardUniform: Distribution<EF>,
{
    let sponge = || Challenger::from_hasher(Vec::new(), Shake256Hash);
    let hash = U64Hash::new(KeccakF {});
    let commitment =
        match BitCommitment::<Poly64, EF, Mmcs, Challenger>::new(vars, params, 1, |cap| {
            Mmcs::new(
                SerializingHasher::new(hash),
                CompressionFunctionFromHasher::new(hash),
                cap,
            )
        }) {
            Ok(c) => c,
            Err(e) => return println!("{} bits: no configuration: {e:?}", EF::bits()),
        };

    let mut rng = SmallRng::seed_from_u64(1);
    let words: Vec<u64> = (0..1usize << (vars - 6)).map(|_| rng.next_u64()).collect();
    let point = Point::new((0..vars).map(|_| rng.random()).collect());
    let opening = WeightedOpening::<EF>::at_point(&point, 6);
    let eq = Poly::new_from_point(opening.high.as_slice(), EF::ONE);
    let value = words
        .iter()
        .zip(eq.as_slice())
        .map(|(&word, &e)| {
            e * (0..64)
                .filter(|v| word >> v & 1 == 1)
                .map(|v| opening.low_weights[v])
                .sum::<EF>()
        })
        .sum();
    let claims = [WeightedClaim { opening, value }];

    let mut challenger = sponge();
    let start = Instant::now();
    let (root, data) = commitment.commit(words, &mut challenger).unwrap();
    let committing = start.elapsed();
    let start = Instant::now();
    let proof = commitment
        .open(data, &claims, &[], &mut challenger)
        .unwrap();
    let opening_time = start.elapsed();
    let size = postcard::to_allocvec(&proof).unwrap().len();

    let mut challenger = sponge();
    let start = Instant::now();
    commitment.observe(&root, &mut challenger);
    commitment
        .verify(&root, &claims, &proof, &mut challenger)
        .unwrap();
    println!(
        "field {} bits, 2^{vars} bits, level {} rate {} fold {}/{} pow {} | commit {committing:.2?} | open {opening_time:.2?} | verify {:.2?} | proof {size} bytes",
        EF::bits(),
        params.security_bits,
        params.log_inv_rate,
        params.first_folding,
        params.folding,
        params.query_grinding,
        start.elapsed()
    );
}

fn main() {
    let params = CommitmentParams {
        security_bits: env("LEVEL", 256),
        log_inv_rate: env("RATE", 1),
        folding: env("FOLD", 4),
        query_grinding: env("POW", 16),
        ..CommitmentParams::default()
    };
    let vars = env("VARS", 20);
    match env("FIELD", 320) {
        192 => run::<Poly192>(vars, &params),
        _ => run::<Poly320>(vars, &params),
    }
}

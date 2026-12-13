//! Benchmark for the coin's spec: the smallest proof a narrow circuit gives at 256 proven bits. The circuit is
//! `COLS` independent columns, each obeying `next = local^2 + 1`, over 2^ROWS rows: width is what sets proof size,
//! so this stands in for the narrow final layer of a recursive design.
//!
//! Env: COLS, ROWS (log2), BLOWUP (log2), QUERIES, POW, ARITY (log2 of FRI folding arity), CAP (Merkle cap height).

use std::time::Instant;

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_challenger::{HashChallenger, SerializingChallenger64};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::extension::BinomialExtensionField;
use p3_field::{PrimeCharacteristicRing, PrimeField64};
use p3_fri::{FriParameters, TwoAdicFriPcs};
use p3_goldilocks::Goldilocks;
use p3_keccak::{Keccak256Hash, KeccakF};
use p3_matrix::Matrix;
use p3_matrix::dense::RowMajorMatrix;
use p3_merkle_tree::MerkleTreeMmcs;
use p3_symmetric::{CompressionFunctionFromHasher, PaddingFreeSponge, SerializingHasher};
use p3_uni_stark::{StarkConfig, prove, verify};

fn env(name: &str, default: usize) -> usize {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

struct Squares(usize);

impl<F> BaseAir<F> for Squares {
    fn width(&self) -> usize {
        self.0
    }
}

impl<AB: AirBuilder> Air<AB> for Squares {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local: &[AB::Var] = main.current_slice();
        let next: &[AB::Var] = main.next_slice();
        let (local, next) = (local.to_vec(), next.to_vec());
        let mut when = builder.when_transition();
        for (x, y) in local.into_iter().zip(next) {
            when.assert_eq(y, x.clone().into() * x.into() + AB::Expr::ONE);
        }
    }
}

fn main() {
    type Val = Goldilocks;
    type Challenge = BinomialExtensionField<Val, 5>;
    type U64Hash = PaddingFreeSponge<KeccakF, 25, 17, 8>;
    type FieldHash = SerializingHasher<U64Hash>;
    type MyCompress = CompressionFunctionFromHasher<U64Hash, 2, 8>;
    type ValMmcs = MerkleTreeMmcs<[Val; p3_keccak::VECTOR_LEN], [u64; p3_keccak::VECTOR_LEN], FieldHash, MyCompress, 2, 8>;
    type ChallengeMmcs = ExtensionMmcs<Val, Challenge, ValMmcs>;
    type Dft = Radix2DitParallel<Val>;
    type Challenger = SerializingChallenger64<Val, HashChallenger<u8, Keccak256Hash, 32>>;
    type Pcs = TwoAdicFriPcs<Val, Dft, ValMmcs, ChallengeMmcs>;
    type MyConfig = StarkConfig<Pcs, Challenge, Challenger>;

    let (cols, rows) = (env("COLS", 8), 1usize << env("ROWS", 16));
    let u64_hash = U64Hash::new(KeccakF {});
    let val_mmcs = ValMmcs::new(FieldHash::new(u64_hash), MyCompress::new(u64_hash), env("CAP", 3));
    let challenge_mmcs = ChallengeMmcs::new(val_mmcs.clone());
    let fri = FriParameters {
        log_blowup: env("BLOWUP", 3),
        log_final_poly_len: 0,
        max_log_arity: env("ARITY", 1),
        num_queries: env("QUERIES", 161),
        batch_proof_of_work_bits: 0,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: env("POW", 16),
        mmcs: challenge_mmcs,
    };
    let mut values = Vec::with_capacity(rows * cols);
    let mut row: Vec<Val> = (0..cols).map(|i| Val::from_u64(i as u64 + 2)).collect();
    for _ in 0..rows {
        values.extend(&row);
        row = row.iter().map(|x| *x * *x + Val::ONE).collect();
    }
    let trace = RowMajorMatrix::new(values, cols);
    assert_eq!(trace.height(), rows);
    let _ = Val::ORDER_U64;
    let config = MyConfig::new(Pcs::new(Dft::default(), val_mmcs, fri), Challenger::from_hasher(vec![], Keccak256Hash {}));

    let start = Instant::now();
    let proof = prove(&config, &Squares(cols), trace, &[]).unwrap();
    let proving = start.elapsed();
    let start = Instant::now();
    verify(&config, &Squares(cols), &proof, &[]).unwrap();
    let verifying = start.elapsed();
    let size = postcard::to_allocvec(&proof).unwrap().len();
    println!(
        "cols {cols} rows 2^{} | blowup 2^{} queries {} arity 2^{} cap {} | prove {proving:.2?} | verify {verifying:.2?} | proof {size} bytes",
        env("ROWS", 16), env("BLOWUP", 3), env("QUERIES", 161), env("ARITY", 1), env("CAP", 3)
    );
}

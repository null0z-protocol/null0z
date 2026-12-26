//! The salted tree that does not hold its leaves, against the one that does.

use std::collections::HashSet;
use std::convert::Infallible;
use std::sync::atomic::{AtomicU64, Ordering};

use p3_binary_pcs::whir::preset::keccak320::{Sponge, Val as F};
use p3_commit::Mmcs;
use p3_field::PrimeCharacteristicRing;
use p3_keccak::KeccakF;
use p3_matrix::Matrix;
use p3_matrix::dense::RowMajorMatrix;
use p3_merkle_tree::{HidingTree, MerkleTreeHidingMmcs, MerkleTreeMmcs};
use p3_symmetric::{CompressionFunctionFromHasher, SerializingHasher};
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng, TryCryptoRng, TryRng};

type Hash = SerializingHasher<Sponge>;
type Compress = CompressionFunctionFromHasher<Sponge, 2, 8>;
type Hiding = MerkleTreeHidingMmcs<F, u64, Hash, Compress, StdRng, 2, 8, 16>;

/// Rows of the shortest coset that is not held.
const LEAST: usize = 1 << 10;

/// The scheme with the salts of `seed`.
fn scheme(seed: u64, cap_height: usize) -> Hiding {
    let sponge = Sponge::new(KeccakF {});
    let salts = StdRng::seed_from_u64(seed);
    Hiding::new(Hash::new(sponge), Compress::new(sponge), cap_height, salts)
}

/// A stand-in for a code: coset `at` is the message times one constant, plus another.
fn encode(mut message: RowMajorMatrix<F>, at: usize) -> RowMajorMatrix<F> {
    let at = F::new(at as u64);
    (message.values.iter_mut()).for_each(|value| *value = *value * (at + F::new(2)) + at);
    message
}

/// The tree over the same rows, with the salts it opens, has the same root and opens the same rows and paths.
#[test]
fn a_tree_without_its_leaves_opens_as_the_one_with_them() {
    for (seed, rows, width, log_cosets) in [
        (1, LEAST, 1, 0),
        (2, LEAST, 5, 2),
        (3, 2 * LEAST, 3, 4),
        (4, 8 * LEAST, 2, 1),
    ] {
        let mut rng = StdRng::seed_from_u64(seed);
        let message = RowMajorMatrix::<F>::rand(&mut rng, rows, width);
        let codeword: Vec<F> = (0..1 << log_cosets)
            .flat_map(|at| encode(message.clone(), at).values)
            .collect();
        let codeword = RowMajorMatrix::new(codeword, width);
        let (dimensions, leaves) = (codeword.dimensions(), codeword.height());

        let (lean, sponge) = (scheme(seed, 0), Sponge::new(KeccakF {}));
        let whole =
            MerkleTreeMmcs::<F, u64, _, _, 2, 8>::new(Hash::new(sponge), Compress::new(sponge), 0);
        let mut seen = HashSet::new();
        // The second commitment under a scheme has salts of its own.
        for _ in 0..2 {
            let (root, less): (_, HidingTree<_, _, RowMajorMatrix<F>, 2, 8>) = lean
                .commit_cosets(message.as_view(), encode, log_cosets)
                .unwrap();
            assert!(lean.get_matrices(&less).is_empty());
            let everything: Vec<usize> = (0..leaves).collect();
            let (opened, (salts, _)) = lean.open_multi_batch(&everything, &less);
            assert_eq!(
                opened.iter().flatten().flatten().count(),
                codeword.values.len()
            );
            assert!(
                salts
                    .iter()
                    .all(|salt| salt[0].len() == 16 && seen.insert(salt[0].clone()))
            );
            let salted = (codeword.rows().zip(&salts))
                .flat_map(|(row, salt)| row.chain(salt[0].iter().copied()).collect::<Vec<F>>())
                .collect();
            let (same, all) = whole.commit_matrix(RowMajorMatrix::new(salted, width + 16));
            assert_eq!(root, same);

            let some = |rng: &mut StdRng, count: usize| -> Vec<usize> {
                (0..count).map(|_| rng.random_range(0..leaves)).collect()
            };
            for indices in [
                vec![0],
                vec![leaves - 1, 0, leaves - 1],
                some(&mut rng, 60),
                (rows / 2..rows / 2 + 40).collect(),
            ] {
                let (values, paths) = whole.open_multi_batch(&indices, &all);
                let (rows, proof) = lean.open_multi_batch(&indices, &less);
                let salted = rows.iter().zip(&proof.0);
                let salted = salted.map(|(row, salt)| vec![[&row[0][..], &salt[0]].concat()]);
                assert_eq!(values, salted.collect::<Vec<_>>());
                assert_eq!(paths.sibling_hashes, proof.1.sibling_hashes);
                lean.verify_multi_batch(&root, &[dimensions], &indices, &rows, &proof)
                    .unwrap();
            }
            for index in some(&mut rng, 3) {
                let opening = lean.open_batch(index, &less);
                let same = whole.open_batch(index, &all);
                assert_eq!(
                    [&opening.opened_values[0][..], &opening.opening_proof.0[0]].concat(),
                    same.opened_values[0]
                );
                assert_eq!(opening.opening_proof.1, same.opening_proof);
            }
        }
    }
}

/// A generator that counts: a seed's words are 0, 1 and on.
struct Count(u64);

impl TryRng for Count {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        unreachable!("a seed is of longer words")
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        self.0 += 1;
        Ok(self.0 - 1)
    }

    fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), Infallible> {
        unreachable!("a seed is words")
    }
}

impl TryCryptoRng for Count {}

impl SeedableRng for Count {
    type Seed = [u8; 8];

    fn from_seed(seed: [u8; 8]) -> Self {
        Self(u64::from_le_bytes(seed))
    }
}

/// The salts of leaves 0, 3, 1,023 and 2,047, `SALT` words each, from the seed of [`Count`].
fn salts<const SALT: usize>() -> Vec<[F; SALT]> {
    let sponge = Sponge::new(KeccakF {});
    let scheme = MerkleTreeHidingMmcs::<F, u64, Hash, Compress, Count, 2, 8, SALT>::new(
        Hash::new(sponge),
        Compress::new(sponge),
        0,
        Count(0),
    );
    let message = RowMajorMatrix::new(F::zero_vec(LEAST), 1);
    let (_, tree): (_, HidingTree<_, _, RowMajorMatrix<F>, 2, 8>) =
        scheme.commit_cosets(message.as_view(), encode, 1).unwrap();
    let (_, (salts, _)) = scheme.open_multi_batch(&[0, 3, 1023, 2047], &tree);
    let whole = |salt: &Vec<Vec<F>>| salt[0].clone().try_into().unwrap();
    salts.iter().map(whole).collect()
}

/// The salts are cSHAKE256 of the seed and the leaf's number, under the name `null0z-salt`: the vectors are
/// PyCryptodome's.
#[test]
fn the_salts_are_cshake256() {
    #[rustfmt::skip]
    let expected = [
        [0x6656_4deb_2651_cc67, 0x2da9_174c_b1c0_088b, 0x1389_86e4_0f83_8b5a],
        [0xf9c9_4f49_7c60_cc46, 0x2e3f_2b52_5b96_e303, 0x7b0d_91aa_6947_2369],
        [0x09db_e983_d6c5_689c, 0x36ff_d3a0_dc79_2ad4, 0xecea_386d_4aa4_af2d],
        [0x97fe_2299_925b_eadb, 0x6ffc_7088_34b8_f352, 0x0516_f915_ad83_2043],
    ];
    let made = salts::<16>().into_iter();
    let made: Vec<_> = made.map(|salt| [0, 1, 15].map(|at| salt[at])).collect();
    assert_eq!(made, expected.map(|salt| salt.map(F::new)));
}

/// A salt longer than what one permutation gives would show what the seed is worked out from: none is made.
#[test]
#[should_panic(expected = "index out of bounds")]
fn no_salt_is_longer_than_a_permutation_gives() {
    salts::<18>();
}

/// Short cosets, and a cap of more than the root, are committed to whole.
#[test]
fn what_a_lean_tree_does_not_take() {
    let message = RowMajorMatrix::new(F::zero_vec(LEAST), 1);
    let taken = |rows: usize, cap_height: usize| {
        let message = message.split_rows(rows).0;
        let made: Option<(_, HidingTree<_, _, RowMajorMatrix<F>, 2, 8>)> =
            scheme(1, cap_height).commit_cosets(message, encode, 1);
        made.is_some()
    };
    assert!(taken(LEAST, 0));
    assert!(!taken(LEAST / 2, 0));
    assert!(!taken(LEAST, 1));
}

/// A coset that comes out otherwise the second time opens nothing.
#[test]
fn a_coset_made_wrongly_is_not_opened() {
    static ADDED: AtomicU64 = AtomicU64::new(0);
    fn unsteady(mut message: RowMajorMatrix<F>, at: usize) -> RowMajorMatrix<F> {
        message.values[0] += F::new(ADDED.load(Ordering::Relaxed));
        encode(message, at)
    }
    let message = RowMajorMatrix::new(F::zero_vec(2 * LEAST), 2);
    let scheme = scheme(1, 0);
    let (_, tree): (_, HidingTree<_, _, RowMajorMatrix<F>, 2, 8>) = scheme
        .commit_cosets(message.as_view(), unsteady, 2)
        .unwrap();
    assert_eq!(scheme.open_multi_batch(&[LEAST + 3, 900], &tree).0.len(), 2);
    ADDED.store(1, Ordering::Relaxed);
    let (values, proof) = scheme.open_multi_batch(&[LEAST + 3, 900], &tree);
    assert!(values.is_empty() && proof.0.is_empty() && proof.1.sibling_hashes.is_empty());
    assert!(scheme.open_batch(LEAST + 3, &tree).opened_values.is_empty());
    // What lies beside the change opens as before.
    assert_eq!(scheme.open_multi_batch(&[900], &tree).0.len(), 1);
}

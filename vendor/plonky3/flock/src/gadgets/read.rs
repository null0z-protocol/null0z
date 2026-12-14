//! An opening's proof read into what the opening's circuit takes: its shape, its messages, and the rows it
//! shows with their paths rebuilt from the shared proofs (the coin's `docs/recursion.md`, "The opening").

use alloc::vec::Vec;

use p3_binary_field::{Poly64, Poly320};
use p3_binary_pcs::whir::preset::keccak320::{self, WitnessCommitment};
use p3_binary_pcs::whir::{BooleanWhirDeferredProof, CommitmentParams, WeightedOpening};
use p3_challenger::CanObserve;
use p3_commit::Mmcs;
use p3_field::PrimeCharacteristicRing;
use p3_merkle_tree::PrunedMerklePaths;
use p3_multilinear_util::point::Point;
use p3_sumcheck::SumcheckData;
use p3_symmetric::MerkleCap;
use p3_whir::pcs::proof::QueryOpenings;

use super::claims::{Fixed, Given};
use super::joined::{Opening, Proof, Shown};
use super::merkle::DIGEST;
use super::opening::{self, Last, Round};
use super::paths;
use super::query::Shape;
use super::rounds::LIMBS;

/// The words a transcript is given to bind, kept.
struct Bound(Vec<u64>);

impl CanObserve<Poly64> for Bound {
    fn observe(&mut self, word: Poly64) {
        self.0.push(word.to_bits());
    }
}

/// The words an opening binds before its claims and before its folds, which the lead's circuit takes
/// ([`Lead`](super::lead::Lead)'s headers): the same for every proof of the commitment's parameters and of
/// claims of these many coordinates, so who checks a merge works them out with no proof in hand.
#[must_use]
pub fn headers(commitment: &WitnessCommitment, claims: &[usize]) -> Option<[Vec<u64>; 2]> {
    let openings: Vec<WeightedOpening<Poly320>> = (claims.iter())
        .map(|&coordinates| WeightedOpening {
            high: Point::new(alloc::vec![Poly320::ZERO; coordinates]),
            low_weights: alloc::vec![Poly320::ZERO; 64],
        })
        .collect();
    let (mut reduction, mut opening) = (Bound(Vec::new()), Bound(Vec::new()));
    commitment
        .headers(&openings, &mut reduction, &mut opening)
        .ok()?;
    Some([reduction.0, opening.0])
}

/// The shape of an opening of `claims` under a commitment to `2^bits` bits whose rows carry `salt` words of salt,
/// from the parameters alone: what every proof of them has, so a circuit that checks one is made with no proof in
/// hand.
#[must_use]
pub fn shape(
    commitment: &WitnessCommitment,
    params: &CommitmentParams,
    bits: usize,
    claims: &[Vec<Fixed>],
    salt: usize,
) -> Option<Opening> {
    let (folds, rows, closing) = commitment.pcs().schedule();
    let (ground, folds_ground) = commitment.pcs().grinding();
    let n = folds.len() - 1;
    // Each step's queries are ground by the bits the parameters come to, and no fold is ground.
    if folds_ground != 0 || ground.len() != n + 1 || ground.contains(&0) {
        return None;
    }
    let step = |at: usize| Shape {
        rows: rows[at],
        depth: bits - 6 + params.log_inv_rate
            - if at == 0 {
                0
            } else {
                params.first_reduction + at - 1
            }
            - folds[at],
        log_width: folds[at],
        salt,
        words: at == 0,
        left: opening::LEFT,
        variables: folds[at + 1..].iter().sum::<usize>() + closing,
        outside: usize::from(at < n),
        last: at == n,
    };
    Some(Opening {
        rounds: (0..n)
            .map(|at| Round {
                grind: ground[at],
                rows: step(at),
            })
            .collect(),
        last: Last {
            grind: ground[n],
            rows: step(n),
        },
        folds,
        closing,
        claims: claims.to_vec(),
    })
}

/// A step's rows as the proof shows them: whether they are words, each row's values, each row's salt, and the
/// shared proof's siblings.
type Opened = (
    bool,
    Vec<Vec<[u64; LIMBS]>>,
    Vec<Vec<u64>>,
    Vec<[u64; DIGEST]>,
);

/// A tree an opening's rows are shown under, as a merge reads the proofs it takes: a payment's salted tree, or
/// a merge's own plain one (protocol 15).
pub trait Tree: Mmcs<Poly64, Commitment = MerkleCap<Poly64, [u64; DIGEST]>> {
    /// The words of salt each row is hashed with.
    const SALT: usize;

    /// The salt of each of `rows` rows and the shared proof's siblings, from a step's proof.
    fn salted(proof: &Self::MultiProof, rows: usize) -> (Vec<Vec<u64>>, Vec<[u64; DIGEST]>);
}

impl Tree for keccak320::PlainMmcs {
    const SALT: usize = 0;

    fn salted(
        paths: &PrunedMerklePaths<u64, DIGEST>,
        rows: usize,
    ) -> (Vec<Vec<u64>>, Vec<[u64; DIGEST]>) {
        (alloc::vec![Vec::new(); rows], paths.sibling_hashes.clone())
    }
}

#[cfg(feature = "salt")]
impl Tree for keccak320::Mmcs {
    const SALT: usize = keccak320::SALT;

    fn salted(
        (salts, paths): &(Vec<Vec<Vec<Poly64>>>, PrunedMerklePaths<u64, DIGEST>),
        _rows: usize,
    ) -> (Vec<Vec<u64>>, Vec<[u64; DIGEST]>) {
        let salt = |of: &Vec<Vec<Poly64>>| of.concat().iter().map(|word| word.to_bits()).collect();
        (
            salts.iter().map(salt).collect(),
            paths.sibling_hashes.clone(),
        )
    }
}

/// An opening's proof, read.
#[derive(Clone, Debug)]
pub struct Read {
    /// The opening's shape.
    pub opening: Opening,
    /// For each claim, the element the reduction sent: a word a row.
    pub sent: Vec<Vec<u64>>,
    /// Each run of folds' messages, the last run's too.
    folds: Vec<Vec<[[u64; LIMBS]; 2]>>,
    /// Each round's root, answer and grind's witness.
    rounds: Vec<([u64; DIGEST], [u64; LIMBS], u64)>,
    /// The polynomial sent, and the last grind's witness.
    last: (Vec<[u64; LIMBS]>, u64),
    /// Each step's rows.
    opened: Vec<Opened>,
}

/// An element's limbs.
fn limbs(element: Poly320) -> [u64; LIMBS] {
    element.coefficients().map(Poly64::to_bits)
}

impl Read {
    /// The proof of an opening of claims of these shapes under `commitment`, which is of `2^bits` bits and
    /// was made with `params`, its rows shown under the tree `M`. Nothing when the proof is not of an opening's
    /// form.
    #[must_use]
    pub fn new<M: Tree>(
        commitment: &WitnessCommitment,
        params: &CommitmentParams,
        bits: usize,
        claims: &[Vec<Fixed>],
        proof: &BooleanWhirDeferredProof<Poly64, Poly320, M>,
    ) -> Option<Self> {
        let whir = &proof.opening;
        let count = |data: &SumcheckData<Poly64, Poly320>| data.polynomial_evaluations.len();
        let messages = |data: &SumcheckData<Poly64, Poly320>| -> Vec<[[u64; LIMBS]; 2]> {
            (data.polynomial_evaluations.iter())
                .map(|pair| pair.map(limbs))
                .collect()
        };
        let last_folds = whir.final_sumcheck.as_ref()?;
        let steps = || {
            [&whir.initial_sumcheck]
                .into_iter()
                .chain(whir.rounds.iter().map(|round| &round.sumcheck))
        };
        let runs: Vec<usize> = steps().map(count).collect();
        let n = whir.rounds.len();
        let opened: Vec<Opened> = (whir.rounds.iter().map(|round| &round.openings))
            .chain([&whir.final_openings])
            .map(|openings| match openings {
                QueryOpenings::Base(shown) => {
                    let rows = (shown.rows.iter()).map(|row| {
                        row.iter()
                            .map(|word| [word.to_bits(), 0, 0, 0, 0])
                            .collect()
                    });
                    let (salts, siblings) = M::salted(&shown.proof, shown.rows.len());
                    (true, rows.collect(), salts, siblings)
                }
                QueryOpenings::Extension(shown) => {
                    let rows = (shown.rows.iter())
                        .map(|row| row.iter().map(|&element| limbs(element)).collect());
                    let (salts, siblings) = M::salted(&shown.proof, shown.rows.len());
                    (false, rows.collect(), salts, siblings)
                }
            })
            .collect();
        let domain = |at: usize| {
            bits - 6 + params.log_inv_rate
                - if at == 0 {
                    0
                } else {
                    params.first_reduction + at - 1
                }
        };
        if opened.iter().any(|(_, rows, salts, _)| {
            salts.len() != rows.len() || salts.iter().any(|salt| salt.len() != M::SALT)
        }) {
            return None;
        }
        let shape = |at: usize| Shape {
            rows: opened[at].1.len(),
            depth: domain(at) - runs[at],
            log_width: runs[at],
            salt: M::SALT,
            words: opened[at].0,
            left: opening::LEFT,
            variables: runs[at + 1..].iter().sum::<usize>() + count(last_folds),
            outside: usize::from(at < n),
            last: at == n,
        };
        // Each step's queries are ground by the bits the parameters come to, and no fold is ground.
        let (ground, folds_ground) = commitment.pcs().grinding();
        if folds_ground != 0 || ground.len() != n + 1 || ground.contains(&0) {
            return None;
        }
        let rounds = (whir.rounds.iter())
            .map(|round| match (&round.commitment, &round.ood_answers[..]) {
                (Some(commitment), &[answer]) => Some((
                    commitment.roots()[0],
                    limbs(answer),
                    round.pow_witness.to_bits(),
                )),
                _ => None,
            })
            .collect::<Option<Vec<_>>>()?;
        Some(Self {
            opening: Opening {
                folds: runs.clone(),
                rounds: (0..n)
                    .map(|at| Round {
                        grind: ground[at],
                        rows: shape(at),
                    })
                    .collect(),
                last: Last {
                    grind: ground[n],
                    rows: shape(n),
                },
                closing: count(last_folds),
                claims: claims.to_vec(),
            },
            sent: (proof.reduction.claims.iter())
                .map(|claim| {
                    claim
                        .tensor
                        .rows()
                        .iter()
                        .map(|row| row.to_bits())
                        .collect()
                })
                .collect(),
            folds: steps().chain([last_folds]).map(messages).collect(),
            rounds,
            last: (
                whir.final_poly
                    .as_ref()?
                    .as_slice()
                    .iter()
                    .map(|&x| limbs(x))
                    .collect(),
                whir.final_pow_witness.to_bits(),
            ),
            opened,
        })
    }

    /// The rows of step `at` at the indices drawn for it, each with its path.
    ///
    /// # Panics
    ///
    /// The shared proof does not hold the siblings the indices need.
    #[must_use]
    pub fn shown(&self, at: usize, indices: &[usize]) -> Vec<Shown> {
        let (words, rows, salts, shared) = &self.opened[at];
        let lanes = |(row, salt): (&Vec<[u64; LIMBS]>, &Vec<u64>)| -> Vec<u64> {
            (row.iter())
                .flat_map(|value| value[..if *words { 1 } else { LIMBS }].to_vec())
                .chain(salt.iter().copied())
                .collect()
        };
        let placed: Vec<(usize, Vec<u64>)> = indices
            .iter()
            .copied()
            .zip(rows.iter().zip(salts).map(lanes))
            .collect();
        let depth = if at < self.opening.rounds.len() {
            self.opening.rounds[at].rows.depth
        } else {
            self.opening.last.rows.depth
        };
        let restored = paths::restore(depth, &placed, shared).expect("the shared proof's siblings");
        (rows.iter().cloned().zip(salts.iter().cloned()))
            .zip(restored)
            .map(|((row, salt), path)| (row, salt, path))
            .collect()
    }

    /// What the circuit takes of the proof, with what the opening starts from: the transcript's state and the
    /// claim before the first folds, and the reduction's claims, batching point and weighing challenge.
    #[must_use]
    pub fn proof<'a>(
        &'a self,
        start: ([u64; DIGEST], [u64; LIMBS]),
        claims: (&'a [Given<'a>], &'a [[u64; LIMBS]], [u64; LIMBS]),
    ) -> Proof<'a> {
        Proof {
            start,
            claims,
            folds: &self.folds,
            rounds: &self.rounds,
            sent: (&self.last.0, self.last.1),
        }
    }
}

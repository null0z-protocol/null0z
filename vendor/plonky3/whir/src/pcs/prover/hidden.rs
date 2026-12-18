//! A hidden opening's rounds after the first fold (eprint 2026/391, Constructions 9.9, 6.4 and 7.2): each later
//! oracle carries the folded word under seeds, a mask for its own fold and a pad (`crate::parameters::hidden`), and
//! the last word is sent added to a committed random word.

use alloc::vec;
use alloc::vec::Vec;

use p3_challenger::fs::TranscriptField;
use p3_challenger::{CanObserve, CanSampleUniformBits, FieldChallenger, GrindingChallenger};
use p3_commit::Mmcs;
use p3_field::{ExtensionField, Field};
use p3_multilinear_util::point::Point;
use p3_multilinear_util::poly::{Poly, PolyMaybePacked};
use p3_sumcheck::SumcheckData;
use p3_sumcheck::layout::Layout;
use p3_sumcheck::mask::Mask;
use p3_sumcheck::product_polynomial::ProductPolynomial;
use p3_sumcheck::strategy::{SumcheckProver, VariableOrder};

use super::{RoundData, WhirProver, WhirRoundState};
use crate::domain::WhirDomain;
use crate::parameters::Oracle;
use crate::pcs::committer::writer::{commit_extension, commit_extension_beside};
use crate::pcs::hidden::{Tensor, query_tensor};
use crate::pcs::proof::{FinalMask, QueryOpenings, SharedProofOpening, WhirRoundProof};
use crate::transcript::WhirProverTranscript;

/// What a hidden opening's last step leaves in the proof: the last word under its mask, the grinding witness, the
/// queries' openings, and the mask.
pub(super) type HiddenFinal<F, EF, MT> = (
    F,
    QueryOpenings<F, EF, <MT as Mmcs<F>>::MultiProof>,
    FinalMask<EF>,
);

impl<EF, F, Dft, MT, Challenger, L> WhirProver<EF, F, Dft, MT, Challenger, L>
where
    F: Field + TranscriptField + Ord,
    EF: ExtensionField<F>,
    Dft: WhirDomain<F, EF>,
    Challenger: FieldChallenger<F>
        + GrindingChallenger<Witness = F>
        + CanSampleUniformBits<F>
        + CanObserve<MT::Commitment>,
    MT: Mmcs<F>,
    L: Layout<F, EF>,
{
    /// One round of a hidden opening: commit the next oracle, with the last mask's word `beside` its rows when it
    /// is the last, answer its out-of-domain points, open the queries on the oracle before, and fold under the
    /// oracle's own mask.
    pub(super) fn hidden_round(
        &self,
        round_index: usize,
        oracle: &Oracle,
        transcript: &mut WhirProverTranscript<'_, Challenger, F, EF>,
        round_state: &mut WhirRoundState<EF, F, MT>,
        random: &mut dyn FnMut() -> EF,
        beside: Option<&[EF]>,
    ) -> WhirRoundProof<F, EF, MT> {
        let round_params = &self.round_parameters[round_index];
        let message_vars = self.message_vars(round_index);
        assert_eq!(round_state.sumcheck_prover.num_variables(), message_vars);
        let (word, weights, claim) = folded_word(&mut round_state.sumcheck_prover, oracle.message);

        // The oracle: seeds, the mask's two coefficients, the word, the pad.
        let k = oracle.fold;
        let mut vector = EF::zero_vec(1 << oracle.vars());
        for cell in &mut vector[..oracle.mask() << k] {
            *cell = random();
        }
        let s = mask_rows(k, random);
        for row in 0..1 << k {
            vector[(oracle.mask() << k) + row] = s[0][row];
            vector[((oracle.mask() + 1) << k) + row] = s[1][row];
        }
        vector[oracle.offset()..oracle.pad()].copy_from_slice(&word);
        let pad: EF = random();
        vector[oracle.pad()] = pad;

        let (root, prover_data) = match beside {
            Some(beside) => commit_extension_beside(
                &self.dft,
                &self.extension_mmcs,
                &vector,
                beside,
                k,
                round_params.log_inv_rate,
            ),
            None => commit_extension(
                VariableOrder::Suffix,
                &self.dft,
                &self.extension_mmcs,
                PolyMaybePacked::Scalar(Poly::new(vector.as_slice())),
                k,
                round_params.log_inv_rate,
            ),
        };
        transcript.commitment(root.clone());

        // The claims' weight: the word's own, then each answer's and each query's, batched.
        let mut total = EF::zero_vec(1 << oracle.vars());
        total[oracle.offset()..oracle.pad()].copy_from_slice(&weights);
        let mut sum = claim;
        let mut ood = Vec::with_capacity(round_params.ood_samples);
        let mut ood_answers = Vec::with_capacity(round_params.ood_samples);
        for _ in 0..round_params.ood_samples {
            let point = Point::expand_from_univariate(transcript.ood_point(), message_vars);
            let sigma = transcript.ood_pad();
            let eq = Tensor::Eq(point.as_slice().to_vec()).table(oracle.message);
            let answer = dot(&eq, &word) + sigma * pad;
            transcript.ood_answer(answer);
            ood_answers.push(answer);
            ood.push((eq, sigma, answer));
        }

        let pow_witness = transcript.query_pow(round_index);
        let indices = transcript.query_indices(round_index);
        let gamma = round_state.folding_randomness.reversed();
        let openings = self.open_rows(&round_state.round_data, &indices, &gamma);
        let beta = transcript.round_batching();
        let mut power = beta;
        for (eq, sigma, answer) in ood {
            add_scaled(&mut total[oracle.offset()..oracle.pad()], &eq, power);
            total[oracle.pad()] += power * sigma;
            sum += power * answer;
            power *= beta;
        }
        for (&index, value) in indices.iter().zip(openings.1) {
            let powers =
                self.query_tensor(round_params.log_folded_domain_size, message_vars, index);
            add_scaled(
                &mut total[oracle.offset()..oracle.pad()],
                &powers.table(oracle.message),
                power,
            );
            sum += power * value;
            power *= beta;
        }

        let mut word = word;
        p3_util::wipe(&mut word);
        let mut queried = core::mem::replace(&mut round_state.sumcheck_prover, empty());
        queried.wipe();
        round_state.sumcheck_prover = SumcheckProver::new(
            ProductPolynomial::new_unpacked(
                VariableOrder::Suffix,
                Poly::new(vector),
                Poly::new(total),
            ),
            sum,
        );

        let mut sumcheck = SumcheckData::default();
        let (folding_randomness, _) = transcript.delegate_round_fold(|challenger| {
            round_state.sumcheck_prover.masked_rounds(
                &mut sumcheck,
                challenger,
                k,
                round_params.folding_pow_bits,
                Mask::new(s, oracle.mask()),
            )
        });
        round_state.folding_randomness = folding_randomness;
        let mut queried =
            core::mem::replace(&mut round_state.round_data, RoundData::Ext(prover_data));
        self.wipe(&mut queried);

        WhirRoundProof {
            commitment: Some(root),
            ood_answers,
            pow_witness,
            openings: openings.0,
            sumcheck,
        }
    }

    /// The last step of a hidden opening (Construction 7.2): with `mask`, the random word `g` committed beside the
    /// last oracle, send its weight, draw `xi`, send `g + xi f`, and open the queries on the last oracle, whose
    /// leaves carry `g`'s codeword.
    pub(super) fn hidden_final(
        &self,
        oracle: &Oracle,
        transcript: &mut WhirProverTranscript<'_, Challenger, F, EF>,
        round_state: &mut WhirRoundState<EF, F, MT>,
        mut mask: Vec<EF>,
    ) -> HiddenFinal<F, EF, MT> {
        let round_index = self.n_rounds();
        let len = oracle.folded();
        let (mut word, weights, _) = folded_word(&mut round_state.sumcheck_prover, len);
        let sum = dot(&weights, &mask[..len]);
        transcript.final_mask_sum(sum);
        let xi = transcript.final_mix();
        let sent: Vec<EF> = (mask.iter().zip(&word))
            .map(|(&g, &f)| g + xi * f)
            .collect();
        transcript.final_poly(&sent);
        p3_util::wipe(&mut word);
        p3_util::wipe(&mut mask);

        let pow_witness = transcript.query_pow(round_index);
        let indices = transcript.query_indices(round_index);
        let openings = match &round_state.round_data {
            RoundData::Base(data) => {
                QueryOpenings::Base(SharedProofOpening::open(&self.mmcs, &indices, data))
            }
            RoundData::Ext(data) => QueryOpenings::Extension(SharedProofOpening::open(
                &self.extension_mmcs,
                &indices,
                data,
            )),
        };
        (pow_witness, openings, FinalMask { sum, word: sent })
    }

    /// The weight a query at `index` puts on the folded word: the code's basis at that point of the domain.
    fn query_tensor(&self, log_folded_domain_size: usize, vars: usize, index: usize) -> Tensor<EF> {
        query_tensor::<F, EF>(
            self.dft.query_point(log_folded_domain_size, vars, index),
            vars,
        )
    }

    /// Open the queried rows of a codeword and fold each at `gamma`, binding the low variables first.
    fn open_rows(
        &self,
        data: &super::WhirRoundData<EF, F, MT>,
        indices: &[usize],
        gamma: &Point<EF>,
    ) -> (QueryOpenings<F, EF, MT::MultiProof>, Vec<EF>) {
        match data {
            RoundData::Base(data) => {
                let opening = SharedProofOpening::open(&self.mmcs, indices, data);
                let folds = (opening.rows.iter())
                    .map(|row| Poly::new(row.as_slice()).eval_base(gamma))
                    .collect();
                (QueryOpenings::Base(opening), folds)
            }
            RoundData::Ext(data) => {
                let opening = SharedProofOpening::open(&self.extension_mmcs, indices, data);
                let folds = (opening.rows.iter())
                    .map(|row| Poly::new(row.as_slice()).eval_ext::<F>(gamma))
                    .collect();
                (QueryOpenings::Extension(opening), folds)
            }
        }
    }
}

/// The folded word's first `len` entries, its weights there, and the claim on them; past `len` the word is zero.
fn folded_word<F: Field, EF: ExtensionField<F>>(
    prover: &mut SumcheckProver<F, EF>,
    len: usize,
) -> (Vec<EF>, Vec<EF>, EF) {
    let claim = prover.claimed_sum();
    let mut evals = prover.evals().into_evals();
    let weights = prover.weights().into_evals();
    debug_assert!(
        evals[len..].iter().all(EF::is_zero),
        "the folded word ends at the oracle's entries"
    );
    let word = evals[..len].to_vec();
    p3_util::wipe(&mut evals);
    (word, weights[..len].to_vec(), claim)
}

/// A fold's mask rows: `s_e(b) = sum_i rho_(i, e) X_(i+1) ... X_k`, the `rho` drawn here.
fn mask_rows<EF: Field>(k: usize, random: &mut dyn FnMut() -> EF) -> [Vec<EF>; 2] {
    [0, 1].map(|_| {
        let rho: Vec<EF> = (0..=k).map(|_| random()).collect();
        (0..1usize << k)
            .map(|row| {
                (0..=k)
                    .filter(|&i| row >> i == (1 << (k - i)) - 1)
                    .map(|i| rho[i])
                    .sum()
            })
            .collect()
    })
}

fn dot<EF: Field>(a: &[EF], b: &[EF]) -> EF {
    a.iter().zip(b).map(|(&a, &b)| a * b).sum()
}

fn add_scaled<EF: Field>(into: &mut [EF], from: &[EF], scale: EF) {
    for (into, &from) in into.iter_mut().zip(from) {
        *into += scale * from;
    }
}

/// A prover with nothing in it, for the moment a round swaps one out.
fn empty<F: Field, EF: ExtensionField<F>>() -> SumcheckProver<F, EF> {
    SumcheckProver::new(
        ProductPolynomial::new_unpacked(
            VariableOrder::Suffix,
            Poly::new(vec![EF::ZERO]),
            Poly::new(vec![EF::ZERO]),
        ),
        EF::ZERO,
    )
}

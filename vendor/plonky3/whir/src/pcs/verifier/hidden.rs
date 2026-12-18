//! The verifier's side of a hidden opening's rounds after the first fold (eprint 2026/391, Constructions 9.9, 6.4
//! and 7.2): the claims' weights are carried as families (`crate::pcs::hidden`) and read whole at the last word.

use alloc::vec::Vec;

use p3_challenger::fs::TranscriptField;
use p3_challenger::{CanObserve, CanSampleUniformBits, FieldChallenger, GrindingChallenger};
use p3_commit::{ExtensionMmcs, Mmcs};
use p3_field::{ExtensionField, Field};
use p3_matrix::Dimensions;
use p3_multilinear_util::point::Point;
use p3_multilinear_util::poly::Poly;
use p3_sumcheck::strategy::Basis;

use super::WhirVerifier;
use super::errors::VerifierError;
use crate::alloc::string::ToString;
use crate::domain::WhirDomain;
use crate::pcs::hidden::{Tensor, Weights, query_tensor};
use crate::pcs::proof::{QueryOpenings, WhirProof};
use crate::transcript::WhirVerifierTranscript;

/// The first fold's claims on the word it leaves, carried through the later folds: `scale` times their weight at
/// the challenges taken so far and the bits of `position - offset`, for the `2^bits` positions from `offset`.
pub(super) struct First<EF> {
    /// Where the word's first entry lies now.
    pub(super) offset: usize,
    /// Its variables no fold has bound yet.
    pub(super) bits: usize,
    /// The factor the claims carry.
    pub(super) scale: EF,
    /// The challenges that bound its variables, in order.
    pub(super) point: Vec<EF>,
}

impl<EF: Field> First<EF> {
    fn fold(&mut self, gamma: &[EF]) {
        let taken = gamma.len().min(self.bits);
        self.point.extend_from_slice(&gamma[..taken]);
        // A fold past the word's variables meets the offset's own bits there.
        for (j, &g) in gamma.iter().enumerate().skip(taken) {
            self.scale *= if self.offset >> j & 1 == 1 {
                g
            } else {
                EF::ONE - g
            };
        }
        self.offset >>= gamma.len();
        self.bits -= taken;
    }
}

impl<EF, F, Dft, MT, Challenger> WhirVerifier<'_, EF, F, Dft, MT, Challenger>
where
    F: Field + TranscriptField,
    EF: ExtensionField<F>,
    Dft: WhirDomain<F, EF>,
    MT: Mmcs<F>,
    Challenger: FieldChallenger<F>
        + GrindingChallenger<Witness = F>
        + CanSampleUniformBits<F>
        + CanObserve<MT::Commitment>,
{
    /// Replay a hidden opening after its first fold, given the claim on the word it left, the first fold's
    /// challenges, and the first fold's weight at a point of that word's variables.
    ///
    /// # Returns
    ///
    /// Every fold's challenges in order.
    #[allow(clippy::too_many_lines)]
    pub(super) fn replay_hidden(
        &self,
        proof: &WhirProof<F, EF, MT>,
        transcript: &mut WhirVerifierTranscript<'_, Challenger, F, EF>,
        commitment: &MT::Commitment,
        mut claimed: EF,
        mut gamma: Point<EF>,
        first_on: &dyn Fn(&[EF], usize) -> Vec<EF>,
    ) -> Result<Point<EF>, VerifierError> {
        let oracles = self.oracles();
        let last = oracles.last().ok_or(VerifierError::FinalMaskMismatch)?;
        let mut all: Vec<EF> = gamma.as_slice().to_vec();
        let mut first = First {
            offset: 0,
            bits: self.num_variables - self.round_folding_factor(0),
            scale: EF::ONE,
            point: Vec::new(),
        };
        let mut weights = Weights::default();
        let mut prev = commitment.clone();

        for (round_index, oracle) in oracles.iter().enumerate() {
            let params = &self.round_parameters[round_index];
            let round = &proof.rounds[round_index];
            let message_vars = self.message_vars(round_index);
            let root = (round.commitment.clone())
                .ok_or(VerifierError::MissingRoundCommitment { round: round_index })?;
            if round.ood_answers.len() != params.ood_samples {
                return Err(VerifierError::RoundOodAnswerCountMismatch {
                    round: round_index,
                    expected: params.ood_samples,
                    actual: round.ood_answers.len(),
                });
            }
            transcript.commitment(root.clone());
            let mut ood = Vec::with_capacity(params.ood_samples);
            for &answer in &round.ood_answers {
                let point = Point::expand_from_univariate(transcript.ood_point(), message_vars);
                let sigma = transcript.ood_pad();
                transcript.ood_answer(answer);
                ood.push((point.as_slice().to_vec(), sigma, answer));
            }

            transcript.query_pow(round_index, round.pow_witness)?;
            let indices = transcript.query_indices(round_index);
            let dimensions = [Dimensions {
                height: params.domain_size >> params.folding_factor,
                width: 1 << params.folding_factor,
            }];
            let folds = self.verify_and_fold_leaves(
                proof,
                &prev,
                &indices,
                &dimensions,
                round_index,
                &gamma.reversed(),
            )?;
            let beta = transcript.round_batching();

            // The word moves into the oracle; the answers and the queries weigh it, batched.
            weights.shift(oracle.offset());
            first.offset += oracle.offset();
            let mut power = beta;
            for (point, sigma, answer) in ood {
                weights.family(Tensor::Eq(point), oracle.offset(), oracle.message, power);
                weights.entry(oracle.pad(), power * sigma);
                claimed += power * answer;
                power *= beta;
            }
            for (&index, value) in indices.iter().zip(folds) {
                let tensor = self.query_weight(params.log_folded_domain_size, message_vars, index);
                weights.family(tensor, oracle.offset(), oracle.message, power);
                claimed += power * value;
                power *= beta;
            }

            // The oracle's own fold, under its mask.
            let mask_sum = round.sumcheck.mask_sum.ok_or(VerifierError::MaskMismatch)?;
            let (folding, epsilon) = transcript.delegate_round_fold(|challenger| {
                let epsilon =
                    p3_sumcheck::mask::verifier_mask::<Challenger, F, EF>(challenger, mask_sum);
                claimed = mask_sum + epsilon * claimed;
                let folding = round.sumcheck.verify_rounds(
                    challenger,
                    &mut claimed,
                    oracle.fold,
                    params.folding_pow_bits,
                    Basis::Evaluation,
                )?;
                Ok::<_, VerifierError>((folding, epsilon))
            })?;
            weights.scale(epsilon);
            first.scale *= epsilon;
            weights.fold(folding.as_slice());
            first.fold(folding.as_slice());
            weights.entry(oracle.mask(), EF::ONE);
            weights.entry(oracle.mask() + 1, folding.iter().copied().sum());
            all.extend_from_slice(folding.as_slice());
            gamma = folding;
            prev = root;
        }

        // The last word, sent added to a committed random word (Construction 7.2).
        let final_mask = proof
            .final_mask
            .as_ref()
            .ok_or(VerifierError::FinalMaskMismatch)?;
        transcript.final_mask_sum(final_mask.sum);
        let xi = transcript.final_mix();
        let sent = &final_mask.word;
        transcript.final_poly(sent)?;
        let len = last.folded();

        let final_params = self.final_round_config();
        transcript.query_pow(self.n_rounds(), proof.final_pow_witness)?;
        let indices = transcript.query_indices(self.n_rounds());
        // Each leaf of the last oracle is its row and, last, the mask's cell: any other width is refused before a
        // leaf is read.
        let width = 1 << final_params.folding_factor;
        let QueryOpenings::Extension(opening) = &proof.final_openings else {
            return Err(VerifierError::FinalMaskMismatch);
        };
        if opening.rows.len() != indices.len()
            || opening.rows.iter().any(|row| row.len() != width + 1)
        {
            return Err(VerifierError::FinalMaskMismatch);
        }
        let dimensions = [Dimensions {
            height: final_params.domain_size >> final_params.folding_factor,
            width: width + 1,
        }];
        opening
            .verify(&ExtensionMmcs::new(self.mmcs), &prev, &dimensions, &indices)
            .map_err(|_| VerifierError::MerkleProofInvalid {
                position: 0,
                reason: "the last oracle's openings do not verify".to_string(),
            })?;
        let gamma = gamma.reversed();
        for (challenge_id, (&index, row)) in indices.iter().zip(&opening.rows).enumerate() {
            let (fold, mask) = (Poly::new(&row[..width]).eval_ext::<F>(&gamma), row[width]);
            let tensor = self.query_weight(
                final_params.log_folded_domain_size,
                final_params.num_variables,
                index,
            );
            let value: EF = (sent.iter().zip(tensor.table(sent.len())))
                .map(|(&f, w)| f * w)
                .sum();
            if value != mask + xi * fold {
                return Err(VerifierError::StirChallengeFailed {
                    challenge_id,
                    details: "the last word does not match its oracles".to_string(),
                });
            }
        }

        // Every claim, carried to the last word, against the word sent.
        let outside = || VerifierError::WeightOutsideWord { len };
        let mut table = weights.table(len).ok_or_else(outside)?;
        for (y, value) in first_on(&first.point, first.bits).into_iter().enumerate() {
            *table.get_mut(first.offset + y).ok_or_else(outside)? += first.scale * value;
        }
        let total: EF = table.iter().zip(sent.iter()).map(|(&w, &f)| w * f).sum();
        if total != final_mask.sum + xi * claimed {
            return Err(VerifierError::SumcheckFailed {
                round: self.n_rounds(),
                expected: (final_mask.sum + xi * claimed).to_string(),
                actual: total.to_string(),
            });
        }
        Ok(Point::new(all))
    }

    /// The weight of a query at `index` on a folded word of `vars` variables.
    fn query_weight(&self, log_folded_domain_size: usize, vars: usize, index: usize) -> Tensor<EF> {
        query_tensor::<F, EF>(
            self.domain.query_point(log_folded_domain_size, vars, index),
            vars,
        )
    }
}

//! The mask of a fold's sumcheck (eprint 2026/391, Construction 6.4): the prover sends the mask's sum, the
//! verifier draws `epsilon`, and the rounds are those of `U + epsilon h` for the claim `S + epsilon mu`.
//!
//! The mask is `U(X) = s_0(X) + s_1(X) (X_1 + ... + X_k)` over the fold's `k` variables, `X_1` the one bound first,
//! with `s_e = sum_i rho_(i, e) X_(i+1) ... X_k`. Row `b` of the oracle carries `s_0(b)` and `s_1(b)` among its own
//! coefficients, at `at .. at + 2 D`: `D` the extension's degree when the rows are over the base field, one when
//! they are over the extension. The fold that the rounds end at leaves `s_0(gamma)` and `s_1(gamma)` at the same
//! coefficients of the folded word, so `U(gamma)` is a linear form on it (`folded_weights`), and the claim on the
//! folded word is `U(gamma) + epsilon h(gamma)`.

use alloc::vec::Vec;

use p3_challenger::fs::{
    DomainSeparator, FieldToFieldCodec, FieldUnit, Hierarchy, Interaction, InteractionPattern,
    Kind, Length, ProverState, TranscriptField, VerifierState,
};
use p3_challenger::{CanObserve, CanSample};
use p3_field::{ExtensionField, Field};

const VERSION: u8 = 1;
const NAME: &[u8] = b"p3-sumcheck-mask";
const MASK_SUM: &str = "mask_sum";
const MASK_CHALLENGE: &str = "mask_challenge";

/// The mask of one fold on the prover's side: `s_0` and `s_1` on the rows not yet bound, and the sum of the
/// challenges already drawn.
#[derive(Clone, Debug)]
pub struct Mask<EF> {
    /// `s_0` and `s_1`, the lowest variable of the row index first to be bound.
    s: [Vec<EF>; 2],
    /// `X_1 + ... + X_j` at the challenges drawn so far.
    drawn: EF,
    /// The row coefficient `s_0` begins at.
    pub at: usize,
    /// Coefficients an element of the mask takes in a row.
    pub width: usize,
}

impl<EF: Field> Mask<EF> {
    /// The mask of rows whose coefficients `at .. at + 2 D` are `words(row, coefficient)`.
    pub fn read<F: Field>(rows: usize, at: usize, words: impl Fn(usize, usize) -> F) -> Self
    where
        EF: ExtensionField<F>,
    {
        let value = |row: usize, e: usize| -> EF {
            (0..EF::DIMENSION)
                .map(|l| basis::<F, EF>(l) * words(row, at + EF::DIMENSION * e + l))
                .sum()
        };
        Self {
            s: [0, 1].map(|e| (0..rows).map(|row| value(row, e)).collect()),
            drawn: EF::ZERO,
            at,
            width: EF::DIMENSION,
        }
    }

    /// The mask of rows over the extension, row `b` holding `s_0(b)` at `at` and `s_1(b)` after it.
    #[must_use]
    pub const fn new(s: [Vec<EF>; 2], at: usize) -> Self {
        Self {
            s,
            drawn: EF::ZERO,
            at,
            width: 1,
        }
    }

    /// `U` at the challenges, once every round is played.
    #[must_use]
    pub fn value(&self) -> EF {
        let [s0, s1] = &self.s;
        s0[0] + s1[0] * self.drawn
    }

    /// `sum_b U(b)` over the rows.
    #[must_use]
    pub fn sum(&self) -> EF {
        let [s0, s1] = &self.s;
        (0..s0.len()).map(|b| s0[b] + s1[b] * parity::<EF>(b)).sum()
    }

    /// The round's two values, `h(0)` and the leading coefficient, before its variable is bound.
    #[must_use]
    pub fn round(&self) -> (EF, EF) {
        let [s0, s1] = &self.s;
        (0..s0.len() / 2).fold((EF::ZERO, EF::ZERO), |(c0, c_inf), rest| {
            let (low, high) = (2 * rest, 2 * rest + 1);
            (
                c0 + s0[low] + s1[low] * (self.drawn + parity::<EF>(rest)),
                c_inf + s1[high] - s1[low],
            )
        })
    }

    /// Bind the round's variable to `r`.
    pub fn fold(&mut self, r: EF) {
        for table in &mut self.s {
            *table = table.chunks(2).map(|p| p[0] + r * (p[1] - p[0])).collect();
        }
        self.drawn += r;
    }

    /// The linear form on the folded word that gives `U(gamma)`, as (coefficient, weight) pairs, for a mask at
    /// `at` whose elements take `width` coefficients.
    #[must_use]
    pub fn folded_weights<F: Field>(at: usize, width: usize, gamma: &[EF]) -> Vec<(usize, EF)>
    where
        EF: ExtensionField<F>,
    {
        let sum: EF = gamma.iter().copied().sum();
        (0..2 * width)
            .map(|i| {
                let power = if i < width { EF::ONE } else { sum };
                let unit = if width == 1 {
                    EF::ONE
                } else {
                    basis::<F, EF>(i % width)
                };
                (at + i, unit * power)
            })
            .collect()
    }

    /// The verifier's `U(gamma)` weight at `rest` for rows over the base field, the challenges that bind the folded word's variables, its lowest
    /// first: `sum_i weight_i eq(rest, coefficient_i)`.
    #[must_use]
    pub fn weight_at<F: Field>(at: usize, gamma: &[EF], rest: &[EF]) -> EF
    where
        EF: ExtensionField<F>,
    {
        Self::folded_weights::<F>(at, EF::DIMENSION, gamma)
            .into_iter()
            .map(|(coefficient, weight)| {
                let eq: EF = (rest.iter().enumerate())
                    .map(|(bit, &r)| {
                        if coefficient >> bit & 1 == 1 {
                            r
                        } else {
                            EF::ONE - r
                        }
                    })
                    .product();
                // A coefficient past the folded word's variables is no entry of it.
                if coefficient >> rest.len() == 0 {
                    weight * eq
                } else {
                    EF::ZERO
                }
            })
            .sum()
    }
}

/// The `l`-th element of the extension's basis over the base field: a coefficient's weight in its word.
fn basis<F: Field, EF: ExtensionField<F>>(l: usize) -> EF {
    EF::ith_basis_element(l).expect("a coefficient below the degree")
}

/// `b_1 + ... + b_k` of a row index's bits, in the field.
fn parity<EF: Field>(row: usize) -> EF {
    EF::from_u32(row.count_ones())
}

/// The transcript of the mask: its sum, then the challenge.
fn separator<F: TranscriptField, EF: ExtensionField<F>>() -> DomainSeparator<FieldUnit<F>> {
    let steps = alloc::vec![
        Interaction::algebra::<F, EF>(Hierarchy::Atomic, Kind::Message, MASK_SUM, Length::Fixed(1)),
        Interaction::algebra::<F, EF>(
            Hierarchy::Atomic,
            Kind::Challenge,
            MASK_CHALLENGE,
            Length::Scalar
        ),
    ];
    let pattern = InteractionPattern::new(steps)
        .expect("a flat sequence of leaf steps is always well formed");
    DomainSeparator::new(VERSION, NAME, pattern)
}

/// Send the mask's sum and draw `epsilon`.
pub fn prover_mask<C, F, EF>(challenger: &mut C, sum: EF) -> EF
where
    F: TranscriptField,
    EF: ExtensionField<F>,
    C: CanObserve<F> + CanSample<F>,
{
    let mut state = ProverState::new(challenger, &separator::<F, EF>());
    state.observe_extensions::<F, EF, FieldToFieldCodec<F>>(MASK_SUM, &[sum]);
    let epsilon = state
        .challenge_extension::<F, EF, FieldToFieldCodec<F>>(MASK_CHALLENGE)
        .into_inner();
    assert!(
        state.finalize().is_empty(),
        "the mask's sum travels in the proof"
    );
    epsilon
}

/// Take the mask's sum and draw the prover's `epsilon`.
pub fn verifier_mask<C, F, EF>(challenger: &mut C, sum: EF) -> EF
where
    F: TranscriptField,
    EF: ExtensionField<F>,
    C: CanObserve<F> + CanSample<F>,
{
    let mut state = VerifierState::new(challenger, &separator::<F, EF>(), &[]);
    state
        .observe_extensions::<F, EF, FieldToFieldCodec<F>>(MASK_SUM, &[sum])
        .expect("the step carries one value");
    let epsilon = state
        .challenge_extension::<F, EF, FieldToFieldCodec<F>>(MASK_CHALLENGE)
        .into_inner();
    state.finalize().expect("every step was played");
    epsilon
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use p3_binary_field::{Poly64, Poly320};
    use p3_field::{BasedVectorSpace, PrimeCharacteristicRing};
    use rand::rngs::SmallRng;
    use rand::{RngExt, SeedableRng};

    use super::Mask;

    /// The rounds sum the mask, each round's values fold the running sum, and the last is the mask at the
    /// challenges: what the folded word's mask coefficients give under `folded_weights`.
    #[test]
    fn the_rounds_end_at_the_masks_value_the_folded_word_gives() {
        let mut rng = SmallRng::seed_from_u64(3);
        let (k, at, coefficients) = (5, 3, 16);
        let words: Vec<Vec<Poly64>> = (0..1 << k)
            .map(|_| {
                (0..coefficients)
                    .map(|_| Poly64::new(rng.random()))
                    .collect()
            })
            .collect();
        let mut mask = Mask::<Poly320>::read::<Poly64>(1 << k, at, |row, c| words[row][c]);
        let (mut running, mut gamma) = (mask.sum(), Vec::new());
        for _ in 0..k {
            let (c0, c_inf) = mask.round();
            let c1 = running - c0 - c0 - c_inf;
            let r: Poly320 = rng.random();
            running = c0 + c1 * r + c_inf * r * r;
            mask.fold(r);
            gamma.push(r);
        }
        let eq = |row: usize| -> Poly320 {
            (gamma.iter().enumerate())
                .map(|(bit, &r)| {
                    if row >> bit & 1 == 1 {
                        r
                    } else {
                        Poly320::ONE - r
                    }
                })
                .product()
        };
        let folded = |c: usize| -> Poly320 { (0..1 << k).map(|row| eq(row) * words[row][c]).sum() };
        let value = |e: usize| -> Poly320 {
            (0..5)
                .map(|l| {
                    <Poly320 as BasedVectorSpace<Poly64>>::ith_basis_element(l).unwrap()
                        * folded(at + 5 * e + l)
                })
                .sum()
        };
        let sum: Poly320 = gamma.iter().copied().sum();
        assert_eq!(running, value(0) + value(1) * sum);
        let read: Poly320 = Mask::<Poly320>::folded_weights::<Poly64>(at, 5, &gamma)
            .into_iter()
            .map(|(c, weight)| weight * folded(c))
            .sum();
        assert_eq!(read, running);
    }
}

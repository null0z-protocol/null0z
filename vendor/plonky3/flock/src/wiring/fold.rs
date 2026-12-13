//! Claims of a wiring's weight at a point, folded into one.
//!
//! Whoever checks a wired proof weighs the wiring at a point: a product or three for every link. For a node
//! that is nothing; inside a merge, which checks a proof in a circuit, it would be the dearest thing done. So
//! a merge takes the weight as given and hands the claim on, and since the wiring is fixed by the circuit's
//! shape, claims of it fold: claims `W(l_k, w_k) = v_k` become one by the sumcheck of
//!
//! ```text
//!     sum_y W(y) sum_k c^k eq((l_k, w_k), y)        W(l, w) = sum_links eq(l, link) sum_(word of link) eq(w, word)
//! ```
//!
//! over the links' variables and then the words'. Whoever ends the chain weighs the wiring once.
//!
//! The links' constants are the same again: `T(l, b) = sum_links eq(l, link) sum_v b[v] c_link[v]`, `v` a bit of
//! a word and `b` a weight for each bit, is what a check takes for its target; claims of it fold over the
//! links' variables and then the six of a bit, and the one left weighs the bits by `eq` of a point.

use alloc::vec;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

use p3_challenger::{CanObserve, CanSample};
use p3_field::{BasedVectorSpace, PrimeCharacteristicRing};
use p3_maybe_rayon::prelude::*;
use p3_multilinear_util::poly::Poly;
use p3_sumcheck::lagrange::extrapolate_01inf;
use thiserror::Error;

use super::Wiring;
use crate::lincheck::{ProductSumcheck, eq_at};
use crate::{Batch, Challenge, Val};

/// The wiring's weight at a point: the links' coordinates, a block's words' coordinates, and the weight.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WiringClaim {
    /// The links' coordinates.
    pub links: Vec<Challenge>,
    /// The coordinates of a block's words: the slot's, then the word's in an instance.
    pub words: Vec<Challenge>,
    /// The weight claimed.
    pub value: Challenge,
}

/// The rounds of a fold, each `(q(0), q(inf))`, and the weight claimed where they end.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FoldProof {
    /// A round's message, the links' variables first.
    pub rounds: Vec<[Challenge; 2]>,
    /// The wiring's weight where the rounds end.
    pub value: Challenge,
}

/// The links' constants weighed: `sum_links eq(links, link) sum_v bits[v] c_link[v]`, `v` a bit of a word.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConstantsClaim {
    /// The links' coordinates.
    pub links: Vec<Challenge>,
    /// A weight for each bit of a word.
    pub bits: Vec<Challenge>,
    /// The sum claimed.
    pub value: Challenge,
}

/// Why a fold is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum FoldError {
    /// The claims are none, or not all of one wiring's width, or the rounds are not one a variable.
    #[error("claims or rounds of the wrong shape")]
    Shape,
    /// The rounds do not end on the claims' weights times the weight claimed.
    #[error("the rounds do not end on the weight claimed")]
    Sum,
}

/// `eq` of two points.
fn eq(to: &[Challenge], at: &[Challenge]) -> Challenge {
    to.iter()
        .zip(at)
        .map(|(&x, &y)| x * y + (Challenge::ONE + x) * (Challenge::ONE + y))
        .product()
}

/// A challenge drawn.
fn draw<C: CanSample<Val>>(challenger: &mut C) -> Challenge {
    Challenge::from_basis_coefficients_fn(|_| challenger.sample())
}

/// A fold's sumcheck as both sides run it: what the rounds must sum to, and the point drawn so far.
struct Rounds<'a, C> {
    /// The sum the next round's message must come to.
    running: Challenge,
    /// The challenges drawn.
    point: Vec<Challenge>,
    /// The transcript.
    challenger: &'a mut C,
}

impl<'a, C: CanObserve<Val> + CanSample<Val>> Rounds<'a, C> {
    /// Bind the claims' elements, each claim's value last, and draw the challenge that weighs the claims.
    fn new(
        claims: &[(Vec<&Challenge>, Challenge)],
        challenger: &'a mut C,
    ) -> (Self, Vec<Challenge>) {
        for (elements, value) in claims {
            let bound = elements.iter().copied().chain([value]);
            bound.for_each(|element| {
                challenger.observe_slice(element.as_basis_coefficients_slice())
            });
        }
        let weights: Vec<Challenge> = draw(challenger).powers().take(claims.len()).collect();
        let running = claims
            .iter()
            .zip(&weights)
            .map(|((_, value), &weight)| weight * *value)
            .sum();
        (
            Self {
                running,
                point: Vec::new(),
                challenger,
            },
            weights,
        )
    }

    /// A round's message `(q(0), q(inf))` bound and its challenge drawn.
    fn round(&mut self, [q0, q_inf]: [Challenge; 2]) -> Challenge {
        [q0, q_inf].iter().for_each(|element| {
            self.challenger
                .observe_slice(element.as_basis_coefficients_slice())
        });
        let r = draw(self.challenger);
        self.running = extrapolate_01inf(q0, self.running + q0, q_inf, r);
        self.point.push(r);
        r
    }

    /// A prover's round: the message from `(q(1), q(inf))`, kept in `rounds`.
    fn step(
        &mut self,
        (q1, q_inf): (Challenge, Challenge),
        rounds: &mut Vec<[Challenge; 2]>,
    ) -> Challenge {
        rounds.push([self.running + q1, q_inf]);
        self.round([self.running + q1, q_inf])
    }

    /// The rounds over tables that share their variables, all bound; the tables as bound.
    fn over(
        &mut self,
        mut tables: Vec<ProductSumcheck>,
        variables: usize,
        rounds: &mut Vec<[Challenge; 2]>,
    ) -> Vec<ProductSumcheck> {
        for _ in 0..variables {
            let sum = |sum: (Challenge, Challenge), of: (Challenge, Challenge)| {
                (sum.0 + of.0, sum.1 + of.1)
            };
            let message = tables
                .iter()
                .map(ProductSumcheck::round)
                .fold((Challenge::ZERO, Challenge::ZERO), sum);
            let r = self.step(message, rounds);
            tables.iter_mut().for_each(|table| table.bind(r));
        }
        tables
    }

    /// The rounds over one table to its end: the value its second factor is bound to.
    fn last(
        &mut self,
        mut table: ProductSumcheck,
        variables: usize,
        rounds: &mut Vec<[Challenge; 2]>,
    ) -> Challenge {
        for at in 0..variables {
            let r = self.step(table.round(), rounds);
            if at + 1 < variables {
                table.bind(r);
            } else {
                table.bind_last(r);
            }
        }
        table.into_z()[0]
    }

    /// A verifier's rounds, all of them.
    fn replay(&mut self, rounds: &[[Challenge; 2]]) {
        for &message in rounds {
            let _ = self.round(message);
        }
    }
}

/// A wiring claim as the transcript binds it.
fn bound(claim: &WiringClaim) -> (Vec<&Challenge>, Challenge) {
    (
        claim.links.iter().chain(&claim.words).collect(),
        claim.value,
    )
}

/// A constants claim as the transcript binds it.
fn bound_bits(claim: &ConstantsClaim) -> (Vec<&Challenge>, Challenge) {
    (claim.links.iter().chain(&claim.bits).collect(), claim.value)
}

impl Wiring {
    /// The wiring's weight at a claim's point.
    #[must_use]
    pub fn weight(&self, claim: &WiringClaim) -> Challenge {
        let links = Poly::new_from_point(&claim.links, Challenge::ONE);
        self.evaluate(links.as_slice(), &claim.words)
    }

    /// Whether the wiring weighs what a claim says.
    #[must_use]
    pub fn holds(&self, claim: &WiringClaim) -> bool {
        self.weight(claim) == claim.value
    }

    /// Each link's constant by the bits' weights; `eq` weighs the links.
    fn constant_weights(&self, eq: &[Challenge], bits: &[Challenge]) -> Vec<Challenge> {
        let at = |(&constant, &e): (&u64, &Challenge)| -> Challenge {
            let set = (0..bits.len()).filter(|v| constant >> v & 1 == 1);
            e * set.map(|v| bits[v]).sum::<Challenge>()
        };
        self.constants
            .par_iter()
            .zip(eq.par_iter())
            .map(at)
            .collect()
    }

    /// The links' constants as a claim's coordinates and bit weights weigh them.
    #[must_use]
    pub fn constants(&self, claim: &ConstantsClaim) -> Challenge {
        let links = Poly::new_from_point(&claim.links, Challenge::ONE);
        self.constant_weights(links.as_slice(), &claim.bits)
            .into_par_iter()
            .sum()
    }

    /// What the last links come to in a claim's sum were their constants these, the other links not read:
    /// the sum is linear in the constants, so [`Wiring::constants`] of a wiring [`Wiring::pinned`] is the
    /// unpinned wiring's and this.
    #[must_use]
    pub fn pinned_constants(&self, claim: &ConstantsClaim, constants: &[u64]) -> Challenge {
        let first = self.len() - constants.len();
        let at = |(pin, &constant): (usize, &u64)| -> Challenge {
            let set = (0..claim.bits.len()).filter(|v| constant >> v & 1 == 1);
            eq_at(&claim.links, first + pin) * set.map(|v| claim.bits[v]).sum::<Challenge>()
        };
        constants.par_iter().enumerate().map(at).sum()
    }

    /// Fold true claims of this wiring into one.
    ///
    /// # Panics
    ///
    /// There is no claim, or a claim is not of the wiring's width in the batch.
    pub fn fold<C>(
        &self,
        batch: &Batch<'_>,
        claims: &[WiringClaim],
        challenger: &mut C,
    ) -> (FoldProof, WiringClaim)
    where
        C: CanObserve<Val> + CanSample<Val>,
    {
        let (mut sumcheck, weights) =
            Rounds::new(&claims.iter().map(bound).collect::<Vec<_>>(), challenger);
        // Over the links: each claim's `eq` at the links against what it weighs each link's words.
        let tables = (claims.iter().zip(&weights)).map(|(claim, &weight)| {
            let eq = Poly::new_from_point(&claim.links, weight)
                .as_slice()
                .to_vec();
            let mut weighed = self.link_weights(&claim.words);
            weighed.resize(eq.len(), Challenge::ZERO);
            ProductSumcheck::new(eq, weighed)
        });
        let mut rounds = Vec::new();
        let over = sumcheck.over(tables.collect(), claims[0].links.len(), &mut rounds);
        let links = sumcheck.point.clone();
        // Over the words. A claim's `eq` at the words is its `eq` at the slots by its `eq` at an instance's
        // words, so the slots' rounds run on a table a slot long for each claim: the claim's `eq` at the slots,
        // by its `eq` at the links' point, against the slot's words' weights from the links at that point,
        // summed by the claim's `eq` at the words.
        let (slots, each) = (self.log_block, self.instance_words(batch));
        let weights = self.word_weights(batch, &links, Challenge::ONE);
        let inner: Vec<Poly<Challenge>> = claims
            .iter()
            .map(|claim| Poly::new_from_point(&claim.words[slots..], Challenge::ONE))
            .collect();
        let tables = claims
            .iter()
            .zip(&over)
            .zip(&inner)
            .map(|((claim, table), eq)| {
                let summed = |slot: &[Challenge]| -> Challenge {
                    slot.iter()
                        .zip(eq.as_slice())
                        .map(|(&of, &by)| of * by)
                        .sum()
                };
                let outer = Poly::new_from_point(&claim.words[..slots], table.weights()[0]);
                ProductSumcheck::new(
                    outer.as_slice().to_vec(),
                    weights.par_chunks(each).map(summed).collect(),
                )
            });
        let over = sumcheck.over(tables.collect(), slots, &mut rounds);
        // Then an instance's words: the claims' `eq` there, by what is left of each, against the words' weights
        // at the slots' point.
        let mut by = Challenge::zero_vec(each);
        for (table, eq) in over.iter().zip(&inner) {
            by.iter_mut()
                .zip(eq.as_slice())
                .for_each(|(sum, &of)| *sum += table.weights()[0] * of);
        }
        let at = Poly::new_from_point(&sumcheck.point[links.len()..], Challenge::ONE);
        let scaled =
            |sum: Vec<Challenge>, (slot, &by): (&[Challenge], &Challenge)| -> Vec<Challenge> {
                sum.iter()
                    .zip(slot)
                    .map(|(&sum, &of)| sum + by * of)
                    .collect()
            };
        let added =
            |a: Vec<Challenge>, b: Vec<Challenge>| a.iter().zip(&b).map(|(&a, &b)| a + b).collect();
        let zero = || Challenge::zero_vec(each);
        let bound = weights
            .par_chunks(each)
            .zip(at.as_slice().par_iter())
            .fold(zero, scaled)
            .reduce(zero, added);
        let value = sumcheck.last(
            ProductSumcheck::new(by, bound),
            claims[0].words.len() - slots,
            &mut rounds,
        );
        let words = sumcheck.point.split_off(links.len());
        (
            FoldProof { rounds, value },
            WiringClaim {
                links,
                words,
                value,
            },
        )
    }

    /// The one claim a fold leaves of the claims given: true if they are, and if any is false, false but
    /// with negligible chance.
    ///
    /// # Errors
    ///
    /// The shapes disagree, or the rounds do not end on the weight claimed.
    pub fn folded<C>(
        claims: &[WiringClaim],
        proof: &FoldProof,
        challenger: &mut C,
    ) -> Result<WiringClaim, FoldError>
    where
        C: CanObserve<Val> + CanSample<Val>,
    {
        let first = claims.first().ok_or(FoldError::Shape)?;
        let (links, words) = (first.links.len(), first.words.len());
        let alike = claims
            .iter()
            .all(|claim| claim.links.len() == links && claim.words.len() == words);
        if !alike || proof.rounds.len() != links + words {
            return Err(FoldError::Shape);
        }
        let (mut sumcheck, weights) =
            Rounds::new(&claims.iter().map(bound).collect::<Vec<_>>(), challenger);
        sumcheck.replay(&proof.rounds);
        let point = &sumcheck.point;
        let at = |claim: &WiringClaim| {
            eq(&claim.links, &point[..links]) * eq(&claim.words, &point[links..])
        };
        let weight: Challenge = claims
            .iter()
            .zip(&weights)
            .map(|(claim, &weight)| weight * at(claim))
            .sum();
        if sumcheck.running != weight * proof.value {
            return Err(FoldError::Sum);
        }
        let words = sumcheck.point.split_off(links);
        Ok(WiringClaim {
            links: sumcheck.point,
            words,
            value: proof.value,
        })
    }

    /// Fold true claims of this wiring's constants into one, whose bits are weighed by `eq` of a point.
    ///
    /// # Panics
    ///
    /// There is no claim, or a claim's bits are not a power of two.
    pub fn fold_constants<C>(
        &self,
        claims: &[ConstantsClaim],
        challenger: &mut C,
    ) -> (FoldProof, ConstantsClaim)
    where
        C: CanObserve<Val> + CanSample<Val>,
    {
        let (mut sumcheck, weights) = Rounds::new(
            &claims.iter().map(bound_bits).collect::<Vec<_>>(),
            challenger,
        );
        // Over the links: each claim's `eq` at the links against each link's constant as the claim weighs its bits.
        let tables = (claims.iter().zip(&weights)).map(|(claim, &weight)| {
            let eq = Poly::new_from_point(&claim.links, weight)
                .as_slice()
                .to_vec();
            let mut constants =
                self.constant_weights(&vec![Challenge::ONE; self.len()], &claim.bits);
            constants.resize(eq.len(), Challenge::ZERO);
            ProductSumcheck::new(eq, constants)
        });
        let mut rounds = Vec::new();
        let over = sumcheck.over(tables.collect(), claims[0].links.len(), &mut rounds);
        let links = sumcheck.point.clone();
        // Over a word's bits: the claims' weights for a bit, by their `eq` at the links' point, against the
        // links' constants at that bit.
        let width = claims[0].bits.len();
        let by = (0..width).map(|v| {
            claims
                .iter()
                .zip(&over)
                .map(|(claim, table)| table.weights()[0] * claim.bits[v])
                .sum()
        });
        let at = Poly::new_from_point(&links, Challenge::ONE);
        // One walk of the links that have a constant: a link's weight into each bit its constant has set.
        let fixed = self
            .constants
            .iter()
            .zip(at.as_slice())
            .filter(|(constant, _)| **constant != 0);
        let constants = fixed.fold(
            Challenge::zero_vec(width),
            |mut sums, (&constant, &weight)| {
                let set = (0..width).filter(|v| constant >> v & 1 == 1);
                set.for_each(|v| sums[v] += weight);
                sums
            },
        );
        let table = ProductSumcheck::new(by.collect(), constants);
        let value = sumcheck.last(table, width.ilog2() as usize, &mut rounds);
        let bits = Poly::new_from_point(&sumcheck.point[links.len()..], Challenge::ONE)
            .as_slice()
            .to_vec();
        (
            FoldProof { rounds, value },
            ConstantsClaim { links, bits, value },
        )
    }

    /// The one claim a fold leaves of the constants' claims given, as [`Wiring::folded`] for the weights.
    ///
    /// # Errors
    ///
    /// The shapes disagree, or the rounds do not end on the sum claimed.
    pub fn folded_constants<C>(
        claims: &[ConstantsClaim],
        proof: &FoldProof,
        challenger: &mut C,
    ) -> Result<ConstantsClaim, FoldError>
    where
        C: CanObserve<Val> + CanSample<Val>,
    {
        let first = claims.first().ok_or(FoldError::Shape)?;
        let (links, width) = (first.links.len(), first.bits.len());
        let alike = claims
            .iter()
            .all(|claim| claim.links.len() == links && claim.bits.len() == width);
        if !alike
            || !width.is_power_of_two()
            || proof.rounds.len() != links + width.ilog2() as usize
        {
            return Err(FoldError::Shape);
        }
        let (mut sumcheck, weights) = Rounds::new(
            &claims.iter().map(bound_bits).collect::<Vec<_>>(),
            challenger,
        );
        sumcheck.replay(&proof.rounds);
        let bits = Poly::new_from_point(&sumcheck.point[links..], Challenge::ONE)
            .as_slice()
            .to_vec();
        let at = |claim: &ConstantsClaim| -> Challenge {
            let weighed: Challenge = claim.bits.iter().zip(&bits).map(|(&of, &by)| of * by).sum();
            eq(&claim.links, &sumcheck.point[..links]) * weighed
        };
        let weight: Challenge = claims
            .iter()
            .zip(&weights)
            .map(|(claim, &weight)| weight * at(claim))
            .sum();
        if sumcheck.running != weight * proof.value {
            return Err(FoldError::Sum);
        }
        sumcheck.point.truncate(links);
        Ok(ConstantsClaim {
            links: sumcheck.point,
            bits,
            value: proof.value,
        })
    }
}

#[cfg(test)]
mod tests {
    use rand::rngs::SmallRng;
    use rand::{RngExt, SeedableRng};

    use super::*;
    use crate::gadgets::mul64::Mul64;
    use crate::skip::K_SKIP;
    use crate::wiring::Link;
    use crate::{FlockChallenger, Gadget};

    #[test]
    fn claims_of_a_wiring_fold_into_one_that_holds() {
        // Invariant: true claims fold to a true claim, the verifier's the prover's; a false claim among them
        // folds to a false one or is refused.
        let circuit = Mul64::circuit();
        let (log_instances, log_block) = (4, 2);
        let batch = Batch::new(&circuit, log_instances).unwrap();
        let words = 1usize << (circuit.k_log() - K_SKIP);
        let mut rng = SmallRng::seed_from_u64(0xF01D);
        let links: Vec<Link> = (0..11)
            .map(|i| Link {
                words: (0..1 + i % 3)
                    .map(|j| ((i + j) % (1 << log_block), (5 * i + j) % words))
                    .collect(),
                constant: rng.random(),
            })
            .collect();
        let wiring = Wiring::new(log_block, links);
        let sponge = || FlockChallenger::from_hasher(Vec::new(), p3_keccak::Shake256Hash);
        let random = |rng: &mut SmallRng, n: usize| -> Vec<Challenge> {
            (0..n).map(|_| rng.random()).collect()
        };
        let mut claims: Vec<WiringClaim> = (0..3)
            .map(|_| {
                let (links, words) = (
                    random(&mut rng, 4),
                    random(&mut rng, log_block + circuit.k_log() - K_SKIP),
                );
                let value = wiring.evaluate(
                    Poly::new_from_point(&links, Challenge::ONE).as_slice(),
                    &words,
                );
                WiringClaim {
                    links,
                    words,
                    value,
                }
            })
            .collect();
        for count in 1..=3 {
            let (proof, one) = wiring.fold(&batch, &claims[..count], &mut sponge());
            assert_eq!(
                Wiring::folded(&claims[..count], &proof, &mut sponge()),
                Ok(one.clone())
            );
            assert!(wiring.holds(&one));
        }
        claims[1].value += Challenge::ONE;
        let (proof, _) = wiring.fold(&batch, &claims, &mut sponge());
        assert!(
            !Wiring::folded(&claims, &proof, &mut sponge()).is_ok_and(|one| wiring.holds(&one))
        );

        // The constants alike: the first claims weigh a word's bits as they please, the folded one by a point.
        let mut claims: Vec<ConstantsClaim> = (0..3)
            .map(|_| {
                let mut claim = ConstantsClaim {
                    links: random(&mut rng, 4),
                    bits: random(&mut rng, 64),
                    value: Challenge::ZERO,
                };
                claim.value = wiring.constants(&claim);
                claim
            })
            .collect();
        for count in 1..=3 {
            let (proof, one) = wiring.fold_constants(&claims[..count], &mut sponge());
            assert_eq!(
                Wiring::folded_constants(&claims[..count], &proof, &mut sponge()),
                Ok(one.clone())
            );
            assert_eq!(wiring.constants(&one), one.value);
        }
        claims[2].value += Challenge::ONE;
        let (proof, _) = wiring.fold_constants(&claims, &mut sponge());
        let kept = Wiring::folded_constants(&claims, &proof, &mut sponge());
        assert!(!kept.is_ok_and(|one| wiring.constants(&one) == one.value));
    }
}

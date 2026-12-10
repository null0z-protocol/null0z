//! The linear check's rounds over a block's slots, without tables the size of the block.
//!
//! Over a block of `2^b` instances the weights are `eq(slot) x instance + links`: one instance's weights at each
//! slot, and each linked word's weight spread over its bits by the skip weights. While the slots are bound the
//! first part is a product of `2^b` values, each instance's bits against the instance's weights, and the second
//! a product of one value a word. Once they are bound, what is left is one instance's tables.

use alloc::vec::Vec;

use p3_field::{Field, PrimeCharacteristicRing};
use p3_maybe_rayon::prelude::*;
use p3_multilinear_util::poly::Poly;

use super::sumcheck::ProductSumcheck;
use crate::Challenge;
use crate::skip::SKIP_SIZE;

/// Add each linked word's weight to its bits, spread by the skip weights.
pub(super) fn add_links(comb: &mut [Challenge], words: &[Challenge], skip: &[Challenge]) {
    comb.par_chunks_exact_mut(SKIP_SIZE)
        .zip(words.par_iter())
        .filter(|(_, weight)| !weight.is_zero())
        .for_each(|(word, &weight)| {
            for (c, &l) in word.iter_mut().zip(skip) {
                *c += weight * l;
            }
        });
}

/// The sumcheck of a block while its slots are bound.
pub(super) struct Linked {
    /// `eq` over the slots, against each instance's bits summed at the instance's weights.
    circuit: ProductSumcheck,
    /// Each word's link weight against its bits summed at the skip weights, and the skip weights.
    links: Option<(ProductSumcheck, Vec<Challenge>)>,
    /// One instance's weights.
    weights: Vec<Challenge>,
}

impl Linked {
    /// The sumcheck of the witness bits `z`, folded over the blocks, against a block's weights: one instance's,
    /// and the links' as a weight for each word of a block with the skip weights of a word's bits.
    pub(super) fn new(
        z: &[u64],
        weights: Vec<Challenge>,
        [blocks, slot]: [&[Challenge]; 2],
        links: Option<(Vec<Challenge>, Vec<Challenge>)>,
    ) -> Self {
        let eq = Poly::new_from_point(blocks, Challenge::ONE);
        let words = weights.len() / SKIP_SIZE;
        let block = words << slot.len();
        // A value of every block's words from `at`, folded over the blocks.
        let folded = |at: usize, value: &(dyn Fn(&[u64]) -> Challenge + Sync)| -> Challenge {
            match eq.as_slice() {
                [_] => value(&z[at..]),
                each => (each.iter().enumerate())
                    .map(|(of, &e)| e * value(&z[of * block + at..]))
                    .sum(),
            }
        };
        let set = |mut word: u64, of: &[Challenge]| -> Challenge {
            let mut sum = Challenge::ZERO;
            while word != 0 {
                sum += of[word.trailing_zeros() as usize];
                word &= word - 1;
            }
            sum
        };
        let sums = (0..1usize << slot.len()).into_par_iter().map(|slot| {
            folded(slot * words, &|bits| {
                let each = bits.iter().zip(weights.chunks_exact(SKIP_SIZE));
                each.map(|(&word, of)| set(word, of)).sum()
            })
        });
        let circuit = ProductSumcheck::new(
            Poly::new_from_point(slot, Challenge::ONE)
                .as_slice()
                .to_vec(),
            sums.collect(),
        );
        let links = links.map(|(weights, skip)| {
            // A word's sum a byte at a time.
            let bytes: Vec<Vec<Challenge>> = skip
                .chunks(8)
                .map(|of| (0..256).map(|byte| set(byte, of)).collect())
                .collect();
            let sum = |bits: &[u64]| {
                let each = bits[0].to_le_bytes().into_iter().zip(&bytes);
                each.map(|(byte, of)| of[usize::from(byte)]).sum()
            };
            let read = (0..block)
                .into_par_iter()
                .map(|at| folded(at, &sum))
                .collect();
            (ProductSumcheck::new(weights, read), skip)
        });
        Self {
            circuit,
            links,
            weights,
        }
    }

    /// The whole sum.
    pub(super) fn claim(&self) -> Challenge {
        self.circuit.claim()
            + self
                .links
                .as_ref()
                .map_or(Challenge::ZERO, |(links, _)| links.claim())
    }

    /// The first round's `(q(1), q(inf))`.
    pub(super) fn round(&self) -> (Challenge, Challenge) {
        let linked = self.links.as_ref().map(|(links, _)| links.round());
        Self::both(self.circuit.round(), linked)
    }

    /// Bind the top slot variable at `r`, and return the next round's `(q(1), q(inf))`: a slot is left.
    pub(super) fn bind_and_round(&mut self, r: Challenge) -> (Challenge, Challenge) {
        let linked = self
            .links
            .as_mut()
            .map(|(links, _)| links.bind_and_round(r));
        Self::both(self.circuit.bind_and_round(r), linked)
    }

    /// The two parts' round, summed.
    fn both(
        circuit: (Challenge, Challenge),
        links: Option<(Challenge, Challenge)>,
    ) -> (Challenge, Challenge) {
        let links = links.unwrap_or_default();
        (circuit.0 + links.0, circuit.1 + links.1)
    }

    /// Bind the last slot variable at `r`: one instance's sumcheck, on the witness folded over the instances.
    pub(super) fn tables(mut self, r: Challenge, folded: Vec<Challenge>) -> ProductSumcheck {
        self.circuit.bind(r);
        if let Some((links, _)) = &mut self.links {
            links.bind(r);
        }
        let (eq, mut comb) = (self.circuit.weights()[0], self.weights);
        comb.par_iter_mut().for_each(|c| *c *= eq);
        if let Some((links, skip)) = &self.links {
            add_links(&mut comb, links.weights(), skip);
        }
        ProductSumcheck::new(comb, folded)
    }
}

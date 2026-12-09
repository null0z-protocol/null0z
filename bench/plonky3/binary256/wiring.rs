//! Wires between the instances of a batch: words whose XOR is a constant, the same in every block of instances.
//!
//! A block is `2^log_block` consecutive instances; a link names words of its instances and the constant they XOR to.
//!
//! Two words and zero make them equal, one word pins it, three with zero make one the XOR of the others.
//!
//! These are linear relations on the witness, so the lincheck carries them: the links' sums, weighed at random,
//! add up to the constants', as one more term of its product sumcheck. No claim of their own is left to open.
//!
//! The verifier's work is linear in the slots of a block, the words of an instance and the links, not in the batch.
//!
//! Soundness error at most `L (63 + log_blocks + log_links) / |E|` on top of the lincheck's, `L` the opening's list size.

use alloc::vec;
use alloc::vec::Vec;

use p3_field::PrimeCharacteristicRing;
use p3_multilinear_util::poly::Poly;
use p3_util::log2_ceil_usize;
use thiserror::Error;

use crate::skip::{K_SKIP, SKIP_SIZE, lagrange_weights};
use crate::{Batch, Challenge, Circuit};

#[cfg(test)]
mod tests;

/// One word of a block: the instance's slot in the block, then the word in the instance.
pub type BlockWord = (usize, usize);

/// Words of a block whose XOR must be a constant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Link {
    /// The words.
    pub words: Vec<BlockWord>,
    /// Their XOR.
    pub constant: u64,
}

impl Link {
    /// Two words that must be equal.
    #[must_use]
    pub fn equal(from: BlockWord, to: BlockWord) -> Self {
        Self {
            words: vec![from, to],
            constant: 0,
        }
    }

    /// One word that must hold a constant.
    #[must_use]
    pub fn fixed(word: BlockWord, constant: u64) -> Self {
        Self {
            words: vec![word],
            constant,
        }
    }
}

/// The links of one block, holding in every block of a batch. The default has none.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Wiring {
    /// Instances per block, as a power of two.
    log_block: usize,
    /// The links, in the order the transcript binds them.
    links: Vec<Link>,
}

/// Why a wiring cannot be proved or is rejected.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum WiringError {
    /// A block is larger than the batch.
    #[error("blocks of 2^{log_block} instances in a batch of 2^{log_instances}")]
    BlockSize {
        /// Instances per block, as a power of two.
        log_block: usize,
        /// Instances in the batch, as a power of two.
        log_instances: usize,
    },
    /// A link names a word outside the block.
    #[error("link {link} names a word outside the block")]
    OutOfBlock {
        /// The link's index.
        link: usize,
    },
    /// The witness does not satisfy a link.
    #[error("link {link} does not hold in block {block}")]
    Broken {
        /// The block.
        block: usize,
        /// The link's index.
        link: usize,
    },
}

impl Wiring {
    /// The links of blocks of `2^log_block` instances.
    #[must_use]
    pub const fn new(log_block: usize, links: Vec<Link>) -> Self {
        Self { log_block, links }
    }

    /// The same links for the padded circuit (`Circuit::padded`), the circuit given as it was before.
    ///
    /// # Panics
    ///
    /// - A link names a word of no kind of a composite.
    #[must_use]
    pub fn padded(mut self, circuit: &Circuit, log_bits: usize) -> Self {
        for (_, word) in self.links.iter_mut().flat_map(|link| &mut link.words) {
            *word = circuit
                .padded_at(log_bits, *word)
                .expect("a word of the circuit");
        }
        self
    }

    /// Check that the blocks tile the batch and every link lies inside one.
    ///
    /// # Errors
    ///
    /// A block larger than the batch, or a link naming a slot or word that does not exist.
    pub fn check(&self, batch: &Batch<'_>) -> Result<(), WiringError> {
        if self.log_block > batch.log_instances() {
            return Err(WiringError::BlockSize {
                log_block: self.log_block,
                log_instances: batch.log_instances(),
            });
        }
        let words = self.instance_words(batch);
        let inside = |(slot, word): BlockWord| slot < 1 << self.log_block && word < words;
        self.links
            .iter()
            .position(|l| !l.words.iter().all(|&w| inside(w)))
            .map_or(Ok(()), |link| Err(WiringError::OutOfBlock { link }))
    }

    /// Instances per block, as a power of two.
    #[must_use]
    pub const fn log_block(&self) -> usize {
        self.log_block
    }

    /// Coordinates the lincheck draws for the links: a skip coordinate and one per bit of a link's index, or none.
    pub(crate) const fn coordinates(&self) -> usize {
        if self.links.is_empty() {
            0
        } else {
            1 + log2_ceil_usize(self.links.len())
        }
    }

    /// The wiring as numbers, for the transcript to bind.
    pub(crate) fn numbers(&self) -> impl Iterator<Item = u64> + '_ {
        let links = self.links.iter().flat_map(|l| {
            let words = l
                .words
                .iter()
                .flat_map(|&(slot, word)| [slot as u64, word as u64]);
            [l.words.len() as u64, l.constant].into_iter().chain(words)
        });
        [self.log_block as u64, self.links.len() as u64]
            .into_iter()
            .chain(links)
    }

    /// Words of one instance.
    const fn instance_words(&self, batch: &Batch<'_>) -> usize {
        1 << (batch.circuit().k_log() - K_SKIP)
    }

    /// A block word's index among the block's words.
    const fn index(&self, batch: &Batch<'_>, (slot, word): BlockWord) -> usize {
        slot * self.instance_words(batch) + word
    }

    /// The first link a witness breaks, if any.
    pub(crate) fn broken(&self, batch: &Batch<'_>, z: &[u64]) -> Option<WiringError> {
        let block_words = self.instance_words(batch) << self.log_block;
        z.chunks_exact(block_words)
            .enumerate()
            .find_map(|(block, words)| {
                self.links
                    .iter()
                    .position(|l| {
                        let xor = l
                            .words
                            .iter()
                            .fold(0, |x, &w| x ^ words[self.index(batch, w)]);
                        xor != l.constant
                    })
                    .map(|link| WiringError::Broken { block, link })
            })
    }

    /// Each link's weight added at every word it names: the sums' weights, one per block word.
    pub(crate) fn word_weights(
        &self,
        batch: &Batch<'_>,
        link_point: &[Challenge],
    ) -> Vec<Challenge> {
        let eq = Poly::new_from_point(link_point, Challenge::ONE);
        let mut weights = Challenge::zero_vec(self.instance_words(batch) << self.log_block);
        for (link, &e) in self.links.iter().zip(eq.as_slice()) {
            for &word in &link.words {
                weights[self.index(batch, word)] += e;
            }
        }
        weights
    }

    /// The word weights' multilinear extension at a point over the block's words.
    ///
    /// The point's equality table is a product of one over the slots and one over an instance's words,
    /// so the work is linear in the slots, the words of one instance and the links.
    pub(crate) fn evaluate(&self, link_point: &[Challenge], point: &[Challenge]) -> Challenge {
        let (slot_point, word_point) = point.split_at(self.log_block);
        let slots = Poly::new_from_point(slot_point, Challenge::ONE);
        let words = Poly::new_from_point(word_point, Challenge::ONE);
        let at = |(slot, word): BlockWord| slots.as_slice()[slot] * words.as_slice()[word];
        let eq = Poly::new_from_point(link_point, Challenge::ONE);
        self.links
            .iter()
            .zip(eq.as_slice())
            .map(|(link, &e)| e * link.words.iter().map(|&w| at(w)).sum::<Challenge>())
            .sum()
    }

    /// What the weighed sums must add up to: each link's constant at the skip coordinate, by the link's weight.
    pub(crate) fn target(&self, link_point: &[Challenge], skip: Challenge) -> Challenge {
        let lagrange = lagrange_weights(skip, SKIP_SIZE);
        let at = |constant: u64| -> Challenge {
            (0..SKIP_SIZE)
                .filter(|v| constant >> v & 1 == 1)
                .map(|v| lagrange[v])
                .sum()
        };
        let eq = Poly::new_from_point(link_point, Challenge::ONE);
        self.links
            .iter()
            .zip(eq.as_slice())
            .filter(|(link, _)| link.constant != 0)
            .map(|(link, &e)| e * at(link.constant))
            .sum()
    }
}

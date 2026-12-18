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
use p3_keccak::Shake256Hash;
use p3_maybe_rayon::prelude::*;
use p3_multilinear_util::poly::Poly;
use p3_symmetric::CryptographicHasher;
use p3_util::log2_ceil_usize;
use thiserror::Error;

use crate::skip::{K_SKIP, SKIP_SIZE, lagrange_weights};
use crate::{Batch, Challenge, Circuit};

pub mod fold;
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
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Wiring {
    /// Instances per block, as a power of two.
    log_block: usize,
    /// Every link's words, one link's after another's, in the order the digest binds them: a slot and a
    /// word of an instance, each in 32 bits. A merge's links are millions, and a list for each is several
    /// times this in memory, which every checker holds.
    words: Vec<(u32, u32)>,
    /// Where each link's words end in `words`.
    ends: Vec<u32>,
    /// Each link's constant.
    constants: Vec<u64>,
    /// SHAKE256 of the block's size and the links, taken once: what a transcript binds, so that who checks a
    /// proof does not hash the links for each.
    digest: [u8; 64],
}

impl Default for Wiring {
    fn default() -> Self {
        Self::new(0, Vec::new())
    }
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
    /// The links, each made anew: for a test or a builder, not for a walk of them all.
    #[must_use]
    pub fn links(&self) -> Vec<Link> {
        let link = |(words, constant): (&[(u32, u32)], u64)| Link {
            words: words
                .iter()
                .map(|&(slot, word)| (slot as usize, word as usize))
                .collect(),
            constant,
        };
        self.each().map(link).collect()
    }

    /// How many links there are.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.constants.len()
    }

    /// Whether there is no link.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.constants.is_empty()
    }

    /// The words of the link at `link`.
    fn of(&self, link: usize) -> &[(u32, u32)] {
        let from = link.checked_sub(1).map_or(0, |before| self.ends[before]);
        &self.words[from as usize..self.ends[link] as usize]
    }

    /// Each link's words and constant, in order.
    fn each(&self) -> impl Iterator<Item = (&[(u32, u32)], u64)> + '_ {
        (0..self.len()).map(|link| (self.of(link), self.constants[link]))
    }

    /// The links of blocks of `2^log_block` instances.
    ///
    /// # Panics
    ///
    /// A slot, a word of an instance or the count of all linked words is not below `2^32`.
    #[must_use]
    pub fn new(log_block: usize, links: Vec<Link>) -> Self {
        let small = |n: usize| u32::try_from(n).expect("below 2^32");
        let (mut words, mut ends, mut constants) = (Vec::new(), Vec::new(), Vec::new());
        for link in links {
            words.extend(
                link.words
                    .into_iter()
                    .map(|(slot, word)| (small(slot), small(word))),
            );
            ends.push(small(words.len()));
            constants.push(link.constant);
        }
        words.shrink_to_fit();
        let mut wiring = Self {
            log_block,
            words,
            ends,
            constants,
            digest: [0; 64],
        };
        wiring.digest = wiring.hashed();
        wiring
    }

    /// The digest of the wiring as numbers.
    fn hashed(&self) -> [u8; 64] {
        let bytes: Vec<u8> = self.numbers().flat_map(u64::to_be_bytes).collect();
        Shake256Hash.hash_slice(&bytes)
    }

    /// The wiring with its last links' constants these: the pins of a merge, whose words its shape fixes and
    /// whose values are each node's own. The digest is of this wiring's digest and the constants, so a
    /// node's wiring is bound without hashing millions of links again.
    ///
    /// # Panics
    ///
    /// There are more constants than links.
    #[must_use]
    pub fn pinned(&self, constants: &[u64]) -> Self {
        let mut wiring = self.clone();
        let first = self.len() - constants.len();
        wiring.constants[first..].copy_from_slice(constants);
        wiring.digest = self.digest_pinned(constants);
        wiring
    }

    /// The digest of [`Wiring::pinned`], the links not copied.
    #[must_use]
    pub fn digest_pinned(&self, constants: &[u64]) -> [u8; 64] {
        let numbers = [constants.len() as u64]
            .into_iter()
            .chain(constants.iter().copied());
        let bytes: Vec<u8> = (self.digest.into_iter())
            .chain(numbers.flat_map(u64::to_be_bytes))
            .collect();
        Shake256Hash.hash_slice(&bytes)
    }

    /// What a transcript binds of the wiring.
    pub(crate) const fn digest(&self) -> &[u8; 64] {
        &self.digest
    }

    /// The same links for the padded circuit (`Circuit::padded`), the circuit given as it was before.
    ///
    /// # Panics
    ///
    /// - A link names a word of no kind of a composite.
    #[must_use]
    pub fn padded(mut self, circuit: &Circuit, log_bits: usize) -> Self {
        for (_, word) in &mut self.words {
            let padded = circuit
                .padded_at(log_bits, *word as usize)
                .expect("a word of the circuit");
            *word = u32::try_from(padded).expect("below 2^32");
        }
        self.digest = self.hashed();
        self
    }

    /// Check that the blocks tile the batch and every link lies inside one.
    ///
    /// # Errors
    ///
    /// A block larger than the batch, or a link naming a slot or word that does not exist.
    pub fn check(&self, batch: &Batch<'_>) -> Result<(), WiringError> {
        // This also holds the linear check to at most as many rounds as the hidden proof's region has masks for.
        if self.log_block > batch.log_instances() {
            return Err(WiringError::BlockSize {
                log_block: self.log_block,
                log_instances: batch.log_instances(),
            });
        }
        let words = self.instance_words(batch);
        let inside = |&(slot, word): &(u32, u32)| {
            (slot as usize) < 1 << self.log_block && (word as usize) < words
        };
        self.each()
            .position(|(of, _)| !of.iter().all(inside))
            .map_or(Ok(()), |link| Err(WiringError::OutOfBlock { link }))
    }

    /// Instances per block, as a power of two.
    #[must_use]
    pub const fn log_block(&self) -> usize {
        self.log_block
    }

    /// Coordinates the lincheck draws for the links: a skip coordinate and one per bit of a link's index, or none.
    pub(crate) const fn coordinates(&self) -> usize {
        if self.is_empty() {
            0
        } else {
            1 + log2_ceil_usize(self.len())
        }
    }

    /// The wiring as numbers, for the transcript to bind.
    fn numbers(&self) -> impl Iterator<Item = u64> + '_ {
        let links = self.each().flat_map(|(of, constant)| {
            let words = of
                .iter()
                .flat_map(|&(slot, word)| [u64::from(slot), u64::from(word)]);
            [of.len() as u64, constant].into_iter().chain(words)
        });
        [self.log_block as u64, self.len() as u64]
            .into_iter()
            .chain(links)
    }

    /// Words of one instance.
    const fn instance_words(&self, batch: &Batch<'_>) -> usize {
        1 << (batch.circuit().k_log() - K_SKIP)
    }

    /// A block word's index among the block's words.
    const fn index(&self, batch: &Batch<'_>, (slot, word): (u32, u32)) -> usize {
        slot as usize * self.instance_words(batch) + word as usize
    }

    /// The first link a witness breaks, if any.
    pub(crate) fn broken(&self, batch: &Batch<'_>, z: &[u64]) -> Option<WiringError> {
        let block_words = self.instance_words(batch) << self.log_block;
        z.chunks_exact(block_words)
            .enumerate()
            .find_map(|(block, words)| {
                self.each()
                    .position(|(of, constant)| {
                        let xor = of.iter().fold(0, |x, &w| x ^ words[self.index(batch, w)]);
                        xor != constant
                    })
                    .map(|link| WiringError::Broken { block, link })
            })
    }

    /// Each link's weight, times `scale`, added at every word it names: the sums' weights, one per block word.
    pub(crate) fn word_weights(
        &self,
        batch: &Batch<'_>,
        link_point: &[Challenge],
        scale: Challenge,
    ) -> Vec<Challenge> {
        let eq = Poly::new_from_point(link_point, scale);
        let mut weights = Challenge::zero_vec(self.instance_words(batch) << self.log_block);
        for ((of, _), &e) in self.each().zip(eq.as_slice()) {
            for &word in of {
                weights[self.index(batch, word)] += e;
            }
        }
        weights
    }

    /// The word weights' multilinear extension at a point over the block's words, `eq` the links' weights.
    pub(crate) fn evaluate(&self, eq: &[Challenge], point: &[Challenge]) -> Challenge {
        let weighed = self.link_weights(point);
        weighed
            .par_iter()
            .zip(eq.par_iter())
            .map(|(&of, &e)| e * of)
            .sum()
    }

    /// What a point over the block's words weighs each link's words, summed.
    ///
    /// The point's equality table is a product of one over the slots and one over an instance's words,
    /// so the work is linear in the slots, the words of one instance and the links.
    pub(crate) fn link_weights(&self, point: &[Challenge]) -> Vec<Challenge> {
        let (slot_point, word_point) = point.split_at(self.log_block);
        // A word's weight is a product of one over its high bits and one over its low: two short tables
        // and a product a linked word, where one table over the words is a product a word of the instance.
        let (high_point, low_point) = word_point.split_at(word_point.len() / 2);
        let slots = Poly::new_from_point(slot_point, Challenge::ONE);
        let high = Poly::new_from_point(high_point, Challenge::ONE);
        let low = Poly::new_from_point(low_point, Challenge::ONE);
        let at = |(slot, word): (u32, u32)| {
            let word = word as usize;
            let weight = high.as_slice()[word >> low_point.len()]
                * low.as_slice()[word & ((1 << low_point.len()) - 1)];
            if self.log_block == 0 {
                weight
            } else {
                slots.as_slice()[slot as usize] * weight
            }
        };
        // A product or three a linked word: the links are many, so they are weighed by every core.
        (0..self.len())
            .into_par_iter()
            .map(|link| self.of(link).iter().map(|&w| at(w)).sum::<Challenge>())
            .collect()
    }

    /// What the weighed sums must add up to: each link's constant at the skip coordinate, by the link's weight.
    pub(crate) fn target(&self, eq: &[Challenge], skip: Challenge) -> Challenge {
        let lagrange = lagrange_weights(skip, SKIP_SIZE);
        let at = |constant: u64| -> Challenge {
            (0..SKIP_SIZE)
                .filter(|v| constant >> v & 1 == 1)
                .map(|v| lagrange[v])
                .sum()
        };
        self.constants
            .iter()
            .zip(eq)
            .filter(|(constant, _)| **constant != 0)
            .map(|(&constant, &e)| e * at(constant))
            .sum()
    }
}

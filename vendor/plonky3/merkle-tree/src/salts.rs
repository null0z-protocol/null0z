//! A salted tree's salts, drawn from one seed instead of held: cSHAKE256
//! ([NIST SP 800-185](https://doi.org/10.6028/NIST.SP.800-185)) under a name of its own, which sets it apart from
//! the hashes of the leaves, the nodes and the transcript.

use core::convert::Infallible;
use core::ops::Range;

use p3_keccak::KeccakF;
use p3_matrix::dense::RowMajorMatrix;
use p3_maybe_rayon::prelude::*;
use p3_symmetric::Permutation;
use rand::distr::{Distribution, StandardUniform};
use rand::{Rng, RngExt, TryRng};
use zeroize::{Zeroize, Zeroizing};

/// What the seed is hashed under: cSHAKE's customization.
const NAME: &[u8] = b"null0z-salt";

/// Words a permutation takes and gives, the most a leaf's salt may be made of.
const RATE: usize = 17;

/// The seed of a tree's salts: the sponge with the name, the seed and the padding in it, to which a leaf adds its
/// number. Whoever has it has every salt, and it is wiped when dropped.
pub(crate) struct Salts(Zeroizing<[u64; 25]>);

impl Salts {
    /// The salts of a seed of 512 bits drawn from `rng`.
    pub(crate) fn new(rng: &mut impl Rng) -> Self {
        // `bytepad(encode_string("") || encode_string(NAME), 136)`.
        let mut block = [0; 8 * RATE];
        block[..6].copy_from_slice(&[1, 136, 1, 0, 1, 8 * NAME.len() as u8]);
        block[6..][..NAME.len()].copy_from_slice(NAME);
        let mut state = Zeroizing::new([0; 25]);
        for (lane, bytes) in state.iter_mut().zip(block.as_chunks().0) {
            *lane = u64::from_le_bytes(*bytes);
        }
        KeccakF.permute_mut(&mut *state);
        state[..8]
            .iter_mut()
            .for_each(|lane| *lane ^= rng.next_u64());
        // Past the seed and the leaf's number.
        state[9] ^= 0x04;
        state[RATE - 1] ^= 1 << 63;
        Self(state)
    }

    /// Overwrite the seed with zeros.
    pub(crate) fn wipe(&mut self) {
        self.0.zeroize();
    }

    /// The salts of `leaves`, `width` values each.
    pub(crate) fn rows<F: Clone + Default + Send + Sync>(
        &self,
        leaves: Range<usize>,
        width: usize,
    ) -> RowMajorMatrix<F>
    where
        StandardUniform: Distribution<F>,
    {
        let mut values = alloc::vec![F::default(); leaves.len() * width];
        values
            .par_chunks_exact_mut(width)
            .enumerate()
            .for_each(|(at, salt)| {
                let mut block = self.0.clone();
                block[8] ^= (leaves.start + at) as u64;
                KeccakF.permute_mut(&mut *block);
                let words = Words { block, drawn: 0 };
                (salt.iter_mut().zip(words.sample_iter(StandardUniform)))
                    .for_each(|(salt, value)| *salt = value);
            });
        RowMajorMatrix::new(values, width)
    }
}

/// The words of one leaf's salt, one after another.
struct Words {
    /// The sponge after the leaf's permutation.
    block: Zeroizing<[u64; 25]>,
    /// Words given so far.
    drawn: usize,
}

impl TryRng for Words {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        Ok(self.next_u64() as u32)
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        // Past the rate is what the seed could be worked out from.
        let word = self.block[..RATE][self.drawn];
        self.drawn += 1;
        Ok(word)
    }

    fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), Infallible> {
        for chunk in out.chunks_mut(8) {
            chunk.copy_from_slice(&self.next_u64().to_le_bytes()[..chunk.len()]);
        }
        Ok(())
    }
}

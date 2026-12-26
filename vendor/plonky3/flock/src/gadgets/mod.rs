//! Hash compression functions as Boolean circuits, with the native packing of their ports.
//!
//! Only ports, the constant and products are committed; every XOR, rotation and shift is free.

mod arx;
pub mod asked;
pub mod balance;
pub mod blake2b;
pub mod blake2s;
pub mod blake3;
pub mod blind;
pub mod called;
pub mod claims;
pub mod closing;
pub mod combine;
pub mod draws;
pub mod dummy;
pub mod expand;
pub mod fold;
pub mod folds;
pub mod joined;
pub mod keccak;
pub mod keccak_rounds;
mod layout;
pub mod lead;
pub mod lincheck;
pub mod lock;
pub mod mask;
pub mod merge;
pub mod merkle;
pub mod mldsa;
pub mod modq;
pub mod mul320;
pub mod mul64;
pub mod opened;
pub mod opening;
pub mod orders;
pub mod outside;
pub mod paths;
pub mod payment;
pub mod query;
pub mod read;
pub mod rounds;
mod rows;
pub mod rule;
pub mod sent;
pub mod sha256;
pub mod shadow;
pub mod signature;
pub mod sponge;
pub mod stands;
pub mod sumchecks;
pub mod switch;
pub mod taken;
pub mod tree;
pub mod verifier;
pub mod weigh;
pub mod zerocheck;

#[cfg(test)]
mod tests;

use alloc::vec;
use alloc::vec::Vec;
use core::hint::black_box;

use crate::Witness;
use crate::circuit::Circuit;

/// A function as a circuit, with the native packing of its ports.
pub trait Gadget {
    /// Input words the circuit reads.
    const INPUT_WORDS: usize;

    /// The decoded output.
    type Output;

    /// The circuit.
    fn circuit() -> Circuit;

    /// Pack the input into the circuit's input words.
    fn write_input(&self, words: &mut [u64]);

    /// The input as the circuit's input words.
    fn input_words(&self) -> Vec<u64> {
        let mut words = vec![0; Self::INPUT_WORDS];
        self.write_input(&mut words);
        words
    }

    /// Decode the output ports' words.
    fn decode_output(words: &[u64]) -> Self::Output;

    /// Pack an output into the output ports' words, the inverse of decoding.
    fn write_output(output: &Self::Output, words: &mut [u64]);

    /// The witness of `2^log_instances` instances of `circuit`, which must be this gadget's.
    ///
    /// The default walks the gates, and a gadget with a word-level generator overrides it.
    ///
    /// # Panics
    ///
    /// - There are more rows than instances.
    /// - A word-level generator gets another circuit.
    fn witness(circuit: &Circuit, log_instances: usize, rows: &[Self], padding: &Self) -> Witness
    where
        Self: Sized + Sync,
    {
        Witness::generate(circuit, log_instances, rows, padding, Self::write_input)
    }
}

/// All ones if `word` has a bit set, or zero. With [`choose`], how a witness's rows are chosen: what is chosen by is a
/// spender's secret, so no branch is taken on it and nothing is read at a place it says. The mask goes through a
/// `black_box`: a compiler that knows it for a bit makes a branch of it.
const fn some(word: u64) -> u64 {
    black_box((word | word.wrapping_neg()) >> 63).wrapping_neg()
}

/// `yes` where `mask` has a bit set, `no` where it has none.
const fn choose(mask: u64, yes: u64, no: u64) -> u64 {
    no ^ (yes ^ no) & black_box(mask)
}

/// Pack 32-bit words two per 64-bit word, low half first.
fn pack_u32s(words: &[u32], out: &mut [u64]) {
    for (o, pair) in out.iter_mut().zip(words.chunks(2)) {
        *o = pair
            .iter()
            .rev()
            .fold(0, |acc, &w| (acc << 32) | u64::from(w));
    }
}

/// Unpack 64-bit words into their 32-bit halves, low half first.
fn unpack_u32s<const N: usize>(words: &[u64]) -> [u32; N] {
    core::array::from_fn(|i| (words[i / 2] >> (32 * (i % 2))) as u32)
}

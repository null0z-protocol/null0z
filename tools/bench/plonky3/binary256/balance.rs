//! A payment's balance: the coin's spec, "Transaction and spend circuit", "checked as integers with explicit
//! carries".
//!
//! Notes in and the transparent coins in on one side, notes out, the transparent coins out and the fee on the
//! other. Each side is summed over 72 bits, which seventeen values of 64 bits cannot pass, so nothing wraps. The
//! output is the two sums' difference bit by bit, which the caller's wiring fixes to zero.

use alloc::vec::Vec;

use super::Gadget;
use crate::circuit::{Builder, Circuit, Wire};

/// Bits of a side's sum.
const WIDTH: usize = 72;

/// The values of a payment of `N` notes in and `N` out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Balance<const N: usize> {
    /// The notes spent.
    pub notes_in: [u64; N],
    /// The transparent coins in.
    pub t_in: u64,
    /// The notes made.
    pub notes_out: [u64; N],
    /// The transparent coins out.
    pub t_out: u64,
    /// The fee.
    pub fee: u64,
}

impl<const N: usize> Gadget for Balance<N> {
    /// The notes in, the transparent coins in, the notes out, the transparent coins out, then the fee.
    const INPUT_WORDS: usize = 2 * N + 3;

    /// The sums' difference: zero when the payment balances.
    type Output = [u64; 2];

    fn circuit() -> Circuit {
        let mut c = Builder::new(&[64; 35][..2 * N + 3], &[WIDTH]);
        let wide = |c: &Builder, port: usize| -> Vec<Wire> {
            let mut word = c.input(port).to_vec();
            word.resize(WIDTH, Wire::ZERO);
            word
        };
        let mut side = |c: &mut Builder, ports: core::ops::Range<usize>| {
            let words: Vec<Vec<Wire>> = ports.map(|port| wide(c, port)).collect();
            c.wrapping_sum(&words.iter().map(Vec::as_slice).collect::<Vec<_>>())
        };
        let (paid, made) = (side(&mut c, 0..N + 1), side(&mut c, N + 1..2 * N + 3));
        for bit in 0..WIDTH {
            let differs = c.xor(paid[bit], made[bit]);
            c.output(0, bit, differs);
        }
        c.finish()
    }

    fn write_input(&self, words: &mut [u64]) {
        words[..N].copy_from_slice(&self.notes_in);
        words[N] = self.t_in;
        words[N + 1..2 * N + 1].copy_from_slice(&self.notes_out);
        words[2 * N + 1] = self.t_out;
        words[2 * N + 2] = self.fee;
    }

    fn decode_output(words: &[u64]) -> [u64; 2] {
        [words[0], words[1]]
    }

    fn write_output(output: &[u64; 2], words: &mut [u64]) {
        words.copy_from_slice(output);
    }
}

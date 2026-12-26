//! A payment's balance: the coin's spec, "Transaction and spend circuit", "checked as integers with explicit
//! carries".
//!
//! Notes in and the transparent coins in on one side, notes out, the transparent coins out and the fee on the
//! other. Each side is summed over 72 bits, which seventeen values of 64 bits cannot pass, so nothing wraps. The
//! output is the two sums' difference bit by bit, which the caller's wiring fixes to zero.
//!
//! The same for the one thing a payment moves beside its coins: the amounts of the notes spent and what enters
//! from the open, against those of the notes made and what leaves. And what that thing is: the circuit gives it
//! for each note, and for what crosses, where there is an amount, and zeros where there is none, and the wiring
//! has the notes' commitments take it from here. So no note of a payment holds another thing, and none with
//! nothing of a thing names one. A payment that can call a private contract also gives the thing it moves at all,
//! zeros where no amount is anywhere, for the contract's rule to read.

use alloc::vec::Vec;

use super::Gadget;
use super::merkle::DIGEST;
use super::rule;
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
    /// How much the notes spent hold of the thing.
    pub amounts_in: [u64; N],
    /// How much of it enters from the open.
    pub enters: u64,
    /// How much the notes made hold of it.
    pub amounts_out: [u64; N],
    /// How much of it leaves to the open.
    pub leaves: u64,
    /// What it is; anything if there is none of it.
    pub asset: [u64; DIGEST],
}

/// What [`Balance`] gives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Balanced<const N: usize> {
    /// The difference of the sums of coins, then of amounts: zero when the payment balances.
    pub differs: [[u64; 2]; 2],
    /// What each note spent holds beside its coins.
    pub assets_in: [[u64; DIGEST]; N],
    /// What each note made holds.
    pub assets_out: [[u64; DIGEST]; N],
    /// What crosses.
    pub crossing: [u64; DIGEST],
    /// What the payment moves at all: zeros too in a payment of a shape that calls nothing.
    pub moves: [u64; DIGEST],
}

/// The words of [`Balance`] before the amounts.
const fn coins(notes: usize) -> usize {
    2 * notes + 3
}

impl<const N: usize> Balance<N> {
    /// Whether a payment of this shape can call a private contract, whose rule reads [`Balanced::moves`].
    const TELLS: bool = N > rule::PLACES;
}

impl<const N: usize> Gadget for Balance<N> {
    /// The notes in, the transparent coins in, the notes out, the transparent coins out, the fee, the amounts
    /// in, what enters, the amounts out, what leaves, then the thing.
    const INPUT_WORDS: usize = coins(N) + 2 * N + 2 + DIGEST;

    /// The differences, then the thing of each note in, of each note out, of what crosses and, where a rule reads it,
    /// of the payment.
    type Output = Balanced<N>;

    fn circuit() -> Circuit {
        let amounts = coins(N);
        let asset = amounts + 2 * N + 2;
        let ports: Vec<usize> = (0..=asset)
            .map(|port| if port < asset { 64 } else { 64 * DIGEST })
            .collect();
        let outputs: Vec<usize> = (0..2 * N + 3 + usize::from(Self::TELLS))
            .map(|port| if port < 2 { WIDTH } else { 64 * DIGEST })
            .collect();
        let mut c = Builder::new(&ports, &outputs);
        let wide = |c: &Builder, port: usize| -> Vec<Wire> {
            let mut word = c.input(port).to_vec();
            word.resize(WIDTH, Wire::ZERO);
            word
        };
        let side = |c: &mut Builder, ports: core::ops::Range<usize>| {
            let words: Vec<Vec<Wire>> = ports.map(|port| wide(c, port)).collect();
            c.wrapping_sum(&words.iter().map(Vec::as_slice).collect::<Vec<_>>())
        };
        for (out, [from, middle, to]) in [[0, N + 1, amounts], [amounts, amounts + N + 1, asset]]
            .into_iter()
            .enumerate()
        {
            let (paid, made) = (side(&mut c, from..middle), side(&mut c, middle..to));
            for bit in 0..WIDTH {
                let differs = c.xor(paid[bit], made[bit]);
                c.output(out, bit, differs);
            }
        }
        // The notes in, the notes out, and what crosses either way.
        let (enters, leaves) = (amounts + N, amounts + 2 * N + 1);
        let mut held: Vec<Vec<Wire>> = (amounts..enters)
            .chain(enters + 1..leaves)
            .map(|port| c.input(port).to_vec())
            .collect();
        held.push([c.input(enters), c.input(leaves)].concat());
        let mut somes: Vec<Wire> = Vec::new();
        for bits in &held {
            somes.push(bits.iter().fold(Wire::ZERO, |some, &bit| c.or(some, bit)));
        }
        if Self::TELLS {
            let any = somes.iter().fold(Wire::ZERO, |any, &some| c.or(any, some));
            somes.push(any);
        }
        for (out, &some) in somes.iter().enumerate() {
            for bit in 0..64 * DIGEST {
                let thing = c.input(asset)[bit];
                c.and_output(2 + out, bit, thing, some);
            }
        }
        c.finish()
    }

    fn write_input(&self, words: &mut [u64]) {
        let coins = self
            .notes_in
            .into_iter()
            .chain([self.t_in])
            .chain(self.notes_out);
        let amounts = self
            .amounts_in
            .into_iter()
            .chain([self.enters])
            .chain(self.amounts_out);
        let all = coins
            .chain([self.t_out, self.fee])
            .chain(amounts)
            .chain([self.leaves])
            .chain(self.asset);
        for (word, value) in words.iter_mut().zip(all) {
            *word = value;
        }
    }

    fn decode_output(words: &[u64]) -> Balanced<N> {
        let asset = |at: usize| core::array::from_fn(|word| words[4 + DIGEST * at + word]);
        Balanced {
            differs: [[words[0], words[1]], [words[2], words[3]]],
            assets_in: core::array::from_fn(asset),
            assets_out: core::array::from_fn(|note| asset(N + note)),
            crossing: asset(2 * N),
            moves: if Self::TELLS {
                asset(2 * N + 1)
            } else {
                [0; DIGEST]
            },
        }
    }

    fn write_output(output: &Balanced<N>, words: &mut [u64]) {
        let assets = output
            .assets_in
            .iter()
            .chain(&output.assets_out)
            .chain([&output.crossing, &output.moves]);
        for (word, value) in words
            .iter_mut()
            .zip(output.differs.iter().flatten().chain(assets.flatten()))
        {
            *word = *value;
        }
    }
}

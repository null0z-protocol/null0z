//! One multiplication in `GF(2^64)`, and a multiplication in `GF(2^320)` as thirteen of them wired together.
//!
//! A verifier checks this circuit's gate list in place of the 320-bit multiplier's, a sixteenth of the work.
//!
//! The thirteen products are a formula found by search over sums of coordinates (Karatsuba needs seventeen),
//! so one multiplication fills a block of sixteen instances with three idle.

use alloc::vec::Vec;

use super::Gadget;
use super::mul320::{karatsuba, xor};
use crate::circuit::{Builder, Circuit, Port, Wire};
use crate::wiring::Link;

/// Instances a 320-bit multiplication takes: thirteen products, then three idle.
pub const SLOTS: usize = 16;

/// The coordinates summed into each product's factors, coordinate `i` at bit `i`.
#[rustfmt::skip]
const FACTORS: [u8; 13] = [
    0b00001, 0b00010, 0b00011, 0b00100, 0b00101, 0b01000, 0b01101,
    0b10000, 0b10100, 0b10110, 0b11000, 0b11011, 0b11111,
];

/// The products summed into each coordinate of the result, product `p` at bit `p`.
#[rustfmt::skip]
const SUMS: [u16; 5] = [
    0b1_1010_0001_1010,
    0b0_0001_1010_1111,
    0b1_1110_1010_0000,
    0b1_1000_1100_0001,
    0b1_0010_0100_0111,
];

/// Two elements of `GF(2^64)`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Mul64(pub u64, pub u64);

impl Mul64 {
    /// The instances of one 320-bit multiplication, five 64-bit coordinates a factor.
    #[must_use]
    pub fn instances(a: [u64; 5], b: [u64; 5]) -> [Self; SLOTS] {
        let sum = |x: [u64; 5], factor: u8| {
            (0..5)
                .filter(|i| factor >> i & 1 == 1)
                .fold(0, |s, i| s ^ x[i])
        };
        core::array::from_fn(|p| {
            FACTORS
                .get(p)
                .map_or_else(Self::default, |&f| Self(sum(a, f), sum(b, f)))
        })
    }

    /// The 320-bit product from the thirteen products.
    #[must_use]
    pub fn product(products: &[u64]) -> [u64; 5] {
        SUMS.map(|sum| {
            (0..13)
                .filter(|p| sum >> p & 1 == 1)
                .fold(0, |s, p| s ^ products[p])
        })
    }

    /// The coordinates summed into the factors of each of the thirteen products.
    #[must_use]
    pub fn factors() -> [Vec<usize>; 13] {
        FACTORS.map(|factor| (0..5).filter(|i| factor >> i & 1 == 1).collect())
    }

    /// The products summed into each coordinate of the 320-bit product.
    #[must_use]
    pub fn sums() -> [Vec<usize>; 5] {
        SUMS.map(|sum| (0..13).filter(|p| sum >> p & 1 == 1).collect())
    }

    /// The product whose factors are coordinate `i` of each 320-bit factor alone.
    ///
    /// # Panics
    ///
    /// There is no such coordinate.
    #[must_use]
    pub fn coordinate(i: usize) -> usize {
        FACTORS
            .iter()
            .position(|&f| f == 1 << i)
            .expect("one of five coordinates")
    }

    /// The links of the multiplication at `slot` of a block of `circuit`'s instances.
    ///
    /// Every factor is the sum of its coordinates, and with `previous` the first factor is the product of the
    /// multiplication at that slot.
    ///
    /// # Panics
    ///
    /// The circuit is not this gadget's.
    #[must_use]
    pub fn links(circuit: &Circuit, slot: usize, previous: Option<usize>) -> Vec<Link> {
        let word = |port| circuit.port(port).expect("this gadget's circuit").start;
        let (factors, product) = (
            [word(Port::Input(0)), word(Port::Input(1))],
            word(Port::Output(0)),
        );
        let alone = |i: usize| slot + Self::coordinate(i);
        let mut links = Vec::new();
        for (p, &factor) in FACTORS
            .iter()
            .enumerate()
            .filter(|(_, f)| f.count_ones() > 1)
        {
            for port in factors {
                let coordinates = (0..5)
                    .filter(|i| factor >> i & 1 == 1)
                    .map(|i| (alone(i), port));
                links.push(Link {
                    words: coordinates.chain([(slot + p, port)]).collect(),
                    constant: 0,
                });
            }
        }
        if let Some(previous) = previous {
            for (i, sum) in SUMS.iter().enumerate() {
                let products = (0..13)
                    .filter(|p| sum >> p & 1 == 1)
                    .map(|p| (previous + p, product));
                links.push(Link {
                    words: products.chain([(alone(i), factors[0])]).collect(),
                    constant: 0,
                });
            }
        }
        links
    }
}

impl Gadget for Mul64 {
    const INPUT_WORDS: usize = 2;

    type Output = u64;

    fn circuit() -> Circuit {
        let mut c = Builder::new(&[64, 64], &[64]);
        let (a, b) = (c.input(0).to_vec(), c.input(1).to_vec());
        let and = |c: &mut Builder, &x: &Wire, &y: &Wire| c.and(x, y);
        let mut p = karatsuba(&mut c, &a, &b, &Wire::ZERO, &xor, &xor, &and);

        // x^64 = x^4 + x^3 + x + 1, from the top bit down.
        for bit in (64..127).rev() {
            for low in [0, 1, 3, 4] {
                p[bit - 64 + low] = c.xor(p[bit - 64 + low], p[bit]);
            }
        }
        for (bit, &wire) in p[..64].iter().enumerate() {
            c.output(0, bit, wire);
        }
        c.finish()
    }

    fn write_input(&self, words: &mut [u64]) {
        words.copy_from_slice(&[self.0, self.1]);
    }

    fn decode_output(words: &[u64]) -> u64 {
        words[0]
    }

    fn write_output(output: &u64, words: &mut [u64]) {
        words[0] = *output;
    }
}

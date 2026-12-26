//! The orders of a private contract's rule: the coin's spec, "Private contracts". One part does [`TOGETHER`] of them.
//!
//! A rule is a list of [`ORDERS`] orders on sixteen numbers of 64 bits. One takes two of them, does one of eight things
//! and puts the result in a third; there is no jump, so a rule always ends. In place of the second it may take a
//! number of its own, or the word at hand: the list a rule reads goes by its orders one word at a time, so that
//! reading costs links alone. An order of zeros changes nothing.
//!
//! An order's bits: which thing (3: and, exclusive or, sum, difference, shift left, shift right, comparison, copy),
//! the first number (4), the second (4), where the result goes (4), whether the last 48 bits are the second number,
//! and if not, whether that is the word at hand. A comparison gives 1 where the first is less, 2 where they are the
//! same. A shift is by the second's low six bits.

use alloc::vec::Vec;

use super::{Gadget, choose, some};
use crate::circuit::{Builder, Circuit, Wire};

/// The orders of a rule.
pub const ORDERS: usize = 1 << 12;

/// The numbers a rule works on.
pub const NUMBERS: usize = 16;

/// The orders of one part.
pub const TOGETHER: usize = 16;

/// What one part is given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Orders {
    /// The numbers before its first order.
    pub numbers: [u64; NUMBERS],
    /// The orders.
    pub orders: [u64; TOGETHER],
    /// The word at hand of each.
    pub hands: [u64; TOGETHER],
}

impl Orders {
    /// The numbers after its last order.
    #[must_use]
    pub fn done(&self) -> [u64; NUMBERS] {
        let orders = self.orders.into_iter().zip(self.hands);
        orders.fold(self.numbers, |numbers, (order, hand)| {
            Self::one(numbers, order, hand)
        })
    }

    /// The numbers after `order`, with the word `hand`.
    fn one(mut numbers: [u64; NUMBERS], order: u64, hand: u64) -> [u64; NUMBERS] {
        // The program is the caller's secret: every number is read and written, and every kind of order done.
        let is = |number: usize, at: u32| !some(number as u64 ^ (order >> at) % NUMBERS as u64);
        let number = |at: u32| {
            let all = numbers.iter().enumerate();
            all.fold(0, |sum, (i, &number)| sum | number & is(i, at))
        };
        let a = number(3);
        let bit = |at: u32| (order >> at & 1).wrapping_neg();
        let b = choose(bit(15), order >> 16, choose(bit(16), hand, number(7)));
        let all = [
            a & b,
            a ^ b,
            a.wrapping_add(b),
            a.wrapping_sub(b),
            a << (b % 64),
            a >> (b % 64),
            u64::from(a < b) | u64::from(a == b) << 1,
            b,
        ];
        let made = (all.iter().zip(0..))
            .fold(0, |made, (&one, kind)| made | one & !some(order & 7 ^ kind));
        for (i, number) in numbers.iter_mut().enumerate() {
            *number = choose(is(i, 11), made, *number);
        }
        numbers
    }
}

type Word = Vec<Wire>;

/// `x` where `which` is set, else `y`.
fn pick(c: &mut Builder, which: Wire, x: &[Wire], y: &[Wire]) -> Word {
    x.iter().zip(y).map(|(&x, &y)| c.mux(which, x, y)).collect()
}

/// `a` moved by the low six bits of `b`, up or down.
fn moved(c: &mut Builder, a: &[Wire], b: &[Wire], up: bool) -> Word {
    (0..6).fold(a.to_vec(), |word, step| {
        let by = 1 << step;
        let next: Word = (0..64_usize)
            .map(|bit| {
                if up {
                    bit.checked_sub(by)
                } else {
                    Some(bit + by)
                }
            })
            .map(|from| from.and_then(|from| word.get(from)).copied())
            .map(|wire| wire.unwrap_or(Wire::ZERO))
            .collect();
        pick(c, b[step], &next, &word)
    })
}

/// The eight things an order may do with `a` and `b`, the one `which` names.
fn worked(c: &mut Builder, which: &[Wire], a: &[Wire], b: &[Wire]) -> Word {
    let (both, differ) = (c.and_word(a, b).to_vec(), c.xor_word(a, b).to_vec());
    let sum = c.wrapping_sum(&[a, b]).to_vec();
    // `a + !b + 1` over 65 bits: the difference, and above it whether there was none to borrow.
    let mut one = [Wire::ZERO; 65];
    one[0] = c.one();
    let not: Word = b
        .iter()
        .map(|&bit| c.not(bit))
        .chain([Wire::ZERO])
        .collect();
    let less = c
        .wrapping_sum(&[&[a, &[Wire::ZERO]].concat(), &not, &one])
        .to_vec();
    let mut compared = alloc::vec![Wire::ZERO; 64];
    let some = differ.iter().fold(Wire::ZERO, |some, &bit| c.or(some, bit));
    (compared[0], compared[1]) = (c.not(less[64]), c.not(some));
    let (up, down) = (moved(c, a, b, true), moved(c, a, b, false));
    let things = [
        both,
        differ,
        sum,
        less[..64].to_vec(),
        up,
        down,
        compared,
        b.to_vec(),
    ];
    let picked = which.iter().fold(things.to_vec(), |things, &bit| {
        things
            .chunks(2)
            .map(|two| pick(c, bit, &two[1], &two[0]))
            .collect()
    });
    picked.concat()
}

/// The numbers after `order`, with the word `hand`.
fn ordered(c: &mut Builder, numbers: &[Word], order: &[Wire], hand: &[Wire]) -> Vec<Word> {
    let number = |c: &mut Builder, by: &[Wire]| {
        let picked = by.iter().fold(numbers.to_vec(), |numbers, &bit| {
            numbers
                .chunks(2)
                .map(|two| pick(c, bit, &two[1], &two[0]))
                .collect()
        });
        picked.concat()
    };
    let (a, b) = (number(c, &order[3..7]), number(c, &order[7..11]));
    let own = [&order[16..], &[Wire::ZERO; 16]].concat();
    let b = pick(c, order[16], hand, &b);
    let b = pick(c, order[15], &own, &b);
    let made = worked(c, &order[..3], &a, &b);
    let after = numbers.iter().enumerate().map(|(at, old)| {
        let here = (0..4).fold(c.one(), |here, bit| {
            let is = order[11 + bit];
            let is = if at >> bit & 1 == 1 { is } else { c.not(is) };
            c.and(here, is)
        });
        pick(c, here, &made, old)
    });
    after.collect()
}

impl Gadget for Orders {
    /// The numbers, the orders, the words at hand.
    const INPUT_WORDS: usize = NUMBERS + 2 * TOGETHER;

    /// The numbers after the last order.
    type Output = [u64; NUMBERS];

    fn circuit() -> Circuit {
        let mut c = Builder::new(&[64; Self::INPUT_WORDS], &[64; NUMBERS]);
        let port = |c: &Builder, at: usize| c.input(at).to_vec();
        let mut numbers: Vec<Word> = (0..NUMBERS).map(|at| port(&c, at)).collect();
        for at in NUMBERS..NUMBERS + TOGETHER {
            let (order, hand) = (port(&c, at), port(&c, at + TOGETHER));
            numbers = ordered(&mut c, &numbers, &order, &hand);
        }
        for (bit, &wire) in numbers.iter().flatten().enumerate() {
            c.output(bit / 64, bit % 64, wire);
        }
        c.finish()
    }

    fn write_input(&self, words: &mut [u64]) {
        words[..NUMBERS].copy_from_slice(&self.numbers);
        words[NUMBERS..][..TOGETHER].copy_from_slice(&self.orders);
        words[NUMBERS + TOGETHER..].copy_from_slice(&self.hands);
    }

    fn decode_output(words: &[u64]) -> Self::Output {
        core::array::from_fn(|at| words[at])
    }

    fn write_output(output: &Self::Output, words: &mut [u64]) {
        words.copy_from_slice(output);
    }
}

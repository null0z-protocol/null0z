//! Numbers modulo ML-DSA's prime `q = 2^23 - 2^13 + 1` and its transform (FIPS 204, sections 7.5 and 7.6): the
//! arithmetic of the signature the coin's spend proof checks (spec: "Transaction and spend circuit", step 4).
//!
//! A number is 23 wires, low bit first, below `q` wherever this module made it. A port's word has those bits
//! and nothing above them: the rows of the other bits are empty, which holds them at zero.
//!
//! `2^23 = 2^13 - 1` modulo `q`, so the bits past the 23rd fold back as `hi * 2^13 - hi`; a few folds and one
//! subtraction of `q` bring any product below `q`.

use alloc::vec::Vec;

use super::Gadget;
use crate::circuit::{Builder, Circuit, Wire};

/// ML-DSA's prime.
pub const Q: u64 = 8_380_417;

/// Bits of a number below [`Q`].
pub const BITS: usize = 23;

/// Coefficients of a polynomial.
pub const N: usize = 256;

/// `x` at `width` bits: zeros added above, or bits dropped that the caller knows are zero.
pub(super) fn wide(x: &[Wire], width: usize) -> Vec<Wire> {
    (0..width)
        .map(|bit| x.get(bit).copied().unwrap_or(Wire::ZERO))
        .collect()
}

/// The sum of `operands` at `width` bits, which the caller knows it fits.
pub(super) fn sum(c: &mut Builder, operands: &[Vec<Wire>], width: usize) -> Vec<Wire> {
    let operands: Vec<Vec<Wire>> = operands.iter().map(|x| wide(x, width)).collect();
    let operands: Vec<&[Wire]> = operands.iter().map(Vec::as_slice).collect();
    c.wrapping_sum(&operands).to_vec()
}

/// `x` less `q` if it is not below `q`, for `x` of 24 bits below `2 q`.
fn settle(c: &mut Builder, x: &[Wire]) -> Vec<Wire> {
    // `x + 2^24 - q` carries into bit 24 exactly when `x >= q`.
    let less = sum(
        c,
        &[
            x.to_vec(),
            c.literal((1 << (BITS + 1)) - Q, BITS + 2).to_vec(),
        ],
        BITS + 2,
    );
    (0..BITS)
        .map(|bit| c.mux(less[BITS + 1], less[bit], x[bit]))
        .collect()
}

/// `x` modulo `q`, for `x` of any width.
pub fn reduce(c: &mut Builder, x: &[Wire]) -> Vec<Wire> {
    let mut x = wide(x, x.len().max(BITS + 1));
    // The last fold is of one bit, and leaves `x` below `2^23 + 2^13`.
    let mut last = false;
    while !last {
        last = x.len() == BITS + 1;
        let (lo, hi) = x.split_at(BITS);
        // `hi * (2^13 - 1)`, as `hi * 2^13 + !hi + 1` at its own width.
        let width = hi.len() + 13;
        let shifted: Vec<Wire> = core::iter::repeat_n(Wire::ZERO, 13)
            .chain(hi.iter().copied())
            .collect();
        let not: Vec<Wire> = wide(hi, width).iter().map(|&bit| c.not(bit)).collect();
        let folded = sum(c, &[shifted, not, c.literal(1, width).to_vec()], width);
        x = sum(c, &[lo.to_vec(), folded], width.max(BITS) + 1);
        x.truncate(x.len().max(BITS + 1));
    }
    settle(c, &x)
}

/// `x + y` modulo `q`.
pub fn add(c: &mut Builder, x: &[Wire], y: &[Wire]) -> Vec<Wire> {
    let both = sum(c, &[x.to_vec(), y.to_vec()], BITS + 1);
    settle(c, &both)
}

/// `x - y` modulo `q`.
pub fn sub(c: &mut Builder, x: &[Wire], y: &[Wire]) -> Vec<Wire> {
    // `x - y + q = x + !y + (q + 1 - 2^23)`, the last as a number of 25 bits that wraps.
    let not: Vec<Wire> = y.iter().map(|&bit| c.not(bit)).collect();
    let wrap = (1u64 << (BITS + 2)) + Q + 1 - (1 << BITS);
    let both = sum(
        c,
        &[x.to_vec(), not, c.literal(wrap, BITS + 2).to_vec()],
        BITS + 2,
    );
    settle(c, &both[..=BITS])
}

/// `x * y` as an integer of 46 bits.
fn product(c: &mut Builder, x: &[Wire], y: &[Wire]) -> Vec<Wire> {
    let rows: Vec<Vec<Wire>> = (0..BITS)
        .map(|at| {
            let row = x.iter().map(|&bit| c.and(bit, y[at]));
            core::iter::repeat_n(Wire::ZERO, at)
                .chain(row.collect::<Vec<_>>())
                .collect()
        })
        .collect();
    sum(c, &rows, 2 * BITS)
}

/// `x * y` modulo `q`.
pub fn mul(c: &mut Builder, x: &[Wire], y: &[Wire]) -> Vec<Wire> {
    let product = product(c, x, y);
    reduce(c, &product)
}

/// `x * by` modulo `q`, for a constant `by` below `q`: `x` moved to each digit of `by` written with digits 1,
/// 0 and -1 and no two beside each other, a third fewer than its set bits. A digit of -1 adds `!row + 1`.
pub fn scale(c: &mut Builder, x: &[Wire], by: u64) -> Vec<Wire> {
    let (width, mut rest, mut rows, mut minus) = (2 * BITS + 1, by, Vec::new(), 0);
    for at in 0..=BITS {
        if rest & 1 == 1 {
            let down = rest & 2 == 2;
            let row: Vec<Wire> = core::iter::repeat_n(Wire::ZERO, at)
                .chain(x.iter().copied())
                .collect();
            rows.push(if down {
                wide(&row, width).iter().map(|&bit| c.not(bit)).collect()
            } else {
                row
            });
            (minus, rest) = (
                minus + u64::from(down),
                if down { rest + 1 } else { rest - 1 },
            );
        }
        rest >>= 1;
    }
    rows.push(c.literal(minus, width).to_vec());
    let product = sum(c, &rows, width);
    reduce(c, &product[..2 * BITS])
}

/// `1753^(the bits of k reversed)` modulo `q`: FIPS 204's `zetas[k]`.
#[must_use]
pub fn zeta(k: usize) -> u64 {
    let power = (k as u8).reverse_bits();
    (0..power).fold(1, |zeta, _| zeta * 1753 % Q)
}

/// Butterflies in a copy of [`Steps`].
pub const STEPS: usize = 8;

/// `256^-1` modulo `q`: what the transform taken back ends by, which [`Row`] takes in instead.
pub const HALVED: u64 = 8_347_681;

/// A transform's butterflies in FIPS 204's order (algorithm 41, or 42 taken `back`): the two places of the
/// polynomial each reads and writes, and the root it multiplies by.
#[must_use]
pub fn butterflies(back: bool) -> Vec<(usize, usize, u64)> {
    let (mut steps, mut k) = (Vec::new(), if back { N } else { 0 });
    for layer in 0..8 {
        let len = if back { 1 << layer } else { 128 >> layer };
        for start in (0..N).step_by(2 * len) {
            k = if back { k - 1 } else { k + 1 };
            let by = if back { Q - zeta(k) } else { zeta(k) };
            steps.extend((start..start + len).map(|at| (at, at + len, by)));
        }
    }
    steps
}

/// Butterflies in a copy of [`Rooted`]: eight of each of the four layers whose roots are fewest.
pub const ROOTED: usize = 32;

/// Where butterfly `step` of a transform stands, its places `x` and `y`: whether in a copy of [`Rooted`], which
/// of the transform's copies, and where in the copy. A layer of sixteen places or more a block has eight roots
/// at most, and a copy of [`Rooted`] has every one of them; the other layers go to [`Steps`] in their order.
#[must_use]
pub const fn place(back: bool, step: usize, x: usize, y: usize) -> (bool, usize, usize) {
    let len = y - x;
    if len < 16 {
        let step = if back { step } else { step - 2 * N };
        return (false, step / STEPS, step % STEPS);
    }
    let (per, layer) = (len / 16, len.ilog2() as usize - 4);
    let layer = if back { layer } else { 3 - layer };
    let (block, within) = (x / (2 * len), x % (2 * len));
    (true, within / per, 8 * layer + block * per + within % per)
}

/// What a butterfly makes of two numbers and its root: `a + by b` and `a - by b`, or back, `a + b` and
/// `(a - b) by`.
#[must_use]
pub const fn butterfly(back: bool, [a, b, by]: [u64; 3]) -> [u64; 2] {
    if back {
        return [(a + b) % Q, (a + Q - b) % Q * by % Q];
    }
    let t = by * b % Q;
    [(a + t) % Q, (a + Q - t) % Q]
}

/// Eight butterflies of a transform, or of one taken back: for each, two numbers and the root.
///
/// A transform is 80 copies of two kinds and the links between them, not one circuit: who checks a proof walks
/// each kind's gates once, and a whole transform's are 580 thousand rows where these are a few thousand. In the
/// layers of many roots the root is an input for that, fixed by a link, at two and a half times the gates of a
/// root built in; the layers of few roots are [`Rooted`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Steps<const BACK: bool>(pub [[u64; 3]; STEPS]);

/// Butterflies of the transform.
pub type Fore = Steps<false>;
/// Butterflies of the transform taken back, without its last product by [`HALVED`].
pub type Back = Steps<true>;

impl<const BACK: bool> Gadget for Steps<BACK> {
    /// A word a number.
    const INPUT_WORDS: usize = 3 * STEPS;

    /// What each butterfly makes.
    type Output = [[u64; 2]; STEPS];

    fn circuit() -> Circuit {
        let mut c = Builder::new(&[BITS; 3 * STEPS], &[BITS; 2 * STEPS]);
        let mut out = Vec::new();
        for step in 0..STEPS {
            let [a, b, by] = core::array::from_fn(|port| c.input(3 * step + port).to_vec());
            if BACK {
                let less = sub(&mut c, &a, &b);
                out.extend([add(&mut c, &a, &b), mul(&mut c, &less, &by)]);
            } else {
                let t = mul(&mut c, &by, &b);
                out.extend([add(&mut c, &a, &t), sub(&mut c, &a, &t)]);
            }
        }
        outputs(&mut c, &out);
        c.finish()
    }

    fn write_input(&self, words: &mut [u64]) {
        words
            .iter_mut()
            .zip(self.0.iter().flatten())
            .for_each(|(word, &number)| *word = number);
    }

    fn decode_output(words: &[u64]) -> Self::Output {
        core::array::from_fn(|step| [words[2 * step], words[2 * step + 1]])
    }

    fn write_output(output: &Self::Output, words: &mut [u64]) {
        words
            .iter_mut()
            .zip(output.iter().flatten())
            .for_each(|(word, &number)| *word = number);
    }
}

/// Thirty-two butterflies with their roots built in, eight of each layer [`place`] gives this kind: for each,
/// two numbers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rooted<const BACK: bool>(pub [[u64; 2]; ROOTED]);

impl<const BACK: bool> Gadget for Rooted<BACK> {
    /// A word a number.
    const INPUT_WORDS: usize = 2 * ROOTED;

    /// What each butterfly makes.
    type Output = [[u64; 2]; ROOTED];

    fn circuit() -> Circuit {
        let mut c = Builder::new(&[BITS; 2 * ROOTED], &[BITS; 2 * ROOTED]);
        let mut out = alloc::vec![Vec::new(); 2 * ROOTED];
        for (step, (x, y, by)) in butterflies(BACK).into_iter().enumerate() {
            let (true, 0, at) = place(BACK, step, x, y) else {
                continue;
            };
            let [a, b] = core::array::from_fn(|port| c.input(2 * at + port).to_vec());
            (out[2 * at], out[2 * at + 1]) = if BACK {
                let less = sub(&mut c, &a, &b);
                (add(&mut c, &a, &b), scale(&mut c, &less, by))
            } else {
                let t = scale(&mut c, &b, by);
                (add(&mut c, &a, &t), sub(&mut c, &a, &t))
            };
        }
        outputs(&mut c, &out);
        c.finish()
    }

    fn write_input(&self, words: &mut [u64]) {
        words
            .iter_mut()
            .zip(self.0.iter().flatten())
            .for_each(|(word, &number)| *word = number);
    }

    fn decode_output(words: &[u64]) -> Self::Output {
        core::array::from_fn(|step| [words[2 * step], words[2 * step + 1]])
    }

    fn write_output(output: &Self::Output, words: &mut [u64]) {
        words
            .iter_mut()
            .zip(output.iter().flatten())
            .for_each(|(word, &number)| *word = number);
    }
}

/// The numbers of `numbers` as output ports, a word each.
pub(super) fn outputs(c: &mut Builder, numbers: &[Vec<Wire>]) {
    for (port, number) in numbers.iter().enumerate() {
        for (bit, &wire) in number.iter().enumerate() {
            c.output(port, bit, wire);
        }
    }
}

/// Columns of ML-DSA-87's matrix.
pub const L: usize = 7;

/// One coefficient of `A z - c t` in the transform's domain (FIPS 204, algorithm 8, line 9), times [`HALVED`]: a
/// row of the matrix and `z` at that coefficient, then the challenge's and the key's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Row {
    /// The matrix's row.
    pub a: [u64; L],
    /// The response.
    pub z: [u64; L],
    /// The challenge.
    pub c: u64,
    /// The key's `t1 * 2^13`.
    pub t: u64,
}

impl Gadget for Row {
    /// The row, the response, the challenge, the key.
    const INPUT_WORDS: usize = 2 * L + 2;

    /// `sum a z - c t` modulo `q`.
    type Output = u64;

    fn circuit() -> Circuit {
        let mut c = Builder::new(&[BITS; 2 * L + 2], &[BITS]);
        let ports: Vec<Vec<Wire>> = (0..2 * L + 2).map(|port| c.input(port).to_vec()).collect();
        let mut terms: Vec<Vec<Wire>> = (0..L)
            .map(|at| product(&mut c, &ports[at], &ports[L + at]))
            .collect();
        // Less `c t`, as `!(c t) + 1`, and `q * 2^23` more, which is above any `c t`: one sum, never below zero.
        let width = 2 * BITS + 4;
        let less = product(&mut c, &ports[2 * L], &ports[2 * L + 1]);
        terms.push(wide(&less, width).iter().map(|&bit| c.not(bit)).collect());
        terms.push(c.literal((Q << BITS) + 1, width).to_vec());
        let total = sum(&mut c, &terms, width);
        // By `256^-1`, which the transform taken back leaves to this.
        let out = reduce(&mut c, &total);
        let out = scale(&mut c, &out, HALVED);
        outputs(&mut c, &[out]);
        c.finish()
    }

    fn write_input(&self, words: &mut [u64]) {
        let numbers = self.a.into_iter().chain(self.z).chain([self.c, self.t]);
        for (word, number) in words.iter_mut().zip(numbers) {
            *word = number;
        }
    }

    fn decode_output(words: &[u64]) -> u64 {
        words[0]
    }

    fn write_output(output: &u64, words: &mut [u64]) {
        words[0] = *output;
    }
}

/// Two numbers below `q`, for the tests of the arithmetic.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Pair(pub u64, pub u64);

#[cfg(test)]
impl Gadget for Pair {
    const INPUT_WORDS: usize = 2;

    /// The sum, the difference, the product, and the first by 1753.
    type Output = [u64; 4];

    fn circuit() -> Circuit {
        let mut c = Builder::new(&[BITS; 2], &[BITS; 4]);
        let (x, y) = (c.input(0).to_vec(), c.input(1).to_vec());
        let out = [
            add(&mut c, &x, &y),
            sub(&mut c, &x, &y),
            mul(&mut c, &x, &y),
            scale(&mut c, &x, 1753),
        ];
        for (port, number) in out.iter().enumerate() {
            for (bit, &wire) in number.iter().enumerate() {
                c.output(port, bit, wire);
            }
        }
        c.finish()
    }

    fn write_input(&self, words: &mut [u64]) {
        words.copy_from_slice(&[self.0, self.1]);
    }

    fn decode_output(words: &[u64]) -> [u64; 4] {
        core::array::from_fn(|at| words[at])
    }

    fn write_output(output: &[u64; 4], words: &mut [u64]) {
        words.copy_from_slice(output);
    }
}

//! Values weighed by the powers of one challenge and summed: how who checks an opening takes a round's rows
//! into its claim, and their weights into the last one (the coin's `docs/recursion.md`, "The opening").
//!
//! With `c` the round's challenge, `e` the values and `shift` the powers already used:
//!
//! ```text
//!     sum = the sum over i of c^(shift + i) e[i] = c^shift (e[0] + c (e[1] + c (..)))
//! ```
//!
//! So a value after the first is one product in `GF(2^320)`, and `c^shift` a few more by squaring: thirteen
//! in `GF(2^64)` each ([`rounds::product`]). The sums are links.
//!
//! One sum is one instance. The challenge, the values and the sum are left free.

use alloc::vec;
use alloc::vec::Vec;
use core::ops::Range;

use p3_binary_field::{Poly64, Poly320};

use super::Gadget;
use super::mul64::Mul64;
use super::rounds::{self, Element, Hold, LIMBS};
use crate::Witness;
use crate::circuit::{Circuit, Part};
use crate::wiring::Link;

/// The products in `GF(2^64)` of a whole product.
const WHOLE: usize = 13;

/// The bits of `shift` below its first, from the top: a squaring each, and a product by the challenge where set.
fn steps(shift: usize) -> impl Iterator<Item = bool> {
    (0..shift.checked_ilog2().unwrap_or(0))
        .rev()
        .map(move |bit| shift >> bit & 1 == 1)
}

/// The copies of [`Mul64`] the sum of `values` values takes from power `shift` on, and the elements held: the
/// challenge, the values, and the sum.
///
/// # Panics
///
/// There is no value.
pub(super) fn copies(values: usize, shift: usize) -> [usize; 2] {
    assert!(values > 0, "a value");
    let power =
        steps(shift).map(|set| 1 + usize::from(set)).sum::<usize>() + usize::from(shift > 0);
    [WHOLE * (values - 1 + power), values + 2]
}

/// The circuit of `values` values summed from power `shift` on: the products, then the elements held.
///
/// # Panics
///
/// There is no value.
#[must_use]
pub fn circuit(values: usize, shift: usize) -> Circuit {
    let log = |copies: usize| copies.next_power_of_two().ilog2() as usize;
    let [products, held] = copies(values, shift);
    Circuit::composite(vec![
        (Mul64::circuit(), log(products.max(1))),
        (Hold::circuit(), log(held)),
    ])
}

/// The words of a sum's free values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Words {
    /// The challenge.
    pub challenge: Range<usize>,
    /// Each value.
    pub values: Vec<Range<usize>>,
    /// The sum.
    pub sum: Range<usize>,
}

/// Where the free values of `values` values summed are.
///
/// # Panics
///
/// The circuit is not [`circuit`]'s.
#[must_use]
pub fn words(circuit: &Circuit, values: usize) -> Words {
    words_at(&circuit.parts()[1], values)
}

/// [`words`] of a sum whose held elements are this part's first copies.
pub(super) fn words_at(held: &Part, values: usize) -> Words {
    let element = |copy: usize| held.word(copy, 0)..held.word(copy, LIMBS);
    Words {
        challenge: element(0),
        values: (1..=values).map(element).collect(),
        sum: element(values + 1),
    }
}

/// The links of `values` values summed from power `shift` on, an instance at `slot` of a block.
///
/// # Panics
///
/// The circuit is not [`circuit`]'s.
#[must_use]
pub fn links(circuit: &Circuit, slot: usize, values: usize, shift: usize) -> Vec<Link> {
    links_at(
        [&circuit.parts()[0], &circuit.parts()[1]],
        slot,
        values,
        shift,
    )
}

/// [`links`] of a sum whose products and held elements are these parts' first copies.
pub(super) fn links_at(
    [products, held]: [&Part; 2],
    slot: usize,
    values: usize,
    shift: usize,
) -> Vec<Link> {
    let free = words_at(held, values);
    let (mut links, mut at) = (Vec::new(), 0);
    let mut product = |x: &Element, y: &Element| {
        at += WHOLE;
        rounds::product(&mut links, slot, products, at - WHOLE, [x, y])
    };
    let challenge = rounds::held(&free.challenge);
    let mut sum = rounds::held(&free.values[values - 1]);
    for value in free.values[..values - 1].iter().rev() {
        sum = rounds::sum(&[&rounds::held(value), &product(&challenge, &sum)]);
    }
    if shift > 0 {
        let mut power = challenge.clone();
        for set in steps(shift) {
            power = product(&power, &power);
            if set {
                power = product(&power, &challenge);
            }
        }
        sum = product(&power, &sum);
    }
    let end = rounds::sum(&[&sum, &rounds::held(&free.sum)]);
    links.extend(end.into_iter().map(|words| rounds::zero(slot, words)));
    links
}

/// The witness of `values` summed under `challenge` from power `shift` on, and the sum.
///
/// # Panics
///
/// The circuit is not [`circuit`]'s of these values.
#[must_use]
pub fn witness(
    circuit: &Circuit,
    challenge: [u64; LIMBS],
    values: &[[u64; LIMBS]],
    shift: usize,
) -> (Witness, [u64; LIMBS]) {
    let (products, held): (&Part, &Part) = (&circuit.parts()[0], &circuit.parts()[1]);
    let (mut rows, holds, sum) = rows(challenge, values, shift);
    rows.resize(rows.len().max(1), Mul64::default());
    let made = [
        Mul64::witness(products.kind(), products.log_copies(), &rows, &rows[0]),
        Hold::witness(held.kind(), held.log_copies(), &holds, &holds[0]),
    ];
    (Witness::composite(circuit, &made), sum)
}

/// The products and the held elements of `values` summed under `challenge` from power `shift` on, and the sum.
///
/// # Panics
///
/// There is no value.
pub(super) fn rows(
    challenge: [u64; LIMBS],
    values: &[[u64; LIMBS]],
    shift: usize,
) -> (Vec<Mul64>, Vec<Hold>, [u64; LIMBS]) {
    let element = |limbs: [u64; LIMBS]| Poly320::new(limbs.map(Poly64::new));
    let limbs = |element: Poly320| element.coefficients().map(Poly64::to_bits);
    let mut rows = Vec::new();
    let mut product = |x: Poly320, y: Poly320| {
        rows.extend_from_slice(&Mul64::instances(limbs(x), limbs(y))[..WHOLE]);
        x * y
    };
    let c = element(challenge);
    let (last, rest) = values.split_last().expect("a value");
    let mut sum = element(*last);
    for &value in rest.iter().rev() {
        sum = element(value) + product(c, sum);
    }
    if shift > 0 {
        let mut power = c;
        for set in steps(shift) {
            power = product(power, power);
            if set {
                power = product(power, c);
            }
        }
        sum = product(power, sum);
    }
    let sum = limbs(sum);
    let holds = [&challenge]
        .into_iter()
        .chain(values)
        .chain([&sum])
        .map(|&of| Hold(of))
        .collect();
    (rows, holds, sum)
}

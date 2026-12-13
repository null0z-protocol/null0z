//! The weight of an out-of-domain point at the opening's folding point: what who checks an opening works out
//! at the end for the one value a round's commitment is asked outside its domain (the coin's
//! `docs/recursion.md`, "The opening").
//!
//! The transcript gives one element `x`; the point is its squarings, the last coordinate `x` itself. With `r`
//! the folding point:
//!
//! ```text
//!     p[n-1] = x,  p[i-1] = p[i]^2
//!     weight = the product over the coordinates of 1 + p + r
//! ```
//!
//! A squaring and a factor are each a product in `GF(2^320)`, thirteen in `GF(2^64)` ([`rounds::product`]).
//!
//! One point is one instance. The element, the folding point and the weight are left free.

use alloc::vec;
use alloc::vec::Vec;
use core::ops::Range;

use p3_binary_field::{Poly64, Poly320};
use p3_field::PrimeCharacteristicRing;

use super::Gadget;
use super::mul64::Mul64;
use super::rounds::{self, Hold, LIMBS};
use crate::Witness;
use crate::circuit::{Circuit, Part};
use crate::wiring::Link;

/// The products in `GF(2^64)` of a whole product.
const WHOLE: usize = 13;

/// The copies of [`Mul64`] a point of `variables` coordinates takes, and the elements held: the element, the
/// folding point's coordinates, the weight, and a one.
///
/// # Panics
///
/// There is no coordinate.
pub(super) const fn copies(variables: usize) -> [usize; 2] {
    assert!(variables > 0, "a coordinate");
    [WHOLE * 2 * (variables - 1), variables + 3]
}

/// The circuit of an out-of-domain point of `variables` coordinates weighed: the products, then the elements
/// held.
///
/// # Panics
///
/// There is no coordinate.
#[must_use]
pub fn circuit(variables: usize) -> Circuit {
    let log = |copies: usize| copies.next_power_of_two().ilog2() as usize;
    let [products, held] = copies(variables);
    Circuit::composite(vec![
        (Mul64::circuit(), log(products.max(1))),
        (Hold::circuit(), log(held)),
    ])
}

/// The words of a weight's free values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Words {
    /// The element the transcript gave.
    pub element: Range<usize>,
    /// Each coordinate of the folding point.
    pub at: Vec<Range<usize>>,
    /// The weight.
    pub weight: Range<usize>,
}

/// Where the free values of an out-of-domain point of `variables` coordinates weighed are.
///
/// # Panics
///
/// The circuit is not [`circuit`]'s.
#[must_use]
pub fn words(circuit: &Circuit, variables: usize) -> Words {
    words_at(&circuit.parts()[1], variables)
}

/// [`words`] of a point whose held elements are this part's first copies.
pub(super) fn words_at(held: &Part, variables: usize) -> Words {
    let element = |copy: usize| held.word(copy, 0)..held.word(copy, LIMBS);
    Words {
        element: element(0),
        at: (1..=variables).map(element).collect(),
        weight: element(variables + 1),
    }
}

/// The links of an out-of-domain point of `variables` coordinates weighed, an instance at `slot` of a block.
///
/// # Panics
///
/// The circuit is not [`circuit`]'s.
#[must_use]
pub fn links(circuit: &Circuit, slot: usize, variables: usize) -> Vec<Link> {
    links_at([&circuit.parts()[0], &circuit.parts()[1]], slot, variables)
}

/// [`links`] of a point whose products and held elements are these parts' first copies.
pub(super) fn links_at([products, held]: [&Part; 2], slot: usize, variables: usize) -> Vec<Link> {
    let free = words_at(held, variables);
    let one = held.word(variables + 2, 0)..held.word(variables + 2, LIMBS);
    let fixed = one.clone().zip([1, 0, 0, 0, 0]);
    let mut links: Vec<Link> = fixed
        .map(|(word, limb)| Link::fixed((slot, word), limb))
        .collect();
    let (one, mut coordinate, mut at) = (rounds::held(&one), rounds::held(&free.element), 0);
    let mut weight = None;
    // From the last coordinate, the element itself, back to the first.
    for r in free.at.iter().rev() {
        let factor = rounds::sum(&[&one, &coordinate, &rounds::held(r)]);
        weight = Some(match weight {
            None => factor,
            Some(so_far) => {
                at += 2 * WHOLE;
                coordinate = rounds::product(
                    &mut links,
                    slot,
                    products,
                    at - 2 * WHOLE,
                    [&coordinate, &coordinate],
                );
                let factor = rounds::sum(&[&one, &coordinate, &rounds::held(r)]);
                rounds::product(&mut links, slot, products, at - WHOLE, [&so_far, &factor])
            }
        });
    }
    let end = rounds::sum(&[&weight.expect("a coordinate"), &rounds::held(&free.weight)]);
    links.extend(end.into_iter().map(|words| rounds::zero(slot, words)));
    links
}

/// The witness of the point of `element` weighed at `at`, and its weight.
///
/// # Panics
///
/// The circuit is not [`circuit`]'s of this point.
#[must_use]
pub fn witness(
    circuit: &Circuit,
    element: [u64; LIMBS],
    at: &[[u64; LIMBS]],
) -> (Witness, [u64; LIMBS]) {
    let (products, held): (&Part, &Part) = (&circuit.parts()[0], &circuit.parts()[1]);
    let (mut rows, holds, weight) = rows(element, at);
    rows.resize(rows.len().max(1), Mul64::default());
    let made = [
        Mul64::witness(products.kind(), products.log_copies(), &rows, &rows[0]),
        Hold::witness(held.kind(), held.log_copies(), &holds, &holds[0]),
    ];
    (Witness::composite(circuit, &made), weight)
}

/// The products and the held elements of the point of `element` weighed at `at`, and its weight.
///
/// # Panics
///
/// There is no coordinate.
pub(super) fn rows(
    element: [u64; LIMBS],
    at: &[[u64; LIMBS]],
) -> (Vec<Mul64>, Vec<Hold>, [u64; LIMBS]) {
    let of = |limbs: [u64; LIMBS]| Poly320::new(limbs.map(Poly64::new));
    let limbs = |element: Poly320| element.coefficients().map(Poly64::to_bits);
    let mut rows = Vec::new();
    let mut product = |x: Poly320, y: Poly320| {
        rows.extend_from_slice(&Mul64::instances(limbs(x), limbs(y))[..WHOLE]);
        x * y
    };
    let (mut coordinate, mut weight) = (of(element), None);
    for &r in at.iter().rev() {
        weight = Some(match weight {
            None => Poly320::ONE + coordinate + of(r),
            Some(so_far) => {
                coordinate = product(coordinate, coordinate);
                product(so_far, Poly320::ONE + coordinate + of(r))
            }
        });
    }
    let weight = limbs(weight.expect("a coordinate"));
    let one = [1, 0, 0, 0, 0];
    let holds = [&element]
        .into_iter()
        .chain(at)
        .chain([&weight, &one])
        .map(|&of| Hold(of))
        .collect();
    (rows, holds, weight)
}

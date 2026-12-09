//! The check an opening closes on: the claim the last fold ends at is the weights' value at the folding
//! point by the value of the polynomial sent at the last fold's point (the coin's `docs/recursion.md`, "The
//! closing product").
//!
//! The polynomial is sent as its `2^n` values on the corners, elements of `GF(2^320)`, and the point has `n`
//! coordinates in the same field. The last coordinate takes neighbours first:
//!
//! ```text
//!     v'[i] = v[2i] + x (v[2i] + v[2i + 1])
//! ```
//!
//! A product is thirteen in `GF(2^64)` ([`Mul64`]); the sums are links. The polynomial, the point, the
//! weights' value and the claim are left free.

use alloc::vec::Vec;
use core::ops::Range;

use p3_binary_field::{Poly64, Poly320};

use super::mul64::{Mul64, SLOTS};
use super::rounds::{self, Element, Hold, LIMBS};
use crate::circuit::Part;
use crate::wiring::Link;

/// The copies of the products and of the elements held, for a polynomial of `variables` variables.
#[must_use]
pub const fn copies(variables: usize) -> [usize; 2] {
    [SLOTS << variables, (1 << variables) + variables + 2]
}

/// The words of the free values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Words {
    /// Each value of the polynomial.
    pub sent: Vec<Range<usize>>,
    /// Each coordinate of the point.
    pub point: Vec<Range<usize>>,
    /// The weights' value at the folding point.
    pub weights: Range<usize>,
    /// The claim.
    pub claim: Range<usize>,
}

/// Where the free values are, the elements held in the copies of `held`.
pub(super) fn words_at(held: &Part, variables: usize) -> Words {
    let element = |copy: usize| held.word(copy, 0)..held.word(copy, LIMBS);
    let values = 1 << variables;
    Words {
        sent: (0..values).map(element).collect(),
        point: (0..variables)
            .map(|coordinate| element(values + coordinate))
            .collect(),
        weights: element(values + variables),
        claim: element(values + variables + 1),
    }
}

/// The links of the check, an instance at `slot` of a block, in the copies of `products` and `held`.
pub(super) fn links_at([products, held]: [&Part; 2], slot: usize, variables: usize) -> Vec<Link> {
    let free = words_at(held, variables);
    let (mut links, mut at) = (Vec::new(), 0);
    let mut product = |links: &mut Vec<Link>, factors: [&Element; 2]| {
        at += SLOTS;
        rounds::product(links, slot, products, at - SLOTS, factors)
    };
    let mut values: Vec<Element> = free.sent.iter().map(rounds::held).collect();
    for coordinate in free.point.iter().rev().map(rounds::held) {
        values = (values.chunks(2))
            .map(|pair| {
                let by = product(
                    &mut links,
                    [&coordinate, &rounds::sum(&[&pair[0], &pair[1]])],
                );
                rounds::sum(&[&pair[0], &by])
            })
            .collect();
    }
    let claimed = product(&mut links, [&rounds::held(&free.weights), &values[0]]);
    let end = rounds::sum(&[&claimed, &rounds::held(&free.claim)]);
    links.extend(end.into_iter().map(|words| rounds::zero(slot, words)));
    links
}

/// The products and the elements held of the check, and the claim it closes on.
///
/// # Panics
///
/// The polynomial has not a value for each corner.
pub(super) fn rows(
    sent: &[[u64; LIMBS]],
    point: &[[u64; LIMBS]],
    weights: [u64; LIMBS],
) -> (Vec<Mul64>, Vec<Hold>, [u64; LIMBS]) {
    assert_eq!(sent.len(), 1 << point.len(), "a value for each corner");
    let element = |limbs: [u64; LIMBS]| Poly320::new(limbs.map(Poly64::new));
    let limbs = |element: Poly320| element.coefficients().map(Poly64::to_bits);
    let (mut products, mut values) = (Vec::new(), sent.to_vec());
    for &coordinate in point.iter().rev() {
        values = (values.chunks(2))
            .map(|pair| {
                let sum = limbs(element(pair[0]) + element(pair[1]));
                products.extend(Mul64::instances(coordinate, sum));
                limbs(element(pair[0]) + element(coordinate) * element(sum))
            })
            .collect();
    }
    products.extend(Mul64::instances(weights, values[0]));
    let claim = limbs(element(weights) * element(values[0]));
    let held = sent
        .iter()
        .chain(point)
        .chain(&[weights, claim])
        .map(|&of| Hold(of))
        .collect();
    (products, held, claim)
}

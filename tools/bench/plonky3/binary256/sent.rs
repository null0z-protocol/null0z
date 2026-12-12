//! The polynomial an opening sends whole at its end, worked out at the point a row stands for: what who
//! checks an opening does for each row of the last round, whose folded value it must equal (the coin's
//! `docs/recursion.md`, "The opening").
//!
//! The polynomial is sent as `2^n` elements of `GF(2^320)` and the point ([`stands`](super::stands)) has `n`
//! coordinates in `GF(2^64)`. The last coordinate takes neighbours first:
//!
//! ```text
//!     v'[i] = v[2i] + x v[2i + 1]
//! ```
//!
//! An element by a coordinate is five products in `GF(2^64)`, a limb each. The sums are links.
//!
//! One point is one instance. The elements, the point and the value are left free.

use alloc::vec;
use alloc::vec::Vec;
use core::ops::Range;

use p3_binary_field::{Poly64, Poly320};

use super::Gadget;
use super::mul64::Mul64;
use super::rounds::{self, Element, Hold, LIMBS};
use crate::Witness;
use crate::circuit::{Circuit, Part, Port};
use crate::wiring::Link;

/// The copies of [`Mul64`] a polynomial of `variables` variables takes at one point, and the elements held:
/// the polynomial's, and the value.
///
/// # Panics
///
/// There is no variable.
pub(super) const fn copies(variables: usize) -> [usize; 2] {
    assert!(variables > 0, "a variable");
    [LIMBS * ((1 << variables) - 1), (1 << variables) + 1]
}

/// The circuit of a polynomial of `variables` variables at one point: the products, then the elements held.
///
/// # Panics
///
/// There is no variable.
#[must_use]
pub fn circuit(variables: usize) -> Circuit {
    let log = |copies: usize| copies.next_power_of_two().ilog2() as usize;
    let [products, held] = copies(variables);
    Circuit::composite(vec![
        (Mul64::circuit(), log(products)),
        (Hold::circuit(), log(held)),
    ])
}

/// The words of the free values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Words {
    /// Each element of the polynomial.
    pub sent: Vec<Range<usize>>,
    /// Each coordinate of the point, a word.
    pub point: Vec<usize>,
    /// The polynomial's value at the point.
    pub value: Range<usize>,
}

/// Where the free values of a polynomial of `variables` variables at one point are.
///
/// # Panics
///
/// The circuit is not [`circuit`]'s.
#[must_use]
pub fn words(circuit: &Circuit, variables: usize) -> Words {
    words_at([&circuit.parts()[0], &circuit.parts()[1]], variables)
}

/// The word of port `port` of copy `copy` of the products.
fn word(products: &Part, copy: usize, port: Port) -> usize {
    products.word(copy, products.kind().port(port).expect("a product").start)
}

/// The first of the products that coordinate `coordinate` takes: the last coordinate's are first.
const fn first(variables: usize, coordinate: usize) -> usize {
    LIMBS * ((1 << variables) - (2 << coordinate))
}

/// [`words`] of a point whose products and held elements are these parts' first copies.
pub(super) fn words_at([products, held]: [&Part; 2], variables: usize) -> Words {
    let element = |copy: usize| held.word(copy, 0)..held.word(copy, LIMBS);
    Words {
        sent: (0..1 << variables).map(element).collect(),
        point: (0..variables)
            .map(|j| word(products, first(variables, j), Port::Input(1)))
            .collect(),
        value: element(1 << variables),
    }
}

/// The links of a polynomial of `variables` variables at one point, an instance at `slot` of a block.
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
    let free = words_at([products, held], variables);
    let mut links = Vec::new();
    let mut values: Vec<Element> = free.sent.iter().map(rounds::held).collect();
    for (j, &x) in free.point.iter().enumerate().rev() {
        let mut at = first(variables, j);
        values = (values.chunks(2))
            .map(|pair| {
                let by: Element = (0..LIMBS)
                    .map(|limb| vec![word(products, at + limb, Port::Output(0))])
                    .collect();
                for limb in 0..LIMBS {
                    let factor = pair[1][limb].iter().copied().chain([word(
                        products,
                        at + limb,
                        Port::Input(0),
                    )]);
                    links.push(rounds::zero(slot, factor.collect()));
                    let own = word(products, at + limb, Port::Input(1));
                    links.extend((own != x).then(|| Link::equal((slot, x), (slot, own))));
                }
                at += LIMBS;
                rounds::sum(&[&pair[0], &by])
            })
            .collect();
    }
    let end = rounds::sum(&[&values[0], &rounds::held(&free.value)]);
    links.extend(end.into_iter().map(|words| rounds::zero(slot, words)));
    links
}

/// The witness of the polynomial `sent` at `point`, and its value there.
///
/// # Panics
///
/// The circuit is not [`circuit`]'s of this polynomial, or it is not of `2^point.len()` elements.
#[must_use]
pub fn witness(circuit: &Circuit, sent: &[[u64; LIMBS]], point: &[u64]) -> (Witness, [u64; LIMBS]) {
    let (products, held): (&Part, &Part) = (&circuit.parts()[0], &circuit.parts()[1]);
    let (rows, holds, value) = rows(sent, point);
    let made = [
        Mul64::witness(products.kind(), products.log_copies(), &rows, &rows[0]),
        Hold::witness(held.kind(), held.log_copies(), &holds, &holds[0]),
    ];
    (Witness::composite(circuit, &made), value)
}

/// The products and the held elements of the polynomial `sent` at `point`, and its value there.
///
/// # Panics
///
/// The polynomial is not of `2^point.len()` elements.
pub(super) fn rows(sent: &[[u64; LIMBS]], point: &[u64]) -> (Vec<Mul64>, Vec<Hold>, [u64; LIMBS]) {
    assert_eq!(sent.len(), 1 << point.len(), "an element for each corner");
    let limbs = |element: Poly320| element.coefficients().map(Poly64::to_bits);
    let mut rows = Vec::new();
    let mut values: Vec<Poly320> = sent
        .iter()
        .map(|&of| Poly320::new(of.map(Poly64::new)))
        .collect();
    for &x in point.iter().rev() {
        values = (values.chunks(2))
            .map(|pair| {
                rows.extend(limbs(pair[1]).map(|limb| Mul64(limb, x)));
                pair[0] + pair[1] * Poly64::new(x)
            })
            .collect();
    }
    let value = limbs(values[0]);
    (
        rows,
        sent.iter().chain([&value]).map(|&of| Hold(of)).collect(),
        value,
    )
}

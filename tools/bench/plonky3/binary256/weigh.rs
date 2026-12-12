//! The weight of a point an opened row stands for, at the opening's folding point: what who checks an opening
//! works out for each row at the end, to weigh the row's value into the last claim (the coin's
//! `docs/recursion.md`, "The opening").
//!
//! With `p` the row's point ([`stands`](super::stands)), its coordinates in `GF(2^64)`, and `r` the folding
//! point, its coordinates in `GF(2^320)`:
//!
//! ```text
//!     weight = the product over the coordinates of 1 + r + r p
//! ```
//!
//! A coordinate of `r` by one of `p` is five products in `GF(2^64)`, a limb each; the product of the factors
//! is thirteen a factor after the first ([`rounds::product`]). The sums are links.
//!
//! One point is one instance. The point, the folding point and the weight are left free.

use alloc::vec;
use alloc::vec::Vec;
use core::ops::Range;

use p3_binary_field::{Poly64, Poly320};
use p3_field::PrimeCharacteristicRing;

use super::Gadget;
use super::mul64::Mul64;
use super::rounds::{self, Element, Hold, LIMBS};
use crate::Witness;
use crate::circuit::{Circuit, Part, Port};
use crate::wiring::Link;

/// The products in `GF(2^64)` of a whole product.
const WHOLE: usize = 13;

/// The copies of [`Mul64`] a point of `variables` coordinates takes, and the elements held: the folding
/// point's coordinates, the weight, and a one.
///
/// # Panics
///
/// There is no coordinate.
pub(super) const fn copies(variables: usize) -> [usize; 2] {
    assert!(variables > 0, "a coordinate");
    [LIMBS * variables + WHOLE * (variables - 1), variables + 2]
}

/// The circuit of a point of `variables` coordinates weighed: the products, then the elements held.
///
/// # Panics
///
/// There is no coordinate.
#[must_use]
pub fn circuit(variables: usize) -> Circuit {
    let log = |copies: usize| copies.next_power_of_two().ilog2() as usize;
    let [products, held] = copies(variables);
    Circuit::composite(vec![
        (Mul64::circuit(), log(products)),
        (Hold::circuit(), log(held)),
    ])
}

/// The words of a weight's free values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Words {
    /// Each coordinate of the point, a word.
    pub point: Vec<usize>,
    /// Each coordinate of the folding point.
    pub at: Vec<Range<usize>>,
    /// The weight.
    pub weight: Range<usize>,
}

/// Where the free values of a point of `variables` coordinates weighed are.
///
/// # Panics
///
/// The circuit is not [`circuit`]'s.
#[must_use]
pub fn words(circuit: &Circuit, variables: usize) -> Words {
    words_at([&circuit.parts()[0], &circuit.parts()[1]], variables)
}

/// The first of coordinate `j`'s products.
const fn first(j: usize) -> usize {
    if j == 0 {
        0
    } else {
        LIMBS + (LIMBS + WHOLE) * (j - 1)
    }
}

/// The word of port `port` of copy `copy` of the products.
fn word(products: &Part, copy: usize, port: Port) -> usize {
    products.word(copy, products.kind().port(port).expect("a product").start)
}

/// [`words`] of a point whose products and held elements are these parts' first copies.
pub(super) fn words_at([products, held]: [&Part; 2], variables: usize) -> Words {
    let element = |copy: usize| held.word(copy, 0)..held.word(copy, LIMBS);
    Words {
        point: (0..variables)
            .map(|j| word(products, first(j), Port::Input(1)))
            .collect(),
        at: (0..variables).map(element).collect(),
        weight: element(variables),
    }
}

/// The links of a point of `variables` coordinates weighed, an instance at `slot` of a block.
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
    let one = held.word(variables + 1, 0)..held.word(variables + 1, LIMBS);
    let mut links: Vec<Link> = (one.clone().zip([1, 0, 0, 0, 0]))
        .map(|(word, limb)| Link::fixed((slot, word), limb))
        .collect();
    let one = rounds::held(&one);
    let mut weight: Option<Element> = None;
    for (j, (&p, r)) in free.point.iter().zip(&free.at).enumerate() {
        // A coordinate's five products, then, after the first, the thirteen that take its factor into the weight.
        let (r, by) = (rounds::held(r), first(j));
        let limbs: Element = (0..LIMBS)
            .map(|limb| vec![word(products, by + limb, Port::Output(0))])
            .collect();
        for limb in 0..LIMBS {
            links.push(Link::equal(
                (slot, r[limb][0]),
                (slot, word(products, by + limb, Port::Input(0))),
            ));
            let own = word(products, by + limb, Port::Input(1));
            links.extend((own != p).then(|| Link::equal((slot, p), (slot, own))));
        }
        let factor = rounds::sum(&[&one, &r, &limbs]);
        weight = Some(match weight {
            None => factor,
            Some(so_far) => {
                rounds::product(&mut links, slot, products, by + LIMBS, [&so_far, &factor])
            }
        });
    }
    let end = rounds::sum(&[&weight.expect("a coordinate"), &rounds::held(&free.weight)]);
    links.extend(end.into_iter().map(|words| rounds::zero(slot, words)));
    links
}

/// The witness of one point weighed at `at`, and its weight.
///
/// # Panics
///
/// The circuit is not [`circuit`]'s of this point, or the two are not of as many coordinates.
#[must_use]
pub fn witness(circuit: &Circuit, point: &[u64], at: &[[u64; LIMBS]]) -> (Witness, [u64; LIMBS]) {
    let (products, held): (&Part, &Part) = (&circuit.parts()[0], &circuit.parts()[1]);
    let (rows, holds, weight) = rows(point, at);
    let made = [
        Mul64::witness(products.kind(), products.log_copies(), &rows, &rows[0]),
        Hold::witness(held.kind(), held.log_copies(), &holds, &holds[0]),
    ];
    (Witness::composite(circuit, &made), weight)
}

/// The products and the held elements of one point weighed at `at`, and its weight.
///
/// # Panics
///
/// The two are not of as many coordinates, or there is none.
pub(super) fn rows(point: &[u64], at: &[[u64; LIMBS]]) -> (Vec<Mul64>, Vec<Hold>, [u64; LIMBS]) {
    assert_eq!(point.len(), at.len(), "a coordinate of each");
    let element = |limbs: [u64; LIMBS]| Poly320::new(limbs.map(Poly64::new));
    let limbs = |element: Poly320| element.coefficients().map(Poly64::to_bits);
    let (mut rows, mut weight) = (Vec::new(), None);
    for (&p, &r) in point.iter().zip(at) {
        rows.extend(r.map(|limb| Mul64(limb, p)));
        let factor = Poly320::ONE + element(r) + element(r) * Poly64::new(p);
        weight = Some(match weight {
            None => factor,
            Some(so_far) => {
                rows.extend_from_slice(&Mul64::instances(limbs(so_far), limbs(factor))[..WHOLE]);
                so_far * factor
            }
        });
    }
    let weight = limbs(weight.expect("a coordinate"));
    let one = [1, 0, 0, 0, 0];
    (
        rows,
        at.iter()
            .chain([&weight, &one])
            .map(|&of| Hold(of))
            .collect(),
        weight,
    )
}

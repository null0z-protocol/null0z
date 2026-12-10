//! A row an opening shows, folded to its value: the row's multilinear extension at the round's folding point,
//! as who checks an opening works it out for each row (the coin's `docs/recursion.md`, "The opening").
//!
//! A row of `2^k` values and a point of `k` coordinates. The last coordinate folds neighbours first:
//!
//! ```text
//!     v'[i] = v[2i] + x (v[2i] + v[2i + 1])
//! ```
//!
//! and so on up to the first. A product is thirteen in `GF(2^64)` ([`Mul64`]) joined by links
//! ([`rounds::product`]). In the opening's first round the row is of 64-bit words, and the first fold's
//! products are a coordinate by a word: five products, a limb each.
//!
//! One row is one instance. The row, the point and the value are left free: what they must equal is the
//! caller's to wire.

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

/// The products in `GF(2^64)` of a whole product.
const WHOLE: usize = 13;

/// The copies of [`Mul64`] a row of `2^log_width` values takes, of words or of elements, and the elements held.
///
/// # Panics
///
/// The row is one value.
pub(super) const fn copies(log_width: usize, words: bool) -> [usize; 2] {
    assert!(log_width > 0, "a row to fold");
    let (first, rest) = (1 << (log_width - 1), (1 << (log_width - 1)) - 1);
    [
        (if words { LIMBS } else { WHOLE }) * first + WHOLE * rest,
        (1 << log_width) + log_width + 1,
    ]
}

/// The circuit of a row of `2^log_width` values folded: the products, then an element held for each value of
/// the row, each coordinate and the value. A row of `words` holds a word in each element's first limb.
///
/// # Panics
///
/// The row is one value.
#[must_use]
pub fn circuit(log_width: usize, words: bool) -> Circuit {
    let log = |copies: usize| copies.next_power_of_two().ilog2() as usize;
    let [products, held] = copies(log_width, words);
    Circuit::composite(vec![
        (Mul64::circuit(), log(products)),
        (Hold::circuit(), log(held)),
    ])
}

/// The words of a fold's free values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Words {
    /// Each value of the row: an element, or a word.
    pub row: Vec<Range<usize>>,
    /// Each coordinate of the point.
    pub point: Vec<Range<usize>>,
    /// The value the row folds to.
    pub value: Range<usize>,
}

/// Where the free values of a row of `2^log_width` values are.
///
/// # Panics
///
/// The circuit is not [`circuit`]'s.
#[must_use]
pub fn words(circuit: &Circuit, log_width: usize, words: bool) -> Words {
    words_at(&circuit.parts()[1], log_width, words)
}

/// [`words`] of a row whose held elements are this part's first copies.
pub(super) fn words_at(held: &Part, log_width: usize, words: bool) -> Words {
    let at = |copy: usize, limbs: usize| held.word(copy, 0)..held.word(copy, limbs);
    let width = 1 << log_width;
    Words {
        row: (0..width)
            .map(|value| at(value, if words { 1 } else { LIMBS }))
            .collect(),
        point: (0..log_width)
            .map(|coordinate| at(width + coordinate, LIMBS))
            .collect(),
        value: at(width + log_width, LIMBS),
    }
}

/// The links of a row of `2^log_width` values folded, an instance at `slot` of a block.
///
/// # Panics
///
/// The circuit is not [`circuit`]'s.
#[must_use]
pub fn links(circuit: &Circuit, slot: usize, log_width: usize, words: bool) -> Vec<Link> {
    links_at(
        [&circuit.parts()[0], &circuit.parts()[1]],
        slot,
        log_width,
        words,
    )
}

/// [`links`] of a row whose products and held elements are these parts' first copies.
pub(super) fn links_at(
    [products, held]: [&Part; 2],
    slot: usize,
    log_width: usize,
    words: bool,
) -> Vec<Link> {
    let free = words_at(held, log_width, words);
    let word = |copy: usize, port: Port| {
        products.word(copy, products.kind().port(port).expect("a product").start)
    };
    let mut links = Vec::new();
    // A word is an element whose other limbs are zero: the limbs of a row of words past the first are held zero.
    let mut row: Vec<Element> = (free.row.iter().enumerate())
        .map(|(value, of)| {
            let limbs = held.word(value, 0)..held.word(value, LIMBS);
            links.extend(
                limbs
                    .clone()
                    .skip(of.len())
                    .map(|word| Link::fixed((slot, word), 0)),
            );
            rounds::held(&limbs)
        })
        .collect();
    let mut at = 0;
    for (fold, coordinate) in free.point.iter().rev().enumerate() {
        let x = rounds::held(coordinate);
        row = (row.chunks(2))
            .map(|pair| {
                let both = rounds::sum(&[&pair[0], &pair[1]]);
                let by = if words && fold == 0 {
                    // A coordinate by a word: each limb of the coordinate by the word.
                    let limbs: Element = (0..LIMBS)
                        .map(|limb| vec![word(at + limb, Port::Output(0))])
                        .collect();
                    for limb in 0..LIMBS {
                        links.push(Link::equal(
                            (slot, x[limb][0]),
                            (slot, word(at + limb, Port::Input(0))),
                        ));
                        let of = both[0]
                            .iter()
                            .copied()
                            .chain([word(at + limb, Port::Input(1))]);
                        links.push(rounds::zero(slot, of.collect()));
                    }
                    at += LIMBS;
                    limbs
                } else {
                    at += WHOLE;
                    rounds::product(&mut links, slot, products, at - WHOLE, [&x, &both])
                };
                rounds::sum(&[&pair[0], &by])
            })
            .collect();
    }
    let end = rounds::sum(&[&row[0], &rounds::held(&free.value)]);
    links.extend(end.into_iter().map(|words| rounds::zero(slot, words)));
    links
}

/// The witness of one row folded at `point`, and its value. A row of `words` has a word in each value's first
/// limb and its other limbs zero.
///
/// # Panics
///
/// The circuit is not [`circuit`]'s of this row, or the row is not of `2^point.len()` values.
#[must_use]
pub fn witness(
    circuit: &Circuit,
    row: &[[u64; LIMBS]],
    point: &[[u64; LIMBS]],
    words: bool,
) -> (Witness, [u64; LIMBS]) {
    let (products, held): (&Part, &Part) = (&circuit.parts()[0], &circuit.parts()[1]);
    let (rows, holds, value) = rows(row, point, words);
    let made = [
        Mul64::witness(products.kind(), products.log_copies(), &rows, &rows[0]),
        Hold::witness(held.kind(), held.log_copies(), &holds, &holds[0]),
    ];
    (Witness::composite(circuit, &made), value)
}

/// The products and the held elements of one row folded at `point`, and its value.
///
/// # Panics
///
/// The row is not of `2^point.len()` values.
pub(super) fn rows(
    row: &[[u64; LIMBS]],
    point: &[[u64; LIMBS]],
    words: bool,
) -> (Vec<Mul64>, Vec<Hold>, [u64; LIMBS]) {
    assert_eq!(row.len(), 1 << point.len(), "a value for each corner");
    let element = |limbs: [u64; LIMBS]| Poly320::new(limbs.map(Poly64::new));
    let limbs = |element: Poly320| element.coefficients().map(Poly64::to_bits);
    let (mut rows, mut values) = (
        Vec::new(),
        row.iter().map(|&value| element(value)).collect::<Vec<_>>(),
    );
    for (fold, &x) in point.iter().rev().enumerate() {
        values = (values.chunks(2))
            .map(|pair| {
                let both = limbs(pair[0] + pair[1]);
                if words && fold == 0 {
                    rows.extend(x.map(|limb| Mul64(limb, both[0])));
                } else {
                    rows.extend_from_slice(&Mul64::instances(x, both)[..WHOLE]);
                }
                pair[0] + element(x) * element(both)
            })
            .collect();
    }
    let value = limbs(values[0]);
    let holds: Vec<Hold> = row
        .iter()
        .chain(point)
        .chain([&value])
        .map(|&of| Hold(of))
        .collect();
    (rows, holds, value)
}

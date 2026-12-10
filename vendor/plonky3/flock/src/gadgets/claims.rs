//! Several claims through the reduction before an opening, as who checks the opening takes them together
//! (`BitRingSwitchClaims::closing_weight`; the coin's `docs/recursion.md`, "What the whole verifier still
//! needs").
//!
//! Each claim has its own point and its own element sent; the folding point and the batching point are one
//! for all. With `lambda` the challenge the claims are weighed by:
//!
//! ```text
//!     weight = the sum over the claims of lambda^i weight_i
//!     sum    = the sum over the claims of lambda^i sum_i
//! ```
//!
//! A claim's weight is [`switch`]'s, a factor `1 + a ⊗ 1 + 1 ⊗ r` a coordinate. Where the claim's coordinate
//! `a` is fixed at 0 or 1 the factor is `1 ⊗ (1 + r)` or `1 ⊗ r`: a scalar, which leaves the product of the
//! others and scales its rows, and so the weight. So the reduction runs on the free coordinates alone, and
//! the fixed ones are a product each at the end:
//!
//! ```text
//!     weight_i = switch's weight on the free coordinates
//!                by the product over the fixed ones of r (fixed at 1) or 1 + r (fixed at 0)
//! ```
//!
//! A payment's proof is opened at three claims, two of them with ten of their 22 coordinates fixed.
//!
//! The folding point, `lambda`, the weight and the sum are left free, and each claim's own free values are
//! [`switch::Words`].

use alloc::vec::Vec;
use core::ops::Range;

use p3_binary_field::{Poly64, Poly320};

use super::Gadget;
use super::layout::{Layout, Rows, Run};
use super::mul64::Mul64;
use super::rounds::{self, Element, Hold, LIMBS};
use super::switch;
use crate::circuit::Part;
use crate::wiring::Link;

/// The products in `GF(2^64)` of one in the challenge field.
const WHOLE: usize = 13;

/// A coordinate of a claim's point: free, or fixed at a bit.
pub type Fixed = Option<bool>;

/// The runs of the claims: each claim's reduction, then the products and the elements held that join them.
#[derive(Clone, Debug)]
pub(super) struct Runs {
    claims: Vec<[Run; 3]>,
    products: Run,
    held: Run,
}

/// The parts of [`Runs`].
pub(super) struct Parts {
    claims: Vec<[Part; 3]>,
    products: Part,
    held: Part,
}

/// The coordinates of a claim that are free.
fn free(shape: &[Fixed]) -> impl Iterator<Item = usize> + '_ {
    (0..shape.len()).filter(|&at| shape[at].is_none())
}

/// The products that join the claims, each [`WHOLE`] copies: a claim's fixed coordinates multiplied and its
/// weight by them; each power of `lambda` after the first; a claim's weight and sum by its power.
fn products(shapes: &[Vec<Fixed>]) -> usize {
    let fixed = |shape: &Vec<Fixed>| shape.len() - free(shape).count();
    let joined = shapes.len().saturating_sub(2) + 2 * (shapes.len() - 1);
    shapes.iter().map(fixed).sum::<usize>() + joined
}

/// The runs of claims of these shapes, each shape a coordinate of the folding point.
///
/// # Panics
///
/// There is no claim, the shapes are not of one length, or a claim has no free coordinate.
pub(super) fn take(layout: &mut Layout, shapes: &[Vec<Fixed>]) -> Runs {
    assert!(
        shapes.iter().all(|shape| shape.len() == shapes[0].len()),
        "a coordinate of each claim for each of the folding point"
    );
    let claims = shapes
        .iter()
        .map(|shape| switch::take(layout, free(shape).count()))
        .collect();
    Runs {
        claims,
        products: layout.take("mul64", Mul64::circuit, WHOLE * products(shapes)),
        held: layout.take("hold", Hold::circuit, shapes[0].len() + 4),
    }
}

/// The parts the runs came to stand in.
pub(super) fn parts(layout: &Layout, circuit: &crate::Circuit, runs: &Runs) -> Parts {
    Parts {
        claims: (runs.claims.iter())
            .map(|claim| claim.map(|run| layout.part(circuit, run)))
            .collect(),
        products: layout.part(circuit, runs.products),
        held: layout.part(circuit, runs.held),
    }
}

/// The words of the free values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Words {
    /// Each coordinate of the folding point.
    pub folding: Vec<Range<usize>>,
    /// The challenge the claims are weighed by.
    pub lambda: Range<usize>,
    /// The weight of all the claims.
    pub weight: Range<usize>,
    /// The sum the opening starts from.
    pub sum: Range<usize>,
    /// Each claim's own: its point's free coordinates, the element sent, the bits' weights, its value. The
    /// batching point is the first claim's.
    pub claims: Vec<switch::Words>,
}

/// Where the free values are.
pub(super) fn words_at(parts: &Parts, shapes: &[Vec<Fixed>]) -> Words {
    let element = |copy: usize| parts.held.word(copy, 0)..parts.held.word(copy, LIMBS);
    let n = shapes[0].len();
    Words {
        folding: (1..=n).map(element).collect(),
        lambda: element(n + 1),
        weight: element(n + 2),
        sum: element(n + 3),
        claims: (parts.claims.iter().zip(shapes))
            .map(|([_, held, turns], shape)| switch::words_at([held, turns], free(shape).count()))
            .collect(),
    }
}

/// The links of the claims, an instance at `slot` of a block.
pub(super) fn links_at(parts: &Parts, slot: usize, shapes: &[Vec<Fixed>]) -> Vec<Link> {
    let words = words_at(parts, shapes);
    let (mut links, mut at) = (Vec::new(), 0);
    let mut product = |links: &mut Vec<Link>, factors: [&Element; 2]| {
        at += WHOLE;
        rounds::product(links, slot, &parts.products, at - WHOLE, factors)
    };
    let same = |links: &mut Vec<Link>, a: &Range<usize>, b: &Range<usize>| {
        links.extend((a.clone().zip(b.clone())).map(|(a, b)| Link::equal((slot, a), (slot, b))));
    };
    // The one: the first element held, its first word one.
    let one = parts.held.word(0, 0)..parts.held.word(0, LIMBS);
    links.extend(
        (one.clone().enumerate())
            .map(|(limb, word)| Link::fixed((slot, word), u64::from(limb == 0))),
    );
    let (one, lambda) = (rounds::held(&one), rounds::held(&words.lambda));
    let folding: Vec<Element> = words.folding.iter().map(rounds::held).collect();
    let (mut weights, mut sums, mut power) = (Vec::new(), Vec::new(), None::<Element>);
    for (i, ((claim, own), shape)) in parts
        .claims
        .iter()
        .zip(&words.claims)
        .zip(shapes)
        .enumerate()
    {
        let [products, held, turns] = claim;
        links.extend(switch::links_at(
            [products, held, turns],
            slot,
            free(shape).count(),
        ));
        // The claim's folding coordinates are the folding point's at its free ones, and its batching point
        // the first claim's.
        for (within, of) in own.folding.iter().zip(free(shape)) {
            same(&mut links, within, &words.folding[of]);
        }
        for (within, first) in own.batching.iter().zip(&words.claims[0].batching) {
            if i > 0 {
                same(&mut links, within, first);
            }
        }
        // Its weight by each fixed coordinate's scalar.
        let mut weight = rounds::held(&own.weight);
        for (of, bit) in shape
            .iter()
            .enumerate()
            .filter_map(|(of, &bit)| Some((of, bit?)))
        {
            let scalar = if bit {
                folding[of].clone()
            } else {
                rounds::sum(&[&one, &folding[of]])
            };
            weight = product(&mut links, [&scalar, &weight]);
        }
        // Then it and its sum by the claim's power of `lambda`.
        power = match (i, power) {
            (0, _) => None,
            (_, None) => Some(lambda.clone()),
            (_, Some(last)) => Some(product(&mut links, [&last, &lambda])),
        };
        let sum = rounds::held(&own.sum);
        match &power {
            None => (weights.push(weight), sums.push(sum)),
            Some(power) => (
                weights.push(product(&mut links, [power, &weight])),
                sums.push(product(&mut links, [power, &sum])),
            ),
        };
    }
    for (terms, end) in [(&weights, &words.weight), (&sums, &words.sum)] {
        let end = rounds::held(end);
        let all: Vec<&Element> = terms.iter().chain([&end]).collect();
        links.extend(
            rounds::sum(&all)
                .into_iter()
                .map(|words| rounds::zero(slot, words)),
        );
    }
    links
}

/// What the claims' rows are made from: for each claim its whole point (a fixed coordinate's value is not
/// read), the element sent and the bits' weights.
pub(super) type Given<'a> = (&'a [[u64; LIMBS]], &'a [u64], &'a [[u64; LIMBS]]);

/// The rows of every claim and of what joins them, and what they come to: the weight, the sum, and each
/// claim's value.
pub(super) struct Made {
    claims: Vec<(Vec<Mul64>, Vec<Hold>, Vec<Vec<u64>>)>,
    products: Vec<Mul64>,
    held: Vec<Hold>,
    /// The weight of all the claims at the folding point.
    pub weight: [u64; LIMBS],
    /// The sum the opening starts from.
    pub sum: [u64; LIMBS],
    /// Each claim's value.
    pub values: Vec<[u64; LIMBS]>,
}

/// The rows of claims of `shapes` at these points.
///
/// # Panics
///
/// A claim's point is not of the folding point's length, or as [`switch::rows`].
pub(super) fn rows(
    shapes: &[Vec<Fixed>],
    given: &[Given<'_>],
    folding: &[[u64; LIMBS]],
    batching: &[[u64; LIMBS]],
    lambda: [u64; LIMBS],
) -> Made {
    let element = |limbs: [u64; LIMBS]| Poly320::new(limbs.map(Poly64::new));
    let limbs = |element: Poly320| element.coefficients().map(Poly64::to_bits);
    let add = |a: [u64; LIMBS], b: [u64; LIMBS]| core::array::from_fn(|limb| a[limb] ^ b[limb]);
    let one = [1, 0, 0, 0, 0];
    let mut products = Vec::new();
    let mut product = |a: [u64; LIMBS], b: [u64; LIMBS]| {
        products.extend_from_slice(&Mul64::instances(a, b)[..WHOLE]);
        limbs(element(a) * element(b))
    };
    let (mut claims, mut values, mut power) = (Vec::new(), Vec::new(), None::<[u64; LIMBS]>);
    let (mut weight, mut sum) = ([0; LIMBS], [0; LIMBS]);
    for (i, (shape, &(point, sent, low))) in shapes.iter().zip(given).enumerate() {
        assert_eq!(
            point.len(),
            folding.len(),
            "a coordinate of the point for each of the folding point"
        );
        let pick = |of: &[[u64; LIMBS]]| free(shape).map(|at| of[at]).collect::<Vec<_>>();
        let (made, held, turns, [mut own, value, part]) =
            switch::rows(&pick(point), &pick(folding), batching, sent, low);
        claims.push((made, held, turns));
        values.push(value);
        for (of, bit) in shape
            .iter()
            .enumerate()
            .filter_map(|(of, &bit)| Some((of, bit?)))
        {
            let scalar = if bit {
                folding[of]
            } else {
                add(one, folding[of])
            };
            own = product(scalar, own);
        }
        power = match (i, power) {
            (0, _) => None,
            (_, None) => Some(lambda),
            (_, Some(last)) => Some(product(last, lambda)),
        };
        let (own, part) = match power {
            None => (own, part),
            Some(power) => (product(power, own), product(power, part)),
        };
        (weight, sum) = (add(weight, own), add(sum, part));
    }
    let held = [one]
        .into_iter()
        .chain(folding.iter().copied())
        .chain([lambda, weight, sum]);
    Made {
        claims,
        products,
        held: held.map(Hold).collect(),
        weight,
        sum,
        values,
    }
}

/// The claims' rows put in their runs.
pub(super) fn put(rows: &mut Rows, runs: &Runs, made: Made) {
    for (run, claim) in runs.claims.iter().zip(made.claims) {
        switch::put(rows, *run, claim);
    }
    rows.put_all(runs.products, &made.products);
    rows.put_all(runs.held, &made.held);
}

//! The weight the reduction before an opening leaves, at the opening's folding point: what who checks an
//! opening works out once at the end, to close the first fold's claim (the coin's `docs/recursion.md`, "The
//! reduction before the opening").
//!
//! The commitment packs bits into words, and a claim about the bits at a point `a` becomes a sum against a
//! weight over the words. With `r` the folding point, `c` the batching point and `row u` the rows of an
//! element of the field tensored with itself, a matrix of bits:
//!
//! ```text
//!     E      = the product over the coordinates of 1 + a ⊗ 1 + 1 ⊗ r
//!     weight = the sum over u of eq(c, u) row u of E
//! ```
//!
//! A factor scales the rows by `1 + r` and adds the element with its columns scaled by `a`: 320 products
//! each, the columns read by turning the matrix, 64 bits square at a time, which is a kind of no gates. The first factor is known
//! without a product: `a`'s bits a row each, and `1 + r` on the first row.
//!
//! The reduction's two sums are here too. It sends an element of the field tensored with the words' field, a
//! 320 by 64 matrix of bits, whose columns are the bits' planes at the point and whose rows the opening sums:
//!
//! ```text
//!     value = the sum over v of low(v) column v       low: the weights of a word's 64 bits
//!     sum   = the sum over u of eq(c, u) row u        what the opening's first folds start from
//! ```
//!
//! 64 products, and 320 of an element by a word, five in `GF(2^64)` each.
//!
//! The points, the element sent, the bits' weights, the value, the sum and the weight are left free.

use alloc::vec;
use alloc::vec::Vec;
use core::ops::Range;

use p3_binary_field::{Poly64, Poly320};

use super::Gadget;
use super::layout::{Layout, Rows, Run};
use super::mul64::Mul64;
use super::rounds::{self, Element, Hold, LIMBS};
use crate::circuit::{Builder, Circuit, Part, Port};
use crate::wiring::Link;

/// The bits of an element: the matrix's side.
pub const BITS: usize = 64 * LIMBS;

/// The coordinates of the batching point: enough for a row each.
pub const BATCH: usize = BITS.next_power_of_two().ilog2() as usize;

/// The products in `GF(2^64)` of one in the challenge field.
const WHOLE: usize = 13;

/// A square of a matrix of bits turned: 64 words in, and out the words whose bit `i` is bit `j` of word `i`. A
/// matrix of [`BITS`] elements is a square for each limb in and each limb out ([`TURNS`]): the elements whose
/// number is in limb `l`, their limb `m`, turn to the limb `l` of the elements whose number is in limb `m`.
#[must_use]
pub fn turner() -> Circuit {
    let mut c = Builder::new(&[64 * 64], &[64 * 64]);
    let input = c.input(0).to_vec();
    for j in 0..64 {
        for i in 0..64 {
            c.output(0, 64 * j + i, input[64 * i + j]);
        }
    }
    c.finish()
}

/// The squares of a matrix.
const TURNS: usize = LIMBS * LIMBS;

/// A matrix turned.
fn turned(rows: &[[u64; LIMBS]]) -> Vec<[u64; LIMBS]> {
    let bit = |of: &[u64; LIMBS], at: usize| of[at / 64] >> (at % 64) & 1;
    let column = |v: usize| {
        let mut made = [0; LIMBS];
        (0..BITS).for_each(|u| made[u / 64] |= bit(&rows[u], v) << (u % 64));
        made
    };
    (0..BITS).map(column).collect()
}

/// The table entries of each level of `eq` of the batching point that the first [`BITS`] of the last need.
fn needed(level: usize) -> usize {
    BITS.div_ceil(1 << (BATCH - level))
}

/// The copies of the products, the elements held and the squares turned, for a point of `variables`
/// coordinates.
///
/// # Panics
///
/// There is no coordinate.
#[must_use]
pub fn copies(variables: usize) -> [usize; 3] {
    let [products, held, turns] = weight_copies(variables);
    [
        products + WHOLE * 64 + LIMBS * BITS,
        held + 64 + 2,
        turns + LIMBS,
    ]
}

/// [`copies`] of the weight alone: the sums' come after.
fn weight_copies(variables: usize) -> [usize; 3] {
    let table: usize = (2..=BATCH).map(needed).sum();
    let products: usize = (2..=BATCH).map(|level| needed(level).div_ceil(2)).sum();
    [
        WHOLE * (products + 2 * BITS * (variables - 1) + BITS),
        2 + 2 * variables + BATCH + table,
        TURNS * (2 * variables - 1),
    ]
}

/// The runs of the weight: the products, the elements held, the squares turned.
pub(super) fn take(layout: &mut Layout, variables: usize) -> [Run; 3] {
    let [products, held, turns] = copies(variables);
    [
        layout.take("mul64", Mul64::circuit, products),
        layout.take("hold", Hold::circuit, held),
        layout.take("turn", turner, turns),
    ]
}

/// The words of the free values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Words {
    /// Each coordinate of the claim's point.
    pub point: Vec<Range<usize>>,
    /// Each coordinate of the folding point.
    pub folding: Vec<Range<usize>>,
    /// Each coordinate of the batching point.
    pub batching: Vec<Range<usize>>,
    /// The weight.
    pub weight: Range<usize>,
    /// Each row of the element sent, a word.
    pub sent: Vec<usize>,
    /// The weight of each bit of a word.
    pub low: Vec<Range<usize>>,
    /// The value claimed at the point.
    pub value: Range<usize>,
    /// The sum the opening starts from.
    pub sum: Range<usize>,
}

/// Where the free values are: the elements held in the copies of `held`, after the one, which is the first;
/// and the element sent in the squares of `turns`.
pub(super) fn words_at([held, turns]: [&Part; 2], variables: usize) -> Words {
    let element = |copy: usize| held.word(copy, 0)..held.word(copy, LIMBS);
    let run = |from: usize, count: usize| (from..from + count).map(element).collect();
    let [_, after, squares] = weight_copies(variables);
    let first = turns.kind().port(Port::Input(0)).expect("a turn").start;
    Words {
        point: run(1, variables),
        folding: run(1 + variables, variables),
        batching: run(1 + 2 * variables, BATCH),
        weight: element(1 + 2 * variables + BATCH),
        sent: (0..BITS)
            .map(|row| turns.word(squares + row / 64, first + row % 64))
            .collect(),
        low: run(after, 64),
        value: element(after + 64),
        sum: element(after + 65),
    }
}

/// The links of the weight, an instance at `slot` of a block, in the copies of `products`, `held` and `turns`.
pub(super) fn links_at(
    [products, held, turns]: [&Part; 3],
    slot: usize,
    variables: usize,
) -> Vec<Link> {
    let free = words_at([held, turns], variables);
    let element =
        |copy: usize| (held.word(copy, 0)..held.word(copy, LIMBS)).collect::<Vec<usize>>();
    let (mut links, mut at, mut holds) = (Vec::new(), 0, 2 + 2 * variables + BATCH);
    let mut product = |links: &mut Vec<Link>, factors: [&Element; 2]| {
        at += WHOLE;
        rounds::product(links, slot, products, at - WHOLE, factors)
    };
    // An element put in words of its own: the words and it sum to zero.
    let own = |words: &[usize]| -> Element { words.iter().map(|&word| vec![word]).collect() };
    let put =
        |links: &mut Vec<Link>, of: &Element, words: &[usize]| -> Element {
            let each = of.iter().zip(words);
            links.extend(each.map(|(limb, &word)| {
                rounds::zero(slot, limb.iter().copied().chain([word]).collect())
            }));
            own(words)
        };
    let mut hold = |links: &mut Vec<Link>, of: &Element| {
        holds += 1;
        put(links, of, &element(holds - 1))
    };
    // The one: an element held, its first word one.
    let one = own(&element(0));
    links.extend(
        element(0)
            .into_iter()
            .enumerate()
            .map(|(limb, word)| Link::fixed((slot, word), u64::from(limb == 0))),
    );
    // `eq` of the batching point, a level a coordinate: the odd entry the parent by the coordinate, the even
    // one the parent less the odd.
    let batching: Vec<Element> = free.batching.iter().map(rounds::held).collect();
    let mut table = vec![rounds::sum(&[&one, &batching[0]]), batching[0].clone()];
    for level in 2..=BATCH {
        let odd: Vec<Element> = (0..needed(level).div_ceil(2))
            .map(|parent| product(&mut links, [&table[parent], &batching[level - 1]]))
            .collect();
        table = (0..needed(level))
            .map(|entry| match entry % 2 {
                1 => hold(&mut links, &odd[entry / 2]),
                _ => hold(
                    &mut links,
                    &rounds::sum(&[&table[entry / 2], &odd[entry / 2]]),
                ),
            })
            .collect();
    }
    // A matrix's elements, each its limbs' words: a turn's squares in and out.
    let side = |turn: usize, port: Port| -> Vec<Vec<usize>> {
        let first = turns.kind().port(port).expect("a turn").start;
        let word = |of: usize, limb: usize| match port {
            Port::Input(_) => turns.word(TURNS * turn + LIMBS * (of / 64) + limb, first + of % 64),
            Port::Output(_) => turns.word(TURNS * turn + LIMBS * limb + of / 64, first + of % 64),
        };
        (0..BITS)
            .map(|of| (0..LIMBS).map(|limb| word(of, limb)).collect())
            .collect()
    };
    let point: Vec<Element> = free.point.iter().map(rounds::held).collect();
    let folding: Vec<Element> = free.folding.iter().map(rounds::held).collect();
    // The first factor: the columns are the point's coordinate and then nothing, turned to rows; the first row
    // has one and the folding point's coordinate besides.
    let columns = side(0, Port::Input(0));
    put(&mut links, &point[0], &columns[0]);
    links.extend(
        columns[1..]
            .iter()
            .flatten()
            .map(|&word| Link::fixed((slot, word), 0)),
    );
    let mut rows: Vec<Element> = side(0, Port::Output(0))
        .iter()
        .map(|words| own(words))
        .collect();
    rows[0] = rounds::sum(&[&rows[0], &one, &folding[0]]);
    for factor in 1..variables {
        let (turn, back) = (2 * factor - 1, 2 * factor);
        let within = side(turn, Port::Input(0));
        let held: Vec<Element> = rows
            .iter()
            .zip(&within)
            .map(|(row, words)| put(&mut links, row, words))
            .collect();
        let scaled: Vec<Element> = held
            .iter()
            .map(|row| product(&mut links, [&folding[factor], row]))
            .collect();
        for (column, words) in side(turn, Port::Output(0))
            .iter()
            .zip(side(back, Port::Input(0)))
        {
            let by = product(&mut links, [&point[factor], &own(column)]);
            put(&mut links, &by, &words);
        }
        let added = side(back, Port::Output(0));
        rows = (0..BITS)
            .map(|u| rounds::sum(&[&held[u], &scaled[u], &own(&added[u])]))
            .collect();
    }
    let terms: Vec<Element> = rows
        .iter()
        .zip(&table)
        .map(|(row, by)| product(&mut links, [by, row]))
        .collect();
    let mut end: Vec<&Element> = terms.iter().collect();
    let weight = rounds::held(&free.weight);
    end.push(&weight);
    links.extend(
        rounds::sum(&end)
            .into_iter()
            .map(|words| rounds::zero(slot, words)),
    );
    // The element sent: its columns, the rows' squares turned, by the bits' weights are the value.
    let squares = weight_copies(variables)[2];
    let out = turns.kind().port(Port::Output(0)).expect("a turn").start;
    let column = |v: usize| -> Element {
        (0..LIMBS)
            .map(|limb| vec![turns.word(squares + limb, out + v)])
            .collect()
    };
    let planes: Vec<Element> = (free.low.iter().enumerate())
        .map(|(v, low)| product(&mut links, [&rounds::held(low), &column(v)]))
        .collect();
    let value = rounds::held(&free.value);
    let all: Vec<&Element> = planes.iter().chain([&value]).collect();
    links.extend(
        rounds::sum(&all)
            .into_iter()
            .map(|words| rounds::zero(slot, words)),
    );
    // Its rows by `eq` of the batching point are the sum: a limb of the table's entry by the row's word.
    let word = |copy: usize, port: Port| {
        products.word(copy, products.kind().port(port).expect("a product").start)
    };
    for limb in 0..LIMBS {
        let mut sum = vec![free.sum.start + limb];
        for (row, entry) in table.iter().enumerate() {
            let copy = at + LIMBS * row + limb;
            links.push(Link::equal(
                (slot, entry[limb][0]),
                (slot, word(copy, Port::Input(0))),
            ));
            links.push(Link::equal(
                (slot, free.sent[row]),
                (slot, word(copy, Port::Input(1))),
            ));
            sum.push(word(copy, Port::Output(0)));
        }
        links.push(rounds::zero(slot, sum));
    }
    links
}

/// The products, the elements held and the squares turned, and what they come to: the weight, the value and
/// the sum.
///
/// # Panics
///
/// The points are not of one length, the batching point is not of [`BATCH`] coordinates, or the element sent
/// is not of [`BITS`] rows and the bits' weights 64.
pub(super) fn rows(
    point: &[[u64; LIMBS]],
    folding: &[[u64; LIMBS]],
    batching: &[[u64; LIMBS]],
    sent: &[u64],
    low: &[[u64; LIMBS]],
) -> (Vec<Mul64>, Vec<Hold>, Vec<Vec<u64>>, [[u64; LIMBS]; 3]) {
    assert_eq!(
        (sent.len(), low.len()),
        (BITS, 64),
        "a row for each bit of an element, a weight for each of a word"
    );
    assert_eq!(
        point.len(),
        folding.len(),
        "a coordinate of each for a factor"
    );
    assert_eq!(
        batching.len(),
        BATCH,
        "a batching coordinate for each bit of a row's number"
    );
    let element = |limbs: [u64; LIMBS]| Poly320::new(limbs.map(Poly64::new));
    let limbs = |element: Poly320| element.coefficients().map(Poly64::to_bits);
    let (mut products, mut later, mut turns) = (Vec::new(), Vec::new(), Vec::new());
    let mut product = |a: [u64; LIMBS], b: [u64; LIMBS]| {
        products.extend_from_slice(&Mul64::instances(a, b)[..WHOLE]);
        limbs(element(a) * element(b))
    };
    let add = |a: [u64; LIMBS], b: [u64; LIMBS]| core::array::from_fn(|limb| a[limb] ^ b[limb]);
    let one = [1, 0, 0, 0, 0];
    let mut table = vec![add(one, batching[0]), batching[0]];
    for level in 2..=BATCH {
        let odd: Vec<[u64; LIMBS]> = (0..needed(level).div_ceil(2))
            .map(|parent| product(table[parent], batching[level - 1]))
            .collect();
        table = (0..needed(level))
            .map(|entry| {
                if entry % 2 == 1 {
                    odd[entry / 2]
                } else {
                    add(table[entry / 2], odd[entry / 2])
                }
            })
            .inspect(|&entry| later.push(Hold(entry)))
            .collect();
    }
    let mut turn = |of: &[[u64; LIMBS]]| {
        let square = |at: usize| {
            (0..64)
                .map(|i| of[64 * (at / LIMBS) + i][at % LIMBS])
                .collect::<Vec<u64>>()
        };
        turns.extend((0..TURNS).map(square));
        turned(of)
    };
    let mut first = vec![[0; LIMBS]; BITS];
    first[0] = point[0];
    let mut matrix = turn(&first);
    matrix[0] = add(add(matrix[0], one), folding[0]);
    for factor in 1..point.len() {
        let scaled: Vec<[u64; LIMBS]> = matrix
            .iter()
            .map(|&row| product(folding[factor], row))
            .collect();
        let columns: Vec<[u64; LIMBS]> = turn(&matrix)
            .iter()
            .map(|&column| product(point[factor], column))
            .collect();
        let added = turn(&columns);
        matrix = (0..BITS)
            .map(|u| add(add(matrix[u], scaled[u]), added[u]))
            .collect();
    }
    let weight = matrix
        .iter()
        .zip(&table)
        .fold([0; LIMBS], |sum, (&row, &by)| add(sum, product(by, row)));
    let first = [&one]
        .into_iter()
        .chain(point)
        .chain(folding)
        .chain(batching)
        .chain([&weight]);
    let mut held: Vec<Hold> = first.map(|&of| Hold(of)).chain(later).collect();
    // The element sent: a square a limb of its columns.
    let columns: Vec<[u64; LIMBS]> = (0..64)
        .map(|v| {
            core::array::from_fn(|limb| {
                (0..64).fold(0, |word, i| word | (sent[64 * limb + i] >> v & 1) << i)
            })
        })
        .collect();
    let value = low
        .iter()
        .zip(&columns)
        .fold([0; LIMBS], |sum, (&by, &column)| {
            add(sum, product(by, column))
        });
    let mut sum = [0; LIMBS];
    for (&row, entry) in sent.iter().zip(&table) {
        products.extend(entry.map(|limb| Mul64(limb, row)));
        (0..LIMBS)
            .for_each(|limb| sum[limb] ^= (Poly64::new(entry[limb]) * Poly64::new(row)).to_bits());
    }
    turns.extend(sent.chunks(64).map(<[u64]>::to_vec));
    held.extend(low.iter().chain([&value, &sum]).map(|&of| Hold(of)));
    (products, held, turns, [weight, value, sum])
}

/// The weight's rows put in their runs.
pub(super) fn put(
    rows: &mut Rows,
    [products, held, turns]: [Run; 3],
    made: (Vec<Mul64>, Vec<Hold>, Vec<Vec<u64>>),
) {
    rows.put_all(products, &made.0);
    rows.put_all(held, &made.1);
    rows.put(turns, made.2);
}

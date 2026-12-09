//! The rows an opening shows in one of its rounds, each under the round's root and folded at the round's point:
//! what who checks an opening does with the rows it asked for (the coin's `docs/recursion.md`, "The opening").
//!
//! A row is [`opened`]'s and [`fold`]'s together, on the same lanes. Every row has the one root and the one
//! point. The root, the point, each row's index bits and each row's value are left free: the root is the
//! commitment's, the point and the indices the transcript's, the values the next round's to use.
//!
//! All the rows are one instance: a row's copies of each kind stand in a run of a power of two.

use alloc::vec::Vec;
use core::ops::Range;

use super::keccak_rounds::KeccakRounds;
use super::merkle::{DIGEST, MerkleNode};
use super::mul64::Mul64;
use super::rounds::{Hold, LIMBS};
use super::{Gadget, fold, opened};
use crate::Witness;
use crate::circuit::{Circuit, Part};
use crate::wiring::Link;

/// The kinds: a permutation's pieces, a path's nodes, the products, the elements held.
const KINDS: usize = 4;

/// The rows of a round.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shape {
    /// The rows shown.
    pub rows: usize,
    /// The levels from a row's leaf to the root.
    pub depth: usize,
    /// The values of a row, as a power of two.
    pub log_width: usize,
    /// Whether a value is a word, as in the first round, or an element.
    pub words: bool,
}

impl Shape {
    /// The lanes of a row.
    const fn lanes(&self) -> usize {
        (if self.words { 1 } else { LIMBS }) << self.log_width
    }

    /// The copies of each kind a row's run has.
    fn runs(&self) -> [usize; KINDS] {
        let ([pieces, nodes], [products, held]) = (
            opened::copies(self.lanes(), self.depth),
            fold::copies(self.log_width, self.words),
        );
        [pieces, nodes, products, held].map(usize::next_power_of_two)
    }

    /// The kinds, largest first, and where each came to stand.
    fn kinds(&self) -> (Vec<(Circuit, usize)>, [usize; KINDS]) {
        let circuits = [
            KeccakRounds::circuit(),
            MerkleNode::circuit(),
            Mul64::circuit(),
            Hold::circuit(),
        ];
        let rows = self.rows.next_power_of_two().ilog2() as usize;
        let logs = self.runs().map(|run| run.ilog2() as usize + rows);
        let mut order: [usize; KINDS] = core::array::from_fn(|kind| kind);
        order.sort_by_key(|&kind| core::cmp::Reverse(circuits[kind].k_log() + logs[kind]));
        let mut at = [0; KINDS];
        for (place, &kind) in order.iter().enumerate() {
            at[kind] = place;
        }
        (
            order
                .iter()
                .map(|&kind| (circuits[kind].clone(), logs[kind]))
                .collect(),
            at,
        )
    }

    /// The parts of [`circuit`], in the kinds' own order.
    fn parts<'a>(&self, circuit: &'a Circuit) -> [&'a Part; KINDS] {
        self.kinds().1.map(|place| &circuit.parts()[place])
    }

    /// Row `row`'s run of each kind.
    fn row(&self, parts: &[&Part; KINDS], row: usize) -> [Part; KINDS] {
        let runs = self.runs();
        core::array::from_fn(|kind| parts[kind].from(row * runs[kind]))
    }
}

/// The circuit of a round's rows.
///
/// # Panics
///
/// There is no row, no level, or a row of one value.
#[must_use]
pub fn circuit(shape: &Shape) -> Circuit {
    assert!(shape.rows > 0, "a row");
    Circuit::composite(shape.kinds().0)
}

/// The words of a round's free values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Words {
    /// The root every row is under.
    pub root: Range<usize>,
    /// Each coordinate of the point every row is folded at.
    pub point: Vec<Range<usize>>,
    /// Each row's index bits, from the leaf up.
    pub indices: Vec<Vec<usize>>,
    /// Each row's value.
    pub values: Vec<Range<usize>>,
}

/// Each row's own words: its place under the root, and its fold.
fn each(circuit: &Circuit, shape: &Shape) -> Vec<([Part; KINDS], opened::Words, fold::Words)> {
    let parts = shape.parts(circuit);
    (0..shape.rows)
        .map(|row| {
            let of = shape.row(&parts, row);
            let under = opened::words_at([&of[0], &of[1]], shape.lanes(), shape.depth);
            let folded = fold::words_at(&of[3], shape.log_width, shape.words);
            (of, under, folded)
        })
        .collect()
}

/// Where the free values of a round's rows are.
///
/// # Panics
///
/// The circuit is not [`circuit`]'s of this shape.
#[must_use]
pub fn words(circuit: &Circuit, shape: &Shape) -> Words {
    let each = each(circuit, shape);
    Words {
        root: each[0].1.root.clone(),
        point: each[0].2.point.clone(),
        indices: each
            .iter()
            .map(|(_, under, _)| under.index.clone())
            .collect(),
        values: each
            .iter()
            .map(|(.., folded)| folded.value.clone())
            .collect(),
    }
}

/// The links of a round's rows, an instance at `slot` of a block.
///
/// # Panics
///
/// The circuit is not [`circuit`]'s of this shape.
#[must_use]
pub fn links(circuit: &Circuit, slot: usize, shape: &Shape) -> Vec<Link> {
    let each = each(circuit, shape);
    let equal = |from: usize, to: usize| Link::equal((slot, from), (slot, to));
    let mut links = Vec::new();
    for (of, under, folded) in &each {
        links.extend(opened::links_at(
            [&of[0], &of[1]],
            slot,
            shape.lanes(),
            shape.depth,
        ));
        links.extend(fold::links_at(
            [&of[2], &of[3]],
            slot,
            shape.log_width,
            shape.words,
        ));
        // The lanes hashed are the values folded; the root and the point are the first row's.
        let folded_lanes = folded.row.iter().flat_map(Clone::clone);
        links.extend(
            under
                .row
                .iter()
                .zip(folded_lanes)
                .map(|(&lane, word)| equal(lane, word)),
        );
        let shared = (under.root.clone()).chain(folded.point.iter().flat_map(Clone::clone));
        let first = (each[0].1.root.clone()).chain(each[0].2.point.iter().flat_map(Clone::clone));
        links.extend(
            first
                .zip(shared)
                .filter(|(from, to)| from != to)
                .map(|(from, to)| equal(from, to)),
        );
    }
    links
}

/// A row as it is shown: its values, its index, and its path from the leaf up.
pub type Row<'a> = (&'a [[u64; LIMBS]], usize, &'a [[u64; DIGEST]]);

/// The witness of a round's rows folded at `point`, one instance; the root of each row and each row's value.
///
/// # Panics
///
/// The circuit is not [`circuit`]'s of these rows.
#[must_use]
pub fn witness(
    circuit: &Circuit,
    shape: &Shape,
    rows: &[Row<'_>],
    point: &[[u64; LIMBS]],
) -> (Witness, Vec<[u64; DIGEST]>, Vec<[u64; LIMBS]>) {
    assert_eq!(rows.len(), shape.rows, "the shape's rows");
    let (parts, runs) = (shape.parts(circuit), shape.runs());
    let (mut pieces, mut nodes, mut products, mut held) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    let (mut roots, mut values) = (Vec::new(), Vec::new());
    for &(row, index, siblings) in rows {
        let limbs = if shape.words { 1 } else { LIMBS };
        let lanes: Vec<u64> = row
            .iter()
            .flat_map(|value| value[..limbs].to_vec())
            .collect();
        let (rounds, levels, root) = opened::rows(parts[0].kind(), &lanes, index, siblings);
        let (factors, elements, value) = fold::rows(row, point, shape.words);
        // Each kind's copies fill the row's run, the rest of it the first again.
        pieces.extend((0..runs[0]).map(|copy| rounds[copy % rounds.len()]));
        nodes.extend((0..runs[1]).map(|copy| levels[copy % levels.len()]));
        products.extend((0..runs[2]).map(|copy| factors[copy % factors.len()]));
        held.extend((0..runs[3]).map(|copy| elements[copy % elements.len()]));
        roots.push(root);
        values.push(value);
    }
    let mut made = [
        KeccakRounds::witness(parts[0].kind(), parts[0].log_copies(), &pieces, &pieces[0]),
        MerkleNode::witness(parts[1].kind(), parts[1].log_copies(), &nodes, &nodes[0]),
        Mul64::witness(
            parts[2].kind(),
            parts[2].log_copies(),
            &products,
            &products[0],
        ),
        Hold::witness(parts[3].kind(), parts[3].log_copies(), &held, &held[0]),
    ]
    .map(Some);
    let at = shape.kinds().1;
    let ordered: Vec<Witness> = (0..KINDS)
        .map(|place| {
            let kind = at.iter().position(|&of| of == place).expect("a part");
            made[kind].take().expect("each part once")
        })
        .collect();
    (Witness::composite(circuit, &ordered), roots, values)
}

//! The rows an opening shows in one of its rounds, each under the round's root and folded at the round's point:
//! what who checks an opening does with the rows it asked for (the coin's `docs/recursion.md`, "The opening").
//!
//! A row is [`opened`]'s and [`fold`]'s together, on the same lanes, at the index the transcript gives it
//! ([`draws`]). Every row has the one root and the one point. The transcript's state before and after the
//! draws, the root, the point and each row's value are left free: the root is the commitment's, the point the
//! transcript's, the values the next round's to use.
//!
//! All the rows are one instance: a row's copies of each kind stand in a run, one row's after another's.

use alloc::vec::Vec;
use core::ops::Range;

use super::keccak_rounds::KeccakRounds;
use super::merkle::{DIGEST, MerkleNode};
use super::mul64::Mul64;
use super::rounds::{Hold, LIMBS};
use super::{Gadget, draws, fold, opened};
use crate::Witness;
use crate::circuit::{Circuit, Part};
use crate::wiring::Link;

/// The kinds of the rows: a permutation's pieces, a path's nodes, the products, the elements held.
const ROWS: usize = 4;
/// The kinds: the rows', then the draws'.
const KINDS: usize = ROWS + draws::KINDS;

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
    /// The lanes of the transcript's state not yet given when the indices are drawn.
    pub left: usize,
}

impl Shape {
    /// The lanes of a row.
    const fn lanes(&self) -> usize {
        (if self.words { 1 } else { LIMBS }) << self.log_width
    }

    /// The copies of each of the rows' kinds a row's run has.
    const fn runs(&self) -> [usize; ROWS] {
        let ([pieces, nodes], [products, held]) = (
            opened::copies(self.lanes(), self.depth),
            fold::copies(self.log_width, self.words),
        );
        [pieces, nodes, products, held]
    }

    /// The kinds, largest first, and where each came to stand.
    fn kinds(&self) -> (Vec<(Circuit, usize)>, [usize; KINDS]) {
        let rows = [
            KeccakRounds::circuit(),
            MerkleNode::circuit(),
            Mul64::circuit(),
            Hold::circuit(),
        ];
        let circuits: Vec<Circuit> = rows
            .into_iter()
            .chain(draws::circuits(self.depth))
            .collect();
        let copies = (self.runs().into_iter().map(|run| run * self.rows))
            .chain(draws::copies(self.rows, self.left));
        let logs: Vec<usize> = copies
            .map(|copies| copies.next_power_of_two().ilog2() as usize)
            .collect();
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

    /// The draws' parts.
    fn draws<'a>(parts: &[&'a Part; KINDS]) -> [&'a Part; draws::KINDS] {
        core::array::from_fn(|kind| parts[ROWS + kind])
    }

    /// Row `row`'s run of each of the rows' kinds.
    fn row(&self, parts: &[&Part; KINDS], row: usize) -> [Part; ROWS] {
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
    /// The transcript's state before the indices are drawn, and after.
    pub transcript: [Range<usize>; 2],
    /// The root every row is under.
    pub root: Range<usize>,
    /// Each coordinate of the point every row is folded at.
    pub point: Vec<Range<usize>>,
    /// Each row's value.
    pub values: Vec<Range<usize>>,
}

/// Each row's own words: its place under the root, and its fold.
fn each(circuit: &Circuit, shape: &Shape) -> Vec<([Part; ROWS], opened::Words, fold::Words)> {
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
    let drawn = draws::words_at(
        &Shape::draws(&shape.parts(circuit)),
        shape.rows,
        shape.depth,
        shape.left,
    );
    Words {
        transcript: [drawn.start, drawn.end],
        root: each[0].1.root.clone(),
        point: each[0].2.point.clone(),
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
    let drawn = Shape::draws(&shape.parts(circuit));
    let mut links = draws::links_at(&drawn, slot, shape.rows, shape.left);
    let drawn = draws::words_at(&drawn, shape.rows, shape.depth, shape.left);
    for ((of, under, folded), bits) in each.iter().zip(&drawn.bits) {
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
        // A row's place under the root is the index drawn for it; the lanes hashed are the values folded; the
        // root and the point are the first row's.
        links.extend(
            under
                .index
                .iter()
                .zip(bits.clone())
                .map(|(&bit, drawn)| equal(drawn, bit)),
        );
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

/// A row as it is shown: its values, and its path from the leaf up.
pub type Row<'a> = (&'a [[u64; LIMBS]], &'a [[u64; DIGEST]]);

/// The indices the transcript at `state` gives a round's rows, and its state after.
#[must_use]
pub fn indices(shape: &Shape, state: [u64; DIGEST]) -> (Vec<usize>, [u64; DIGEST]) {
    let (.., indices, after) = draws::rows(
        &KeccakRounds::circuit(),
        state,
        shape.rows,
        shape.depth,
        shape.left,
    );
    (indices, after)
}

/// The witness of a round's rows, shown at the [`indices`] of the transcript at `state` and folded at `point`,
/// one instance; the root of each row and each row's value.
///
/// # Panics
///
/// The circuit is not [`circuit`]'s of these rows.
#[must_use]
pub fn witness(
    circuit: &Circuit,
    shape: &Shape,
    state: [u64; DIGEST],
    rows: &[Row<'_>],
    point: &[[u64; LIMBS]],
) -> (Witness, Vec<[u64; DIGEST]>, Vec<[u64; LIMBS]>) {
    assert_eq!(rows.len(), shape.rows, "the shape's rows");
    let (parts, runs) = (shape.parts(circuit), shape.runs());
    let (hashes, packed, lanes, indices, _) =
        draws::rows(parts[0].kind(), state, shape.rows, shape.depth, shape.left);
    let (mut pieces, mut nodes, mut products, mut held) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    let (mut roots, mut values) = (Vec::new(), Vec::new());
    for (&(row, siblings), &index) in rows.iter().zip(&indices) {
        let limbs = if shape.words { 1 } else { LIMBS };
        let hashed: Vec<u64> = row
            .iter()
            .flat_map(|value| value[..limbs].to_vec())
            .collect();
        let (rounds, levels, root) = opened::rows(parts[0].kind(), &hashed, index, siblings);
        let (factors, elements, value) = fold::rows(row, point, shape.words);
        assert_eq!(
            [rounds.len(), levels.len(), factors.len(), elements.len()],
            runs,
            "a row's run of each kind"
        );
        pieces.extend(rounds);
        nodes.extend(levels);
        products.extend(factors);
        held.extend(elements);
        roots.push(root);
        values.push(value);
    }
    let copy = |part: &Part, rows: &Vec<Vec<u64>>| {
        Witness::generate(
            part.kind(),
            part.log_copies(),
            rows,
            &rows[0],
            |row, words| words.copy_from_slice(row),
        )
    };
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
        KeccakRounds::witness(parts[4].kind(), parts[4].log_copies(), &hashes, &hashes[0]),
        copy(parts[5], &packed),
        copy(parts[6], &lanes),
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

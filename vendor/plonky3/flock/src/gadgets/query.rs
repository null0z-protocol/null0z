//! The rows an opening shows in one of its rounds, taken into the round's claim: what who checks an opening
//! does with the rows it asked for (the coin's `docs/recursion.md`, "The opening").
//!
//! A row is [`opened`]'s and [`fold`]'s together, on the same lanes, at the index the transcript gives it
//! ([`draws`]): under the round's root, and folded at the round's point to its value. The indices are drawn in
//! strata, as the verifier draws them: the rows' count is taken as a sum of powers of two, the largest first,
//! and a power `2^c` gives a row to each of the `2^c` equal parts of the tree, the transcript drawing only the
//! row's place within its part. So the high bits of an index are fixed and the low ones the transcript's. The index is a point of
//! the next polynomial ([`stands`]), and the point has a weight at the opening's folding point ([`weigh`]).
//! The values, and the weights, are summed under the powers of the round's challenge ([`combine`]): the one
//! sum goes into the claim, the other into what the claim must come to at the end.
//!
//! The last round has no next polynomial: the opening sends one whole, and each row's value must be that
//! polynomial's at the row's point ([`sent`]). It has no challenge and no sums.
//!
//! The transcript's state before and after the draws, the root, the round's point, the challenge, the folding
//! point and the two sums are left free: what they must equal is the caller's to wire.
//!
//! All the rows are one instance: a row's copies of each kind stand in a run, one row's after another's, and
//! the two sums' after the last.

use alloc::format;
use alloc::vec::Vec;
use core::ops::Range;

use p3_maybe_rayon::prelude::*;

use super::keccak_rounds::KeccakRounds;
use super::layout::{Layout, Rows, Run};
use super::merkle::{DIGEST, MerkleNode};
use super::mul64::Mul64;
use super::rounds::{Hold, LIMBS};
use super::{Gadget, combine, draws, fold, opened, sent, stands, weigh};
use crate::Witness;
use crate::circuit::{Circuit, Part, Port};
use crate::wiring::Link;

/// The kinds of the rows: a permutation's pieces, a path's nodes, the products, the elements held.
const ROWS: usize = 4;
/// The kind of the rows' points, after the rows' and the draws'.
const POINTS: usize = ROWS + draws::KINDS;
/// The kinds.
const KINDS: usize = POINTS + 1;

/// A round's run of each kind.
pub(super) type Runs = [Run; KINDS];

/// The parts a round's runs start at.
fn parts(layout: &Layout, circuit: &Circuit, runs: &Runs) -> [Part; KINDS] {
    runs.map(|run| layout.part(circuit, run))
}

/// The rows of a round.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shape {
    /// The rows shown.
    pub rows: usize,
    /// The levels from a row's leaf to the root.
    pub depth: usize,
    /// The values of a row, as a power of two.
    pub log_width: usize,
    /// The salt's words a leaf hashes after the row's values.
    pub salt: usize,
    /// Whether a value is a word, as in the first round, or an element.
    pub words: bool,
    /// The lanes of the transcript's state not yet given when the indices are drawn.
    pub left: usize,
    /// The variables of the polynomial the rows speak of.
    pub variables: usize,
    /// The values the round asks outside the domain: their answers and their points' weights stand in the sums
    /// before the rows', from the challenge's first power on (the claim carried in has the power before).
    pub outside: usize,
    /// Whether the round is the last, its rows held to the polynomial sent.
    pub last: bool,
}

impl Shape {
    /// The lanes of a row.
    const fn lanes(&self) -> usize {
        ((if self.words { 1 } else { LIMBS }) << self.log_width) + self.salt
    }

    /// The copies of each of the rows' kinds a row's fold has, and what is done at its point after.
    const fn runs(&self) -> ([usize; ROWS], [usize; 2]) {
        let ([pieces, nodes], [products, held], weight) = (
            opened::copies(self.lanes(), self.depth),
            fold::copies(self.log_width, self.words),
            if self.last {
                sent::copies(self.variables)
            } else {
                weigh::copies(self.variables)
            },
        );
        (
            [pieces, nodes, products + weight[0], held + weight[1]],
            [products, held],
        )
    }

    /// The copies of the products and of the elements held that a sum takes: none in the last round.
    fn sum(&self) -> [usize; 2] {
        if self.last {
            [0, 0]
        } else {
            combine::copies(self.rows + self.outside, 1)
        }
    }

    /// Each row's stratum: the bits of its index that are fixed, and what they are.
    fn strata(&self) -> Vec<(usize, usize)> {
        let powers = (0..usize::BITS as usize)
            .rev()
            .filter(|&power| self.rows >> power & 1 == 1);
        powers
            .flat_map(|power| (0..1 << power).map(move |stratum| (power, stratum)))
            .collect()
    }

    /// The index of row `row` whose draw is `drawn`.
    fn index(&self, (fixed, stratum): (usize, usize), drawn: usize) -> usize {
        let low = self.depth - fixed;
        stratum << low | drawn & ((1 << low) - 1)
    }

    /// A run of each kind in a layout, for all the rows.
    pub(super) fn take(&self, layout: &mut Layout) -> Runs {
        // The indices are read from the lanes left and at least one hash after them.
        assert!(self.left < self.rows, "more rows than the lanes left");
        let (runs, sums) = (self.runs().0, self.sum());
        let copies = [runs[0], runs[1], runs[2], runs[3]].map(|run| run * self.rows);
        let copies = [
            copies[0],
            copies[1],
            copies[2] + 2 * sums[0],
            copies[3] + 2 * sums[1],
        ];
        let (drawn, circuits) = (
            draws::copies(self.rows, self.left),
            draws::circuits(self.depth),
        );
        let (depth, variables) = (self.depth, self.variables);
        [
            layout.take("keccak", KeccakRounds::circuit, copies[0]),
            layout.take("node", MerkleNode::circuit, copies[1]),
            layout.take("mul64", Mul64::circuit, copies[2]),
            layout.take("hold", Hold::circuit, copies[3]),
            layout.take("keccak", KeccakRounds::circuit, drawn[0]),
            layout.take("pack of a state", || circuits[1].clone(), drawn[1]),
            layout.take(
                &format!("draw of {depth}"),
                || circuits[2].clone(),
                drawn[2],
            ),
            layout.take(
                &format!("point of {depth} in {variables}"),
                || stands::circuit(depth, variables),
                self.rows,
            ),
        ]
    }

    /// A layout of these rows alone, and their runs in it.
    fn alone(&self) -> (Layout, Runs) {
        let mut layout = Layout::default();
        let runs = self.take(&mut layout);
        (layout, runs)
    }

    /// The draws' parts.
    fn draws<'a>(parts: &[&'a Part; KINDS]) -> [&'a Part; draws::KINDS] {
        core::array::from_fn(|kind| parts[ROWS + kind])
    }

    /// Row `row`'s run of each of the rows' kinds, and its weight's products and elements.
    fn row(&self, parts: &[&Part; KINDS], row: usize) -> ([Part; ROWS], [Part; 2]) {
        let (runs, fold) = self.runs();
        (
            core::array::from_fn(|kind| parts[kind].from(row * runs[kind])),
            core::array::from_fn(|kind| parts[2 + kind].from(row * runs[2 + kind] + fold[kind])),
        )
    }

    /// The products and the elements of the sum of the values, and of the weights.
    fn sums(&self, parts: &[&Part; KINDS]) -> [[Part; 2]; 2] {
        let (runs, sums) = (self.runs().0, self.sum());
        core::array::from_fn(|sum| {
            core::array::from_fn(|kind| {
                parts[2 + kind].from(self.rows * runs[2 + kind] + sum * sums[kind])
            })
        })
    }
}

/// The circuit of a round's rows.
///
/// # Panics
///
/// There is no row, no level, no variable, or a row of one value.
#[must_use]
pub fn circuit(shape: &Shape) -> Circuit {
    assert!(shape.rows > 0, "a row");
    shape.alone().0.circuit()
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
    /// The round's challenge.
    pub challenge: Range<usize>,
    /// Each coordinate of the opening's folding point, where the rows' points are weighed; in the last round,
    /// each element of the polynomial sent.
    pub at: Vec<Range<usize>>,
    /// Each answer outside the domain, and each such point's weight: the sums' first terms.
    pub outside: [Vec<Range<usize>>; 2],
    /// The answers and the rows' values under the powers of the challenge, summed.
    pub sum: Range<usize>,
    /// The weights of the rows' points under the same powers, summed.
    pub weight: Range<usize>,
}

/// A row's own words: its place under the root, its fold, and its point's weight.
struct Each {
    /// The row's run of each kind, and its weight's products and elements.
    of: ([Part; ROWS], [Part; 2]),
    /// The row under the root.
    under: opened::Words,
    /// The row folded.
    folded: fold::Words,
    /// The row's point weighed, or in the last round the polynomial sent at it.
    weighed: weigh::Words,
}

/// Each row's own words.
fn each(parts: &[&Part; KINDS], shape: &Shape) -> Vec<Each> {
    (0..shape.rows)
        .map(|row| {
            let of = shape.row(parts, row);
            Each {
                under: opened::words_at([&of.0[0], &of.0[1]], shape.lanes(), shape.depth),
                folded: fold::words_at(&of.0[3], shape.log_width, shape.words),
                weighed: if shape.last {
                    let sent = sent::words_at([&of.1[0], &of.1[1]], shape.variables);
                    weigh::Words {
                        point: sent.point,
                        at: sent.sent,
                        weight: sent.value,
                    }
                } else {
                    weigh::words_at([&of.1[0], &of.1[1]], shape.variables)
                },
                of,
            }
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
    let (layout, runs) = shape.alone();
    words_at(&layout, circuit, &runs, shape)
}

/// [`words`] of a round whose runs in a layout are `runs`.
pub(super) fn words_at(layout: &Layout, circuit: &Circuit, runs: &Runs, shape: &Shape) -> Words {
    let parts = parts(layout, circuit, runs);
    let parts = parts.each_ref();
    let (each, sums) = (each(&parts, shape), shape.sums(&parts));
    let drawn = draws::words_at(&Shape::draws(&parts), shape.rows, shape.depth, shape.left);
    let [values, weights] = [0, 1].map(|sum| {
        if shape.last {
            combine::Words {
                challenge: 0..0,
                values: Vec::new(),
                sum: 0..0,
            }
        } else {
            combine::words_at(&sums[sum][1], shape.rows + shape.outside)
        }
    });
    let outside =
        [&values, &weights].map(|sum| sum.values.iter().take(shape.outside).cloned().collect());
    Words {
        outside,
        transcript: [drawn.start, drawn.end],
        root: each[0].under.root.clone(),
        point: each[0].folded.point.clone(),
        challenge: values.challenge,
        at: each[0].weighed.at.clone(),
        sum: values.sum,
        weight: weights.sum,
    }
}

/// The links of a round's rows, an instance at `slot` of a block.
///
/// # Panics
///
/// The circuit is not [`circuit`]'s of this shape.
#[must_use]
pub fn links(circuit: &Circuit, slot: usize, shape: &Shape) -> Vec<Link> {
    let (layout, runs) = shape.alone();
    links_at(&layout, circuit, &runs, slot, shape)
}

/// [`links`] of a round whose runs in a layout are `runs`.
pub(super) fn links_at(
    layout: &Layout,
    circuit: &Circuit,
    runs: &Runs,
    slot: usize,
    shape: &Shape,
) -> Vec<Link> {
    let parts = parts(layout, circuit, runs);
    let parts = parts.each_ref();
    let (each, sums) = (each(&parts, shape), shape.sums(&parts));
    let equal = |from: usize, to: usize| Link::equal((slot, from), (slot, to));
    let all = |from: &Range<usize>, to: &Range<usize>| {
        from.clone()
            .zip(to.clone())
            .map(|(from, to)| equal(from, to))
    };
    let drawn = Shape::draws(&parts);
    let mut links = draws::links_at(&drawn, slot, shape.rows, shape.left);
    let drawn = draws::words_at(&drawn, shape.rows, shape.depth, shape.left);
    let summed = (!shape.last).then(|| {
        let [values, weights] = [0, 1].map(|sum| {
            links.extend(combine::links_at(
                [&sums[sum][0], &sums[sum][1]],
                slot,
                shape.rows + shape.outside,
                1,
            ));
            combine::words_at(&sums[sum][1], shape.rows + shape.outside)
        });
        links.extend(all(&values.challenge, &weights.challenge));
        [values, weights]
    });
    let (points, strata) = (parts[POINTS], shape.strata());
    let port = |row: usize, port: Port| {
        points.word(row, points.kind().port(port).expect("a point's port").start)
    };
    for (row, (own, bits)) in each.iter().zip(&drawn.bits).enumerate() {
        let (of, weight) = (&own.of.0, &own.of.1);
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
        let after = if shape.last {
            sent::links_at
        } else {
            weigh::links_at
        };
        links.extend(after([&weight[0], &weight[1]], slot, shape.variables));
        // A row's place under the root is the index drawn for it, its high bits its stratum's; and the index's
        // point is the one weighed.
        let (fixed, stratum) = strata[row];
        for (bit, (&under, drawn)) in own.under.index.iter().zip(bits.clone()).enumerate() {
            let stood = port(row, Port::Input(bit));
            links.extend(match bit.checked_sub(shape.depth - fixed) {
                None => [equal(drawn, under), equal(drawn, stood)],
                Some(high) => [under, stood]
                    .map(|word| Link::fixed((slot, word), (stratum >> high & 1) as u64)),
            });
        }
        let stood = (0..shape.variables).map(|coordinate| port(row, Port::Output(coordinate)));
        links.extend(
            stood
                .zip(&own.weighed.point)
                .map(|(stood, &weighed)| equal(stood, weighed)),
        );
        // The lanes hashed are the values folded. The value and the weight are the sums' own; in the last round
        // the value is the polynomial's at the row's point.
        let folded_lanes = own.folded.row.iter().flat_map(Clone::clone);
        links.extend(
            own.under
                .row
                .iter()
                .zip(folded_lanes)
                .map(|(&lane, word)| equal(lane, word)),
        );
        match &summed {
            Some([values, weights]) => {
                links.extend(all(&own.folded.value, &values.values[shape.outside + row]));
                links.extend(all(
                    &own.weighed.weight,
                    &weights.values[shape.outside + row],
                ));
            }
            None => links.extend(all(&own.folded.value, &own.weighed.weight)),
        }
        // The root, the round's point and the folding point are the first row's.
        let shared = |own: &Each| {
            let points = own
                .folded
                .point
                .iter()
                .chain(&own.weighed.at)
                .flat_map(Clone::clone);
            own.under.root.clone().chain(points).collect::<Vec<usize>>()
        };
        let pairs = shared(&each[0]).into_iter().zip(shared(own));
        links.extend(
            pairs
                .filter(|(from, to)| from != to)
                .map(|(from, to)| equal(from, to)),
        );
    }
    links
}

/// What a round's sums are under: its challenge, and each answer outside the domain with its point's weight.
pub type Summed<'a> = ([u64; LIMBS], &'a [[[u64; LIMBS]; 2]]);

/// A row as it is shown: its values, and its path from the leaf up.
pub type Row<'a> = (&'a [[u64; LIMBS]], &'a [u64], &'a [[u64; DIGEST]]);

/// The indices the transcript at `state` gives a round's rows, and its state after.
#[must_use]
pub fn indices(shape: &Shape, state: [u64; DIGEST]) -> (Vec<usize>, [u64; DIGEST]) {
    let (.., drawn, after) = draws::rows(state, shape.rows, shape.depth, shape.left);
    let indices = shape.strata().into_iter().zip(drawn);
    (
        indices.map(|(of, drawn)| shape.index(of, drawn)).collect(),
        after,
    )
}

/// What a round's rows come to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Made {
    /// The root each row's path ends at.
    pub roots: Vec<[u64; DIGEST]>,
    /// Each row's value.
    pub values: Vec<[u64; LIMBS]>,
    /// The values under the powers of the challenge, summed.
    pub sum: [u64; LIMBS],
    /// The weights of the rows' points under the same powers, summed.
    pub weight: [u64; LIMBS],
}

/// The witness of a round's rows, one instance: shown at the [`indices`] of the transcript at `state`, folded
/// at `point`, their points weighed at `at`, and summed under `challenge`.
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
    points: [&[[u64; LIMBS]]; 2],
    summed: Summed<'_>,
) -> (Witness, Made) {
    let ((layout, runs), mut filled) = (shape.alone(), Rows::default());
    let made = fill(shape, &runs, &mut filled, state, rows, points, summed);
    (layout.witness(circuit, &filled), made)
}

/// [`witness`] of a round whose runs in a layout are `runs`: the copies of each run, into `filled`.
pub(super) fn fill(
    shape: &Shape,
    runs: &Runs,
    filled: &mut Rows,
    state: [u64; DIGEST],
    rows: &[Row<'_>],
    [point, at]: [&[[u64; LIMBS]]; 2],
    (challenge, asked): Summed<'_>,
) -> Made {
    assert_eq!(
        (rows.len(), asked.len()),
        (shape.rows, shape.outside),
        "the shape's rows and answers"
    );
    let per = shape.runs().0;
    let (hashes, packed, lanes, drawn, _) = draws::rows(state, shape.rows, shape.depth, shape.left);
    let indices = shape.strata().into_iter().zip(drawn);
    let indices: Vec<usize> = indices.map(|(of, drawn)| shape.index(of, drawn)).collect();
    // A row's work is its own: the path's hashes, the fold and the weight. So the rows are worked side by
    // side, and laid down in their order.
    let rows: Vec<(Row<'_>, usize)> = rows.iter().copied().zip(indices.iter().copied()).collect();
    let worked = rows.par_iter().map(|&((row, salt, siblings), index)| {
        assert_eq!(salt.len(), shape.salt, "the shape's salt");
        let limbs = if shape.words { 1 } else { LIMBS };
        let hashed: Vec<u64> = row
            .iter()
            .flat_map(|value| value[..limbs].to_vec())
            .chain(salt.iter().copied())
            .collect();
        let (rounds, levels, root) = opened::rows(&hashed, index, siblings);
        let (factors, elements, value) = fold::rows(row, point, shape.words);
        let stood = stands::point(index, shape.variables);
        let (weighing, weighed, weight) = if shape.last {
            sent::rows(at, &stood)
        } else {
            weigh::rows(&stood, at)
        };
        let products: Vec<_> = factors.into_iter().chain(weighing).collect();
        let held: Vec<_> = elements.into_iter().chain(weighed).collect();
        assert_eq!(
            [rounds.len(), levels.len(), products.len(), held.len()],
            per,
            "a row's run of each kind"
        );
        (rounds, levels, products, held, (root, value, weight))
    });
    let worked: Vec<_> = worked.collect();
    let (mut pieces, mut nodes, mut products, mut held) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    let (mut roots, mut values, mut weights) = (Vec::new(), Vec::new(), Vec::new());
    for (rounds, levels, factors, elements, (root, value, weight)) in worked {
        pieces.extend(rounds);
        nodes.extend(levels);
        products.extend(factors);
        held.extend(elements);
        roots.push(root);
        values.push(value);
        weights.push(weight);
    }
    let [sum, weight] = [(0, &values), (1, &weights)].map(|(which, of)| {
        if shape.last {
            return [0; LIMBS];
        }
        let terms: Vec<[u64; LIMBS]> = asked
            .iter()
            .map(|of| of[which])
            .chain(of.iter().copied())
            .collect();
        let (factors, elements, sum) = combine::rows(challenge, &terms, 1);
        products.extend(factors);
        held.extend(elements);
        sum
    });
    let stood = (indices.iter()).map(|&index| {
        (0..shape.depth)
            .map(|bit| (index >> bit & 1) as u64)
            .collect()
    });
    filled.put_all(runs[0], &pieces);
    filled.put_all(runs[1], &nodes);
    filled.put_all(runs[2], &products);
    filled.put_all(runs[3], &held);
    filled.put_all(runs[4], &hashes);
    filled.put(runs[5], packed);
    filled.put(runs[6], lanes);
    filled.put(runs[POINTS], stood);
    Made {
        roots,
        values,
        sum,
        weight,
    }
}

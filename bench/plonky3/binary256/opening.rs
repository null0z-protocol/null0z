//! A round of an opening as who checks it runs it, the transcript through: the round's commitment bound and
//! asked outside its domain, the grind, the rows drawn and taken into the claim (the coin's
//! `docs/recursion.md`, "One layout for the opening").
//!
//! [`asked`] leaves the transcript where [`query`] draws from it, seven lanes left. The root bound is the one
//! the rows are under. The element read is the out-of-domain point's, whose weight ([`outside`]) and whose
//! answer are the first terms of the round's two sums, before the rows'.
//!
//! The round's challenge, which the sums are under, is the next element the transcript gives after the indices:
//! the lanes the draws left, from the last down, each with its bytes turned ([`Read`]); and when they run out
//! the state is hashed and the rest come from the end of the new one.
//!
//! The transcript's state before and after, the root, the answer, the grind's witness, the round's point, the
//! folding point and the two sums are left free.

use alloc::vec::Vec;
use core::ops::Range;

use super::keccak_rounds::KeccakRounds;
use super::layout::{Layout, Rows, Run};
use super::merkle::DIGEST;
use super::mul64::Mul64;
use super::rounds::{Hold, LIMBS, Read};
use super::sponge::{self, PIECES, Place};
use super::{Gadget, asked, outside, query};
use crate::Witness;
use crate::circuit::{Circuit, Part, Port};
use crate::wiring::Link;

/// The lanes of the state the grind leaves for the rows' indices.
pub const LEFT: usize = DIGEST - 1;

/// A round: the bits of its grind, and its rows, drawn with [`LEFT`] lanes left and one answer in the sums.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Round {
    /// The bits the grind holds to zero.
    pub grind: usize,
    /// The rows.
    pub rows: query::Shape,
}

/// The bytes of the hash that renews the transcript's state.
const STATE: [usize; 1] = [8 * DIGEST];

impl Round {
    /// The lanes of the state the indices leave.
    const fn left(&self) -> usize {
        if self.rows.rows <= LEFT {
            LEFT - self.rows.rows
        } else {
            (DIGEST - (self.rows.rows - LEFT) % DIGEST) % DIGEST
        }
    }

    /// Whether the challenge lies across two states, the transcript hashed between.
    const fn renewed(&self) -> bool {
        self.left() < LIMBS
    }

    /// The lanes of the state the round leaves: what the challenge did not take.
    #[must_use]
    pub const fn left_after(&self) -> usize {
        if self.renewed() {
            DIGEST + self.left() - LIMBS
        } else {
            self.left() - LIMBS
        }
    }
}

/// A round's runs: the step before the rows, the out-of-domain point's weight, the rows, and the challenge's
/// (the pieces and the message of the hash that renews the state, the element read).
type Runs = (asked::Runs, [Run; 2], query::Runs, [Run; 3]);

/// Where the hash that renews the state is.
fn renewal(parts: &[Part; 3]) -> Place<'_> {
    Place {
        pieces: &parts[0],
        first: 0,
        packed: &parts[1],
        copy: 0,
    }
}

/// A run of each kind in a layout.
///
/// # Panics
///
/// The rows are the last round's, or not drawn after a grind and one answer.
fn take(round: &Round, layout: &mut Layout) -> Runs {
    let rows = &round.rows;
    assert!(
        !rows.last && rows.left == LEFT && rows.outside == 1,
        "a round after a grind, one answer in its sums"
    );
    let [products, held] = outside::copies(rows.variables);
    (
        asked::take(layout, round.grind),
        [
            layout.take("mul64", Mul64::circuit, products),
            layout.take("hold", Hold::circuit, held),
        ],
        rows.take(layout),
        [
            layout.take(
                "keccak",
                KeccakRounds::circuit,
                PIECES * usize::from(round.renewed()),
            ),
            layout.take(
                "pack of a state",
                || sponge::pack_plain(&STATE),
                usize::from(round.renewed()),
            ),
            layout.take("read", Read::circuit, 1),
        ],
    )
}

/// A layout of the round alone, and its runs in it.
fn alone(round: &Round) -> (Layout, Runs) {
    let mut layout = Layout::default();
    let runs = take(round, &mut layout);
    (layout, runs)
}

/// The circuit of a round.
///
/// # Panics
///
/// The rows are the last round's, or not drawn after a grind and one answer.
#[must_use]
pub fn circuit(round: &Round) -> Circuit {
    alone(round).0.circuit()
}

/// The words of a round's free values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Words {
    /// The transcript's state before the round's commitment is bound, and after the round's challenge is read,
    /// [`Round::left_after`] of its lanes not yet given.
    pub transcript: [Range<usize>; 2],
    /// The round's root.
    pub root: Range<usize>,
    /// The answer outside the domain.
    pub answer: Range<usize>,
    /// The grind's witness.
    pub witness: Range<usize>,
    /// The rows' own words: the round's point, the folding point and the two sums are free, the rest bound.
    pub rows: query::Words,
}

/// Each part's words: the step's, the weight's, the rows'.
fn each(circuit: &Circuit, round: &Round) -> (asked::Words, outside::Words, query::Words) {
    let (layout, (step, weight, rows, _)) = alone(round);
    let held = layout.part(circuit, weight[1]);
    (
        asked::words_at(&layout, circuit, &step),
        outside::words_at(&held, round.rows.variables),
        query::words_at(&layout, circuit, &rows, &round.rows),
    )
}

/// Where the free values of a round are.
///
/// # Panics
///
/// The circuit is not [`circuit`]'s of this round.
#[must_use]
pub fn words(circuit: &Circuit, round: &Round) -> Words {
    let (step, _, rows) = each(circuit, round);
    let (layout, (.., read)) = alone(round);
    let parts = read.map(|run| layout.part(circuit, run));
    let end = if round.renewed() {
        let out = renewal(&parts).output(&STATE).start;
        out..out + DIGEST
    } else {
        rows.transcript[1].clone()
    };
    Words {
        transcript: [step.start, end],
        root: step.root,
        answer: step.answer,
        witness: step.witness,
        rows,
    }
}

/// The links of a round, an instance at `slot` of a block.
///
/// # Panics
///
/// The circuit is not [`circuit`]'s of this round.
#[must_use]
pub fn links(circuit: &Circuit, slot: usize, round: &Round) -> Vec<Link> {
    let (layout, (step, weight, rows, read)) = alone(round);
    let parts = weight.map(|run| layout.part(circuit, run));
    let read = read.map(|run| layout.part(circuit, run));
    let mut links = asked::links_at(&layout, circuit, &step, slot, round.grind);
    links.extend(outside::links_at(
        [&parts[0], &parts[1]],
        slot,
        round.rows.variables,
    ));
    links.extend(query::links_at(&layout, circuit, &rows, slot, &round.rows));
    let (step, weight, rows) = each(circuit, round);
    // The rows are drawn from the state the grind left, under the root bound. The element read is the
    // out-of-domain point's; its answer and its weight at the rows' folding point are the sums' first terms.
    let pairs = [
        (&step.end, &rows.transcript[0]),
        (&step.root, &rows.root),
        (&step.point, &weight.element),
        (&step.answer, &rows.outside[0][0]),
        (&weight.weight, &rows.outside[1][0]),
    ];
    let coordinates = weight.at.iter().zip(&rows.at);
    for (from, to) in pairs.into_iter().chain(coordinates) {
        links.extend(
            from.clone()
                .zip(to.clone())
                .map(|(from, to)| Link::equal((slot, from), (slot, to))),
        );
    }
    // The challenge: the lanes the draws left, then, the state hashed, the last of the new one.
    let equal = |from: usize, to: usize| Link::equal((slot, from), (slot, to));
    let (left, drawn) = (round.left(), rows.transcript[1].start);
    let port = |port| {
        let of = read[2].kind().port(port).expect("an element read");
        read[2].word(0, of.start)
    };
    let renewed = round.renewed().then(|| {
        let hash = renewal(&read);
        links.extend(sponge::links_plain(&hash, &STATE, slot));
        links.extend((0..DIGEST).map(|lane| equal(drawn + lane, hash.part(0).start + lane)));
        hash.output(&STATE).start
    });
    links.extend((0..LIMBS).map(|limb| {
        let lane = match (limb < left, renewed) {
            (true, _) => drawn + left - 1 - limb,
            (false, Some(state)) => state + DIGEST - 1 - (limb - left),
            (false, None) => unreachable!("the lanes left cover the challenge"),
        };
        equal(lane, port(Port::Input(0)) + limb)
    }));
    links.extend(
        (0..LIMBS).map(|limb| equal(port(Port::Output(0)) + limb, rows.challenge.start + limb)),
    );
    links
}

/// What a round is given: the transcript's state and the root, the answer, the grind's witness.
pub type Given = ([[u64; DIGEST]; 2], [u64; LIMBS], u64);

/// The witness of a round, one instance; what its rows come to, and its challenge. The rows are shown at the
/// indices [`indices`] gives.
///
/// # Panics
///
/// The circuit is not [`circuit`]'s of this round.
#[must_use]
pub fn witness(
    circuit: &Circuit,
    round: &Round,
    (bound, answer, ground): Given,
    rows: &[query::Row<'_>],
    [point, at]: [&[[u64; LIMBS]]; 2],
) -> (Witness, query::Made, [u64; LIMBS]) {
    let ((layout, (step, weight, runs, read)), mut filled) = (alone(round), Rows::default());
    let (element, state) = asked::fill(&step, &mut filled, bound, answer, ground);
    let (products, held, weighed) = outside::rows(element, at);
    filled.put_all(weight[0], &products);
    filled.put_all(weight[1], &held);
    // The challenge, from the state the draws leave.
    let (drawn, left) = (query::indices(&round.rows, state).1, round.left());
    let message = drawn.iter().flat_map(|lane| lane.to_le_bytes()).collect();
    let (pieces, packed, renewed) =
        sponge::rows_plain(&KeccakRounds::circuit(), &STATE, &[message]);
    let lanes = Read(core::array::from_fn(|limb| {
        if limb < left {
            drawn[left - 1 - limb]
        } else {
            renewed[DIGEST - 1 - (limb - left)]
        }
    }));
    let challenge = lanes.0.map(u64::swap_bytes);
    let summed = (challenge, &[[answer, weighed]][..]);
    let made = query::fill(
        &round.rows,
        &runs,
        &mut filled,
        state,
        rows,
        [point, at],
        summed,
    );
    if round.renewed() {
        filled.put_all(read[0], &pieces);
        filled.put(read[1], [packed]);
    }
    filled.put_all(read[2], &[lanes]);
    (layout.witness(circuit, &filled), made, challenge)
}

/// The indices a round's rows are shown at, the transcript given.
#[must_use]
pub fn indices(round: &Round, (bound, answer, ground): Given) -> Vec<usize> {
    let ((_, (step, ..)), mut filled) = (alone(round), Rows::default());
    let (_, state) = asked::fill(&step, &mut filled, bound, answer, ground);
    query::indices(&round.rows, state).0
}

//! The masked zerocheck as who checks a hidden proof replays it (`zerocheck::verify_masked`), written as a
//! circuit (the coin's `docs/recursion.md`, "What the whole verifier still needs").
//!
//! The transcript, from the state its header leaves: the coordinates drawn, five lanes each, the state hashed
//! when its lanes are spent; then the first round's 64 values bound and the skip challenge `z` read; then a
//! round's two coefficients bound and its challenge read, as [`super::rounds`]'s.
//!
//! ```text
//!     state' = SHAKE256(state)                      a draw
//!     state' = SHAKE256(state, the 64 values)       the first round
//!     state' = SHAKE256(state, c1, c2)              a round
//! ```
//!
//! The first round is a polynomial on a window of 128 nodes, zero on the first 64 and sent on the others. With
//! `L_i` the window's Lagrange basis, `r` a round's coordinate (seven fixed, the others drawn) and `chi` its
//! challenge:
//!
//! ```text
//!     claim  = the sum over the values of L_(64 + i)(z) value_i
//!     claim' = claim + r (c1 + c2) + chi (c1 + chi c2)
//!     left   = a b + c + claim
//! ```
//!
//! and the weight of each of the mask's values in what is left: `L_(64 + i)(z)` for the first 64, then
//! `chi + r` and `chi^2 + r` a round.
//!
//! `L_i(z)` is the product of `z + node` over the other nodes by one constant. The 64 first nodes are in every
//! one, so their product is made once, and the rest by products before and after each node.
//!
//! The state before, the first round's values, the coefficients and the three evaluations are left free; the
//! challenges, the weights, what is left and the state after are theirs to read.

use alloc::vec;
use alloc::vec::Vec;
use core::ops::Range;

use p3_binary_field::{Poly64, Poly320};
use p3_field::{Field, PrimeCharacteristicRing};

use super::Gadget;
use super::keccak_rounds::KeccakRounds;
use super::layout::{Layout, Rows, Run};
use super::merkle::DIGEST;
use super::mul64::Mul64;
use super::rounds::{self, Element, Hold, LIMBS, Read};
use super::sponge::{self, PIECES, Place};
use crate::Witness;
use crate::circuit::{Circuit, Part, Port};
use crate::skip::{SKIP_SIZE, phi8};
use crate::wiring::Link;
use crate::zerocheck::fixed_challenges;

/// The bytes a draw's hash takes: the transcript's state.
const DRAW: [usize; 1] = [8 * DIGEST];

/// The bytes the first round's hash takes: the transcript's state, then the values.
const FIRST: [usize; 1 + SKIP_SIZE] = {
    let mut parts = [8 * LIMBS; 1 + SKIP_SIZE];
    parts[0] = 8 * DIGEST;
    parts
};

/// The bytes a round's hash takes: the transcript's state, then the two coefficients.
const ROUND: [usize; 3] = [8 * DIGEST, 8 * LIMBS, 8 * LIMBS];

/// The products in `GF(2^64)` of one in the challenge field.
const WHOLE: usize = 13;

/// The coordinates the protocol fixes.
const FIXED: usize = 7;

/// The kinds: the permutations' pieces, the products, the draws' hashes' messages, the first round's, the
/// rounds', the challenges read, the elements held.
const KINDS: usize = 7;

/// The zerocheck's run of each kind.
pub(super) type Runs = [Run; KINDS];

/// The constants held: the Lagrange basis' denominator, the window's nodes, the fixed coordinates.
const CONSTANTS: usize = 1 + 2 * SKIP_SIZE + FIXED;

/// The window's node `at`.
fn node(at: usize) -> [u64; LIMBS] {
    [phi8(at as u8).to_bits(), 0, 0, 0, 0]
}

/// The constants' values, in the order held.
fn constants() -> Vec<[u64; LIMBS]> {
    let nodes = (1..2 * SKIP_SIZE).map(|at| phi8(at as u8));
    let denominator = nodes
        .fold(Poly64::ONE, |product, node| product * node)
        .inverse();
    let fixed = fixed_challenges().map(|r| r.coefficients().map(Poly64::to_bits));
    [[denominator.to_bits(), 0, 0, 0, 0]]
        .into_iter()
        .chain((0..2 * SKIP_SIZE).map(node))
        .chain(fixed)
        .collect()
}

/// A zerocheck's shape.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Zerocheck {
    /// The rounds after the first: the variables past the skip.
    pub rounds: usize,
    /// The lanes of the state given that the transcript has not yet given out.
    pub left: usize,
}

impl Zerocheck {
    /// The coordinates drawn.
    const fn drawn(&self) -> usize {
        self.rounds - FIXED
    }

    /// The hashes the coordinates drawn take after the state given.
    const fn hashes(&self) -> usize {
        (LIMBS * self.drawn() - self.left).div_ceil(DIGEST)
    }

    /// Where the drawn lane `at` is: the state it is of, the given one first, and the lane there.
    const fn lane(&self, at: usize) -> (usize, usize) {
        if at < self.left {
            return (0, self.left - 1 - at);
        }
        (
            1 + (at - self.left) / DIGEST,
            DIGEST - 1 - (at - self.left) % DIGEST,
        )
    }

    /// The mask's values the zerocheck weighs.
    #[must_use]
    pub const fn values(&self) -> usize {
        SKIP_SIZE + 2 * self.rounds
    }

    /// The products in the challenge field: the basis (the first nodes, those before, those after, the two
    /// together), the values weighed, four a round, the evaluations'.
    const fn products(&self) -> usize {
        SKIP_SIZE
            + (SKIP_SIZE - 1)
            + (SKIP_SIZE - 2)
            + (SKIP_SIZE - 1)
            + SKIP_SIZE
            + 4 * self.rounds
            + 1
    }

    /// The elements held: the constants, the evaluations, the weights and what is left.
    const fn held(&self) -> usize {
        CONSTANTS + 3 + self.values() + 1
    }

    /// A run of each kind in a layout.
    ///
    /// # Panics
    ///
    /// No coordinate is drawn, or more lanes are left than a state has or the drawn take.
    pub(super) fn take(&self, layout: &mut Layout) -> Runs {
        assert!(
            self.rounds > FIXED && self.left <= DIGEST && self.left < LIMBS * self.drawn(),
            "a zerocheck's shape"
        );
        let permutations = self.hashes()
            + sponge::blocks_plain(&FIRST)
            + self.rounds * sponge::blocks_plain(&ROUND);
        [
            layout.take("keccak", KeccakRounds::circuit, PIECES * permutations),
            layout.take("mul64", Mul64::circuit, WHOLE * self.products()),
            layout.take(
                "pack of a state",
                || sponge::pack_plain(&DRAW),
                self.hashes(),
            ),
            layout.take(
                "pack of a state and a skip's values",
                || sponge::pack_plain(&FIRST),
                1,
            ),
            layout.take(
                "pack of a state and two elements",
                || sponge::pack_plain(&ROUND),
                self.rounds,
            ),
            layout.take("read", Read::circuit, self.drawn() + 1 + self.rounds),
            layout.take("hold", Hold::circuit, self.held()),
        ]
    }

    /// A layout of the zerocheck alone, and its runs in it.
    fn alone(&self) -> (Layout, Runs) {
        let mut layout = Layout::default();
        let runs = self.take(&mut layout);
        (layout, runs)
    }

    /// The circuit of the zerocheck alone.
    ///
    /// # Panics
    ///
    /// As [`Zerocheck::take`].
    #[must_use]
    pub fn circuit(&self) -> Circuit {
        self.alone().0.circuit()
    }

    /// Where the free values are, in [`Zerocheck::circuit`].
    ///
    /// # Panics
    ///
    /// The circuit is not [`Zerocheck::circuit`]'s.
    #[must_use]
    pub fn words(&self, circuit: &Circuit) -> Words {
        let (layout, runs) = self.alone();
        self.words_at(&layout, circuit, &runs)
    }

    /// Where hash `hash` is: the draws', the first round's, then the rounds'.
    fn place<'a>(&self, parts: &'a [Part; KINDS], hash: usize) -> (Place<'a>, &'static [usize]) {
        let (draws, first, blocks) = (
            self.hashes(),
            sponge::blocks_plain(&FIRST),
            sponge::blocks_plain(&ROUND),
        );
        let pieces = &parts[0];
        if hash < draws {
            return (
                Place {
                    pieces,
                    first: PIECES * hash,
                    packed: &parts[2],
                    copy: hash,
                },
                &DRAW,
            );
        }
        if hash == draws {
            return (
                Place {
                    pieces,
                    first: PIECES * draws,
                    packed: &parts[3],
                    copy: 0,
                },
                &FIRST,
            );
        }
        let round = hash - draws - 1;
        let at = PIECES * (draws + first + blocks * round);
        (
            Place {
                pieces,
                first: at,
                packed: &parts[4],
                copy: round,
            },
            &ROUND,
        )
    }

    /// [`Zerocheck::words`] of a zerocheck whose runs in a layout are `runs`.
    pub(super) fn words_at(&self, layout: &Layout, circuit: &Circuit, runs: &Runs) -> Words {
        let parts = runs.map(|run| layout.part(circuit, run));
        let held = |copy: usize| at(&parts[6], copy, Port::Input(0));
        let read = |copy: usize| at(&parts[5], copy, Port::Output(0));
        let (n, draws) = (self.rounds, self.hashes());
        let (last, bytes) = self.place(&parts, draws + n);
        let end = last.output(bytes).start;
        let first = self.place(&parts, draws).0;
        let round = |round: usize| self.place(&parts, draws + 1 + round).0;
        Words {
            start: self.place(&parts, 0).0.part(0),
            first: (0..SKIP_SIZE).map(|value| first.part(1 + value)).collect(),
            rounds: (0..n)
                .map(|at| [round(at).part(1), round(at).part(2)])
                .collect(),
            evals: core::array::from_fn(|eval| held(CONSTANTS + eval)),
            drawn: (0..self.drawn()).map(read).collect(),
            skip: read(self.drawn()),
            challenges: (0..n).map(|at| read(self.drawn() + 1 + at)).collect(),
            weights: (0..self.values())
                .map(|value| held(CONSTANTS + 3 + value))
                .collect(),
            left: held(CONSTANTS + 3 + self.values()),
            end: end..end + DIGEST,
        }
    }

    /// The links of the zerocheck alone, an instance at `slot` of a block.
    ///
    /// # Panics
    ///
    /// The circuit is not [`Zerocheck::circuit`]'s.
    #[must_use]
    pub fn links(&self, circuit: &Circuit, slot: usize) -> Vec<Link> {
        let (layout, runs) = self.alone();
        self.links_at(&layout, circuit, &runs, slot)
    }

    /// [`Zerocheck::links`] of a zerocheck whose runs in a layout are `runs`.
    pub(super) fn links_at(
        &self,
        layout: &Layout,
        circuit: &Circuit,
        runs: &Runs,
        slot: usize,
    ) -> Vec<Link> {
        let (parts, free) = (
            runs.map(|run| layout.part(circuit, run)),
            self.words_at(layout, circuit, runs),
        );
        let (n, draws) = (self.rounds, self.hashes());
        let equal = |from: usize, to: usize| Link::equal((slot, from), (slot, to));
        let mut links = Vec::new();
        // The transcript: each hash takes the state the last one left.
        let mut states = vec![free.start.start];
        for hash in 0..=draws + n {
            let (place, bytes) = self.place(&parts, hash);
            links.extend(sponge::links_plain(&place, bytes, slot));
            if hash > 0 {
                let from = states[hash];
                links
                    .extend((0..DIGEST).map(|lane| equal(from + lane, place.part(0).start + lane)));
            }
            states.push(place.output(bytes).start);
        }
        // The coordinates drawn: lane after lane, of the state given and each draw's.
        let input = |copy: usize| at(&parts[5], copy, Port::Input(0)).start;
        for lane in 0..LIMBS * self.drawn() {
            let (state, within) = self.lane(lane);
            links.push(equal(
                states[state] + within,
                input(lane / LIMBS) + lane % LIMBS,
            ));
        }
        // The skip challenge and each round's: the end of its own state.
        for read in 0..=n {
            let state = states[draws + 1 + read];
            links.extend(
                (0..LIMBS).map(|limb| {
                    equal(state + DIGEST - 1 - limb, input(self.drawn() + read) + limb)
                }),
            );
        }
        let held = |copy: usize| rounds::held(&at(&parts[6], copy, Port::Input(0)));
        for (copy, value) in constants().into_iter().enumerate() {
            let words = at(&parts[6], copy, Port::Input(0));
            links.extend(
                words
                    .zip(value)
                    .map(|(word, limb)| Link::fixed((slot, word), limb)),
            );
        }
        let mut made = 0;
        let mut product = |links: &mut Vec<Link>, factors: [&Element; 2]| {
            made += WHOLE;
            rounds::product(links, slot, &parts[1], made - WHOLE, factors)
        };
        // An element said to be the one in `words`: the two sum to zero.
        let same = |links: &mut Vec<Link>, of: &Element, words: &Range<usize>| {
            let all = rounds::sum(&[of, &rounds::held(words)]);
            links.extend(all.into_iter().map(|words| rounds::zero(slot, words)));
        };
        // The basis at the skip challenge, on the nodes the values are sent on.
        let z = rounds::held(&free.skip);
        let less = |at: usize| rounds::sum(&[&z, &held(1 + at)]);
        let mut before =
            vec![(0..SKIP_SIZE).fold(held(0), |all, at| product(&mut links, [&all, &less(at)]))];
        for at in 1..SKIP_SIZE {
            before.push(product(
                &mut links,
                [&before[at - 1], &less(SKIP_SIZE + at - 1)],
            ));
        }
        let mut after = vec![less(2 * SKIP_SIZE - 1)];
        for at in (1..SKIP_SIZE - 1).rev() {
            after.push(product(
                &mut links,
                [&after[after.len() - 1], &less(SKIP_SIZE + at)],
            ));
        }
        after.reverse();
        let basis: Vec<Element> = (0..SKIP_SIZE)
            .map(|at| match after.get(at) {
                Some(after) => product(&mut links, [&before[at], after]),
                None => before[at].clone(),
            })
            .collect();
        for (weight, words) in basis.iter().zip(&free.weights) {
            same(&mut links, weight, words);
        }
        let terms: Vec<Element> = (free.weights.iter().zip(&free.first))
            .map(|(weight, value)| {
                product(&mut links, [&rounds::held(weight), &rounds::held(value)])
            })
            .collect();
        let mut claim = rounds::sum(&terms.iter().collect::<Vec<_>>());
        // The rounds, and each one's two weights.
        for round in 0..n {
            let r = match round.checked_sub(FIXED) {
                None => held(1 + 2 * SKIP_SIZE + round),
                Some(drawn) => rounds::held(&free.drawn[drawn]),
            };
            let [c1, c2] = free.rounds[round].each_ref().map(rounds::held);
            let chi = rounds::held(&free.challenges[round]);
            let start = product(&mut links, [&r, &rounds::sum(&[&c1, &c2])]);
            let inner = product(&mut links, [&chi, &c2]);
            let outer = product(&mut links, [&chi, &rounds::sum(&[&c1, &inner])]);
            let square = product(&mut links, [&chi, &chi]);
            claim = rounds::sum(&[&claim, &start, &outer]);
            same(
                &mut links,
                &rounds::sum(&[&chi, &r]),
                &free.weights[SKIP_SIZE + 2 * round],
            );
            same(
                &mut links,
                &rounds::sum(&[&square, &r]),
                &free.weights[SKIP_SIZE + 2 * round + 1],
            );
        }
        let [a, b, c] = free.evals.each_ref().map(rounds::held);
        let ab = product(&mut links, [&a, &b]);
        same(&mut links, &rounds::sum(&[&ab, &c, &claim]), &free.left);
        links
    }

    /// The witness of the zerocheck alone from what [`Zerocheck::fill`] takes, one instance; and what it comes
    /// to.
    ///
    /// # Panics
    ///
    /// As [`Zerocheck::fill`].
    #[must_use]
    pub fn witness(&self, circuit: &Circuit, given: &Given<'_>) -> (Witness, Ran) {
        let ((layout, runs), mut filled) = (self.alone(), Rows::default());
        let ran = self.fill(&runs, &mut filled, given);
        (layout.witness(circuit, &filled), ran)
    }

    /// The copies of each run, into `filled`; and what the zerocheck comes to.
    ///
    /// # Panics
    ///
    /// The first round's values or the rounds are not of the shape.
    pub(super) fn fill(&self, runs: &Runs, filled: &mut Rows, given: &Given<'_>) -> Ran {
        let n = self.rounds;
        assert_eq!(
            (given.first.len(), given.rounds.len()),
            (SKIP_SIZE, n),
            "the zerocheck's shape"
        );
        let piece = KeccakRounds::circuit();
        let element = |limbs: [u64; LIMBS]| Poly320::new(limbs.map(Poly64::new));
        let limbs = |element: Poly320| element.coefficients().map(Poly64::to_bits);
        let bytes = |lanes: &[u64]| -> Vec<u8> {
            lanes.iter().flat_map(|lane| lane.to_le_bytes()).collect()
        };
        let (mut pieces, mut draws, mut packed, mut products) =
            (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        let mut product = |a: [u64; LIMBS], b: [u64; LIMBS]| {
            products.extend_from_slice(&Mul64::instances(a, b)[..WHOLE]);
            limbs(element(a) * element(b))
        };
        let add = |a: [u64; LIMBS], b: [u64; LIMBS]| -> [u64; LIMBS] {
            core::array::from_fn(|limb| a[limb] ^ b[limb])
        };
        // The coordinates drawn.
        let (mut state, mut lanes) = (given.state, given.state.to_vec());
        for _ in 0..self.hashes() {
            let (permutations, input, out) = sponge::rows_plain(&piece, &DRAW, &[bytes(&state)]);
            pieces.extend(permutations);
            draws.push(input);
            state.copy_from_slice(&out[..DIGEST]);
            lanes.extend(state);
        }
        let lane = |at: usize| {
            let (state, within) = self.lane(at);
            lanes[DIGEST * state + within]
        };
        let mut reads: Vec<Read> = (0..self.drawn())
            .map(|coordinate| Read(core::array::from_fn(|limb| lane(LIMBS * coordinate + limb))))
            .collect();
        let drawn: Vec<[u64; LIMBS]> = reads
            .iter()
            .map(|read| read.0.map(u64::swap_bytes))
            .collect();
        // The first round and the skip challenge.
        let mut bind = |state: &mut [u64; DIGEST], parts: &[usize], sent: &[[u64; LIMBS]]| {
            let message: Vec<Vec<u8>> = [bytes(&state[..])]
                .into_iter()
                .chain(sent.iter().map(|of| bytes(of)))
                .collect();
            let (permutations, input, out) = sponge::rows_plain(&piece, parts, &message);
            pieces.extend(permutations);
            state.copy_from_slice(&out[..DIGEST]);
            let read = Read(core::array::from_fn(|limb| state[DIGEST - 1 - limb]));
            reads.push(read);
            (input, read.0.map(u64::swap_bytes))
        };
        let (first, z) = bind(&mut state, &FIRST, given.first);
        let fixed = constants();
        let less = |at: usize| add(z, fixed[1 + at]);
        let mut before = vec![(0..SKIP_SIZE).fold(fixed[0], |all, at| product(all, less(at)))];
        for at in 1..SKIP_SIZE {
            before.push(product(before[at - 1], less(SKIP_SIZE + at - 1)));
        }
        let mut after = vec![less(2 * SKIP_SIZE - 1)];
        for at in (1..SKIP_SIZE - 1).rev() {
            after.push(product(after[after.len() - 1], less(SKIP_SIZE + at)));
        }
        after.reverse();
        let mut weights: Vec<[u64; LIMBS]> = (0..SKIP_SIZE)
            .map(|at| {
                after
                    .get(at)
                    .map_or(before[at], |&after| product(before[at], after))
            })
            .collect();
        let mut claim = [0; LIMBS];
        for (at, &value) in given.first.iter().enumerate() {
            claim = add(claim, product(weights[at], value));
        }
        // The rounds.
        let mut challenges = Vec::new();
        for (round, coeffs) in given.rounds.iter().enumerate() {
            let r = match round.checked_sub(FIXED) {
                None => fixed[1 + 2 * SKIP_SIZE + round],
                Some(at) => drawn[at],
            };
            let (input, chi) = bind(&mut state, &ROUND, coeffs);
            packed.push(input);
            let [c1, c2] = *coeffs;
            let start = product(r, add(c1, c2));
            let inner = product(chi, c2);
            let outer = product(chi, add(c1, inner));
            let square = product(chi, chi);
            claim = add(add(claim, start), outer);
            weights.extend([add(chi, r), add(square, r)]);
            challenges.push(chi);
        }
        let [a, b, c] = given.evals;
        let left = add(add(product(a, b), c), claim);
        let held = fixed
            .into_iter()
            .chain(given.evals)
            .chain(weights.iter().copied())
            .chain([left]);
        let held: Vec<Hold> = held.map(Hold).collect();
        filled.put_all(runs[0], &pieces);
        filled.put_all(runs[1], &products);
        filled.put(runs[2], draws);
        filled.put(runs[3], vec![first]);
        filled.put(runs[4], packed);
        filled.put_all(runs[5], &reads);
        filled.put_all(runs[6], &held);
        Ran {
            drawn,
            skip: z,
            challenges,
            weights,
            left,
            state,
        }
    }
}

/// The words of port `port` of copy `copy` of a part.
fn at(part: &Part, copy: usize, port: Port) -> Range<usize> {
    let port = part.kind().port(port).expect("a port of the part");
    part.word(copy, port.start)..part.word(copy, port.end)
}

/// The words of a zerocheck's free values, and of what it gives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Words {
    /// The transcript's state the coordinates are drawn from, its lanes left first.
    pub start: Range<usize>,
    /// The first round's values.
    pub first: Vec<Range<usize>>,
    /// Each round's two coefficients.
    pub rounds: Vec<[Range<usize>; 2]>,
    /// The three evaluations at the point.
    pub evals: [Range<usize>; 3],
    /// Each coordinate drawn.
    pub drawn: Vec<Range<usize>>,
    /// The skip challenge.
    pub skip: Range<usize>,
    /// Each round's challenge, in the order drawn.
    pub challenges: Vec<Range<usize>>,
    /// The weight of each of the mask's values.
    pub weights: Vec<Range<usize>>,
    /// What the evaluations leave of the claim: the mask's part.
    pub left: Range<usize>,
    /// The transcript's state after the last round.
    pub end: Range<usize>,
}

/// What a hidden proof carries of its zerocheck, with the state it starts from.
#[derive(Clone, Copy, Debug)]
pub struct Given<'a> {
    /// The transcript's state the coordinates are drawn from.
    pub state: [u64; DIGEST],
    /// The first round's values.
    pub first: &'a [[u64; LIMBS]],
    /// Each round's two coefficients.
    pub rounds: &'a [[[u64; LIMBS]; 2]],
    /// The three evaluations at the point.
    pub evals: [[u64; LIMBS]; 3],
}

/// What a zerocheck comes to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ran {
    /// The coordinates drawn.
    pub drawn: Vec<[u64; LIMBS]>,
    /// The skip challenge.
    pub skip: [u64; LIMBS],
    /// Each round's challenge, in the order drawn.
    pub challenges: Vec<[u64; LIMBS]>,
    /// The weight of each of the mask's values.
    pub weights: Vec<[u64; LIMBS]>,
    /// What the evaluations leave of the claim.
    pub left: [u64; LIMBS],
    /// The transcript's state after the last round.
    pub state: [u64; DIGEST],
}

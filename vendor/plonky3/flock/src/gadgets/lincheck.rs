//! The linear check's sumcheck as who checks a proof inside another runs it (`lincheck::reduce`), written as a
//! circuit (the coin's `docs/recursion.md`, "What the whole verifier still needs").
//!
//! The transcript, from the state the bound claims leave: the coordinates drawn for the public words and for
//! the links, and the batching challenge `alpha`, five lanes each; then the rounds, [`super::rounds`]'s; then
//! the 64 slices bound and the skip coordinate read.
//!
//! With `a`, `b`, `c` the zerocheck's evaluations and `target` what the public words and the links' constants
//! come to, which is told and settled by who has the circuit:
//!
//! ```text
//!     running  = a + alpha b + alpha^2 c + alpha^3 + target
//!     running' = q0 + r (running + q_inf + r q_inf)             a round
//!     value    = the sum over the slices of L_i(skip) slice_i   the claim left to open
//! ```
//!
//! `L_i` is the Lagrange basis of the 64 nodes: the weights of a word's bits in the opening's claim.
//!
//! The state before, the evaluations, the target, the rounds' messages and the slices are left free; the
//! coordinates drawn, the challenges, the basis, the value, what the rounds end at and the state after are
//! theirs to read. What the rounds end at is not closed here: that takes the circuit (`Settling::holds`).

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

/// The bytes a draw's hash takes: the transcript's state.
const DRAW: [usize; 1] = [8 * DIGEST];

/// The bytes a round's hash takes: the transcript's state, then the two messages.
const ROUND: [usize; 3] = [8 * DIGEST, 8 * LIMBS, 8 * LIMBS];

/// The bytes the slices' hash takes: the transcript's state, then the slices.
const SLICES: [usize; 1 + SKIP_SIZE] = {
    let mut parts = [8 * LIMBS; 1 + SKIP_SIZE];
    parts[0] = 8 * DIGEST;
    parts
};

/// The products in `GF(2^64)` of one in the challenge field.
const WHOLE: usize = 13;

/// The kinds: the permutations' pieces, the products, the draws' hashes' messages, the rounds', the slices',
/// the challenges read, the elements held.
const KINDS: usize = 7;

/// The linear check's run of each kind.
pub(super) type Runs = [Run; KINDS];

/// The constants held: the Lagrange basis' denominator, the nodes.
const CONSTANTS: usize = 1 + SKIP_SIZE;

/// The constants' values, in the order held.
fn constants() -> Vec<[u64; LIMBS]> {
    let node = |at: usize| phi8(at as u8);
    let denominator = (1..SKIP_SIZE)
        .map(node)
        .fold(Poly64::ONE, |product, node| product * node)
        .inverse();
    let nodes = (0..SKIP_SIZE).map(node);
    (([denominator].into_iter()).chain(nodes))
        .map(|of| [of.to_bits(), 0, 0, 0, 0])
        .collect()
}

/// A linear check's shape.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lincheck {
    /// The rounds: a block's slots and an instance's words.
    pub rounds: usize,
    /// The coordinates drawn for the public words, or none.
    pub ports: usize,
    /// The coordinates drawn for the links, or none.
    pub wires: usize,
    /// The lanes of the state given that the transcript has not yet given out.
    pub left: usize,
}

impl Lincheck {
    /// The elements drawn before the rounds: the coordinates and the batching challenge.
    const fn drawn(&self) -> usize {
        self.ports + self.wires + 1
    }

    /// The hashes they take after the state given.
    const fn hashes(&self) -> usize {
        (LIMBS * self.drawn())
            .saturating_sub(self.left)
            .div_ceil(DIGEST)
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

    /// The products in the challenge field: the claims batched, two a round, the basis (the nodes before,
    /// those after, the two together), the slices weighed.
    const fn products(&self) -> usize {
        4 + 2 * self.rounds + (SKIP_SIZE - 1) + (SKIP_SIZE - 2) + (SKIP_SIZE - 1) + SKIP_SIZE
    }

    /// The elements held: the constants, the evaluations, the target, what the rounds end at, the basis and
    /// the value.
    const fn held(&self) -> usize {
        CONSTANTS + 3 + 1 + 1 + SKIP_SIZE + 1
    }

    /// A run of each kind in a layout.
    ///
    /// # Panics
    ///
    /// There is no round, or more lanes are left than a state has.
    pub(super) fn take(&self, layout: &mut Layout) -> Runs {
        assert!(
            self.rounds > 0 && self.left <= DIGEST,
            "a linear check's shape"
        );
        let permutations = self.hashes()
            + self.rounds * sponge::blocks_plain(&ROUND)
            + sponge::blocks_plain(&SLICES);
        [
            layout.take("keccak", KeccakRounds::circuit, PIECES * permutations),
            layout.take("mul64", Mul64::circuit, WHOLE * self.products()),
            layout.take(
                "pack of a state",
                || sponge::pack_plain(&DRAW),
                self.hashes(),
            ),
            layout.take(
                "pack of a state and two elements",
                || sponge::pack_plain(&ROUND),
                self.rounds,
            ),
            layout.take(
                "pack of a state and a skip's values",
                || sponge::pack_plain(&SLICES),
                1,
            ),
            layout.take("read", Read::circuit, self.drawn() + self.rounds + 1),
            layout.take("hold", Hold::circuit, self.held()),
        ]
    }

    /// A layout of the linear check alone, and its runs in it.
    fn alone(&self) -> (Layout, Runs) {
        let mut layout = Layout::default();
        let runs = self.take(&mut layout);
        (layout, runs)
    }

    /// The circuit of the linear check alone.
    ///
    /// # Panics
    ///
    /// As [`Lincheck::take`].
    #[must_use]
    pub fn circuit(&self) -> Circuit {
        self.alone().0.circuit()
    }

    /// Where the free values are, in [`Lincheck::circuit`].
    ///
    /// # Panics
    ///
    /// The circuit is not [`Lincheck::circuit`]'s.
    #[must_use]
    pub fn words(&self, circuit: &Circuit) -> Words {
        let (layout, runs) = self.alone();
        self.words_at(&layout, circuit, &runs)
    }

    /// Where hash `hash` is: the draws', the rounds', then the slices'.
    fn place<'a>(&self, parts: &'a [Part; KINDS], hash: usize) -> (Place<'a>, &'static [usize]) {
        let (draws, blocks) = (self.hashes(), sponge::blocks_plain(&ROUND));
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
        let round = hash - draws;
        let first = PIECES * (draws + blocks * round);
        if round < self.rounds {
            return (
                Place {
                    pieces,
                    first,
                    packed: &parts[3],
                    copy: round,
                },
                &ROUND,
            );
        }
        (
            Place {
                pieces,
                first,
                packed: &parts[4],
                copy: 0,
            },
            &SLICES,
        )
    }

    /// [`Lincheck::words`] of a linear check whose runs in a layout are `runs`.
    pub(super) fn words_at(&self, layout: &Layout, circuit: &Circuit, runs: &Runs) -> Words {
        let parts = runs.map(|run| layout.part(circuit, run));
        let held = |copy: usize| at(&parts[6], copy, Port::Input(0));
        let read = |copy: usize| at(&parts[5], copy, Port::Output(0));
        let (n, draws) = (self.rounds, self.hashes());
        let (last, bytes) = self.place(&parts, draws + n);
        let end = last.output(bytes).start;
        let round = |round: usize| self.place(&parts, draws + round).0;
        Words {
            start: self.place(&parts, 0).0.part(0),
            evals: core::array::from_fn(|eval| held(CONSTANTS + eval)),
            target: held(CONSTANTS + 3),
            rounds: (0..n)
                .map(|at| [round(at).part(1), round(at).part(2)])
                .collect(),
            slices: (0..SKIP_SIZE).map(|slice| last.part(1 + slice)).collect(),
            ports: (0..self.ports).map(read).collect(),
            wires: (self.ports..self.ports + self.wires).map(read).collect(),
            alpha: read(self.drawn() - 1),
            challenges: (0..n).map(|at| read(self.drawn() + at)).collect(),
            skip: read(self.drawn() + n),
            expected: held(CONSTANTS + 4),
            basis: (0..SKIP_SIZE)
                .map(|node| held(CONSTANTS + 5 + node))
                .collect(),
            value: held(CONSTANTS + 5 + SKIP_SIZE),
            end: end..end + DIGEST,
        }
    }

    /// The links of the linear check alone, an instance at `slot` of a block.
    ///
    /// # Panics
    ///
    /// The circuit is not [`Lincheck::circuit`]'s.
    #[must_use]
    pub fn links(&self, circuit: &Circuit, slot: usize) -> Vec<Link> {
        let (layout, runs) = self.alone();
        self.links_at(&layout, circuit, &runs, slot)
    }

    /// [`Lincheck::links`] of a linear check whose runs in a layout are `runs`.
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
        // The elements drawn: lane after lane, of the state given and each draw's.
        let input = |copy: usize| at(&parts[5], copy, Port::Input(0)).start;
        for lane in 0..LIMBS * self.drawn() {
            let (state, within) = self.lane(lane);
            links.push(equal(
                states[state] + within,
                input(lane / LIMBS) + lane % LIMBS,
            ));
        }
        // Each round's challenge and the skip coordinate: the end of its own state.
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
        // The claims batched, with the pin's one and the target.
        let alpha = rounds::held(&free.alpha);
        let [a, b, c] = free.evals.each_ref().map(rounds::held);
        let by = product(&mut links, [&alpha, &b]);
        let square = product(&mut links, [&alpha, &alpha]);
        let squared = product(&mut links, [&square, &c]);
        let cube = product(&mut links, [&square, &alpha]);
        let mut running = rounds::sum(&[&a, &by, &squared, &cube, &rounds::held(&free.target)]);
        for round in 0..n {
            let [at_zero, at_infinity] = free.rounds[round].each_ref().map(rounds::held);
            let r = rounds::held(&free.challenges[round]);
            let inner = product(&mut links, [&r, &at_infinity]);
            let outer = product(
                &mut links,
                [&r, &rounds::sum(&[&running, &at_infinity, &inner])],
            );
            running = rounds::sum(&[&at_zero, &outer]);
        }
        same(&mut links, &running, &free.expected);
        // The basis at the skip coordinate, and the slices by it.
        let skip = rounds::held(&free.skip);
        let less = |at: usize| rounds::sum(&[&skip, &held(1 + at)]);
        let mut before = vec![held(0)];
        for at in 1..SKIP_SIZE {
            before.push(product(&mut links, [&before[at - 1], &less(at - 1)]));
        }
        let mut after = vec![less(SKIP_SIZE - 1)];
        for at in (1..SKIP_SIZE - 1).rev() {
            after.push(product(&mut links, [&after[after.len() - 1], &less(at)]));
        }
        after.reverse();
        for (node, words) in free.basis.iter().enumerate() {
            let weight = match after.get(node) {
                Some(after) => product(&mut links, [&before[node], after]),
                None => before[node].clone(),
            };
            same(&mut links, &weight, words);
        }
        let terms: Vec<Element> = (free.basis.iter().zip(&free.slices))
            .map(|(weight, slice)| {
                product(&mut links, [&rounds::held(weight), &rounds::held(slice)])
            })
            .collect();
        same(
            &mut links,
            &rounds::sum(&terms.iter().collect::<Vec<_>>()),
            &free.value,
        );
        links
    }

    /// The witness of the linear check alone from what [`Lincheck::fill`] takes, one instance; and what it
    /// comes to.
    ///
    /// # Panics
    ///
    /// As [`Lincheck::fill`].
    #[must_use]
    pub fn witness(&self, circuit: &Circuit, given: &Given<'_>) -> (Witness, Ran) {
        let ((layout, runs), mut filled) = (self.alone(), Rows::default());
        let ran = self.fill(&runs, &mut filled, given);
        (layout.witness(circuit, &filled), ran)
    }

    /// The copies of each run, into `filled`; and what the linear check comes to.
    ///
    /// # Panics
    ///
    /// The rounds or the slices are not of the shape.
    pub(super) fn fill(&self, runs: &Runs, filled: &mut Rows, given: &Given<'_>) -> Ran {
        let n = self.rounds;
        assert_eq!(
            (given.rounds.len(), given.slices.len()),
            (n, SKIP_SIZE),
            "the linear check's shape"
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
        // The elements drawn.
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
            .map(|drawn| Read(core::array::from_fn(|limb| lane(LIMBS * drawn + limb))))
            .collect();
        let mut drawn: Vec<[u64; LIMBS]> = reads
            .iter()
            .map(|read| read.0.map(u64::swap_bytes))
            .collect();
        let alpha = drawn.pop().expect("the batching challenge");
        let wires = drawn.split_off(self.ports);
        // The claims batched, and the rounds.
        let [a, b, c] = given.evals;
        let (by, square) = (product(alpha, b), product(alpha, alpha));
        let (squared, cube) = (product(square, c), product(square, alpha));
        let mut running = [a, by, squared, cube, given.target]
            .into_iter()
            .fold([0; LIMBS], add);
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
        let mut challenges = Vec::new();
        for message in given.rounds {
            let (input, r) = bind(&mut state, &ROUND, message);
            packed.push(input);
            let [at_zero, at_infinity] = *message;
            let inner = product(r, at_infinity);
            running = add(at_zero, product(r, add(add(running, at_infinity), inner)));
            challenges.push(r);
        }
        let (slices, skip) = bind(&mut state, &SLICES, given.slices);
        // The basis and the value.
        let fixed = constants();
        let less = |at: usize| add(skip, fixed[1 + at]);
        let mut before = vec![fixed[0]];
        for at in 1..SKIP_SIZE {
            before.push(product(before[at - 1], less(at - 1)));
        }
        let mut after = vec![less(SKIP_SIZE - 1)];
        for at in (1..SKIP_SIZE - 1).rev() {
            after.push(product(after[after.len() - 1], less(at)));
        }
        after.reverse();
        let basis: Vec<[u64; LIMBS]> = (0..SKIP_SIZE)
            .map(|node| match after.get(node) {
                Some(&after) => product(before[node], after),
                None => before[node],
            })
            .collect();
        let mut value = [0; LIMBS];
        for (&weight, &slice) in basis.iter().zip(given.slices) {
            value = add(value, product(weight, slice));
        }
        let held = (fixed
            .into_iter()
            .chain(given.evals)
            .chain([given.target, running]))
        .chain(basis.iter().copied())
        .chain([value]);
        let held: Vec<Hold> = held.map(Hold).collect();
        filled.put_all(runs[0], &pieces);
        filled.put_all(runs[1], &products);
        filled.put(runs[2], draws);
        filled.put(runs[3], packed);
        filled.put(runs[4], vec![slices]);
        filled.put_all(runs[5], &reads);
        filled.put_all(runs[6], &held);
        Ran {
            ports: drawn,
            wires,
            alpha,
            challenges,
            skip,
            expected: running,
            basis,
            value,
            state,
        }
    }
}

/// The words of port `port` of copy `copy` of a part.
fn at(part: &Part, copy: usize, port: Port) -> Range<usize> {
    let port = part.kind().port(port).expect("a port of the part");
    part.word(copy, port.start)..part.word(copy, port.end)
}

/// The words of a linear check's free values, and of what it gives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Words {
    /// The transcript's state the coordinates are drawn from, its lanes left first.
    pub start: Range<usize>,
    /// The zerocheck's three evaluations.
    pub evals: [Range<usize>; 3],
    /// What the public words and the links' constants come to, as told.
    pub target: Range<usize>,
    /// Each round's messages.
    pub rounds: Vec<[Range<usize>; 2]>,
    /// The slices.
    pub slices: Vec<Range<usize>>,
    /// The coordinates drawn for the public words.
    pub ports: Vec<Range<usize>>,
    /// The coordinates drawn for the links.
    pub wires: Vec<Range<usize>>,
    /// The batching challenge.
    pub alpha: Range<usize>,
    /// Each round's challenge, in the order drawn.
    pub challenges: Vec<Range<usize>>,
    /// The skip coordinate of the claim left.
    pub skip: Range<usize>,
    /// What the rounds end at.
    pub expected: Range<usize>,
    /// The Lagrange basis at the skip coordinate: the weights of a word's bits in the claim left.
    pub basis: Vec<Range<usize>>,
    /// The value of the claim left.
    pub value: Range<usize>,
    /// The transcript's state after the slices: three of its lanes are left.
    pub end: Range<usize>,
}

/// What a proof carries of its linear check, with what the check starts from.
#[derive(Clone, Copy, Debug)]
pub struct Given<'a> {
    /// The transcript's state the coordinates are drawn from.
    pub state: [u64; DIGEST],
    /// The zerocheck's three evaluations.
    pub evals: [[u64; LIMBS]; 3],
    /// What the public words and the links' constants come to, as told.
    pub target: [u64; LIMBS],
    /// Each round's messages, at zero and at infinity.
    pub rounds: &'a [[[u64; LIMBS]; 2]],
    /// The slices.
    pub slices: &'a [[u64; LIMBS]],
}

/// What a linear check comes to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ran {
    /// The coordinates drawn for the public words.
    pub ports: Vec<[u64; LIMBS]>,
    /// The coordinates drawn for the links.
    pub wires: Vec<[u64; LIMBS]>,
    /// The batching challenge.
    pub alpha: [u64; LIMBS],
    /// Each round's challenge, in the order drawn.
    pub challenges: Vec<[u64; LIMBS]>,
    /// The skip coordinate of the claim left.
    pub skip: [u64; LIMBS],
    /// What the rounds end at.
    pub expected: [u64; LIMBS],
    /// The Lagrange basis at the skip coordinate.
    pub basis: Vec<[u64; LIMBS]>,
    /// The value of the claim left.
    pub value: [u64; LIMBS],
    /// The transcript's state after the slices.
    pub state: [u64; DIGEST],
}

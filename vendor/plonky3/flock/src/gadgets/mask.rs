//! The mask's sumcheck as who checks a hidden proof runs it (`hidden::checked`), written as a circuit (the
//! coin's `docs/recursion.md`, "What the whole verifier still needs").
//!
//! The zerocheck leaves a claim and a weight for each of the mask's values. The transcript gives the cover's
//! point `c`, a coordinate from five lanes, the lanes taken from the last down and the state hashed when they
//! are spent:
//!
//! ```text
//!     state' = SHAKE256(state), 512 bits
//! ```
//!
//! Then the rounds, [`super::rounds`]'s, but the first: it is sent the cover's sum for its value at one, and
//! its value at zero is the claim it starts from.
//!
//! ```text
//!     state'   = SHAKE256(state, cover_sum, q_inf)
//!     running' = running + r (cover_sum + running + q_inf + r q_inf)
//! ```
//!
//! With `p` the rounds' challenges, the last first, the claim they end at is closed on the value sent:
//!
//! ```text
//!     at_point = the sum over the mask's values v and their limbs l of weight_v y^l eq(p, 4 (5 v + l))
//!     cover    = p_last by the product over the others of 1 + c_i + p_i
//!     running  = (at_point + cover) value
//! ```
//!
//! `eq(p, 4 j)` is a table over all but the last two coordinates, by `(1 + p)` of each of those two. A limb's
//! `y^l` moves words and costs no product, so a value's five entries are summed before its weight multiplies
//! them: a product for each value.
//!
//! The state and the claim before, the weights, the messages and the value are left free; the cover's point,
//! the rounds' point and the state after are theirs to read.

use alloc::vec;
use alloc::vec::Vec;
use core::ops::Range;

use p3_binary_field::{Poly64, Poly320};

use super::Gadget;
use super::keccak_rounds::KeccakRounds;
use super::layout::{Layout, Rows, Run};
use super::merkle::DIGEST;
use super::mul64::Mul64;
use super::rounds::{self, Element, Hold, LIMBS, Read};
use super::sponge::{self, PIECES, Place};
use crate::Witness;
use crate::circuit::{Circuit, Part, Port};
use crate::wiring::Link;

/// The bytes a draw's hash takes: the transcript's state.
const DRAW: [usize; 1] = [8 * DIGEST];

/// The bytes a round's hash takes: the transcript's state, then the two messages.
const ROUND: [usize; 3] = [8 * DIGEST, 8 * LIMBS, 8 * LIMBS];

/// The products in `GF(2^64)` of one in the challenge field.
const WHOLE: usize = 13;

/// The kinds: the permutations' pieces, the products, the draws' hashes' messages, the rounds', the challenges
/// read, the elements held.
const KINDS: usize = 6;

/// The mask's run of each kind.
pub(super) type Runs = [Run; KINDS];

/// A mask's shape.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mask {
    /// The rounds: the variables of the region's words.
    pub rounds: usize,
    /// The mask's values, a weight each.
    pub values: usize,
    /// The lanes of the state given that the transcript has not yet given out: the cover's point starts with
    /// them.
    pub left: usize,
}

impl Mask {
    /// The hashes the cover's point takes after the state given: its lanes are five a coordinate.
    const fn hashes(&self) -> usize {
        (LIMBS * (self.rounds - 1) - self.left).div_ceil(DIGEST)
    }

    /// Where the cover's lane `at` is: the state it is of, the given one first, and the lane there.
    const fn lane(&self, at: usize) -> (usize, usize) {
        if at < self.left {
            return (0, self.left - 1 - at);
        }
        (
            1 + (at - self.left) / DIGEST,
            DIGEST - 1 - (at - self.left) % DIGEST,
        )
    }

    /// The table's entries at a level: the first limbs' of the last level.
    const fn needed(&self, level: usize) -> usize {
        (LIMBS * self.values).div_ceil(1 << (self.rounds - 2 - level))
    }

    /// The products in the challenge field: two a round; the table's base and its odd entries; one a value;
    /// the cover's factors; the close.
    fn products(&self) -> usize {
        let table: usize = (1..=self.rounds - 2)
            .map(|level| self.needed(level).div_ceil(2))
            .sum();
        2 * self.rounds + 1 + table + self.values + (self.rounds - 1) + 1
    }

    /// The elements held: the one, the claim, the value, the weights, and the table's even entries.
    fn held(&self) -> usize {
        let table: usize = (1..=self.rounds - 2)
            .map(|level| self.needed(level).div_ceil(2))
            .sum();
        3 + self.values + table
    }

    /// A run of each kind in a layout.
    ///
    /// # Panics
    ///
    /// There are fewer than three rounds, the cover's point takes no hash, more lanes are left than a state
    /// has, or the values' limbs are more than the table holds.
    pub(super) fn take(&self, layout: &mut Layout) -> Runs {
        assert!(
            self.rounds > 2
                && self.left <= DIGEST
                && self.left < LIMBS * (self.rounds - 1)
                && LIMBS * self.values <= 1 << (self.rounds - 2),
            "a mask's shape"
        );
        let permutations = self.hashes() + self.rounds * sponge::blocks_plain(&ROUND);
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
            layout.take("read", Read::circuit, 2 * self.rounds - 1),
            layout.take("hold", Hold::circuit, self.held()),
        ]
    }

    /// A layout of the mask alone, and its runs in it.
    fn alone(&self) -> (Layout, Runs) {
        let mut layout = Layout::default();
        let runs = self.take(&mut layout);
        (layout, runs)
    }

    /// The circuit of the mask alone.
    ///
    /// # Panics
    ///
    /// As [`Mask::take`].
    #[must_use]
    pub fn circuit(&self) -> Circuit {
        self.alone().0.circuit()
    }

    /// Where the free values are, in [`Mask::circuit`].
    ///
    /// # Panics
    ///
    /// The circuit is not [`Mask::circuit`]'s.
    #[must_use]
    pub fn words(&self, circuit: &Circuit) -> Words {
        let (layout, runs) = self.alone();
        self.words_at(&layout, circuit, &runs)
    }

    /// Where hash `hash` is: the draws' first, then the rounds'.
    fn place<'a>(&self, parts: &'a [Part; KINDS], hash: usize) -> (Place<'a>, &'static [usize]) {
        let (draws, blocks) = (self.hashes(), sponge::blocks_plain(&ROUND));
        if hash < draws {
            let place = Place {
                pieces: &parts[0],
                first: PIECES * hash,
                packed: &parts[2],
                copy: hash,
            };
            return (place, &DRAW);
        }
        let round = hash - draws;
        let first = PIECES * (draws + blocks * round);
        (
            Place {
                pieces: &parts[0],
                first,
                packed: &parts[3],
                copy: round,
            },
            &ROUND,
        )
    }

    /// [`Mask::words`] of a mask whose runs in a layout are `runs`.
    pub(super) fn words_at(&self, layout: &Layout, circuit: &Circuit, runs: &Runs) -> Words {
        let parts = runs.map(|run| layout.part(circuit, run));
        let held = |copy: usize| at(&parts[5], copy, Port::Input(0));
        let read = |copy: usize| at(&parts[4], copy, Port::Output(0));
        let (last, bytes) = self.place(&parts, self.hashes() + self.rounds - 1);
        let end = last.output(bytes).start;
        let round = |round: usize| self.place(&parts, self.hashes() + round).0;
        Words {
            start: [self.place(&parts, 0).0.part(0), held(1)],
            weights: (0..self.values).map(|value| held(3 + value)).collect(),
            messages: (0..self.rounds)
                .map(|at| [round(at).part(1), round(at).part(2)])
                .collect(),
            value: held(2),
            cover: (0..self.rounds - 1).map(read).collect(),
            challenges: (0..self.rounds)
                .map(|at| read(self.rounds - 1 + at))
                .collect(),
            end: end..end + DIGEST,
        }
    }

    /// The links of the mask alone, an instance at `slot` of a block.
    ///
    /// # Panics
    ///
    /// The circuit is not [`Mask::circuit`]'s.
    #[must_use]
    pub fn links(&self, circuit: &Circuit, slot: usize) -> Vec<Link> {
        let (layout, runs) = self.alone();
        self.links_at(&layout, circuit, &runs, slot)
    }

    /// [`Mask::links`] of a mask whose runs in a layout are `runs`.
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
        let mut states = vec![free.start[0].start];
        for hash in 0..draws + n {
            let (place, bytes) = self.place(&parts, hash);
            links.extend(sponge::links_plain(&place, bytes, slot));
            let from = states[hash];
            if hash > 0 {
                links
                    .extend((0..DIGEST).map(|lane| equal(from + lane, place.part(0).start + lane)));
            }
            states.push(place.output(bytes).start);
        }
        // The cover's point: lane after lane from the last down, of the state given and each draw's.
        let input = |copy: usize| at(&parts[4], copy, Port::Input(0)).start;
        for lane in 0..LIMBS * (n - 1) {
            let (state, within) = self.lane(lane);
            links.push(equal(
                states[state] + within,
                input(lane / LIMBS) + lane % LIMBS,
            ));
        }
        // A round's challenge: the end of its own state.
        for round in 0..n {
            let state = states[draws + round + 1];
            links.extend(
                (0..LIMBS)
                    .map(|limb| equal(state + DIGEST - 1 - limb, input(n - 1 + round) + limb)),
            );
        }
        let (mut made, mut holds) = (0, 3 + self.values);
        let mut product = |links: &mut Vec<Link>, factors: [&Element; 2]| {
            made += WHOLE;
            rounds::product(links, slot, &parts[1], made - WHOLE, factors)
        };
        let held = |copy: usize| rounds::held(&at(&parts[5], copy, Port::Input(0)));
        // An element put in words of its own: the words and it sum to zero.
        let mut hold = |links: &mut Vec<Link>, of: &Element| {
            holds += 1;
            let own = held(holds - 1);
            let all = rounds::sum(&[of, &own]);
            links.extend(all.into_iter().map(|words| rounds::zero(slot, words)));
            own
        };
        // The one: the first element held, its first word one.
        let one = held(0);
        links.extend(
            (one.iter().enumerate())
                .map(|(limb, word)| Link::fixed((slot, word[0]), u64::from(limb == 0))),
        );
        let r: Vec<Element> = free.challenges.iter().map(rounds::held).collect();
        let message = |round: usize| free.messages[round].each_ref().map(rounds::held);
        // The rounds: the first's value at zero is the claim, and its first message the value at one.
        let mut running = rounds::held(&free.start[1]);
        for round in 0..n {
            let [first, at_infinity] = message(round);
            let inner = product(&mut links, [&r[round], &at_infinity]);
            let by = match round {
                0 => rounds::sum(&[&first, &running, &at_infinity, &inner]),
                _ => rounds::sum(&[&running, &at_infinity, &inner]),
            };
            let outer = product(&mut links, [&r[round], &by]);
            running = rounds::sum(&[if round == 0 { &running } else { &first }, &outer]);
        }
        // The point: the challenges, the last first. `eq` of it at every fourth word: the last two coordinates
        // at zero, then a level a coordinate, the odd entry the parent by the coordinate and the even one the
        // parent less the odd.
        let p = |at: usize| &r[n - 1 - at];
        let less = |of: &Element| rounds::sum(&[&one, of]);
        let base = product(&mut links, [&less(p(n - 1)), &less(p(n - 2))]);
        let mut table = vec![base];
        for level in 1..=n - 2 {
            let odd: Vec<Element> = (0..self.needed(level).div_ceil(2))
                .map(|parent| product(&mut links, [&table[parent], p(level - 1)]))
                .collect();
            table = (0..self.needed(level))
                .map(|entry| match entry % 2 {
                    1 => odd[entry / 2].clone(),
                    _ => hold(
                        &mut links,
                        &rounds::sum(&[&table[entry / 2], &odd[entry / 2]]),
                    ),
                })
                .collect();
        }
        // A value's five entries, each by its limb's power of `y`, by the value's weight.
        let mut terms: Vec<Element> = (free.weights.iter().enumerate())
            .map(|(value, weight)| {
                let entries: Vec<Element> = (0..LIMBS)
                    .map(|limb| by_y(&table[LIMBS * value + limb], limb))
                    .collect();
                let all: Vec<&Element> = entries.iter().collect();
                product(&mut links, [&rounds::held(weight), &rounds::sum(&all)])
            })
            .collect();
        // The cover's weights at the point.
        let mut cover = p(n - 1).clone();
        for (at, c) in free.cover.iter().enumerate() {
            cover = product(
                &mut links,
                [&cover, &rounds::sum(&[&one, &rounds::held(c), p(at)])],
            );
        }
        terms.push(cover);
        let all: Vec<&Element> = terms.iter().collect();
        let closed = product(&mut links, [&rounds::sum(&all), &rounds::held(&free.value)]);
        let end = rounds::sum(&[&running, &closed]);
        links.extend(end.into_iter().map(|words| rounds::zero(slot, words)));
        links
    }

    /// The witness of the mask alone from what [`Mask::fill`] takes, one instance; and what it comes to.
    ///
    /// # Panics
    ///
    /// As [`Mask::fill`].
    #[must_use]
    pub fn witness(&self, circuit: &Circuit, given: &Given<'_>) -> (Witness, Ran) {
        let ((layout, runs), mut filled) = (self.alone(), Rows::default());
        let ran = self.fill(&runs, &mut filled, given);
        (layout.witness(circuit, &filled), ran)
    }

    /// The copies of each run, into `filled`; and what the mask comes to.
    ///
    /// # Panics
    ///
    /// The weights or the messages are not of the shape.
    pub(super) fn fill(&self, runs: &Runs, filled: &mut Rows, given: &Given<'_>) -> Ran {
        let n = self.rounds;
        assert_eq!(
            (given.weights.len(), given.rounds.len()),
            (self.values, n - 1),
            "the mask's shape"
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
        // The cover's point.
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
        let mut reads: Vec<Read> = (0..n - 1)
            .map(|coordinate| Read(core::array::from_fn(|limb| lane(LIMBS * coordinate + limb))))
            .collect();
        let cover: Vec<[u64; LIMBS]> = reads
            .iter()
            .map(|read| read.0.map(u64::swap_bytes))
            .collect();
        // The rounds.
        let (mut challenges, mut running) = (Vec::new(), given.claim);
        for round in 0..n {
            let [first, at_infinity] = if round == 0 {
                [given.cover_sum, given.first]
            } else {
                given.rounds[round - 1]
            };
            let message = [bytes(&state), bytes(&first), bytes(&at_infinity)];
            let (permutations, input, out) = sponge::rows_plain(&piece, &ROUND, &message);
            pieces.extend(permutations);
            packed.push(input);
            state.copy_from_slice(&out[..DIGEST]);
            let read = Read(core::array::from_fn(|limb| state[DIGEST - 1 - limb]));
            let r = read.0.map(u64::swap_bytes);
            let mut by = add(add(running, at_infinity), product(r, at_infinity));
            if round == 0 {
                by = add(by, first);
            }
            running = add(if round == 0 { running } else { first }, product(r, by));
            reads.push(read);
            challenges.push(r);
        }
        // The close.
        let one = [1, 0, 0, 0, 0];
        let p = |at: usize| challenges[n - 1 - at];
        let mut later = Vec::new();
        let mut table = vec![product(add(one, p(n - 1)), add(one, p(n - 2)))];
        for level in 1..=n - 2 {
            let odd: Vec<[u64; LIMBS]> = (0..self.needed(level).div_ceil(2))
                .map(|parent| product(table[parent], p(level - 1)))
                .collect();
            table = (0..self.needed(level))
                .map(|entry| match entry % 2 {
                    1 => odd[entry / 2],
                    _ => {
                        let even = add(table[entry / 2], odd[entry / 2]);
                        later.push(Hold(even));
                        even
                    }
                })
                .collect();
        }
        let y = |limb: usize| {
            let mut power = [0; LIMBS];
            power[limb] = 1;
            element(power)
        };
        let mut at_point = [0; LIMBS];
        for (value, &weight) in given.weights.iter().enumerate() {
            let entries = (0..LIMBS).map(|limb| y(limb) * element(table[LIMBS * value + limb]));
            at_point = add(at_point, product(weight, limbs(entries.sum())));
        }
        let mut weighed = p(n - 1);
        for (at, &c) in cover.iter().enumerate() {
            weighed = product(weighed, add(add(one, c), p(at)));
        }
        let closes = product(add(at_point, weighed), given.value);
        let held = [one, given.claim, given.value]
            .into_iter()
            .chain(given.weights.iter().copied());
        let held: Vec<Hold> = held.map(Hold).chain(later).collect();
        filled.put_all(runs[0], &pieces);
        filled.put_all(runs[1], &products);
        filled.put(runs[2], draws);
        filled.put(runs[3], packed);
        filled.put_all(runs[4], &reads);
        filled.put_all(runs[5], &held);
        challenges.reverse();
        Ran {
            cover,
            point: challenges,
            state,
            claim: running,
            closes,
        }
    }
}

/// The words of port `port` of copy `copy` of a part.
fn at(part: &Part, copy: usize, port: Port) -> Range<usize> {
    let port = part.kind().port(port).expect("a port of the part");
    part.word(copy, port.start)..part.word(copy, port.end)
}

/// An element by `y^power`: `y` moves each limb up one, and the last comes back as `y^2 + 1`.
fn by_y(of: &Element, power: usize) -> Element {
    (0..power).fold(of.clone(), |a, _| {
        let both = [a[1].clone(), a[4].clone()].concat();
        vec![a[4].clone(), a[0].clone(), both, a[2].clone(), a[3].clone()]
    })
}

/// The words of a mask's free values, and of what it gives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Words {
    /// The transcript's state the cover's point is drawn from, its lanes left first, and the claim the
    /// zerocheck leaves.
    pub start: [Range<usize>; 2],
    /// The weight of each of the mask's values.
    pub weights: Vec<Range<usize>>,
    /// Each round's messages: the first's are the cover's sum and its value at infinity.
    pub messages: Vec<[Range<usize>; 2]>,
    /// The region's extension at the rounds' point.
    pub value: Range<usize>,
    /// Each coordinate of the cover's point.
    pub cover: Vec<Range<usize>>,
    /// Each round's challenge, in the order drawn.
    pub challenges: Vec<Range<usize>>,
    /// The transcript's state after the last round.
    pub end: Range<usize>,
}

/// What a hidden proof carries of its mask, with what the mask starts from.
#[derive(Clone, Copy, Debug)]
pub struct Given<'a> {
    /// The transcript's state the cover's point is drawn from.
    pub state: [u64; DIGEST],
    /// The claim the zerocheck leaves.
    pub claim: [u64; LIMBS],
    /// The weight of each of the mask's values.
    pub weights: &'a [[u64; LIMBS]],
    /// The cover's sum.
    pub cover_sum: [u64; LIMBS],
    /// The first round at infinity.
    pub first: [u64; LIMBS],
    /// The later rounds, at zero and at infinity.
    pub rounds: &'a [[[u64; LIMBS]; 2]],
    /// The region's extension at the rounds' point.
    pub value: [u64; LIMBS],
}

/// What a mask comes to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ran {
    /// The cover's point.
    pub cover: Vec<[u64; LIMBS]>,
    /// The rounds' point: their challenges, the last first.
    pub point: Vec<[u64; LIMBS]>,
    /// The transcript's state after the last round.
    pub state: [u64; DIGEST],
    /// The claim the rounds end at.
    pub claim: [u64; LIMBS],
    /// The weights at the point by the value sent: the claim, in an honest proof.
    pub closes: [u64; LIMBS],
}

//! The rounds of an opening's fold as who checks it runs them (`SumcheckData::verify_rounds`), on the shared
//! layout (the coin's `docs/recursion.md`, "The folds' rounds, with their fingerprint").
//!
//! They are [`rounds`]' rounds, the same two messages, the same challenge read and the same claim after, but
//! for the first hash: a run of rounds opens by binding the fingerprint of its own shape, fifteen lanes that
//! depend on the number of rounds alone, between the transcript's state and the first messages. Here they are
//! fixed by links, so a run of another shape is not this circuit's.
//!
//! The transcript's state and the claim before the rounds, the messages, and the state and the claim after are
//! left free.

use alloc::vec::Vec;
use core::ops::Range;

use p3_binary_field::{Poly64, Poly320};
use p3_challenger::CanObserve;
use p3_sumcheck::strategy::Basis;
use p3_sumcheck::transcript::SumcheckShape;

use super::Gadget;
use super::keccak_rounds::KeccakRounds;
use super::layout::{Layout, Rows, Run};
use super::merkle::DIGEST;
use super::mul64::{Mul64, SLOTS};
use super::rounds::{self, Hold, LIMBS, Ran, Read, Words};
use super::sponge::{self, PIECES, Place};
use crate::Witness;
use crate::circuit::{Circuit, Part, Port};
use crate::wiring::Link;

/// The lanes of a run's fingerprint.
pub const SEED: usize = 15;

/// The fingerprint of a run of `rounds` rounds, as the library seeds it.
///
/// # Panics
///
/// The library's fingerprint is not of [`SEED`] lanes.
#[must_use]
pub fn seed(rounds: usize) -> [u64; SEED] {
    struct Seen(Vec<u64>);
    impl CanObserve<Poly64> for Seen {
        fn observe(&mut self, lane: Poly64) {
            self.0.push(lane.to_bits());
        }
    }
    let mut seen = Seen(Vec::new());
    SumcheckShape::new(rounds, 0, Basis::Evaluation)
        .domain_separator::<Poly64, Poly320>()
        .seed(&mut seen);
    seen.0.try_into().expect("the fingerprint's lanes")
}

/// The bytes a round's hash takes: the transcript's state, then the two messages.
const PARTS: [usize; 3] = [8 * DIGEST, 8 * LIMBS, 8 * LIMBS];

/// The bytes the first round's hash takes: the fingerprint after the state.
const FIRST: [usize; 4] = [8 * DIGEST, 8 * SEED, 8 * LIMBS, 8 * LIMBS];

/// The kinds: the permutations' pieces, the products, the first hash's message, the others', the challenges
/// read, the claims held.
const KINDS: usize = 6;

/// The rounds' run of each kind.
pub(super) type Runs = [Run; KINDS];

/// The bytes round `round`'s hash takes.
fn bytes(round: usize) -> &'static [usize] {
    if round == 0 { &FIRST } else { &PARTS }
}

/// The permutations before round `round`'s.
fn before(round: usize) -> usize {
    (0..round)
        .map(|round| sponge::blocks_plain(bytes(round)))
        .sum()
}

/// A run of each kind in a layout, for `rounds` rounds.
///
/// # Panics
///
/// There is no round.
pub(super) fn take(layout: &mut Layout, rounds: usize) -> Runs {
    assert!(rounds > 0, "a round");
    [
        layout.take("keccak", KeccakRounds::circuit, PIECES * before(rounds)),
        layout.take("mul64", Mul64::circuit, 2 * SLOTS * rounds),
        layout.take(
            "pack of a state, a fingerprint and two elements",
            || sponge::pack_plain(&FIRST),
            1,
        ),
        layout.take(
            "pack of a state and two elements",
            || sponge::pack_plain(&PARTS),
            rounds - 1,
        ),
        layout.take("read", Read::circuit, rounds),
        layout.take("hold", Hold::circuit, 2),
    ]
}

/// A layout of the rounds alone, and their runs in it.
fn alone(rounds: usize) -> (Layout, Runs) {
    let mut layout = Layout::default();
    let runs = take(&mut layout, rounds);
    (layout, runs)
}

/// The circuit of `rounds` rounds.
///
/// # Panics
///
/// There is no round.
#[must_use]
pub fn circuit(rounds: usize) -> Circuit {
    alone(rounds).0.circuit()
}

/// The words of port `port` of copy `copy` of a part.
fn at(part: &Part, copy: usize, port: Port) -> Range<usize> {
    let port = part.kind().port(port).expect("a port of the part");
    part.word(copy, port.start)..part.word(copy, port.end)
}

/// Where round `round`'s hash is.
fn place(parts: &[Part; KINDS], round: usize) -> Place<'_> {
    Place {
        pieces: &parts[0],
        first: PIECES * before(round),
        packed: &parts[if round == 0 { 2 } else { 3 }],
        copy: round.saturating_sub(1),
    }
}

/// Where the free values of `rounds` rounds are.
///
/// # Panics
///
/// The circuit is not [`circuit`]'s of as many rounds.
#[must_use]
pub fn words(circuit: &Circuit, rounds: usize) -> Words {
    let (layout, runs) = alone(rounds);
    words_at(&layout, circuit, &runs, rounds)
}

/// [`words`] of rounds whose runs in a layout are `runs`.
pub(super) fn words_at(layout: &Layout, circuit: &Circuit, runs: &Runs, rounds: usize) -> Words {
    let parts = runs.map(|run| layout.part(circuit, run));
    let (hash, held) = (
        |round| place(&parts, round),
        |copy| at(&parts[5], copy, Port::Input(0)),
    );
    let state = hash(rounds - 1).output(bytes(rounds - 1)).start;
    let message = |round: usize, which: usize| hash(round).part(bytes(round).len() - 2 + which);
    Words {
        start: [hash(0).part(0), held(0)],
        messages: (0..rounds)
            .map(|round| [message(round, 0), message(round, 1)])
            .collect(),
        challenges: (0..rounds)
            .map(|round| at(&parts[4], round, Port::Output(0)))
            .collect(),
        end: [state..state + DIGEST, held(1)],
    }
}

/// The links of `rounds` rounds whose fingerprint is `seed`, an instance at `slot` of a block.
///
/// # Panics
///
/// The circuit is not [`circuit`]'s of as many rounds.
#[must_use]
pub fn links(circuit: &Circuit, slot: usize, rounds: usize, seed: &[u64; SEED]) -> Vec<Link> {
    let (layout, runs) = alone(rounds);
    links_at(&layout, circuit, &runs, slot, rounds, seed)
}

/// [`links`] of rounds whose runs in a layout are `runs`.
pub(super) fn links_at(
    layout: &Layout,
    circuit: &Circuit,
    runs: &Runs,
    slot: usize,
    rounds: usize,
    seed: &[u64; SEED],
) -> Vec<Link> {
    let (parts, free) = (
        runs.map(|run| layout.part(circuit, run)),
        words_at(layout, circuit, runs, rounds),
    );
    let equal = |from: usize, to: usize| Link::equal((slot, from), (slot, to));
    let mut links: Vec<Link> = place(&parts, 0)
        .part(1)
        .zip(seed)
        .map(|(word, &lane)| Link::fixed((slot, word), lane))
        .collect();
    // The transcript: each round's hash takes the state the last one left, and its challenge is read from the
    // end of its own.
    for round in 0..rounds {
        let hash = place(&parts, round);
        links.extend(sponge::links_plain(&hash, bytes(round), slot));
        let (state, read) = (
            hash.output(bytes(round)).start,
            at(&parts[4], round, Port::Input(0)).start,
        );
        links.extend((0..LIMBS).map(|limb| equal(state + DIGEST - 1 - limb, read + limb)));
        if round > 0 {
            let left = place(&parts, round - 1).output(bytes(round - 1)).start;
            links.extend((0..DIGEST).map(|lane| equal(left + lane, hash.part(0).start + lane)));
        }
    }
    let mut running = rounds::held(&free.start[1]);
    for round in 0..rounds {
        let [at_zero, at_infinity] = free.messages[round].each_ref().map(rounds::held);
        let r = rounds::held(&free.challenges[round]);
        // `r q_inf`, then `r (running + q_inf + r q_inf)`.
        let inner = rounds::product(
            &mut links,
            slot,
            &parts[1],
            2 * SLOTS * round,
            [&r, &at_infinity],
        );
        let by = rounds::sum(&[&running, &at_infinity, &inner]);
        let outer = rounds::product(
            &mut links,
            slot,
            &parts[1],
            2 * SLOTS * round + SLOTS,
            [&r, &by],
        );
        running = rounds::sum(&[&at_zero, &outer]);
    }
    let end = rounds::sum(&[&running, &rounds::held(&free.end[1])]);
    links.extend(end.into_iter().map(|words| rounds::zero(slot, words)));
    links
}

/// The witness of rounds from the transcript's `state` and the claim `start` with these `messages` (at 0, at
/// infinity), one instance; and what they come to.
///
/// # Panics
///
/// The circuit is not [`circuit`]'s of as many rounds.
#[must_use]
pub fn witness(
    circuit: &Circuit,
    seed: &[u64; SEED],
    state: [u64; DIGEST],
    start: [u64; LIMBS],
    messages: &[[[u64; LIMBS]; 2]],
) -> (Witness, Ran) {
    let ((layout, runs), mut filled) = (alone(messages.len()), Rows::default());
    let ran = fill(&runs, &mut filled, seed, state, start, messages);
    (layout.witness(circuit, &filled), ran)
}

/// [`witness`] of rounds whose runs in a layout are `runs`: the copies of each run, into `filled`.
pub(super) fn fill(
    runs: &Runs,
    filled: &mut Rows,
    seed: &[u64; SEED],
    mut state: [u64; DIGEST],
    start: [u64; LIMBS],
    messages: &[[[u64; LIMBS]; 2]],
) -> Ran {
    let piece = KeccakRounds::circuit();
    let element = |limbs: [u64; LIMBS]| Poly320::new(limbs.map(Poly64::new));
    let limbs = |element: Poly320| element.coefficients().map(Poly64::to_bits);
    let lanes =
        |lanes: &[u64]| -> Vec<u8> { lanes.iter().flat_map(|lane| lane.to_le_bytes()).collect() };
    let (mut pieces, mut packed, mut reads, mut products) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    let (mut challenges, mut running) = (Vec::new(), element(start));
    for (round, &[at_zero, at_infinity]) in messages.iter().enumerate() {
        let mut message = alloc::vec![lanes(&state), lanes(&at_zero), lanes(&at_infinity)];
        if round == 0 {
            message.insert(1, lanes(seed));
        }
        let (permutations, input, out) = sponge::rows_plain(&piece, bytes(round), &message);
        pieces.extend(permutations);
        packed.push(input);
        state.copy_from_slice(&out[..DIGEST]);
        let read = Read(core::array::from_fn(|limb| state[DIGEST - 1 - limb]));
        let r = read.0.map(u64::swap_bytes);
        let by = running + element(at_infinity) + element(r) * element(at_infinity);
        products.extend(Mul64::instances(r, at_infinity));
        products.extend(Mul64::instances(r, limbs(by)));
        running = element(at_zero) + element(r) * by;
        reads.push(read);
        challenges.push(r);
    }
    filled.put_all(runs[0], &pieces);
    filled.put_all(runs[1], &products);
    filled.put(runs[3], packed.split_off(1));
    filled.put(runs[2], packed);
    filled.put_all(runs[4], &reads);
    filled.put_all(runs[5], &[Hold(start), Hold(limbs(running))]);
    Ran {
        challenges,
        state,
        claim: limbs(running),
    }
}

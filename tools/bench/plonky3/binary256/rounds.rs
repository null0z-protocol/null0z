//! The rounds of a product sumcheck as who checks a proof runs them (`lincheck::reduce`), written as a circuit:
//! the first part of a proof's check that another proof can hold (spec: "Scalability"; the plan is the coin's
//! `docs/recursion.md`, "The check in two").
//!
//! A round has two messages, the round's polynomial at 0 and at infinity. The transcript binds them and gives
//! the round's challenge `r`:
//!
//! ```text
//!     state' = SHAKE256(state, q0, q_inf), 512 bits
//!     r      = the last 40 bytes of state', read backwards
//! ```
//!
//! With `running` the claim so far, the polynomial at 1 is `running + q0`, and the claim after is its value at
//! `r`:
//!
//! ```text
//!     running' = q0 + r (running + q_inf + r q_inf)
//! ```
//!
//! The hash is two permutations a round ([`sponge`]); the products are two in `GF(2^320)`, each thirteen in
//! `GF(2^64)` ([`Mul64`]) whose factors and sums are links, which cost no gates. The transcript's state and the
//! claim before the rounds, the messages, and the state and the claim after are left free: what they must equal
//! is the caller's to wire.

use alloc::vec;
use alloc::vec::Vec;
use core::ops::Range;

use p3_binary_field::{Poly64, Poly320};

use super::Gadget;
use super::keccak_rounds::KeccakRounds;
use super::merkle::DIGEST;
use super::mul64::{Mul64, SLOTS};
use super::sponge::{self, PIECES, Place};
use crate::Witness;
use crate::circuit::{Builder, Circuit, Part, Port};
use crate::wiring::Link;

/// Words of an element of the challenge field.
pub const LIMBS: usize = 5;

/// The bytes a round's hash takes: the transcript's state, then the two messages.
const PARTS: [usize; 3] = [8 * DIGEST, 8 * LIMBS, 8 * LIMBS];

/// The kinds, as [`parts`] names them: the permutations' pieces, the products, the hashes' messages, the
/// challenges read, the claims held.
const KINDS: usize = 5;

/// An element held for links to read: the claim at either end.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Hold(pub [u64; LIMBS]);

impl Gadget for Hold {
    const INPUT_WORDS: usize = LIMBS;

    type Output = ();

    fn circuit() -> Circuit {
        Builder::new(&[64 * LIMBS], &[]).finish()
    }

    fn write_input(&self, words: &mut [u64]) {
        words.copy_from_slice(&self.0);
    }

    fn decode_output(_: &[u64]) {}

    fn write_output((): &(), _: &mut [u64]) {}
}

/// A challenge read from the end of the transcript's state: lanes 7 down to 3, each with its bytes turned. No
/// gate: the bits are moved.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Read(pub [u64; LIMBS]);

impl Gadget for Read {
    const INPUT_WORDS: usize = LIMBS;

    type Output = [u64; LIMBS];

    fn circuit() -> Circuit {
        let mut c = Builder::new(&[64 * LIMBS], &[64 * LIMBS]);
        for bit in 0..64 * LIMBS {
            let wire = c.input(0)[bit / 64 * 64 + (56 - bit % 64 / 8 * 8) + bit % 8];
            c.output(0, bit, wire);
        }
        c.finish()
    }

    fn write_input(&self, words: &mut [u64]) {
        words.copy_from_slice(&self.0);
    }

    fn decode_output(words: &[u64]) -> [u64; LIMBS] {
        core::array::from_fn(|limb| words[limb])
    }

    fn write_output(output: &[u64; LIMBS], words: &mut [u64]) {
        words.copy_from_slice(output);
    }
}

/// The kinds of `rounds` rounds, largest first as a composite wants them, and where each came to stand.
fn kinds(rounds: usize) -> (Vec<(Circuit, usize)>, [usize; KINDS]) {
    let log = |copies: usize| copies.next_power_of_two().ilog2() as usize;
    let kinds = [
        (
            KeccakRounds::circuit(),
            log(PIECES * sponge::blocks_plain(&PARTS) * rounds),
        ),
        (Mul64::circuit(), log(2 * SLOTS * rounds)),
        (sponge::pack_plain(&PARTS), log(rounds)),
        (Read::circuit(), log(rounds)),
        (Hold::circuit(), 1),
    ];
    let mut order: [usize; KINDS] = core::array::from_fn(|kind| kind);
    order.sort_by_key(|&kind| core::cmp::Reverse(kinds[kind].0.k_log() + kinds[kind].1));
    let mut at = [0; KINDS];
    for (place, &kind) in order.iter().enumerate() {
        at[kind] = place;
    }
    (order.iter().map(|&kind| kinds[kind].clone()).collect(), at)
}

/// The circuit of `rounds` rounds.
#[must_use]
pub fn circuit(rounds: usize) -> Circuit {
    Circuit::composite(kinds(rounds).0)
}

/// The parts of [`circuit`]: the pieces, the products, the messages, the challenges read, the claims held.
fn parts(circuit: &Circuit, rounds: usize) -> [&Part; KINDS] {
    kinds(rounds).1.map(|place| &circuit.parts()[place])
}

/// The words of the rounds' free values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Words {
    /// The transcript's state before the rounds, and the claim they start from.
    pub start: [Range<usize>; 2],
    /// Each round's messages: at 0, then at infinity.
    pub messages: Vec<[Range<usize>; 2]>,
    /// Each round's challenge, which the circuit draws.
    pub challenges: Vec<Range<usize>>,
    /// The transcript's state after the rounds, and the claim they end at.
    pub end: [Range<usize>; 2],
}

/// The words of port `port` of copy `copy` of a part.
fn at(part: &Part, copy: usize, port: Port) -> Range<usize> {
    let port = part.kind().port(port).expect("a port of the part");
    part.word(copy, port.start)..part.word(copy, port.end)
}

/// Where round `round`'s hash is.
fn place<'a>(parts: &[&'a Part; KINDS], round: usize) -> Place<'a> {
    Place {
        pieces: parts[0],
        first: PIECES * sponge::blocks_plain(&PARTS) * round,
        packed: parts[2],
        copy: round,
    }
}

/// Where the free values of `rounds` rounds are.
///
/// # Panics
///
/// The circuit is not [`circuit`]'s of as many rounds.
#[must_use]
pub fn words(circuit: &Circuit, rounds: usize) -> Words {
    let parts = parts(circuit, rounds);
    let (hash, held) = (
        |round| place(&parts, round),
        |copy| at(parts[4], copy, Port::Input(0)),
    );
    let state = hash(rounds - 1).output(&PARTS).start;
    Words {
        start: [hash(0).part(0), held(0)],
        messages: (0..rounds)
            .map(|round| [hash(round).part(1), hash(round).part(2)])
            .collect(),
        challenges: (0..rounds)
            .map(|round| at(parts[3], round, Port::Output(0)))
            .collect(),
        end: [state..state + DIGEST, held(1)],
    }
}

/// An element as links read it: the words that sum to each of its limbs.
pub(super) type Element = Vec<Vec<usize>>;

/// The element in the words `of`.
pub(super) fn held(of: &Range<usize>) -> Element {
    of.clone().map(|word| vec![word]).collect()
}

/// The sum of elements.
pub(super) fn sum(terms: &[&Element]) -> Element {
    (0..LIMBS)
        .map(|limb| terms.iter().flat_map(|term| term[limb].clone()).collect())
        .collect()
}

/// The link that `words` of the instance at `slot` sum to zero.
pub(super) fn zero(slot: usize, words: Vec<usize>) -> Link {
    Link {
        words: words.into_iter().map(|word| (slot, word)).collect(),
        constant: 0,
    }
}

/// The product of two elements in the thirteen copies of `products` from copy `at` on: its links are added to
/// `links`, each of the thirteen having the sums of the factors' limbs for its own.
pub(super) fn product(
    links: &mut Vec<Link>,
    slot: usize,
    products: &Part,
    at: usize,
    factors: [&Element; 2],
) -> Element {
    let word = |copy: usize, port: Port| {
        products.word(copy, products.kind().port(port).expect("a product").start)
    };
    for (p, limbs) in Mul64::factors().into_iter().enumerate() {
        for (port, factor) in factors.into_iter().enumerate() {
            let of = limbs.iter().flat_map(|&limb| factor[limb].clone());
            links.push(zero(
                slot,
                of.chain([word(at + p, Port::Input(port))]).collect(),
            ));
        }
    }
    (Mul64::sums().into_iter())
        .map(|sum| {
            sum.into_iter()
                .map(|p| word(at + p, Port::Output(0)))
                .collect()
        })
        .collect()
}

/// The links of `rounds` rounds, an instance at `slot` of a block.
///
/// # Panics
///
/// The circuit is not [`circuit`]'s of as many rounds.
#[must_use]
pub fn links(circuit: &Circuit, slot: usize, rounds: usize) -> Vec<Link> {
    let (parts, free) = (parts(circuit, rounds), words(circuit, rounds));
    let equal = |from: usize, to: usize| Link::equal((slot, from), (slot, to));
    let mut links = Vec::new();
    // The transcript: each round's hash takes the state the last one left, and its challenge is read from the
    // end of its own.
    for round in 0..rounds {
        let hash = place(&parts, round);
        links.extend(sponge::links_plain(&hash, &PARTS, slot));
        let (state, read) = (
            hash.output(&PARTS).start,
            at(parts[3], round, Port::Input(0)).start,
        );
        links.extend((0..LIMBS).map(|limb| equal(state + DIGEST - 1 - limb, read + limb)));
        if round > 0 {
            let before = place(&parts, round - 1).output(&PARTS).start;
            links.extend((0..DIGEST).map(|lane| equal(before + lane, hash.part(0).start + lane)));
        }
    }
    let mut running = held(&free.start[1]);
    for round in 0..rounds {
        let [at_zero, at_infinity] = free.messages[round].each_ref().map(held);
        let r = held(&free.challenges[round]);
        // `r q_inf`, then `r (running + q_inf + r q_inf)`.
        let inner = product(
            &mut links,
            slot,
            parts[1],
            2 * SLOTS * round,
            [&r, &at_infinity],
        );
        let by = sum(&[&running, &at_infinity, &inner]);
        let outer = product(
            &mut links,
            slot,
            parts[1],
            2 * SLOTS * round + SLOTS,
            [&r, &by],
        );
        running = sum(&[&at_zero, &outer]);
    }
    let end = sum(&[&running, &held(&free.end[1])]);
    links.extend(end.into_iter().map(|words| zero(slot, words)));
    links
}

/// What the rounds come to: each round's challenge, the transcript's state after them, and the claim.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ran {
    /// Each round's challenge.
    pub challenges: Vec<[u64; LIMBS]>,
    /// The transcript's state after the rounds.
    pub state: [u64; DIGEST],
    /// The claim the rounds end at.
    pub claim: [u64; LIMBS],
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
    mut state: [u64; DIGEST],
    start: [u64; LIMBS],
    messages: &[[[u64; LIMBS]; 2]],
) -> (Witness, Ran) {
    let parts = parts(circuit, messages.len());
    let element = |limbs: [u64; LIMBS]| Poly320::new(limbs.map(Poly64::new));
    let limbs = |element: Poly320| element.coefficients().map(Poly64::to_bits);
    let bytes =
        |lanes: &[u64]| -> Vec<u8> { lanes.iter().flat_map(|lane| lane.to_le_bytes()).collect() };
    let (mut pieces, mut packed, mut reads, mut products) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    let (mut challenges, mut running) = (Vec::new(), element(start));
    for &[at_zero, at_infinity] in messages {
        let message = [bytes(&state), bytes(&at_zero), bytes(&at_infinity)];
        let (rounds, input, out) = sponge::rows_plain(parts[0].kind(), &PARTS, &message);
        pieces.extend(rounds);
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
    let holds = [Hold(start), Hold(limbs(running))];
    let log = |part: &Part| part.log_copies();
    let mut made = [
        KeccakRounds::witness(parts[0].kind(), log(parts[0]), &pieces, &pieces[0]),
        Mul64::witness(parts[1].kind(), log(parts[1]), &products, &products[0]),
        Witness::generate(
            parts[2].kind(),
            log(parts[2]),
            &packed,
            &packed[0],
            |row, words| words.copy_from_slice(row),
        ),
        Read::witness(parts[3].kind(), log(parts[3]), &reads, &reads[0]),
        Hold::witness(parts[4].kind(), 1, &holds, &holds[0]),
    ]
    .map(Some);
    let at = kinds(messages.len()).1;
    let ordered: Vec<Witness> = (0..KINDS)
        .map(|place| {
            made[at.iter().position(|&of| of == place).expect("a part")]
                .take()
                .expect("each part once")
        })
        .collect();
    let ran = Ran {
        challenges,
        state,
        claim: limbs(running),
    };
    (Witness::composite(circuit, &ordered), ran)
}

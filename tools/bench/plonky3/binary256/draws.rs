//! The indices an opening's verifier draws from its transcript for the rows it asks to see, as a circuit (the
//! coin's `docs/recursion.md`, "The opening").
//!
//! The transcript gives bytes from the end of its state, eight to a draw, and an index is their low bits:
//!
//! ```text
//!     index  = the low bits of a lane of the state with its bytes turned, lanes taken from the last down
//!     state' = SHAKE256(state), 512 bits, when the lanes are spent
//! ```
//!
//! A hash is one permutation ([`sponge`]); a draw is a kind of no gates that turns a lane and gives its low
//! bits a word each, as a path takes them ([`super::opened`]). The state before, the bits and the state after
//! are left free.

use alloc::vec::Vec;
use core::ops::Range;

use super::Gadget;
use super::keccak_rounds::KeccakRounds;
use super::merkle::DIGEST;
use super::sponge::{self, PIECES, Place};
use crate::Witness;
use crate::circuit::{Builder, Circuit, Part, Port};
use crate::wiring::Link;

/// The bytes a hash takes: the transcript's state.
const PARTS: [usize; 1] = [8 * DIGEST];

/// The kinds, as [`parts`] names them: the permutations' pieces, the hashes' messages, the draws.
pub(super) const KINDS: usize = 3;

/// The circuit of one draw of `bits` bits: a lane in, its bytes turned, the low bits out a word each.
pub(super) fn draw(bits: usize) -> Circuit {
    let mut c = Builder::new(&[64], &alloc::vec![1; bits]);
    for bit in 0..bits {
        let wire = c.input(0)[56 - bit / 8 * 8 + bit % 8];
        c.output(bit, 0, wire);
    }
    c.finish()
}

/// The hashes `draws` draws take when `left` lanes of the state are not yet given.
const fn hashes(draws: usize, left: usize) -> usize {
    (draws - left).div_ceil(DIGEST)
}

/// The circuit of each kind.
pub(super) fn circuits(bits: usize) -> [Circuit; KINDS] {
    [
        KeccakRounds::circuit(),
        sponge::pack_plain(&PARTS),
        draw(bits),
    ]
}

/// The copies of each kind `draws` draws take.
pub(super) const fn copies(draws: usize, left: usize) -> [usize; KINDS] {
    [PIECES * hashes(draws, left), hashes(draws, left), draws]
}

/// The kinds of `draws` draws of `bits` bits, largest first, and where each came to stand.
fn kinds(draws: usize, bits: usize, left: usize) -> (Vec<(Circuit, usize)>, [usize; KINDS]) {
    assert!(
        left <= DIGEST && left < draws && (1..=64).contains(&bits),
        "draws past the lanes left, of a lane's bits"
    );
    let log = |copies: usize| copies.next_power_of_two().ilog2() as usize;
    let (circuits, copies) = (circuits(bits), copies(draws, left));
    let kinds: [(Circuit, usize); KINDS] =
        core::array::from_fn(|kind| (circuits[kind].clone(), log(copies[kind])));
    let mut order: [usize; KINDS] = core::array::from_fn(|kind| kind);
    order.sort_by_key(|&kind| core::cmp::Reverse(kinds[kind].0.k_log() + kinds[kind].1));
    let mut at = [0; KINDS];
    for (place, &kind) in order.iter().enumerate() {
        at[kind] = place;
    }
    (order.iter().map(|&kind| kinds[kind].clone()).collect(), at)
}

/// The circuit of `draws` draws of `bits` bits each from a state `left` of whose lanes are not yet given.
///
/// # Panics
///
/// The lanes left are more than a state's or cover the draws, or the bits are not a lane's.
#[must_use]
pub fn circuit(draws: usize, bits: usize, left: usize) -> Circuit {
    Circuit::composite(kinds(draws, bits, left).0)
}

/// The parts of [`circuit`]: the pieces, the messages, the draws.
fn parts(circuit: &Circuit, draws: usize, bits: usize, left: usize) -> [&Part; KINDS] {
    kinds(draws, bits, left)
        .1
        .map(|place| &circuit.parts()[place])
}

/// Where hash `hash` is.
fn place<'a>(parts: &[&'a Part; KINDS], hash: usize) -> Place<'a> {
    Place {
        pieces: parts[0],
        first: PIECES * hash,
        packed: parts[1],
        copy: hash,
    }
}

/// The words of the draws' free values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Words {
    /// The transcript's state before the draws.
    pub start: Range<usize>,
    /// Each draw's bits, the lowest first.
    pub bits: Vec<Range<usize>>,
    /// The transcript's state after the draws.
    pub end: Range<usize>,
}

/// Where the free values of the draws are.
///
/// # Panics
///
/// The circuit is not [`circuit`]'s of these draws.
#[must_use]
pub fn words(circuit: &Circuit, draws: usize, bits: usize, left: usize) -> Words {
    words_at(&parts(circuit, draws, bits, left), draws, bits, left)
}

/// [`words`] of draws whose copies are these parts' first.
pub(super) fn words_at(parts: &[&Part; KINDS], draws: usize, bits: usize, left: usize) -> Words {
    let out = parts[2].kind().port(Port::Output(0)).expect("a draw").start;
    let end = place(parts, hashes(draws, left) - 1).output(&PARTS).start;
    Words {
        start: place(parts, 0).part(0),
        bits: (0..draws)
            .map(|draw| parts[2].word(draw, out)..parts[2].word(draw, out + bits))
            .collect(),
        end: end..end + DIGEST,
    }
}

/// The hash whose state draw `draw` reads, the state before the first being hash 0's message, and the lane.
const fn read(draw: usize, left: usize) -> (usize, usize) {
    if draw < left {
        (0, left - 1 - draw)
    } else {
        (
            1 + (draw - left) / DIGEST,
            DIGEST - 1 - (draw - left) % DIGEST,
        )
    }
}

/// The links of the draws, an instance at `slot` of a block.
///
/// # Panics
///
/// The circuit is not [`circuit`]'s of these draws.
#[must_use]
pub fn links(circuit: &Circuit, slot: usize, draws: usize, bits: usize, left: usize) -> Vec<Link> {
    links_at(&parts(circuit, draws, bits, left), slot, draws, left)
}

/// [`links`] of draws whose copies are these parts' first.
pub(super) fn links_at(
    parts: &[&Part; KINDS],
    slot: usize,
    draws: usize,
    left: usize,
) -> Vec<Link> {
    let equal = |from: usize, to: usize| Link::equal((slot, from), (slot, to));
    // The state each hash leaves is the next one's message; state 0 is the first's message.
    let state = |hash: usize| match hash {
        0 => place(parts, 0).part(0).start,
        _ => place(parts, hash - 1).output(&PARTS).start,
    };
    let mut links = Vec::new();
    for hash in 0..hashes(draws, left) {
        links.extend(sponge::links_plain(&place(parts, hash), &PARTS, slot));
        links.extend(
            (0..DIGEST)
                .filter(|_| hash > 0)
                .map(|lane| equal(state(hash) + lane, place(parts, hash).part(0).start + lane)),
        );
    }
    let lane = parts[2].kind().port(Port::Input(0)).expect("a draw").start;
    links.extend((0..draws).map(|draw| {
        let (hash, at) = read(draw, left);
        equal(state(hash) + at, parts[2].word(draw, lane))
    }));
    links
}

/// The witness of the draws from the transcript's `state`, one instance; the indices drawn and the state after.
///
/// # Panics
///
/// The circuit is not [`circuit`]'s of these draws.
#[must_use]
pub fn witness(
    circuit: &Circuit,
    state: [u64; DIGEST],
    draws: usize,
    bits: usize,
    left: usize,
) -> (Witness, Vec<usize>, [u64; DIGEST]) {
    let parts = parts(circuit, draws, bits, left);
    let (pieces, packed, lanes, indices, after) = rows(parts[0].kind(), state, draws, bits, left);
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
        copy(parts[1], &packed),
        copy(parts[2], &lanes),
    ]
    .map(Some);
    let at = kinds(draws, bits, left).1;
    let ordered: Vec<Witness> = (0..KINDS)
        .map(|place| {
            made[at.iter().position(|&of| of == place).expect("a part")]
                .take()
                .expect("each part once")
        })
        .collect();
    (Witness::composite(circuit, &ordered), indices, after)
}

/// The rows of each kind for the draws from `state`, the indices drawn and the state after.
#[allow(clippy::type_complexity)]
pub(super) fn rows(
    piece: &Circuit,
    state: [u64; DIGEST],
    draws: usize,
    bits: usize,
    left: usize,
) -> (
    Vec<KeccakRounds>,
    Vec<Vec<u64>>,
    Vec<Vec<u64>>,
    Vec<usize>,
    [u64; DIGEST],
) {
    let (mut pieces, mut packed, mut states) = (Vec::new(), Vec::new(), alloc::vec![state]);
    for hash in 0..hashes(draws, left) {
        let message: Vec<u8> = states[hash]
            .iter()
            .flat_map(|lane| lane.to_le_bytes())
            .collect();
        let (rounds, input, out) = sponge::rows_plain(piece, &PARTS, &[message]);
        pieces.extend(rounds);
        packed.push(input);
        states.push(core::array::from_fn(|lane| out[lane]));
    }
    let lanes: Vec<Vec<u64>> = (0..draws)
        .map(|draw| alloc::vec![states[read(draw, left).0][read(draw, left).1]])
        .collect();
    let indices = lanes
        .iter()
        .map(|lane| (lane[0].swap_bytes() & (u64::MAX >> (64 - bits))) as usize)
        .collect();
    (pieces, packed, lanes, indices, states[states.len() - 1])
}

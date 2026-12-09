//! What an opening's verifier does with its transcript between a fold and the rows it asks for: it binds the
//! round's commitment, asks one value outside the domain, binds the answer, and checks the proof's grind (the
//! coin's `docs/recursion.md`, "The opening's transcript as it really runs").
//!
//! ```text
//!     state'  = SHAKE256(state, root), 512 bits
//!     point   = lanes 7 down to 3 of state', each with its bytes turned
//!     state'' = SHAKE256(state', answer, witness)
//!     the low bits of lane 7 of state'' with its bytes turned are zero
//! ```
//!
//! The rows' indices are then drawn from `state''` with seven lanes left ([`draws`]). A hash is one
//! permutation ([`sponge`]); the point is read by a kind of no gates ([`Read`]), and so are the bits that
//! must be zero.
//!
//! One step is one instance. The state before, the root, the point, the answer, the witness and the state
//! after are left free.

use alloc::vec::Vec;
use core::ops::Range;

use super::keccak_rounds::KeccakRounds;
use super::merkle::DIGEST;
use super::rounds::{LIMBS, Read};
use super::sponge::{self, PIECES, Place};
use super::{Gadget, draws};
use crate::Witness;
use crate::circuit::{Circuit, Part, Port};
use crate::wiring::Link;

/// The bytes each hash takes: the state and the root; the state, the answer and the witness.
const PARTS: [&[usize]; 2] = [&[8 * DIGEST, 8 * DIGEST], &[8 * DIGEST, 8 * LIMBS, 8]];

/// The kinds, as [`parts`] names them: the permutations' pieces, each hash's message, the point read, the bits
/// that must be zero.
const KINDS: usize = 5;

/// The kinds for a grind of `bits` bits, largest first as a composite wants them, and where each came to stand.
fn kinds(bits: usize) -> (Vec<(Circuit, usize)>, [usize; KINDS]) {
    let pieces = PIECES * (sponge::blocks_plain(PARTS[0]) + sponge::blocks_plain(PARTS[1]));
    let kinds = [
        (
            KeccakRounds::circuit(),
            pieces.next_power_of_two().ilog2() as usize,
        ),
        (sponge::pack_plain(PARTS[0]), 0),
        (sponge::pack_plain(PARTS[1]), 0),
        (Read::circuit(), 0),
        (draws::draw(bits), 0),
    ];
    let mut order: [usize; KINDS] = core::array::from_fn(|kind| kind);
    order.sort_by_key(|&kind| core::cmp::Reverse(kinds[kind].0.k_log() + kinds[kind].1));
    let mut at = [0; KINDS];
    for (place, &kind) in order.iter().enumerate() {
        at[kind] = place;
    }
    (order.iter().map(|&kind| kinds[kind].clone()).collect(), at)
}

/// The circuit of the step, its grind of `bits` bits.
///
/// # Panics
///
/// The bits are not a lane's.
#[must_use]
pub fn circuit(bits: usize) -> Circuit {
    Circuit::composite(kinds(bits).0)
}

/// The parts of [`circuit`].
fn parts(circuit: &Circuit, bits: usize) -> [&Part; KINDS] {
    kinds(bits).1.map(|place| &circuit.parts()[place])
}

/// Where hash `hash` is.
fn place<'a>(parts: &[&'a Part; KINDS], hash: usize) -> Place<'a> {
    Place {
        pieces: parts[0],
        first: PIECES * sponge::blocks_plain(PARTS[0]) * hash,
        packed: parts[1 + hash],
        copy: 0,
    }
}

/// The words of the step's free values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Words {
    /// The transcript's state before.
    pub start: Range<usize>,
    /// The round's root.
    pub root: Range<usize>,
    /// The element the out-of-domain point is made of.
    pub point: Range<usize>,
    /// The answer at that point.
    pub answer: Range<usize>,
    /// The grind's witness.
    pub witness: Range<usize>,
    /// The transcript's state after, seven of its lanes not yet given.
    pub end: Range<usize>,
}

/// The words of a port of the one copy of `part`.
fn port(part: &Part, port: Port) -> Range<usize> {
    let of = part.kind().port(port).expect("the kind's port");
    part.word(0, of.start)..part.word(0, of.end)
}

/// Where the free values of the step are.
///
/// # Panics
///
/// The circuit is not [`circuit`]'s.
#[must_use]
pub fn words(circuit: &Circuit, bits: usize) -> Words {
    let parts = parts(circuit, bits);
    let (first, second) = (place(&parts, 0), place(&parts, 1));
    let end = second.output(PARTS[1]).start;
    Words {
        start: first.part(0),
        root: first.part(1),
        point: port(parts[3], Port::Output(0)),
        answer: second.part(1),
        witness: second.part(2),
        end: end..end + DIGEST,
    }
}

/// The links of the step, an instance at `slot` of a block.
///
/// # Panics
///
/// The circuit is not [`circuit`]'s.
#[must_use]
pub fn links(circuit: &Circuit, slot: usize, bits: usize) -> Vec<Link> {
    let parts = parts(circuit, bits);
    let (first, second) = (place(&parts, 0), place(&parts, 1));
    let equal = |from: usize, to: usize| Link::equal((slot, from), (slot, to));
    let mut links = sponge::links_plain(&first, PARTS[0], slot);
    links.extend(sponge::links_plain(&second, PARTS[1], slot));
    // The second hash takes the state the first left; the point is read from the end of that state, and the
    // bits that must be zero from the end of the second's.
    let (state, after) = (first.output(PARTS[0]).start, second.output(PARTS[1]).start);
    links.extend((0..DIGEST).map(|lane| equal(state + lane, second.part(0).start + lane)));
    let read = port(parts[3], Port::Input(0)).start;
    links.extend((0..LIMBS).map(|limb| equal(state + DIGEST - 1 - limb, read + limb)));
    links.push(equal(
        after + DIGEST - 1,
        port(parts[4], Port::Input(0)).start,
    ));
    links.extend(
        (0..bits).map(|bit| Link::fixed((slot, port(parts[4], Port::Output(bit)).start), 0)),
    );
    links
}

/// The witness of the step from the transcript's `state`, one instance; the element the point is made of, and
/// the state after. The grind is not checked here: a witness that misses it breaks a link.
///
/// # Panics
///
/// The circuit is not [`circuit`]'s.
#[must_use]
pub fn witness(
    circuit: &Circuit,
    bits: usize,
    [state, root]: [[u64; DIGEST]; 2],
    answer: [u64; LIMBS],
    witness: u64,
) -> (Witness, [u64; LIMBS], [u64; DIGEST]) {
    let parts = parts(circuit, bits);
    let bytes = |lanes: &[u64]| {
        lanes
            .iter()
            .flat_map(|lane| lane.to_le_bytes())
            .collect::<Vec<u8>>()
    };
    let (mut pieces, first, out) =
        sponge::rows_plain(parts[0].kind(), PARTS[0], &[bytes(&state), bytes(&root)]);
    let message = [bytes(&out[..DIGEST]), bytes(&answer), bytes(&[witness])];
    let (rounds, second, after) = sponge::rows_plain(parts[0].kind(), PARTS[1], &message);
    pieces.extend(rounds);
    let read = Read(core::array::from_fn(|limb| out[DIGEST - 1 - limb]));
    let copy = |part: &Part, row: Vec<u64>| {
        Witness::generate(
            part.kind(),
            part.log_copies(),
            &[row.clone()],
            &row,
            |row, words| words.copy_from_slice(row),
        )
    };
    let mut made = [
        KeccakRounds::witness(parts[0].kind(), parts[0].log_copies(), &pieces, &pieces[0]),
        copy(parts[1], first),
        copy(parts[2], second),
        Read::witness(parts[3].kind(), parts[3].log_copies(), &[read], &read),
        copy(parts[4], alloc::vec![after[DIGEST - 1]]),
    ]
    .map(Some);
    let at = kinds(bits).1;
    let ordered: Vec<Witness> = (0..KINDS)
        .map(|place| {
            let kind = at.iter().position(|&of| of == place).expect("a part");
            made[kind].take().expect("each part once")
        })
        .collect();
    let end = core::array::from_fn(|lane| after[lane]);
    (
        Witness::composite(circuit, &ordered),
        read.0.map(u64::swap_bytes),
        end,
    )
}

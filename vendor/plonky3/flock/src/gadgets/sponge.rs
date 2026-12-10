//! The coin's `hash` of parts of fixed length: TupleHash256 with 512 bits out, from the state after its name.
//!
//! The message is each part behind its length, then the output's length and the padding. Its fixed bytes are
//! constants of the links; the parts go through [`pack`], a circuit of copies that moves each to its place in
//! the blocks. A block is added to the state and permuted, eight instances of three rounds, as a path's node is.
//!
//! One hash is one instance of a composite circuit. The parts and the digest are left free: what they must
//! equal is the caller's to wire.

use alloc::vec;
use alloc::vec::Vec;

use super::Gadget;
use super::keccak_rounds::{KeccakRounds, ROUNDS};
use super::merkle::DIGEST;
use super::rounds::{Hold, LIMBS};
use crate::Witness;
use crate::circuit::{Builder, Circuit, Part, Port};
use crate::wiring::{BlockWord, Link};

/// Lanes of a block: cSHAKE256's rate.
pub(super) const RATE: usize = 17;

/// Instances of [`KeccakRounds`] in one permutation.
pub(super) const PIECES: usize = 24 / ROUNDS;

/// Where each part starts in a message, and the message with the parts left zero.
type Frame = (Vec<usize>, Vec<u8>);

/// `x` as its shortest big-endian bytes, at least one.
fn bytes_of(x: usize) -> Vec<u8> {
    let bytes = x.to_be_bytes();
    bytes[bytes.len() - 1 - x.checked_ilog2().unwrap_or(0) as usize / 8..].to_vec()
}

/// Where each part of `parts` bytes starts in the message, and the message with the parts left zero.
///
/// The message: `left_encode` of each part's bits and the part, `right_encode(512)`, cSHAKE's suffix, zeros to
/// the end of the block, the last bit.
fn layout(parts: &[usize]) -> Frame {
    let (mut starts, mut fixed) = (Vec::new(), Vec::new());
    for &part in parts {
        let bits = bytes_of(8 * part);
        fixed.push(bits.len() as u8);
        fixed.extend(bits);
        starts.push(fixed.len());
        fixed.resize(fixed.len() + part, 0);
    }
    fixed.extend([2, 0, 2, 0x04]);
    fixed.resize(fixed.len().next_multiple_of(8 * RATE), 0);
    *fixed.last_mut().expect("a block") ^= 0x80;
    (starts, fixed)
}

/// As [`layout`] for SHAKE256 of the parts one after another, which ML-DSA hashes with: the parts, the
/// function's suffix, zeros to the end of the block, the last bit.
fn plain(parts: &[usize]) -> Frame {
    let mut starts = Vec::new();
    let mut fixed = vec![0; parts.iter().sum()];
    parts.iter().fold(0, |at, &part| {
        starts.push(at);
        at + part
    });
    fixed.push(0x1f);
    fixed.resize(fixed.len().next_multiple_of(8 * RATE), 0);
    *fixed.last_mut().expect("a block") ^= 0x80;
    (starts, fixed)
}

/// The blocks SHAKE256 of `parts` bytes one after another takes.
pub(super) fn blocks_plain(parts: &[usize]) -> usize {
    plain(parts).1.len() / (8 * RATE)
}

/// The blocks a hash of `parts` bytes takes.
pub(super) fn blocks(parts: &[usize]) -> usize {
    layout(parts).1.len() / (8 * RATE)
}

/// The circuit that moves parts of `parts` bytes to their places in the blocks: a port a part, one port out.
#[must_use]
pub fn pack(parts: &[usize]) -> Circuit {
    pack_of(parts, &layout(parts))
}

/// As [`pack`] for SHAKE256 of the parts one after another.
#[must_use]
pub fn pack_plain(parts: &[usize]) -> Circuit {
    pack_of(parts, &plain(parts))
}

/// The circuit that moves parts to their places in a frame.
/// Whether a part of `bytes` at byte `start` of the message is whole lanes at a lane's place.
const fn whole(start: usize, bytes: usize) -> bool {
    start % 8 == 0 && bytes % 8 == 0
}

fn pack_of(parts: &[usize], (starts, fixed): &Frame) -> Circuit {
    let bits: Vec<usize> = parts.iter().map(|&part| 8 * part).collect();
    let mut c = Builder::new(&bits, &[8 * fixed.len()]);
    for (port, (&start, &bits)) in starts.iter().zip(&bits).enumerate() {
        // A part of whole lanes at a lane's place is read where it is: no rows move it.
        for bit in 0..if whole(start, bits / 8) { 0 } else { bits } {
            let wire = c.input(port)[bit];
            c.output(0, 8 * start + bit, wire);
        }
    }
    c.finish()
}

/// The copies of [`KeccakRounds`] a hash of `parts` bytes has, as a power of two: those past its blocks' are
/// linked to nothing.
fn log_pieces(parts: &[usize]) -> usize {
    (PIECES * blocks(parts)).next_power_of_two().ilog2() as usize
}

/// The circuit of one hash of `parts` bytes: every permutation's pieces, the packing, then `more` kinds of the
/// caller's, each with its copies as a power of two.
#[must_use]
pub fn circuit(parts: &[usize], more: Vec<(Circuit, usize)>) -> Circuit {
    let mut kinds = vec![
        (KeccakRounds::circuit(), log_pieces(parts)),
        (pack(parts), 0),
    ];
    kinds.extend(more);
    Circuit::composite(kinds)
}

/// Where one hash sits in a composite circuit: its pieces from `first` on, and the copy of its packing.
#[derive(Clone, Copy, Debug)]
pub struct Place<'a> {
    /// The part of [`KeccakRounds`].
    pub pieces: &'a Part,
    /// The hash's first piece.
    pub first: usize,
    /// The part of [`pack`].
    pub packed: &'a Part,
    /// The hash's copy of the packing.
    pub copy: usize,
}

impl Place<'_> {
    /// The words that hold part `part` of the message.
    ///
    /// # Panics
    ///
    /// The packing has no such part.
    #[must_use]
    pub fn part(&self, part: usize) -> core::ops::Range<usize> {
        let port = self.packed.kind().port(Port::Input(part));
        let port = port.expect("a part of the hash");
        self.packed.word(self.copy, port.start)..self.packed.word(self.copy, port.end)
    }

    /// The words that hold the digest of a hash of `parts` bytes: the last permutation's first lanes.
    #[must_use]
    pub fn digest(&self, parts: &[usize]) -> core::ops::Range<usize> {
        let first = self.out(blocks(parts));
        first..first + DIGEST
    }

    /// The words that hold the first block of output of SHAKE256 of `parts` bytes one after another.
    #[must_use]
    pub fn output(&self, parts: &[usize]) -> core::ops::Range<usize> {
        let first = self.out(blocks_plain(parts));
        first..first + RATE
    }

    /// The first word of the state after the hash's permutation `blocks`.
    fn out(&self, blocks: usize) -> usize {
        let out = self.pieces.kind().port(Port::Output(0));
        self.pieces.word(
            self.first + blocks * PIECES - 1,
            out.expect("pieces of a permutation").start,
        )
    }
}

/// The place of the one hash of [`circuit`].
fn alone(hash: &Circuit) -> Place<'_> {
    Place {
        pieces: &hash.parts()[0],
        first: 0,
        packed: &hash.parts()[1],
        copy: 0,
    }
}

/// The links inside one hash, an instance of [`circuit`] at `slot` of a block, hashing from `start`.
///
/// # Panics
///
/// The circuit is not this hash's.
#[must_use]
pub fn links(hash: &Circuit, parts: &[usize], slot: usize, start: &[u64; 25]) -> Vec<Link> {
    links_at(&alone(hash), parts, slot, start)
}

/// The links inside the hash at `place` of the instance at `slot` of a block, hashing from `start`.
///
/// # Panics
///
/// The place is not a hash's.
#[must_use]
pub fn links_at(place: &Place<'_>, parts: &[usize], slot: usize, start: &[u64; 25]) -> Vec<Link> {
    links_of(place, parts, &layout(parts), slot, start)
}

/// As [`links_at`] for SHAKE256 of the parts one after another.
#[must_use]
pub fn links_plain(place: &Place<'_>, parts: &[usize], slot: usize) -> Vec<Link> {
    links_of(place, parts, &plain(parts), slot, &[0; 25])
}

/// The links of a hash whose message's fixed bytes are `fixed`.
fn links_of(
    place: &Place<'_>,
    parts: &[usize],
    (starts, fixed): &Frame,
    slot: usize,
    start: &[u64; 25],
) -> Vec<Link> {
    let (pieces, packed) = (place.pieces, place.packed);
    let message = packed
        .kind()
        .port(Port::Output(0))
        .expect("a hash's circuit")
        .start;
    let fixed = lanes(fixed);
    // Each lane of the message where the packing put it, or where the part it is of came in.
    let mut message: Vec<usize> = (message..message + fixed.len()).collect();
    for (part, &at) in starts.iter().enumerate() {
        let port = packed
            .kind()
            .port(Port::Input(part))
            .expect("a part of the hash");
        if whole(at, parts[part]) {
            message[at / 8..][..port.len()]
                .iter_mut()
                .zip(port)
                .for_each(|(lane, word)| *lane = word);
        }
    }
    let message: Vec<Option<usize>> = message
        .iter()
        .map(|&word| Some(packed.word(place.copy, word)))
        .collect();
    absorb(pieces, place.first, slot, start, &fixed, &message)
}

/// The links of the permutations that take a message's lanes from `start`: each lane's fixed bytes, and the
/// word that holds the rest of it, if any does.
fn absorb(
    pieces: &Part,
    first: usize,
    slot: usize,
    start: &[u64; 25],
    fixed: &[u64],
    message: &[Option<usize>],
) -> Vec<Link> {
    let word = |c: &Circuit, port| c.port(port).expect("a hash's circuit").start;
    let (state_in, constants, state_out) = (
        word(pieces.kind(), Port::Input(0)),
        word(pieces.kind(), Port::Input(1)),
        word(pieces.kind(), Port::Output(0)),
    );
    let piece = |i: usize, word: usize| -> BlockWord { (slot, pieces.word(first + i, word)) };
    let mut links = Vec::new();
    for i in 0..fixed.len() / RATE * PIECES {
        links.push(Link::fixed(
            piece(i, constants),
            KeccakRounds::constants(ROUNDS * (i % PIECES)),
        ));
        let block = i / PIECES;
        for lane in 0..25 {
            // The state before: the start, or the piece before. A permutation's first takes the block too.
            let mut words = vec![piece(i, state_in + lane)];
            let mut constant = 0;
            if i == 0 {
                constant = start[lane];
            } else {
                words.push(piece(i - 1, state_out + lane));
            }
            if i % PIECES == 0 && lane < RATE {
                let at = RATE * block + lane;
                words.extend(message[at].map(|word| (slot, word)));
                constant ^= fixed[at];
            }
            links.push(Link { words, constant });
        }
    }
    links
}

/// The copies of [`Hold`] that hold the parts of a message of whole lanes, each part from a copy of its own,
/// five lanes a copy: a great message kept so costs its own words, where a packing of its own is a kind with
/// one copy, which a circuit dealt over a block repeats in every instance.
pub(super) fn held(parts: &[usize]) -> usize {
    parts.iter().map(|part| (part / 8).div_ceil(LIMBS)).sum()
}

/// Where one SHAKE256 hash of a held message sits: its pieces from `first` on, and its holders from `copy`.
#[derive(Clone, Copy, Debug)]
pub(super) struct Kept<'a> {
    /// The part of [`KeccakRounds`].
    pub pieces: &'a Part,
    /// The hash's first piece.
    pub first: usize,
    /// The part of [`Hold`].
    pub held: &'a Part,
    /// The hash's first holder.
    pub copy: usize,
}

impl Kept<'_> {
    /// The word that holds each lane of part `part` of a message of `parts` bytes.
    pub(super) fn part(&self, parts: &[usize], part: usize) -> Vec<usize> {
        let input = self
            .held
            .kind()
            .port(Port::Input(0))
            .expect("a holder")
            .start;
        let copy = self.copy + held(&parts[..part]);
        (0..parts[part] / 8)
            .map(|lane| self.held.word(copy + lane / LIMBS, input + lane % LIMBS))
            .collect()
    }

    /// The elements of part `part`, five lanes each: a holder's words.
    pub(super) fn elements(&self, parts: &[usize], part: usize) -> Vec<core::ops::Range<usize>> {
        self.part(parts, part)
            .chunks(LIMBS)
            .map(|words| words[0]..words[0] + LIMBS)
            .collect()
    }

    /// The words that hold the first block of output.
    pub(super) fn output(&self, parts: &[usize]) -> core::ops::Range<usize> {
        Place {
            pieces: self.pieces,
            first: self.first,
            packed: self.held,
            copy: 0,
        }
        .output(parts)
    }
}

/// The links of the hash at `kept` of the instance at `slot` of a block.
///
/// # Panics
///
/// A part is not whole lanes.
pub(super) fn links_kept(kept: &Kept<'_>, parts: &[usize], slot: usize) -> Vec<Link> {
    assert!(parts.iter().all(|part| part % 8 == 0), "whole lanes");
    let fixed = lanes(&plain(parts).1);
    let mut message: Vec<Option<usize>> = (0..parts.len())
        .flat_map(|part| kept.part(parts, part))
        .map(Some)
        .collect();
    message.resize(fixed.len(), None);
    absorb(kept.pieces, kept.first, slot, &[0; 25], &fixed, &message)
}

/// One held hash's rows: its pieces in order, its holders, and the first block of output.
///
/// # Panics
///
/// A part has another length than `parts` gives it.
pub(super) fn rows_kept(
    pieces: &Circuit,
    parts: &[usize],
    message: &[Vec<u8>],
) -> (Vec<KeccakRounds>, Vec<Hold>, [u64; RATE]) {
    let (rounds, _, out) = rows_plain(pieces, parts, message);
    let hold = |lanes: &[u64]| {
        Hold(core::array::from_fn(|lane| {
            lanes.get(lane).copied().unwrap_or(0)
        }))
    };
    let holders = message
        .iter()
        .flat_map(|part| lanes(part).chunks(LIMBS).map(hold).collect::<Vec<_>>());
    (rounds, holders.collect(), out)
}

/// The words of a hash that hold part `part`.
///
/// # Panics
///
/// The circuit is not a hash's, or has no such part.
#[must_use]
pub fn part_words(hash: &Circuit, part: usize) -> core::ops::Range<usize> {
    alone(hash).part(part)
}

/// The words of a hash that hold its digest: the last permutation's first lanes.
///
/// # Panics
///
/// The circuit is not a hash's.
#[must_use]
pub fn digest_words(hash: &Circuit, parts: &[usize]) -> core::ops::Range<usize> {
    alone(hash).digest(parts)
}

/// One hash's rows: its pieces in order, the packing's input words, and the digest.
///
/// # Panics
///
/// A part has another length than `parts` gives it.
#[must_use]
pub fn rows(
    pieces: &Circuit,
    parts: &[usize],
    message: &[Vec<u8>],
    start: &[u64; 25],
) -> (Vec<KeccakRounds>, Vec<u64>, [u64; DIGEST]) {
    assert!(
        message.iter().map(Vec::len).eq(parts.iter().copied()),
        "the parts' lengths"
    );
    let (rounds, input, state) = rows_of(pieces, layout(parts), message, start);
    (rounds, input, core::array::from_fn(|lane| state[lane]))
}

/// As [`rows`] for SHAKE256 of the parts one after another, with its first block of output.
///
/// # Panics
///
/// A part has another length than `parts` gives it.
#[must_use]
pub fn rows_plain(
    pieces: &Circuit,
    parts: &[usize],
    message: &[Vec<u8>],
) -> (Vec<KeccakRounds>, Vec<u64>, [u64; RATE]) {
    assert!(
        message.iter().map(Vec::len).eq(parts.iter().copied()),
        "the parts' lengths"
    );
    let (rounds, input, state) = rows_of(pieces, plain(parts), message, &[0; 25]);
    (rounds, input, core::array::from_fn(|lane| state[lane]))
}

/// The rows of a hash of `message` in a frame, and the state it ends in.
fn rows_of(
    pieces: &Circuit,
    (starts, mut bytes): Frame,
    message: &[Vec<u8>],
    start: &[u64; 25],
) -> (Vec<KeccakRounds>, Vec<u64>, [u64; 25]) {
    for (&at, part) in starts.iter().zip(message) {
        bytes[at..at + part.len()].copy_from_slice(part);
    }
    let (mut state, mut rounds) = (*start, Vec::new());
    for block in lanes(&bytes).chunks(RATE) {
        state.iter_mut().zip(block).for_each(|(s, b)| *s ^= b);
        state = permute(pieces, state, &mut rounds);
    }
    (
        rounds,
        message.iter().flat_map(|part| lanes(part)).collect(),
        state,
    )
}

/// One permutation of `state`, its pieces' rows added to `rounds`.
pub(super) fn permute(
    pieces: &Circuit,
    mut state: [u64; 25],
    rounds: &mut Vec<KeccakRounds>,
) -> [u64; 25] {
    for i in 0..PIECES {
        let row = KeccakRounds {
            state,
            constants: KeccakRounds::constants(ROUNDS * i),
        };
        let one = KeccakRounds::witness(pieces, 0, &[row], &row);
        state = KeccakRounds::decode_output(pieces.output_words(one.z()));
        rounds.push(row);
    }
    state
}

/// Bytes as lanes, low byte first, the last lane filled with zeros.
fn lanes(bytes: &[u8]) -> Vec<u64> {
    bytes
        .chunks(8)
        .map(|chunk| {
            let mut lane = [0; 8];
            lane[..chunk.len()].copy_from_slice(chunk);
            u64::from_le_bytes(lane)
        })
        .collect()
}

/// The witness of one hash per instance, hashing from `start`: each message its parts, then the witnesses of
/// the caller's kinds.
///
/// # Panics
///
/// - The circuit is not a hash's, the messages are not a power of two, or a part has another length.
#[must_use]
pub fn witness(
    hash: &Circuit,
    parts: &[usize],
    messages: &[Vec<Vec<u8>>],
    start: &[u64; 25],
    more: Vec<Witness>,
) -> Witness {
    let (pieces, packed) = (&hash.parts()[0], &hash.parts()[1]);
    assert!(
        messages.len().is_power_of_two(),
        "a power of two of messages"
    );
    let log_messages = messages.len().ilog2() as usize;
    let (mut rounds, mut inputs) = (Vec::new(), Vec::new());
    for message in messages {
        let (of, input, _) = rows(pieces.kind(), parts, message, start);
        rounds.extend(of);
        rounds.resize(
            rounds.len().next_multiple_of(1 << pieces.log_copies()),
            rounds[0],
        );
        inputs.push(input);
    }
    let mut kinds = vec![
        KeccakRounds::witness(
            pieces.kind(),
            log_messages + pieces.log_copies(),
            &rounds,
            &rounds[0],
        ),
        Witness::generate(
            packed.kind(),
            log_messages,
            &inputs,
            &inputs[0],
            |row, words| {
                words.copy_from_slice(row);
            },
        ),
    ];
    kinds.extend(more);
    Witness::composite(hash, &kinds)
}

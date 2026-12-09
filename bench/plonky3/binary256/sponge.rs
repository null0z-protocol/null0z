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
use crate::Witness;
use crate::circuit::{Builder, Circuit, Port};
use crate::wiring::{BlockWord, Link};

/// Lanes of a block: cSHAKE256's rate.
const RATE: usize = 17;

/// Instances of [`KeccakRounds`] in one permutation.
const PIECES: usize = 24 / ROUNDS;

/// `x` as its shortest big-endian bytes, at least one.
fn bytes_of(x: usize) -> Vec<u8> {
    let bytes = x.to_be_bytes();
    bytes[bytes.len() - 1 - x.checked_ilog2().unwrap_or(0) as usize / 8..].to_vec()
}

/// Where each part of `parts` bytes starts in the message, and the message with the parts left zero.
///
/// The message: `left_encode` of each part's bits and the part, `right_encode(512)`, cSHAKE's suffix, zeros to
/// the end of the block, the last bit.
fn layout(parts: &[usize]) -> (Vec<usize>, Vec<u8>) {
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

/// The blocks a hash of `parts` bytes takes.
fn blocks(parts: &[usize]) -> usize {
    layout(parts).1.len() / (8 * RATE)
}

/// The circuit that moves parts of `parts` bytes to their places in the blocks: a port a part, one port out.
#[must_use]
pub fn pack(parts: &[usize]) -> Circuit {
    let (starts, fixed) = layout(parts);
    let bits: Vec<usize> = parts.iter().map(|&part| 8 * part).collect();
    let mut c = Builder::new(&bits, &[8 * fixed.len()]);
    for (port, (&start, &bits)) in starts.iter().zip(&bits).enumerate() {
        for bit in 0..bits {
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

/// The links inside one hash, an instance of [`circuit`] at `slot` of a block, hashing from `start`.
///
/// # Panics
///
/// The circuit is not this hash's.
#[must_use]
pub fn links(hash: &Circuit, parts: &[usize], slot: usize, start: &[u64; 25]) -> Vec<Link> {
    let (pieces, packed) = (&hash.parts()[0], &hash.parts()[1]);
    let word = |c: &Circuit, port| c.port(port).expect("a hash's circuit").start;
    let (state_in, constants, state_out) = (
        word(pieces.kind(), Port::Input(0)),
        word(pieces.kind(), Port::Input(1)),
        word(pieces.kind(), Port::Output(0)),
    );
    let message = word(packed.kind(), Port::Output(0));
    let fixed = lanes(&layout(parts).1);
    let piece = |i: usize, word: usize| -> BlockWord { (slot, pieces.word(i, word)) };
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
                words.push((slot, packed.word(0, message + RATE * block + lane)));
                constant ^= fixed[RATE * block + lane];
            }
            links.push(Link { words, constant });
        }
    }
    links
}

/// The words of a hash that hold part `part`.
///
/// # Panics
///
/// The circuit is not a hash's, or has no such part.
#[must_use]
pub fn part_words(hash: &Circuit, part: usize) -> core::ops::Range<usize> {
    let packed = &hash.parts()[1];
    let port = packed
        .kind()
        .port(Port::Input(part))
        .expect("a part of the hash");
    packed.word(0, port.start)..packed.word(0, port.end)
}

/// The words of a hash that hold its digest: the last permutation's first lanes.
///
/// # Panics
///
/// The circuit is not a hash's.
#[must_use]
pub fn digest_words(hash: &Circuit, parts: &[usize]) -> core::ops::Range<usize> {
    let pieces = &hash.parts()[0];
    let out = pieces
        .kind()
        .port(Port::Output(0))
        .expect("a hash's circuit")
        .start;
    let first = pieces.word(blocks(parts) * PIECES - 1, out);
    first..first + DIGEST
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
    let (starts, fixed) = layout(parts);
    let (mut rounds, mut inputs) = (Vec::new(), Vec::new());
    for message in messages {
        assert!(
            message.iter().map(Vec::len).eq(parts.iter().copied()),
            "the parts' lengths"
        );
        let mut bytes = fixed.clone();
        for (&at, part) in starts.iter().zip(message) {
            bytes[at..at + part.len()].copy_from_slice(part);
        }
        let mut state = *start;
        for block in lanes(&bytes).chunks(RATE) {
            state.iter_mut().zip(block).for_each(|(s, b)| *s ^= b);
            for i in 0..PIECES {
                let row = KeccakRounds {
                    state,
                    constants: KeccakRounds::constants(ROUNDS * i),
                };
                let one = KeccakRounds::witness(pieces.kind(), 0, &[row], &row);
                state = KeccakRounds::decode_output(pieces.kind().output_words(one.z()));
                rounds.push(row);
            }
        }
        rounds.resize(
            rounds.len().next_multiple_of(1 << log_pieces(parts)),
            rounds[0],
        );
        inputs.push(
            message
                .iter()
                .flat_map(|part| lanes(part))
                .collect::<Vec<u64>>(),
        );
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

//! An entry of ML-DSA's matrix from the key's seed (FIPS 204, algorithms 30 and 32): SHAKE128 of the seed and
//! the entry's column and row, its output read three bytes a number, those not below `q` passed over, the
//! first 256 kept. Part of the signature the coin's spend proof checks (spec: "Transaction and spend circuit",
//! step 4).
//!
//! A circuit cannot pass over as many as it meets. It reads the first `256 + TRIES` numbers and drops up to
//! [`TRIES`] of them; an entry that would need more cannot be proved. A number is not below `q` once in 1,024,
//! so an entry has a ninth with a chance near `10^-11`, and a key with such an entry is one the wallet must
//! not make.
//!
//! One entry is one instance of a composite circuit: five permutations in pieces of three rounds, each ending
//! in 168 bytes of output, and the part that samples. The seed and the entry's numbers are left free.

use alloc::vec;
use alloc::vec::Vec;

use super::Gadget;
use super::keccak_rounds::{KeccakRounds, ROUNDS};
use super::modq::{BITS, N};
use super::sponge::{self, Place};
use crate::Witness;
use crate::circuit::{Builder, Circuit, Port, Wire};
use crate::wiring::Link;

/// Numbers not below `q` an entry may pass over.
pub const TRIES: usize = 8;

/// Lanes of a block: SHAKE128's rate.
const RATE: usize = 21;

/// Blocks of output read: 840 bytes, 280 numbers.
pub(super) const BLOCKS: usize = 5;

/// Instances of [`KeccakRounds`] in one permutation.
pub(super) const PIECES: usize = 24 / ROUNDS;

/// The output of SHAKE128 an entry is sampled from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sample(pub [u64; BLOCKS * RATE]);

impl Gadget for Sample {
    /// The blocks of output.
    const INPUT_WORDS: usize = BLOCKS * RATE;

    /// The entry's 256 numbers, and whether they were too few, which the caller's wiring fixes to zero.
    type Output = ([u64; N], u64);

    fn circuit() -> Circuit {
        let outputs: Vec<usize> = core::iter::repeat_n(BITS, N).chain([1]).collect();
        let mut c = Builder::new(&[64 * BLOCKS * RATE], &outputs);
        let stream = c.input(0).to_vec();
        // Three bytes a number, the top bit of the third dropped; not below `q = 2^23 - 2^13 + 1` when the
        // ten high bits are all set and the thirteen low are not all clear.
        let mut numbers: Vec<(Vec<Wire>, Wire)> = (0..N + TRIES)
            .map(|at| {
                let number = stream[24 * at..][..BITS].to_vec();
                let high = number[13..]
                    .iter()
                    .fold(c.one(), |all, &bit| c.and(all, bit));
                let low = number[..13]
                    .iter()
                    .fold(Wire::ZERO, |any, &bit| c.or(any, bit));
                (number, c.and(high, low))
            })
            .collect();
        // Drop the first number that is passed over, as many times as may be: each takes the place of the one
        // before it from there on.
        for _ in 0..TRIES {
            let mut seen = Wire::ZERO;
            numbers = (0..numbers.len() - 1)
                .map(|at| {
                    seen = c.or(seen, numbers[at].1);
                    let ((here, over), (next, next_over)) = (&numbers[at], &numbers[at + 1]);
                    let number = (0..BITS)
                        .map(|bit| c.mux(seen, next[bit], here[bit]))
                        .collect();
                    (number, c.mux(seen, *next_over, *over))
                })
                .collect();
        }
        let mut short = Wire::ZERO;
        for (port, (number, over)) in numbers.iter().enumerate() {
            for (bit, &wire) in number.iter().enumerate() {
                c.output(port, bit, wire);
            }
            short = c.or(short, *over);
        }
        c.output(N, 0, short);
        c.finish()
    }

    fn write_input(&self, words: &mut [u64]) {
        words.copy_from_slice(&self.0);
    }

    fn decode_output(words: &[u64]) -> Self::Output {
        (core::array::from_fn(|at| words[at]), words[N])
    }

    fn write_output(output: &Self::Output, words: &mut [u64]) {
        words[..N].copy_from_slice(&output.0);
        words[N] = output.1;
    }
}

/// The circuit of one entry: the pieces of its permutations, then the sampling.
#[must_use]
pub fn circuit() -> Circuit {
    let pieces = (PIECES * BLOCKS).next_power_of_two().ilog2() as usize;
    Circuit::composite(vec![
        (KeccakRounds::circuit(), pieces),
        (Sample::circuit(), 0),
    ])
}

/// The state SHAKE128 starts from for the entry at `row` and `column`, the seed's four lanes left zero: the
/// column, the row, the function's suffix, and the last bit of the block.
fn start(row: u8, column: u8) -> [u64; 25] {
    let mut state = [0; 25];
    state[4] = u64::from(column) | u64::from(row) << 8 | 0x1f << 16;
    state[RATE - 1] = 0x80 << 56;
    state
}

/// The place of the one entry of [`circuit`].
fn alone(entry: &Circuit) -> Place<'_> {
    Place {
        pieces: &entry.parts()[0],
        first: 0,
        packed: &entry.parts()[1],
        copy: 0,
    }
}

/// The links inside the entry at `row` and `column`, an instance of [`circuit`] at `slot` of a block.
///
/// # Panics
///
/// The circuit is not an entry's.
#[must_use]
pub fn links(entry: &Circuit, slot: usize, row: u8, column: u8) -> Vec<Link> {
    links_at(&alone(entry), slot, row, column)
}

/// The links inside the entry at `row` and `column` whose pieces and sampling are at `place` of the instance
/// at `slot` of a block.
///
/// # Panics
///
/// The place is not an entry's.
#[must_use]
pub fn links_at(place: &Place<'_>, slot: usize, row: u8, column: u8) -> Vec<Link> {
    let (pieces, sample) = (place.pieces, place.packed);
    let port = |port| pieces.kind().port(port).expect("pieces").start;
    let (state_in, constants, state_out) = (
        port(Port::Input(0)),
        port(Port::Input(1)),
        port(Port::Output(0)),
    );
    let (start, mut links) = (start(row, column), Vec::new());
    for piece in 0..PIECES * BLOCKS {
        let word = |piece: usize, word: usize| (slot, pieces.word(place.first + piece, word));
        links.push(Link::fixed(
            word(piece, constants),
            KeccakRounds::constants(ROUNDS * (piece % PIECES)),
        ));
        links.extend(
            (0..25)
                .filter(|&lane| piece > 0 || lane >= 4)
                .map(|lane| match piece {
                    0 => Link::fixed(word(0, state_in + lane), start[lane]),
                    _ => Link::equal(
                        word(piece - 1, state_out + lane),
                        word(piece, state_in + lane),
                    ),
                }),
        );
        // A block of output is the state's first lanes after a permutation.
        if piece % PIECES == PIECES - 1 {
            let block = RATE * (piece / PIECES);
            links.extend((0..RATE).map(|lane| {
                Link::equal(
                    word(piece, state_out + lane),
                    (slot, sample.word(place.copy, block + lane)),
                )
            }));
        }
    }
    let short = sample.kind().port(Port::Output(N)).expect("a sample").start;
    links.push(Link::fixed((slot, sample.word(place.copy, short)), 0));
    links
}

/// The words at `place` that hold an entry's seed, and those that hold its numbers.
///
/// # Panics
///
/// The place is not an entry's.
#[must_use]
pub fn words_at(place: &Place<'_>) -> (core::ops::Range<usize>, core::ops::Range<usize>) {
    let (pieces, sample) = (place.pieces, place.packed);
    let seed = pieces.word(
        place.first,
        pieces.kind().port(Port::Input(0)).expect("pieces").start,
    );
    let numbers = sample.word(
        place.copy,
        sample.kind().port(Port::Output(0)).expect("a sample").start,
    );
    (seed..seed + 4, numbers..numbers + N)
}

/// The words of an entry that hold the seed, and those that hold its numbers.
///
/// # Panics
///
/// The circuit is not an entry's.
#[must_use]
pub fn words(entry: &Circuit) -> (core::ops::Range<usize>, core::ops::Range<usize>) {
    words_at(&alone(entry))
}

/// The rows of the entry at `row` and `column` under `seed`: its pieces in order, and its sampling.
#[must_use]
pub fn rows(pieces: &Circuit, seed: [u64; 4], row: u8, column: u8) -> (Vec<KeccakRounds>, Sample) {
    let (mut state, mut rounds, mut stream) = (start(row, column), Vec::new(), [0; BLOCKS * RATE]);
    state[..4].copy_from_slice(&seed);
    for block in stream.chunks_exact_mut(RATE) {
        state = sponge::permute(pieces, state, &mut rounds);
        block.copy_from_slice(&state[..RATE]);
    }
    (rounds, Sample(stream))
}

/// The witness of the entry at `row` and `column` under `seed`, one instance.
///
/// # Panics
///
/// The circuit is not an entry's.
#[must_use]
pub fn witness(entry: &Circuit, seed: [u64; 4], row: u8, column: u8) -> Witness {
    let (pieces, sample) = (&entry.parts()[0], &entry.parts()[1]);
    let (rounds, stream) = rows(pieces.kind(), seed, row, column);
    let rounds = KeccakRounds::witness(pieces.kind(), pieces.log_copies(), &rounds, &rounds[0]);
    let sample = Sample::witness(sample.kind(), 0, &[stream], &stream);
    Witness::composite(entry, &[rounds, sample])
}

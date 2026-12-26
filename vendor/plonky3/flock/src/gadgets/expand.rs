//! An entry of ML-DSA's matrix from the key's seed (FIPS 204, algorithms 30 and 32): SHAKE128 of the seed and
//! the entry's column and row, its output read three bytes a number, those not below `q` passed over, the
//! first 256 kept. Part of the signature the coin's spend proof checks (spec: "Transaction and spend circuit",
//! step 4).
//!
//! A circuit cannot pass over as many as it meets. It reads the first `256 + TRIES` numbers, sixteen kept a
//! copy, and drops up to [`TRIES`] of them; an entry that would need more cannot be proved. A number is not below `q` once in 1,024,
//! so an entry has a ninth with a chance near `10^-11`, and a key with such an entry is one the wallet must
//! not make.
//!
//! One entry is one instance of a composite circuit: five permutations in pieces of three rounds, each ending
//! in 168 bytes of output, and the sixteen copies that sample. The seed and the entry's numbers are left free.

use alloc::vec;
use alloc::vec::Vec;
use core::hint::black_box;

use super::Gadget;
use super::keccak_rounds::{KeccakRounds, ROUNDS};
use super::modq::{BITS, N, Q};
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

/// Numbers a copy of [`Sample`] gives.
pub const GIVEN: usize = 16;

/// Copies of [`Sample`] an entry takes.
pub(super) const SAMPLES: usize = N / GIVEN;

/// Lanes between one copy's numbers and the next's.
const STRIDE: usize = 3 * GIVEN / 8;

/// Lanes a copy reads: its sixteen numbers' and those of the eight it may pass over.
const READ: usize = 3 * (GIVEN + TRIES) / 8;

/// Sixteen of an entry's numbers from the output of SHAKE128: a copy reads the 24 numbers from where the
/// sixteenth before it would stand with none passed over, and is told how many were. A copy a sixteen, so that
/// who checks a proof walks one's gates and not the 256's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sample {
    /// The lanes read.
    pub stream: [u64; READ],
    /// How many numbers the copies before passed over, one bit set.
    pub skip: u64,
}

impl Gadget for Sample {
    /// The lanes, and the count.
    const INPUT_WORDS: usize = READ + 1;

    /// The sixteen numbers, how many are passed over after them, and whether those read were too few, which
    /// the caller's wiring fixes to zero.
    type Output = ([u64; GIVEN], u64, u64);

    fn circuit() -> Circuit {
        let outputs: Vec<usize> = core::iter::repeat_n(BITS, GIVEN)
            .chain([TRIES + 1, 1])
            .collect();
        let mut c = Builder::new(&[64 * READ, TRIES + 1], &outputs);
        let (stream, skip) = (c.input(0).to_vec(), c.input(1).to_vec());
        // Three bytes a number, the top bit of the third dropped; not below `q = 2^23 - 2^13 + 1` when the
        // ten high bits are all set and the thirteen low are not all clear. Dropped too are the numbers the
        // copies before took or passed over.
        let mut numbers: Vec<(Vec<Wire>, Wire)> = (0..GIVEN + TRIES)
            .map(|at| {
                let number = stream[24 * at..][..BITS].to_vec();
                let high = number[13..]
                    .iter()
                    .fold(c.one(), |all, &bit| c.and(all, bit));
                let low = number[..13]
                    .iter()
                    .fold(Wire::ZERO, |any, &bit| c.or(any, bit));
                let before = skip
                    .iter()
                    .skip(at + 1)
                    .fold(Wire::ZERO, |any, &bit| c.xor(any, bit));
                let over = c.and(high, low);
                (number, c.or(over, before))
            })
            .collect();
        // Where the sixteenth kept stands says how many are passed over by the end of this copy.
        let mut count: Vec<Wire> = core::iter::once(c.one())
            .chain(core::iter::repeat_n(Wire::ZERO, GIVEN - 1))
            .collect();
        let mut after = Vec::new();
        for (at, (_, dropped)) in numbers.iter().enumerate() {
            let kept = c.not(*dropped);
            if at + 1 >= GIVEN {
                after.push(c.and(kept, count[GIVEN - 1]));
            }
            count = (0..GIVEN)
                .map(|k| {
                    let from = if k == 0 { Wire::ZERO } else { count[k - 1] };
                    c.mux(kept, from, count[k])
                })
                .collect();
        }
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
        for (bit, &wire) in after.iter().enumerate() {
            c.output(GIVEN, bit, wire);
        }
        c.output(GIVEN + 1, 0, short);
        c.finish()
    }

    fn write_input(&self, words: &mut [u64]) {
        words[..READ].copy_from_slice(&self.stream);
        words[READ] = self.skip;
    }

    fn decode_output(words: &[u64]) -> Self::Output {
        (
            core::array::from_fn(|at| words[at]),
            words[GIVEN],
            words[GIVEN + 1],
        )
    }

    fn write_output(output: &Self::Output, words: &mut [u64]) {
        words[..GIVEN].copy_from_slice(&output.0);
        (words[GIVEN], words[GIVEN + 1]) = (output.1, output.2);
    }
}

/// The copies of [`Sample`] that take an entry's numbers from its `stream`.
#[must_use]
pub fn samples(stream: &[u64; BLOCKS * RATE]) -> Vec<Sample> {
    let bytes: Vec<u8> = stream.iter().flat_map(|lane| lane.to_le_bytes()).collect();
    let kept = |at: usize| {
        let b = &bytes[3 * at..];
        (u64::from(b[0]) | u64::from(b[1]) << 8 | u64::from(b[2] & 0x7f) << 16) < Q
    };
    // Where each copy starts: past every number read before enough were kept for the copies before it. All are counted
    // for every copy, as the stream is that of a key nobody is to learn; the `black_box` as in `some`.
    let (mut starts, mut found) = ([0; SAMPLES], 0);
    for at in 0..N + TRIES {
        for (copy, start) in starts.iter_mut().enumerate() {
            *start += black_box(usize::from(found < GIVEN * copy));
        }
        found += black_box(usize::from(kept(at)));
    }
    (0..SAMPLES)
        .map(|copy| Sample {
            stream: core::array::from_fn(|lane| stream[STRIDE * copy + lane]),
            skip: 1 << (starts[copy] - GIVEN * copy).min(TRIES),
        })
        .collect()
}

/// The circuit of one entry: the pieces of its permutations, then the sampling.
#[must_use]
pub fn circuit() -> Circuit {
    let pieces = (PIECES * BLOCKS).next_power_of_two().ilog2() as usize;
    Circuit::composite(vec![
        (KeccakRounds::circuit(), pieces),
        (Sample::circuit(), SAMPLES.ilog2() as usize),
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
        // A block of output is the state's first lanes after a permutation, and a lane is read by the copy
        // whose numbers start in it or in the three lanes after.
        if piece % PIECES == PIECES - 1 {
            for lane in 0..RATE {
                let at = RATE * (piece / PIECES) + lane;
                let copies = (at / STRIDE).saturating_sub(usize::from(at % STRIDE < READ - STRIDE))
                    ..=at / STRIDE;
                links.extend(copies.filter(|&copy| copy < SAMPLES).map(|copy| {
                    Link::equal(
                        word(piece, state_out + lane),
                        (slot, sample.word(place.copy + copy, at - STRIDE * copy)),
                    )
                }));
            }
        }
    }
    // Each copy is told what the one before passed over, the first that none were; none is short.
    let port = |port| sample.kind().port(port).expect("a sample").start;
    let (skip, after, short) = (
        port(Port::Input(1)),
        port(Port::Output(GIVEN)),
        port(Port::Output(GIVEN + 1)),
    );
    for copy in 0..SAMPLES {
        let word = |copy: usize, word: usize| (slot, sample.word(place.copy + copy, word));
        links.push(match copy.checked_sub(1) {
            Some(before) => Link::equal(word(before, after), word(copy, skip)),
            None => Link::fixed(word(0, skip), 1),
        });
        links.push(Link::fixed(word(copy, short), 0));
    }
    links
}

/// The words at `place` that hold an entry's seed, and those that hold its numbers.
///
/// # Panics
///
/// The place is not an entry's.
#[must_use]
pub fn words_at(place: &Place<'_>) -> (core::ops::Range<usize>, Vec<usize>) {
    let (pieces, sample) = (place.pieces, place.packed);
    let seed = pieces.word(
        place.first,
        pieces.kind().port(Port::Input(0)).expect("pieces").start,
    );
    let first = sample.kind().port(Port::Output(0)).expect("a sample").start;
    let numbers = (0..N).map(|at| sample.word(place.copy + at / GIVEN, first + at % GIVEN));
    (seed..seed + 4, numbers.collect())
}

/// The words of an entry that hold the seed, and those that hold its numbers.
///
/// # Panics
///
/// The circuit is not an entry's.
#[must_use]
pub fn words(entry: &Circuit) -> (core::ops::Range<usize>, Vec<usize>) {
    words_at(&alone(entry))
}

/// The rows of the entry at `row` and `column` under `seed`: its pieces in order, and its sampling's copies.
#[must_use]
pub fn rows(seed: [u64; 4], row: u8, column: u8) -> (Vec<KeccakRounds>, Vec<Sample>) {
    let (mut state, mut rounds, mut stream) = (start(row, column), Vec::new(), [0; BLOCKS * RATE]);
    state[..4].copy_from_slice(&seed);
    for block in stream.chunks_exact_mut(RATE) {
        state = sponge::permute(state, &mut rounds);
        block.copy_from_slice(&state[..RATE]);
    }
    (rounds, samples(&stream))
}

/// The witness of the entry at `row` and `column` under `seed`, one instance.
///
/// # Panics
///
/// The circuit is not an entry's.
#[must_use]
pub fn witness(entry: &Circuit, seed: [u64; 4], row: u8, column: u8) -> Witness {
    let (pieces, sample) = (&entry.parts()[0], &entry.parts()[1]);
    let (rounds, stream) = rows(seed, row, column);
    let rounds = KeccakRounds::witness(pieces.kind(), pieces.log_copies(), &rounds, &rounds[0]);
    let sample = Sample::witness(sample.kind(), sample.log_copies(), &stream, &stream[0]);
    Witness::composite(entry, &[rounds, sample])
}

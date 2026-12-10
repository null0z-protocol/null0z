//! The transcript from the last sumcheck to an opening's first folds (`BitCommitment::verify` before its
//! folds; the coin's `docs/recursion.md`, "The lead into the opening").
//!
//! ```text
//!     state = SHAKE256(what is bound before, the reduction's header,
//!                      each claim's point, bits' weights and element sent)
//!     the batching point's coordinates and the challenge the claims are weighed by: lane after lane from
//!         the state's last down, a new state the hash of the one before when it runs out
//!     state = SHAKE256(state, the opening's header)
//!     one element, which nothing takes; the folds start from this state
//! ```
//!
//! Left free: what is bound before (in a hidden proof the mask's last state and the mask's value), the two
//! headers, and each claim's point, weights and element. The headers are the shapes', the same for every
//! proof of one circuit.

use alloc::vec::Vec;
use core::ops::Range;

use super::Gadget;
use super::claims;
use super::keccak_rounds::KeccakRounds;
use super::layout::{Layout, Rows, Run};
use super::merkle::DIGEST;
use super::rounds::{LIMBS, Read};
use super::sponge::{self, PIECES, Place};
use super::switch::{BATCH, BITS};
use crate::Witness;
use crate::circuit::{Circuit, Part, Port};
use crate::wiring::Link;

/// The bytes a draw's hash takes: the transcript's state.
const DRAW: [usize; 1] = [8 * DIGEST];

/// The elements drawn after the first hash: the batching point's coordinates and the claims' challenge.
const DRAWN: usize = BATCH + 1;

/// The hashes the draws take after the first.
const DRAWS: usize = (LIMBS * DRAWN - DIGEST).div_ceil(DIGEST);

/// The bits of a word, a weight each.
const WORD: usize = 64;

/// The lead's shape.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lead {
    /// The words bound before the reduction's header.
    pub bound: usize,
    /// The words of the reduction's header and of the opening's.
    pub headers: [usize; 2],
    /// The coordinates of each claim's point.
    pub claims: Vec<usize>,
}

/// The runs: the permutations' pieces, the two hashes' messages, the draws' and the elements read.
pub(super) struct Runs {
    pieces: Run,
    packed: [Run; 2],
    draws: Run,
    read: Run,
}

/// The parts of a layout the runs are.
struct Parts {
    pieces: Part,
    packed: [Part; 2],
    draws: Part,
    read: Part,
}

/// The words of port `port` of copy `copy` of a part.
fn at(part: &Part, copy: usize, port: Port) -> Range<usize> {
    let port = part.kind().port(port).expect("a port of the part");
    part.word(copy, port.start)..part.word(copy, port.end)
}

/// Where the lane `at` drawn is: the state it is of, the first hash's first, and the lane there.
const fn lane(at: usize) -> (usize, usize) {
    (at / DIGEST, DIGEST - 1 - at % DIGEST)
}

impl Lead {
    /// The bytes each of the two hashes takes.
    fn bytes(&self) -> [Vec<usize>; 2] {
        let claim = |&coordinates: &usize| [8 * LIMBS * coordinates, 8 * LIMBS * WORD, 8 * BITS];
        let first = [8 * self.bound, 8 * self.headers[0]];
        [
            first
                .into_iter()
                .chain(self.claims.iter().flat_map(claim))
                .collect(),
            alloc::vec![8 * DIGEST, 8 * self.headers[1]],
        ]
    }

    /// A run of each kind in a layout.
    pub(super) fn take(&self, layout: &mut Layout) -> Runs {
        let bytes = self.bytes();
        let blocks: usize = bytes.iter().map(|bytes| sponge::blocks_plain(bytes)).sum();
        let name = |at: usize| alloc::format!("pack of a lead of {:?} bytes", bytes[at]);
        Runs {
            pieces: layout.take("keccak", KeccakRounds::circuit, PIECES * (blocks + DRAWS)),
            packed: [0, 1].map(|at| layout.take(&name(at), || sponge::pack_plain(&bytes[at]), 1)),
            draws: layout.take("pack of a state", || sponge::pack_plain(&DRAW), DRAWS),
            read: layout.take("read", Read::circuit, DRAWN + 1),
        }
    }

    /// A layout of the lead alone, and its runs in it.
    fn alone(&self) -> (Layout, Runs) {
        let mut layout = Layout::default();
        let runs = self.take(&mut layout);
        (layout, runs)
    }

    /// The circuit of the lead alone.
    #[must_use]
    pub fn circuit(&self) -> Circuit {
        self.alone().0.circuit()
    }

    /// The parts, and each hash's place and bytes in the order the transcript takes them.
    fn parts(layout: &Layout, circuit: &Circuit, runs: &Runs) -> Parts {
        Parts {
            pieces: layout.part(circuit, runs.pieces),
            packed: runs.packed.map(|run| layout.part(circuit, run)),
            draws: layout.part(circuit, runs.draws),
            read: layout.part(circuit, runs.read),
        }
    }

    /// The place of hash `hash`: the first, the draws', the last.
    fn place<'a>(
        &self,
        parts: &'a Parts,
        bytes: &'a [Vec<usize>; 2],
        hash: usize,
    ) -> (Place<'a>, &'a [usize]) {
        let first = sponge::blocks_plain(&bytes[0]);
        let (pieces, at) = (&parts.pieces, PIECES * (first + hash.saturating_sub(1)));
        match hash {
            0 => (
                Place {
                    pieces,
                    first: 0,
                    packed: &parts.packed[0],
                    copy: 0,
                },
                &bytes[0],
            ),
            _ if hash <= DRAWS => (
                Place {
                    pieces,
                    first: at,
                    packed: &parts.draws,
                    copy: hash - 1,
                },
                &DRAW,
            ),
            _ => (
                Place {
                    pieces,
                    first: at,
                    packed: &parts.packed[1],
                    copy: 0,
                },
                &bytes[1],
            ),
        }
    }

    /// Where the free values are, in [`Lead::circuit`].
    ///
    /// # Panics
    ///
    /// The circuit is not [`Lead::circuit`]'s.
    #[must_use]
    pub fn words(&self, circuit: &Circuit) -> Words {
        let (layout, runs) = self.alone();
        self.words_at(&layout, circuit, &runs)
    }

    /// [`Lead::words`] of a lead whose runs in a layout are `runs`.
    pub(super) fn words_at(&self, layout: &Layout, circuit: &Circuit, runs: &Runs) -> Words {
        let (parts, bytes) = (Self::parts(layout, circuit, runs), self.bytes());
        let (first, _) = self.place(&parts, &bytes, 0);
        let (last, _) = self.place(&parts, &bytes, DRAWS + 1);
        let read = |copy: usize| at(&parts.read, copy, Port::Output(0));
        let end = last.output(&bytes[1]).start;
        Words {
            bound: first.part(0),
            headers: [first.part(1), last.part(1)],
            claims: (0..self.claims.len())
                .map(|claim| {
                    let part = |part: usize| first.part(2 + 3 * claim + part);
                    let elements = |of: Range<usize>| {
                        of.step_by(LIMBS).map(|from| from..from + LIMBS).collect()
                    };
                    (elements(part(0)), elements(part(1)), part(2))
                })
                .collect(),
            batching: (0..BATCH).map(read).collect(),
            lambda: read(BATCH),
            end: end..end + DIGEST,
        }
    }

    /// The links of the lead alone, an instance at `slot` of a block.
    ///
    /// # Panics
    ///
    /// The circuit is not [`Lead::circuit`]'s.
    #[must_use]
    pub fn links(&self, circuit: &Circuit, slot: usize) -> Vec<Link> {
        let (layout, runs) = self.alone();
        self.links_at(&layout, circuit, &runs, slot)
    }

    /// [`Lead::links`] of a lead whose runs in a layout are `runs`.
    pub(super) fn links_at(
        &self,
        layout: &Layout,
        circuit: &Circuit,
        runs: &Runs,
        slot: usize,
    ) -> Vec<Link> {
        let (parts, bytes) = (Self::parts(layout, circuit, runs), self.bytes());
        let equal = |from: usize, to: usize| Link::equal((slot, from), (slot, to));
        // The transcript: each hash after the first takes the state the one before left.
        let (mut links, mut states) = (Vec::new(), Vec::new());
        for hash in 0..DRAWS + 2 {
            let (place, bytes) = self.place(&parts, &bytes, hash);
            links.extend(sponge::links_plain(&place, bytes, slot));
            if let Some(&from) = states.last() {
                links
                    .extend((0..DIGEST).map(|lane| equal(from + lane, place.part(0).start + lane)));
            }
            states.push(place.output(bytes).start);
        }
        // The elements drawn: lane after lane of each state from its last down; then the one after the
        // opening's header, the end of the last state.
        let input = |copy: usize| at(&parts.read, copy, Port::Input(0)).start;
        for drawn in 0..LIMBS * DRAWN {
            let (state, within) = lane(drawn);
            links.push(equal(
                states[state] + within,
                input(drawn / LIMBS) + drawn % LIMBS,
            ));
        }
        let last = states[DRAWS + 1];
        links.extend((0..LIMBS).map(|limb| equal(last + DIGEST - 1 - limb, input(DRAWN) + limb)));
        links
    }

    /// The witness of the lead alone, one instance; and what it comes to.
    ///
    /// # Panics
    ///
    /// As [`Lead::fill`].
    #[must_use]
    pub fn witness(&self, circuit: &Circuit, given: &Given<'_>) -> (Witness, Ran) {
        let ((layout, runs), mut filled) = (self.alone(), Rows::default());
        let ran = self.fill(&runs, &mut filled, given);
        (layout.witness(circuit, &filled), ran)
    }

    /// The copies of each run, into `filled`; and what the lead comes to.
    ///
    /// # Panics
    ///
    /// What is given is not of the shape.
    pub(super) fn fill(&self, runs: &Runs, filled: &mut Rows, given: &Given<'_>) -> Ran {
        let (piece, parts) = (KeccakRounds::circuit(), self.bytes());
        let bytes = |lanes: &[u64]| -> Vec<u8> {
            lanes.iter().flat_map(|lane| lane.to_le_bytes()).collect()
        };
        let mut message = alloc::vec![bytes(given.bound), bytes(given.headers[0])];
        for (point, sent, low) in given.claims {
            message.extend([
                bytes(point.as_flattened()),
                bytes(low.as_flattened()),
                bytes(sent),
            ]);
        }
        let (mut pieces, input, out) = sponge::rows_plain(&piece, &parts[0], &message);
        filled.put(runs.packed[0], [input]);
        let mut state: [u64; DIGEST] = core::array::from_fn(|lane| out[lane]);
        let (mut lanes, mut draws) = (state.to_vec(), Vec::new());
        for _ in 0..DRAWS {
            let (permutations, input, out) = sponge::rows_plain(&piece, &DRAW, &[bytes(&state)]);
            pieces.extend(permutations);
            draws.push(input);
            state.copy_from_slice(&out[..DIGEST]);
            lanes.extend(state);
        }
        let (permutations, input, out) =
            sponge::rows_plain(&piece, &parts[1], &[bytes(&state), bytes(given.headers[1])]);
        pieces.extend(permutations);
        filled.put(runs.packed[1], [input]);
        state.copy_from_slice(&out[..DIGEST]);
        let drawn = |at: usize| {
            let (state, within) = lane(at);
            lanes[DIGEST * state + within]
        };
        let mut reads: Vec<Read> = (0..DRAWN)
            .map(|element| Read(core::array::from_fn(|limb| drawn(LIMBS * element + limb))))
            .collect();
        reads.push(Read(core::array::from_fn(|limb| state[DIGEST - 1 - limb])));
        let read: Vec<[u64; LIMBS]> = reads
            .iter()
            .map(|read| read.0.map(u64::swap_bytes))
            .collect();
        filled.put_all(runs.pieces, &pieces);
        filled.put(runs.draws, draws);
        filled.put_all(runs.read, &reads);
        Ran {
            batching: read[..BATCH].to_vec(),
            lambda: read[BATCH],
            state,
        }
    }
}

/// The words of the lead's free values, and of what it gives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Words {
    /// What is bound before the reduction's header.
    pub bound: Range<usize>,
    /// The reduction's header and the opening's.
    pub headers: [Range<usize>; 2],
    /// Each claim's point, a coordinate each; the weight of each bit of a word; the element sent, a word a row.
    pub claims: Vec<(Vec<Range<usize>>, Vec<Range<usize>>, Range<usize>)>,
    /// Each coordinate of the batching point.
    pub batching: Vec<Range<usize>>,
    /// The challenge the claims are weighed by.
    pub lambda: Range<usize>,
    /// The transcript's state the opening's folds start from.
    pub end: Range<usize>,
}

/// What the transcript binds between the last sumcheck and the opening.
#[derive(Clone, Copy, Debug)]
pub struct Given<'a> {
    /// What is bound before the reduction's header.
    pub bound: &'a [u64],
    /// The reduction's header and the opening's.
    pub headers: [&'a [u64]; 2],
    /// Each claim's point, element sent and bits' weights.
    pub claims: &'a [claims::Given<'a>],
}

/// What the lead comes to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ran {
    /// The batching point.
    pub batching: Vec<[u64; LIMBS]>,
    /// The challenge the claims are weighed by.
    pub lambda: [u64; LIMBS],
    /// The transcript's state the opening's folds start from.
    pub state: [u64; DIGEST],
}

//! A row of the commitment's tree under its root: what who checks an opening does for each row it is shown
//! (spec: "Scalability"; the plan is the coin's `docs/recursion.md`, "The first part as a circuit").
//!
//! The row's leaf is the `keccak320` commitment's hash of its lanes: from the zero state, 17 lanes at a time
//! put over the state's first lanes and the state permuted, the digest the first eight lanes. The path from the
//! leaf to the root is [`merkle`]'s, a permutation a level.
//!
//! One row is one instance of a composite circuit. The row, the index bits, the siblings and the root are left
//! free: what they must equal is the caller's to wire.

use alloc::vec;
use alloc::vec::Vec;
use core::ops::Range;

use super::Gadget;
use super::keccak_rounds::{KeccakRounds, ROUNDS};
use super::merkle::{self, DIGEST, MerkleNode, MerklePath, PLAIN};
use super::sponge::{self, PIECES, RATE};
use crate::Witness;
use crate::circuit::{Circuit, Part, Port};
use crate::wiring::Link;

/// The circuit of a row of `lanes` lanes under a root `depth` levels up: every permutation's pieces, the
/// leaf's then the path's, then the path's nodes.
///
/// # Panics
///
/// There is no lane or no level.
#[must_use]
pub fn circuit(lanes: usize, depth: usize) -> Circuit {
    let log = |copies: usize| copies.next_power_of_two().ilog2() as usize;
    let [pieces, nodes] = copies(lanes, depth);
    Circuit::composite(vec![
        (KeccakRounds::circuit(), log(pieces)),
        (MerkleNode::circuit(), log(nodes)),
    ])
}

/// The pieces and the nodes of one row.
///
/// # Panics
///
/// There is no lane or no level.
pub(super) const fn copies(lanes: usize, depth: usize) -> [usize; 2] {
    assert!(lanes > 0 && depth > 0, "a row and a path");
    [PIECES * (lanes.div_ceil(RATE) + depth), depth]
}

/// The words of a row's free values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Words {
    /// The row's lanes.
    pub row: Vec<usize>,
    /// The index bit of each level, from the leaf up.
    pub index: Vec<usize>,
    /// The sibling of each level.
    pub siblings: Vec<Range<usize>>,
    /// The root.
    pub root: Range<usize>,
}

/// The first word of port `port` of a part's kind.
fn word(part: &Part, port: Port) -> usize {
    part.kind().port(port).expect("a port of the part").start
}

/// Where the free values of a row of `lanes` lanes under `depth` levels are.
///
/// # Panics
///
/// The circuit is not [`circuit`]'s.
#[must_use]
pub fn words(circuit: &Circuit, lanes: usize, depth: usize) -> Words {
    words_at([&circuit.parts()[0], &circuit.parts()[1]], lanes, depth)
}

/// [`words`] of a row whose pieces and nodes are these parts' first copies.
pub(super) fn words_at([pieces, nodes]: [&Part; 2], lanes: usize, depth: usize) -> Words {
    let state = word(pieces, Port::Input(0));
    let (sibling, bit) = (word(nodes, Port::Input(1)), word(nodes, Port::Input(2)));
    let root = pieces.word(
        PIECES * (lanes.div_ceil(RATE) + depth) - 1,
        word(pieces, Port::Output(0)),
    );
    Words {
        row: (0..lanes)
            .map(|lane| pieces.word(PIECES * (lane / RATE), state + lane % RATE))
            .collect(),
        index: (0..depth).map(|level| nodes.word(level, bit)).collect(),
        siblings: (0..depth)
            .map(|level| nodes.word(level, sibling)..nodes.word(level, sibling + DIGEST))
            .collect(),
        root: root..root + DIGEST,
    }
}

/// The links of a row of `lanes` lanes under `depth` levels, an instance at `slot` of a block.
///
/// # Panics
///
/// The circuit is not [`circuit`]'s.
#[must_use]
pub fn links(circuit: &Circuit, slot: usize, lanes: usize, depth: usize) -> Vec<Link> {
    links_at(
        [&circuit.parts()[0], &circuit.parts()[1]],
        slot,
        lanes,
        depth,
    )
}

/// [`links`] of a row whose pieces and nodes are these parts' first copies.
pub(super) fn links_at(
    [pieces, nodes]: [&Part; 2],
    slot: usize,
    lanes: usize,
    depth: usize,
) -> Vec<Link> {
    let (state_in, constants, state_out) = (
        word(pieces, Port::Input(0)),
        word(pieces, Port::Input(1)),
        word(pieces, Port::Output(0)),
    );
    let piece = |i: usize, word: usize| (slot, pieces.word(i, word));
    let blocks = lanes.div_ceil(RATE);
    let mut links = Vec::new();
    for i in 0..PIECES * blocks {
        links.push(Link::fixed(
            piece(i, constants),
            KeccakRounds::constants(ROUNDS * (i % PIECES)),
        ));
        // A block's lanes are put over the state: the lanes past them are the state's as the last block left
        // it, or zero in the first; the pieces of a permutation follow one another.
        let taken = if i % PIECES == 0 {
            (lanes - RATE * (i / PIECES)).min(RATE)
        } else {
            0
        };
        links.extend((taken..25).map(|lane| match i {
            0 => Link::fixed(piece(i, state_in + lane), 0),
            _ => Link::equal(piece(i - 1, state_out + lane), piece(i, state_in + lane)),
        }));
    }
    let (leaf, below) = (PIECES * blocks - 1, word(nodes, Port::Input(0)));
    links.extend((0..DIGEST).map(|lane| {
        Link::equal(
            piece(leaf, state_out + lane),
            (slot, nodes.word(0, below + lane)),
        )
    }));
    links.extend(merkle::links_at(
        pieces,
        PIECES * blocks,
        nodes,
        0..depth,
        slot,
        &PLAIN,
        None,
    ));
    links
}

/// The witness of one row, `index` its place and `siblings` its path from the leaf up; and the root it is under.
///
/// # Panics
///
/// The circuit is not [`circuit`]'s of this row and path.
#[must_use]
pub fn witness(
    circuit: &Circuit,
    row: &[u64],
    index: usize,
    siblings: &[[u64; DIGEST]],
) -> (Witness, [u64; DIGEST]) {
    let (pieces, nodes) = (&circuit.parts()[0], &circuit.parts()[1]);
    let (rounds, levels, root) = rows(pieces.kind(), row, index, siblings);
    let made = [
        KeccakRounds::witness(pieces.kind(), pieces.log_copies(), &rounds, &rounds[0]),
        MerkleNode::witness(nodes.kind(), nodes.log_copies(), &levels, &levels[0]),
    ];
    (Witness::composite(circuit, &made), root)
}

/// The pieces and the nodes of one row with their values, and the root it is under.
pub(super) fn rows(
    piece: &Circuit,
    row: &[u64],
    index: usize,
    siblings: &[[u64; DIGEST]],
) -> (Vec<KeccakRounds>, Vec<MerkleNode>, [u64; DIGEST]) {
    let (mut rounds, mut state) = (Vec::new(), [0; 25]);
    for block in row.chunks(RATE) {
        state[..block.len()].copy_from_slice(block);
        state = sponge::permute(piece, state, &mut rounds);
    }
    let path = MerklePath {
        leaf: core::array::from_fn(|lane| state[lane]),
        index,
        siblings: siblings.to_vec(),
    };
    let (more, levels, root) = merkle::rows(piece, &path, &PLAIN);
    rounds.extend(more);
    (rounds, levels, root)
}

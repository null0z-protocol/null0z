//! A Merkle path of the 512-bit Keccak tree, a level at a time: the node's two children in order, then their hash.
//!
//! The hash is one permutation over the children and nine zero lanes, its first eight lanes the parent,
//! as the `keccak320` commitment hashes a node. The permutation is eight instances of three rounds.
//!
//! A path of `2^log_levels` levels is one instance of a composite circuit; links carry each parent up a level.
//!
//! The leaf, the index bits, the siblings and the root are left free: what they must equal is the caller's to wire.
//!
//! The sponge may start from any state, to which the children are added: [`PLAIN`] for the commitment's tree, or
//! a hash's state after its name with the padding of a two-digest message added, for a named pair hash.

use alloc::vec;
use alloc::vec::Vec;

use super::keccak_rounds::{KeccakRounds, ROUNDS};
use super::{Gadget, choose};
use crate::Witness;
use crate::circuit::{Builder, Circuit, Part, Port};
use crate::wiring::{BlockWord, Link};

/// Lanes of a digest.
pub const DIGEST: usize = 8;

/// The start of the commitment's own tree hash: nothing before the children, no padding.
pub const PLAIN: [u64; 25] = [0; 25];

/// Instances of [`KeccakRounds`] in one permutation.
const PIECES: usize = 24 / ROUNDS;

/// A node on a path, its sibling, and whether the node is the right child.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MerkleNode {
    /// The node the path comes through.
    pub below: [u64; DIGEST],
    /// The other child of the parent.
    pub sibling: [u64; DIGEST],
    /// The path's index bit at this level.
    pub right: bool,
    /// The sponge's first lanes before the children are added.
    pub start: [u64; 2 * DIGEST],
}

/// A leaf's digest, its index, and the siblings from the leaf up.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MerklePath {
    /// The digest of the leaf.
    pub leaf: [u64; DIGEST],
    /// The leaf's index, bit `i` used at level `i`.
    pub index: usize,
    /// A sibling per level.
    pub siblings: Vec<[u64; DIGEST]>,
}

/// The circuit of a path of `2^log_levels` levels: every permutation's pieces, then the nodes.
#[must_use]
pub fn circuit(log_levels: usize) -> Circuit {
    circuit_with(log_levels, Vec::new())
}

/// [`circuit`], then `more` kinds of the caller's, each with its copies as a power of two.
///
/// The caller's kinds follow the nodes, so all of one kind's copies may not be larger than the nodes are.
#[must_use]
pub fn circuit_with(log_levels: usize, more: Vec<(Circuit, usize)>) -> Circuit {
    let mut kinds = vec![
        (KeccakRounds::circuit(), 3 + log_levels),
        (MerkleNode::circuit(), log_levels),
    ];
    kinds.extend(more);
    Circuit::composite(kinds)
}

/// The links inside one path of `path`, an instance of [`circuit`] at `slot` of a block, hashing from `start`.
///
/// # Panics
///
/// The circuit is not a path's.
#[must_use]
pub fn links(path: &Circuit, slot: usize, start: &[u64; 25]) -> Vec<Link> {
    let (pieces, nodes) = (&path.parts()[0], &path.parts()[1]);
    links_at(
        pieces,
        0,
        nodes,
        0..1 << nodes.log_copies(),
        slot,
        start,
        None,
    )
}

/// The links of a path whose levels are the nodes `levels` of `nodes`, its permutations from piece `first` of
/// `pieces` on, in the instance at `slot` of a block.
///
/// # Panics
///
/// The parts are not pieces and nodes.
///
/// With `plus`, the 25 words from that word of the instance on are added to the start: a start the circuit picks.
#[must_use]
pub fn links_at(
    pieces: &Part,
    first: usize,
    nodes: &Part,
    levels: core::ops::Range<usize>,
    slot: usize,
    start: &[u64; 25],
    plus: Option<usize>,
) -> Vec<Link> {
    let word = |c: &Circuit, port| c.port(port).expect("a path's circuit").start;
    // A word of the start: fixed, or `plus`'s word at that lane added to it.
    let fixed = |word: BlockWord, lane: usize| Link {
        words: core::iter::once(word)
            .chain(plus.map(|base| (slot, base + lane)))
            .collect(),
        constant: start[lane],
    };
    let (state_in, constants, state_out) = (
        word(pieces.kind(), Port::Input(0)),
        word(pieces.kind(), Port::Input(1)),
        word(pieces.kind(), Port::Output(0)),
    );
    let (below, before, children) = (
        word(nodes.kind(), Port::Input(0)),
        word(nodes.kind(), Port::Input(3)),
        [Port::Output(0), Port::Output(1)].map(|port| word(nodes.kind(), port)),
    );
    let mut links = Vec::new();
    for (at, level) in levels.clone().enumerate() {
        let piece = |i: usize, word: usize| -> BlockWord {
            (slot, pieces.word(first + PIECES * at + i, word))
        };
        // The children are added to the first lanes of the start, the node's doing; the rest is the start's.
        for lane in 0..25 {
            let to = piece(0, state_in + lane);
            links.push(match children.get(lane / DIGEST) {
                Some(child) => Link::equal((slot, nodes.word(level, child + lane % DIGEST)), to),
                None => fixed(to, lane),
            });
            if lane < 2 * DIGEST {
                links.push(fixed((slot, nodes.word(level, before + lane)), lane));
            }
        }
        for i in 0..PIECES {
            links.push(Link::fixed(
                piece(i, constants),
                KeccakRounds::constants(ROUNDS * i),
            ));
            if i > 0 {
                links.extend((0..25).map(|lane| {
                    Link::equal(piece(i - 1, state_out + lane), piece(i, state_in + lane))
                }));
            }
        }
        if level + 1 < levels.end {
            links.extend((0..DIGEST).map(|lane| {
                Link::equal(
                    piece(PIECES - 1, state_out + lane),
                    (slot, nodes.word(level + 1, below + lane)),
                )
            }));
        }
    }
    links
}

/// The words of a path that hold its root: the last permutation's first lanes.
///
/// # Panics
///
/// The circuit is not a path's.
#[must_use]
pub fn root_words(path: &Circuit) -> core::ops::Range<usize> {
    let pieces = &path.parts()[0];
    let out = pieces
        .kind()
        .port(Port::Output(0))
        .expect("a path's circuit")
        .start;
    let first = pieces.word((1 << pieces.log_copies()) - 1, out);
    first..first + DIGEST
}

/// One path's rows: its pieces in order, its nodes from the leaf up, and the root.
#[must_use]
pub fn rows(
    path: &MerklePath,
    start: &[u64; 25],
) -> (Vec<KeccakRounds>, Vec<MerkleNode>, [u64; DIGEST]) {
    let (mut rounds, mut nodes, mut below) = (Vec::new(), Vec::new(), path.leaf);
    for (level, &sibling) in path.siblings.iter().enumerate() {
        let node = MerkleNode {
            below,
            sibling,
            right: path.index >> level & 1 == 1,
            start: core::array::from_fn(|lane| start[lane]),
        };
        let mut state = *start;
        MerkleNode::write_output(&node.children(), &mut state[..2 * DIGEST]);
        state = super::sponge::permute(state, &mut rounds);
        below.copy_from_slice(&state[..DIGEST]);
        nodes.push(node);
    }
    (rounds, nodes, below)
}

/// The witness of one path per instance, hashing from `start`.
///
/// # Panics
///
/// - The circuit is not a path's, the paths are not a power of two, or one has another number of levels.
#[must_use]
pub fn witness(path: &Circuit, paths: &[MerklePath], start: &[u64; 25]) -> Witness {
    witness_with(path, paths, start, Vec::new())
}

/// [`witness`] for a circuit of [`circuit_with`], given the witnesses of the caller's kinds.
///
/// # Panics
///
/// As [`witness`], or the caller's witnesses are not the circuit's.
#[must_use]
pub fn witness_with(
    path: &Circuit,
    paths: &[MerklePath],
    start: &[u64; 25],
    more: Vec<Witness>,
) -> Witness {
    let (pieces, nodes) = (&path.parts()[0], &path.parts()[1]);
    assert!(paths.len().is_power_of_two(), "a power of two of paths");
    let log_paths = paths.len().ilog2() as usize;
    let (mut rounds, mut ordered) = (Vec::new(), Vec::new());
    for p in paths {
        assert_eq!(
            p.siblings.len(),
            1 << nodes.log_copies(),
            "a sibling per level"
        );
        let (of, levels, _) = rows(p, start);
        rounds.extend(of);
        ordered.extend(levels);
    }
    let mut kinds = vec![
        KeccakRounds::witness(
            pieces.kind(),
            log_paths + pieces.log_copies(),
            &rounds,
            &rounds[0],
        ),
        MerkleNode::witness(
            nodes.kind(),
            log_paths + nodes.log_copies(),
            &ordered,
            &ordered[0],
        ),
    ];
    kinds.extend(more);
    Witness::composite(path, &kinds)
}

impl MerkleNode {
    /// The left child, then the right, added to the start.
    #[must_use]
    pub fn children(&self) -> [u64; 2 * DIGEST] {
        // The side is a bit of the note's place in the tree, which nobody is to learn.
        let right = u64::from(self.right).wrapping_neg();
        core::array::from_fn(|i| {
            let (below, sibling) = (self.below[i % DIGEST], self.sibling[i % DIGEST]);
            let first = if i < DIGEST { right } else { !right };
            self.start[i] ^ choose(first, sibling, below)
        })
    }
}

impl Gadget for MerkleNode {
    /// The node, its sibling, the index bit, then the start.
    const INPUT_WORDS: usize = 4 * DIGEST + 1;

    /// The left child, then the right, each added to its lanes of the start.
    type Output = [u64; 2 * DIGEST];

    fn circuit() -> Circuit {
        let bits = 64 * DIGEST;
        let mut c = Builder::new(&[bits, bits, 1, 2 * bits], &[bits, bits]);
        let right = c.input(2)[0];
        for bit in 0..bits {
            let (below, sibling) = (c.input(0)[bit], c.input(1)[bit]);
            let first = c.mux(right, sibling, below);
            let both = c.xor(below, sibling);
            let second = c.xor(first, both);
            let (first, second) = (
                c.xor(first, c.input(3)[bit]),
                c.xor(second, c.input(3)[bits + bit]),
            );
            c.output(0, bit, first);
            c.output(1, bit, second);
        }
        c.finish()
    }

    fn write_input(&self, words: &mut [u64]) {
        words[..DIGEST].copy_from_slice(&self.below);
        words[DIGEST..2 * DIGEST].copy_from_slice(&self.sibling);
        words[2 * DIGEST] = u64::from(self.right);
        words[2 * DIGEST + 1..].copy_from_slice(&self.start);
    }

    fn decode_output(words: &[u64]) -> [u64; 2 * DIGEST] {
        core::array::from_fn(|i| words[i])
    }

    fn write_output(output: &[u64; 2 * DIGEST], words: &mut [u64]) {
        words.copy_from_slice(output);
    }
}

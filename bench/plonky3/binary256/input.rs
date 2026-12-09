//! One plain note spent: the coin's spec, "Transaction and spend circuit", steps 1, 2, 3 and 5.
//!
//! From the keys, `nk`, the note's opening and its place in the tree, one instance computes
//!
//! ```text
//!     nk_cm = hash(nk_cm, nk)
//!     owner = hash(owner, ML-DSA key, SLH-DSA key, nk_cm, index)
//!     inner = hash(inner, owner, r, no lock)
//!     cm    = hash(cm, value, rho, inner)
//!     root  = the tree's, from the leaf cm up 40 levels of pair(node, left, right)
//!     nf    = pair(nf, nk, rho)
//! ```
//!
//! each hash a [`sponge`] or a level of a [`merkle`] path, joined by links. The root, the nullifier and the
//! value are left free: what they must equal is the caller's to wire. Not here: the signature (step 4), a lock
//! (step 6) and a note of value 0.

use alloc::vec;
use alloc::vec::Vec;

use super::Gadget;
use super::keccak_rounds::{KeccakRounds, ROUNDS};
use super::merkle::{self, DIGEST, MerkleNode, MerklePath};
use super::sponge::{self, Place};
use crate::Witness;
use crate::circuit::{Circuit, Part, Port};
use crate::wiring::Link;

/// Levels of the note tree.
pub const DEPTH: usize = 40;

/// Instances of [`KeccakRounds`] in one permutation.
const PIECES: usize = 24 / ROUNDS;

/// The parts of each hash, in bytes: `nk_cm`, the owner tag, `inner` and `cm`, in the order they are computed.
const HASHES: [&[usize]; 4] = [&[64], &[2592, 64, 64, 4], &[64, 64, 105], &[8, 64, 64]];

/// The states the hashes start from: the coin's `pair_start` with a pair's padding added, and `hash_start`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Starts {
    /// Of a tree node.
    pub node: [u64; 25],
    /// Of a nullifier.
    pub nf: [u64; 25],
    /// Of `nk_cm`, the owner tag, `inner` and `cm`.
    pub hashes: [[u64; 25]; 4],
}

/// What the owner of a note knows of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Input {
    /// The ML-DSA public key, the SLH-DSA public key, `nk_cm`'s place left empty, and the address's index.
    pub ml_dsa: Vec<u8>,
    /// The SLH-DSA public key.
    pub slh_dsa: Vec<u8>,
    /// The address's index.
    pub index: u32,
    /// The nullifier key.
    pub nk: [u8; 64],
    /// The note's randomness.
    pub r: [u8; 64],
    /// The note's value.
    pub value: u64,
    /// The note's `rho`.
    pub rho: [u8; 64],
    /// The leaf's index in the tree.
    pub position: u64,
    /// A sibling per level, from the leaf up.
    pub siblings: Vec<[u64; DIGEST]>,
}

/// The first piece of each hash, after the path's and the nullifier's.
fn first(hash: usize) -> usize {
    let before: usize = HASHES[..hash]
        .iter()
        .map(|parts| sponge::blocks(parts))
        .sum();
    PIECES * (DEPTH + 1 + before)
}

/// The kinds of an input, largest first as a composite wants them: the circuit of each with its copies, and
/// where the pieces, the nodes and each hash's packing came to stand.
fn kinds() -> (Vec<(Circuit, usize)>, [usize; 6]) {
    let pieces = (PIECES * (DEPTH + 1) + first(4) - first(0)).next_power_of_two();
    let mut kinds = vec![
        (KeccakRounds::circuit(), pieces.ilog2() as usize),
        (
            MerkleNode::circuit(),
            (DEPTH + 1).next_power_of_two().ilog2() as usize,
        ),
    ];
    kinds.extend(HASHES.map(|parts| (sponge::pack(parts), 0)));
    let mut order: Vec<usize> = (0..kinds.len()).collect();
    order.sort_by_key(|&kind| core::cmp::Reverse(kinds[kind].0.k_log() + kinds[kind].1));
    let mut at = [0; 6];
    for (place, &kind) in order.iter().enumerate() {
        at[kind] = place;
    }
    (order.iter().map(|&kind| kinds[kind].clone()).collect(), at)
}

/// The circuit of one note spent.
#[must_use]
pub fn circuit() -> Circuit {
    Circuit::composite(kinds().0)
}

/// The pieces, the nodes, and the place of each hash.
fn places(input: &Circuit) -> (&Part, &Part, [Place<'_>; 4]) {
    let (parts, at) = (input.parts(), kinds().1);
    let pieces = &parts[at[0]];
    let place = |hash: usize| Place {
        pieces,
        first: first(hash),
        packed: &parts[at[2 + hash]],
        copy: 0,
    };
    (pieces, &parts[at[1]], core::array::from_fn(place))
}

/// The links inside one input, an instance of [`circuit`] at `slot` of a block.
///
/// # Panics
///
/// The circuit is not an input's.
#[must_use]
pub fn links(input: &Circuit, slot: usize, starts: &Starts) -> Vec<Link> {
    let (pieces, nodes, hashes) = places(input);
    let [nk_cm, owner, inner, cm] = &hashes;
    let node = |port| nodes.kind().port(Port::Input(port)).expect("a node").start;
    let mut links = merkle::links_at(pieces, 0, nodes, 0..DEPTH, slot, &starts.node);
    links.extend(merkle::links_at(
        pieces,
        PIECES * DEPTH,
        nodes,
        DEPTH..DEPTH + 1,
        slot,
        &starts.nf,
    ));
    for (hash, place) in hashes.iter().enumerate() {
        links.extend(sponge::links_at(
            place,
            HASHES[hash],
            slot,
            &starts.hashes[hash],
        ));
    }
    // Each digest is a part of the next hash; the commitment is the leaf; the nullifier hashes `nk`, then `rho`.
    let nf = |port| nodes.word(DEPTH, node(port));
    let joins = [
        (nk_cm.digest(HASHES[0]).start, owner.part(2).start),
        (owner.digest(HASHES[1]).start, inner.part(0).start),
        (inner.digest(HASHES[2]).start, cm.part(2).start),
        (cm.digest(HASHES[3]).start, nodes.word(0, node(0))),
        (nk_cm.part(0).start, nf(0)),
        (cm.part(1).start, nf(1)),
    ];
    for (from, to) in joins {
        links.extend((0..DIGEST).map(|lane| Link::equal((slot, from + lane), (slot, to + lane))));
    }
    // A nullifier's children are in order, and a plain note has no lock.
    links.push(Link::fixed((slot, nf(2)), 0));
    links.extend(inner.part(2).map(|word| Link::fixed((slot, word), 0)));
    links
}

/// The words of an input that hold the tree's root, its nullifier, and its value.
///
/// # Panics
///
/// The circuit is not an input's.
#[must_use]
pub fn words(input: &Circuit) -> [core::ops::Range<usize>; 3] {
    let (pieces, _, hashes) = places(input);
    let out = pieces.kind().port(Port::Output(0)).expect("pieces").start;
    let digest = |permutation: usize| {
        let first = pieces.word(PIECES * permutation - 1, out);
        first..first + DIGEST
    };
    [digest(DEPTH), digest(DEPTH + 1), hashes[3].part(0)]
}

/// Bytes of a digest as its lanes, and back.
fn lanes(bytes: &[u8; 64]) -> [u64; DIGEST] {
    core::array::from_fn(|lane| {
        u64::from_le_bytes(core::array::from_fn(|byte| bytes[8 * lane + byte]))
    })
}

/// A digest's lanes as its bytes.
fn bytes(lanes: [u64; DIGEST]) -> Vec<u8> {
    lanes.iter().flat_map(|lane| lane.to_le_bytes()).collect()
}

/// The witness of one input per instance.
///
/// # Panics
///
/// - The circuit is not an input's, the inputs are not a power of two, or a key or a path has another length.
#[must_use]
pub fn witness(input: &Circuit, inputs: &[Input], starts: &Starts) -> Witness {
    let (pieces, nodes, hashes) = places(input);
    assert!(inputs.len().is_power_of_two(), "a power of two of inputs");
    let log_inputs = inputs.len().ilog2() as usize;
    let (mut rounds, mut levels) = (Vec::new(), Vec::new());
    let mut packed: [Vec<Vec<u64>>; 4] = Default::default();
    for of in inputs {
        assert_eq!(of.siblings.len(), DEPTH, "a sibling per level");
        // The hashes in the order of their pieces' rows, each digest a part of the next.
        let (mut digest, mut later) = (Vec::new(), Vec::new());
        for (hash, parts) in HASHES.iter().enumerate() {
            let message = match hash {
                0 => vec![of.nk.to_vec()],
                1 => vec![
                    of.ml_dsa.clone(),
                    of.slh_dsa.clone(),
                    digest,
                    of.index.to_le_bytes().to_vec(),
                ],
                2 => vec![digest, of.r.to_vec(), vec![0; 105]],
                _ => vec![of.value.to_le_bytes().to_vec(), of.rho.to_vec(), digest],
            };
            let (of, input, out) =
                sponge::rows(pieces.kind(), parts, &message, &starts.hashes[hash]);
            later.extend(of);
            packed[hash].push(input);
            digest = bytes(out);
        }
        let leaf: [u8; 64] = digest.try_into().expect("a digest");
        let path = MerklePath {
            leaf: lanes(&leaf),
            index: of.position as usize,
            siblings: of.siblings.clone(),
        };
        let nf = MerklePath {
            leaf: lanes(&of.nk),
            index: 0,
            siblings: vec![lanes(&of.rho)],
        };
        for (path, start) in [(&path, &starts.node), (&nf, &starts.nf)] {
            let (of, on, _) = merkle::rows(pieces.kind(), path, start);
            rounds.extend(of);
            levels.extend(on);
        }
        rounds.extend(later);
        rounds.resize(
            rounds.len().next_multiple_of(1 << pieces.log_copies()),
            rounds[0],
        );
        levels.resize(
            levels.len().next_multiple_of(1 << nodes.log_copies()),
            levels[0],
        );
    }
    let rows = |part: &Part, rows: &Vec<Vec<u64>>| {
        Witness::generate(part.kind(), log_inputs, rows, &rows[0], |row, words| {
            words.copy_from_slice(row);
        })
    };
    let mut kinds = vec![
        (
            pieces,
            KeccakRounds::witness(
                pieces.kind(),
                log_inputs + pieces.log_copies(),
                &rounds,
                &rounds[0],
            ),
        ),
        (
            nodes,
            MerkleNode::witness(
                nodes.kind(),
                log_inputs + nodes.log_copies(),
                &levels,
                &levels[0],
            ),
        ),
    ];
    kinds.extend((0..4).map(|hash| {
        (
            hashes[hash].packed,
            rows(hashes[hash].packed, &packed[hash]),
        )
    }));
    // In the order of the circuit's parts.
    let ordered: Vec<Witness> = input
        .parts()
        .iter()
        .map(|part| {
            let at = kinds.iter().position(|(of, _)| core::ptr::eq(*of, part));
            kinds.swap_remove(at.expect("a part of the input")).1
        })
        .collect();
    Witness::composite(input, &ordered)
}

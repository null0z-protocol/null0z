//! A payment of `N` plain notes in and `N` out: the coin's spec, "Transaction and spend circuit", without the
//! signature (step 4), locks (step 6) and notes of value 0.
//!
//! For each note spent, from the keys, `nk`, the note's opening and its place in the tree:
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
//! For output `j`: `rho = hash(rho, first nullifier, j)`, `inner` and `cm` as above from the receiver's owner
//! tag. Every input has the same root, and the values balance as integers ([`Balance`]).
//!
//! Each hash is a [`sponge`] or a level of a [`merkle`] path, joined by links; one payment is one instance. The
//! root, the nullifiers, the outputs' commitments, the transparent totals and the fee are left free: they are
//! the statement, the caller's to make public. The random gates of a hidden proof are part of it ([`Blind`]).

use alloc::vec;
use alloc::vec::Vec;

use super::Gadget;
use super::balance::Balance;
use super::blind::{self, Blind};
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

/// The parts of each hash, in bytes: `nk_cm`, the owner tag, `inner`, `cm` and an output's `rho`.
const HASHES: [&[usize]; 5] = [
    &[64],
    &[2592, 64, 64, 4],
    &[64, 64, 105],
    &[8, 64, 64],
    &[64, 4],
];

/// The permutation an input's hash starts at, after its path's 40 and its nullifier's one; and all of an input's.
const INPUT: [usize; 5] = [41, 42, 63, 65, 67];

/// The permutation each of an output's hashes starts at, `rho` first; and all of an output's.
const OUTPUT: [usize; 4] = [0, 1, 3, 5];

/// The states the hashes start from: the coin's `pair_start` with a pair's padding added, and `hash_start`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Starts {
    /// Of a tree node.
    pub node: [u64; 25],
    /// Of a nullifier.
    pub nf: [u64; 25],
    /// Of `nk_cm`, the owner tag, `inner`, `cm` and `rho`.
    pub hashes: [[u64; 25]; 5],
}

/// What the owner of a note knows of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Input {
    /// The ML-DSA public key.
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

/// A note made: the receiver's owner tag, the randomness and the value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Output {
    /// The receiver's owner tag.
    pub owner: [u8; 64],
    /// The note's randomness.
    pub r: [u8; 64],
    /// The note's value.
    pub value: u64,
}

/// A payment of `N` notes in and `N` out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Payment<const N: usize> {
    /// The notes spent.
    pub inputs: [Input; N],
    /// The notes made.
    pub outputs: [Output; N],
    /// The transparent coins in.
    pub t_in: u64,
    /// The transparent coins out.
    pub t_out: u64,
    /// The fee.
    pub fee: u64,
}

/// The words of a payment that are its statement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Statement {
    /// The tree's root, as the first input has it; the links make every input's the same.
    pub root: core::ops::Range<usize>,
    /// Each input's nullifier.
    pub nullifiers: Vec<core::ops::Range<usize>>,
    /// Each output's commitment.
    pub commitments: Vec<core::ops::Range<usize>>,
    /// The transparent coins in, the transparent coins out, and the fee.
    pub amounts: [usize; 3],
}

/// The kinds of a payment, largest first as a composite wants them: the circuit of each with its copies, and
/// where the pieces, the nodes, each hash's packing, the balance and the random gates came to stand.
fn kinds<const N: usize>() -> (Vec<(Circuit, usize)>, [usize; 9]) {
    assert!(N.is_power_of_two(), "a power of two of notes");
    let log = |copies: usize| copies.next_power_of_two().ilog2() as usize;
    let mut kinds = vec![
        (
            KeccakRounds::circuit(),
            log(PIECES * N * (INPUT[4] + OUTPUT[3])),
        ),
        (MerkleNode::circuit(), log(N * (DEPTH + 1))),
    ];
    // An input has every hash but `rho`, an output `inner`, `cm` and `rho`.
    kinds.extend((0..5).map(|hash| {
        (
            sponge::pack(HASHES[hash]),
            log(N) + usize::from(hash == 2 || hash == 3),
        )
    }));
    kinds.push((Balance::<N>::circuit(), 0));
    kinds.push((Blind::circuit(), blind::LOG_COPIES));
    let mut order: Vec<usize> = (0..kinds.len()).collect();
    order.sort_by_key(|&kind| core::cmp::Reverse(kinds[kind].0.k_log() + kinds[kind].1));
    let mut at = [0; 9];
    for (place, &kind) in order.iter().enumerate() {
        at[kind] = place;
    }
    (order.iter().map(|&kind| kinds[kind].clone()).collect(), at)
}

/// The circuit of one payment.
///
/// # Panics
///
/// `N` is not a power of two.
#[must_use]
pub fn circuit<const N: usize>() -> Circuit {
    Circuit::composite(kinds::<N>().0)
}

/// The parts of a payment, and the place of each of its hashes.
struct Places<'a, const N: usize> {
    /// The parts, in the order of [`kinds`]' list before it was sorted.
    parts: [&'a Part; 9],
}

impl<'a, const N: usize> Places<'a, N> {
    /// The parts of `payment`.
    fn of(payment: &'a Circuit) -> Self {
        let at = kinds::<N>().1;
        Self {
            parts: at.map(|place| &payment.parts()[place]),
        }
    }

    /// The place of hash `hash` of input `note`.
    fn input(&self, note: usize, hash: usize) -> Place<'a> {
        Place {
            pieces: self.parts[0],
            first: PIECES * (INPUT[4] * note + INPUT[hash]),
            packed: self.parts[2 + hash],
            copy: note,
        }
    }

    /// The place of output `note`'s `rho` (0), `inner` (1) or `cm` (2).
    fn output(&self, note: usize, which: usize) -> Place<'a> {
        let hash = [4, 2, 3][which];
        Place {
            pieces: self.parts[0],
            first: PIECES * (INPUT[4] * N + OUTPUT[3] * note + OUTPUT[which]),
            packed: self.parts[2 + hash],
            copy: if hash == 4 { note } else { N + note },
        }
    }

    /// The words of the digest that permutation `last` of input `note` ends in: 40 its root, 41 its nullifier.
    fn digest(&self, note: usize, last: usize) -> core::ops::Range<usize> {
        let pieces = self.parts[0];
        let out = pieces.kind().port(Port::Output(0)).expect("pieces").start;
        let first = pieces.word(PIECES * (INPUT[4] * note + last) - 1, out);
        first..first + DIGEST
    }

    /// The word of the balance's input `port`.
    fn amount(&self, port: usize) -> usize {
        self.parts[7].word(0, port)
    }
}

/// The links of words `to` each to the word of `from` at its place.
fn equal(slot: usize, from: usize, to: usize) -> impl Iterator<Item = Link> {
    (0..DIGEST).map(move |lane| Link::equal((slot, from + lane), (slot, to + lane)))
}

/// The links inside one payment, an instance of [`circuit`] at `slot` of a block.
///
/// # Panics
///
/// The circuit is not a payment's of `N` notes.
#[must_use]
pub fn links<const N: usize>(payment: &Circuit, slot: usize, starts: &Starts) -> Vec<Link> {
    let places = Places::<N>::of(payment);
    let (pieces, nodes, balance) = (places.parts[0], places.parts[1], places.parts[7]);
    let node = |port| nodes.kind().port(Port::Input(port)).expect("a node").start;
    let hash = |place: &Place<'_>, hash: usize| {
        sponge::links_at(place, HASHES[hash], slot, &starts.hashes[hash])
    };
    let mut links = Vec::new();
    for note in 0..N {
        let (piece, level) = (PIECES * INPUT[4] * note, (DEPTH + 1) * note);
        links.extend(merkle::links_at(
            pieces,
            piece,
            nodes,
            level..level + DEPTH,
            slot,
            &starts.node,
        ));
        let nf = level + DEPTH;
        links.extend(merkle::links_at(
            pieces,
            piece + PIECES * DEPTH,
            nodes,
            nf..nf + 1,
            slot,
            &starts.nf,
        ));
        let [nk_cm, owner, inner, cm] = core::array::from_fn(|hash| places.input(note, hash));
        for (at, place) in [&nk_cm, &owner, &inner, &cm].into_iter().enumerate() {
            links.extend(hash(place, at));
        }
        // Each digest is a part of the next hash; the commitment is the leaf; the nullifier hashes `nk`, `rho`.
        let joins = [
            (nk_cm.digest(HASHES[0]).start, owner.part(2).start),
            (owner.digest(HASHES[1]).start, inner.part(0).start),
            (inner.digest(HASHES[2]).start, cm.part(2).start),
            (cm.digest(HASHES[3]).start, nodes.word(level, node(0))),
            (nk_cm.part(0).start, nodes.word(nf, node(0))),
            (cm.part(1).start, nodes.word(nf, node(1))),
            (
                places.digest(0, DEPTH).start,
                places.digest(note, DEPTH).start,
            ),
        ];
        links.extend(
            joins
                .into_iter()
                .flat_map(|(from, to)| equal(slot, from, to))
                .filter(|link| link.words[0] != link.words[1]),
        );
        // A nullifier's children are in order, a plain note has no lock, and the value is one side's.
        links.push(Link::fixed((slot, nodes.word(nf, node(2))), 0));
        links.extend(inner.part(2).map(|word| Link::fixed((slot, word), 0)));
        links.push(Link::equal(
            (slot, cm.part(0).start),
            (slot, places.amount(note)),
        ));
    }
    for note in 0..N {
        let [rho, inner, cm] = core::array::from_fn(|which| places.output(note, which));
        for (place, at) in [(&rho, 4), (&inner, 2), (&cm, 3)] {
            links.extend(hash(place, at));
        }
        let joins = [
            (places.digest(0, DEPTH + 1).start, rho.part(0).start),
            (rho.digest(HASHES[4]).start, cm.part(1).start),
            (inner.digest(HASHES[2]).start, cm.part(2).start),
        ];
        links.extend(
            joins
                .into_iter()
                .flat_map(|(from, to)| equal(slot, from, to)),
        );
        links.push(Link::fixed((slot, rho.part(1).start), note as u64));
        links.extend(inner.part(2).map(|word| Link::fixed((slot, word), 0)));
        links.push(Link::equal(
            (slot, cm.part(0).start),
            (slot, places.amount(N + 1 + note)),
        ));
    }
    // The two sides sum alike.
    let differs = balance.kind().port(Port::Output(0)).expect("a balance");
    links.extend(differs.map(|word| Link::fixed((slot, balance.word(0, word)), 0)));
    links
}

/// The words of a payment that are its statement.
///
/// # Panics
///
/// The circuit is not a payment's of `N` notes.
#[must_use]
pub fn statement<const N: usize>(payment: &Circuit) -> Statement {
    let places = Places::<N>::of(payment);
    Statement {
        root: places.digest(0, DEPTH),
        nullifiers: (0..N).map(|note| places.digest(note, DEPTH + 1)).collect(),
        commitments: (0..N)
            .map(|note| places.output(note, 2).digest(HASHES[3]))
            .collect(),
        amounts: [N, 2 * N + 1, 2 * N + 2].map(|port| places.amount(port)),
    }
}

impl Statement {
    /// The statement's words in order: the root, each nullifier, each commitment, then the three amounts.
    pub fn words(&self) -> impl Iterator<Item = usize> + '_ {
        let digests = self.nullifiers.iter().chain(&self.commitments);
        let digests = core::iter::once(&self.root).chain(digests);
        digests.flat_map(Clone::clone).chain(self.amounts)
    }

    /// The links that make the statement public: each of its words fixed to its value, in the order of
    /// [`Self::words`]. The wiring is bound into the proof, so these are what the proof is of.
    ///
    /// # Panics
    ///
    /// There is not a value for each word.
    #[must_use]
    pub fn public(&self, slot: usize, values: &[u64]) -> Vec<Link> {
        assert_eq!(values.len(), self.words().count(), "a value for each word");
        let fixed = |(word, &value)| Link::fixed((slot, word), value);
        self.words().zip(values).map(fixed).collect()
    }
}

/// Bytes of a digest as its lanes.
fn lanes(bytes: &[u8]) -> [u64; DIGEST] {
    core::array::from_fn(|lane| {
        u64::from_le_bytes(core::array::from_fn(|byte| bytes[8 * lane + byte]))
    })
}

/// A digest's lanes as its bytes.
fn bytes(lanes: [u64; DIGEST]) -> Vec<u8> {
    lanes.iter().flat_map(|lane| lane.to_le_bytes()).collect()
}

/// The witness of one payment per instance, with `2^blind::LOG_COPIES` parts of random gates for each.
///
/// # Panics
///
/// - The circuit is not a payment's of `N` notes, the payments are not a power of two, or a key, a path or
///   the random parts have another length.
#[must_use]
pub fn witness<const N: usize>(
    payment: &Circuit,
    payments: &[Payment<N>],
    blinds: &[Blind],
    starts: &Starts,
) -> Witness {
    let places = Places::<N>::of(payment);
    let (pieces, nodes) = (places.parts[0], places.parts[1]);
    assert!(
        payments.len().is_power_of_two(),
        "a power of two of payments"
    );
    assert_eq!(
        blinds.len(),
        payments.len() << blind::LOG_COPIES,
        "the random parts"
    );
    let log_payments = payments.len().ilog2() as usize;
    let (mut rounds, mut levels, mut sums) = (Vec::new(), Vec::new(), Vec::new());
    let mut packed: [Vec<Vec<u64>>; 5] = Default::default();
    for of in payments {
        let mut hashed = |hash: usize, message: Vec<Vec<u8>>, rounds: &mut Vec<KeccakRounds>| {
            let (of, input, out) =
                sponge::rows(pieces.kind(), HASHES[hash], &message, &starts.hashes[hash]);
            rounds.extend(of);
            packed[hash].push(input);
            bytes(out)
        };
        // The packings of `inner` and `cm` hold the inputs' copies, then the outputs'.
        let (mut first_nf, mut late) = (Vec::new(), Vec::new());
        for note in &of.inputs {
            assert_eq!(note.siblings.len(), DEPTH, "a sibling per level");
            let mut after = Vec::new();
            let nk_cm = hashed(0, vec![note.nk.to_vec()], &mut after);
            let index = note.index.to_le_bytes().to_vec();
            let owner = hashed(
                1,
                vec![note.ml_dsa.clone(), note.slh_dsa.clone(), nk_cm, index],
                &mut after,
            );
            let inner = hashed(2, vec![owner, note.r.to_vec(), vec![0; 105]], &mut after);
            let cm = hashed(
                3,
                vec![note.value.to_le_bytes().to_vec(), note.rho.to_vec(), inner],
                &mut after,
            );
            let path = MerklePath {
                leaf: lanes(&cm),
                index: note.position as usize,
                siblings: note.siblings.clone(),
            };
            let nf = MerklePath {
                leaf: lanes(&note.nk),
                index: 0,
                siblings: vec![lanes(&note.rho)],
            };
            for (path, start) in [(&path, &starts.node), (&nf, &starts.nf)] {
                let (of, on, digest) = merkle::rows(pieces.kind(), path, start);
                rounds.extend(of);
                levels.extend(on);
                if first_nf.is_empty() && core::ptr::eq(start, &starts.nf) {
                    first_nf = bytes(digest);
                }
            }
            rounds.extend(after);
        }
        for (index, note) in of.outputs.iter().enumerate() {
            let rho = hashed(
                4,
                vec![first_nf.clone(), (index as u32).to_le_bytes().to_vec()],
                &mut late,
            );
            let inner = hashed(
                2,
                vec![note.owner.to_vec(), note.r.to_vec(), vec![0; 105]],
                &mut late,
            );
            hashed(
                3,
                vec![note.value.to_le_bytes().to_vec(), rho, inner],
                &mut late,
            );
        }
        rounds.extend(late);
        rounds.resize(
            rounds.len().next_multiple_of(1 << pieces.log_copies()),
            rounds[0],
        );
        levels.resize(
            levels.len().next_multiple_of(1 << nodes.log_copies()),
            levels[0],
        );
        sums.push(Balance::<N> {
            notes_in: core::array::from_fn(|note| of.inputs[note].value),
            t_in: of.t_in,
            notes_out: core::array::from_fn(|note| of.outputs[note].value),
            t_out: of.t_out,
            fee: of.fee,
        });
    }
    let rows = |part: &Part, rows: &Vec<Vec<u64>>| {
        Witness::generate(
            part.kind(),
            log_payments + part.log_copies(),
            rows,
            &rows[0],
            |row, words| {
                words.copy_from_slice(row);
            },
        )
    };
    let log = |part: &Part| log_payments + part.log_copies();
    let mut kinds = vec![
        KeccakRounds::witness(pieces.kind(), log(pieces), &rounds, &rounds[0]),
        MerkleNode::witness(nodes.kind(), log(nodes), &levels, &levels[0]),
    ];
    kinds.extend((0..5).map(|hash| rows(places.parts[2 + hash], &packed[hash])));
    kinds.push(Balance::witness(
        places.parts[7].kind(),
        log_payments,
        &sums,
        &sums[0],
    ));
    kinds.push(Blind::witness(
        places.parts[8].kind(),
        log(places.parts[8]),
        blinds,
        &blinds[0],
    ));
    // In the order of the circuit's parts.
    let mut kinds: Vec<Option<Witness>> = kinds.into_iter().map(Some).collect();
    let at = self::kinds::<N>().1;
    let ordered: Vec<Witness> = (0..9)
        .map(|place| {
            let kind = at.iter().position(|&of| of == place).expect("a part");
            kinds[kind].take().expect("each part once")
        })
        .collect();
    Witness::composite(payment, &ordered)
}

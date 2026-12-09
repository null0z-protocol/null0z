//! A payment of `N` plain notes in and `N` out: the coin's spec, "Transaction and spend circuit", without the
//! signature (step 4) and locks (step 6).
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
//! A note of value 0 need not be in the tree, and its nullifier is `pair(dummy, nk, rho)` ([`Dummy`]). One
//! wallet spends every input: its keys and `nk` are the first input's.
//!
//! For output `j`: `rho = hash(rho, first nullifier, j)`, `inner` and `cm` as above from the receiver's owner
//! tag. Every input of value has the anchor as its root, and the values balance as integers ([`Balance`]).
//!
//! Each hash is a [`sponge`] or a level of a [`merkle`] path, joined by links; one payment is one instance. The
//! root, the nullifiers, the outputs' commitments, the transparent totals and the fee are left free: they are
//! the statement, the caller's to make public. The random gates of a hidden proof are part of it ([`Blind`]).

use alloc::vec;
use alloc::vec::Vec;

use super::Gadget;
use super::balance::Balance;
use super::blind::{self, Blind};
use super::dummy::Dummy;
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

/// The permutations of an input's path and nullifier, before those of its hashes; and the items of an input.
const BEFORE: [usize; 2] = [DEPTH, 1];

/// The items of an input: its path, its nullifier and four hashes. An output has three hashes.
const ITEMS: usize = 6;

/// The states the hashes start from: the coin's `pair_start` with a pair's padding added, and `hash_start`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Starts {
    /// Of a tree node.
    pub node: [u64; 25],
    /// Of a nullifier.
    pub nf: [u64; 25],
    /// Of the nullifier of a note of value 0.
    pub dummy: [u64; 25],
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
    /// The tree\'s root every input of value is under.
    pub anchor: [u64; DIGEST],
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
    /// The anchor: the tree's root, as the first input is given it; the links give every input the same.
    pub root: core::ops::Range<usize>,
    /// Each input's nullifier.
    pub nullifiers: Vec<core::ops::Range<usize>>,
    /// Each output's commitment.
    pub commitments: Vec<core::ops::Range<usize>>,
    /// The transparent coins in, the transparent coins out, and the fee.
    pub amounts: [usize; 3],
}

/// Where the permutations stand. The pieces are a kind for each power of two in their number, so that none is
/// left over; each item (an input's path, its nullifier, a hash) is whole in one of them, the largest placed
/// first. Returns the permutations of each such kind, and each item's kind and first permutation in it: input
/// `n`'s items from `ITEMS * n`, then output `n`'s `rho`, `inner` and `cm` from `ITEMS * N + 3 * n`.
fn layout<const N: usize>() -> (Vec<usize>, Vec<(usize, usize)>) {
    let hash = |hash: usize| sponge::blocks(HASHES[hash]);
    let input = BEFORE.into_iter().chain((0..4).map(hash));
    let output = [4, 2, 3].into_iter().map(hash);
    let sizes: Vec<usize> = (0..N)
        .flat_map(|_| input.clone())
        .chain((0..N).flat_map(|_| output.clone()))
        .collect();
    let all: usize = sizes.iter().sum();
    let bins: Vec<usize> = (0..usize::BITS)
        .rev()
        .map(|bit| all & (1 << bit))
        .filter(|&bin| bin > 0)
        .collect();
    let (mut used, mut at) = (vec![0; bins.len()], vec![(0, 0); sizes.len()]);
    let mut order: Vec<usize> = (0..sizes.len()).collect();
    order.sort_by_key(|&item| core::cmp::Reverse(sizes[item]));
    for item in order {
        let bin = (0..bins.len())
            .find(|&bin| used[bin] + sizes[item] <= bins[bin])
            .expect("the items fill the pieces");
        at[item] = (bin, used[bin]);
        used[bin] += sizes[item];
    }
    (bins, at)
}

/// The kinds of a payment, largest first as a composite wants them: the circuit of each with its copies, and
/// where each came to stand: the pieces' kinds, then the nodes, each hash's packing, the balance and the random
/// gates.
fn kinds<const N: usize>() -> (Vec<(Circuit, usize)>, Vec<usize>) {
    assert!(N.is_power_of_two(), "a power of two of notes");
    let log = |copies: usize| copies.next_power_of_two().ilog2() as usize;
    let mut kinds: Vec<(Circuit, usize)> = layout::<N>()
        .0
        .into_iter()
        .map(|bin| (KeccakRounds::circuit(), log(PIECES * bin)))
        .collect();
    kinds.push((MerkleNode::circuit(), log(N * (DEPTH + 1))));
    // An input has every hash but `rho`, an output `inner`, `cm` and `rho`.
    kinds.extend((0..5).map(|hash| {
        (
            sponge::pack(HASHES[hash]),
            log(N) + usize::from(hash == 2 || hash == 3),
        )
    }));
    kinds.push((Balance::<N>::circuit(), 0));
    kinds.push((Blind::circuit(), blind::LOG_COPIES));
    kinds.push((Dummy::circuit(), log(N)));
    let mut order: Vec<usize> = (0..kinds.len()).collect();
    order.sort_by_key(|&kind| core::cmp::Reverse(kinds[kind].0.k_log() + kinds[kind].1));
    let mut at = vec![0; kinds.len()];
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
    /// The pieces' kinds.
    pieces: Vec<&'a Part>,
    /// The nodes, the five packings, the balance, the random gates and the parts of [`Dummy`].
    rest: Vec<&'a Part>,
    /// Each item's kind of pieces and its first permutation there.
    items: Vec<(usize, usize)>,
}

impl<'a, const N: usize> Places<'a, N> {
    /// The parts of `payment`.
    fn of(payment: &'a Circuit) -> Self {
        let (at, (bins, items)) = (kinds::<N>().1, layout::<N>());
        let mut parts: Vec<&Part> = at.iter().map(|&place| &payment.parts()[place]).collect();
        let rest = parts.split_off(bins.len());
        Self {
            pieces: parts,
            rest,
            items,
        }
    }

    /// The nodes.
    fn nodes(&self) -> &'a Part {
        self.rest[0]
    }

    /// The pieces `item` is in, and its first piece there.
    fn item(&self, item: usize) -> (&'a Part, usize) {
        let (bin, first) = self.items[item];
        (self.pieces[bin], PIECES * first)
    }

    /// The place of hash `hash` of item `item`, packed in copy `copy`.
    fn place(&self, item: usize, hash: usize, copy: usize) -> Place<'a> {
        let (pieces, first) = self.item(item);
        Place {
            pieces,
            first,
            packed: self.rest[1 + hash],
            copy,
        }
    }

    /// The place of hash `hash` of input `note`.
    fn input(&self, note: usize, hash: usize) -> Place<'a> {
        self.place(ITEMS * note + BEFORE.len() + hash, hash, note)
    }

    /// The place of output `note`'s `rho` (0), `inner` (1) or `cm` (2).
    fn output(&self, note: usize, which: usize) -> Place<'a> {
        let hash = [4, 2, 3][which];
        self.place(
            ITEMS * N + 3 * note + which,
            hash,
            if hash == 4 { note } else { N + note },
        )
    }

    /// The words of input `note`'s root (0) or nullifier (1): the digest its last permutation ends in.
    fn digest(&self, note: usize, which: usize) -> core::ops::Range<usize> {
        let (pieces, first) = self.item(ITEMS * note + which);
        let out = pieces.kind().port(Port::Output(0)).expect("pieces").start;
        let first = pieces.word(first + PIECES * BEFORE[which] - 1, out);
        first..first + DIGEST
    }

    /// Word `word` of port `port` of input `note`'s part of [`Dummy`].
    fn dummy(&self, note: usize, port: Port, word: usize) -> usize {
        let part = self.rest[8];
        part.word(note, part.kind().port(port).expect("a part").start + word)
    }

    /// The word of the balance's input `port`.
    fn amount(&self, port: usize) -> usize {
        self.rest[6].word(0, port)
    }
}

/// The links of words `to` each to the word of `from` at its place.
fn equal(slot: usize, from: usize, to: usize, words: usize) -> impl Iterator<Item = Link> {
    (0..words).map(move |word| Link::equal((slot, from + word), (slot, to + word)))
}

/// The links inside one payment, an instance of [`circuit`] at `slot` of a block.
///
/// # Panics
///
/// The circuit is not a payment's of `N` notes.
#[must_use]
pub fn links<const N: usize>(payment: &Circuit, slot: usize, starts: &Starts) -> Vec<Link> {
    let places = Places::<N>::of(payment);
    let (nodes, balance) = (places.nodes(), places.rest[6]);
    let node = |port| nodes.kind().port(Port::Input(port)).expect("a node").start;
    let hash = |place: &Place<'_>, hash: usize| {
        sponge::links_at(place, HASHES[hash], slot, &starts.hashes[hash])
    };
    let first_key = places.input(0, 1).part(0);
    let mut links = Vec::new();
    for note in 0..N {
        let level = (DEPTH + 1) * note;
        let (pieces, piece) = places.item(ITEMS * note);
        links.extend(merkle::links_at(
            pieces,
            piece,
            nodes,
            level..level + DEPTH,
            slot,
            &starts.node,
            None,
        ));
        let nf = level + DEPTH;
        let (pieces, piece) = places.item(ITEMS * note + 1);
        links.extend(merkle::links_at(
            pieces,
            piece,
            nodes,
            nf..nf + 1,
            slot,
            &starts.nf,
            Some(places.dummy(note, Port::Output(1), 0)),
        ));
        let [nk_cm, owner, inner, cm] = core::array::from_fn(|hash| places.input(note, hash));
        for (at, place) in [&nk_cm, &owner, &inner, &cm].into_iter().enumerate() {
            links.extend(hash(place, at));
        }
        // Each digest is a part of the next hash; the commitment is the leaf; the nullifier hashes `nk`, `rho`;
        // the root goes to the input's part of [`Dummy`], which has the first's anchor.
        let joins = [
            (nk_cm.digest(HASHES[0]).start, owner.part(2).start),
            (owner.digest(HASHES[1]).start, inner.part(0).start),
            (inner.digest(HASHES[2]).start, cm.part(2).start),
            (cm.digest(HASHES[3]).start, nodes.word(level, node(0))),
            (nk_cm.part(0).start, nodes.word(nf, node(0))),
            (cm.part(1).start, nodes.word(nf, node(1))),
            (
                places.digest(note, 0).start,
                places.dummy(note, Port::Input(1), 0),
            ),
            (
                places.dummy(0, Port::Input(2), 0),
                places.dummy(note, Port::Input(2), 0),
            ),
            (places.input(0, 1).part(1).start, owner.part(1).start),
            (places.input(0, 0).part(0).start, nk_cm.part(0).start),
        ];
        links.extend(
            joins
                .into_iter()
                .filter(|(from, to)| from != to)
                .flat_map(|(from, to)| equal(slot, from, to, DIGEST)),
        );
        // A root that differs from the anchor is a note of no value's, whose nullifier starts from the other
        // name: the part's doing, from the value and the two starts' difference.
        links.extend(
            (0..DIGEST)
                .map(|word| Link::fixed((slot, places.dummy(note, Port::Output(0), word)), 0)),
        );
        links.extend((0..25).map(|lane| {
            Link::fixed(
                (slot, places.dummy(note, Port::Input(3), lane)),
                starts.nf[lane] ^ starts.dummy[lane],
            )
        }));
        links.push(Link::equal(
            (slot, cm.part(0).start),
            (slot, places.dummy(note, Port::Input(0), 0)),
        ));
        // One wallet spends the whole payment: every input's keys and `nk` are the first's (above), and so
        // is its ML-DSA key.
        if note > 0 {
            links.extend(equal(
                slot,
                first_key.start,
                owner.part(0).start,
                first_key.len(),
            ));
        }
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
            (places.digest(0, 1).start, rho.part(0).start),
            (rho.digest(HASHES[4]).start, cm.part(1).start),
            (inner.digest(HASHES[2]).start, cm.part(2).start),
        ];
        links.extend(
            joins
                .into_iter()
                .flat_map(|(from, to)| equal(slot, from, to, DIGEST)),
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
        root: places.dummy(0, Port::Input(2), 0)..places.dummy(0, Port::Input(2), DIGEST),
        nullifiers: (0..N).map(|note| places.digest(note, 1)).collect(),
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

/// The words of input `note`'s commitment, the leaf.
#[cfg(test)]
pub(super) fn leaf<const N: usize>(payment: &Circuit, note: usize) -> core::ops::Range<usize> {
    Places::<N>::of(payment).input(note, 3).digest(HASHES[3])
}

/// The words of the root input `note`'s path ends in.
#[cfg(test)]
pub(super) fn root<const N: usize>(payment: &Circuit, note: usize) -> core::ops::Range<usize> {
    Places::<N>::of(payment).digest(note, 0)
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
    let (nodes, piece) = (places.nodes(), places.pieces[0].kind());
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
    let (mut levels, mut sums, mut dummies) = (Vec::new(), Vec::new(), Vec::new());
    let mut rounds: Vec<Vec<KeccakRounds>> = vec![Vec::new(); places.pieces.len()];
    let mut packed: [Vec<Vec<u64>>; 5] = Default::default();
    for of in payments {
        // Each item's pieces, then every item at its place.
        let mut made: Vec<Vec<KeccakRounds>> = vec![Vec::new(); places.items.len()];
        let mut hashed = |hash: usize, message: Vec<Vec<u8>>, rounds: &mut Vec<KeccakRounds>| {
            let (of, input, out) =
                sponge::rows(piece, HASHES[hash], &message, &starts.hashes[hash]);
            *rounds = of;
            packed[hash].push(input);
            bytes(out)
        };
        // The packings of `inner` and `cm` hold the inputs' copies, then the outputs'.
        let (mut first_nf, of_anchor) = (Vec::new(), of.anchor);
        for (at, note) in of.inputs.iter().enumerate() {
            assert_eq!(note.siblings.len(), DEPTH, "a sibling per level");
            let item = ITEMS * at;
            let nk_cm = hashed(0, vec![note.nk.to_vec()], &mut made[item + 2]);
            let index = note.index.to_le_bytes().to_vec();
            let owner = hashed(
                1,
                vec![note.ml_dsa.clone(), note.slh_dsa.clone(), nk_cm, index],
                &mut made[item + 3],
            );
            let inner = hashed(
                2,
                vec![owner, note.r.to_vec(), vec![0; 105]],
                &mut made[item + 4],
            );
            let cm = hashed(
                3,
                vec![note.value.to_le_bytes().to_vec(), note.rho.to_vec(), inner],
                &mut made[item + 5],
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
            let name = if note.value == 0 {
                &starts.dummy
            } else {
                &starts.nf
            };
            for (which, (path, start)) in
                [(&path, &starts.node), (&nf, name)].into_iter().enumerate()
            {
                let (of, on, digest) = merkle::rows(piece, path, start);
                made[item + which] = of;
                levels.extend(on);
                if which == 0 {
                    dummies.push(Dummy {
                        value: note.value,
                        root: digest,
                        anchor: of_anchor,
                        other: core::array::from_fn(|lane| starts.nf[lane] ^ starts.dummy[lane]),
                    });
                } else if at == 0 {
                    first_nf = bytes(digest);
                }
            }
        }
        for (at, note) in of.outputs.iter().enumerate() {
            let item = ITEMS * N + 3 * at;
            let rho = hashed(
                4,
                vec![first_nf.clone(), (at as u32).to_le_bytes().to_vec()],
                &mut made[item],
            );
            let inner = hashed(
                2,
                vec![note.owner.to_vec(), note.r.to_vec(), vec![0; 105]],
                &mut made[item + 1],
            );
            hashed(
                3,
                vec![note.value.to_le_bytes().to_vec(), rho, inner],
                &mut made[item + 2],
            );
        }
        for (bin, rounds) in rounds.iter_mut().enumerate() {
            let from = rounds.len();
            rounds.resize(from + (1 << places.pieces[bin].log_copies()), made[0][0]);
            for (item, of) in made
                .iter()
                .enumerate()
                .filter(|&(item, _)| places.items[item].0 == bin)
            {
                rounds[from + PIECES * places.items[item].1..][..of.len()].copy_from_slice(of);
            }
        }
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
    let mut kinds: Vec<Witness> = (places.pieces.iter().zip(&rounds))
        .map(|(part, rounds)| KeccakRounds::witness(part.kind(), log(part), rounds, &rounds[0]))
        .collect();
    kinds.push(MerkleNode::witness(
        nodes.kind(),
        log(nodes),
        &levels,
        &levels[0],
    ));
    kinds.extend((0..5).map(|hash| rows(places.rest[1 + hash], &packed[hash])));
    kinds.push(Balance::witness(
        places.rest[6].kind(),
        log_payments,
        &sums,
        &sums[0],
    ));
    kinds.push(Blind::witness(
        places.rest[7].kind(),
        log(places.rest[7]),
        blinds,
        &blinds[0],
    ));
    kinds.push(Dummy::witness(
        places.rest[8].kind(),
        log(places.rest[8]),
        &dummies,
        &dummies[0],
    ));
    // In the order of the circuit's parts.
    let mut kinds: Vec<Option<Witness>> = kinds.into_iter().map(Some).collect();
    let at = self::kinds::<N>().1;
    let ordered: Vec<Witness> = (0..at.len())
        .map(|place| {
            let kind = at.iter().position(|&of| of == place).expect("a part");
            kinds[kind].take().expect("each part once")
        })
        .collect();
    Witness::composite(payment, &ordered)
}

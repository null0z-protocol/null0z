//! One input of a spend as constraints (spec: "Transaction and spend circuit", steps 1 to 4): its owner tag, its
//! nullifier, its commitment and the commitment's place in the tree.
//!
//! The trace is a run of Keccak-f[1600] permutations, 24 rows each on Plonky3's Keccak constraints: 21 for the owner
//! tag, two for `inner` and two for the commitment (`hash::hash` of 2,738, of 245 and of 147 bytes), one for the
//! nullifier (`hash::pair`), then one for each of the 40 tree nodes. Beside them a row holds the block being absorbed
//! as bits, since a sponge XORs it into its state; which hash the permutation belongs to; and, in the tree, the side
//! the path comes in by and the nodes left. The rows after the root hash on, tied to nothing.
//!
//! A note of value 0 need not be in the tree: its path is hashed and leads nowhere in particular.
//!
//! Still open here: the spend keys in the owner tag are the witness's to choose, and a note with a lock cannot be
//! spent: `inner` is hashed with no lock.

use std::borrow::Borrow;

use hash::{Digest, Tag, hash_start, pair_start};
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing};
use p3_goldilocks::Goldilocks;
use p3_keccak::KeccakF;
use p3_keccak_air::{KeccakAir, KeccakCols, NUM_KECCAK_COLS, NUM_ROUNDS, generate_trace_rows};
use p3_matrix::dense::RowMajorMatrix;
use p3_symmetric::Permutation;
use tree::DEPTH;

/// Rows of the trace: the power of two that holds an input's 66 permutations.
pub const ROWS: usize = 2048;
/// Numbers a digest is to the constraints: 16 bits each.
pub const LIMBS: usize = 32;
/// Bytes a permutation absorbs: SHAKE256's rate.
const RATE: usize = 136;
/// Bytes of a lock in `inner`: all zero when the note has none.
const LOCK: usize = 105;
/// Bytes of an ML-DSA-87 public key.
pub const KEY: usize = 2592;
/// Permutations of the owner tag that absorb nothing but the ML-DSA key.
const MIDS: usize = 18;
/// Permutations before the tree's: the owner tag's, two for `inner`, the nullifier's, two for the commitment.
const BEFORE: usize = MIDS + 3 + 5;

/// The columns after Keccak's.
#[rustfmt::skip]
mod at {
    use super::{LIMBS, NUM_KECCAK_COLS, RATE};
    /// The block being absorbed, as bits. In a hash of many permutations, from its second on: what goes into the
    /// permutation. On the last row of any but its last: what comes out.
    pub const BLOCK:      usize = NUM_KECCAK_COLS;
    /// Whether the path comes in as the right child: a bit of the note's position.
    pub const RIGHT:      usize = BLOCK + 8 * RATE;
    /// The child the path comes in by.
    pub const NODE:       usize = RIGHT + 1;
    /// Tree nodes still to hash, this one counted.
    pub const TO_GO:      usize = NODE + LIMBS;
    /// What shows `TO_GO - 1` is not zero.
    pub const INVERSE:    usize = TO_GO + 1;
    /// Whether this node is the root.
    pub const TOP:        usize = INVERSE + 1;
    /// `inner`, the same on every row: hashed early, absorbed by the commitment later.
    pub const INNER_IS:   usize = TOP + 1;
    /// The nullifier key as bytes, the same on every row: bound by the owner tag, used by the nullifier.
    pub const NK:         usize = INNER_IS + LIMBS;
    /// Permutations of the owner tag still to take nothing but the ML-DSA key, this one counted.
    pub const KEY_TO_GO:  usize = NK + 64;
    /// Whether this is the last row of the commitment's first permutation, where its two blocks join.
    pub const JOIN:       usize = KEY_TO_GO + 1;
    /// Whether it is the last row before the owner tag's last but one, where the nullifier key begins.
    pub const JOIN_LATE:  usize = JOIN + 1;
    /// Whether it is the last row before the owner tag's last, where the nullifier key ends.
    pub const JOIN_END:   usize = JOIN_LATE + 1;
    /// Whether the commitment the next row starts has a value that is not zero.
    pub const HAS_VALUE:  usize = JOIN_END + 1;
    /// What shows it: the inverse of how many bits of the value are set.
    pub const SET:        usize = HAS_VALUE + 1;
    /// Whether the note has a value, the same on every row.
    pub const VALUED:     usize = SET + 1;
    /// Whether this node is the root of a note with a value: the one that must be the anchor.
    pub const ANCHORED:   usize = VALUED + 1;
    /// Whether the permutation is the first of the owner tag.
    pub const OWNER:      usize = ANCHORED + 1;
    /// Whether it is one of the owner tag's that take nothing but the ML-DSA key.
    pub const OWNER_MID:  usize = OWNER + 1;
    /// Whether it is the owner tag's last but one.
    pub const OWNER_LATE: usize = OWNER_MID + 1;
    /// Whether it is the owner tag's last.
    pub const OWNER_END:  usize = OWNER_LATE + 1;
    /// Whether it is the first of `inner`.
    pub const INNER:      usize = OWNER_END + 1;
    /// Whether it is the second of `inner`.
    pub const INNER_END:  usize = INNER + 1;
    /// Whether it is the nullifier's, of a note with value.
    pub const NF:         usize = INNER_END + 1;
    /// Whether it is the nullifier's, of a note of value 0.
    pub const DUMMY:      usize = NF + 1;
    /// Whether it is the commitment's first.
    pub const CM:         usize = DUMMY + 1;
    /// Whether it is the commitment's second.
    pub const CM_END:     usize = CM + 1;
    /// Whether it is a tree node's.
    pub const IN_TREE:    usize = CM_END + 1;
    /// Columns in all.
    pub const WIDTH:      usize = IN_TREE + 1;
}

/// A block as its hash lays it out: the bytes the hash fixes, and `None` where the witness's go.
type Layout = [Option<u8>; RATE];

/// The layout with `fixed` bytes at their places, cSHAKE's padding from `end` on if the message ends in this block,
/// and the witness's bytes everywhere else before `end`.
fn layout(fixed: &[(usize, &[u8])], end: Option<usize>) -> Layout {
    let mut block = [None; RATE];
    for &(at, bytes) in fixed {
        for (place, &byte) in block[at..].iter_mut().zip(bytes) {
            *place = Some(byte);
        }
    }
    if let Some(end) = end {
        block[end..].fill(Some(0));
        block[end] = Some(4);
        block[RATE - 1] = Some(block[RATE - 1].unwrap_or(0) | 0x80);
    }
    block
}

/// `hash::pair`: two digests, then the padding.
fn pair_block() -> Layout {
    layout(&[], Some(128))
}

/// `owner tag = hash(owner, ML-DSA key, SLH-DSA key, nk, index)` up to the rate: the key behind its length in bits.
fn owner_block() -> Layout {
    layout(&[(0, &[2, 0x51, 0])], None)
}

/// Its last block but one: the end of the ML-DSA key, the SLH-DSA key, `nk` cut at 55 bytes.
fn owner_late_block() -> Layout {
    layout(&[(11, &[2, 2, 0]), (78, &[2, 2, 0])], None)
}

/// Its last: 9 bytes of `nk`, the address index, the output length in bits, the padding.
fn owner_end_block() -> Layout {
    layout(&[(9, &[1, 32]), (15, &[2, 0, 2])], Some(18))
}

/// `inner = hash(inner, owner tag, r, lock)` up to the rate: each part behind its length in bits, the lock's cut short.
fn inner_block() -> Layout {
    layout(&[(0, &[2, 2, 0]), (67, &[2, 2, 0]), (134, &[2, 3])], None)
}

/// The rest of it: no lock, the output length in bits, the padding.
fn inner_end_block() -> Layout {
    layout(&[(0, &[72]), (1, &[0; LOCK]), (1 + LOCK, &[2, 0, 2])], Some(4 + LOCK))
}

/// `cm = hash(cm, value, rho, inner)` up to the rate: each part behind its length in bits, `inner` cut at 56 bytes.
fn cm_block() -> Layout {
    layout(&[(0, &[1, 64]), (10, &[2, 2, 0]), (77, &[2, 2, 0])], None)
}

/// The rest of it: 8 bytes of `inner`, the output length in bits, the padding.
fn cm_end_block() -> Layout {
    layout(&[(8, &[2, 0, 2])], Some(11))
}

/// The constraints. Public values: `nf` then the root, as limbs.
pub struct Input;

impl<F> BaseAir<F> for Input {
    fn width(&self) -> usize {
        at::WIDTH
    }

    fn num_public_values(&self) -> usize {
        2 * LIMBS
    }
}

impl<AB: AirBuilder> Air<AB> for Input {
    fn eval(&self, builder: &mut AB) {
        KeccakAir {}.eval(&mut Keccak(builder));
        hashes(builder);
        links(builder);
        order(builder);
    }
}

/// What a row and the next hold, as the constraints name them.
struct Rows<AB: AirBuilder> {
    main: AB::MainWindow,
    /// Whether the row is the last of its permutation.
    last: AB::Expr,
}

impl<AB: AirBuilder> Rows<AB> {
    fn of(builder: &AB) -> Self {
        let main = builder.main();
        let keccak: &KeccakCols<AB::Var> = main.current_slice()[..NUM_KECCAK_COLS].borrow();
        let last = keccak.step_flags[NUM_ROUNDS - 1].into();
        Rows { main, last }
    }

    fn row(&self) -> &[AB::Var] {
        self.main.current_slice()
    }

    fn next(&self) -> &[AB::Var] {
        self.main.next_slice()
    }

    fn not_last(&self) -> AB::Expr {
        AB::Expr::ONE - self.last.clone()
    }

    /// Whether the row is the last of a permutation of `kind`.
    fn ends(&self, kind: usize) -> AB::Expr {
        self.last.clone() * self.row()[kind]
    }

    /// A limb of what the permutation gives, final on its last row.
    fn out(&self, limb: usize) -> AB::Var {
        let keccak: &KeccakCols<AB::Var> = self.row()[..NUM_KECCAK_COLS].borrow();
        keccak.a_prime_prime_prime(limb / 20, limb / 4 % 5, limb % 4)
    }

    /// The number `count` of the row's bits make, from bit `from` of the block.
    fn number(&self, from: usize, count: usize) -> AB::Expr {
        let bits = &self.row()[at::BLOCK + from..][..count];
        bits.iter().rev().fold(AB::Expr::ZERO, |sum, &bit| sum.double() + bit)
    }

    /// The same of the next row's bits.
    fn number_next(&self, from: usize, count: usize) -> AB::Expr {
        let bits = &self.next()[at::BLOCK + from..][..count];
        bits.iter().rev().fold(AB::Expr::ZERO, |sum, &bit| sum.double() + bit)
    }

    /// The number the bits make that a block XORs in between this row, a permutation's last, and the next.
    fn absorbed(&self, from: usize, count: usize) -> AB::Expr {
        let (bits, next) = (&self.row()[at::BLOCK..], &self.next()[at::BLOCK..]);
        (from..from + count).rev().fold(AB::Expr::ZERO, |sum, at| sum.double() + bits[at].into().xor(&next[at].into()))
    }
}

/// Each permutation takes what its hash has it take.
fn hashes<AB: AirBuilder>(builder: &mut AB) {
    let rows = Rows::<AB>::of(builder);
    let (row, next) = (rows.row(), rows.next());
    let keccak: &KeccakCols<AB::Var> = row[..NUM_KECCAK_COLS].borrow();
    let after: &KeccakCols<AB::Var> = next[..NUM_KECCAK_COLS].borrow();
    let bits = &row[at::BLOCK..at::RIGHT];

    for &bit in &row[at::BLOCK..=at::RIGHT] {
        builder.assert_bool(bit);
    }
    // A hash's first permutation takes the state its tag gives with the block XORed in: a bit kept or flipped.
    // Where another follows, its last row is left out: there the bits are its output, for the next block to be
    // XORed into.
    let starts = [
        (row[at::OWNER] * rows.not_last(), hash_start(Tag::Owner), owner_block()),
        (row[at::INNER] * rows.not_last(), hash_start(Tag::Inner), inner_block()),
        (row[at::NF].into(), pair_start(Tag::Nf), pair_block()),
        (row[at::DUMMY].into(), pair_start(Tag::Dummy), pair_block()),
        (row[at::CM] * rows.not_last(), hash_start(Tag::Cm), cm_block()),
        (row[at::IN_TREE].into(), pair_start(Tag::Node), pair_block()),
    ];
    for (kind, state, block) in starts {
        for limb in 0..100 {
            let (lane, shift) = (limb / 4, 16 * (limb % 4));
            let input = (0..16).rev().fold(AB::Expr::ZERO, |sum, i| {
                let (at, flip) = (64 * lane + shift + i, state[lane] >> (shift + i) & 1 == 1);
                let bit = match block.get(at / 8) {
                    Some(None) if flip => AB::Expr::ONE - bits[at],
                    Some(None) => bits[at].into(),
                    Some(&Some(byte)) => AB::Expr::from_bool(flip ^ (byte >> (at % 8) & 1 == 1)),
                    None => AB::Expr::from_bool(flip),
                };
                sum.double() + bit
            });
            builder.when(kind.clone()).assert_eq(keccak.preimage[lane / 5][lane % 5][limb % 4], input);
        }
    }
    // A later permutation takes the one before's output with the next of the message XORed in, and its bits are
    // that state.
    let carries = [at::OWNER, at::OWNER_MID, at::OWNER_LATE, at::INNER, at::CM].map(|kind| rows.ends(kind));
    let carries = carries.into_iter().fold(AB::Expr::ZERO, |sum, kind| sum + kind);
    let takes = [at::OWNER_MID, at::OWNER_LATE, at::OWNER_END, at::INNER_END, at::CM_END];
    let takes = takes.into_iter().fold(AB::Expr::ZERO, |sum, kind| sum + row[kind]) * rows.not_last();
    for limb in 0..100 {
        let lane = limb / 4;
        if 8 * lane < RATE {
            let state = rows.number(16 * limb, 16);
            builder.when(carries.clone()).assert_eq(rows.out(limb), state.clone());
            builder.when(takes.clone()).assert_eq(keccak.preimage[lane / 5][lane % 5][limb % 4], state);
        } else {
            builder.when(carries.clone()).assert_eq(rows.out(limb), after.preimage[lane / 5][lane % 5][limb % 4]);
        }
    }
    // Where the hash fixes the message, those bits are the output's, kept or flipped; where the witness chooses it,
    // they are free.
    let joins = [
        (row[at::JOIN_LATE].into(), owner_late_block()),
        (row[at::JOIN_END].into(), owner_end_block()),
        (rows.ends(at::INNER), inner_end_block()),
        (row[at::JOIN].into(), cm_end_block()),
    ];
    for (join, block) in joins {
        for (at, byte) in block.iter().enumerate().flat_map(|(i, byte)| (0..8).map(move |bit| (8 * i + bit, byte))) {
            if let Some(byte) = byte {
                let kept: AB::Expr = bits[at].into();
                let mixed = if byte >> (at % 8) & 1 == 1 { AB::Expr::ONE - kept } else { kept };
                builder.when(join.clone()).assert_eq(next[at::BLOCK + at], mixed);
            }
        }
    }
}

/// What one hash gives is what another takes.
fn links<AB: AirBuilder>(builder: &mut AB) {
    let rows = Rows::<AB>::of(builder);
    let (row, next) = (rows.row(), rows.next());
    let public = builder.public_values().to_vec();

    builder.assert_eq(row[at::JOIN], rows.ends(at::CM));
    builder.assert_eq(row[at::JOIN_LATE], rows.last.clone() * next[at::OWNER_LATE]);
    builder.assert_eq(row[at::JOIN_END], rows.ends(at::OWNER_LATE));
    // The nullifier key the owner tag absorbs, 55 bytes in one block and 9 in the next, is the nullifier's.
    let in_nf = row[at::NF] + row[at::DUMMY];
    for byte in 0..64 {
        let nk = row[at::NK + byte];
        let (join, from) = if byte < 55 { (at::JOIN_LATE, 81 + byte) } else { (at::JOIN_END, byte - 55) };
        builder.when_transition().assert_eq(next[at::NK + byte], nk);
        builder.when(row[join]).assert_eq(rows.absorbed(8 * from, 8), nk);
        builder.when(in_nf.clone()).assert_eq(rows.number(8 * byte, 8), nk);
    }
    // The commitment absorbs the `inner` that was hashed: 56 bytes in its first block, 8 in its second.
    for limb in 0..LIMBS {
        let inner = row[at::INNER_IS + limb];
        builder.when_transition().assert_eq(next[at::INNER_IS + limb], inner);
        builder.when(rows.ends(at::INNER_END)).assert_eq(rows.out(limb), inner);
        if limb < 28 {
            builder.when(row[at::CM] * rows.not_last()).assert_eq(rows.number(8 * 80 + 16 * limb, 16), inner);
        } else {
            builder.when(row[at::JOIN]).assert_eq(rows.absorbed(16 * (limb - 28), 16), inner);
        }
    }
    // The nullifier has the tag that goes with the value the commitment absorbs next, in bytes 2 to 9: a number
    // too wide for the field, so what is counted is its bits.
    let nullified = rows.ends(at::NF) + rows.ends(at::DUMMY);
    let set = next[at::BLOCK + 16..at::BLOCK + 80].iter().fold(AB::Expr::ZERO, |sum, &bit| sum + bit);
    builder.assert_eq(set.clone() * row[at::SET], row[at::HAS_VALUE]);
    builder.when(rows.ends(at::NF)).assert_one(row[at::HAS_VALUE]);
    // Only a note with a value has to be in the tree.
    builder.when_transition().assert_eq(next[at::VALUED], row[at::VALUED]);
    builder.when(in_nf.clone()).assert_eq(row[at::VALUED], row[at::NF]);
    builder.assert_eq(row[at::ANCHORED], row[at::TOP] * row[at::VALUED]);
    builder.when(rows.ends(at::DUMMY)).assert_zero(set);
    // One `rho` for the nullifier and the commitment: the second half of one block, bytes 13 to 76 of the next.
    for byte in 0..64 {
        let (nf, cm) = (rows.number(8 * (64 + byte), 8), rows.number_next(8 * (13 + byte), 8));
        builder.when(nullified.clone()).assert_eq(nf, cm);
    }
    let in_tree = rows.ends(at::CM_END) + rows.ends(at::IN_TREE) - rows.ends(at::TOP);
    for limb in 0..LIMBS {
        let (left, right) = (rows.number(16 * limb, 16), rows.number(512 + 16 * limb, 16));
        let node = row[at::NODE + limb];
        builder.when(row[at::IN_TREE]).assert_eq(node, left.clone() + (right - left) * row[at::RIGHT]);
        // `inner` takes the owner tag first, behind three bytes of length.
        builder.when(rows.ends(at::OWNER_END)).assert_eq(rows.out(limb), rows.number_next(8 * 3 + 16 * limb, 16));
        builder.when(nullified.clone()).assert_eq(rows.out(limb), public[limb]);
        builder.when(in_tree.clone()).assert_eq(rows.out(limb), next[at::NODE + limb]);
        builder.when(rows.ends(at::ANCHORED)).assert_eq(rows.out(limb), public[LIMBS + limb]);
    }
}

/// The order of the hashes, and the counts of the owner tag's and the tree's.
fn order<AB: AirBuilder>(builder: &mut AB) {
    let rows = Rows::<AB>::of(builder);
    let (row, next, last) = (rows.row(), rows.next(), rows.last.clone());

    // The owner tag, `inner`, a nullifier of one kind or the other, the commitment, then tree nodes up to the root,
    // and nothing after.
    let then = [
        (next[at::OWNER].into(), AB::Expr::ZERO),
        (next[at::OWNER_MID] + next[at::OWNER_LATE], row[at::OWNER] + row[at::OWNER_MID]),
        (next[at::OWNER_END].into(), row[at::OWNER_LATE].into()),
        (next[at::INNER].into(), row[at::OWNER_END].into()),
        (next[at::INNER_END].into(), row[at::INNER].into()),
        (next[at::NF] + next[at::DUMMY], row[at::INNER_END].into()),
        (next[at::CM].into(), row[at::NF] + row[at::DUMMY]),
        (next[at::CM_END].into(), row[at::CM].into()),
        (next[at::IN_TREE].into(), row[at::CM_END] + row[at::IN_TREE] - row[at::TOP]),
    ];
    for (kind, follows) in then {
        builder.when(last.clone()).assert_eq(kind, follows);
    }
    for kind in at::OWNER..at::WIDTH {
        builder.when_first_row().assert_eq(row[kind], AB::Expr::from_bool(kind == at::OWNER));
        builder.when_transition().when(rows.not_last()).assert_eq(next[kind], row[kind]);
    }
    for kind in [at::OWNER_MID, at::OWNER_LATE, at::NF, at::DUMMY] {
        builder.assert_bool(row[kind]);
    }
    // The ML-DSA key is as long as it is: one fewer to go after each permutation that takes nothing else, and one
    // to go where the last of them ends.
    let key_to_go: AB::Expr = row[at::KEY_TO_GO].into();
    builder.when_first_row().assert_eq(key_to_go.clone(), AB::Expr::from_usize(MIDS));
    builder.when_transition().assert_eq(next[at::KEY_TO_GO], key_to_go.clone() - rows.ends(at::OWNER_MID));
    builder.when(row[at::JOIN_LATE]).assert_one(key_to_go);
    // One node fewer after each of the tree's permutations; the root is the node with one to go.
    let to_go: AB::Expr = row[at::TO_GO].into();
    builder.when_first_row().assert_eq(to_go.clone(), AB::Expr::from_usize(DEPTH));
    builder.when_transition().assert_eq(next[at::TO_GO], to_go.clone() - rows.ends(at::IN_TREE));
    builder.assert_eq((to_go.clone() - AB::Expr::ONE) * row[at::INVERSE], AB::Expr::ONE - row[at::TOP]);
    builder.assert_zero((to_go - AB::Expr::ONE) * row[at::TOP]);
}

/// One permutation of the trace: what goes in, the bits beside it, and its place among the tree's.
struct Step {
    input: [u64; 25],
    bits: [u8; RATE],
    /// The bits of its last row, where they are not `bits`.
    last: Option<[u8; RATE]>,
    kind: Option<usize>,
    right: bool,
}

/// What the spender of a note knows about it.
pub struct Witness {
    /// The spender's nullifier key.
    pub nk: Digest,
    /// Amount in smallest units.
    pub value: u64,
    /// The note's `rho`.
    pub rho: Digest,
    /// The ML-DSA-87 spend key of the address the note was paid to.
    pub ml_dsa: [u8; KEY],
    /// Its SLH-DSA spend key.
    pub slh_dsa: Digest,
    /// The address's index.
    pub index: u32,
    /// The note's randomness.
    pub r: Digest,
    /// Where the note's commitment sits in the tree.
    pub position: u64,
    /// The siblings from that leaf up to the anchor.
    pub path: [Digest; DEPTH],
}

/// The trace of spending the note of `witness`, its nullifier, and the root its path leads to: the one `tree::holds`
/// accepts.
pub fn trace(witness: &Witness) -> (RowMajorMatrix<Goldilocks>, Digest, Digest) {
    let pair = |kind, tag, a: &Digest, b: &Digest, right| {
        let bits = fill(&pair_block(), &mut a.iter().chain(b));
        Step { input: absorb(pair_start(tag), &bits), bits, last: None, kind: Some(kind), right }
    };
    let chain = |kinds: &[usize], tag, blocks: &[Layout], message: &[u8]| {
        let (mut message, mut state, mut steps) = (message.iter(), hash_start(tag), Vec::new());
        for (i, (&kind, block)) in kinds.iter().zip(blocks).enumerate() {
            let block = fill(block, &mut message);
            let input = absorb(state, &block);
            state = KeccakF {}.permute(input);
            let (bits, last) = (if i == 0 { block } else { rate(&input) }, (i + 1 < kinds.len()).then(|| rate(&state)));
            steps.push(Step { input, bits, last, kind: Some(kind), right: false });
        }
        steps
    };
    let kinds = [&[at::OWNER][..], &[at::OWNER_MID; MIDS], &[at::OWNER_LATE, at::OWNER_END]].concat();
    let blocks = [&[owner_block()][..], &[layout(&[], None); MIDS], &[owner_late_block(), owner_end_block()]].concat();
    let message = [&witness.ml_dsa[..], &witness.slh_dsa, &witness.nk, &witness.index.to_le_bytes()].concat();
    let mut steps = chain(&kinds, Tag::Owner, &blocks, &message);
    let owner = digest(&steps[MIDS + 2].input);
    let message = [&owner[..], &witness.r].concat();
    steps.extend(chain(&[at::INNER, at::INNER_END], Tag::Inner, &[inner_block(), inner_end_block()], &message));
    let inner_is = digest(&steps[MIDS + 4].input);
    let (kind, tag) = if witness.value == 0 { (at::DUMMY, Tag::Dummy) } else { (at::NF, Tag::Nf) };
    steps.push(pair(kind, tag, &witness.nk, &witness.rho, false));
    let message = [&witness.value.to_le_bytes()[..], &witness.rho, &inner_is].concat();
    steps.extend(chain(&[at::CM, at::CM_END], Tag::Cm, &[cm_block(), cm_end_block()], &message));
    let (nullifier, mut node) = (digest(&steps[BEFORE - 3].input), digest(&steps[BEFORE - 1].input));
    for (level, sibling) in witness.path.iter().enumerate() {
        let right = witness.position >> level & 1 == 1;
        let (a, b) = if right { (sibling, &node) } else { (&node, sibling) };
        steps.push(pair(at::IN_TREE, Tag::Node, a, b, right));
        node = digest(&steps[BEFORE + level].input);
    }
    steps.push(Step { input: [0; 25], bits: [0; RATE], last: None, kind: None, right: false });

    let keccak = generate_trace_rows::<Goldilocks>(steps.iter().map(|step| step.input).collect(), 0);
    let mut values = Vec::with_capacity(ROWS * at::WIDTH);
    for (row, i) in keccak.values.chunks(NUM_KECCAK_COLS).zip(0..) {
        let (index, step) = (i / NUM_ROUNDS, &steps[(i / NUM_ROUNDS).min(steps.len() - 1)]);
        let bits = step.last.filter(|_| i % NUM_ROUNDS == NUM_ROUNDS - 1).unwrap_or(step.bits);
        let to_go = Goldilocks::from_usize(DEPTH - index.saturating_sub(BEFORE).min(DEPTH));
        values.extend_from_slice(row);
        values.extend(bits.iter().flat_map(|byte| (0..8).map(move |i| Goldilocks::from_u8(byte >> i & 1))));
        values.push(Goldilocks::from_bool(step.right));
        values
            .extend(limbs(bits[if step.right { 64.. } else { 0.. }].first_chunk().expect("a block holds two digests")));
        values.extend([to_go, (to_go - Goldilocks::ONE).try_inverse().unwrap_or_default()]);
        values.push(Goldilocks::from_bool(index == BEFORE + DEPTH - 1));
        values.extend(limbs(&inner_is));
        values.extend(witness.nk.map(Goldilocks::from_u8));
        values.push(Goldilocks::from_usize(MIDS - index.saturating_sub(1).min(MIDS)));
        let ends = |kind| step.kind == Some(kind) && i % NUM_ROUNDS == NUM_ROUNDS - 1;
        values.extend(
            [ends(at::CM), ends(at::OWNER_MID) && index == MIDS, ends(at::OWNER_LATE)].map(Goldilocks::from_bool),
        );
        let set = Goldilocks::from_u32(witness.value.count_ones()).try_inverse().filter(|_| ends(at::NF));
        values.extend([Goldilocks::from_bool(ends(at::NF)), set.unwrap_or_default()]);
        let (spent, top) = (witness.value != 0, index == BEFORE + DEPTH - 1);
        values.extend([spent, spent && top].map(Goldilocks::from_bool));
        values.extend((at::OWNER..at::WIDTH).map(|kind| Goldilocks::from_bool(step.kind == Some(kind))));
    }
    (RowMajorMatrix::new(values, at::WIDTH), nullifier, node)
}

/// A digest as the numbers the constraints take it as.
pub fn limbs(digest: &Digest) -> impl Iterator<Item = Goldilocks> {
    digest.as_chunks::<2>().0.iter().map(|&limb| Goldilocks::from_u16(u16::from_le_bytes(limb)))
}

/// The block `layout` describes, with the next of the witness's bytes in its free places.
fn fill<'a>(layout: &Layout, witness: &mut impl Iterator<Item = &'a u8>) -> [u8; RATE] {
    layout.map(|byte| byte.unwrap_or_else(|| *witness.next().expect("the witness fills the block")))
}

/// `state` with `block` mixed into its rate by XOR.
fn absorb(mut state: [u64; 25], block: &[u8; RATE]) -> [u64; 25] {
    for (lane, bytes) in state.iter_mut().zip(block.as_chunks::<8>().0) {
        *lane ^= u64::from_le_bytes(*bytes);
    }
    state
}

/// The rate of `state` as bytes.
fn rate(state: &[u64; 25]) -> [u8; RATE] {
    *state.map(u64::to_le_bytes).as_flattened().first_chunk().expect("a state holds its rate")
}

/// What a hash gives when `input` is its last permutation's.
fn digest(input: &[u64; 25]) -> Digest {
    *rate(&KeccakF {}.permute(*input)).first_chunk().expect("the rate holds a digest")
}

/// Shows Plonky3's Keccak constraints their own columns, the first of each row, and nothing else.
struct Keccak<'a, AB>(&'a mut AB);

#[derive(Clone)]
struct Head<W>(W);

impl<T, W: WindowAccess<T>> WindowAccess<T> for Head<W> {
    fn current_slice(&self) -> &[T] {
        &self.0.current_slice()[..NUM_KECCAK_COLS]
    }

    fn next_slice(&self) -> &[T] {
        &self.0.next_slice()[..NUM_KECCAK_COLS]
    }
}

impl<AB: AirBuilder> AirBuilder for Keccak<'_, AB> {
    type F = AB::F;
    type Expr = AB::Expr;
    type Var = AB::Var;
    type PreprocessedWindow = AB::PreprocessedWindow;
    type MainWindow = Head<AB::MainWindow>;
    type PublicVar = AB::PublicVar;
    type PeriodicVar = AB::PeriodicVar;

    fn main(&self) -> Self::MainWindow {
        Head(self.0.main())
    }

    fn preprocessed(&self) -> &Self::PreprocessedWindow {
        self.0.preprocessed()
    }

    fn is_first_row(&self) -> Self::Expr {
        self.0.is_first_row()
    }

    fn is_last_row(&self) -> Self::Expr {
        self.0.is_last_row()
    }

    fn is_transition(&self) -> Self::Expr {
        self.0.is_transition()
    }

    fn assert_zero<I: Into<Self::Expr>>(&mut self, x: I) {
        self.0.assert_zero(x);
    }

    fn public_values(&self) -> &[Self::PublicVar] {
        self.0.public_values()
    }

    fn periodic_values(&self) -> &[Self::PeriodicVar] {
        self.0.periodic_values()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hash::{hash, pair};
    use p3_air::check_all_constraints;

    /// The first row of each hash, and the last row of the tree's last permutation.
    const LATE: usize = (MIDS + 1) * NUM_ROUNDS;
    const INNER: usize = (MIDS + 3) * NUM_ROUNDS;
    const INNER_END: usize = INNER + NUM_ROUNDS;
    const NF: usize = INNER_END + NUM_ROUNDS;
    const CM: usize = NF + NUM_ROUNDS;
    const CM_END: usize = CM + NUM_ROUNDS;
    const NODE: usize = BEFORE * NUM_ROUNDS;
    const TOP: usize = (BEFORE + DEPTH) * NUM_ROUNDS - 1;

    fn note() -> Witness {
        Witness {
            nk: [9; 64],
            value: 5_000_000_000,
            rho: [8; 64],
            ml_dsa: [7; KEY],
            slh_dsa: [4; 64],
            index: 3,
            r: [6; 64],
            position: 0b1011,
            path: std::array::from_fn(|level| [2 + u8::try_from(level).unwrap(); 64]),
        }
    }

    /// The rows of a trace that break a constraint, with `nf` and `root` public.
    fn broken(values: Vec<Goldilocks>, nf: &Digest, root: &Digest) -> Vec<usize> {
        let public: Vec<Goldilocks> = limbs(nf).chain(limbs(root)).collect();
        let report = check_all_constraints(&Input, &RowMajorMatrix::new(values, at::WIDTH), &public, None);
        let mut rows: Vec<usize> = report.failures.iter().map(|failure| failure.row).collect();
        rows.dedup();
        rows
    }

    #[test]
    fn the_trace_meets_the_constraints_with_the_hashes_the_coin_uses() {
        let note = note();
        let (trace, nf, root) = trace(&note);
        assert_eq!(nf, pair(Tag::Nf, &note.nk, &note.rho));
        let owner = hash(Tag::Owner, &[&note.ml_dsa, &note.slh_dsa, &note.nk, &note.index.to_le_bytes()]);
        let inner = hash(Tag::Inner, &[&owner, &note.r, &[0; LOCK]]);
        let cm = hash(Tag::Cm, &[&note.value.to_le_bytes(), &note.rho, &inner]);
        assert!(tree::holds(&root, &cm, note.position, &note.path));
        assert_eq!(broken(trace.values.clone(), &nf, &root), []);
        assert_eq!(broken(trace.values.clone(), &nf, &[0; 64]), [TOP], "the root is public");
        assert_eq!(broken(trace.values, &[0; 64], &root), [CM - 1], "the nullifier is public");
    }

    #[test]
    fn a_note_of_value_0_has_its_nullifier_under_its_own_tag() {
        let note = Witness { value: 0, ..note() };
        let (dummy, nf, root) = trace(&note);
        assert_eq!(nf, pair(Tag::Dummy, &note.nk, &note.rho));
        assert_eq!(broken(dummy.values.clone(), &nf, &root), []);
        assert_eq!(broken(dummy.values.clone(), &nf, &[0; 64]), [], "and need not be in the tree");
        // Each kind of nullifier beside the other's commitment fails where the two meet, and where it begins: whether
        // the note has a value is one thing throughout.
        let (worth, plain, _) = trace(&self::note());
        let (from, to) = (NF * at::WIDTH, CM * at::WIDTH);
        let mut values = dummy.values.clone();
        values[from..to].copy_from_slice(&worth.values[from..to]);
        assert_eq!(broken(values, &plain, &root), [NF - 1, CM - 1], "value 0 under the tag of a note with value");
        let mut values = worth.values;
        values[from..to].copy_from_slice(&dummy.values[from..to]);
        let rows = broken(values, &nf, &trace(&self::note()).2);
        assert_eq!(rows, [NF - 1, CM - 1], "a value under the tag of a note of value 0");
    }

    #[test]
    fn each_hash_takes_up_the_one_before() {
        // Two traces joined between permutations: all that is wrong is the join.
        let (a, nf, _) = trace(&note());
        let joined = |b: &Witness, at: usize| {
            let (b, _, root) = trace(b);
            let join = at * at::WIDTH;
            broken([&a.values[..join], &b.values[join..]].concat(), &nf, &root)
        };
        let path = std::array::from_fn(|level| [3 + u8::try_from(level).unwrap(); 64]);
        assert_eq!(joined(&Witness { path, ..note() }, NODE + 48), [NODE + 47], "a node and its parent");
        assert_eq!(joined(&Witness { rho: [1; 64], ..note() }, CM), [CM - 1], "one rho in both");
        assert_eq!(joined(&Witness { value: 1, ..note() }, NODE), [NODE - 1], "cm and its leaf");
        // Another `inner` from the commitment on shows where the hashed one is kept and where it is absorbed.
        let rows = joined(&Witness { r: [1; 64], ..note() }, CM);
        assert_eq!(rows, [CM - 1], "inner is one value throughout");
    }

    #[test]
    fn the_commitment_absorbs_the_inner_that_was_hashed() {
        let (honest, nf, _) = trace(&note());
        let (other, _, root) = trace(&Witness { r: [1; 64], ..note() });
        // The other note's commitment and tree, with the honest `inner` kept beside them.
        let mut values = [&honest.values[..CM * at::WIDTH], &other.values[CM * at::WIDTH..]].concat();
        for row in CM..ROWS {
            let kept = row * at::WIDTH + at::INNER_IS;
            values[kept..kept + LIMBS].copy_from_slice(&honest.values[at::INNER_IS..][..LIMBS]);
        }
        let rows = broken(values, &nf, &root);
        assert_eq!(rows, (CM..CM_END).collect::<Vec<_>>(), "in both blocks: {rows:?}");
    }

    #[test]
    fn the_nullifier_has_the_key_the_owner_tag_binds() {
        let (honest, _, root) = trace(&note());
        let (other, nf, _) = trace(&Witness { nk: [1; 64], ..note() });
        let (from, to) = (NF * at::WIDTH, CM * at::WIDTH);
        let mut values = honest.values.clone();
        values[from..to].copy_from_slice(&other.values[from..to]);
        for row in NF..CM {
            // What is the same on every row stays the honest note's: `inner` and the key.
            let kept = row * at::WIDTH + at::INNER_IS;
            values[kept..kept + LIMBS + 64].copy_from_slice(&honest.values[at::INNER_IS..][..LIMBS + 64]);
        }
        assert_eq!(broken(values, &nf, &root), (NF..CM).collect::<Vec<_>>());
    }

    #[test]
    fn the_witness_cannot_be_bent() {
        let (trace, nf, root) = trace(&Witness { position: 1, ..note() });
        let bent = |row: usize, column: usize, to: u8| {
            let mut values = trace.values.clone();
            values[row * at::WIDTH + column] = Goldilocks::from_u8(to);
            broken(values, &nf, &root)
        };
        let flipped = |row: usize, bit: usize| {
            let column = at::BLOCK + bit;
            bent(row, column, 1 - u8::from(trace.values[row * at::WIDTH + column] == Goldilocks::ONE))
        };
        assert_eq!(bent(NODE, at::BLOCK + 700, 2), [NODE], "a block is bits");
        assert_eq!(flipped(NODE, 0), [NODE], "and is what is hashed");
        assert_eq!(flipped(NF + 5, 3), [NF + 5], "in the nullifier");
        assert_eq!(flipped(5, 8 * 3), [5], "in the owner tag");
        assert_eq!(flipped(LATE, 8 * 11), [LATE - 1, LATE], "whose fixed bytes are the hash's");
        assert_eq!(flipped(INNER + 5, 8 * 3), [INNER + 5], "in inner");
        assert_eq!(flipped(INNER, 8 * 3), [INNER - 1, INNER], "which begins with the owner tag");
        assert_eq!(bent(LATE - 1, at::JOIN_LATE, 0), [LATE - 1], "the key ends where it must");
        assert_eq!(flipped(INNER_END + 5, 8), [INNER_END + 5], "and in its second block");
        assert_eq!(flipped(INNER_END, 0), [INNER_END - 1, INNER_END], "whose fixed bytes are the hash's");
        assert_eq!(flipped(CM + 5, 8 * 2), [CM + 5], "in the commitment");
        assert_eq!(flipped(CM_END + 5, 8 * 20), [CM_END + 5], "and in its second block");
        assert_eq!(flipped(CM_END, 8 * 9), [CM_END - 1, CM_END], "whose fixed bytes are the hash's");
        assert_eq!(flipped(CM_END - 1, 8 * 20), [CM_END - 1], "on the output of the first");
        assert_eq!(bent(CM_END - 1, at::JOIN, 0), [CM_END - 1], "which is where the two join");
        assert_eq!(bent(NODE, at::RIGHT, 0), [NODE], "the side picks the child");
        assert_eq!(bent(NODE, at::RIGHT, 2), [NODE], "and is a bit");
        assert_eq!(bent(0, at::TO_GO, 39), [0], "all forty nodes are hashed");
        assert_eq!(bent(NODE + 100, at::TOP, 1), [NODE + 100], "the root is the last of them");
        assert_eq!(bent(TOP, at::TOP, 0), [TOP], "and cannot be skipped");
        assert_eq!(bent(TOP, at::ANCHORED, 0), [TOP], "nor kept from the anchor");
        assert_eq!(bent(NF + 3, at::VALUED, 0), [NF + 2, NF + 3], "by a note with a value");
        assert_eq!(flipped(INNER_END, 8 * 50), [INNER_END - 1, INNER_END], "and no lock");
        assert_eq!(bent(0, at::OWNER, 0), [0], "the owner tag comes first");
        assert_eq!(bent(0, at::KEY_TO_GO, 17), [0], "with the whole ML-DSA key");
        assert_eq!(bent(INNER + 3, at::INNER, 0), [INNER + 2, INNER + 3], "then inner");
        assert_eq!(bent(NF + 3, at::NF, 0), [NF + 2, NF + 3], "then the nullifier");
        assert_eq!(bent(NF + 3, at::DUMMY, 1), [NF + 2, NF + 3], "of one kind");
        assert_eq!(bent(CM - 1, at::HAS_VALUE, 0), [CM - 1], "the one its value calls for");
        assert_eq!(bent(CM + 3, at::CM, 0), [CM + 2, CM + 3], "then the commitment");
        assert_eq!(bent(NODE + 3, at::IN_TREE, 0), [NODE + 2, NODE + 3], "then the tree");
        assert_eq!(bent(TOP + 1, at::IN_TREE, 1), [TOP, TOP + 1], "and nothing after the root");
    }
}

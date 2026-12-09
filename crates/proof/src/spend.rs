//! A spend as constraints (spec: "Transaction and spend circuit"): for each input its owner tag, nullifier, commitment
//! and place in the tree (steps 1, 2, 3 and 5) and what its lock asks (step 6, spec: "Swaps"); for each output its
//! commitment and `rho`; and the balance.
//!
//! The trace is a run of Keccak-f[1600] permutations, 24 rows each on Plonky3's Keccak constraints. First `nk_cm`,
//! then the owner tag up to where the addresses of one wallet part: 21 permutations all inputs share. Then for each input the tag's
//! last, two for `inner`, the nullifier, two for the commitment and one for each of the 40 tree nodes. Then two for
//! each output's commitment. Beside them a row holds the block being absorbed as bits, since a sponge XORs it into
//! its state; a few values that hashes far apart share; and the values so far, inputs less outputs, as four sums.
//!
//! A lock's hash is not hashed here. The secret a transaction reveals is public, so the verifier hashes it both ways
//! and the constraints compare the lock with the one it names. Every input is checked alike, locked or not.
//!
//! Which permutation is which is not the witness's to say. The numbers of inputs and outputs fix it, in columns the
//! verifier works out itself and no proof carries: Plonky3's periodic columns, with the whole trace as their period.
//!
//! A note of value 0 need not be in the tree: its path is hashed and leads nowhere in particular.
//!
//! Still open here: the spend keys in the owner tag are the witness's to choose (step 4, the signature).

use std::borrow::{Borrow, Cow};

use hash::{Digest, Tag, hash, hash_start, pair_start};
use note::{LOCK, Lock, LockHash, lock_bytes, locked_by};
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing};
use p3_goldilocks::Goldilocks;
use p3_keccak::KeccakF;
use p3_keccak_air::{KeccakAir, KeccakCols, NUM_KECCAK_COLS, NUM_ROUNDS, generate_trace_rows};
use p3_matrix::dense::RowMajorMatrix;
use p3_symmetric::Permutation;
use tree::DEPTH;

/// Numbers a digest is to the constraints: 16 bits each.
const LIMBS: usize = 32;
/// Numbers a value is to them.
const VALUE: usize = 4;
/// Bytes a permutation absorbs: SHAKE256's rate.
const RATE: usize = 136;
/// Numbers a lock's hash is to them, and the numbers before its refund owner tag: the hash and the height.
const HASH: usize = 16;
const REFUND: usize = HASH + VALUE;
/// Bytes of an ML-DSA-87 public key.
pub const KEY: usize = 2592;
/// Permutations of the owner tag that absorb nothing but the ML-DSA key.
const MIDS: usize = 18;
/// Permutations before an owner tag's last: `nk_cm`'s and the ones every address of a wallet shares.
const SHARED: usize = MIDS + 3;
/// Permutations of an input: the owner tag's last, `inner`, the nullifier, the commitment and the tree's.
const INPUT: usize = 6 + DEPTH;
/// The most inputs, and the most outputs, a proof is made for.
pub const MOST: usize = 16;
/// Rows at the trace's end that no constraint holds on: the proof fills them with what hides the rest, 32 random
/// rows and then 256 that hold its masks (`docs/zero-knowledge.md`).
pub(crate) const SPARE: usize = 288;

/// The columns after Keccak's.
#[rustfmt::skip]
mod at {
    use super::{LIMBS, NUM_KECCAK_COLS, RATE, REFUND, VALUE};
    /// The block being absorbed, as bits. In a hash of many permutations, from its second on: what goes into the
    /// permutation. On a permutation's last row: what comes out. On the last row of all: the balance's carries.
    pub const BLOCK:    usize = NUM_KECCAK_COLS;
    /// Whether the path comes in as the right child: a bit of the note's position.
    pub const RIGHT:    usize = BLOCK + 8 * RATE;
    /// The input's `inner`, the same on all its rows: hashed early, absorbed by the commitment later.
    pub const INNER_IS: usize = RIGHT + 1;
    /// The nullifier key, the same on every row: hashed into `nk_cm`, used by the nullifiers.
    pub const NK:       usize = INNER_IS + LIMBS;
    /// `nk_cm`, the same on every row: hashed early, absorbed by the owner tag later. Then its byte 54, the last
    /// the owner tag's last block but one holds: the limb it is half of is absorbed in two blocks.
    pub const NK_CM:    usize = NK + LIMBS;
    /// What the owner tag's last permutation takes, but for the address index: the same on every row, since every
    /// input's tag has it. As limbs, less the one the index fills; of the two it shares, the byte that is not its.
    pub const STATE:    usize = NK_CM + LIMBS + 1;
    /// What shows the input's value is not zero: the inverse of how many of its bits are set.
    pub const SET:      usize = STATE + 99;
    /// Whether the input has a value, the same on all its rows.
    pub const VALUED:   usize = SET + 1;
    /// The input's randomness `r`, the same on all its rows: hashed into `inner`, the key of a locked nullifier.
    pub const R:        usize = VALUED + 1;
    /// The input's lock, the same on all its rows: its hash, height and refund owner tag as limbs, then which hash.
    pub const LOCK:     usize = R + LIMBS;
    /// Whether the refund owner spends the input. With the next two the same on all its rows, and at most one of the
    /// three is set: none for a note with no lock.
    pub const REFUNDS:  usize = LOCK + REFUND + LIMBS + 1;
    /// Whether its owner spends it with the secret a SHA-256 lock holds.
    pub const SHA:      usize = REFUNDS + 1;
    /// Whether its owner spends it with the secret a Keccak-256 lock holds.
    pub const KECCAK:   usize = SHA + 1;
    /// Whether its nullifier's key is `r`: it has a lock and a value.
    pub const BY_R:     usize = KECCAK + 1;
    /// `not_before` less the lock's height, as bits: what shows a refund is due.
    pub const DUE:      usize = BY_R + 1;
    /// What the low half of that difference borrows from the high.
    pub const BORROW:   usize = DUE + 64;
    /// The values so far, inputs less outputs: a sum for each limb, carried only at the end.
    pub const SUM:      usize = BORROW + 1;
    /// Columns in all.
    pub const WIDTH:    usize = SUM + VALUE;
}

/// The columns the shape fixes: each says whether a row is one of some kind.
#[rustfmt::skip]
mod fixed {
    /// All but the last row of the owner tag's first permutation.
    pub const OWNER:      usize = 0;
    /// All but the last row of the first of an `inner`.
    pub const INNER:      usize = 1;
    /// A nullifier's.
    pub const NF:         usize = 2;
    /// All but the last row of the first of an input's commitment.
    pub const CM:         usize = 3;
    /// All but the last row of the first of an output's commitment.
    pub const OUT:        usize = 4;
    /// A tree node's.
    pub const NODE:       usize = 5;
    /// The last row of a permutation its hash follows with another.
    pub const CARRIES:    usize = 6;
    /// All but the last row of a permutation that is not its hash's first.
    pub const TAKES:      usize = 7;
    /// The last row before the owner tag's last permutation but one, where `nk_cm` begins.
    pub const JOIN_LATE:  usize = 8;
    /// The last row before the owner tag's last, where `nk_cm` ends.
    pub const JOIN_END:   usize = 9;
    /// The last row of the first of an `inner`.
    pub const JOIN_INNER: usize = 10;
    /// The last row of the first of an input's commitment.
    pub const JOIN_CM:    usize = 11;
    /// The last row of the first of an output's commitment.
    pub const JOIN_OUT:   usize = 12;
    /// All but the last row of an owner tag's last permutation.
    pub const SHARES:     usize = 13;
    /// The last row of an owner tag.
    pub const ENDS_OWNER: usize = 14;
    /// The last row of an `inner`.
    pub const ENDS_INNER: usize = 15;
    /// The last row of a nullifier.
    pub const ENDS_NF:    usize = 16;
    /// A row of an input whose next row is the same input's.
    pub const SAME:       usize = 17;
    /// The last row before a tree node's.
    pub const CLIMBS:     usize = 18;
    /// The last row of an input's last tree node: its root.
    pub const ENDS_ROOT:  usize = 19;
    /// The last row of an output's commitment.
    pub const ENDS_OUT:   usize = 20;
    /// The first row of an input's commitment, where its value is counted.
    pub const BRINGS:     usize = 21;
    /// The first row of an output's commitment, where its value is counted.
    pub const PAYS:       usize = 22;
    /// All but the last row of `nk_cm`'s permutation.
    pub const NK_CM:      usize = 23;
    /// Its last row.
    pub const ENDS_NK_CM: usize = 24;
    /// The first of a column for each place among the inputs or the outputs: a row of the input or output there.
    pub const SLOT:       usize = 25;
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

/// `nk_cm = hash(nk_cm, nk)`: the key behind its length in bits, the output length in bits, the padding.
fn nk_cm_block() -> Layout {
    layout(&[(0, &[2, 2, 0]), (67, &[2, 0, 2])], Some(70))
}

/// `owner tag = hash(owner, ML-DSA key, SLH-DSA key, nk_cm, index, enroll_cm)` up to the rate: the key behind its length in bits.
fn owner_block() -> Layout {
    layout(&[(0, &[2, 0x51, 0])], None)
}

/// Its last block but one: the end of the ML-DSA key, the SLH-DSA key, `nk_cm` cut at 55 bytes.
fn owner_late_block() -> Layout {
    layout(&[(11, &[2, 2, 0]), (78, &[2, 2, 0])], None)
}

/// Its last: 9 bytes of `nk_cm`, the address index, `enroll_cm`, the output length in bits, the padding.
fn owner_end_block() -> Layout {
    layout(&[(9, &[1, 32]), (15, &[2, 2, 0]), (82, &[2, 0, 2])], Some(85))
}

/// `inner = hash(inner, owner tag, r, lock)` up to the rate: each part behind its length in bits, the lock's cut short.
fn inner_block() -> Layout {
    layout(&[(0, &[2, 2, 0]), (67, &[2, 2, 0]), (134, &[2, 3])], None)
}

/// The rest of it: the lock, the output length in bits, the padding.
fn inner_end_block() -> Layout {
    layout(&[(0, &[72]), (1 + LOCK, &[2, 0, 2])], Some(4 + LOCK))
}

/// `cm = hash(cm, value, rho, inner)` up to the rate: each part behind its length in bits, `inner` cut at 56 bytes.
fn cm_block() -> Layout {
    layout(&[(0, &[1, 64]), (10, &[2, 2, 0]), (77, &[2, 2, 0])], None)
}

/// The rest of it: 8 bytes of `inner`, the output length in bits, the padding.
fn cm_end_block() -> Layout {
    layout(&[(8, &[2, 0, 2])], Some(11))
}

/// The constraints of a spend with this many inputs and outputs. Public values, as limbs: the anchor, each
/// nullifier, each output's commitment and `rho`, the transparent value in and the value out with the fee, then the
/// SHA-256 and the Keccak-256 of the secret the transaction reveals, and its `not_before`.
pub struct Spend {
    /// Shielded inputs: at least one.
    pub inputs: usize,
    /// Shielded outputs.
    pub outputs: usize,
}

/// What a permutation is for.
#[derive(Clone, Copy, PartialEq)]
enum Kind {
    NkCm,
    Owner,
    Key,
    Late,
    OwnerEnd,
    Inner,
    InnerEnd,
    Nf,
    Cm,
    CmEnd,
    Node,
    Out,
    OutEnd,
    Rest,
}

impl Spend {
    /// Rows of the trace: the power of two that holds every permutation, at least one more, and the spare rows.
    #[must_use]
    pub fn rows(&self) -> usize {
        (NUM_ROUNDS * (SHARED + INPUT * self.inputs + 2 * self.outputs + 1) + SPARE).next_power_of_two()
    }

    /// What the permutation at `index` is for, and which input or output it belongs to.
    fn step(&self, index: usize) -> (Kind, usize) {
        use Kind::{Cm, CmEnd, Inner, InnerEnd, Key, Late, Nf, NkCm, Node, Out, OutEnd, Owner, OwnerEnd, Rest};
        let outputs = SHARED + INPUT * self.inputs;
        match index {
            0 => (NkCm, 0),
            1 => (Owner, 0),
            _ if index <= MIDS + 1 => (Key, 0),
            _ if index < SHARED => (Late, 0),
            _ if index < outputs => {
                let at = index - SHARED;
                (*[OwnerEnd, Inner, InnerEnd, Nf, Cm, CmEnd].get(at % INPUT).unwrap_or(&Node), at / INPUT)
            }
            _ if index < outputs + 2 * self.outputs => ([Out, OutEnd][(index - outputs) % 2], (index - outputs) / 2),
            _ => (Rest, 0),
        }
    }

    /// The fixed columns at `row`.
    pub(crate) fn fixed<F: PrimeCharacteristicRing>(&self, row: usize) -> Vec<F> {
        use Kind::{Cm, CmEnd, Inner, InnerEnd, Key, Late, Nf, NkCm, Node, Out, OutEnd, Owner, OwnerEnd, Rest};
        let (index, round) = (row / NUM_ROUNDS, row % NUM_ROUNDS);
        let ((kind, slot), (next, _)) = (self.step(index), self.step(index + 1));
        let (end, is) = (round == NUM_ROUNDS - 1, |kinds: &[Kind]| kinds.contains(&kind));
        let root = end && kind == Node && next != Node;
        let mut fixed = vec![false; fixed::SLOT + self.inputs.max(self.outputs)];
        fixed[fixed::OWNER] = !end && kind == Owner;
        fixed[fixed::INNER] = !end && kind == Inner;
        fixed[fixed::NF] = kind == Nf;
        fixed[fixed::CM] = !end && kind == Cm;
        fixed[fixed::OUT] = !end && kind == Out;
        fixed[fixed::NODE] = kind == Node;
        fixed[fixed::CARRIES] = end && is(&[Owner, Key, Late, Inner, Cm, Out]);
        fixed[fixed::TAKES] = !end && is(&[Key, Late, OwnerEnd, InnerEnd, CmEnd, OutEnd]);
        fixed[fixed::JOIN_LATE] = end && kind == Key && next == Late;
        fixed[fixed::JOIN_END] = end && kind == Late;
        fixed[fixed::JOIN_INNER] = end && kind == Inner;
        fixed[fixed::JOIN_CM] = end && kind == Cm;
        fixed[fixed::JOIN_OUT] = end && kind == Out;
        fixed[fixed::SHARES] = !end && kind == OwnerEnd;
        fixed[fixed::ENDS_OWNER] = end && kind == OwnerEnd;
        fixed[fixed::ENDS_INNER] = end && kind == InnerEnd;
        fixed[fixed::ENDS_NF] = end && kind == Nf;
        fixed[fixed::SAME] = is(&[OwnerEnd, Inner, InnerEnd, Nf, Cm, CmEnd, Node]) && !root;
        fixed[fixed::CLIMBS] = end && next == Node;
        fixed[fixed::ENDS_ROOT] = root;
        fixed[fixed::ENDS_OUT] = end && kind == OutEnd;
        fixed[fixed::BRINGS] = round == 0 && kind == Cm;
        fixed[fixed::PAYS] = round == 0 && kind == Out;
        fixed[fixed::NK_CM] = !end && kind == NkCm;
        fixed[fixed::ENDS_NK_CM] = end && kind == NkCm;
        if !is(&[NkCm, Owner, Key, Late, Rest]) {
            fixed[fixed::SLOT + slot] = true;
        }
        fixed.into_iter().map(F::from_bool).collect()
    }
}

impl<F: PrimeCharacteristicRing> BaseAir<F> for Spend {
    fn width(&self) -> usize {
        at::WIDTH
    }

    fn num_public_values(&self) -> usize {
        LIMBS * (1 + self.inputs + 2 * self.outputs) + 2 * VALUE + 1 + 2 * HASH + VALUE
    }

    fn num_periodic_columns(&self) -> usize {
        fixed::SLOT + self.inputs.max(self.outputs)
    }

    fn periodic_columns(&self) -> Cow<'_, [Vec<F>]> {
        let rows: Vec<Vec<F>> = (0..self.rows()).map(|row| self.fixed(row)).collect();
        Cow::Owned((0..rows[0].len()).map(|column| rows.iter().map(|row| row[column].clone()).collect()).collect())
    }

    fn periodic_periods(&self) -> Vec<usize> {
        vec![self.rows(); fixed::SLOT + self.inputs.max(self.outputs)]
    }

    /// The shape fixes every value, so the shape is what a proof's transcript takes.
    fn periodic_statement(&self) -> Vec<u8>
    where
        F: Field,
    {
        [&b"coin spend"[..], &self.inputs.to_le_bytes(), &self.outputs.to_le_bytes()].concat()
    }

    fn periodic_values(&self, row: usize) -> Vec<F> {
        self.fixed(row % self.rows())
    }
}

impl<AB: AirBuilder> Air<AB> for Spend {
    fn eval(&self, builder: &mut AB) {
        KeccakAir {}.eval(&mut Keccak(builder));
        hashes(builder);
        links(self, builder);
        locks(self, builder);
        balance(self, builder);
    }
}

/// What a row and the next hold, as the constraints name them.
struct Rows<AB: AirBuilder> {
    main: AB::MainWindow,
    fixed: Vec<AB::Expr>,
}

impl<AB: AirBuilder> Rows<AB> {
    fn of(builder: &AB) -> Self {
        Rows { main: builder.main(), fixed: builder.periodic_values().iter().map(|&value| value.into()).collect() }
    }

    fn row(&self) -> &[AB::Var] {
        self.main.current_slice()
    }

    fn next(&self) -> &[AB::Var] {
        self.main.next_slice()
    }

    /// Whether the row is one of the kind a fixed column marks.
    fn on(&self, column: usize) -> AB::Expr {
        self.fixed[column].clone()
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

/// A limb of what the permutation of `row` takes.
fn taken<T: Copy>(row: &[T], limb: usize) -> T {
    let keccak: &KeccakCols<T> = row[..NUM_KECCAK_COLS].borrow();
    keccak.preimage[limb / 20][limb / 4 % 5][limb % 4]
}

/// Each permutation takes what its hash has it take.
fn hashes<AB: AirBuilder>(builder: &mut AB) {
    let rows = Rows::<AB>::of(builder);
    let (row, next) = (rows.row(), rows.next());
    let bits = &row[at::BLOCK..at::RIGHT];
    let valued: AB::Expr = row[at::VALUED].into();

    for &bit in &row[at::BLOCK..=at::RIGHT] {
        builder.assert_bool(bit);
    }
    builder.assert_bool(valued.clone());
    // A hash's first permutation takes the state its tag gives with the block XORed in: a bit kept or flipped.
    // Where another follows, its last row is left out: there the bits are its output, for the next block to be
    // XORed into. A nullifier has the tag that goes with whether its note has a value.
    let starts = [
        (rows.on(fixed::NK_CM), hash_start(Tag::NkCm), nk_cm_block()),
        (rows.on(fixed::OWNER), hash_start(Tag::Owner), owner_block()),
        (rows.on(fixed::INNER), hash_start(Tag::Inner), inner_block()),
        (rows.on(fixed::NF) * valued.clone(), pair_start(Tag::Nf), pair_block()),
        (rows.on(fixed::NF) * (AB::Expr::ONE - valued), pair_start(Tag::Dummy), pair_block()),
        (rows.on(fixed::CM) + rows.on(fixed::OUT), hash_start(Tag::Cm), cm_block()),
        (rows.on(fixed::NODE), pair_start(Tag::Node), pair_block()),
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
            builder.when(kind.clone()).assert_eq(taken(row, limb), input);
        }
    }
    // A later permutation takes the one before's output with the next of the message XORed in, and its bits are
    // that state.
    for limb in 0..100 {
        if 2 * limb < RATE {
            let state = rows.number(16 * limb, 16);
            builder.when(rows.on(fixed::CARRIES)).assert_eq(rows.out(limb), state.clone());
            builder.when(rows.on(fixed::TAKES)).assert_eq(taken(row, limb), state);
        } else {
            builder.when(rows.on(fixed::CARRIES)).assert_eq(rows.out(limb), taken(next, limb));
        }
    }
    // Where the hash fixes the message, those bits are the output's, kept or flipped; where the witness chooses it,
    // they are free.
    let joins = [
        (rows.on(fixed::JOIN_LATE), owner_late_block()),
        (rows.on(fixed::JOIN_END), owner_end_block()),
        (rows.on(fixed::JOIN_INNER), inner_end_block()),
        (rows.on(fixed::JOIN_CM) + rows.on(fixed::JOIN_OUT), cm_end_block()),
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

/// What one hash gives is what another takes, and what the transaction shows is what was hashed.
fn links<AB: AirBuilder>(air: &Spend, builder: &mut AB) {
    let rows = Rows::<AB>::of(builder);
    let (row, next) = (rows.row(), rows.next());
    let public = builder.public_values().to_vec();
    let valued: AB::Expr = row[at::VALUED].into();

    // The nullifier key `nk_cm` hashes is every nullifier's, and what that hash gives is what the owner tag
    // absorbs, 55 bytes in one block and 9 in the next.
    let half = row[at::NK_CM + LIMBS];
    builder.when_transition().assert_eq(next[at::NK_CM + LIMBS], half);
    for limb in 0..LIMBS {
        let (nk, nk_cm) = (row[at::NK + limb], row[at::NK_CM + limb]);
        builder.when_transition().assert_eq(next[at::NK + limb], nk);
        builder.when_transition().assert_eq(next[at::NK_CM + limb], nk_cm);
        builder.when(rows.on(fixed::NK_CM)).assert_eq(rows.number(8 * (3 + 2 * limb), 16), nk);
        builder.when(rows.on(fixed::ENDS_NK_CM)).assert_eq(rows.out(limb), nk_cm);
        match limb {
            27 => {
                let high = rows.absorbed(0, 8) * AB::Expr::from_u16(256);
                builder.when(rows.on(fixed::JOIN_LATE)).assert_eq(rows.absorbed(8 * 135, 8), half);
                builder.when(rows.on(fixed::JOIN_END)).assert_eq(high + half, nk_cm);
            }
            _ if limb < 27 => {
                builder.when(rows.on(fixed::JOIN_LATE)).assert_eq(rows.absorbed(8 * (81 + 2 * limb), 16), nk_cm);
            }
            _ => builder.when(rows.on(fixed::JOIN_END)).assert_eq(rows.absorbed(8 * (2 * limb - 55), 16), nk_cm),
        }
    }
    // Every input's owner tag ends on the one state, but for its address index in bytes 11 to 14.
    for limb in (0..100).filter(|&limb| limb != 6) {
        let state = row[at::STATE + limb - usize::from(limb > 6)];
        let shared = match limb {
            5 => rows.number(80, 8),
            7 => rows.number(120, 8),
            _ if 2 * limb < RATE => rows.number(16 * limb, 16),
            _ => taken(row, limb).into(),
        };
        builder.when_transition().assert_eq(next[at::STATE + limb - usize::from(limb > 6)], state);
        builder.when(rows.on(fixed::SHARES)).assert_eq(shared, state);
    }
    // The nullifier has the tag that goes with the value the commitment absorbs next, in bytes 2 to 9: a number
    // too wide for the field, so what is counted is its bits.
    let set = next[at::BLOCK + 16..at::BLOCK + 80].iter().fold(AB::Expr::ZERO, |sum, &bit| sum + bit);
    builder.when(rows.on(fixed::ENDS_NF)).assert_eq(set.clone() * row[at::SET], valued.clone());
    builder.when(rows.on(fixed::ENDS_NF)).assert_zero((AB::Expr::ONE - valued.clone()) * set);
    builder.when(rows.on(fixed::SAME)).assert_eq(next[at::VALUED], valued.clone());
    let anchored = rows.on(fixed::ENDS_ROOT) * valued;
    for limb in 0..LIMBS {
        // The commitment absorbs the `inner` that was hashed: 56 bytes in its first block, 8 in its second.
        let inner = row[at::INNER_IS + limb];
        builder.when(rows.on(fixed::SAME)).assert_eq(next[at::INNER_IS + limb], inner);
        builder.when(rows.on(fixed::ENDS_INNER)).assert_eq(rows.out(limb), inner);
        if limb < 28 {
            builder.when(rows.on(fixed::CM)).assert_eq(rows.number(8 * 80 + 16 * limb, 16), inner);
        } else {
            builder.when(rows.on(fixed::JOIN_CM)).assert_eq(rows.absorbed(16 * (limb - 28), 16), inner);
        }
        // `inner` takes the owner tag first, behind three bytes of length: the spender's, unless the spender is the
        // lock's refund owner. Then `r`, behind three more.
        let (paid, refund): (_, AB::Expr) =
            (rows.number_next(8 * 3 + 16 * limb, 16), row[at::LOCK + REFUND + limb].into());
        let spender = paid.clone() + (refund - paid) * row[at::REFUNDS];
        builder.when(rows.on(fixed::ENDS_OWNER)).assert_eq(rows.out(limb), spender);
        let r: AB::Expr = row[at::R + limb].into();
        builder.when(rows.on(fixed::SAME)).assert_eq(next[at::R + limb], r.clone());
        builder.when(rows.on(fixed::INNER)).assert_eq(rows.number(8 * 70 + 16 * limb, 16), r.clone());
        // A nullifier's key is `nk`, or `r` for a locked note with a value.
        let nk: AB::Expr = row[at::NK + limb].into();
        let key = nk.clone() + (r - nk) * row[at::BY_R];
        builder.when(rows.on(fixed::NF)).assert_eq(rows.number(16 * limb, 16), key);
        // One `rho` for the nullifier and the commitment: the second half of one block, bytes 13 to 76 of the next.
        let (nf, cm) = (rows.number(512 + 16 * limb, 16), rows.number_next(8 * 13 + 16 * limb, 16));
        builder.when(rows.on(fixed::ENDS_NF)).assert_eq(nf, cm);
        // A node takes the one below by the side the position says. Only a note with a value has to end at the
        // anchor.
        let (left, right) = (rows.number_next(16 * limb, 16), rows.number_next(512 + 16 * limb, 16));
        let child = left.clone() + (right - left) * next[at::RIGHT];
        builder.when(rows.on(fixed::CLIMBS)).assert_eq(rows.out(limb), child);
        builder.when(anchored.clone()).assert_eq(rows.out(limb), public[limb]);
        // The transaction's nullifiers and commitments are these, and each output's `rho` is the one it must have.
        for slot in 0..air.inputs {
            let nf = public[LIMBS * (1 + slot) + limb];
            builder.when(rows.on(fixed::ENDS_NF) * rows.on(fixed::SLOT + slot)).assert_eq(rows.out(limb), nf);
        }
        for slot in 0..air.outputs {
            let (cm, rho) = (LIMBS * (1 + air.inputs + 2 * slot) + limb, rows.number(8 * 13 + 16 * limb, 16));
            builder.when(rows.on(fixed::ENDS_OUT) * rows.on(fixed::SLOT + slot)).assert_eq(rows.out(limb), public[cm]);
            builder.when(rows.on(fixed::OUT) * rows.on(fixed::SLOT + slot)).assert_eq(rho, public[cm + LIMBS]);
        }
    }
}

/// A note with a lock is spent as the lock allows (spec: "Swaps"): by its owner, if the lock's hash is that of the
/// secret the transaction reveals, or by its refund owner, if the transaction's `not_before` has reached its height.
fn locks<AB: AirBuilder>(air: &Spend, builder: &mut AB) {
    let rows = Rows::<AB>::of(builder);
    let (row, next) = (rows.row(), rows.next());
    let public = builder.public_values()[LIMBS * (1 + air.inputs + 2 * air.outputs) + 2 * VALUE + 1..].to_vec();
    let (hashes, not_before) = public.split_at(2 * HASH);
    let how = [at::REFUNDS, at::SHA, at::KECCAK].map(|column| -> AB::Expr { row[column].into() });
    let locked: AB::Expr = how.iter().cloned().sum();
    let [refunds, sha, keccak] = how.map(|how| rows.on(fixed::JOIN_INNER) * how);

    for &bit in &row[at::REFUNDS..at::SUM] {
        builder.assert_bool(bit);
    }
    builder.assert_bool(locked.clone());
    builder.assert_eq(row[at::BY_R], locked.clone() * row[at::VALUED]);
    for column in at::LOCK..at::BY_R {
        builder.when(rows.on(fixed::SAME)).assert_eq(next[column], row[column]);
    }
    // The lock is what `inner` absorbs in its second block, from byte 1, and all zero unless the input is spent as a
    // locked note. A lock of zeros spent as one would give a note with no lock a second nullifier: it cannot be,
    // since no secret's hash and no owner tag is all zero.
    for part in 0..=REFUND + LIMBS {
        let (lock, bits) = (row[at::LOCK + part], if part < REFUND + LIMBS { 16 } else { 8 });
        builder.when(rows.on(fixed::JOIN_INNER)).assert_eq(rows.absorbed(8 + 16 * part, bits), lock);
        builder.when(rows.on(fixed::JOIN_INNER)).assert_zero((AB::Expr::ONE - locked.clone()) * lock);
    }
    // The owner's secret: the lock's hash is the one of the two the lock names.
    let with = row[at::LOCK + REFUND + LIMBS];
    builder.when(sha.clone()).assert_zero(with);
    builder.when(keccak.clone()).assert_one(with);
    for limb in 0..HASH {
        builder.when(sha.clone()).assert_eq(row[at::LOCK + limb], hashes[limb]);
        builder.when(keccak.clone()).assert_eq(row[at::LOCK + limb], hashes[HASH + limb]);
    }
    // The refund: `not_before` less the height is 64 bits and no less than zero, worked out in halves that the
    // field holds.
    let (wide, borrow): (_, AB::Expr) = (AB::Expr::from_u32(1 << 16), row[at::BORROW].into());
    let lent = [AB::Expr::from_u64(1 << 32) * borrow.clone(), -borrow];
    for (half, lent) in lent.into_iter().enumerate() {
        let height = wide.clone() * row[at::LOCK + HASH + 2 * half + 1] + row[at::LOCK + HASH + 2 * half];
        let (high, low): (AB::Expr, AB::Expr) = (not_before[2 * half + 1].into(), not_before[2 * half].into());
        let due = row[at::DUE + 32 * half..][..32].iter().rev().fold(AB::Expr::ZERO, |sum, &bit| sum.double() + bit);
        builder.when(refunds.clone()).assert_eq(wide.clone() * high + low + lent, height + due);
    }
}

/// What goes in is what comes out (spec: the balance, as integers with explicit carries): the inputs and the
/// transparent value in, against the outputs, the transparent value out and the fee.
fn balance<AB: AirBuilder>(air: &Spend, builder: &mut AB) {
    let rows = Rows::<AB>::of(builder);
    let (row, next) = (rows.row(), rows.next());
    let public = &builder.public_values()[LIMBS * (1 + air.inputs + 2 * air.outputs)..];
    let (t_in, out) = (public[..VALUE].to_vec(), public[VALUE..].to_vec());

    // Each value is counted limb by limb where its commitment absorbs it, in bytes 2 to 9: a sum of 32 limbs at
    // the most is far from the field's size, so the sums are the integers'.
    let counted = rows.on(fixed::BRINGS) - rows.on(fixed::PAYS);
    let mut carry = AB::Expr::ZERO;
    for limb in 0..VALUE {
        let sum = row[at::SUM + limb];
        let value = counted.clone() * rows.number(16 + 16 * limb, 16);
        builder.when_first_row().assert_zero(sum);
        builder.when_transition().assert_eq(next[at::SUM + limb], value + sum);
        // At the end each limb is 2^16 times its carry: a number from -32 up, which the last row's first bits spell;
        // the last carry is the top of the value out.
        let over = if limb + 1 < VALUE { rows.number(6 * limb, 6) - AB::Expr::from_u8(32) } else { out[VALUE].into() };
        let total = carry + sum + t_in[limb].into() - out[limb].into();
        builder.when_last_row().assert_eq(total, over.clone() * AB::Expr::from_u32(1 << 16));
        carry = over;
    }
}

/// One permutation of the trace: what goes in and what its rows hold beside it.
struct Step {
    input: [u64; 25],
    bits: [u8; RATE],
    /// The bits of its last row, where they are not `bits`.
    last: Option<[u8; RATE]>,
    right: bool,
    inner: Digest,
    valued: bool,
    set: Goldilocks,
    /// The columns from `at::R` to `at::SUM`: an input's randomness, its lock and how the lock is met.
    held: Vec<Goldilocks>,
}

impl Step {
    fn new(input: [u64; 25], bits: [u8; RATE], last: Option<[u8; RATE]>, right: bool) -> Step {
        let held = vec![Goldilocks::ZERO; at::SUM - at::R];
        Step { input, bits, last, right, inner: [0; 64], valued: false, set: Goldilocks::ZERO, held }
    }
}

/// What a transaction shows of its shielded part: what its proof is about.
pub struct Statement {
    /// The tree root the inputs are under.
    pub anchor: Digest,
    /// Each input's nullifier.
    pub nullifiers: Vec<Digest>,
    /// Each output's commitment.
    pub outputs: Vec<Digest>,
    /// The value its transparent inputs bring.
    pub t_in: u64,
    /// The value its transparent outputs take.
    pub t_out: u64,
    /// The fee.
    pub fee: u64,
    /// The height below which no block may include it.
    pub not_before: u64,
    /// The secret it reveals: random unless it claims a locked note.
    pub reveal: [u8; 32],
}

impl Statement {
    /// What `tx` shows, when its transparent inputs bring `t_in`.
    #[must_use]
    pub fn of(tx: &tx::Tx, t_in: u64) -> Statement {
        Statement {
            anchor: tx.anchor,
            nullifiers: tx.nullifiers.clone(),
            outputs: tx.outputs.iter().map(|output| output.cm).collect(),
            t_in,
            t_out: tx.t_out(),
            fee: tx.fee,
            not_before: tx.not_before,
            reveal: tx.reveal,
        }
    }
}

/// What the spender knows: the keys of the wallet the inputs were paid to, and each note.
pub struct Witness {
    /// The wallet's ML-DSA-87 spend key.
    pub ml_dsa: [u8; KEY],
    /// Its SLH-DSA spend key.
    pub slh_dsa: Digest,
    /// What its owner tags hold of the enroll secret.
    pub enroll_cm: Digest,
    /// Its nullifier key.
    pub nk: Digest,
    /// The notes spent.
    pub inputs: Vec<Input>,
    /// The notes made.
    pub outputs: Vec<Output>,
}

impl Witness {
    /// The witness of the statement in the open (`spend::holds`), as the circuit takes it. The signature stays
    /// behind: the circuit does not check it yet.
    #[must_use]
    pub fn of(witness: &::spend::Witness) -> Witness {
        let input = |input: &::spend::Input| {
            let spender =
                keys::owner_tag(&witness.ml_dsa, &witness.slh_dsa, &witness.nk, &witness.enroll_cm, input.index);
            Input {
                value: input.note.value,
                rho: input.note.rho,
                index: input.index,
                r: *input.r,
                lock: input.note.lock.clone(),
                paid_to: (spender != input.owner).then_some(input.owner),
                position: input.position,
                path: input.path,
            }
        };
        Witness {
            ml_dsa: witness.ml_dsa,
            slh_dsa: witness.slh_dsa,
            enroll_cm: witness.enroll_cm,
            nk: *witness.nk,
            inputs: witness.inputs.iter().map(input).collect(),
            outputs: witness.outputs.iter().map(|o| Output { value: o.value, inner: o.inner }).collect(),
        }
    }
}

/// A note being spent.
pub struct Input {
    /// Amount in smallest units.
    pub value: u64,
    /// The note's `rho`.
    pub rho: Digest,
    /// The index of the spender's address: the one the note was paid to, or the refund owner's.
    pub index: u32,
    /// The note's randomness.
    pub r: Digest,
    /// The note's lock, if it has one.
    pub lock: Option<Lock>,
    /// The owner tag the note was paid to, when the spender is not its owner but its lock's refund owner.
    pub paid_to: Option<Digest>,
    /// Where the note's commitment sits in the tree.
    pub position: u64,
    /// The siblings from that leaf up to the anchor.
    pub path: [Digest; DEPTH],
}

/// A note being made. Its `rho` is not the spender's to choose.
pub struct Output {
    /// Amount in smallest units.
    pub value: u64,
    /// Its `inner`: the receiver's owner tag, the randomness and the lock, hashed.
    pub inner: Digest,
}

/// The trace of the spend of `witness` in a transaction with the transparent values and fee of `statement`.
///
/// # Panics
/// If the witness has no input.
#[must_use]
pub fn trace(witness: &Witness, statement: &Statement) -> RowMajorMatrix<Goldilocks> {
    let air = Spend { inputs: witness.inputs.len(), outputs: witness.outputs.len() };
    let steps = steps(witness, statement.not_before);
    let mut taken: Vec<[u64; 25]> = steps.iter().map(|step| step.input).collect();
    taken.resize(air.rows() / NUM_ROUNDS, [0; 25]);
    let keccak = generate_trace_rows::<Goldilocks>(taken, 0);
    let nk_cm = keys::nk_cm(&witness.nk);
    let state: Vec<u8> = steps[SHARED].input.iter().flat_map(|lane| lane.to_le_bytes()).collect();
    let (mut sum, mut values) = ([0i64; VALUE], Vec::with_capacity(air.rows() * at::WIDTH));
    for (row, i) in keccak.values.chunks(NUM_KECCAK_COLS).zip(0..) {
        let (index, round) = (i / NUM_ROUNDS, i % NUM_ROUNDS);
        let step = &steps[index.min(steps.len() - 1)];
        let bits = step.last.filter(|_| round == NUM_ROUNDS - 1).unwrap_or(step.bits);
        values.extend_from_slice(row);
        values.extend(bits.iter().flat_map(|byte| (0..8).map(move |i| Goldilocks::from_u8(byte >> i & 1))));
        values.push(Goldilocks::from_bool(step.right));
        values.extend(limbs(&step.inner));
        values.extend(limbs(&witness.nk[..]).chain(limbs(&nk_cm)).chain([Goldilocks::from_u8(nk_cm[54])]));
        // The address index is bytes 11 to 14: limb 6 and a byte each of limbs 5 and 7.
        values.extend(limbs(&state[..10]).chain([state[10], state[15]].map(Goldilocks::from_u8)));
        values.extend(limbs(&state[16..]));
        values.extend([step.set, Goldilocks::from_bool(step.valued)]);
        values.extend(&step.held);
        values.extend(sum.map(signed));
        let sign = match air.step(index).0 {
            Kind::Cm if round == 0 => 1,
            Kind::Out if round == 0 => -1,
            _ => 0,
        };
        for (sum, limb) in sum.iter_mut().zip(wide(&bits[2..10])) {
            *sum += sign * limb;
        }
    }
    // The carries of the balance, in the first bits of the last row, and of the last before the spare rows.
    let (t_in, out) =
        (statement.t_in.to_le_bytes(), (u128::from(statement.t_out) + u128::from(statement.fee)).to_le_bytes());
    let (last, mut carry) = ([SPARE, 0].map(|spare| (air.rows() - spare - 1) * at::WIDTH + at::BLOCK), 0);
    let ends = sum.iter().zip(wide(&t_in)).zip(wide(&out));
    for (limb, ((sum, t_in), out)) in ends.enumerate().take(VALUE - 1) {
        carry = (carry + sum + t_in - out) >> 16;
        for bit in 0..6 {
            for last in last {
                values[last + 6 * limb + bit] = Goldilocks::from_bool((carry + 32) >> bit & 1 == 1);
            }
        }
    }
    RowMajorMatrix::new(values, at::WIDTH)
}

/// The permutations of the spend, in the order `Spend::step` gives, and one that rests.
fn steps(witness: &Witness, not_before: u64) -> Vec<Step> {
    let pair = |tag, a: &Digest, b: &Digest, right| {
        let bits = fill(&pair_block(), &mut a.iter().chain(b));
        Step::new(absorb(pair_start(tag), &bits), bits, None, right)
    };
    let blocks = [&[owner_block()][..], &[layout(&[], None); MIDS], &[owner_late_block()]].concat();
    let nk_cm = keys::nk_cm(&witness.nk);
    let shared = [&witness.ml_dsa[..], &witness.slh_dsa, &nk_cm[..55]].concat();
    let mut late = hash_start(Tag::Owner);
    let mut steps = chain(&mut hash_start(Tag::NkCm), true, &[nk_cm_block()], &witness.nk);
    steps.extend(chain(&mut late, true, &blocks, &shared));
    let mut first = None;
    for input in &witness.inputs {
        let (from, mut state) = (steps.len(), late);
        let message = [&nk_cm[55..], &input.index.to_le_bytes(), &witness.enroll_cm].concat();
        steps.extend(chain(&mut state, false, &[owner_end_block()], &message));
        let (owner, mut state) = (squeezed(&state), hash_start(Tag::Inner));
        let (lock, payee) = (lock_bytes(input.lock.as_ref()), input.paid_to.unwrap_or(owner));
        let message = [&payee[..], &input.r, &lock].concat();
        steps.extend(chain(&mut state, true, &[inner_block(), inner_end_block()], &message));
        let (inner, mut state) = (squeezed(&state), hash_start(Tag::Cm));
        let (tag, key) = match (input.value, &input.lock) {
            (0, _) => (Tag::Dummy, &witness.nk),
            (_, None) => (Tag::Nf, &witness.nk),
            (_, Some(_)) => (Tag::Nf, &input.r),
        };
        let mut nf = pair(tag, key, &input.rho, false);
        nf.set = Goldilocks::from_u32(input.value.count_ones()).try_inverse().unwrap_or_default();
        first.get_or_insert_with(|| squeezed(&KeccakF {}.permute(nf.input)));
        steps.push(nf);
        let message = [&input.value.to_le_bytes()[..], &input.rho, &inner].concat();
        steps.extend(chain(&mut state, true, &[cm_block(), cm_end_block()], &message));
        let mut node = squeezed(&state);
        for (level, sibling) in input.path.iter().enumerate() {
            let right = input.position >> level & 1 == 1;
            let (a, b) = if right { (sibling, &node) } else { (&node, sibling) };
            let step = pair(Tag::Node, a, b, right);
            node = squeezed(&KeccakF {}.permute(step.input));
            steps.push(step);
        }
        let held = held(input, &lock, not_before);
        for step in &mut steps[from..] {
            (step.inner, step.valued, step.held) = (inner, input.value != 0, held.clone());
        }
    }
    let first = first.expect("a spend has an input");
    for (output, i) in witness.outputs.iter().zip(0..) {
        let message = [&output.value.to_le_bytes()[..], &rho(&first, i), &output.inner].concat();
        steps.extend(chain(&mut hash_start(Tag::Cm), true, &[cm_block(), cm_end_block()], &message));
    }
    steps.push(Step::new([0; 25], [0; RATE], None, false));
    steps
}

/// What an input's rows hold from `at::R` on: its randomness, its lock as `bytes`, how the lock is met, and for a
/// refund by how much `not_before` is past the lock's height.
fn held(input: &Input, bytes: &[u8], not_before: u64) -> Vec<Goldilocks> {
    let by = |with| input.paid_to.is_none() && input.lock.as_ref().is_some_and(|lock| lock.with == with);
    let how = [input.paid_to.is_some(), by(LockHash::Sha256), by(LockHash::Keccak256)];
    let height = input.lock.as_ref().map_or(0, |lock| lock.height);
    let (due, half) = (if how[0] { not_before.wrapping_sub(height) } else { 0 }, u64::from(u32::MAX));
    let bits =
        how.into_iter().chain([input.lock.is_some() && input.value != 0]).chain((0..64).map(|i| due >> i & 1 == 1));
    let lock = limbs(&bytes[..LOCK - 1]).chain([Goldilocks::from_u8(bytes[LOCK - 1])]);
    let borrow = how[0] && not_before & half < height & half;
    limbs(&input.r).chain(lock).chain(bits.chain([borrow]).map(Goldilocks::from_bool)).collect()
}

/// The public values of a proof about `statement`, in the constraints' order.
#[must_use]
pub fn public(statement: &Statement) -> Vec<Goldilocks> {
    let out = (u128::from(statement.t_out) + u128::from(statement.fee)).to_le_bytes();
    let first = statement.nullifiers.first().copied().unwrap_or([0; 64]);
    let mut public: Vec<Goldilocks> = limbs(&statement.anchor).collect();
    for nf in &statement.nullifiers {
        public.extend(limbs(nf));
    }
    for (cm, i) in statement.outputs.iter().zip(0..) {
        public.extend(limbs(cm).chain(limbs(&rho(&first, i))));
    }
    public.extend(limbs(&statement.t_in.to_le_bytes()).chain(limbs(&out[..2 * VALUE + 2])));
    for with in [LockHash::Sha256, LockHash::Keccak256] {
        public.extend(limbs(&locked_by(with, &statement.reveal)));
    }
    public.extend(limbs(&statement.not_before.to_le_bytes()));
    public
}

/// The `rho` of a transaction's output: `note::rho`.
fn rho(first: &Digest, index: u32) -> Digest {
    hash(Tag::Rho, &[first, &index.to_le_bytes()])
}

/// The permutations of a hash from `state` on, which absorb `message` into `blocks`; `begins` if they are its first.
fn chain(state: &mut [u64; 25], begins: bool, blocks: &[Layout], message: &[u8]) -> Vec<Step> {
    let mut message = message.iter();
    let step = |(i, block): (usize, &Layout)| {
        let block = fill(block, &mut message);
        let input = absorb(*state, &block);
        *state = KeccakF {}.permute(input);
        Step::new(input, if begins && i == 0 { block } else { rate(&input) }, Some(rate(state)), false)
    };
    blocks.iter().enumerate().map(step).collect()
}

/// Bytes as the 16-bit numbers they spell.
fn wide(bytes: &[u8]) -> impl Iterator<Item = i64> {
    bytes.as_chunks::<2>().0.iter().map(|&limb| i64::from(u16::from_le_bytes(limb)))
}

/// A sum of limbs, which may be below zero, in the field.
fn signed(sum: i64) -> Goldilocks {
    let size = Goldilocks::from_u64(sum.unsigned_abs());
    if sum < 0 { -size } else { size }
}

/// Bytes as the numbers the constraints take them as.
fn limbs(bytes: &[u8]) -> impl Iterator<Item = Goldilocks> {
    bytes.as_chunks::<2>().0.iter().map(|&limb| Goldilocks::from_u16(u16::from_le_bytes(limb)))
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

/// What a hash gives from the `state` its last permutation leaves.
fn squeezed(state: &[u64; 25]) -> Digest {
    *rate(state).first_chunk().expect("the rate holds a digest")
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
pub(crate) mod tests {
    use super::*;
    use hash::pair;
    use note::{MEMO, Note};
    use p3_air::check_all_constraints;
    use std::ops::Range;

    const AIR: Spend = Spend { inputs: 2, outputs: 2 };
    /// The first row of the owner tag's last permutation but one.
    const LATE: usize = (MIDS + 2) * NUM_ROUNDS;
    /// The last row of all.
    const LAST: usize = 4095;
    /// The secret the transaction reveals, and its `not_before`.
    const REVEAL: [u8; 32] = [8; 32];
    const NOT_BEFORE: u64 = 500;

    /// The first row of a permutation of an input: 0 the owner tag's last, 1 and 2 `inner`, 3 the nullifier, 4 and 5
    /// the commitment, from 6 the tree.
    fn input(slot: usize, step: usize) -> usize {
        (SHARED + INPUT * slot + step) * NUM_ROUNDS
    }

    /// The first row of a permutation of an output's commitment.
    fn output(slot: usize, step: usize) -> usize {
        (SHARED + INPUT * AIR.inputs + 2 * slot + step) * NUM_ROUNDS
    }

    /// The owner tag of the wallet's address `index`.
    fn owner(witness: &Witness, index: u32) -> Digest {
        keys::owner_tag(&witness.ml_dsa, &witness.slh_dsa, &witness.nk, &witness.enroll_cm, index)
    }

    /// A lock on the secret the transaction reveals, with the refund due at its `not_before` to `refund`.
    fn lock(with: LockHash, refund: Digest) -> Lock {
        Lock { hash: locked_by(with, &REVEAL), height: NOT_BEFORE, refund, with }
    }

    /// The second input as a locked note paid to someone else, which the wallet takes back as the refund owner.
    fn refund(witness: &mut Witness) {
        let lock = lock(LockHash::Sha256, owner(witness, witness.inputs[1].index));
        (witness.inputs[1].lock, witness.inputs[1].paid_to) = (Some(lock), Some([6; 64]));
    }

    /// A spend of two notes of one wallet, the only leaves of their tree, into two, after `tweak` has had its way
    /// with the witness. Every hash is made here as the coin makes it, not as the trace does.
    pub(crate) fn spend(tweak: impl Fn(&mut Witness)) -> (Witness, Statement) {
        let input = |value, n: u8, position| Input {
            value,
            rho: [n; 64],
            index: u32::from(n),
            r: [n + 1; 64],
            lock: None,
            paid_to: None,
            position,
            path: std::array::from_fn(|level| [u8::try_from(level).unwrap(); 64]),
        };
        let mut witness = Witness {
            ml_dsa: [7; KEY],
            slh_dsa: [4; 64],
            enroll_cm: [6; 64],
            nk: [9; 64],
            inputs: vec![input(5_000_000_000, 20, 0), input(70_000, 30, 1)],
            outputs: vec![
                Output { value: 4_999_000_000, inner: [40; 64] },
                Output { value: 1_000_000, inner: [50; 64] },
            ],
        };
        tweak(&mut witness);
        let coin =
            |input: &Input| Note { value: input.value, rho: input.rho, memo: [0; MEMO], lock: input.lock.clone() };
        let cm = |input: &Input| {
            note::commit(&coin(input), &input.paid_to.unwrap_or_else(|| owner(&witness, input.index)), &input.r)
        };
        let leaves = [cm(&witness.inputs[0]), cm(&witness.inputs[1])];
        let first = pair(Tag::Node, &leaves[0], &leaves[1]);
        let anchor = witness.inputs[0].path[1..].iter().fold(first, |node, sibling| pair(Tag::Node, &node, sibling));
        for (input, (leaf, sibling)) in witness.inputs.iter_mut().zip([(leaves[0], leaves[1]), (leaves[1], leaves[0])])
        {
            input.path[0] = sibling;
            assert!(tree::holds(&anchor, &leaf, input.position, &input.path));
        }
        let nf = |input: &Input| note::nullifier(&coin(input), &witness.nk, &input.r);
        let nullifiers: Vec<Digest> = witness.inputs.iter().map(nf).collect();
        let made = |(output, i): (&Output, u32)| {
            let rho = hash(Tag::Rho, &[&nullifiers[0], &i.to_le_bytes()]);
            hash(Tag::Cm, &[&output.value.to_le_bytes(), &rho, &output.inner])
        };
        let outputs = witness.outputs.iter().zip(0..).map(made).collect();
        let (t_in, t_out, fee) = (3, 60_000, 10_003);
        (witness, Statement { anchor, nullifiers, outputs, t_in, t_out, fee, not_before: NOT_BEFORE, reveal: REVEAL })
    }

    /// The trace of `spend` after `tweak`, and its statement.
    fn traced(tweak: impl Fn(&mut Witness)) -> (Vec<Goldilocks>, Statement) {
        let (witness, statement) = spend(tweak);
        (trace(&witness, &statement).values, statement)
    }

    /// The rows of a trace that break a constraint, when the transaction shows `statement`.
    fn broken(values: &[Goldilocks], statement: &Statement) -> Vec<usize> {
        let trace = RowMajorMatrix::new(values.to_vec(), at::WIDTH);
        let report = check_all_constraints(&AIR, &trace, &public(statement), None);
        let mut rows: Vec<usize> = report.failures.iter().map(|failure| failure.row).collect();
        rows.sort_unstable();
        rows.dedup();
        rows
    }

    /// The trace `a` with `rows` of `b`, but for the columns `kept`.
    fn with(a: &[Goldilocks], b: &[Goldilocks], rows: Range<usize>, kept: Range<usize>) -> Vec<Goldilocks> {
        let mut values = a.to_vec();
        for (start, end) in rows.map(|row| (row * at::WIDTH, (row + 1) * at::WIDTH)) {
            values[start..start + kept.start].copy_from_slice(&b[start..start + kept.start]);
            values[start + kept.end..end].copy_from_slice(&b[start + kept.end..end]);
        }
        values
    }

    #[test]
    fn the_trace_meets_the_constraints_with_the_hashes_the_coin_uses() {
        let (values, mut statement) = traced(|_| ());
        assert_eq!(broken(&values, &statement), []);
        statement.anchor[0] ^= 1;
        assert_eq!(broken(&values, &statement), [input(1, 0) - 1, input(2, 0) - 1], "one anchor for every input");
        statement.anchor[0] ^= 1;
        statement.nullifiers[1][5] ^= 1;
        assert_eq!(broken(&values, &statement), [input(1, 4) - 1], "each nullifier is public");
        statement.nullifiers[1][5] ^= 1;
        statement.outputs[1][0] ^= 1;
        assert_eq!(broken(&values, &statement), [output(1, 2) - 1], "and each output's commitment");
        statement.outputs[1][0] ^= 1;
        statement.nullifiers[0][5] ^= 1;
        let rho = (output(0, 0)..output(0, 1) - 1).chain(output(1, 0)..output(1, 1) - 1);
        let rows: Vec<usize> = [input(0, 4) - 1].into_iter().chain(rho).collect();
        assert_eq!(broken(&values, &statement), rows, "the first nullifier gives every output its rho");
    }

    #[test]
    fn what_goes_in_is_what_comes_out() {
        let (values, mut statement) = traced(|_| ());
        statement.fee += 1;
        assert_eq!(broken(&values, &statement), [LAST], "the fee is counted");
        (statement.fee, statement.t_in) = (statement.fee - 1, statement.t_in + 1);
        assert_eq!(broken(&values, &statement), [LAST], "and the transparent value in");
        (statement.t_in, statement.t_out) = (statement.t_in - 1, statement.t_out + (1 << 40));
        assert_eq!(broken(&values, &statement), [LAST], "and out, in every limb");
        // The carries are the witness's, and only the true ones do.
        let mut bent = values.clone();
        bent[LAST * at::WIDTH + at::BLOCK] += Goldilocks::ONE;
        assert_eq!(broken(&bent, &traced(|_| ()).1), [LAST]);
        // A value paid out and not brought in is a constraint broken, whatever the sums are made to say.
        let (rich, statement) = traced(|witness| witness.outputs[1].value += 1 << 32);
        assert_eq!(broken(&rich, &statement), [LAST]);
        let bent = with(&values, &rich, output(1, 0)..output(1, 2), at::SUM..at::WIDTH);
        assert_eq!(broken(&bent, &statement), [output(1, 0)]);
        // Values that wrap around 2^64 do not balance: the carry out of the top is the transaction's to show.
        let (wrapped, statement) = traced(|witness| {
            (witness.inputs[1].value, witness.outputs[0].value) = (0, u64::MAX);
            witness.outputs[1].value = 5_000_000_000 - 70_005;
        });
        assert_eq!(broken(&wrapped, &statement), [LAST]);
    }

    /// `spend`, padded to `shape` inputs and outputs with ones of value 0.
    pub(crate) fn padded(shape: usize) -> (Witness, Statement) {
        spend(|witness| {
            for n in 2..u8::try_from(shape).unwrap() {
                let dummy = Input { value: 0, rho: [60 + n; 64], lock: None, paid_to: None, ..witness.inputs[1] };
                witness.inputs.push(dummy);
                witness.outputs.push(Output { value: 0, inner: [n; 64] });
            }
        })
    }

    #[test]
    fn a_spend_is_padded_to_the_larger_shapes() {
        for shape in [4, MOST] {
            let (witness, statement) = padded(shape);
            let air = Spend { inputs: shape, outputs: shape };
            let report = check_all_constraints(&air, &trace(&witness, &statement), &public(&statement), None);
            assert_eq!(report.failures.len(), 0, "{shape}");
        }
    }

    #[test]
    fn a_note_of_value_0_has_its_nullifier_under_its_own_tag() {
        let (mut witness, mut statement) = spend(|witness| witness.inputs[1].value = 0);
        assert_eq!(statement.nullifiers[1], pair(Tag::Dummy, &witness.nk, &witness.inputs[1].rho));
        (statement.t_out, statement.fee) = (0, 3);
        witness.inputs[1].path = [[1; 64]; DEPTH];
        let dummy = trace(&witness, &statement).values;
        assert_eq!(broken(&dummy, &statement), [], "and need not be in the tree");
        // Each kind of nullifier beside the other's commitment fails where the two meet, and where it begins: whether
        // the note has a value is one thing throughout.
        let (worth, mut plain) = traced(|_| ());
        let nf = input(1, 3)..input(1, 4);
        let rows = [nf.start - 1, nf.end - 1];
        assert_eq!(broken(&with(&dummy, &worth, nf.clone(), 0..0), &statement), rows, "the tag of a note with value");
        plain.nullifiers[1] = statement.nullifiers[1];
        assert_eq!(broken(&with(&worth, &dummy, nf, 0..0), &plain), rows, "the tag of a note of value 0");
    }

    #[test]
    fn a_locked_note_is_claimed_with_the_secret() {
        let checked = input(1, 2) - 1;
        for with in [LockHash::Sha256, LockHash::Keccak256] {
            let (witness, mut statement) = spend(|witness| witness.inputs[1].lock = Some(lock(with, [3; 64])));
            let values = trace(&witness, &statement).values;
            assert_eq!(statement.nullifiers[1], pair(Tag::Nf, &witness.inputs[1].r, &witness.inputs[1].rho));
            assert_eq!(broken(&values, &statement), []);
            statement.not_before = 0;
            assert_eq!(broken(&values, &statement), [], "at any height");
            statement.reveal[0] ^= 1;
            assert_eq!(broken(&values, &statement), [checked], "and with no other secret");
            // The other hash of the secret opens nothing.
            let other = if with == LockHash::Sha256 { LockHash::Keccak256 } else { LockHash::Sha256 };
            let crossed = |witness: &mut Witness| {
                witness.inputs[1].lock = Some(Lock { hash: locked_by(other, &REVEAL), ..lock(with, [3; 64]) });
            };
            let (values, statement) = traced(crossed);
            assert_eq!(broken(&values, &statement), [checked], "the hash is the one the lock names");
        }
    }

    #[test]
    fn a_locked_note_is_refunded_from_its_height() {
        let (checked, tagged) = (input(1, 2) - 1, input(1, 1) - 1);
        let (witness, mut statement) = spend(refund);
        let claimed = spend(|witness| witness.inputs[1].lock = Some(lock(LockHash::Sha256, [3; 64]))).1;
        assert_eq!(statement.nullifiers[1], claimed.nullifiers[1], "one nullifier, claimed or refunded");
        assert_eq!(broken(&trace(&witness, &statement).values, &statement), []);
        statement.reveal = [1; 32];
        assert_eq!(broken(&trace(&witness, &statement).values, &statement), [], "whatever the secret");
        statement.not_before -= 1;
        assert_eq!(broken(&trace(&witness, &statement).values, &statement), [checked], "and not a block sooner");
        // Heights are compared as whole numbers of 64 bits, either side of where their halves meet.
        let at = |height: u64, not_before: u64| {
            let (witness, mut statement) = spend(|witness| {
                refund(witness);
                witness.inputs[1].lock.as_mut().unwrap().height = height;
            });
            statement.not_before = not_before;
            broken(&trace(&witness, &statement).values, &statement)
        };
        assert_eq!(at((1 << 32) - 1, 1 << 32), []);
        assert_eq!(at(1 << 32, (1 << 32) - 1), [checked]);
        assert_eq!(at(u64::MAX, u64::MAX), []);
        assert_eq!(at(u64::MAX, 0), [checked]);
        // Only the lock's refund owner takes it.
        let (values, statement) = traced(|witness| {
            refund(witness);
            witness.inputs[1].lock.as_mut().unwrap().refund = [1; 64];
        });
        assert_eq!(broken(&values, &statement), [tagged]);
    }

    #[test]
    fn a_note_with_no_lock_has_no_second_nullifier() {
        // A lock of zeros is no lock to the commitment. Spent as one, the note's nullifier would come from `r`.
        let zeros = Lock { hash: [0; 32], height: 0, refund: [0; 64], with: LockHash::Sha256 };
        let (plain, locked) = (spend(|_| ()).1, spend(|witness| witness.inputs[1].lock = Some(zeros.clone())).1);
        assert_eq!(plain.anchor, locked.anchor);
        assert_ne!(plain.nullifiers[1], locked.nullifiers[1]);
        let (values, statement) = traced(|witness| witness.inputs[1].lock = Some(zeros.clone()));
        assert_eq!(broken(&values, &statement), [input(1, 2) - 1], "no secret has a hash of zeros");
        let (values, statement) = traced(|witness| {
            (witness.inputs[1].lock, witness.inputs[1].paid_to) = (Some(zeros.clone()), Some(owner(witness, 30)));
        });
        assert_eq!(broken(&values, &statement), [input(1, 1) - 1], "and no owner tag is zeros");
    }

    #[test]
    fn each_hash_takes_up_the_one_before() {
        // Two traces joined between permutations: all that is wrong is the join, and the root of the first input,
        // whose path has the second's commitment as it was.
        let (a, _) = traced(|_| ());
        let joined = |tweak: &dyn Fn(&mut Witness), at: usize| {
            let (b, statement) = traced(tweak);
            broken(&[&a[..at * at::WIDTH], &b[at * at::WIDTH..]].concat(), &statement)
        };
        let root = input(1, 0) - 1;
        let rows = joined(&|witness| witness.inputs[1].rho = [1; 64], input(1, 4));
        assert_eq!(rows, [root, input(1, 4) - 1], "one rho in the nullifier and the commitment");
        let rows = joined(&|witness| witness.inputs[1].r = [1; 64], input(1, 4));
        assert_eq!(rows, [root, input(1, 4) - 1], "inner is one value throughout");
        let more = |witness: &mut Witness| (witness.inputs[1].value, witness.outputs[1].value) = (70_001, 1_000_001);
        assert_eq!(joined(&more, input(1, 6)), [root, input(1, 6) - 1], "the commitment is the leaf");
        let rows = joined(&|witness| witness.inputs[1].r = [1; 64], input(1, 14));
        assert_eq!(rows, [root, input(1, 14) - 1], "a node and its parent");
        let rows = joined(&|witness| witness.outputs[0].inner = [1; 64], output(0, 1));
        assert_eq!(rows, [output(0, 1) - 1], "an output's two blocks");
    }

    #[test]
    fn the_commitment_absorbs_the_inner_that_was_hashed() {
        let (honest, statement) = traced(|_| ());
        let (other, _) = traced(|witness| witness.inputs[1].r = [1; 64]);
        // The other note's commitment and tree, with the honest `inner` kept beside them.
        let values = with(&honest, &other, input(1, 4)..input(2, 0), at::INNER_IS..at::LOCK);
        let rows: Vec<usize> = (input(1, 4)..input(1, 5)).chain([input(2, 0) - 1]).collect();
        assert_eq!(broken(&values, &statement), rows, "in both blocks, and it is not the note in the tree");
    }

    #[test]
    fn the_nullifier_has_the_key_the_owner_tag_binds() {
        let (honest, mut statement) = traced(|_| ());
        let (other, theirs) = traced(|witness| witness.nk = [1; 64]);
        statement.nullifiers[1] = theirs.nullifiers[1];
        // The other key's nullifier, with what is the same on every row kept: `inner`, the key and the tag's state.
        let nf = input(1, 3)..input(1, 4);
        let values = with(&honest, &other, nf.clone(), at::INNER_IS..at::SET);
        assert_eq!(broken(&values, &statement), nf.collect::<Vec<_>>());
    }

    #[test]
    fn an_owner_tag_binds_its_enroll_secret() {
        let (honest, statement) = traced(|_| ());
        let (other, _) = traced(|witness| witness.enroll_cm = [1; 64]);
        // The second input under another enroll secret: its owner tag ends on another state, as another wallet's.
        let values = with(&honest, &other, input(1, 0)..input(2, 0), at::NK..at::SET);
        let rows: Vec<usize> = (input(1, 0)..input(1, 1) - 1).chain([input(2, 0) - 1]).collect();
        assert_eq!(broken(&values, &statement), rows);
    }

    #[test]
    fn every_input_is_one_wallets() {
        let (honest, statement) = traced(|_| ());
        let (other, _) = traced(|witness| witness.slh_dsa = [1; 64]);
        // The second input as another wallet's, whose owner tag ends on another state.
        let values = with(&honest, &other, input(1, 0)..input(2, 0), at::NK..at::SET);
        let rows: Vec<usize> = (input(1, 0)..input(1, 1) - 1).chain([input(2, 0) - 1]).collect();
        assert_eq!(broken(&values, &statement), rows);
    }

    #[test]
    fn the_witness_cannot_be_bent() {
        let (values, statement) = traced(|_| ());
        let bent = |row: usize, column: usize, to: u8| {
            let mut values = values.clone();
            values[row * at::WIDTH + column] = Goldilocks::from_u8(to);
            broken(&values, &statement)
        };
        let flipped = |row: usize, bit: usize| {
            let column = at::BLOCK + bit;
            bent(row, column, 1 - u8::from(values[row * at::WIDTH + column] == Goldilocks::ONE))
        };
        let (inner, nf, cm, node) = (input(0, 1), input(0, 3), input(0, 4), input(0, 6));
        assert_eq!(bent(node + 5, at::BLOCK + 700, 2), [node + 5], "a block is bits");
        assert_eq!(flipped(node + 5, 0), [node + 5], "and is what is hashed");
        assert_eq!(flipped(nf + 5, 3), [nf + 5], "in the nullifier");
        assert_eq!(flipped(5, 8 * 3), [5], "in nk_cm, which hashes the one key");
        assert_eq!(bent(50, at::NK_CM, 0), [49, 50], "and is the one the owner tag absorbs");
        assert_eq!(flipped(NUM_ROUNDS + 5, 8 * 3), [NUM_ROUNDS + 5], "in the owner tag");
        assert_eq!(flipped(LATE, 8 * 11), [LATE - 1, LATE], "whose fixed bytes are the hash's");
        assert_eq!(flipped(input(1, 0) + 5, 8 * 12), [input(1, 0) + 5], "and whose index is what is hashed");
        assert_eq!(flipped(inner + 5, 8 * 3), [inner + 5], "in inner");
        assert_eq!(flipped(inner, 8 * 3), [inner - 1, inner], "which begins with the owner tag");
        assert_eq!(flipped(inner + 24, 8 * 50), [inner + 23, inner + 24], "and has no lock");
        assert_eq!(bent(inner + 23, at::SHA, 1), [inner + 22, inner + 23], "which it cannot be spent as having");
        assert_eq!(bent(nf + 3, at::BY_R, 1), [nf + 3], "to pick its nullifier's key");
        assert_eq!(flipped(cm + 5, 8 * 2), [cm + 5], "in the commitment");
        assert_eq!(flipped(cm, 8 * 2), [cm - 1, cm], "whose value is the one counted");
        assert_eq!(flipped(cm + 24, 8 * 9), [cm + 23, cm + 24], "whose fixed bytes are the hash's");
        assert_eq!(flipped(cm + 23, 8 * 20), [cm + 23], "on the output of its first block");
        assert_eq!(bent(node, at::RIGHT, 1), [node - 1], "the side picks the child");
        assert_eq!(bent(node, at::RIGHT, 2), [node - 1, node], "and is a bit");
        assert_eq!(bent(nf + 3, at::VALUED, 0), [nf + 2, nf + 3], "a note has a value or has none");
        assert_eq!(bent(input(1, 0) - 1, at::VALUED, 0), [input(1, 0) - 2], "up to its root");
        assert_eq!(bent(cm - 1, at::SET, 0), [cm - 1], "as its value says");
        assert_eq!(bent(50, at::NK, 0), [49, 50], "one key on every row");
        assert_eq!(bent(50, at::STATE, 0), [49, 50], "and one state");
        assert_eq!(bent(50, at::SUM, 1), [49, 50], "the sums start at nothing");
        assert_eq!(flipped(output(1, 0), 8 * 2), [output(1, 0)], "an output's value is the one counted");
        assert_eq!(flipped(output(1, 0) + 5, 8 * 13), [output(1, 0) + 5], "its rho the one it must have");
        assert_eq!(flipped(output(1, 1), 8 * 9), [output(1, 1) - 1, output(1, 1)], "its bytes the hash's");
    }
}

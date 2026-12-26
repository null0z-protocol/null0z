//! What a call of a private contract changes at one of the contract's two places: the coin's spec, "Private
//! contracts".
//!
//! At a place a note of the contract may come in, one may go on, or both. The caller says which, and what is said is
//! held to:
//!
//! - a note taken by the rule has a rule's lock, the owner worked out from the contract's program and key and the
//!   state before, and the program said yes;
//! - a note that goes on has a rule's lock, that of the note taken here, or else of the one taken at the other place
//!   if one is, so that no call changes to whom its notes go back; both its `inner` and `inner2` worked out from the
//!   program, the key and the state after; and two seals that hold what opens it.
//!
//! The part gives the program's list what lies at the place, with zeros where nothing does. [`Caller`] gives it who
//! calls.

use alloc::vec::Vec;
use core::hint::black_box;

use super::lock::{BYTES, any, same};
use super::merkle::DIGEST;
use super::{Gadget, choose, some};
use crate::circuit::{Builder, Circuit, Wire};

/// Words of a contract's state.
pub const STATE: usize = 16;

/// Words of a lock.
const LOCK: usize = BYTES.div_ceil(8);

/// Words of what the seal under the contract's key holds: the state, the value, the amount, the asset, `r` and the
/// lock.
pub const KEYED: usize = STATE + 2 + 2 * DIGEST + LOCK;

/// Words of the seal for whom the note goes back to: its owner, the value, the amount, the asset, `r`, from which
/// height it does, and zeros.
pub const BACK: usize = 4 * DIGEST;

/// Words of a place's two seals.
pub const SEALED: usize = KEYED + BACK;

/// Words a place gives the program's list: the states, whether a note is taken, its value and its amount, whether one
/// goes on, then the way back's height and person.
pub const LISTED: usize = 2 * STATE + 4 + 1 + DIGEST;

/// What one place's part is given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Called {
    /// The lock of the note that comes in here.
    pub lock: [u64; LOCK],
    /// Its owner, and the owner worked out.
    pub owners: [[u64; DIGEST]; 2],
    /// Its value and its amount.
    pub held: [u64; 2],
    /// The state before.
    pub state: [u64; STATE],
    /// Whether the note that comes in is taken by the rule (bit 0) and whether one goes on (bit 1).
    pub which: u64,
    /// The program's first number at its end: 1 is a yes.
    pub yes: u64,
    /// `inner` and `inner2` of the note made here.
    pub inners: [[u64; DIGEST]; 2],
    /// The same worked out.
    pub worked: [[u64; DIGEST]; 2],
    /// What the seals are to hold.
    pub opening: [u64; SEALED],
    /// The pads.
    pub pads: [u64; SEALED],
    /// The seals, which are public.
    pub seals: [u64; SEALED],
    /// The lock of the note that comes in at the other place.
    pub other: [u64; LOCK],
    /// Whether the rule takes that one (bit 0).
    pub beside: u64,
}

impl Called {
    /// What the part gives the list.
    #[must_use]
    pub fn listed(&self) -> [u64; LISTED] {
        let (taken, goes) = (black_box(self.which & 1), black_box(self.which >> 1 & 1));
        let next = &self.opening[KEYED - LOCK..KEYED];
        let back = |at: usize| choose(goes.wrapping_neg(), next[at], self.lock[at]);
        let back: [u64; 1 + DIGEST] = core::array::from_fn(|at| back(4 + at));
        let there = |there: u64, words: &[u64]| -> Vec<u64> {
            words.iter().map(|word| word * there).collect()
        };
        let list = [
            there(taken, &self.state),
            there(goes, &self.opening[..STATE]),
            alloc::vec![taken],
            there(taken, &self.held),
            alloc::vec![goes],
            there(taken | goes, &back),
        ];
        let mut list = list.into_iter().flatten();
        core::array::from_fn(|_| list.next().expect("the list's words"))
    }
}

/// Whether a lock is of a rule's kind, with nothing after its last byte.
fn ruled(c: &mut Builder, lock: &[Wire]) -> Wire {
    let kind = &lock[8 * (BYTES - 1)..];
    let (both, more) = (c.and(kind[0], kind[1]), any(c, &kind[2..]));
    let no_more = c.not(more);
    c.and(both, no_more)
}

impl Gadget for Called {
    /// The lock, the two owners, what the note holds, the state before, the caller's word, the program's, the two
    /// inners made and worked out, what the seals are to hold, the pads, the seals, then the other place's lock and
    /// its caller's word.
    const INPUT_WORDS: usize = 2 * LOCK + 2 * DIGEST + 2 + STATE + 3 + 4 * DIGEST + 3 * SEALED;

    /// Whether the call is refused, which the caller's wiring fixes to zero, and what the list is given.
    type Output = (u64, [u64; LISTED]);

    fn circuit() -> Circuit {
        let (two, sealed) = (2 * 64 * DIGEST, 64 * SEALED);
        let mut c = Builder::new(
            &[
                64 * LOCK,
                two,
                128,
                64 * STATE,
                64,
                64,
                two,
                two,
                sealed,
                sealed,
                sealed,
                64 * LOCK,
                64,
            ],
            &[1, 64 * LISTED],
        );
        let port = |c: &Builder, at: usize| c.input(at).to_vec();
        let (lock, owners, held, before) = (port(&c, 0), port(&c, 1), port(&c, 2), port(&c, 3));
        let (taken, goes) = (c.input(4)[0], c.input(4)[1]);
        let opening = port(&c, 8);
        let after = &opening[..64 * STATE];
        let next = &opening[64 * (KEYED - LOCK)..64 * KEYED];

        // Taken: a rule's note, this contract's, with its program's yes.
        let (owner, one) = (owners.split_at(64 * DIGEST), c.literal(1, 64));
        let (its, yes) = (same(&mut c, owner.0, owner.1), port(&c, 5));
        let (kind, yes) = (ruled(&mut c, &lock), same(&mut c, &yes, &one));
        let both = c.and(kind, its);
        let good = c.and(both, yes);
        let bad = c.not(good);
        let not_taken = c.and(taken, bad);

        // Goes on: under a rule's lock, as worked out, its seals true.
        let (made, worked) = (port(&c, 6), port(&c, 7));
        let (pads, seals) = (port(&c, 9), port(&c, 10));
        let (kind, its) = (ruled(&mut c, next), same(&mut c, &made, &worked));
        let shown = c.xor_word(&pads, &seals);
        let open = same(&mut c, &shown, &opening);
        let both = c.and(kind, its);
        let good = c.and(both, open);
        let bad = c.not(good);
        let not_on = c.and(goes, bad);

        // The way back is carried over: that of the note taken here, or else of the one taken beside it.
        let (other, beside) = (port(&c, 11), c.input(12)[0]);
        let from: Vec<Wire> = (lock.iter().zip(&other))
            .map(|(&own, &other)| c.mux(taken, own, other))
            .collect();
        let (kept, any_taken) = (same(&mut c, &from, next), c.or(taken, beside));
        let (through, another) = (c.and(any_taken, goes), c.not(kept));
        let changed = c.and(through, another);
        let refused = any(&mut c, &[not_taken, not_on, changed]);
        c.output(0, 0, refused);

        // The list: what is there, and the way back of the note that goes on, or else of the one taken.
        let way = 256..256 + 64 * (1 + DIGEST);
        let back: Vec<Wire> = (way.clone().zip(way))
            .map(|(old, new)| {
                let old = c.and(taken, lock[old]);
                c.mux(goes, next[new], old)
            })
            .collect();
        let flag = |bit: Wire| (0..64).map(move |at| if at == 0 { bit } else { Wire::ZERO });
        let given = |c: &mut Builder, there: Wire, bits: &[Wire]| -> Vec<Wire> {
            bits.iter().map(|&bit| c.and(there, bit)).collect()
        };
        let list = [
            given(&mut c, taken, &before),
            given(&mut c, goes, after),
            flag(taken).collect(),
            given(&mut c, taken, &held),
            flag(goes).collect(),
            back,
        ];
        for (bit, &wire) in list.iter().flatten().enumerate() {
            c.output(1, bit, wire);
        }
        c.finish()
    }

    fn write_input(&self, words: &mut [u64]) {
        let all = self
            .lock
            .iter()
            .chain(self.owners.as_flattened())
            .chain(&self.held)
            .chain(&self.state)
            .chain([&self.which, &self.yes])
            .chain(self.inners.as_flattened())
            .chain(self.worked.as_flattened())
            .chain(&self.opening)
            .chain(&self.pads)
            .chain(&self.seals)
            .chain(&self.other)
            .chain([&self.beside]);
        words
            .iter_mut()
            .zip(all)
            .for_each(|(word, &value)| *word = value);
    }

    fn decode_output(words: &[u64]) -> Self::Output {
        (words[0], core::array::from_fn(|at| words[1 + at]))
    }

    fn write_output(output: &Self::Output, words: &mut [u64]) {
        words[0] = output.0;
        words[1..].copy_from_slice(&output.1);
    }
}

/// Who calls: the owner of the note beside the contract's, if it holds something, bears no lock and is the
/// spender's, as the payment's signature then says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Caller {
    /// The spender's owner tag at that note.
    pub spender: [u64; DIGEST],
    /// The note's owner.
    pub owner: [u64; DIGEST],
    /// The note's value and its amount.
    pub held: [u64; 2],
    /// The note's lock.
    pub lock: [u64; LOCK],
}

impl Caller {
    /// Who calls, or zeros.
    #[must_use]
    pub fn tag(&self) -> [u64; DIGEST] {
        let tags = self.spender.iter().zip(&self.owner);
        let differs = tags.fold(0, |differs, (a, b)| differs | a ^ b);
        let locked = self.lock.iter().fold(0, |any, word| any | word);
        let known = !some(differs) & some(self.held[0] | self.held[1]) & !some(locked);
        self.spender.map(|word| word & known)
    }
}

impl Gadget for Caller {
    /// The two tags, what the note holds, its lock.
    const INPUT_WORDS: usize = 2 * DIGEST + 2 + LOCK;

    /// The caller's tag, or zeros.
    type Output = [u64; DIGEST];

    fn circuit() -> Circuit {
        let tag = 64 * DIGEST;
        let mut c = Builder::new(&[tag, tag, 128, 64 * LOCK], &[tag]);
        let port = |c: &Builder, at: usize| c.input(at).to_vec();
        let (spender, owner, held, lock) = (port(&c, 0), port(&c, 1), port(&c, 2), port(&c, 3));
        let (its, holds, locked) = (
            same(&mut c, &spender, &owner),
            any(&mut c, &held),
            any(&mut c, &lock),
        );
        let open = c.not(locked);
        let both = c.and(its, holds);
        let known = c.and(both, open);
        for (bit, &wire) in spender.iter().enumerate() {
            c.and_output(0, bit, wire, known);
        }
        c.finish()
    }

    fn write_input(&self, words: &mut [u64]) {
        let tags = self.spender.iter().chain(&self.owner);
        let all = tags.chain(&self.held).chain(&self.lock);
        words
            .iter_mut()
            .zip(all)
            .for_each(|(word, &value)| *word = value);
    }

    fn decode_output(words: &[u64]) -> Self::Output {
        core::array::from_fn(|at| words[at])
    }

    fn write_output(output: &Self::Output, words: &mut [u64]) {
        words.copy_from_slice(output);
    }
}

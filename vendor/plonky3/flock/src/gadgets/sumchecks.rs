//! A hidden proof's three sumchecks as one circuit, each handing the next what it leaves (`hidden::checked` up
//! to the opening; the coin's `docs/recursion.md`, "The sumchecks joined").
//!
//! The transcript is one from end to end. Where a piece ends on values bound and the next begins by binding
//! its header, the next state is the hash of all of it:
//!
//! ```text
//!     state = SHAKE256(what is bound before, the zerocheck's header)                    the zerocheck's first
//!     state = SHAKE256(state, the evaluations, the linear check's header, the point,
//!                      the evaluations)                                                 the linear check's
//! ```
//!
//! The mask starts from the state the linear check ends in, three of its lanes left.
//!
//! What a piece leaves is the next one's: the zerocheck's evaluations are the linear check's claims; its
//! weights and what it leaves of its claim are the mask's.
//!
//! Left free: what is bound before (the statement's seed and the commitment), the two headers, and each
//! piece's own messages. The linear check's header holds the digest of the proven circuit's links, which carry
//! what a payment makes public.

use alloc::vec::Vec;
use core::ops::Range;

use super::Gadget;
use super::keccak_rounds::KeccakRounds;
use super::layout::{Layout, Rows, Run};
use super::lincheck::{self, Lincheck};
use super::mask::{self, Mask};
use super::merkle::DIGEST;
use super::rounds::{Hold, LIMBS};
use super::sponge::{self, Kept, PIECES};
use super::zerocheck::{self, Zerocheck};
use crate::Witness;
use crate::circuit::{Circuit, Part};
use crate::wiring::Link;

/// The sumchecks' shape.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sumchecks {
    /// The variables past the skip: the zerocheck's rounds.
    pub variables: usize,
    /// The linear check's rounds: a block's slots and an instance's words.
    pub rounds: usize,
    /// The coordinates the linear check draws for the public words and for the links.
    pub drawn: [usize; 2],
    /// The words bound before the zerocheck's header.
    pub bound: usize,
    /// The words of the zerocheck's header and of the linear check's.
    pub headers: [usize; 2],
    /// Whether the proof is a hidden one: a mask follows, and takes what the zerocheck leaves of its claim.
    /// Without one the zerocheck leaves nothing.
    pub masked: bool,
}

/// The runs: each piece's, then the two joining hashes' permutations and messages.
pub(super) struct Runs {
    zerocheck: zerocheck::Runs,
    lincheck: lincheck::Runs,
    mask: Option<mask::Runs>,
    pieces: Run,
    held: [Run; 2],
}

impl Sumchecks {
    /// The zerocheck: its first draw takes a new state.
    const fn zerocheck(&self) -> Zerocheck {
        Zerocheck {
            rounds: self.variables,
            left: DIGEST,
        }
    }

    /// The linear check: as the zerocheck.
    const fn lincheck(&self) -> Lincheck {
        Lincheck {
            rounds: self.rounds,
            ports: self.drawn[0],
            wires: self.drawn[1],
            left: DIGEST,
        }
    }

    /// The mask: the linear check's last draw leaves three lanes.
    const fn mask(&self) -> Mask {
        let values = self.zerocheck().values();
        let rounds = (4 * LIMBS * values).next_power_of_two().trailing_zeros() as usize;
        Mask {
            rounds,
            values,
            left: DIGEST - LIMBS,
        }
    }

    /// The bytes each joining hash takes.
    fn bytes(&self) -> [Vec<usize>; 2] {
        let evals = 8 * LIMBS * 3;
        [
            alloc::vec![8 * self.bound, 8 * self.headers[0]],
            alloc::vec![
                8 * DIGEST,
                evals,
                8 * self.headers[1],
                8 * LIMBS * (1 + self.variables),
                evals
            ],
        ]
    }

    /// A run of each kind in a layout.
    ///
    /// # Panics
    ///
    /// As each piece's.
    pub(super) fn take(&self, layout: &mut Layout) -> Runs {
        let bytes = self.bytes();
        let blocks: usize = bytes.iter().map(|bytes| sponge::blocks_plain(bytes)).sum();
        Runs {
            zerocheck: self.zerocheck().take(layout),
            lincheck: self.lincheck().take(layout),
            mask: self.masked.then(|| self.mask().take(layout)),
            pieces: layout.take("keccak", KeccakRounds::circuit, PIECES * blocks),
            held: [0, 1].map(|at| layout.take("hold", Hold::circuit, sponge::held(&bytes[at]))),
        }
    }

    /// A layout of the sumchecks alone, and their runs in it.
    fn alone(&self) -> (Layout, Runs) {
        let mut layout = Layout::default();
        let runs = self.take(&mut layout);
        (layout, runs)
    }

    /// The circuit of the sumchecks alone.
    ///
    /// # Panics
    ///
    /// As [`Sumchecks::take`].
    #[must_use]
    pub fn circuit(&self) -> Circuit {
        self.alone().0.circuit()
    }

    /// Where the free values are, in [`Sumchecks::circuit`].
    ///
    /// # Panics
    ///
    /// The circuit is not [`Sumchecks::circuit`]'s.
    #[must_use]
    pub fn words(&self, circuit: &Circuit) -> Words {
        let (layout, runs) = self.alone();
        self.words_at(&layout, circuit, &runs).0
    }

    /// [`Sumchecks::words`] of sumchecks whose runs in a layout are `runs`; and each joining hash's state
    /// after, with the parts it takes.
    pub(super) fn words_at(
        &self,
        layout: &Layout,
        circuit: &Circuit,
        runs: &Runs,
    ) -> (Words, [(usize, Vec<Vec<usize>>); 2]) {
        let (bytes, pieces) = (self.bytes(), layout.part(circuit, runs.pieces));
        let held = runs.held.map(|run| layout.part(circuit, run));
        let join = |at: usize| {
            let kept = Self::kept(&pieces, &held, &bytes, at);
            let parts = (0..bytes[at].len())
                .map(|part| kept.part(&bytes[at], part))
                .collect::<Vec<_>>();
            (kept.output(&bytes[at]).start, parts)
        };
        let joins = [join(0), join(1)];
        let words = Words {
            bound: joins[0].1[0].clone(),
            headers: [joins[0].1[1].clone(), joins[1].1[2].clone()],
            zerocheck: self.zerocheck().words_at(layout, circuit, &runs.zerocheck),
            lincheck: self.lincheck().words_at(layout, circuit, &runs.lincheck),
            mask: runs
                .mask
                .as_ref()
                .map(|runs| self.mask().words_at(layout, circuit, runs)),
        };
        (words, joins)
    }

    /// The place of joining hash `at`.
    fn kept<'a>(
        pieces: &'a Part,
        held: &'a [Part; 2],
        bytes: &[Vec<usize>; 2],
        at: usize,
    ) -> Kept<'a> {
        let first = if at == 0 {
            0
        } else {
            PIECES * sponge::blocks_plain(&bytes[0])
        };
        Kept {
            pieces,
            first,
            held: &held[at],
            copy: 0,
        }
    }

    /// The links of the sumchecks alone, an instance at `slot` of a block.
    ///
    /// # Panics
    ///
    /// The circuit is not [`Sumchecks::circuit`]'s.
    #[must_use]
    pub fn links(&self, circuit: &Circuit, slot: usize) -> Vec<Link> {
        let (layout, runs) = self.alone();
        self.links_at(&layout, circuit, &runs, slot)
    }

    /// [`Sumchecks::links`] of sumchecks whose runs in a layout are `runs`.
    pub(super) fn links_at(
        &self,
        layout: &Layout,
        circuit: &Circuit,
        runs: &Runs,
        slot: usize,
    ) -> Vec<Link> {
        let (free, joins) = self.words_at(layout, circuit, runs);
        let (bytes, pieces) = (self.bytes(), layout.part(circuit, runs.pieces));
        let held = runs.held.map(|run| layout.part(circuit, run));
        let mut links = self
            .zerocheck()
            .links_at(layout, circuit, &runs.zerocheck, slot);
        links.extend(
            self.lincheck()
                .links_at(layout, circuit, &runs.lincheck, slot),
        );
        if let Some(runs) = &runs.mask {
            links.extend(self.mask().links_at(layout, circuit, runs, slot));
        }
        for at in 0..2 {
            links.extend(sponge::links_kept(
                &Self::kept(&pieces, &held, &bytes, at),
                &bytes[at],
                slot,
            ));
        }
        let mut same = |a: &[usize], b: &[usize]| {
            assert_eq!(a.len(), b.len(), "the same words");
            links.extend(
                a.iter()
                    .zip(b)
                    .map(|(&a, &b)| Link::equal((slot, a), (slot, b))),
            );
        };
        let list = |of: &Range<usize>| of.clone().collect::<Vec<_>>();
        let (zero, linear) = (&free.zerocheck, &free.lincheck);
        // The zerocheck starts from the first join; the second takes the state it ends in, its evaluations
        // twice and its point between, the skip challenge then the rounds' from the last; the linear check
        // starts from it.
        same(
            &list(&(joins[0].0..joins[0].0 + DIGEST)),
            &list(&zero.start),
        );
        let join = &joins[1].1;
        same(&join[0], &list(&zero.end));
        let point = [&zero.skip].into_iter().chain(zero.challenges.iter().rev());
        for (at, coordinate) in point.enumerate() {
            same(&join[3][LIMBS * at..][..LIMBS], &list(coordinate));
        }
        for (at, eval) in zero.evals.iter().enumerate() {
            for part in [1, 4] {
                same(&join[part][LIMBS * at..][..LIMBS], &list(eval));
            }
            same(&list(&linear.evals[at]), &list(eval));
        }
        same(
            &list(&(joins[1].0..joins[1].0 + DIGEST)),
            &list(&linear.start),
        );
        // The mask starts where the linear check ends, from what the zerocheck leaves; with no mask it
        // leaves nothing.
        if let Some(mask) = &free.mask {
            same(&list(&linear.end), &list(&mask.start[0]));
            same(&list(&zero.left), &list(&mask.start[1]));
            for (of, weight) in zero.weights.iter().zip(&mask.weights) {
                same(&list(of), &list(weight));
            }
        } else {
            links.extend(zero.left.clone().map(|word| Link::fixed((slot, word), 0)));
        }
        links
    }

    /// The witness of the sumchecks alone from what [`Sumchecks::fill`] takes, one instance; and what they
    /// come to.
    ///
    /// # Panics
    ///
    /// As [`Sumchecks::fill`].
    #[must_use]
    pub fn witness(&self, circuit: &Circuit, given: &Given<'_>) -> (Witness, Ran) {
        let ((layout, runs), mut filled) = (self.alone(), Rows::default());
        let ran = self.fill(&runs, &mut filled, given);
        (layout.witness(circuit, &filled), ran)
    }

    /// The copies of each run, into `filled`; and what the sumchecks come to.
    ///
    /// # Panics
    ///
    /// What is given is not of the shape.
    pub(super) fn fill(&self, runs: &Runs, filled: &mut Rows, given: &Given<'_>) -> Ran {
        assert_eq!(
            (
                given.bound.len(),
                given.headers[0].len(),
                given.headers[1].len()
            ),
            (self.bound, self.headers[0], self.headers[1]),
            "the words bound"
        );
        let (piece, parts) = (KeccakRounds::circuit(), self.bytes());
        let bytes = |lanes: &[u64]| -> Vec<u8> {
            lanes.iter().flat_map(|lane| lane.to_le_bytes()).collect()
        };
        let (mut pieces, mut holders) = (Vec::new(), [Vec::new(), Vec::new()]);
        let mut join = |at: usize, message: &[Vec<u8>]| {
            let (permutations, held, out) = sponge::rows_kept(&piece, &parts[at], message);
            pieces.extend(permutations);
            holders[at] = held;
            core::array::from_fn::<u64, DIGEST, _>(|lane| out[lane])
        };
        let state = join(0, &[bytes(given.bound), bytes(given.headers[0])]);
        let zero = self.zerocheck().fill(
            &runs.zerocheck,
            filled,
            &zerocheck::Given {
                state,
                first: given.first,
                rounds: given.zerocheck,
                evals: given.evals,
            },
        );
        let point = [zero.skip]
            .into_iter()
            .chain(zero.challenges.iter().rev().copied());
        let (point, evals) = (point.flatten().collect::<Vec<u64>>(), given.evals.concat());
        let message = [
            bytes(&zero.state),
            bytes(&evals),
            bytes(given.headers[1]),
            bytes(&point),
            bytes(&evals),
        ];
        let state = join(1, &message);
        let linear = self.lincheck().fill(
            &runs.lincheck,
            filled,
            &lincheck::Given {
                state,
                evals: given.evals,
                target: given.target,
                rounds: given.lincheck,
                slices: given.slices,
            },
        );
        let mask = runs.mask.as_ref().map(|runs| {
            let given = mask::Given {
                state: linear.state,
                claim: zero.left,
                weights: &zero.weights,
                cover_sum: given.cover_sum,
                first: given.mask_first,
                rounds: given.mask,
                value: given.value,
            };
            self.mask().fill(runs, filled, &given)
        });
        filled.put_all(runs.pieces, &pieces);
        filled.put_all(runs.held[0], &holders[0]);
        filled.put_all(runs.held[1], &holders[1]);
        Ran {
            zerocheck: zero,
            lincheck: linear,
            mask,
        }
    }
}

/// The words of the sumchecks' free values, and of what they give.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Words {
    /// What is bound before the zerocheck's header.
    pub bound: Vec<usize>,
    /// The zerocheck's header and the linear check's.
    pub headers: [Vec<usize>; 2],
    /// The zerocheck's.
    pub zerocheck: zerocheck::Words,
    /// The linear check's.
    pub lincheck: lincheck::Words,
    /// The mask's, of a hidden proof.
    pub mask: Option<mask::Words>,
}

/// What a hidden proof carries before its opening, with what its transcript binds first.
#[derive(Clone, Copy, Debug)]
pub struct Given<'a> {
    /// What is bound before the zerocheck's header.
    pub bound: &'a [u64],
    /// The zerocheck's header and the linear check's.
    pub headers: [&'a [u64]; 2],
    /// The zerocheck's first round's values.
    pub first: &'a [[u64; LIMBS]],
    /// Each of its rounds' two coefficients.
    pub zerocheck: &'a [[[u64; LIMBS]; 2]],
    /// Its three evaluations.
    pub evals: [[u64; LIMBS]; 3],
    /// What the public words and the links' constants come to, as told.
    pub target: [u64; LIMBS],
    /// Each of the linear check's rounds' messages.
    pub lincheck: &'a [[[u64; LIMBS]; 2]],
    /// Its slices.
    pub slices: &'a [[u64; LIMBS]],
    /// The cover's sum.
    pub cover_sum: [u64; LIMBS],
    /// The mask's first round at infinity.
    pub mask_first: [u64; LIMBS],
    /// Its later rounds.
    pub mask: &'a [[[u64; LIMBS]; 2]],
    /// The region's extension at the mask's point.
    pub value: [u64; LIMBS],
}

/// What the sumchecks come to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ran {
    /// The zerocheck's.
    pub zerocheck: zerocheck::Ran,
    /// The linear check's.
    pub lincheck: lincheck::Ran,
    /// The mask's, of a hidden proof.
    pub mask: Option<mask::Ran>,
}

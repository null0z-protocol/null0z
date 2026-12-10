//! Gadgets joined in one circuit: each takes a run of copies of the kinds it needs, a kind shared by all that
//! use it (the coin's `docs/recursion.md`, "One layout for the opening").
//!
//! A composite circuit is kinds in order of size, each a power of two of copies. A gadget made to be joined
//! says which kinds it needs and how many copies of each ([`Layout::take`]); it is given the copy its run
//! starts at, and reads its words through a part that starts there ([`Layout::part`]). The witness is filled
//! the same way, a kind's copies as their input words in the order they were taken ([`Rows`]).

use alloc::string::String;
use alloc::vec::Vec;

use super::Gadget;
use crate::Witness;
use crate::circuit::{Circuit, Part};
use crate::wiring::{Link, Wiring};

/// A run taken: the kind, and its first copy.
pub(super) type Run = (usize, usize);

/// The kinds taken so far: each one's name, circuit and copies.
#[derive(Clone, Debug, Default)]
pub(super) struct Layout(Vec<(String, Circuit, usize)>);

impl Layout {
    /// A run of `copies` copies of the kind named `name`, which is `circuit`'s wherever the name is used.
    pub(super) fn take(
        &mut self,
        name: &str,
        circuit: impl FnOnce() -> Circuit,
        copies: usize,
    ) -> Run {
        let made = circuit();
        let kind = self
            .0
            .iter()
            .position(|(of, ..)| of == name)
            .unwrap_or_else(|| {
                self.0.push((name.into(), made.clone(), 0));
                self.0.len() - 1
            });
        let size =
            |circuit: &Circuit| (circuit.k_log(), circuit.num_ands(), circuit.n_input_words());
        assert_eq!(
            size(&self.0[kind].1),
            size(&made),
            "two circuits named {name}"
        );
        self.0[kind].2 += copies;
        (kind, self.0[kind].2 - copies)
    }

    /// Each kind and its copies as a power of two, largest first as a composite wants them, and where each
    /// kind came to stand.
    fn order(&self) -> (Vec<(Circuit, usize)>, Vec<usize>) {
        let log = |kind: usize| self.0[kind].2.max(1).next_power_of_two().ilog2() as usize;
        let mut order: Vec<usize> = (0..self.0.len()).collect();
        order.sort_by_key(|&kind| core::cmp::Reverse(self.0[kind].1.k_log() + log(kind)));
        let mut at = alloc::vec![0; order.len()];
        for (place, &kind) in order.iter().enumerate() {
            at[kind] = place;
        }
        (
            order
                .iter()
                .map(|&kind| (self.0[kind].1.clone(), log(kind)))
                .collect(),
            at,
        )
    }

    /// The circuit of all that was taken.
    pub(super) fn circuit(&self) -> Circuit {
        Circuit::composite(self.order().0)
    }

    #[cfg(test)]
    pub(super) fn named(&self, circuit: &Circuit, word: usize) -> (String, usize, usize) {
        let place = self.order().1;
        for (kind, (name, of, copies)) in self.0.iter().enumerate() {
            let (part, words) = (&circuit.parts()[place[kind]], 1usize << (of.k_log() - 6));
            let first = part.word(0, 0);
            if (first..first + (words << part.log_copies())).contains(&word) {
                return (
                    alloc::format!("{name} ({copies} copies)"),
                    (word - first) / words,
                    (word - first) % words,
                );
            }
        }
        (String::new(), 0, 0)
    }

    /// The part of `circuit`, which is this layout's, that starts at a run.
    pub(super) fn part(&self, circuit: &Circuit, (kind, first): Run) -> Part {
        circuit.parts()[self.order().1[kind]].from(first)
    }

    /// The witness of `circuit`, which is this layout's, one instance, from each kind's rows.
    ///
    /// # Panics
    ///
    /// A kind has more rows than its copies.
    pub(super) fn witness(&self, circuit: &Circuit, rows: &Rows) -> Witness {
        let place = self.order().1;
        let mut made: Vec<Option<Witness>> = (0..self.0.len())
            .map(|kind| {
                // A kind none of whose copies is used is all padding: its inputs are zero.
                let (part, none) = (&circuit.parts()[place[kind]], Vec::new());
                let rows = rows.0.get(kind).unwrap_or(&none);
                let padding = rows.first().cloned().unwrap_or_default();
                let made = Witness::generate(
                    part.kind(),
                    part.log_copies(),
                    rows,
                    &padding,
                    |row, words| {
                        words[..row.len()].copy_from_slice(row);
                    },
                );
                Some(made)
            })
            .collect();
        let ordered: Vec<Witness> = (0..self.0.len())
            .map(|at| {
                let kind = place.iter().position(|&of| of == at).expect("a part");
                made[kind].take().expect("each part once")
            })
            .collect();
        Witness::composite(circuit, &ordered)
    }
}

/// Each kind's copies as their input words, in the order the runs were taken.
#[derive(Clone, Debug, Default)]
pub(super) struct Rows(Vec<Vec<Vec<u64>>>);

impl Rows {
    /// The copies of a run.
    ///
    /// # Panics
    ///
    /// The run is not the next of its kind.
    pub(super) fn put(&mut self, (kind, first): Run, rows: impl IntoIterator<Item = Vec<u64>>) {
        self.0.resize(self.0.len().max(kind + 1), Vec::new());
        assert_eq!(
            self.0[kind].len(),
            first,
            "runs filled in the order they were taken"
        );
        self.0[kind].extend(rows);
    }

    /// The copies of a run of a gadget's.
    pub(super) fn put_all<G: Gadget>(&mut self, run: Run, rows: &[G]) {
        self.put(run, rows.iter().map(Gadget::input_words));
    }
}

/// A layout dealt over a block of instances: the prover keeps a challenge-field element or two for every bit
/// of an instance, so a great circuit is a small one repeated, each kind's copies dealt over the instances in
/// order and the links crossing them. A word of the whole circuit is an instance and a word in it.
#[derive(Clone, Debug)]
pub struct Dealt {
    /// The circuit of one instance.
    circuit: Circuit,
    /// The block's instances, as a power of two.
    log_block: usize,
    /// Each kind: its first word in the whole circuit, a copy's words, its copies there, its copies in an
    /// instance as a power of two, and its part of the instance's circuit.
    kinds: Vec<[usize; 5]>,
}

impl Layout {
    /// The layout dealt over `2^log_block` instances.
    pub(super) fn deal(&self, log_block: usize) -> Dealt {
        let (whole, place) = (self.circuit(), self.order().1);
        let log = |kind: usize| {
            whole.parts()[place[kind]]
                .log_copies()
                .saturating_sub(log_block)
        };
        let mut order: Vec<usize> = (0..self.0.len()).collect();
        order.sort_by_key(|&kind| core::cmp::Reverse(self.0[kind].1.k_log() + log(kind)));
        let circuit = Circuit::composite(
            order
                .iter()
                .map(|&kind| (self.0[kind].1.clone(), log(kind)))
                .collect(),
        );
        let kinds = (0..self.0.len())
            .map(|kind| {
                let (part, at) = (
                    &whole.parts()[place[kind]],
                    order.iter().position(|&of| of == kind),
                );
                let words = 1 << (part.kind().k_log() - 6);
                [
                    part.word(0, 0),
                    words,
                    1 << part.log_copies(),
                    log(kind),
                    at.expect("a part"),
                ]
            })
            .collect();
        Dealt {
            circuit,
            log_block,
            kinds,
        }
    }
}

impl Dealt {
    /// The circuit of one instance.
    #[must_use]
    pub const fn circuit(&self) -> &Circuit {
        &self.circuit
    }

    /// The block's instances, as a power of two.
    #[must_use]
    pub const fn log_block(&self) -> usize {
        self.log_block
    }

    /// The instance and the word in it that a word of the whole circuit is.
    fn place(&self, word: usize) -> (usize, usize) {
        let within = |&&[first, words, copies, ..]: &&[usize; 5]| {
            (first..first + words * copies).contains(&word)
        };
        let [first, words, _, log, at] = *self.kinds.iter().find(within).expect("a word of a kind");
        let copy = (word - first) / words;
        (
            copy >> log,
            self.circuit.parts()[at].word(copy & ((1 << log) - 1), (word - first) % words),
        )
    }

    /// The wiring of a block from the links of the whole circuit's one instance.
    ///
    /// # Panics
    ///
    /// A link is not of the whole circuit's first instance.
    #[must_use]
    pub fn wiring(&self, links: Vec<Link>) -> Wiring {
        let dealt = links.into_iter().map(|link| Link {
            words: (link.words.into_iter())
                .map(|(slot, word)| {
                    assert_eq!(slot, 0, "a link of the whole circuit");
                    self.place(word)
                })
                .collect(),
            constant: link.constant,
        });
        Wiring::new(self.log_block, dealt.collect())
    }

    /// The witness of a block from each kind's rows.
    pub(super) fn witness(&self, rows: &Rows) -> Witness {
        let none = Vec::new();
        let ordered: Vec<Witness> = (0..self.kinds.len())
            .map(|at| {
                let kind = self
                    .kinds
                    .iter()
                    .position(|of| of[4] == at)
                    .expect("a part");
                let (part, rows) = (&self.circuit.parts()[at], rows.0.get(kind).unwrap_or(&none));
                let padding = rows.first().cloned().unwrap_or_default();
                Witness::generate(
                    part.kind(),
                    self.log_block + part.log_copies(),
                    rows,
                    &padding,
                    |row, words| {
                        words[..row.len()].copy_from_slice(row);
                    },
                )
            })
            .collect();
        Witness::composite(&self.circuit, &ordered)
    }
}

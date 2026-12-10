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

    /// Each kind: its name, its copies, a copy's bits as a power of two and a copy's products.
    #[cfg(test)]
    pub(super) fn kinds(&self) -> Vec<(String, usize, usize, usize)> {
        let each = self.0.iter();
        each.map(|(name, of, copies)| (name.clone(), *copies, of.k_log(), of.num_ands()))
            .collect()
    }

    /// The kind, the copy and the word in it that a word of the circuit is, for every word asked: for a test to
    /// say what a link joins.
    #[cfg(test)]
    pub(super) fn named(&self, circuit: &Circuit, words: &[usize]) -> Vec<(String, usize, usize)> {
        let place = self.order().1;
        let spans: Vec<(usize, usize, usize)> = (0..self.0.len())
            .map(|kind| {
                let part = &circuit.parts()[place[kind]];
                (
                    part.word(0, 0),
                    1usize << (self.0[kind].1.k_log() - 6),
                    part.log_copies(),
                )
            })
            .collect();
        let each = words.iter().map(|&word| {
            let within = |&(first, words, log): &(usize, usize, usize)| {
                (first..first + (words << log)).contains(&word)
            };
            let kind = spans.iter().position(within).expect("a word of a kind");
            let (first, words, _) = spans[kind];
            (
                self.0[kind].0.clone(),
                (word - first) / words,
                (word - first) % words,
            )
        });
        each.collect()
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
///
/// An instance holds as many copies of a kind as the block needs and no more, in parts of a power of two
/// each: rounded up to one power of two, a kind a little past one would double.
#[derive(Clone, Debug)]
pub struct Dealt {
    /// The circuit of one instance.
    circuit: Circuit,
    /// The block's instances, as a power of two.
    log_block: usize,
    /// Each kind: its first word in the whole circuit, a copy's words, its copies there and its copies in an
    /// instance.
    kinds: Vec<[usize; 4]>,
    /// Each part of the instance's circuit: its kind, the first of the kind's copies in an instance it holds,
    /// and its copies as a power of two.
    parts: Vec<[usize; 3]>,
}

impl Layout {
    /// The layout dealt over `2^log_block` instances.
    pub(super) fn deal(&self, log_block: usize) -> Dealt {
        let (whole, place) = (self.circuit(), self.order().1);
        let held = |kind: usize| self.0[kind].2.max(1).div_ceil(1 << log_block);
        // A kind's copies in an instance are the set bits of their count, the greatest first.
        let mut parts: Vec<[usize; 3]> = (0..self.0.len())
            .flat_map(|kind| {
                let logs = (0..usize::BITS as usize)
                    .rev()
                    .filter(move |log| held(kind) >> log & 1 == 1);
                logs.map(move |log| [kind, held(kind) >> (log + 1) << (log + 1), log])
            })
            .collect();
        parts.sort_by_key(|&[kind, _, log]| core::cmp::Reverse(self.0[kind].1.k_log() + log));
        let circuit = Circuit::composite(
            parts
                .iter()
                .map(|&[kind, _, log]| (self.0[kind].1.clone(), log))
                .collect(),
        );
        let kinds = (0..self.0.len())
            .map(|kind| {
                let part = &whole.parts()[place[kind]];
                [
                    part.word(0, 0),
                    1 << (part.kind().k_log() - 6),
                    1 << part.log_copies(),
                    held(kind),
                ]
            })
            .collect();
        Dealt {
            circuit,
            log_block,
            kinds,
            parts,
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
        let within = |&[first, words, copies, _]: &[usize; 4]| {
            (first..first + words * copies).contains(&word)
        };
        let kind = self
            .kinds
            .iter()
            .position(within)
            .expect("a word of a kind");
        let [first, words, _, held] = self.kinds[kind];
        let copy = (word - first) / words;
        let holds = |&&[of, from, log]: &&[usize; 3]| {
            of == kind && (from..from + (1 << log)).contains(&(copy % held))
        };
        let at = self
            .parts
            .iter()
            .position(|part| holds(&part))
            .expect("a copy of an instance");
        (
            copy / held,
            self.circuit.parts()[at].word(copy % held - self.parts[at][1], (word - first) % words),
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
        let (none, empty) = (Vec::new(), Vec::new());
        let parts = self.parts.iter().zip(self.circuit.parts());
        let made: Vec<Witness> = parts
            .map(|(&[kind, from, log], part)| {
                let (rows, held) = (rows.0.get(kind).unwrap_or(&none), self.kinds[kind][3]);
                // A copy past the kind's rows is the first again.
                let padding = rows.first().unwrap_or(&empty);
                let dealt: Vec<&Vec<u64>> = (0..1usize << self.log_block)
                    .flat_map(|instance| {
                        (0..1usize << log).map(move |copy| instance * held + from + copy)
                    })
                    .map(|copy| rows.get(copy).unwrap_or(padding))
                    .collect();
                Witness::generate(
                    part.kind(),
                    self.log_block + log,
                    &dealt,
                    &padding,
                    |row, words| {
                        words[..row.len()].copy_from_slice(row);
                    },
                )
            })
            .collect();
        Witness::composite(&self.circuit, &made)
    }
}

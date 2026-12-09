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
        let kind = self
            .0
            .iter()
            .position(|(of, ..)| of == name)
            .unwrap_or_else(|| {
                self.0.push((name.into(), circuit(), 0));
                self.0.len() - 1
            });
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

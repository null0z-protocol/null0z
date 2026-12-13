//! A merge: the verifiers of several hidden proofs as one circuit, a proof of which stands for them all (the
//! coin's `docs/recursion.md`, "Several proofs in one merge").
//!
//! The verifiers share nothing but the layout: each kind's copies are the first proof's, then the next's. So
//! a kind with spare copies in an instance serves them all, and the circuit of two is less than twice the
//! circuit of one where the dealing left room.

use alloc::vec::Vec;

pub use super::layout::Dealt;
use super::layout::{Layout, Rows};
use super::verifier::{self, Given, Ran, Told, Verifier, Words};
use crate::Witness;
use crate::circuit::Circuit;
use crate::wiring::Link;

/// A merge's shape: each proof's verifier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Merge(pub Vec<Verifier>);

impl Merge {
    /// The layout, and each verifier's runs in it.
    fn take(&self) -> (Layout, Vec<verifier::Runs>) {
        let mut layout = Layout::default();
        let runs = self
            .0
            .iter()
            .map(|verifier| verifier.take_in(&mut layout))
            .collect();
        (layout, runs)
    }

    /// The circuit of the merge, one great instance.
    ///
    /// # Panics
    ///
    /// As [`Verifier::circuit`].
    #[must_use]
    pub fn circuit(&self) -> Circuit {
        self.take().0.circuit()
    }

    /// Where each verifier's free values are, in [`Merge::circuit`].
    ///
    /// # Panics
    ///
    /// The circuit is not [`Merge::circuit`]'s.
    #[must_use]
    pub fn words(&self, circuit: &Circuit) -> Vec<Words> {
        let (layout, runs) = self.take();
        (self.0.iter().zip(&runs))
            .map(|(verifier, runs)| verifier.words_at(&layout, circuit, runs))
            .collect()
    }

    /// The links of every verifier, then a pin of zero for each word that who checks the merge holds to what
    /// it is told of a proof ([`Merge::values`] for [`Wiring::pinned`](crate::wiring::Wiring::pinned)): of
    /// [`Merge::circuit`], to go through [`Dealt::wiring`]. The same for every merge of the shape.
    ///
    /// # Panics
    ///
    /// The circuit is not [`Merge::circuit`]'s.
    #[must_use]
    pub fn links(&self, circuit: &Circuit) -> Vec<Link> {
        let (layout, runs) = self.take();
        let each = || self.0.iter().zip(&runs);
        let links =
            each().flat_map(|(verifier, runs)| verifier.links_at(&layout, circuit, runs, 0));
        let pins = each().flat_map(|(verifier, runs)| {
            Verifier::pinned_at(&verifier.words_at(&layout, circuit, runs))
        });
        links
            .chain(pins.map(|word| Link::fixed((0, word), 0)))
            .collect()
    }

    /// How many pins [`Merge::links`] ends with: as many as [`Merge::values`] gives.
    ///
    /// # Panics
    ///
    /// As [`Merge::links`].
    #[must_use]
    pub fn pins(&self, circuit: &Circuit) -> usize {
        let (layout, runs) = self.take();
        let each = self.0.iter().zip(&runs);
        each.map(|(verifier, runs)| {
            Verifier::pinned_at(&verifier.words_at(&layout, circuit, runs)).len()
        })
        .sum()
    }

    /// The pins' values: what is told of each proof, in the order of the pins.
    #[must_use]
    pub fn values(told: &[Told<'_>]) -> Vec<u64> {
        told.iter().flat_map(Told::values).collect()
    }

    /// The merge dealt over a block of `2^log_block` instances.
    ///
    /// # Panics
    ///
    /// As [`Merge::circuit`].
    #[must_use]
    pub fn dealt(&self, log_block: usize) -> Dealt {
        self.take().0.deal(log_block)
    }

    /// The witness of a block of instances from each proof, and what each verifier comes to.
    ///
    /// # Panics
    ///
    /// A proof is not of its verifier's shape.
    #[must_use]
    pub fn witness_dealt(&self, dealt: &Dealt, given: &[Given<'_>]) -> (Witness, Vec<Ran>) {
        let ((_, runs), mut filled) = (self.take(), Rows::default());
        let ran = (self.0.iter().zip(&runs).zip(given))
            .map(|((verifier, runs), given)| verifier.fill(runs, &mut filled, given));
        let ran = ran.collect();
        (dealt.witness(&filled), ran)
    }
}

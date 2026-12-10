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

    /// The links of every verifier, with the pins of what is told of each proof: of [`Merge::circuit`], to go
    /// through [`Dealt::wiring`]. Without `told`, the links alone.
    ///
    /// # Panics
    ///
    /// The circuit is not [`Merge::circuit`]'s, or what is told is not of the shapes.
    #[must_use]
    pub fn links(&self, circuit: &Circuit, told: Option<&[Told<'_>]>) -> Vec<Link> {
        let (layout, runs) = self.take();
        let mut links = Vec::new();
        for (at, (verifier, runs)) in self.0.iter().zip(&runs).enumerate() {
            links.extend(verifier.links_at(&layout, circuit, runs, 0));
            if let Some(told) = told {
                links.extend(Verifier::pins_at(
                    &verifier.words_at(&layout, circuit, runs),
                    0,
                    &told[at],
                ));
            }
        }
        links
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

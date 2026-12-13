//! A tree of merges, settled by who checks its top (the coin's `docs/recursion.md`, "The settlings").
//!
//! The top's proof is checked whole. A merge under it is not: its parent's circuit checked its proof and left
//! free what the proof's linear check came to, pinned to what the checker is told. The checker holds each
//! such settling to the merge's circuit and links itself, lightly: every merge of a shape has the same links
//! but for its pins' values, so it is told the links' weight and the shape's constants' sum, weighs the pins,
//! and is left two claims of the shape's wiring. A shape's claims fold into one, weighed once.

use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

use p3_challenger::{CanObserve, CanSample};
use p3_field::PrimeCharacteristicRing;

use super::merge::{Dealt, Merge};
use super::taken::Taken;
use super::verifier::{Given, Stated, Verifier};
use crate::lincheck::{self, Settling};
use crate::ports::PublicPorts;
use crate::skip::{SKIP_SIZE, lagrange_weights};
use crate::wiring::Wiring;
use crate::wiring::fold::{ConstantsClaim, FoldProof, WiringClaim};
use crate::{
    Batch, Challenge, FlockChallenger, FlockConfig, FlockProof, ProvingError, Val, prove_wired,
};
use p3_keccak::Shake256Hash;

/// A level of a tree: the merges of some proofs of the level under it, made from the level under's circuit
/// and the parameters alone.
#[derive(Clone, Debug)]
pub struct Level {
    /// The merge.
    pub merge: Merge,
    /// It dealt over a block.
    pub dealt: Dealt,
    /// Its links, the pins unset.
    pub unpinned: Wiring,
    /// How many pins a merge of it is checked under.
    pub pins: usize,
    /// What a proof under it states.
    pub under: Stated,
}

impl Level {
    /// The merges of `arity` proofs of `batch` under links like `wiring`'s, hidden (`masked`) or not, dealt
    /// over a block of `2^log_block` instances.
    ///
    /// # Panics
    ///
    /// As [`Merge::dealt`].
    #[must_use]
    pub fn new(
        config: &FlockConfig,
        batch: &Batch<'_>,
        wiring: &Wiring,
        masked: bool,
        arity: usize,
        log_block: usize,
    ) -> Option<Self> {
        let (verifier, under) = Verifier::of(config, batch, wiring, masked)?;
        let merge = Merge(alloc::vec![verifier; arity]);
        let dealt = merge.dealt(log_block);
        let circuit = merge.circuit();
        let (unpinned, pins) = (dealt.wiring(merge.links(&circuit)), merge.pins(&circuit));
        Some(Self {
            merge,
            dealt,
            unpinned,
            pins,
            under,
        })
    }

    /// The merge of the proofs `taken`, proved: its proof, and the pins it is checked under.
    ///
    /// # Errors
    ///
    /// The prover's.
    ///
    /// # Panics
    ///
    /// The proofs are not as many as the level merges, or one is not of the shape it merges.
    pub fn prove(
        &self,
        config: &FlockConfig,
        taken: &[Taken],
    ) -> Result<(FlockProof, Vec<u64>), ProvingError> {
        let given: Vec<Given<'_>> = taken.iter().map(Taken::given).collect();
        let (witness, _) = self.merge.witness_dealt(&self.dealt, &given);
        let pins = Merge::values(&taken.iter().map(Taken::told).collect::<Vec<_>>());
        let mut challenger = FlockChallenger::from_hasher(Vec::new(), Shake256Hash);
        let wiring = self.unpinned.pinned(&pins);
        let proof = prove_wired(
            config,
            &self.batch(),
            &PublicPorts::default(),
            &wiring,
            witness,
            &mut challenger,
        )?;
        Ok((proof, pins))
    }

    /// The level's proofs' batch: the dealt circuit over its block.
    ///
    /// # Panics
    ///
    /// The block is smaller than a batch may be.
    #[must_use]
    pub fn batch(&self) -> Batch<'_> {
        Batch::new(self.dealt.circuit(), self.dealt.log_block()).expect("a block of a merge")
    }
}

/// The merges of one shape.
#[derive(Clone, Copy, Debug)]
pub struct Shape<'a> {
    /// The merge's circuit over its block.
    pub batch: Batch<'a>,
    /// Its links, the pins unset ([`Merge::links`](super::merge::Merge::links)).
    pub unpinned: &'a Wiring,
    /// How many pins a proof of it is checked under.
    pub pins: usize,
    /// What every proof of it states.
    pub stated: &'a Stated,
}

/// What a block carries of a merge under the top in place of its proof.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Carried {
    /// Its linear check's settling.
    pub settling: Settling,
    /// The links' weight at the settling's point, as told.
    pub weight: Challenge,
    /// The sum of the shape's constants at the settling's coordinates, as told.
    pub constants: Challenge,
}

impl Carried {
    /// What is carried of a proof whose linear check came to `settling`, by who made it and holds its links
    /// `unpinned`: the two sums worked out. `None` for a proof with no links.
    #[must_use]
    pub fn of(unpinned: &Wiring, settling: Settling) -> Option<Self> {
        let (&skip, links) = settling.wires.split_first()?;
        let at = WiringClaim {
            links: links.to_vec(),
            words: settling.point.clone(),
            value: Challenge::ZERO,
        };
        let bits = lagrange_weights(skip, SKIP_SIZE).to_vec();
        let constants = unpinned.constants(&ConstantsClaim {
            links: links.to_vec(),
            bits,
            value: Challenge::ZERO,
        });
        Some(Self {
            weight: unpinned.weight(&at),
            constants,
            settling,
        })
    }
}

/// A proof merged.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Merged {
    /// A proof whose statement the checker holds itself: the values its merge's pins take.
    Leaf(Vec<u64>),
    /// A merge: its shape, what it merges, and what is carried of it.
    Node(usize, Vec<Self>, Carried),
}

/// The claims left of each shape's wiring: of its weight, and of its constants.
pub type Claims = Vec<(Vec<WiringClaim>, Vec<ConstantsClaim>)>;

/// The values a merge of `merged` pins ([`Wiring::pinned`]), every merge under it settled and its claims added
/// to its shape's. `None` if a settling is not its merge's.
#[must_use]
pub fn pins(shapes: &[Shape<'_>], merged: &[Merged], claims: &mut Claims) -> Option<Vec<u64>> {
    let (mut pins, public) = (Vec::new(), PublicPorts::default());
    for merged in merged {
        match merged {
            Merged::Leaf(values) => pins.extend(values),
            Merged::Node(shape, under, carried) => {
                let at = shapes.get(*shape)?;
                let (batch, settling) = (&at.batch, &carried.settling);
                let own = self::pins(shapes, under, claims)?;
                // The settling's own methods check its lengths against the shape before any arithmetic: a
                // longer coordinate list would size a table past any memory.
                if own.len() != at.pins {
                    return None;
                }
                let weighed = settling.weighed(batch, &public, at.unpinned, carried.weight)?;
                let weigh = |claim: &ConstantsClaim| at.unpinned.pinned_constants(claim, &own);
                let summed =
                    settling.pinned(batch, &public, at.unpinned, carried.constants, weigh)?;
                let left = claims.get_mut(*shape)?;
                left.0.push(weighed);
                left.1.push(summed);
                let linear = lincheck::header_pinned(batch, &public, at.unpinned, &own);
                pins.extend(at.stated.told(&linear, settling).values());
            }
        }
    }
    Some(pins)
}

/// Each shape's claims folded, by who made the tree: the rounds of the weights' fold and of the constants'.
///
/// # Panics
///
/// A claim is not of its shape's wiring.
pub fn fold<C>(
    shapes: &[Shape<'_>],
    claims: &Claims,
    challenger: &mut C,
) -> Vec<Option<[FoldProof; 2]>>
where
    C: CanObserve<Val> + CanSample<Val>,
{
    let each = shapes.iter().zip(claims);
    each.map(|(shape, (weights, sums))| {
        (!weights.is_empty()).then(|| {
            let (weight, _) = shape.unpinned.fold(&shape.batch, weights, challenger);
            let (sum, _) = shape.unpinned.fold_constants(sums, challenger);
            [weight, sum]
        })
    })
    .collect()
}

/// Whether each shape's claims fold by `folds` to claims its wiring holds: the one weighing a shape.
#[must_use]
pub fn holds<C>(
    shapes: &[Shape<'_>],
    claims: &Claims,
    folds: &[Option<[FoldProof; 2]>],
    challenger: &mut C,
) -> bool
where
    C: CanObserve<Val> + CanSample<Val>,
{
    let alike = shapes.len() == claims.len() && shapes.len() == folds.len();
    alike
        && shapes
            .iter()
            .zip(claims)
            .zip(folds)
            .all(|((shape, (weights, sums)), folds)| {
                let Some([weight, sum]) = folds else {
                    return weights.is_empty() && sums.is_empty();
                };
                let Ok(weight) = Wiring::folded(weights, weight, challenger) else {
                    return false;
                };
                let Ok(sum) = Wiring::folded_constants(sums, sum, challenger) else {
                    return false;
                };
                shape.unpinned.holds(&weight) && shape.unpinned.constants(&sum) == sum.value
            })
}

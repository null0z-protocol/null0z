//! A proof read by the maker of the merge that takes it: what its verifier's circuit is given, and what the
//! merge's checker is told of it (the coin's `docs/recursion.md`, "A merge made from proofs").

use alloc::vec::Vec;

use p3_binary_field::Poly64;
use p3_binary_field::Poly320;
use p3_binary_pcs::whir::BooleanWhirDeferredProof;
use p3_binary_pcs::whir::preset::keccak320::{self, Commitment};
use p3_field::PrimeCharacteristicRing;
use p3_keccak::Shake256Hash;

use super::read::{Read, Tree};
use super::rounds::LIMBS;
use super::sumchecks;
use super::verifier::{Given, Stated, Told, Verifier};
use crate::lincheck::{self, LincheckProof, Settling};
use crate::ports::PublicPorts;
use crate::wiring::Wiring;
use crate::zerocheck::{self, ZerocheckProof};
use crate::{Batch, Challenge, FlockChallenger, FlockConfig, FlockProof, hidden::HiddenProof};

/// An element's words.
fn limbs(element: Challenge) -> [u64; LIMBS] {
    element.coefficients().map(Poly64::to_bits)
}

/// A hidden proof's mask: the cover's sum, the first round, the later rounds and the value.
type Mask<'a> = (Challenge, Challenge, &'a [[Challenge; 2]], Challenge);

/// A proof, read.
#[derive(Clone, Debug)]
pub struct Taken {
    /// What its transcript binds first, the commitment's root last.
    bound: Vec<u64>,
    /// What every proof of its circuit states, and its own linear check's header.
    stated: (Stated, Vec<u64>),
    /// The zerocheck's first round, its rounds' coefficients and its evaluations.
    zerocheck: (Vec<[u64; LIMBS]>, Vec<[[u64; LIMBS]; 2]>, [[u64; LIMBS]; 3]),
    /// The linear check's rounds and slices.
    lincheck: (Vec<[[u64; LIMBS]; 2]>, Vec<[u64; LIMBS]>),
    /// The mask's sum, first round, rounds and value; zeros and none for a proof with no mask.
    mask: (
        [u64; LIMBS],
        [u64; LIMBS],
        Vec<[[u64; LIMBS]; 2]>,
        [u64; LIMBS],
    ),
    /// The opening.
    read: Read,
    /// The linear check's settling, under the links' own target: what the merge's checker is told.
    pub settling: Settling,
}

impl Taken {
    /// A hidden proof of `batch` under `wiring`, read; `None` if it is not of the circuit's shape.
    #[must_use]
    pub fn hidden(
        config: &FlockConfig,
        batch: &Batch<'_>,
        wiring: &Wiring,
        proof: &HiddenProof,
    ) -> Option<Self> {
        let mask = (
            proof.cover_sum,
            proof.mask_first,
            &proof.mask_rounds[..],
            proof.mask_value,
        );
        let parts = (
            &proof.commitment,
            &proof.zerocheck,
            &proof.lincheck,
            &proof.opening,
        );
        Self::new(config, batch, wiring, parts, Some(mask))
    }

    /// A proof with links and no mask, as a merge's own, read.
    #[must_use]
    pub fn wired(
        config: &FlockConfig,
        batch: &Batch<'_>,
        wiring: &Wiring,
        proof: &FlockProof,
    ) -> Option<Self> {
        let parts = (
            &proof.commitment,
            &proof.piop.zerocheck,
            &proof.piop.lincheck,
            &proof.opening,
        );
        Self::new(config, batch, wiring, parts, None)
    }

    /// The proof's parts read, its rows shown under the tree `M`: the transcript replayed to the linear check's
    /// end for its settling.
    fn new<M: Tree>(
        config: &FlockConfig,
        batch: &Batch<'_>,
        wiring: &Wiring,
        (commitment, zero, linear, opening): (
            &Commitment,
            &ZerocheckProof,
            &LincheckProof,
            &BooleanWhirDeferredProof<Poly64, Poly320, M>,
        ),
        mask: Option<Mask<'_>>,
    ) -> Option<Self> {
        let (verifier, stated) = Verifier::of(config, batch, wiring, mask.is_some())?;
        let public = PublicPorts::default();
        let mut seen = FlockChallenger::from_hasher(Vec::new(), Shake256Hash);
        public.bind(batch, wiring, &mut seen).ok()?;
        let claimed = verifier.opening.claims.len();
        let pcs = keccak320::witness_commitment(batch.log_n(), &config.pcs, claimed).ok()?;
        pcs.observe(commitment, &mut seen);
        let (claims, left, _) =
            zerocheck::verify_masked(batch, zero, config.pow_bits, &mut seen).ok()?;
        if mask.is_none() && left != Challenge::ZERO {
            return None;
        }
        // The target the circuit is told is the links' own, known once the coordinates are drawn.
        let reduce = |seen: &mut FlockChallenger, target: Challenge| {
            let told = |_: &[Challenge], _: &[Challenge], _: Challenge| target;
            lincheck::reduce(batch, &claims, &public, wiring, linear, seen, told).ok()
        };
        let target = reduce(&mut seen.clone(), Challenge::ZERO)?
            .1
            .target(batch, &public, wiring)?;
        let (_, settling) = reduce(&mut seen, target)?;
        let read = Read::new(
            &pcs,
            &config.pcs,
            batch.log_n(),
            &verifier.opening.claims,
            opening,
        )?;
        let pairs = |of: &[[Challenge; 2]]| of.iter().map(|pair| pair.map(limbs)).collect();
        let each = |of: &[Challenge]| of.iter().copied().map(limbs).collect();
        let (sum, first, rounds, value) =
            mask.unwrap_or((Challenge::ZERO, Challenge::ZERO, &[], Challenge::ZERO));
        let root = commitment.roots().first()?;
        (read.opening == verifier.opening).then(|| Self {
            bound: stated.bound.iter().chain(root).copied().collect(),
            stated: (stated, lincheck::header(batch, &public, wiring)),
            zerocheck: (
                each(&zero.round1),
                zero.rounds
                    .iter()
                    .map(|round| round.coeffs.map(limbs))
                    .collect(),
                zero.evals.map(limbs),
            ),
            lincheck: (pairs(&linear.rounds), each(&linear.slices)),
            mask: (limbs(sum), limbs(first), pairs(rounds), limbs(value)),
            read,
            settling,
        })
    }

    /// What the proof's verifier's circuit is given.
    #[must_use]
    pub fn given(&self) -> Given<'_> {
        let (stated, linear) = &self.stated;
        Given {
            sumchecks: sumchecks::Given {
                bound: &self.bound,
                headers: [&stated.headers[0], linear],
                first: &self.zerocheck.0,
                zerocheck: &self.zerocheck.1,
                evals: self.zerocheck.2,
                target: limbs(self.settling.target),
                lincheck: &self.lincheck.0,
                slices: &self.lincheck.1,
                cover_sum: self.mask.0,
                mask_first: self.mask.1,
                mask: &self.mask.2,
                value: self.mask.3,
            },
            headers: [&stated.headers[1], &stated.headers[2]],
            read: &self.read,
        }
    }

    /// What the merge's checker is told of the proof.
    #[must_use]
    pub fn told(&self) -> Told<'_> {
        self.stated.0.told(&self.stated.1, &self.settling)
    }
}

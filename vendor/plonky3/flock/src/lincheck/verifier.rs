//! The lincheck verifier: replay the product sumcheck, then close it by one forward walk of the circuit.

use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

use p3_challenger::{CanObserve, CanSample};
use p3_field::PrimeCharacteristicRing;
use p3_multilinear_util::point::Point;
use p3_multilinear_util::poly::Poly;
use p3_sumcheck::lagrange::extrapolate_01inf;
use tracing::instrument;

use super::transcript::{LincheckShape, VerifierTranscript};
use super::{LincheckError, LincheckProof, slice_claim, split_point};
use crate::circuit::Circuit;
use crate::point::{QuirkyClaim, QuirkyPoint};
use crate::ports::PublicPorts;
use crate::skip::{K_SKIP, SKIP_SIZE, interpolate, lagrange_weights};
use crate::wiring::Wiring;
use crate::wiring::fold::{ConstantsClaim, WiringClaim};
use crate::zerocheck::ZerocheckClaims;
use crate::{Batch, Challenge, Val};

/// What a lincheck leaves to who knows the circuit, once its sumcheck is checked: the points, and the two
/// values taken on trust that the circuit, the public words and the links must come to.
///
/// [`reduce`] reads the circuit's digest and sizes and none of its gates or links, so a proof that checks
/// another's lincheck (a merge) can do that much and give this out; [`Settling::holds`] is the rest, a walk of
/// the circuit's kinds and a sum over its links, which is linear in the circuit and done by who has it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settling {
    /// The zerocheck's point.
    pub zerocheck: QuirkyPoint,
    /// The challenge that batches the claims.
    pub alpha: Challenge,
    /// The public words' coordinates: the skip, then the region's; or none.
    pub ports: Vec<Challenge>,
    /// The links' coordinates: the skip, then the links'; or none.
    pub wires: Vec<Challenge>,
    /// The sumcheck's point: the block's slot, then an instance's words.
    pub point: Vec<Challenge>,
    /// The witness's slices at the point.
    pub slices: Vec<Challenge>,
    /// The public words' sum and the links' constants as the sumcheck's target took them.
    pub target: Challenge,
    /// What the sumcheck ends at.
    pub expected: Challenge,
}

/// Check a lincheck, with the batch's public words and wiring, and return the claim on `z` the caller must still open.
///
/// The public words cost work linear in their table.
///
/// # Errors
///
/// A point, round or slice count or a wiring that does not fit, or a final value the circuit, the public words
/// or the links miss.
pub fn verify<C>(
    batch: &Batch<'_>,
    claims: &ZerocheckClaims,
    public: &PublicPorts,
    wiring: &Wiring,
    proof: &LincheckProof,
    challenger: &mut C,
) -> Result<QuirkyClaim, LincheckError>
where
    C: CanObserve<Val> + CanSample<Val>,
{
    let zero = Challenge::ZERO;
    verify_masked(batch, claims, public, wiring, proof, zero, challenger).map(|(claim, _)| claim)
}

/// [`verify`] of rounds sent with masks added (`prove_masked`): `left` is what the masks leave of the last
/// check, taken off before it. Also the rounds' challenges, which fix the masks' weights in `left`
/// ([`left_weights`]).
///
/// The proof holds when the masks, weighed so, sum to `left`: the caller must show that. The last check alone
/// shows nothing, since any rounds pass it for some `left`.
///
/// # Errors
///
/// As [`verify`].
#[instrument(skip_all, name = "lincheck verify", fields(log_n = batch.log_n()))]
pub fn verify_masked<C>(
    batch: &Batch<'_>,
    claims: &ZerocheckClaims,
    public: &PublicPorts,
    wiring: &Wiring,
    proof: &LincheckProof,
    left: Challenge,
    challenger: &mut C,
) -> Result<(QuirkyClaim, Vec<Challenge>), LincheckError>
where
    C: CanObserve<Val> + CanSample<Val>,
{
    public.check(batch)?;
    wiring.check(batch)?;
    // The links' weights, once for their constants and their words.
    let mut links = None;
    let target = |ports: &[Challenge], wires: &[Challenge], alpha: Challenge| {
        links = wires
            .split_first()
            .map(|(_, link_point)| Poly::new_from_point(link_point, Challenge::ONE));
        target(
            batch,
            &claims.point,
            public,
            wiring,
            ports,
            wires,
            alpha,
            links.as_ref(),
        )
    };
    let (claim, settling) = reduce_masked(
        batch, claims, public, wiring, proof, left, challenger, target,
    )?;
    if settling.expected
        != settling.terminal(
            batch,
            public,
            wiring.log_block(),
            settling.weight(wiring, links.as_ref()),
        )
    {
        return Err(LincheckError::FinalCheck);
    }
    Ok((claim, settling.point))
}

/// The public words' sum and the links' constants, as the sumcheck's target takes them.
#[allow(clippy::too_many_arguments)]
fn target(
    batch: &Batch<'_>,
    zerocheck: &QuirkyPoint,
    public: &PublicPorts,
    wiring: &Wiring,
    ports: &[Challenge],
    wires: &[Challenge],
    alpha: Challenge,
    links: Option<&Poly<Challenge>>,
) -> Challenge {
    let alpha_4 = alpha.square().square();
    let mut target = Challenge::ZERO;
    if let (Some((&skip, region)), Ok((outer, _))) =
        (ports.split_first(), split_point(zerocheck, batch))
    {
        target += alpha_4 * public.evaluate(outer, skip, region);
    }
    if let (Some(&skip), Some(links)) = (wires.first(), links) {
        target += alpha_4 * alpha * wiring.target(links.as_slice(), skip);
    }
    target
}

/// A lincheck's sumcheck and transcript, the circuit's gates and links unread: the claim on `z` to open, and
/// what is left to [`Settling::holds`]. `target` gives the public words' sum and the links' constants at the
/// coordinates drawn; whoever cannot work it out passes what it is told, and the settling says whether that
/// was so.
///
/// # Errors
///
/// A point, round or slice count that does not fit.
pub fn reduce<C>(
    batch: &Batch<'_>,
    claims: &ZerocheckClaims,
    public: &PublicPorts,
    wiring: &Wiring,
    proof: &LincheckProof,
    challenger: &mut C,
    target: impl FnOnce(&[Challenge], &[Challenge], Challenge) -> Challenge,
) -> Result<(QuirkyClaim, Settling), LincheckError>
where
    C: CanObserve<Val> + CanSample<Val>,
{
    let zero = Challenge::ZERO;
    reduce_masked(
        batch, claims, public, wiring, proof, zero, challenger, target,
    )
}

/// [`reduce`] of rounds sent with masks added: `left`, what the masks leave, is taken off what the settling
/// must come to. As in [`verify_masked`], the caller must show `left` is the masks' sum.
///
/// # Errors
///
/// As [`reduce`].
#[allow(clippy::too_many_arguments)]
pub fn reduce_masked<C>(
    batch: &Batch<'_>,
    claims: &ZerocheckClaims,
    public: &PublicPorts,
    wiring: &Wiring,
    proof: &LincheckProof,
    left: Challenge,
    challenger: &mut C,
    target: impl FnOnce(&[Challenge], &[Challenge], Challenge) -> Challenge,
) -> Result<(QuirkyClaim, Settling), LincheckError>
where
    C: CanObserve<Val> + CanSample<Val>,
{
    let shape = LincheckShape::new(batch, public, wiring);
    let rounds = shape.rounds();
    // Every structural check runs before the transcript moves.
    let (outer, _) = split_point(&claims.point, batch)?;
    let blocks = &outer[..outer.len() - wiring.log_block()];
    if proof.rounds.len() != rounds {
        return Err(LincheckError::RoundCount {
            expected: rounds,
            actual: proof.rounds.len(),
        });
    }
    if proof.slices.len() != SKIP_SIZE {
        return Err(LincheckError::SliceCount {
            expected: SKIP_SIZE,
            actual: proof.slices.len(),
        });
    }
    let mut transcript = VerifierTranscript::new(challenger, &shape);
    let (ports, wires, alpha) = transcript.claims(
        &claims.point,
        [claims.a, claims.b, claims.c],
        shape.port_coordinates(),
        shape.wire_coordinates(),
    )?;

    // The target: the batched claims, the pin's target one, the public words' sum and the links' constants.
    let target = target(&ports, &wires, alpha);
    let mut running =
        claims.a + alpha * claims.b + alpha.square() * claims.c + alpha.cube() + target;
    let mut point = Vec::with_capacity(rounds);
    for &[q0, q_inf] in &proof.rounds {
        let r = transcript.round([q0, q_inf]);
        running = extrapolate_01inf(q0, running + q0, q_inf, r);
        point.push(r);
    }
    let skip = transcript.slices(&proof.slices)?;
    transcript.finish();
    let claim = slice_claim(skip, blocks, &point, &proof.slices);
    let settling = Settling {
        zerocheck: claims.point.clone(),
        alpha,
        ports,
        wires,
        point,
        slices: proof.slices.clone(),
        target,
        expected: running + left,
    };
    Ok((claim, settling))
}

/// The weight of each mask in what masked rounds leave, in the masks' order, from the rounds' challenges.
///
/// A round's rule is `c' = a + r c + (r + r^2) b` for the values `a`, `b` sent and the running value `c`, linear
/// in the three: a mask on `a` stays in every later running value times the later challenges, one on `b` times
/// `r + r^2` besides.
#[must_use]
pub fn left_weights(point: &[Challenge]) -> Vec<Challenge> {
    let mut weights = Challenge::zero_vec(2 * point.len());
    let mut later = Challenge::ONE;
    for (round, &r) in point.iter().enumerate().rev() {
        weights[2 * round] = later;
        weights[2 * round + 1] = (r + r.square()) * later;
        later *= r;
    }
    weights
}

impl Settling {
    /// Whether every length is the one a lincheck of this batch, its public words and `wiring` gives. A settling
    /// read from bytes must show it before any arithmetic: its coordinates size the tables the checks build, so
    /// one made up could ask for more memory than there is.
    #[must_use]
    pub fn fits(&self, batch: &Batch<'_>, public: &PublicPorts, wiring: &Wiring) -> bool {
        let shape = LincheckShape::new(batch, public, wiring);
        split_point(&self.zerocheck, batch).is_ok()
            && self.ports.len() == shape.port_coordinates()
            && self.wires.len() == shape.wire_coordinates()
            && self.point.len() == shape.rounds()
            && self.slices.len() == SKIP_SIZE
    }

    /// Whether the circuit, the public words and the links come to what the sumcheck took and ended at.
    #[must_use]
    pub fn holds(&self, batch: &Batch<'_>, public: &PublicPorts, wiring: &Wiring) -> bool {
        if public.check(batch).is_err()
            || wiring.check(batch).is_err()
            || !self.fits(batch, public, wiring)
        {
            return false;
        }
        let links = self.links();
        let target = target(
            batch,
            &self.zerocheck,
            public,
            wiring,
            &self.ports,
            &self.wires,
            self.alpha,
            links.as_ref(),
        );
        target == self.target
            && self.expected
                == self.terminal(
                    batch,
                    public,
                    wiring.log_block(),
                    self.weight(wiring, links.as_ref()),
                )
    }

    /// The public words' sum and the links' constants at the coordinates drawn: what [`reduce`] is to be told
    /// by who cannot read the circuit. `None` if the settling is not of the batch's lengths.
    #[must_use]
    pub fn target(
        &self,
        batch: &Batch<'_>,
        public: &PublicPorts,
        wiring: &Wiring,
    ) -> Option<Challenge> {
        if !self.fits(batch, public, wiring) {
            return None;
        }
        let links = self.links();
        Some(target(
            batch,
            &self.zerocheck,
            public,
            wiring,
            &self.ports,
            &self.wires,
            self.alpha,
            links.as_ref(),
        ))
    }

    /// The wiring's weight at the sumcheck's point.
    fn weight(&self, wiring: &Wiring, links: Option<&Poly<Challenge>>) -> Challenge {
        links.map_or(Challenge::ZERO, |links| {
            wiring.evaluate(links.as_slice(), &self.point)
        })
    }

    /// The claim of the wiring's weight that the sumcheck's end rests on, if with `weight` for it the circuit
    /// and the public words come to what the sumcheck ended at: the links are not read, only how many slots
    /// their block has. For who checks a proof inside another (a merge), which is told the weight and hands
    /// the claim on ([`Wiring::fold`]) to who will weigh the wiring. The target is not checked here.
    #[must_use]
    pub fn weighed(
        &self,
        batch: &Batch<'_>,
        public: &PublicPorts,
        wiring: &Wiring,
        weight: Challenge,
    ) -> Option<WiringClaim> {
        let (_, links) = self.wires.split_first()?;
        let log_block = wiring.log_block();
        let fits = self.fits(batch, public, wiring)
            && public.check(batch).is_ok()
            && split_point(&self.zerocheck, batch).is_ok_and(|(outer, _)| log_block <= outer.len());
        (fits && self.expected == self.terminal(batch, public, log_block, weight)).then(|| {
            WiringClaim {
                links: links.to_vec(),
                words: self.point.clone(),
                value: weight,
            }
        })
    }

    /// The claim of the links' constants that the sumcheck's target rests on, if with `value` for their sum
    /// the public words come to the target taken: as [`Settling::weighed`], the links unread.
    #[must_use]
    pub fn constants(
        &self,
        batch: &Batch<'_>,
        public: &PublicPorts,
        wiring: &Wiring,
        value: Challenge,
    ) -> Option<ConstantsClaim> {
        self.pinned(batch, public, wiring, value, |_| Challenge::ZERO)
    }

    /// [`Settling::constants`] of a wiring whose constants are another's and some of its own, as a merge's
    /// pins are (`Wiring::pinned`): `value` is claimed of the other's, and `own` gives what its own come to at
    /// the claim's coordinates (`Wiring::pinned_constants`).
    #[must_use]
    pub fn pinned(
        &self,
        batch: &Batch<'_>,
        public: &PublicPorts,
        wiring: &Wiring,
        value: Challenge,
        own: impl FnOnce(&ConstantsClaim) -> Challenge,
    ) -> Option<ConstantsClaim> {
        if !self.fits(batch, public, wiring) {
            return None;
        }
        let (&skip, links) = self.wires.split_first()?;
        let alpha_4 = self.alpha.square().square();
        let (outer, _) = split_point(&self.zerocheck, batch).ok()?;
        public.check(batch).ok()?;
        let ports = self.ports.split_first();
        let words = ports.map_or(Challenge::ZERO, |(&skip, region)| {
            public.evaluate(outer, skip, region)
        });
        let claim = ConstantsClaim {
            links: links.to_vec(),
            bits: lagrange_weights(skip, SKIP_SIZE).to_vec(),
            value,
        };
        (self.target == alpha_4 * (words + self.alpha * (value + own(&claim)))).then_some(claim)
    }

    /// The links' weights at their coordinates.
    fn links(&self) -> Option<Poly<Challenge>> {
        let wires = self.wires.split_first();
        wires.map(|(_, link_point)| Poly::new_from_point(link_point, Challenge::ONE))
    }

    /// The terminal identity: the circuit's form, then C, the pin and the public words in closed form, all at
    /// the point's instance of the block; then the links' weight at the whole point, `weight`.
    fn terminal(
        &self,
        batch: &Batch<'_>,
        public: &PublicPorts,
        log_block: usize,
        weight: Challenge,
    ) -> Challenge {
        let (alpha, s) = (self.alpha, &self.slices[..]);
        let (outer, inner) =
            split_point(&self.zerocheck, batch).expect("a point the reduction split");
        let slot = &outer[outer.len() - log_block..];
        let slot_point = &self.point[..slot.len()];
        let point = &self.point[slot.len()..];
        let circuit = batch.circuit();
        let const_word = circuit.const_pos() / SKIP_SIZE;
        // Column `64 i + v` is `eq(point, i) s[v]`, so the pin's column is its term.
        let pin_term = eq_at(point, const_word) * s[circuit.const_pos() % SKIP_SIZE];
        let form = form(circuit, &self.zerocheck, inner, point, s, alpha, pin_term);
        let c_term = Point::eval_eq(inner, point) * interpolate(self.zerocheck.skip, s);
        let port_term = self
            .ports
            .split_first()
            .map_or(Challenge::ZERO, |(&skip, region)| {
                let words: Challenge = public
                    .weights(region)
                    .map(|(w, weight)| weight * eq_at(point, w))
                    .sum();
                words * interpolate(skip, s)
            });
        let alpha_4 = alpha.square().square();
        let instance =
            form + alpha.square() * c_term + alpha.cube() * pin_term + alpha_4 * port_term;
        let wire_term = self
            .wires
            .first()
            .map_or(Challenge::ZERO, |&skip| weight * interpolate(skip, s));
        Point::eval_eq(slot, slot_point) * instance + alpha_4 * alpha * wire_term
    }
}

/// The circuit's form `u^T (A_0 + alpha B_0) w`: `u` the zerocheck point's weights, column `64 i + v` of `w`
/// being `eq(point, i) s[v]`.
///
/// Both vectors are products over the bits of a slot, so the copies of one kind share one walk of its gates:
/// the copies' own columns meet at `eq` of the two points' copy coordinates, and the rows that read the
/// constant all read one column, `constant`.
pub(super) fn form(
    circuit: &Circuit,
    zerocheck: &QuirkyPoint,
    inner: &[Challenge],
    point: &[Challenge],
    s: &[Challenge],
    alpha: Challenge,
    constant: Challenge,
) -> Challenge {
    let lagrange = lagrange_weights(zerocheck.skip, SKIP_SIZE);
    // A kind's walk reads the last variables alone, so it is the same wherever the kind stands: taken once.
    let mut walked: Vec<([u8; 64], (Challenge, Challenge))> = Vec::new();
    let mut kind = |kind: &Circuit, log_copies: usize, first_word: usize| {
        let local = kind.k_log() - K_SKIP;
        let prefix = inner.len() - local - log_copies;
        let known = walked.iter().find(|(digest, _)| digest == kind.digest());
        let (own, reads) = known.map_or_else(
            || {
                let rest = &zerocheck.rest[zerocheck.rest.len() - local..];
                let u = Poly::new_from_point(rest, Challenge::ONE);
                let w = Poly::new_from_point(&point[prefix + log_copies..], Challenge::ONE);
                kind.local_form([u.as_slice(), &lagrange], [w.as_slice(), s], alpha)
            },
            |&(_, form)| form,
        );
        if known.is_none() {
            walked.push((*kind.digest(), (own, reads)));
        }
        let copies = prefix..prefix + log_copies;
        let at = first_word >> (local + log_copies);
        eq_at(&inner[..prefix], at)
            * (eq_at(&point[..prefix], at)
                * Point::eval_eq(&inner[copies.clone()], &point[copies])
                * own
                + constant * reads)
    };
    let kinds: Challenge = if circuit.parts().is_empty() {
        kind(circuit, 0, 0)
    } else {
        circuit
            .parts()
            .iter()
            .map(|part| kind(part.kind(), part.log_copies(), part.first_word()))
            .sum()
    };
    // The constant's own row: A reads its slot, B the constant.
    let const_pos = circuit.const_pos();
    let row = eq_at(inner, const_pos / SKIP_SIZE) * lagrange[const_pos % SKIP_SIZE];
    kinds + row * (Challenge::ONE + alpha) * constant
}

/// `eq(point, i)` for one index, most significant coordinate first.
pub(crate) fn eq_at(point: &[Challenge], index: usize) -> Challenge {
    point
        .iter()
        .rev()
        .enumerate()
        .map(|(bit, &r)| {
            if index >> bit & 1 == 1 {
                r
            } else {
                Challenge::ONE + r
            }
        })
        .product()
}

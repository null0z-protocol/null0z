//! The lincheck prover: column weights by a backward walk, the witness folded over its instances, then a product sumcheck.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use p3_binary_field::fold_rows;
use p3_challenger::{CanObserve, CanSample};
use p3_field::{Field, PrimeCharacteristicRing};
use p3_maybe_rayon::prelude::*;
use p3_multilinear_util::poly::Poly;
use p3_sumcheck::lagrange::extrapolate_01inf;
use tracing::{info_span, instrument};

use super::early::{EARLY, Early};
use super::linked::{Linked, add_links};
use super::sumcheck::ProductSumcheck;
use super::transcript::{LincheckShape, ProverTranscript};
use super::{LincheckProof, slice_claim, split_point};
use crate::point::QuirkyClaim;
use crate::ports::PublicPorts;
use crate::skip::{K_SKIP, SKIP_SIZE, lagrange_weights};
use crate::wiring::Wiring;
use crate::zerocheck::ZerocheckClaims;
use crate::{Batch, Challenge, Val, Witness};

/// Reduce the zerocheck's claims on a batch, its public words and its wiring to one claim on `z`.
///
/// # Panics
///
/// - The witness, the claims, the public words or the wiring are not the batch's.
pub fn prove<C>(
    batch: &Batch<'_>,
    witness: &Witness,
    claims: &ZerocheckClaims,
    public: &PublicPorts,
    wiring: &Wiring,
    challenger: &mut C,
) -> (LincheckProof, QuirkyClaim)
where
    C: CanObserve<Val> + CanSample<Val>,
{
    prove_bits(batch, witness.z(), claims, public, wiring, challenger)
}

/// As [`prove`] over the witness bits alone. One large composite instance is proved without its tables.
///
/// # Panics
///
/// - The witness, the claims, the public words or the wiring are not the batch's.
pub fn prove_bits<C>(
    batch: &Batch<'_>,
    z: &[u64],
    claims: &ZerocheckClaims,
    public: &PublicPorts,
    wiring: &Wiring,
    challenger: &mut C,
) -> (LincheckProof, QuirkyClaim)
where
    C: CanObserve<Val> + CanSample<Val>,
{
    let (proof, claim, _) = prove_masked(batch, z, claims, public, wiring, &[], challenger);
    (proof, claim)
}

/// [`prove_bits`], with `masks` added to what the rounds send: two values a round, `q(0)`'s then `q(inf)`'s.
/// Also the rounds' challenges, which fix what the masks leave of the last check (`left_weights`).
///
/// The claim is the plain one; the verifier is left with the masks' sum under those weights to account for.
///
/// # Panics
///
/// - The witness, the claims, the public words or the wiring are not the batch's.
/// - The masks are neither empty nor two for each round.
pub fn prove_masked<C>(
    batch: &Batch<'_>,
    z: &[u64],
    claims: &ZerocheckClaims,
    public: &PublicPorts,
    wiring: &Wiring,
    masks: &[Challenge],
    challenger: &mut C,
) -> (LincheckProof, QuirkyClaim, Vec<Challenge>)
where
    C: CanObserve<Val> + CanSample<Val>,
{
    let (proof, claim, mut folded, point) =
        run(batch, z, claims, public, wiring, challenger, false, masks);
    p3_util::wipe(&mut folded);
    (proof, claim, point)
}

/// As [`prove`] over the witness bits alone, also returning them folded over the instances: at the instance
/// coordinates of the claim, a block's slots being bound by the sumcheck's first rounds.
///
/// Entry `64 i + v` is the folded bit `v` of word `i` of an instance.
///
/// # Panics
///
/// - The witness, the claims, the public words or the wiring are not the batch's.
#[instrument(skip_all, name = "lincheck prove", fields(log_n = batch.log_n()))]
pub fn prove_folded<C>(
    batch: &Batch<'_>,
    z: &[u64],
    claims: &ZerocheckClaims,
    public: &PublicPorts,
    wiring: &Wiring,
    challenger: &mut C,
) -> (LincheckProof, QuirkyClaim, Vec<Challenge>)
where
    C: CanObserve<Val> + CanSample<Val>,
{
    let (proof, claim, folded, _) = run(batch, z, claims, public, wiring, challenger, true, &[]);
    (proof, claim, folded)
}

/// The lincheck, with the folded witness if it is to be `kept`, and the rounds' challenges.
#[allow(clippy::too_many_arguments)]
fn run<C>(
    batch: &Batch<'_>,
    z: &[u64],
    claims: &ZerocheckClaims,
    public: &PublicPorts,
    wiring: &Wiring,
    challenger: &mut C,
    kept: bool,
    masks: &[Challenge],
) -> (LincheckProof, QuirkyClaim, Vec<Challenge>, Vec<Challenge>)
where
    C: CanObserve<Val> + CanSample<Val>,
{
    let circuit = batch.circuit();
    assert_eq!(
        z.len(),
        1 << (batch.log_n() - K_SKIP),
        "the witness is the batch's"
    );
    let (outer, inner) = split_point(&claims.point, batch).expect("the claims are the batch's");
    wiring.check(batch).expect("the wiring is the batch's");
    let (blocks, slot) = outer.split_at(outer.len() - wiring.log_block());
    let shape = LincheckShape::new(batch, public, wiring);
    let mut transcript = ProverTranscript::new(challenger, &shape);

    // Phase 1: alpha batches A, B, C, the constant pin, the public words and the wires.
    let (ports, wires, alpha) = transcript.claims(
        &claims.point,
        [claims.a, claims.b, claims.c],
        shape.port_coordinates(),
        shape.wire_coordinates(),
    );
    let alpha_sq = alpha.square();

    let rounds = shape.rounds();
    assert!(
        masks.is_empty() || masks.len() == 2 * rounds,
        "two masks a round"
    );
    // One large composite instance: the first rounds without the tables.
    let early = (!kept && outer.is_empty() && !circuit.parts().is_empty() && rounds > EARLY + 1)
        .then(|| {
            let (alpha_4, mut skips) = (
                alpha_sq.square(),
                [
                    lagrange_weights(claims.point.skip, SKIP_SIZE),
                    Challenge::zero_vec(SKIP_SIZE),
                    Challenge::zero_vec(SKIP_SIZE),
                ],
            );
            let mut words = BTreeMap::<usize, [Challenge; 2]>::new();
            if let Some((&skip, region)) = ports.split_first() {
                skips[1] = lagrange_weights(skip, SKIP_SIZE);
                for (word, weight) in public.weights(region) {
                    words.entry(word).or_default()[0] += alpha_4 * weight;
                }
            }
            if let Some((&skip, link_point)) = wires.split_first() {
                skips[2] = lagrange_weights(skip, SKIP_SIZE);
                let linked = wiring.word_weights(batch, link_point, alpha_4 * alpha);
                for (word, &weight) in linked
                    .iter()
                    .enumerate()
                    .filter(|(_, weight)| !weight.is_zero())
                {
                    words.entry(word).or_default()[1] += weight;
                }
            }
            Early::new(
                circuit,
                z,
                &claims.point,
                alpha,
                skips,
                words.into_iter().collect(),
            )
        });
    // Phase 2: one instance's column weights, of A_0 + alpha B_0 by one backward walk, then C = I and the pin.
    let weights = || {
        let eq_inner = info_span!("eq table").in_scope(|| claims.point.eq_weights(inner.len()));
        let mut comb = Challenge::zero_vec(eq_inner.len());
        info_span!("fold transpose")
            .in_scope(|| circuit.add_fold_transpose(Challenge::ONE, alpha, &eq_inner, &mut comb));
        comb.par_iter_mut()
            .zip(eq_inner.par_iter())
            .for_each(|(c, &e)| *c += alpha_sq * e);
        comb[circuit.const_pos()] += alpha_sq * alpha;

        // Each public word's weight at its slots, at the port skip coordinate.
        if let Some((&skip, region)) = ports.split_first() {
            let lagrange = lagrange_weights(skip, SKIP_SIZE);
            let alpha_4 = alpha_sq.square();
            for (w, weight) in public.weights(region) {
                for (c, &l) in comb[SKIP_SIZE * w..][..SKIP_SIZE].iter_mut().zip(&lagrange) {
                    *c += alpha_4 * weight * l;
                }
            }
        }
        comb
    };
    // The links' weight of each word of a block, and the skip weights of a word's bits.
    let links = || {
        wires.split_first().map(|(&skip, link_point)| {
            let words = wiring.word_weights(batch, link_point, alpha_sq.square() * alpha);
            (words, lagrange_weights(skip, SKIP_SIZE))
        })
    };
    // Phase 3: the witness folded over the instances at these coordinates.
    let fold = |outer: &[Challenge]| {
        let eq = Poly::new_from_point(outer, Challenge::ONE);
        info_span!("partial fold")
            .in_scope(|| fold_rows(z, circuit.k_log(), circuit.useful_bits(), eq.as_slice()))
    };
    // A block of instances binds its slots first, without tables its size; one instance has its tables at once.
    let mut linked = (!slot.is_empty()).then(|| Linked::new(z, weights(), [blocks, slot], links()));
    let (mut sumcheck, mut folded) = match (&early, &linked) {
        (None, None) => {
            let (mut comb, folded) = (weights(), fold(blocks));
            if let Some((words, skip)) = links() {
                add_links(&mut comb, &words, &skip);
            }
            (Some(ProductSumcheck::new(comb, folded.clone())), folded)
        }
        _ => (None, Vec::new()),
    };

    // Phase 4: the product sumcheck over a block's variables past the skip, top first.
    let first = early.as_ref().map_or(slot.len(), |_| EARLY);
    let mut running = match (&early, &linked) {
        (Some(early), _) => early.claim(),
        (_, Some(linked)) => linked.claim(),
        _ => sumcheck.as_ref().expect("tables").claim(),
    };
    let mut messages = Vec::with_capacity(rounds);
    let mut point = Vec::with_capacity(rounds);
    let mut next = match (&early, &linked, &sumcheck) {
        (Some(early), ..) => early.round(&[]),
        (_, Some(linked), _) => linked.round(),
        (_, _, Some(sumcheck)) if rounds > 0 => sumcheck.round(),
        _ => (Challenge::ZERO, Challenge::ZERO),
    };
    info_span!("product sumcheck").in_scope(|| {
        for t in 0..rounds {
            let (q1, q_inf) = next;
            let q0 = running + q1;
            // The tables go on with the true values; what is sent carries the round's masks.
            let sent = masks
                .get(2 * t..2 * t + 2)
                .map_or([q0, q_inf], |mask| [q0 + mask[0], q_inf + mask[1]]);
            messages.push(sent);
            let r = transcript.round(sent);
            running = extrapolate_01inf(q0, q1, q_inf, r);
            point.push(r);
            match (&early, &mut linked, &mut sumcheck) {
                (Some(early), ..) if t + 1 < first => next = early.round(&point),
                (Some(early), _, tables) if t + 1 == first => {
                    let bound = early.tables(&point);
                    next = bound.round();
                    *tables = Some(bound);
                }
                (_, Some(slots), _) if t + 1 < first => next = slots.bind_and_round(r),
                (_, slots @ Some(_), tables) => {
                    let slots = slots.take().expect("the slots' rounds");
                    folded = fold(&[blocks, &point[..]].concat());
                    let bound = slots.tables(r, folded.clone());
                    next = bound.round();
                    *tables = Some(bound);
                }
                (_, _, Some(sumcheck)) if t + 1 < rounds => next = sumcheck.bind_and_round(r),
                (_, _, Some(sumcheck)) => sumcheck.bind_last(r),
                (_, _, None) => unreachable!("the tables are made when the early rounds end"),
            }
        }
    });

    // Phase 5: the slices, then one claim at a fresh skip coordinate.
    let slices = sumcheck.expect("tables").into_z();
    let skip = transcript.finish(&slices);
    let claim = slice_claim(skip, blocks, &point, &slices);
    (
        LincheckProof {
            rounds: messages,
            slices,
        },
        claim,
        folded,
        point,
    )
}

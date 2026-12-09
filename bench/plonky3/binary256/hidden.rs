//! A Flock proof whose zerocheck is masked (the coin's `docs/zero-knowledge-binary.md`, point 3).
//!
//! The commitment holds the circuit's witness and, beside it, a region of random words. The even words of that
//! region are the mask: five words a value, one value for each value the zerocheck sends. The odd words are read
//! by nothing and cover the mask where the opening shows it.
//!
//! 1. The zerocheck sends its values with the mask's added.
//! 2. Its last check then leaves a remainder: the mask's values weighed by the verifier's challenges.
//! 3. A sumcheck over the region's words reduces that weighed sum to the region's extension at one point. Its
//!    messages would show sums of mask values, so the verifier first draws weights for the odd words, the prover
//!    sends their weighed sum, and the sumcheck runs on both sets of weights together.
//! 4. The opening proves the cover's sum and the extension's value beside the circuit's own claim.
//!
//! The circuit must carry its own random words and random gates for the rest of the view to hide anything:
//! this module masks the zerocheck's messages and nothing else.

use alloc::vec::Vec;

use p3_binary_field::{Poly64, Poly320};
use p3_binary_pcs::whir::preset::keccak320::{self, Commitment, OpeningProof, WitnessCommitment};
use p3_binary_pcs::whir::{Region, RegionLayout, WeightedClaim, WeightedOpening};
use p3_challenger::{CanObserve, CanSample};
use p3_field::PrimeCharacteristicRing;
use p3_multilinear_util::point::Point;
use p3_sumcheck::lagrange::extrapolate_01inf;
use serde::{Deserialize, Serialize};

use crate::config::{FlockChallenger, FlockConfig};
use crate::error::{ProvingError, VerificationError};
use crate::lincheck::{self, LincheckProof, eq_at};
use crate::piop::Placement;
use crate::ports::PublicPorts;
use crate::skip::{K_SKIP, SKIP_SIZE};
use crate::wiring::Wiring;
use crate::zerocheck::{self, ZerocheckProof};
use crate::{Batch, Challenge, Witness};

/// Words a mask value takes: the challenge field over one word.
const WIDTH: usize = 5;

/// A masked proof.
#[derive(Clone, Serialize, Deserialize)]
pub struct HiddenProof {
    /// The commitment to the witness and the mask's region.
    pub commitment: Commitment,
    /// The masked zerocheck.
    pub zerocheck: ZerocheckProof,
    /// The lincheck, as in a plain proof.
    pub lincheck: LincheckProof,
    /// The cover's words weighed by the verifier's point.
    pub cover_sum: Challenge,
    /// The mask's sumcheck: the first round at infinity, then each round at zero and at infinity.
    pub mask_first: Challenge,
    /// The later rounds.
    pub mask_rounds: Vec<[Challenge; 2]>,
    /// The region's extension at the sumcheck's point.
    pub mask_value: Challenge,
    /// The opening of both claims.
    pub opening: OpeningProof,
}

/// Where the witness and the mask sit in the commitment.
struct Layout {
    /// The commitment's variables.
    num_variables: usize,
    /// The circuit's witness.
    circuit: Region,
    /// The mask and its cover.
    mask: Region,
}

impl Layout {
    fn new(batch: &Batch<'_>) -> Self {
        let layout = RegionLayout::allocate(&[batch.log_n(), mask_log_bits(batch.log_n())]);
        Self { num_variables: layout.num_variables, circuit: layout.regions()[0], mask: layout.regions()[1] }
    }
}

/// The base-two logarithm of the bits in the mask's region for a witness of `2^log_n` bits.
#[must_use]
pub const fn mask_log_bits(log_n: usize) -> usize {
    let words = 2 * WIDTH * (SKIP_SIZE + 2 * (log_n - K_SKIP));
    words.next_power_of_two().trailing_zeros() as usize + 6
}

/// The word of the region that holds limb `limb` of mask value `value`: the even words, in order.
const fn word_of(value: usize, limb: usize) -> usize {
    2 * (WIDTH * value + limb)
}

/// The challenge field's basis element for `limb`.
fn limb_weight(limb: usize) -> Challenge {
    let mut weight = Poly320::ZERO;
    weight.set_coefficient(limb, Poly64::ONE);
    weight
}

fn observe(challenger: &mut FlockChallenger, values: &[Challenge]) {
    for value in values {
        challenger.observe_slice(&value.coefficients());
    }
}

/// One round of the sumcheck on the verifier's side: the claim after it, and its challenge.
///
/// The first round is told the cover's sum, its value at one; its value at zero is the claim it starts from.
fn round(
    challenger: &mut FlockChallenger,
    running: Challenge,
    [q0, q_inf]: [Challenge; 2],
    cover_sum: Option<Challenge>,
) -> (Challenge, Challenge) {
    observe(challenger, &[cover_sum.unwrap_or(q0), q_inf]);
    let r: Challenge = challenger.sample();
    (extrapolate_01inf(q0, cover_sum.unwrap_or(running + q0), q_inf, r), r)
}

/// The cover's weights: the equality polynomial at a point the verifier draws, on the odd words.
fn cover_point(challenger: &mut FlockChallenger, layout: &Layout) -> Vec<Challenge> {
    (0..layout.mask.log_bits - 7).map(|_| challenger.sample()).collect()
}

/// The claims on the region: the cover's sum, then the extension at the sumcheck's point.
fn region_claims(
    layout: &Layout,
    mut cover: Vec<Challenge>,
    cover_sum: Challenge,
    point: Vec<Challenge>,
    value: Challenge,
) -> [WeightedClaim<Challenge>; 2] {
    cover.push(Challenge::ONE);
    [region_claim(layout, cover, cover_sum), region_claim(layout, point, value)]
}

/// The claim that the region's words, each read as a field element, have extension `value` at `point`.
fn region_claim(layout: &Layout, point: Vec<Challenge>, value: Challenge) -> WeightedClaim<Challenge> {
    let low_weights = (0..64).map(|bit| Challenge::from(Poly64::new(1 << bit))).collect();
    let opening = WeightedOpening { high: Point::new(point), low_weights };
    WeightedClaim { opening: opening.within(&layout.mask.selector(layout.num_variables)), value }
}

/// Prove the batch with a masked zerocheck.
///
/// `mask` is `2^(mask_log_bits - 6)` words the caller drew at random for this proof alone.
///
/// # Errors
///
/// The public words or the witness do not fit the batch, or the opening is refused.
///
/// # Panics
///
/// The mask has the wrong length.
pub fn prove(
    config: &FlockConfig,
    batch: &Batch<'_>,
    public: &PublicPorts,
    wiring: &Wiring,
    mut witness: Witness,
    mask: &[u64],
    challenger: &mut FlockChallenger,
) -> Result<HiddenProof, ProvingError> {
    public.bind(batch, challenger)?;
    let layout = Layout::new(batch);
    let pcs = keccak320::witness_commitment(layout.num_variables, &config.pcs, 3)?;
    let mut words = witness.take_z();
    words.resize(1 << (layout.num_variables - 6), 0);
    layout.mask.words_mut(&mut words).copy_from_slice(mask);
    let (commitment, data) = pcs.commit(words, challenger)?;
    let placement = Placement { commitment: &pcs, region: layout.circuit };
    placement.check(batch)?;
    let z = layout.circuit.words(WitnessCommitment::committed_words(&data));
    public.check_words(batch, z)?;
    wiring.check(batch)?;
    wiring.broken(batch, z).map_or(Ok(()), Err)?;

    // The zerocheck with the mask added, then replayed as the verifier will, for the mask's weights.
    let values: Vec<Challenge> = (0..SKIP_SIZE + 2 * (batch.log_n() - K_SKIP))
        .map(|value| Poly320::new(core::array::from_fn(|limb| Poly64::new(mask[word_of(value, limb)]))))
        .collect();
    let mut replay = challenger.clone();
    let (zerocheck, claims) = zerocheck::prove_masked(batch, &witness, &values, config.pow_bits, challenger);
    let (_, mut running, weights) = zerocheck::verify_masked(batch, &zerocheck, config.pow_bits, &mut replay)?;

    let (lincheck, claim, folded) = lincheck::prove_folded(batch, z, &claims, public, wiring, challenger);
    let split = pcs.suffix_tensors(&folded, &claim.point.rest, batch.log_instances() - wiring.log_block());
    let claim = placement.lift(claim);

    // The mask's sumcheck: the weights against the region's words, top variable first.
    let mut w = Challenge::zero_vec(mask.len());
    for (value, &weight) in weights.iter().enumerate() {
        for limb in 0..WIDTH {
            w[word_of(value, limb)] = weight * limb_weight(limb);
        }
    }
    let mut m: Vec<Challenge> = mask.iter().map(|&word| Challenge::from(Poly64::new(word))).collect();
    let cover = cover_point(challenger, &layout);
    let mut cover_sum = Challenge::ZERO;
    for word in (1..mask.len()).step_by(2) {
        w[word] = eq_at(&cover, word / 2);
        cover_sum += w[word] * m[word];
    }
    // The lowest variable first: it pairs each mask word with a cover word, so every later table mixes the two.
    // That round's value at zero is the remainder itself and its value at one the cover's sum: neither is sent
    // again.
    let (mut mask_first, mut mask_rounds, mut point) = (Challenge::ZERO, Vec::new(), Vec::new());
    while w.len() > 1 {
        let pairs = |t: &[Challenge]| -> Vec<(Challenge, Challenge)> { t.chunks(2).map(|p| (p[0], p[0] + p[1])).collect() };
        let (pw, pm) = (pairs(&w), pairs(&m));
        let message = [
            pw.iter().zip(&pm).map(|(a, b)| a.0 * b.0).sum(),
            pw.iter().zip(&pm).map(|(a, b)| a.1 * b.1).sum(),
        ];
        let r;
        (running, r) = round(challenger, running, message, point.is_empty().then_some(cover_sum));
        for (table, pairs) in [(&mut w, pw), (&mut m, pm)] {
            *table = pairs.into_iter().map(|(low, step)| low + r * step).collect();
        }
        if point.is_empty() {
            mask_first = message[1];
        } else {
            mask_rounds.push(message);
        }
        point.push(r);
    }
    point.reverse();
    let mask_value = m[0];
    observe(challenger, &[mask_value]);

    let [cover_claim, value_claim] = region_claims(&layout, cover, cover_sum, point, mask_value);
    let opening = pcs.open(data, &[claim, cover_claim, value_claim], &[split.as_ref(), None, None], challenger)?;
    Ok(HiddenProof { commitment, zerocheck, lincheck, cover_sum, mask_first, mask_rounds, mask_value, opening })
}

/// Verify a masked proof.
///
/// # Errors
///
/// Any check of the plain proof, or the mask does not account for the zerocheck.
pub fn verify(
    config: &FlockConfig,
    batch: &Batch<'_>,
    public: &PublicPorts,
    wiring: &Wiring,
    proof: &HiddenProof,
    challenger: &mut FlockChallenger,
) -> Result<(), VerificationError> {
    public.bind(batch, challenger)?;
    let layout = Layout::new(batch);
    let pcs = keccak320::witness_commitment(layout.num_variables, &config.pcs, 3)?;
    pcs.observe(&proof.commitment, challenger);
    let placement = Placement { commitment: &pcs, region: layout.circuit };
    placement.check(batch)?;

    let (claims, mut running, weights) = zerocheck::verify_masked(batch, &proof.zerocheck, config.pow_bits, challenger)?;
    let claim = lincheck::verify(batch, &claims, public, wiring, &proof.lincheck, challenger)?;

    let log_words = layout.mask.log_bits - 6;
    if proof.mask_rounds.len() != log_words - 1 {
        return Err(VerificationError::Mask);
    }
    let cover = cover_point(challenger, &layout);
    let (first, r) = round(challenger, running, [running, proof.mask_first], Some(proof.cover_sum));
    let mut point = alloc::vec![r];
    running = first;
    for &message in &proof.mask_rounds {
        let r;
        (running, r) = round(challenger, running, message, None);
        point.push(r);
    }
    point.reverse();
    observe(challenger, &[proof.mask_value]);
    // The weights' own extension at the point: each sits at one word.
    let at_point: Challenge = weights
        .iter()
        .enumerate()
        .flat_map(|(value, &weight)| (0..WIDTH).map(move |limb| (word_of(value, limb), weight * limb_weight(limb))))
        .map(|(word, weight)| weight * eq_at(&point, word))
        .sum();
    // The cover's weights there: the equality of the two points, on the odd words.
    let cover_at_point = cover.iter().zip(&point).fold(point[log_words - 1], |acc, (&c, &p)| acc * (c * p + (c + Challenge::ONE) * (p + Challenge::ONE)));
    if running != (at_point + cover_at_point) * proof.mask_value {
        return Err(VerificationError::Mask);
    }

    let [cover_claim, value_claim] = region_claims(&layout, cover, proof.cover_sum, point, proof.mask_value);
    let claims = [placement.lift(claim), cover_claim, value_claim];
    pcs.verify(&proof.commitment, &claims, &proof.opening, challenger)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use p3_keccak::Shake256Hash;
    use rand::rngs::SmallRng;
    use rand::{Rng, SeedableRng};

    use super::*;
    use crate::Builder;

    #[test]
    fn a_masked_proof_verifies_and_a_changed_one_does_not() {
        let log_n = 9;
        let mut rng = SmallRng::seed_from_u64(7);
        let mut c = Builder::new(&[64, 64], &[64]);
        let (x, y) = (c.input(0).to_vec(), c.input(1).to_vec());
        for (bit, wire) in c.and_word(&x, &y).iter().copied().enumerate() {
            c.output(0, bit, wire);
        }
        let circuit = c.finish();
        let rows: Vec<Vec<u64>> = (0..1 << log_n).map(|_| alloc::vec![rng.next_u64(), rng.next_u64()]).collect();
        let batch = Batch::new(&circuit, log_n).unwrap();
        let mask: Vec<u64> = (0..1 << (mask_log_bits(batch.log_n()) - 6)).map(|_| rng.next_u64()).collect();
        let witness = Witness::generate(&circuit, log_n, &rows, &rows[0], |row, words| words.copy_from_slice(row));
        let config = FlockConfig::default();
        let challenger = || FlockChallenger::from_hasher(Vec::new(), Shake256Hash);
        let (public, wiring) = (PublicPorts::default(), Wiring::default());
        let proof = prove(&config, &batch, &public, &wiring, witness, &mask, &mut challenger()).unwrap();
        verify(&config, &batch, &public, &wiring, &proof, &mut challenger()).unwrap();

        // Invariant: the masked messages differ from the plain ones, and a changed mask value is refused.
        let mut wrong = proof.clone();
        wrong.cover_sum += Challenge::ONE;
        assert!(verify(&config, &batch, &public, &wiring, &wrong, &mut challenger()).is_err());
        let mut wrong = proof.clone();
        wrong.mask_value += Challenge::ONE;
        assert!(matches!(verify(&config, &batch, &public, &wiring, &wrong, &mut challenger()), Err(VerificationError::Mask)));
        let mut wrong = proof;
        wrong.zerocheck.rounds[0].coeffs[0] += Challenge::ONE;
        assert!(verify(&config, &batch, &public, &wiring, &wrong, &mut challenger()).is_err());
    }
}

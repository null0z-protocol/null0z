//! A Flock proof that hides its witness (the coin's `docs/zero-knowledge-binary.md`).
//!
//! The circuit is the padded one (`Circuit::padded`): every word of the witness has a free random word beside
//! it, on the side the word's top index bit names. So whatever the lincheck or the opening shows is a sum over
//! circuit words and random words both, which is what `zk_rank` found a pad must do.
//!
//! The zerocheck's rounds are not linear in the witness, so they get a mask. The mask's region is free words
//! of the first instances' first pairs: its even words are the mask, five words a value, one value for each
//! value the zerocheck sends; its odd words are read by nothing and cover the mask.
//!
//! 1. The zerocheck sends its values with the mask's added.
//! 2. Its last check then leaves a remainder: the mask's values weighed by the verifier's challenges.
//! 3. A sumcheck over the region's words reduces that weighed sum to the region's extension at one point. Its
//!    messages would show sums of mask values, so the verifier first draws weights for the odd words, the prover
//!    sends their weighed sum, and the sumcheck runs on both sets of weights together.
//! 4. The opening proves the cover's sum and the extension's value beside the circuit's own claim.
//!
//! The circuit must carry its own random gates for the zerocheck's `B z` value to hide anything.

use alloc::vec::Vec;

use p3_binary_field::{Poly64, Poly320};
use p3_binary_pcs::whir::preset::keccak320::{self, Commitment, OpeningProof};
use p3_binary_pcs::whir::{WeightedClaim, WeightedOpening};
use p3_challenger::{CanObserve, CanSample};
use p3_field::PrimeCharacteristicRing;
use p3_multilinear_util::point::Point;
use p3_sumcheck::lagrange::extrapolate_01inf;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::config::{FlockChallenger, FlockConfig};
use crate::error::{ProvingError, VerificationError};
use crate::lincheck::{self, LincheckError, LincheckProof, Settling, eq_at};
use crate::ports::PublicPorts;
use crate::skip::{K_SKIP, SKIP_SIZE};
use crate::wiring::Wiring;
use crate::zerocheck::{self, ZerocheckClaims, ZerocheckProof};
use crate::{Batch, Challenge, QuirkyClaim, Witness};

/// Words a mask value takes: the challenge field over one word.
const WIDTH: usize = 5;

/// A masked proof.
#[derive(Clone, Serialize, Deserialize)]
pub struct HiddenProof {
    /// The commitment to the padded witness.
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

/// The base-two logarithm of the bits in the mask's region for a witness of `2^log_n` bits.
#[must_use]
pub const fn mask_log_bits(log_n: usize) -> usize {
    let words = 4 * WIDTH * (SKIP_SIZE + 2 * (log_n - K_SKIP));
    words.next_power_of_two().trailing_zeros() as usize + 6
}

/// The word of the region that holds limb `limb` of mask value `value`: every fourth word, in order.
///
/// The odd words cover the mask's sumcheck. The words between are random and read by nothing but the opening:
/// the two claims on the region show 128 values of 320 bits, more than the odd words alone can cover.
const fn word_of(value: usize, limb: usize) -> usize {
    4 * (WIDTH * value + limb)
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
    (
        extrapolate_01inf(q0, cover_sum.unwrap_or(running + q0), q_inf, r),
        r,
    )
}

/// The cover's weights: the equality polynomial at a point the verifier draws, on the odd words.
fn cover_point(challenger: &mut FlockChallenger, log_n: usize) -> Vec<Challenge> {
    (0..mask_log_bits(log_n) - 7)
        .map(|_| challenger.sample())
        .collect()
}

/// The region's variables: those that count instances, copies of the first kind, and pairs in a copy.
///
/// The pairs are of the first quarter of an instance, or of each copy of a composite's first kind: there the
/// free word is the odd one.
///
/// # Panics
///
/// The batch is smaller than the region.
fn region(batch: &Batch<'_>) -> [usize; 3] {
    let log_words = mask_log_bits(batch.log_n()) - 6;
    let (kind, log_copies) = first_kind(batch);
    let pairs = log_words.min(kind - 8);
    let copies = (log_words - pairs).min(log_copies);
    assert!(
        log_words - pairs - copies <= batch.log_instances(),
        "the batch holds the mask's region"
    );
    [log_words - pairs - copies, copies, pairs]
}

/// The bits of a copy of an instance's first kind, and its copies, both as powers of two.
fn first_kind(batch: &Batch<'_>) -> (usize, usize) {
    let part = batch.circuit().parts().first();
    part.map_or((batch.circuit().k_log(), 0), |part| {
        (part.kind().k_log(), part.log_copies())
    })
}

/// The region's words, in order, as words of the witness.
fn region_words(batch: &Batch<'_>) -> impl Iterator<Item = usize> {
    let [instances, copies, pairs] = region(batch);
    let (words, copy) = (
        1usize << (batch.circuit().k_log() - 6),
        1usize << (first_kind(batch).0 - 6),
    );
    (0..1usize << instances).flat_map(move |i| {
        (0..1usize << copies).flat_map(move |c| {
            (0..1usize << pairs).map(move |pair| i * words + c * copy + 2 * pair + 1)
        })
    })
}

/// The witness's words that hold the mask: the region's even words.
pub fn mask_words(batch: &Batch<'_>) -> impl Iterator<Item = usize> {
    region_words(batch).step_by(4)
}

/// The claims on the region: the cover's sum, then the extension at the sumcheck's point.
fn region_claims(
    batch: &Batch<'_>,
    mut cover: Vec<Challenge>,
    cover_sum: Challenge,
    point: Vec<Challenge>,
    value: Challenge,
) -> [WeightedClaim<Challenge>; 2] {
    cover.push(Challenge::ONE);
    [
        region_claim(batch, &cover, cover_sum),
        region_claim(batch, &point, value),
    ]
}

/// The shapes of the three claims a hidden proof of `batch` opens, each coordinate free or fixed at a bit:
/// the linear check's, the cover's and the mask's. A circuit that checks such a proof is sized by them, with
/// no proof in hand.
#[must_use]
pub fn claim_shapes(batch: &Batch<'_>) -> [Vec<Option<bool>>; 3] {
    // A point of no bit shows which coordinates the region fixes.
    let free = Challenge::from(Poly64::new(2));
    let log_words = mask_log_bits(batch.log_n()) - 6;
    let (cover, point) = (
        alloc::vec![free; log_words - 1],
        alloc::vec![free; log_words],
    );
    let [cover, mask] = region_claims(batch, cover, free, point, free).map(|claim| {
        let fixed = |&at: &Challenge| (at != free).then_some(at == Challenge::ONE);
        claim.opening.high.as_slice().iter().map(fixed).collect()
    });
    [alloc::vec![None; batch.log_n() - 6], cover, mask]
}

/// The claim that the region's words, each read as a field element, have extension `value` at `point`.
///
/// The region is free words of the witness: zeros at the variables it does not span, a one at the pair's own.
fn region_claim(
    batch: &Batch<'_>,
    point: &[Challenge],
    value: Challenge,
) -> WeightedClaim<Challenge> {
    let low_weights = (0..64)
        .map(|bit| Challenge::from(Poly64::new(1 << bit)))
        .collect();
    let [instances, copies, pairs] = region(batch);
    let (kind, _) = first_kind(batch);
    let (copy, pair) = point[instances..].split_at(copies);
    let mut high = Challenge::zero_vec(batch.log_instances() - instances);
    high.extend(&point[..instances]);
    high.extend(Challenge::zero_vec(batch.circuit().k_log() - kind - copies));
    high.extend(copy);
    high.extend(Challenge::zero_vec(kind - 7 - pairs));
    high.extend(pair);
    high.push(Challenge::ONE);
    WeightedClaim {
        opening: WeightedOpening {
            high: Point::new(high),
            low_weights,
        },
        value,
    }
}

/// The first fold a hidden proof needs, and the leaves of that fold a kind must hold, as a power of two.
///
/// Measured, not proven (`zk_rank`): a fold under 4 shows the cells of the second round, and a kind of
/// fewer than 8 leaves shows those of the first.
const MIN_FOLD: usize = 4;
const LOG_LEAVES: usize = 3;

/// The bits a kind of the padded circuit must have, as a power of two: what `Circuit::padded` is given.
#[must_use]
pub const fn kind_log_bits(config: &FlockConfig) -> usize {
    6 + config.pcs.first_folding + LOG_LEAVES
}

/// Refuse a batch whose proof the random words would not cover.
fn covered(config: &FlockConfig, batch: &Batch<'_>) -> Result<(), ProvingError> {
    let circuit = batch.circuit();
    let kinds = circuit.parts().iter().map(|part| part.kind().k_log());
    let k_log = kinds.min().unwrap_or(circuit.k_log());
    let first_folding = config.pcs.first_folding;
    // The rank test proves small on purpose, to find where the cover ends.
    if !cfg!(feature = "blind") && (first_folding < MIN_FOLD || k_log < kind_log_bits(config)) {
        return Err(ProvingError::TooSmall {
            k_log,
            first_folding,
        });
    }
    Ok(())
}

/// Prove the batch with a masked zerocheck.
///
/// The batch is of a padded circuit and the witness its own (`Witness::padded`), the free words drawn at
/// random for this proof alone.
///
/// # Errors
///
/// The public words or the witness do not fit the batch, or the opening is refused.
///
/// # Panics
///
/// The batch is smaller than the mask's region.
pub fn prove(
    config: &FlockConfig,
    batch: &Batch<'_>,
    public: &PublicPorts,
    wiring: &Wiring,
    witness: Witness,
    challenger: &mut FlockChallenger,
) -> Result<HiddenProof, ProvingError> {
    // The witness and its masks are wiped however this ends; the commitment's copy when its opening is done.
    let mut witness = Zeroizing::new(witness);
    covered(config, batch)?;
    public.bind(batch, challenger)?;
    let log_n = batch.log_n();
    let pcs = keccak320::witness_commitment(log_n, &config.pcs, 3)?;
    let z = Zeroizing::new(witness.take_z());
    let mask: Zeroizing<Vec<u64>> =
        Zeroizing::new(region_words(batch).map(|word| z[word]).collect());
    public.check_words(batch, &z)?;
    wiring.check(batch)?;
    wiring.broken(batch, &z).map_or(Ok(()), Err)?;
    let (commitment, data) = pcs.commit(z.to_vec(), challenger)?;

    // The zerocheck with the mask added, then replayed as the verifier will, for the mask's weights.
    let mut values: Vec<Challenge> = (0..SKIP_SIZE + 2 * (batch.log_n() - K_SKIP))
        .map(|value| {
            Poly320::new(core::array::from_fn(|limb| {
                Poly64::new(mask[word_of(value, limb)])
            }))
        })
        .collect();
    let mut replay = challenger.clone();
    let (zerocheck, claims) =
        zerocheck::prove_masked(batch, &witness, &values, config.pow_bits, challenger);
    p3_util::wipe(&mut values);
    let (_, mut running, weights) =
        zerocheck::verify_masked(batch, &zerocheck, config.pow_bits, &mut replay)?;

    let (lincheck, claim) = lincheck::prove_bits(batch, &z, &claims, public, wiring, challenger);

    // The mask's sumcheck: the weights against the region's words, top variable first.
    let mut w = Challenge::zero_vec(mask.len());
    for (value, &weight) in weights.iter().enumerate() {
        for limb in 0..WIDTH {
            w[word_of(value, limb)] = weight * limb_weight(limb);
        }
    }
    let mut m: Vec<Challenge> = mask
        .iter()
        .map(|&word| Challenge::from(Poly64::new(word)))
        .collect();
    let cover = cover_point(challenger, log_n);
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
        let pairs = |t: &[Challenge]| -> Vec<(Challenge, Challenge)> {
            t.chunks(2).map(|p| (p[0], p[0] + p[1])).collect()
        };
        let (pw, mut pm) = (pairs(&w), pairs(&m));
        let message = [
            pw.iter().zip(&pm).map(|(a, b)| a.0 * b.0).sum(),
            pw.iter().zip(&pm).map(|(a, b)| a.1 * b.1).sum(),
        ];
        let r;
        (running, r) = round(
            challenger,
            running,
            message,
            point.is_empty().then_some(cover_sum),
        );
        let fold = |pairs: &[(Challenge, Challenge)]| -> Vec<Challenge> {
            pairs.iter().map(|&(low, step)| low + r * step).collect()
        };
        w = fold(&pw);
        p3_util::wipe(&mut m);
        m = fold(&pm);
        p3_util::wipe(&mut pm);
        if point.is_empty() {
            mask_first = message[1];
        } else {
            mask_rounds.push(message);
        }
        point.push(r);
    }
    point.reverse();
    let mask_value = m[0];
    p3_util::wipe(&mut m);
    observe(challenger, &[mask_value]);

    let [cover_claim, value_claim] = region_claims(batch, cover, cover_sum, point, mask_value);
    let opening = pcs.open(
        data,
        &[claim.into_weighted(), cover_claim, value_claim],
        &[None, None, None],
        challenger,
    )?;
    Ok(HiddenProof {
        commitment,
        zerocheck,
        lincheck,
        cover_sum,
        mask_first,
        mask_rounds,
        mask_value,
        opening,
    })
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
    let lincheck = |claims: &ZerocheckClaims, challenger: &mut FlockChallenger| {
        lincheck::verify(batch, claims, public, wiring, &proof.lincheck, challenger)
            .map(|claim| (claim, ()))
    };
    checked(config, batch, public, proof, challenger, lincheck)
}

/// [`verify`] with the circuit's gates and links unread: the proof's sumchecks, mask and opening are checked,
/// and what the circuit, the public words and the links must come to is given back for who has them
/// ([`Settling::holds`]). `target` is [`lincheck::reduce`]'s. A proof that checks another (a merge) does this
/// much; the rest is linear in the circuit and is a node's.
///
/// # Errors
///
/// As [`verify`], but for the circuit's own part.
pub fn reduce(
    config: &FlockConfig,
    batch: &Batch<'_>,
    public: &PublicPorts,
    wiring: &Wiring,
    proof: &HiddenProof,
    challenger: &mut FlockChallenger,
    target: impl FnOnce(&[Challenge], &[Challenge], Challenge) -> Challenge,
) -> Result<Settling, VerificationError> {
    let lincheck = |claims: &ZerocheckClaims, challenger: &mut FlockChallenger| {
        lincheck::reduce(
            batch,
            claims,
            public,
            wiring,
            &proof.lincheck,
            challenger,
            target,
        )
    };
    checked(config, batch, public, proof, challenger, lincheck)
}

/// A hidden proof's check, the lincheck's own given by `lincheck`, which returns its claim and what it leaves.
fn checked<T>(
    config: &FlockConfig,
    batch: &Batch<'_>,
    public: &PublicPorts,
    proof: &HiddenProof,
    challenger: &mut FlockChallenger,
    lincheck: impl FnOnce(
        &ZerocheckClaims,
        &mut FlockChallenger,
    ) -> Result<(QuirkyClaim, T), LincheckError>,
) -> Result<T, VerificationError> {
    public.bind(batch, challenger)?;
    let log_n = batch.log_n();
    let pcs = keccak320::witness_commitment(log_n, &config.pcs, 3)?;
    pcs.observe(&proof.commitment, challenger);

    let (claims, mut running, weights) =
        zerocheck::verify_masked(batch, &proof.zerocheck, config.pow_bits, challenger)?;
    let (claim, left) = lincheck(&claims, challenger)?;

    let log_words = mask_log_bits(log_n) - 6;
    if proof.mask_rounds.len() != log_words - 1 {
        return Err(VerificationError::Mask);
    }
    let cover = cover_point(challenger, log_n);
    let (first, r) = round(
        challenger,
        running,
        [running, proof.mask_first],
        Some(proof.cover_sum),
    );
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
        .flat_map(|(value, &weight)| {
            (0..WIDTH).map(move |limb| (word_of(value, limb), weight * limb_weight(limb)))
        })
        .map(|(word, weight)| weight * eq_at(&point, word))
        .sum();
    // The cover's weights there: the equality of the two points, on the odd words.
    let cover_at_point = cover
        .iter()
        .zip(&point)
        .fold(point[log_words - 1], |acc, (&c, &p)| {
            acc * (c * p + (c + Challenge::ONE) * (p + Challenge::ONE))
        });
    if running != (at_point + cover_at_point) * proof.mask_value {
        return Err(VerificationError::Mask);
    }

    let [cover_claim, value_claim] =
        region_claims(batch, cover, proof.cover_sum, point, proof.mask_value);
    let claims = [claim.into_weighted(), cover_claim, value_claim];
    pcs.verify(&proof.commitment, &claims, &proof.opening, challenger)?;
    Ok(left)
}

#[cfg(test)]
pub(crate) mod tests {
    use alloc::vec::Vec;

    use p3_keccak::Shake256Hash;
    use rand::rngs::SmallRng;
    use rand::{Rng, SeedableRng};

    use super::*;
    use crate::Builder;

    /// The shapes of the three claims a payment's opening carries, which a merge's circuit is sized by: the
    /// bits, the first kind, and the region's instances, copies and pairs.
    #[test]
    fn the_claims_of_a_payments_opening_have_these_shapes() {
        let mut config = FlockConfig::default();
        config.pcs.first_folding = 5;
        let padded = crate::gadgets::payment::signed::<2>().padded(kind_log_bits(&config));
        let batch = Batch::new(&padded, 0).unwrap();
        let (kind, log_copies) = first_kind(&batch);
        std::eprintln!(
            "SHAPES {:?}",
            (
                batch.log_n(),
                padded.k_log(),
                kind,
                log_copies,
                region(&batch),
                mask_log_bits(batch.log_n()),
                SKIP_SIZE,
                K_SKIP
            )
        );
    }

    #[test]
    fn the_masks_circuit_runs_a_proofs_own_mask() {
        // Invariant: from the transcript's state after the linear check, the circuit draws the cover's point
        // and the rounds' challenges as the verifier does, so an honest proof's mask closes in it; its links
        // hold on that witness and on no other value sent.
        use crate::gadgets::mask::{Given, Mask};

        let log_n = 11;
        let mut rng = SmallRng::seed_from_u64(11);
        let mut c = Builder::new(&[64, 64], &[64]);
        let (x, y) = (c.input(0).to_vec(), c.input(1).to_vec());
        for (bit, wire) in c.and_word(&x, &y).iter().copied().enumerate() {
            c.output(0, bit, wire);
        }
        let circuit = c.finish();
        let rows: Vec<Vec<u64>> = (0..1 << log_n)
            .map(|_| alloc::vec![rng.next_u64(), rng.next_u64()])
            .collect();
        let config = FlockConfig::default();
        let log_bits = kind_log_bits(&config);
        let padded = circuit.padded(log_bits);
        let batch = Batch::new(&padded, log_n).unwrap();
        let witness = Witness::generate(&circuit, log_n, &rows, &rows[0], |row, words| {
            words.copy_from_slice(row)
        })
        .padded(&circuit, log_bits, || rng.next_u64());
        let challenger = || FlockChallenger::from_hasher(Vec::new(), Shake256Hash);
        let (public, wiring) = (PublicPorts::default(), Wiring::default());
        let proof = prove(
            &config,
            &batch,
            &public,
            &wiring,
            witness,
            &mut challenger(),
        )
        .unwrap();
        verify(&config, &batch, &public, &wiring, &proof, &mut challenger()).unwrap();

        // The verifier's steps before the mask, and the state its first draw reads: eight lanes from the last.
        let mut seen = challenger();
        public.bind(&batch, &mut seen).unwrap();
        let pcs = keccak320::witness_commitment(batch.log_n(), &config.pcs, 3).unwrap();
        pcs.observe(&proof.commitment, &mut seen);
        let (claims, running, weights) =
            zerocheck::verify_masked(&batch, &proof.zerocheck, config.pow_bits, &mut seen).unwrap();
        let _claim = lincheck::verify(
            &batch,
            &claims,
            &public,
            &wiring,
            &proof.lincheck,
            &mut seen,
        )
        .unwrap();
        let (bound, left) = seen.inner().buffers();
        assert_eq!(bound.len(), 64, "the state alone: a draw was the last");
        let state: [u64; 8] = core::array::from_fn(|lane| {
            u64::from_le_bytes(bound[8 * lane..8 * lane + 8].try_into().unwrap())
        });
        let left = left.len() / 8;
        let limbs = |element: Challenge| element.coefficients().map(Poly64::to_bits);
        let weights: Vec<[u64; 5]> = weights.iter().map(|&weight| limbs(weight)).collect();
        let later: Vec<[[u64; 5]; 2]> = proof
            .mask_rounds
            .iter()
            .map(|pair| pair.map(limbs))
            .collect();
        let given = |value: Challenge| Given {
            state,
            claim: limbs(running),
            weights: &weights,
            cover_sum: limbs(proof.cover_sum),
            first: limbs(proof.mask_first),
            rounds: &later,
            value: limbs(value),
        };
        let mask = Mask {
            rounds: mask_log_bits(batch.log_n()) - 6,
            values: weights.len(),
            left,
        };
        let made = mask.circuit();
        let (filled, ran) = mask.witness(&made, &given(proof.mask_value));
        // The points and the claim the rounds end at are the verifier's own.
        let cover = cover_point(&mut seen, batch.log_n());
        assert_eq!(
            ran.cover,
            cover.iter().map(|&c| limbs(c)).collect::<Vec<_>>()
        );
        let (mut claim, r) = round(
            &mut seen,
            running,
            [running, proof.mask_first],
            Some(proof.cover_sum),
        );
        let mut point = alloc::vec![r];
        for &message in &proof.mask_rounds {
            let r;
            (claim, r) = round(&mut seen, claim, message, None);
            point.push(r);
        }
        point.reverse();
        assert_eq!(
            ran.point,
            point.iter().map(|&r| limbs(r)).collect::<Vec<_>>()
        );
        assert_eq!(ran.claim, limbs(claim));
        assert_eq!(ran.closes, ran.claim, "an honest proof's mask closes");
        let links = Wiring::new(0, mask.links(&made, 0));
        let alone = Batch::new(&made, 0).unwrap();
        assert_eq!(links.broken(&alone, filled.z()), None);
        let (other, ran) = mask.witness(&made, &given(proof.mask_value + Challenge::ONE));
        assert_ne!(ran.closes, ran.claim);
        assert!(links.broken(&alone, other.z()).is_some());
        std::eprintln!(
            "MASK rounds {}, values {}, lanes left {}, bits 2^{}, products {}",
            mask.rounds,
            mask.values,
            mask.left,
            made.k_log(),
            made.num_ands()
        );
    }

    /// The transcript's bytes, kept as a verifier binds and draws them.
    struct Seen {
        inner: p3_challenger::HashChallenger<u8, Shake256Hash, 64>,
        log: Option<std::sync::Arc<std::sync::Mutex<Vec<(bool, u8)>>>>,
    }
    // A copy is a grind's trial: it keeps nothing.
    impl Clone for Seen {
        fn clone(&self) -> Self {
            Self {
                inner: self.inner.clone(),
                log: None,
            }
        }
    }
    impl CanObserve<u8> for Seen {
        fn observe(&mut self, byte: u8) {
            if let Some(log) = &self.log {
                log.lock().unwrap().push((true, byte));
            }
            self.inner.observe(byte);
        }
    }
    impl CanSample<u8> for Seen {
        fn sample(&mut self) -> u8 {
            let byte = self.inner.sample();
            if let Some(log) = &self.log {
                log.lock().unwrap().push((false, byte));
            }
            byte
        }
    }
    type Kept = p3_binary_field::BinaryChallenger<Poly64, Seen>;

    #[test]
    fn the_zerochecks_circuit_replays_a_proofs_own_zerocheck() {
        // Invariant: from the state the transcript's header leaves, the circuit draws the coordinates and the
        // challenges as the verifier does and comes to its weights and to what it leaves for the mask; its
        // links hold on that witness and on no other evaluation.
        use p3_symmetric::CryptographicHasher;

        use crate::gadgets::zerocheck::{Given, Zerocheck};

        let log_n = 11;
        let mut rng = SmallRng::seed_from_u64(12);
        let mut c = Builder::new(&[64, 64], &[64]);
        let (x, y) = (c.input(0).to_vec(), c.input(1).to_vec());
        for (bit, wire) in c.and_word(&x, &y).iter().copied().enumerate() {
            c.output(0, bit, wire);
        }
        let circuit = c.finish();
        let rows: Vec<Vec<u64>> = (0..1 << log_n)
            .map(|_| alloc::vec![rng.next_u64(), rng.next_u64()])
            .collect();
        let batch = Batch::new(&circuit, log_n).unwrap();
        let witness = Witness::generate(&circuit, log_n, &rows, &rows[0], |row, words| {
            words.copy_from_slice(row)
        });
        let values: Vec<Challenge> = (0..SKIP_SIZE + 2 * (batch.log_n() - K_SKIP))
            .map(|_| Poly320::new(core::array::from_fn(|_| Poly64::new(rng.next_u64()))))
            .collect();
        let fresh = |log| {
            Kept::new(Seen {
                inner: p3_challenger::HashChallenger::new(Vec::new(), Shake256Hash),
                log,
            })
        };
        let (proof, _) = zerocheck::prove_masked(&batch, &witness, &values, 0, &mut fresh(None));
        let log = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let (claims, left, weights) =
            zerocheck::verify_masked(&batch, &proof, 0, &mut fresh(Some(log.clone()))).unwrap();
        // The header is all that is bound before the first draw, and the state is its hash.
        let events = log.lock().unwrap().clone();
        let header = events
            .iter()
            .take_while(|event| event.0)
            .map(|event| event.1);
        let hashed: [u8; 64] = Shake256Hash.hash_iter(header);
        let state: [u64; 8] = core::array::from_fn(|lane| {
            u64::from_le_bytes(hashed[8 * lane..8 * lane + 8].try_into().unwrap())
        });
        let limbs = |element: Challenge| element.coefficients().map(Poly64::to_bits);
        let each = |of: &[Challenge]| of.iter().map(|&x| limbs(x)).collect::<Vec<_>>();
        let (first, rounds) = (
            each(&proof.round1),
            proof.rounds.iter().map(|round| round.coeffs.map(limbs)),
        );
        let rounds: Vec<[[u64; 5]; 2]> = rounds.collect();
        let given = |evals: [Challenge; 3]| Given {
            state,
            first: &first,
            rounds: &rounds,
            evals: evals.map(limbs),
        };
        let shape = Zerocheck {
            rounds: batch.log_n() - K_SKIP,
            left: 8,
        };
        let made = shape.circuit();
        let (filled, ran) = shape.witness(&made, &given(proof.evals));
        assert_eq!(ran.skip, limbs(claims.point.skip));
        let mut point = ran.challenges.clone();
        point.reverse();
        assert_eq!(point, each(&claims.point.rest));
        assert_eq!(ran.weights, each(&weights));
        assert_eq!(ran.left, limbs(left));
        let links = Wiring::new(0, shape.links(&made, 0));
        let alone = Batch::new(&made, 0).unwrap();
        assert_eq!(links.broken(&alone, filled.z()), None);
        // Another evaluation leaves another claim: with what is left held to the proof's, a link breaks.
        let words = shape.words(&made);
        let mut fixed = shape.links(&made, 0);
        fixed.extend(
            words
                .left
                .clone()
                .zip(limbs(left))
                .map(|(word, limb)| crate::wiring::Link::fixed((0, word), limb)),
        );
        let fixed = Wiring::new(0, fixed);
        assert_eq!(fixed.broken(&alone, filled.z()), None);
        let mut evals = proof.evals;
        evals[2] += Challenge::ONE;
        let (other, _) = shape.witness(&made, &given(evals));
        assert!(fixed.broken(&alone, other.z()).is_some());
        std::eprintln!(
            "ZEROCHECK rounds {}, values {}, bits 2^{}, products {}",
            shape.rounds,
            shape.values(),
            made.k_log(),
            made.num_ands()
        );
    }

    #[test]
    fn the_linear_checks_circuit_runs_a_proofs_own_rounds() {
        // Invariant: from the state the bound claims leave, the circuit draws the batching challenge, the
        // rounds' challenges and the skip coordinate as the verifier does and comes to what its rounds end at
        // and to the claim it leaves; its links hold on that witness and on no other slice.
        use p3_symmetric::CryptographicHasher;

        use crate::gadgets::lincheck::{Given, Lincheck};

        let log_n = 11;
        let mut rng = SmallRng::seed_from_u64(13);
        let mut c = Builder::new(&[64, 64], &[64]);
        let (x, y) = (c.input(0).to_vec(), c.input(1).to_vec());
        for (bit, wire) in c.and_word(&x, &y).iter().copied().enumerate() {
            c.output(0, bit, wire);
        }
        let circuit = c.finish();
        let rows: Vec<Vec<u64>> = (0..1 << log_n)
            .map(|_| alloc::vec![rng.next_u64(), rng.next_u64()])
            .collect();
        let batch = Batch::new(&circuit, log_n).unwrap();
        let witness = Witness::generate(&circuit, log_n, &rows, &rows[0], |row, words| {
            words.copy_from_slice(row)
        });
        let (public, wiring) = (PublicPorts::default(), Wiring::default());
        let fresh = |log| {
            Kept::new(Seen {
                inner: p3_challenger::HashChallenger::new(Vec::new(), Shake256Hash),
                log,
            })
        };
        let mut prover = fresh(None);
        let (zero, claims) = zerocheck::prove(&batch, &witness, 0, &mut prover);
        let (proof, _) = lincheck::prove(&batch, &witness, &claims, &public, &wiring, &mut prover);
        let log = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut verifier = fresh(Some(log.clone()));
        let claims = zerocheck::verify(&batch, &zero, 0, &mut verifier).unwrap();
        let before = log.lock().unwrap().len();
        let (claim, settling) = lincheck::reduce(
            &batch,
            &claims,
            &public,
            &wiring,
            &proof,
            &mut verifier,
            |_, _, _| Challenge::ZERO,
        )
        .unwrap();
        assert!(settling.holds(&batch, &public, &wiring));
        // The transcript run again from its bytes: the state at the linear check's first draw.
        let events = log.lock().unwrap().clone();
        let (mut input, mut left, mut state) = (Vec::new(), 0, None);
        for (at, &(observed, byte)) in events.iter().enumerate() {
            if observed {
                left = 0;
                input.push(byte);
                continue;
            }
            if left == 0 {
                let hashed: [u8; 64] = Shake256Hash.hash_iter(input.iter().copied());
                (input, left) = (hashed.to_vec(), 64);
                if at >= before && state.is_none() {
                    state = Some(hashed);
                }
            }
            left -= 1;
        }
        let hashed = state.expect("a draw of the linear check");
        let state: [u64; 8] = core::array::from_fn(|lane| {
            u64::from_le_bytes(hashed[8 * lane..8 * lane + 8].try_into().unwrap())
        });
        let limbs = |element: Challenge| element.coefficients().map(Poly64::to_bits);
        let each = |of: &[Challenge]| of.iter().map(|&x| limbs(x)).collect::<Vec<_>>();
        let rounds: Vec<[[u64; 5]; 2]> = proof.rounds.iter().map(|pair| pair.map(limbs)).collect();
        let evals = [claims.a, claims.b, claims.c].map(limbs);
        fn given<'a>(
            state: [u64; 8],
            evals: [[u64; 5]; 3],
            rounds: &'a [[[u64; 5]; 2]],
            slices: &'a [[u64; 5]],
        ) -> Given<'a> {
            Given {
                state,
                evals,
                target: [0; 5],
                rounds,
                slices,
            }
        }
        let shape = Lincheck {
            rounds: rounds.len(),
            ports: 0,
            wires: 0,
            left: 8,
        };
        let made = shape.circuit();
        let mut slices = each(&proof.slices);
        let (filled, ran) = shape.witness(&made, &given(state, evals, &rounds, &slices));
        assert_eq!(ran.alpha, limbs(settling.alpha));
        assert_eq!(ran.challenges, each(&settling.point));
        assert_eq!(ran.expected, limbs(settling.expected));
        assert_eq!(
            (ran.skip, ran.value),
            (limbs(claim.point.skip), limbs(claim.value))
        );
        assert_eq!(
            ran.basis,
            each(&claim.clone().into_weighted().opening.low_weights)
        );
        // With the value held to the claim's, another slice breaks a link.
        let words = shape.words(&made);
        let mut links = shape.links(&made, 0);
        links.extend(
            words
                .value
                .clone()
                .zip(ran.value)
                .map(|(word, limb)| crate::wiring::Link::fixed((0, word), limb)),
        );
        let links = Wiring::new(0, links);
        let alone = Batch::new(&made, 0).unwrap();
        assert_eq!(links.broken(&alone, filled.z()), None);
        slices[5][0] ^= 1;
        assert!(
            links
                .broken(
                    &alone,
                    shape
                        .witness(&made, &given(state, evals, &rounds, &slices))
                        .0
                        .z()
                )
                .is_some()
        );
        std::eprintln!(
            "LINCHECK rounds {}, bits 2^{}, products {}",
            shape.rounds,
            made.k_log(),
            made.num_ands()
        );
    }

    #[test]
    fn the_verifiers_circuit_checks_a_hidden_proof_whole() {
        let log_n = 11;
        let mut rng = SmallRng::seed_from_u64(14);
        let mut c = Builder::new(&[64, 64], &[64]);
        let (x, y) = (c.input(0).to_vec(), c.input(1).to_vec());
        for (bit, wire) in c.and_word(&x, &y).iter().copied().enumerate() {
            c.output(0, bit, wire);
        }
        let circuit = c.finish();
        let rows: Vec<Vec<u64>> = (0..1 << log_n)
            .map(|_| alloc::vec![rng.next_u64(), rng.next_u64()])
            .collect();
        let config = FlockConfig::default();
        let log_bits = kind_log_bits(&config);
        let padded = circuit.padded(log_bits);
        let batch = Batch::new(&padded, log_n).unwrap();
        let witness = Witness::generate(&circuit, log_n, &rows, &rows[0], |row, words| {
            words.copy_from_slice(row)
        })
        .padded(&circuit, log_bits, || rng.next_u64());
        verifier_checks(&config, &batch, (&Wiring::default(), &[]), witness, None);
    }

    /// A merge of one: a hidden proof the size of a payment's, at a payment's settings, checked by the
    /// verifier's circuit dealt over a block, and that circuit's own proof made and checked.
    #[test]
    #[ignore = "gigabytes and a minute: run alone, by name"]
    fn the_verifiers_circuit_of_a_payments_size_is_proved() {
        use crate::gadgets::Gadget;
        use crate::gadgets::keccak_rounds::KeccakRounds;
        use rand::RngExt;

        let set = |name: &str, default: usize| {
            std::env::var(name).map_or(default, |value| value.parse().unwrap())
        };
        let mut config = FlockConfig::default();
        (
            config.pcs.first_folding,
            config.pcs.security_bits,
            config.pcs.log_inv_rate,
        ) = (5, 192, set("FLOCK_RATE", 4));
        let (log_bits, log_copies) = (kind_log_bits(&config), 14);
        let circuit = crate::Circuit::composite(alloc::vec![(KeccakRounds::circuit(), log_copies)]);
        let mut rng = SmallRng::seed_from_u64(0x28);
        let rows: Vec<KeccakRounds> = (0..1 << log_copies)
            .map(|_| KeccakRounds {
                state: rng.random(),
                constants: KeccakRounds::constants(0),
            })
            .collect();
        let pieces = KeccakRounds::witness(circuit.parts()[0].kind(), log_copies, &rows, &rows[0]);
        let witness =
            Witness::composite(&circuit, &[pieces]).padded(&circuit, log_bits, || rng.next_u64());
        let padded = circuit.padded(log_bits);
        verifier_checks(
            &config,
            &Batch::new(&padded, 0).unwrap(),
            (&Wiring::default(), &[]),
            witness,
            Some(set("FLOCK_LOG_BLOCK", 9)),
        );
    }

    #[test]
    fn the_verifiers_circuit_checks_a_proof_with_links_and_no_mask() {
        use crate::gadgets::Gadget;
        use crate::gadgets::mul64::{Mul64, SLOTS};
        use rand::RngExt;

        // Blocks of two multiplications, the first one's product the second one's first factor.
        let (circuit, log_n) = (Mul64::circuit(), 10);
        let mut rng = SmallRng::seed_from_u64(7);
        let product = |a: [u64; 5], b: [u64; 5]| {
            (Challenge::new(a.map(Poly64::new)) * Challenge::new(b.map(Poly64::new)))
                .coefficients()
                .map(Poly64::to_bits)
        };
        let mut rows: Vec<Mul64> = Vec::new();
        for _ in 0..(1 << log_n) / (2 * SLOTS) {
            let (a, b): ([u64; 5], [u64; 5]) = (rng.random(), rng.random());
            rows.extend(Mul64::instances(a, b));
            rows.extend(Mul64::instances(product(a, b), rng.random()));
        }
        let links = [
            Mul64::links(&circuit, 0, None),
            Mul64::links(&circuit, SLOTS, Some(0)),
        ]
        .concat();
        let (wiring, batch) = (Wiring::new(5, links), Batch::new(&circuit, log_n).unwrap());
        let (config, public) = (FlockConfig::default(), PublicPorts::default());
        let witness = Mul64::witness(&circuit, log_n, &rows, &rows[0]);
        let challenger = || FlockChallenger::from_hasher(Vec::new(), Shake256Hash);
        let proof = crate::prove_wired(
            &config,
            &batch,
            &public,
            &wiring.pinned(&[]),
            witness,
            &mut challenger(),
        )
        .unwrap();
        wired_checks(&config, &batch, &wiring, &[], &proof, None);
    }

    /// The verifier's circuit of a proof with links and no mask, which a merge's own proof is, run on it: the
    /// zerocheck leaves nothing, the linear check draws the links' coordinates, one claim is opened. With
    /// `deal`, dealt over a block of that many instances, as a power of two, and proved: a merge of a merge.
    fn wired_checks(
        config: &FlockConfig,
        batch: &Batch<'_>,
        unpinned: &Wiring,
        pins: &[u64],
        proof: &crate::FlockProof,
        deal: Option<usize>,
    ) {
        use p3_binary_pcs::whir::BitCommitment;
        use p3_symmetric::{CompressionFunctionFromHasher, SerializingHasher};

        use crate::gadgets::merge::Merge;
        use crate::gadgets::read::Read;
        use crate::gadgets::sumchecks::{Given, Sumchecks};
        use crate::gadgets::verifier::{self, Verifier};

        let challenger = || FlockChallenger::from_hasher(Vec::new(), Shake256Hash);
        let lanes = |bytes: &[u8]| -> Vec<u64> {
            bytes
                .chunks(8)
                .map(|lane| u64::from_le_bytes(lane.try_into().unwrap()))
                .collect()
        };
        let limbs = |element: Challenge| element.coefficients().map(Poly64::to_bits);
        let each = |of: &[Challenge]| of.iter().map(|&x| limbs(x)).collect::<Vec<_>>();
        let pairs =
            |of: &[[Challenge; 2]]| of.iter().map(|pair| pair.map(limbs)).collect::<Vec<_>>();
        let public = PublicPorts::default();
        let wiring = &unpinned.pinned(pins);
        let (zero, linear) = (&proof.piop.zerocheck, &proof.piop.lincheck);

        // The verifier's own run to the opening; the target it is told is the links' own.
        let mut seen = challenger();
        public.bind(batch, &mut seen).unwrap();
        let pcs = keccak320::witness_commitment(batch.log_n(), &config.pcs, 1).unwrap();
        pcs.observe(&proof.commitment, &mut seen);
        let bound = lanes(seen.inner().buffers().0);
        let claims = zerocheck::verify(batch, zero, config.pow_bits, &mut seen).unwrap();
        let (_, trial) = lincheck::reduce(
            batch,
            &claims,
            &public,
            wiring,
            linear,
            &mut seen.clone(),
            |_, _, _| Challenge::ZERO,
        )
        .unwrap();
        let target = trial
            .target(batch, &public, wiring)
            .expect("a settling of the batch");
        let (claim, settling) = lincheck::reduce(
            batch,
            &claims,
            &public,
            wiring,
            linear,
            &mut seen,
            |_, _, _| target,
        )
        .unwrap();
        let clock = std::time::Instant::now();
        assert!(settling.holds(batch, &public, wiring));
        let settled = clock.elapsed();
        let opened = [claim.into_weighted()];

        // What a block's checker does of the settling instead: it is told the links' weight and the sum of
        // the constants that are every node's, weighs the node's own pins, and is left two claims of the
        // unpinned wiring, which fold with every other node's and are weighed once.
        use crate::wiring::fold::{ConstantsClaim, WiringClaim};
        let links = settling.wires[1..].to_vec();
        let at = WiringClaim {
            links: links.clone(),
            words: settling.point.clone(),
            value: Challenge::ZERO,
        };
        let bits = crate::skip::lagrange_weights(settling.wires[0], 64).to_vec();
        let weight = unpinned.weight(&at);
        let sum_told = unpinned.constants(&ConstantsClaim {
            links,
            bits,
            value: Challenge::ZERO,
        });
        let own = |at: &ConstantsClaim| unpinned.pinned_constants(at, pins);
        let clock = std::time::Instant::now();
        let weighed = settling
            .weighed(batch, &public, wiring, weight)
            .expect("the links' weight");
        let summed = settling
            .pinned(batch, &public, wiring, sum_told, own)
            .expect("the constants' sum");
        let light = clock.elapsed();
        assert!(
            settling
                .weighed(batch, &public, wiring, weight + Challenge::ONE)
                .is_none()
        );
        assert!(
            settling
                .pinned(batch, &public, wiring, sum_told + Challenge::ONE, own)
                .is_none()
        );
        // The claims folded (here the one), and the wiring weighed at what is left.
        let (weights, sums) = (
            core::slice::from_ref(&weighed),
            core::slice::from_ref(&summed),
        );
        let (fold, _) = unpinned.fold(batch, weights, &mut challenger());
        let (fold_constants, _) = unpinned.fold_constants(sums, &mut challenger());
        let clock = std::time::Instant::now();
        let left = Wiring::folded(weights, &fold, &mut challenger()).unwrap();
        let left_constants =
            Wiring::folded_constants(sums, &fold_constants, &mut challenger()).unwrap();
        let folded = clock.elapsed();
        assert!(
            unpinned.holds(&left) && unpinned.constants(&left_constants) == left_constants.value
        );
        std::eprintln!(
            "SETTLED LIGHTLY in {light:?} a node ({} pins), the folds checked in {folded:?} ({} bytes), the wiring weighed twice in {:?}",
            pins.len(),
            postcard::to_allocvec(&(&fold.rounds, &fold_constants.rounds))
                .unwrap()
                .len(),
            clock.elapsed() - folded
        );

        // The opening's transcript kept from where the linear check leaves it, for the headers.
        let sponge = keccak320::Sponge::new(p3_keccak::KeccakF {});
        let kept = BitCommitment::<Poly64, Challenge, keccak320::PlainMmcs, Kept>::new(
            batch.log_n(),
            &config.pcs,
            1,
            |cap| {
                keccak320::PlainMmcs::new(
                    SerializingHasher::new(sponge),
                    CompressionFunctionFromHasher::new(sponge),
                    cap,
                )
            },
        )
        .unwrap();
        let log = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut verifier = Kept::new(Seen {
            inner: p3_challenger::HashChallenger::new(
                seen.inner().buffers().0.to_vec(),
                Shake256Hash,
            ),
            log: Some(log.clone()),
        });
        kept.verify(&proof.commitment, &opened, &proof.opening, &mut verifier)
            .unwrap();
        let events = log.lock().unwrap().clone();
        let run_from = |from: usize| -> Vec<u64> {
            let bytes: Vec<u8> = (events[from..].iter())
                .take_while(|event| event.0)
                .map(|event| event.1)
                .collect();
            lanes(&bytes)
        };
        let shapes = alloc::vec![alloc::vec![None; opened[0].opening.high.as_slice().len()]];
        let claimed = 5 * shapes[0].len() + 5 * 64 + 320;
        let stated = run_from(0);
        let opening_header = run_from(8 * stated.len() + 8 * 5 * 10);
        // The same headers from the parameters and the claims' widths alone.
        let widths: Vec<usize> = shapes.iter().map(Vec::len).collect();
        let worked =
            crate::gadgets::read::headers(&pcs, &widths).expect("claims of the commitment");
        assert_eq!(worked[0], stated[..stated.len() - claimed]);
        assert_eq!(worked[1], opening_header);
        let read = Read::new(
            &pcs,
            &config.pcs,
            shapes[0].len() + 6,
            &shapes,
            &proof.opening,
        )
        .expect("an opening's proof");
        assert_eq!(
            Some(&read.opening),
            crate::gadgets::read::shape(&pcs, &config.pcs, shapes[0].len() + 6, &shapes, 0)
                .as_ref()
        );
        let headers = [
            zerocheck::header(batch, config.pow_bits),
            lincheck::header(batch, &public, wiring),
        ];
        let whole = Verifier {
            sumchecks: Sumchecks {
                variables: batch.log_n() - K_SKIP,
                rounds: linear.rounds.len(),
                drawn: [settling.ports.len(), settling.wires.len()],
                bound: bound.len(),
                headers: [headers[0].len(), headers[1].len()],
                masked: false,
            },
            headers: [stated.len() - claimed, opening_header.len()],
            opening: read.opening.clone(),
        };
        let of = Verifier::of(config, batch, wiring, false).expect("a verifier of the parameters");
        assert_eq!(whole, of.0, "the verifier's shape is the parameters' alone");
        let (first, slices) = (each(&zero.round1), each(&linear.slices));
        let coeffs: Vec<[[u64; 5]; 2]> = zero
            .rounds
            .iter()
            .map(|round| round.coeffs.map(limbs))
            .collect();
        let rounds = pairs(&linear.rounds);
        let given = verifier::Given {
            sumchecks: Given {
                bound: &bound,
                headers: [&headers[0], &headers[1]],
                first: &first,
                zerocheck: &coeffs,
                evals: zero.evals.map(limbs),
                target: limbs(target),
                lincheck: &rounds,
                slices: &slices,
                cover_sum: [0; 5],
                mask_first: [0; 5],
                mask: &[],
                value: [0; 5],
            },
            headers: [&stated[..stated.len() - claimed], &opening_header],
            read: &read,
        };
        let told = |settling| verifier::Told {
            bound: &bound[..bound.len() - 8],
            headers: [
                &headers[0],
                &headers[1],
                &stated[..stated.len() - claimed],
                &opening_header,
            ],
            settling,
        };
        let mut wrong = settling.clone();
        wrong.target += Challenge::ONE;
        let closes = |ran: &verifier::Ran| {
            assert_eq!(
                ran.opening.closes, ran.opening.claim,
                "an honest proof's opening closes"
            );
            assert_eq!(ran.opening.values, alloc::vec![limbs(opened[0].value)]);
            assert_eq!(
                ran.sumchecks.zerocheck.left, [0; 5],
                "a zerocheck with no mask leaves nothing"
            );
            assert_eq!(ran.sumchecks.lincheck.expected, limbs(settling.expected));
        };
        let nodes: usize = std::env::var("FLOCK_NODES").map_or(1, |nodes| nodes.parse().unwrap());
        let merge = Merge(alloc::vec![whole.clone(); if deal.is_some() { nodes } else { 1 }]);
        let great = merge.circuit();
        if let Some(log_block) = deal {
            let dealt = merge.dealt(log_block);
            let (small, ran) = merge.witness_dealt(&dealt, &alloc::vec![given; nodes]);
            closes(&ran[0]);
            let block = Batch::new(dealt.circuit(), dealt.log_block()).unwrap();
            // What who checks the top does of the merges under it: from each one's pins and what is carried of
            // it, the top's pins, and the claims left of the shape's wiring, folded and weighed once.
            use crate::gadgets::tree::{self, Carried, Merged, Shape};
            let stated =
                verifier::Stated::new(config, batch, &[shapes[0].len()]).expect("a statement");
            assert_eq!(
                stated.told(&headers[1], &settling).values(),
                told(&settling).values()
            );
            let level = [Shape {
                batch: *batch,
                unpinned,
                pins: pins.len(),
                stated: &stated,
            }];
            let carried = Carried {
                settling: settling.clone(),
                weight,
                constants: sum_told,
            };
            let under = |carried: &Carried| alloc::vec![Merged::Node(0, alloc::vec![Merged::Leaf(pins.to_vec())], carried.clone()); nodes];
            let clock = std::time::Instant::now();
            let mut left = alloc::vec![Default::default()];
            let values =
                tree::pins(&level, &under(&carried), &mut left).expect("merges of the shape");
            let walked = clock.elapsed();
            assert_eq!(values, Merge::values(&alloc::vec![told(&settling); nodes]));
            let other = Carried {
                weight: weight + Challenge::ONE,
                ..carried.clone()
            };
            assert!(
                tree::pins(&level, &under(&other), &mut alloc::vec![Default::default()]).is_none()
            );
            let folds = tree::fold(&level, &left, &mut challenger());
            let clock = std::time::Instant::now();
            assert!(tree::holds(&level, &left, &folds, &mut challenger()));
            let rounds: Vec<_> = folds
                .iter()
                .flatten()
                .flatten()
                .map(|fold| &fold.rounds)
                .collect();
            std::eprintln!(
                "TREE of {nodes} merges under a top: walked in {walked:?}, the shape's folds checked and its wiring weighed in {:?}; carried {} bytes a merge, the folds {} bytes",
                clock.elapsed(),
                postcard::to_allocvec(&(
                    &settling.zerocheck.rest,
                    &settling.slices,
                    &settling.point,
                    &settling.wires,
                    [
                        settling.alpha,
                        settling.target,
                        settling.expected,
                        weight,
                        sum_told
                    ]
                ))
                .unwrap()
                .len(),
                postcard::to_allocvec(&rounds).unwrap().len()
            );
            let wires = dealt.wiring(merge.links(&great)).pinned(&values);
            assert_eq!(wires.broken(&block, small.z()), None);
            let clock = std::time::Instant::now();
            let merged =
                crate::prove_wired(config, &block, &public, &wires, small, &mut challenger())
                    .unwrap();
            let proved = clock.elapsed();
            crate::verify_wired(config, &block, &public, &wires, &merged, &mut challenger())
                .unwrap();
            std::eprintln!(
                "MERGED {nodes} MERGES of 2^{} bits ({} bytes, settled in {settled:?}): 2^{} instances of 2^{} bits, proved in {proved:?}, checked in {:?}, {} bytes",
                batch.log_n(),
                postcard::to_allocvec(proof).unwrap().len(),
                dealt.log_block(),
                dealt.circuit().k_log(),
                clock.elapsed() - proved,
                postcard::to_allocvec(&merged).unwrap().len()
            );
        } else {
            let (filled, ran) = whole.witness(&great, &given);
            closes(&ran);
            let alone = Batch::new(&great, 0).unwrap();
            let unpinned = Wiring::new(0, merge.links(&great));
            let pinned = |settling| unpinned.pinned(&Merge::values(&[told(settling)]));
            assert_eq!(pinned(&settling).broken(&alone, filled.z()), None);
            assert!(
                pinned(&wrong).broken(&alone, filled.z()).is_some(),
                "another target is not the proof's"
            );
            std::eprintln!(
                "WIRED VERIFIER drawn {:?}, bits 2^{}, products {}",
                whole.sumchecks.drawn,
                great.k_log(),
                great.num_ands()
            );
        }
    }

    /// A hidden proof of `witness` made, and its verifier's circuits run on it; with `deal`, the whole
    /// verifier dealt over a block of that many instances, as a power of two, and proved.
    pub(crate) fn verifier_checks(
        config: &FlockConfig,
        batch: &Batch<'_>,
        leaf: (&Wiring, &[u64]),
        witness: Witness,
        deal: Option<usize>,
    ) {
        // Invariant: from the words a hidden proof's transcript binds first, the three sumchecks joined run as
        // the verifier's do: the mask closes, the claims left are the verifier's, and the transcript ends in
        // the verifier's state. The links hold on that witness and on no other commitment.
        // Invariant: the whole verifier's circuit, given the same and the opening's proof, hands the sumchecks'
        // three claims to the opening, which closes on the values claimed; its links hold, and not under
        // another root.
        use crate::gadgets::sumchecks::{Given, Sumchecks};

        let challenger = || FlockChallenger::from_hasher(Vec::new(), Shake256Hash);
        // The proof's links: a shape's, pinned by its own values.
        let (public, wiring) = (PublicPorts::default(), &leaf.0.pinned(leaf.1));
        let proof = prove(config, batch, &public, wiring, witness, &mut challenger()).unwrap();

        // The verifier's own run, to the opening.
        let lanes = |bytes: &[u8]| -> Vec<u64> {
            bytes
                .chunks(8)
                .map(|lane| u64::from_le_bytes(lane.try_into().unwrap()))
                .collect()
        };
        let mut seen = challenger();
        public.bind(batch, &mut seen).unwrap();
        let pcs = keccak320::witness_commitment(batch.log_n(), &config.pcs, 3).unwrap();
        pcs.observe(&proof.commitment, &mut seen);
        let bound = lanes(seen.inner().buffers().0);
        let (claims, _, _) =
            zerocheck::verify_masked(batch, &proof.zerocheck, config.pow_bits, &mut seen).unwrap();
        // The target the verifier is told is the links' own.
        let reduce = |seen: &mut FlockChallenger, target: Challenge| {
            let told = |_: &[Challenge], _: &[Challenge], _: Challenge| target;
            lincheck::reduce(batch, &claims, &public, wiring, &proof.lincheck, seen, told).unwrap()
        };
        let target = reduce(&mut seen.clone(), Challenge::ZERO)
            .1
            .target(batch, &public, wiring)
            .expect("a settling of the batch");
        let (claim, settling) = reduce(&mut seen, target);
        let cover = cover_point(&mut seen, batch.log_n());
        let (mut running, r) = round(
            &mut seen,
            Challenge::ZERO,
            [Challenge::ZERO, proof.mask_first],
            Some(proof.cover_sum),
        );
        let mut point = alloc::vec![r];
        for &message in &proof.mask_rounds {
            let r;
            (running, r) = round(&mut seen, running, message, None);
            point.push(r);
        }
        let _ = running;
        point.reverse();
        let end = lanes(seen.inner().buffers().0);

        let limbs = |element: Challenge| element.coefficients().map(Poly64::to_bits);
        let each = |of: &[Challenge]| of.iter().map(|&x| limbs(x)).collect::<Vec<_>>();
        let pairs =
            |of: &[[Challenge; 2]]| of.iter().map(|pair| pair.map(limbs)).collect::<Vec<_>>();
        let headers = [
            zerocheck::header(batch, config.pow_bits),
            lincheck::header(batch, &public, wiring),
        ];
        let (first, slices) = (each(&proof.zerocheck.round1), each(&proof.lincheck.slices));
        let coeffs: Vec<[[u64; 5]; 2]> = proof
            .zerocheck
            .rounds
            .iter()
            .map(|round| round.coeffs.map(limbs))
            .collect();
        let (linear, later) = (pairs(&proof.lincheck.rounds), pairs(&proof.mask_rounds));
        let given = |bound: &[u64]| -> (Sumchecks, Vec<u64>) {
            let shape = Sumchecks {
                variables: batch.log_n() - K_SKIP,
                rounds: linear.len(),
                drawn: [0, settling.wires.len()],
                bound: bound.len(),
                headers: [headers[0].len(), headers[1].len()],
                masked: true,
            };
            (shape, bound.to_vec())
        };
        let (shape, _) = given(&bound);
        let made = shape.circuit();
        let run = |bound: &[u64]| {
            shape.witness(
                &made,
                &Given {
                    bound,
                    headers: [&headers[0], &headers[1]],
                    first: &first,
                    zerocheck: &coeffs,
                    evals: proof.zerocheck.evals.map(limbs),
                    target: limbs(target),
                    lincheck: &linear,
                    slices: &slices,
                    cover_sum: limbs(proof.cover_sum),
                    mask_first: limbs(proof.mask_first),
                    mask: &later,
                    value: limbs(proof.mask_value),
                },
            )
        };
        let (filled, ran) = run(&bound);
        let masked = ran.mask.clone().expect("a hidden proof's mask");
        assert_eq!(masked.closes, masked.claim, "an honest proof's mask closes");
        assert_eq!(ran.lincheck.expected, limbs(settling.expected));
        assert_eq!(
            (ran.lincheck.skip, ran.lincheck.value),
            (limbs(claim.point.skip), limbs(claim.value))
        );
        assert_eq!(
            (masked.cover.clone(), masked.point.clone()),
            (each(&cover), each(&point))
        );
        assert_eq!(masked.state.to_vec(), end[..8]);
        let links = Wiring::new(0, shape.links(&made, 0));
        let alone = Batch::new(&made, 0).unwrap();
        assert_eq!(links.broken(&alone, filled.z()), None);
        // Another commitment: every draw moves, and the mask no longer closes.
        let mut other = bound.clone();
        *other.last_mut().unwrap() ^= 1;
        let (_, moved) = run(&other);
        assert!(moved.mask.is_some_and(|mask| mask.closes != mask.claim));
        // The whole verifier: the opening's transcript kept from where the mask leaves it, for the headers.
        use p3_binary_pcs::whir::BitCommitment;
        use p3_symmetric::{CompressionFunctionFromHasher, SerializingHasher};

        use crate::gadgets::read::Read;
        use crate::gadgets::verifier::{self, Verifier};
        observe(&mut seen, &[proof.mask_value]);
        let [cover_claim, value_claim] =
            region_claims(batch, cover, proof.cover_sum, point, proof.mask_value);
        let opened = [claim.into_weighted(), cover_claim, value_claim];
        let sponge = keccak320::Sponge::new(p3_keccak::KeccakF {});
        let kept = BitCommitment::<Poly64, Challenge, keccak320::Mmcs, Kept>::new(
            batch.log_n(),
            &config.pcs,
            3,
            |cap| {
                keccak320::Mmcs::new(
                    SerializingHasher::new(sponge),
                    CompressionFunctionFromHasher::new(sponge),
                    cap,
                    #[cfg(feature = "salt")]
                    <keccak320::OsWords as rand::SeedableRng>::from_seed([]),
                )
            },
        )
        .unwrap();
        let log = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let from = seen.inner().buffers().0.to_vec();
        let mut verifier = Kept::new(Seen {
            inner: p3_challenger::HashChallenger::new(from, Shake256Hash),
            log: Some(log.clone()),
        });
        kept.verify(&proof.commitment, &opened, &proof.opening, &mut verifier)
            .unwrap();
        let events = log.lock().unwrap().clone();
        let run_from = |from: usize| -> Vec<u64> {
            let bytes: Vec<u8> = (events[from..].iter())
                .take_while(|event| event.0)
                .map(|event| event.1)
                .collect();
            lanes(&bytes)
        };
        let shapes: Vec<Vec<Option<bool>>> = (opened.iter())
            .map(|claim| {
                let fixes = |&x: &Challenge| {
                    (x == Challenge::ZERO || x == Challenge::ONE).then_some(x == Challenge::ONE)
                };
                claim.opening.high.as_slice().iter().map(fixes).collect()
            })
            .collect();
        let claimed: usize = shapes
            .iter()
            .map(|shape| 5 * shape.len() + 5 * 64 + 320)
            .sum();
        let stated = run_from(0);
        let opening_header = run_from(8 * stated.len() + 8 * 5 * 10);
        // The same headers from the parameters and the claims' widths alone.
        let widths: Vec<usize> = shapes.iter().map(Vec::len).collect();
        let worked =
            crate::gadgets::read::headers(&pcs, &widths).expect("claims of the commitment");
        assert_eq!(worked[0], stated[..stated.len() - claimed]);
        assert_eq!(worked[1], opening_header);
        let read = Read::new(
            &pcs,
            &config.pcs,
            shapes[0].len() + 6,
            &shapes,
            &proof.opening,
        )
        .expect("an opening's proof");
        let of = Verifier::of(config, batch, wiring, true).expect("a verifier of the parameters");
        assert_eq!(shapes, claim_shapes(batch));
        assert_eq!(
            Some(&read.opening),
            crate::gadgets::read::shape(
                &pcs,
                &config.pcs,
                shapes[0].len() + 6,
                &shapes,
                keccak320::SALT
            )
            .as_ref()
        );
        let whole = Verifier {
            sumchecks: shape,
            headers: [stated.len() - claimed, opening_header.len()],
            opening: read.opening.clone(),
        };
        assert_eq!(whole, of.0, "the verifier's shape is the parameters' alone");
        let made_whole = whole.circuit();
        let given = &verifier::Given {
            sumchecks: Given {
                bound: &bound,
                headers: [&headers[0], &headers[1]],
                first: &first,
                zerocheck: &coeffs,
                evals: proof.zerocheck.evals.map(limbs),
                target: limbs(target),
                lincheck: &linear,
                slices: &slices,
                cover_sum: limbs(proof.cover_sum),
                mask_first: limbs(proof.mask_first),
                mask: &later,
                value: limbs(proof.mask_value),
            },
            headers: [&stated[..stated.len() - claimed], &opening_header],
            read: &read,
        };
        let joins = whole.links(&made_whole, 0);
        let count = joins.len();
        let root = whole.words(&made_whole).opening.root.start;
        let closes = |ran: &verifier::Ran| {
            assert_eq!(
                ran.opening.closes, ran.opening.claim,
                "an honest proof's opening closes"
            );
            assert_eq!(
                ran.opening.values,
                opened
                    .iter()
                    .map(|claim| limbs(claim.value))
                    .collect::<Vec<_>>()
            );
        };
        if let Some(log_block) = deal {
            // As many of the proof as asked, merged: dealt over a block, which is what the prover takes.
            let proofs = std::env::var("FLOCK_PROOFS").map_or(1, |count| count.parse().unwrap());
            let merge = crate::gadgets::merge::Merge(alloc::vec![whole.clone(); proofs]);
            let great = merge.circuit();
            let dealt = merge.dealt(log_block);
            // What is left to who checks the merge: the walk of the proven circuit that settles its linear check.
            let clock = std::time::Instant::now();
            assert!(settling.holds(batch, &public, wiring));
            std::eprintln!(
                "SETTLED the merged proof's linear check in {:?}",
                clock.elapsed()
            );
            let (small, ran) = merge.witness_dealt(&dealt, &alloc::vec![*given; proofs]);
            ran.iter().for_each(&closes);
            let block = Batch::new(dealt.circuit(), dealt.log_block()).unwrap();
            // What who checks the merge holds its free words to, from the proof's statement and its settling.
            let mut wrong = settling.clone();
            wrong.target += Challenge::ONE;
            let clock = std::time::Instant::now();
            let unpinned = dealt.wiring(merge.links(&great));
            let shaped = clock.elapsed();
            let pinned = |settling: &lincheck::Settling| {
                let told = verifier::Told {
                    bound: &bound[..bound.len() - 8],
                    headers: [
                        &headers[0],
                        &headers[1],
                        &stated[..stated.len() - claimed],
                        &opening_header,
                    ],
                    settling,
                };
                unpinned.pinned(&crate::gadgets::merge::Merge::values(
                    &alloc::vec![told; proofs],
                ))
            };
            let clock = std::time::Instant::now();
            let wires = pinned(&settling);
            std::eprintln!(
                "WIRED the merge's links in {shaped:?}, once for the shape; a node's pins in {:?}",
                clock.elapsed()
            );
            // The sum of a node's constants is the shape's and its pins', the pins alone weighed.
            let values = crate::gadgets::merge::Merge::values(&alloc::vec![
                verifier::Told {
                    bound: &bound[..bound.len() - 8],
                    headers: [&headers[0], &headers[1], &stated[..stated.len() - claimed], &opening_header],
                    settling: &settling,
                };
                proofs
            ]);
            assert_eq!(wires.digest(), &unpinned.digest_pinned(&values));
            // The proofs merged are leaves of the tree: who checks settles each lightly too, when its links are a
            // shape's pinned by what its transaction states.
            if !leaf.0.links().is_empty() {
                use crate::gadgets::tree::{self, Carried, Merged, Shape};
                use crate::wiring::fold::{ConstantsClaim, WiringClaim};
                let widths: Vec<usize> = shapes.iter().map(Vec::len).collect();
                let stated = verifier::Stated::new(config, batch, &widths).expect("a statement");
                let links = settling.wires[1..].to_vec();
                let at = WiringClaim {
                    links: links.clone(),
                    words: settling.point.clone(),
                    value: Challenge::ZERO,
                };
                let bits = crate::skip::lagrange_weights(settling.wires[0], 64).to_vec();
                let carried = Carried {
                    settling: settling.clone(),
                    weight: leaf.0.weight(&at),
                    constants: leaf.0.constants(&ConstantsClaim {
                        links,
                        bits,
                        value: Challenge::ZERO,
                    }),
                };
                let level = [Shape {
                    batch: *batch,
                    unpinned: leaf.0,
                    pins: leaf.1.len(),
                    stated: &stated,
                }];
                let node = Merged::Node(0, alloc::vec![Merged::Leaf(leaf.1.to_vec())], carried);
                let clock = std::time::Instant::now();
                let mut left = alloc::vec![Default::default()];
                let walked = tree::pins(&level, &alloc::vec![node; proofs], &mut left)
                    .expect("proofs of the shape");
                let took = clock.elapsed();
                assert_eq!(walked, values);
                let folds = tree::fold(&level, &left, &mut challenger());
                let clock = std::time::Instant::now();
                assert!(tree::holds(&level, &left, &folds, &mut challenger()));
                std::eprintln!(
                    "LEAVES {proofs} of {} links and {} pins walked in {took:?}; the shape's folds checked and its wiring weighed in {:?}",
                    leaf.0.links().len(),
                    leaf.1.len(),
                    clock.elapsed()
                );
            }
            use rand::RngExt;
            let mut rng = SmallRng::seed_from_u64(3);
            let claim = crate::wiring::fold::ConstantsClaim {
                links: (0..wires.coordinates() - 1).map(|_| rng.random()).collect(),
                bits: (0..64).map(|_| rng.random()).collect(),
                value: Challenge::ZERO,
            };
            let clock = std::time::Instant::now();
            let own = unpinned.pinned_constants(&claim, &values);
            std::eprintln!("PINS {} weighed in {:?}", values.len(), clock.elapsed());
            assert_eq!(wires.constants(&claim), unpinned.constants(&claim) + own);
            assert_eq!(wires.broken(&block, small.z()), None);
            assert!(
                pinned(&wrong).broken(&block, small.z()).is_some(),
                "another target is not the proof's"
            );
            let clock = std::time::Instant::now();
            let merged =
                crate::prove_wired(config, &block, &public, &wires, small, &mut challenger())
                    .unwrap();
            let proved = clock.elapsed();
            crate::verify_wired(config, &block, &public, &wires, &merged, &mut challenger())
                .unwrap();
            std::eprintln!(
                "MERGED {proofs} of a proof of {} bytes: 2^{} instances of 2^{} bits, proved in {proved:?}, checked in {:?}, {} bytes",
                postcard::to_allocvec(&proof).unwrap().len(),
                dealt.log_block(),
                dealt.circuit().k_log(),
                clock.elapsed() - proved,
                postcard::to_allocvec(&merged).unwrap().len()
            );
            // The merge's own proof merged in turn, if asked: over a block of this many instances.
            if let Ok(again) = std::env::var("FLOCK_AGAIN") {
                wired_checks(
                    config,
                    &block,
                    &unpinned,
                    &values,
                    &merged,
                    Some(again.parse().unwrap()),
                );
            }
        } else {
            let (filled, ran) = whole.witness(&made_whole, &given);
            closes(&ran);
            let (alone, joins) = (Batch::new(&made_whole, 0).unwrap(), Wiring::new(0, joins));
            assert_eq!(joins.broken(&alone, filled.z()), None);
            // Under another root the links do not hold.
            let mut other = filled.z().to_vec();
            other[root] ^= 1;
            assert!(joins.broken(&alone, &other).is_some());
        }
        std::eprintln!(
            "VERIFIER headers {:?}, shapes {:?}, bits 2^{}, products {}, links {}",
            whole.headers,
            shapes
                .iter()
                .map(|shape| shape.iter().filter(|fixed| fixed.is_none()).count())
                .collect::<Vec<_>>(),
            made_whole.k_log(),
            made_whole.num_ands(),
            count
        );
        std::eprintln!(
            "SUMCHECKS bound {} words, headers {:?}, bits 2^{}, products {}",
            bound.len(),
            shape.headers,
            made.k_log(),
            made.num_ands()
        );
    }

    #[test]
    fn a_masked_proof_verifies_and_a_changed_one_does_not() {
        let log_n = 11;
        let mut rng = SmallRng::seed_from_u64(7);
        let mut c = Builder::new(&[64, 64], &[64]);
        let (x, y) = (c.input(0).to_vec(), c.input(1).to_vec());
        for (bit, wire) in c.and_word(&x, &y).iter().copied().enumerate() {
            c.output(0, bit, wire);
        }
        let circuit = c.finish();
        let rows: Vec<Vec<u64>> = (0..1 << log_n)
            .map(|_| alloc::vec![rng.next_u64(), rng.next_u64()])
            .collect();
        let config = FlockConfig::default();
        let log_bits = kind_log_bits(&config);
        let padded = circuit.padded(log_bits);
        let batch = Batch::new(&padded, log_n).unwrap();
        let witness = Witness::generate(&circuit, log_n, &rows, &rows[0], |row, words| {
            words.copy_from_slice(row)
        })
        .padded(&circuit, log_bits, || rng.next_u64());
        let challenger = || FlockChallenger::from_hasher(Vec::new(), Shake256Hash);
        let (public, wiring) = (PublicPorts::default(), Wiring::default());

        // Invariant: a circuit too small for its random words to cover is refused, not proven.
        if !cfg!(feature = "blind") {
            let small = circuit.padded(0);
            let batch = Batch::new(&small, log_n).unwrap();
            let witness = Witness::generate(&circuit, log_n, &rows, &rows[0], |row, words| {
                words.copy_from_slice(row)
            })
            .padded(&circuit, 0, || rng.next_u64());
            let refused = prove(
                &config,
                &batch,
                &public,
                &wiring,
                witness,
                &mut challenger(),
            );
            assert!(matches!(refused, Err(ProvingError::TooSmall { .. })));
        }
        let proof = prove(
            &config,
            &batch,
            &public,
            &wiring,
            witness,
            &mut challenger(),
        )
        .unwrap();
        verify(&config, &batch, &public, &wiring, &proof, &mut challenger()).unwrap();

        // Invariant: the masked messages differ from the plain ones, and a changed mask value is refused.
        let mut wrong = proof.clone();
        wrong.cover_sum += Challenge::ONE;
        assert!(verify(&config, &batch, &public, &wiring, &wrong, &mut challenger()).is_err());
        let mut wrong = proof.clone();
        wrong.mask_value += Challenge::ONE;
        assert!(matches!(
            verify(&config, &batch, &public, &wiring, &wrong, &mut challenger()),
            Err(VerificationError::Mask)
        ));
        let mut wrong = proof;
        wrong.zerocheck.rounds[0].coeffs[0] += Challenge::ONE;
        assert!(verify(&config, &batch, &public, &wiring, &wrong, &mut challenger()).is_err());
    }

    /// A tree path of sixteen levels with its parts of random gates, proven hidden.
    #[test]
    fn a_path_with_random_gates_verifies() {
        use crate::Gadget;
        use crate::gadgets::blind::{self, Blind};
        use crate::gadgets::merkle::{self, MerklePath};

        let mut rng = SmallRng::seed_from_u64(9);
        let start: [u64; 25] = core::array::from_fn(|_| rng.next_u64());
        let path = MerklePath {
            leaf: core::array::from_fn(|_| rng.next_u64()),
            index: 1,
            siblings: (0..16)
                .map(|_| core::array::from_fn(|_| rng.next_u64()))
                .collect(),
        };
        fn words<const N: usize>() -> [u64; N] {
            core::array::from_fn(|i| 0x9E37_79B9_7F4A_7C15u64.wrapping_mul(i as u64 + 1))
        }
        let blinds: Vec<Blind> = (0..1 << blind::LOG_COPIES)
            .map(|_| Blind {
                left: words(),
                right: words(),
                pad: words(),
            })
            .collect();
        let circuit = merkle::circuit_with(4, alloc::vec![(Blind::circuit(), blind::LOG_COPIES)]);
        let random = Blind::witness(
            circuit.parts()[2].kind(),
            blind::LOG_COPIES,
            &blinds,
            &blinds[0],
        );
        let (config, public) = (FlockConfig::default(), PublicPorts::default());
        let log_bits = kind_log_bits(&config);
        let padded = circuit.padded(log_bits);
        let batch = Batch::new(&padded, 0).unwrap();
        let witness = merkle::witness_with(
            &circuit,
            core::slice::from_ref(&path),
            &start,
            alloc::vec![random],
        )
        .padded(&circuit, log_bits, || rng.next_u64());
        let wiring = Wiring::new(0, merkle::links(&circuit, 0, &start)).padded(&circuit, log_bits);
        let challenger = || FlockChallenger::from_hasher(Vec::new(), Shake256Hash);
        let proof = prove(
            &config,
            &batch,
            &public,
            &wiring,
            witness,
            &mut challenger(),
        )
        .unwrap();
        verify(&config, &batch, &public, &wiring, &proof, &mut challenger()).unwrap();
    }
}

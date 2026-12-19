//! A Flock proof that hides its witness (the coin's `docs/zero-knowledge-binary.md`).
//!
//! The circuit is the padded one (`Circuit::padded`): every word of the witness has a free random word beside
//! it, on the side the word's top index bit names. So whatever the lincheck or the opening shows is a sum over
//! circuit words and random words both, which is what `zk_rank` found a pad must do.
//!
//! The zerocheck's rounds are not linear in the witness, so they get a mask. The mask's region lies beside the
//! low block, past the circuit's words in the committed table, where the witness is zero: no gate, no public
//! word and no link reaches it, and the linear check's claim leaves it out with the block. Its words are read as
//! values of the challenge field, eight words a value at a fixed point. The first half's even values are the
//! mask, one value for each value the zerocheck sends; its odd values cover the mask.
//!
//! 1. The zerocheck sends its values with the mask's added.
//! 2. Its last check then leaves a remainder: the mask's values weighed by the verifier's challenges.
//! 3. A sumcheck over the region's values reduces that weighed sum to the region's extension at one point. Its
//!    messages would show sums of mask values, so the verifier first draws weights for the odd values, the
//!    prover sends their weighed sum, and the sumcheck runs on both sets of weights together.
//! 4. The opening proves the cover's sum and the extension's value beside the circuit's own claim.
//!
//! The linear check's rounds are sums over the witness too, so each of their values is sent with a mask value of
//! its own added, and what that leaves of the linear check's last value joins the zerocheck's remainder, weighed
//! by a draw of the verifier's, in the one sumcheck over the region.
//!
//! The region has a second half of as many values, uniform and of no weight in the sumcheck. The opening shows
//! each claim's words whole, as an element of the tensor of the two fields, and no values of the first half can
//! cover that beside the sumcheck's messages, which every one of them is in. So the sumcheck binds the half's bit
//! last, and the value it ends at is a mix of the two halves by its last challenge; and the cover's sum is opened
//! mixed, by a draw of its own, with the same sum over the second half. What the opening shows of the region is
//! then the second half's, which is in nothing else.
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

use crate::Gadget;
use crate::config::{FlockChallenger, FlockConfig};
use crate::error::{ProvingError, VerificationError};
use crate::gadgets::blind::Blind;
use crate::lincheck::{self, LincheckError, LincheckProof, Settling, eq_at};
use crate::ports::PublicPorts;
use crate::skip::{K_SKIP, SKIP_SIZE};
use crate::wiring::Wiring;
use crate::zerocheck::{self, ZerocheckClaims, ZerocheckProof};
use crate::{Batch, Challenge, QuirkyClaim, Witness};

/// Words an element of the challenge field takes as the low block's mask values hold it, its five coefficients.
const WIDTH: usize = 5;

/// A masked proof.
#[derive(Clone, Serialize, Deserialize)]
pub struct HiddenProof {
    /// The commitment to the padded witness.
    pub commitment: Commitment,
    /// The masked zerocheck.
    pub zerocheck: ZerocheckProof,
    /// The lincheck, each round's two values with a mask value added.
    pub lincheck: LincheckProof,
    /// What the linear check's masks leave of its last value.
    pub lincheck_left: Challenge,
    /// The cover's values weighed by the verifier's point.
    pub cover_sum: Challenge,
    /// The second half's odd values under the same weights.
    pub cover_other: Challenge,
    /// The mask's sumcheck: the first round at infinity, then each round at zero and at infinity.
    pub mask_first: Challenge,
    /// The later rounds.
    pub mask_rounds: Vec<[Challenge; 2]>,
    /// The region's extension at the sumcheck's point.
    pub mask_value: Challenge,
    /// The opening of both claims.
    pub opening: OpeningProof,
}

/// The mask's values: one for each value the zerocheck sends, and two for each of the linear check's rounds.
const fn pad_values(log_n: usize) -> usize {
    zerocheck_values(log_n) + 2 * (log_n - K_SKIP)
}

/// The values a masked zerocheck sends: the first round's, then two a round. The linear check's masks follow
/// them in the region, two a round, for at most as many rounds.
const fn zerocheck_values(log_n: usize) -> usize {
    SKIP_SIZE + 2 * (log_n - K_SKIP)
}

/// The region's values, both halves, as a power of two for a witness of `2^log_n` bits: the mask on the first
/// half's even values, a quarter of the region; and as many again in each half's even values as a cube of
/// `2^LOG_SPARE` needs to cover the opening, but in the rank test (`blind`), which measures small witnesses.
#[must_use]
pub const fn region_log_values(log_n: usize) -> usize {
    let log_values = pad_values(log_n).next_power_of_two().trailing_zeros() as usize + 2;
    if cfg!(feature = "blind") || log_values > LOG_SPARE + 2 {
        log_values
    } else {
        LOG_SPARE + 2
    }
}

/// The words of a region value, as a power of two.
const LOG_LIMBS: usize = 3;

/// The fewest values of the second half that take each claim's place, as a power of two: its even values the
/// value's, its odd values the cover's. A cube of so many random values fails to cover a claim's words for a part
/// in `2^284` of the verifier's points.
const LOG_SPARE: usize = 10;

/// The words of the cube that hides the linear check's slice with the zerocheck's last values, as a power of two:
/// its weights at the two points span both but for a chance under `2^-283` a proof.
const LOG_CUBE: usize = 11;

/// The point a region value's eight words are read at, one coordinate for each of the three lowest bits of a
/// word's index: `Y`, `Y^2` and `Y^3`. Their eight weights `eq(c, l)` span the challenge field over a word's, so
/// eight uniform words are a uniform value.
fn limb_point() -> [Challenge; LOG_LIMBS] {
    core::array::from_fn(|at| {
        let mut y = Poly320::ZERO;
        y.set_coefficient(at + 1, Poly64::ONE);
        y
    })
}

/// Where the mask's region lies among the committed words.
#[derive(Clone, Copy)]
struct Region {
    /// The witness's bits, as a power of two.
    log_n: usize,
    /// Its values, both halves, as a power of two.
    log_values: usize,
    /// The first of its words, as a power of two: past the low block and aligned to the region's own size.
    start: usize,
}

impl Region {
    /// The region of a witness of `2^log_n` bits whose low block is `2^low` words.
    const fn of(log_n: usize, low: usize) -> Self {
        let log_values = region_log_values(log_n);
        let start = if low > log_values + LOG_LIMBS {
            low
        } else {
            log_values + LOG_LIMBS
        };
        Self {
            log_n,
            log_values,
            start,
        }
    }

    /// The words the linear check's claim leaves out, as a power of two: the low block, the filler past it, which
    /// is drawn like it and weighed by no claim, and the region.
    const fn block(self) -> usize {
        self.start + 1
    }

    /// The committed words: the witness's from its end, and the block drawn whole by `random`, the low block,
    /// the filler and the region alike.
    fn committed(self, z: &[u64], random: impl FnMut() -> u64) -> Vec<u64> {
        let mut committed: Vec<u64> = z.iter().rev().copied().collect();
        committed[..1 << self.block()].fill_with(random);
        committed
    }

    /// The region's values from the committed words.
    fn values(self, committed: &[u64]) -> Vec<Challenge> {
        let weights: Vec<Challenge> = (0..1 << LOG_LIMBS)
            .map(|limb| eq_at(&limb_point(), limb))
            .collect();
        committed[1 << self.start..][..1 << (self.log_values + LOG_LIMBS)]
            .chunks(1 << LOG_LIMBS)
            .map(|words| {
                (words.iter().zip(&weights))
                    .map(|(&word, &weight)| weight * Challenge::from(Poly64::new(word)))
                    .sum()
            })
            .collect()
    }

    /// The claim that the region's values have extension `value` at `point`, a value's index's coordinates, the
    /// highest first, as a claim on the committed words.
    fn claim(self, point: &[Challenge], value: Challenge) -> WeightedClaim<Challenge> {
        let low_weights = (0..64)
            .map(|bit| Challenge::from(Poly64::new(1 << bit)))
            .collect();
        let mut high = Challenge::zero_vec(self.log_n - 6 - self.block());
        high.push(Challenge::ONE);
        high.extend(Challenge::zero_vec(
            self.start - self.log_values - LOG_LIMBS,
        ));
        high.extend(point);
        high.extend(limb_point());
        WeightedClaim {
            opening: WeightedOpening {
                high: Point::new(high),
                low_weights,
            },
            value,
        }
    }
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

/// The cover's weights: the equality polynomial at a point the verifier draws, on the first half's odd values.
fn cover_point(challenger: &mut FlockChallenger, log_n: usize) -> Vec<Challenge> {
    (0..region_log_values(log_n) - 2)
        .map(|_| challenger.sample())
        .collect()
}

/// The bits of a copy of an instance's first kind, and its copies, both as powers of two.
fn first_kind(batch: &Batch<'_>) -> (usize, usize) {
    let part = batch.circuit().parts().first();
    part.map_or((batch.circuit().k_log(), 0), |part| {
        (part.kind().k_log(), part.log_copies())
    })
}

/// The committed words that hold the mask: the eight of each of the first half's even values that it takes.
///
/// # Errors
///
/// The opening's schedule has no witness of this size.
pub fn mask_words(config: &FlockConfig, batch: &Batch<'_>) -> Result<Vec<usize>, ProvingError> {
    let log_n = batch.log_n();
    let pcs = keccak320::witness_commitment(log_n, &config.pcs, 3)?;
    let region = Region::of(log_n, block_log_words(&pcs));
    let words = (0..pad_values(log_n)).flat_map(|value| {
        let first = (1 << region.start) + ((2 * value) << LOG_LIMBS);
        first..first + (1 << LOG_LIMBS)
    });
    Ok(words.collect())
}

/// The three claims a hidden proof opens, which is all that weighs the committed words:
///
/// - the linear check's, on the witness, turned to the committed words; the commitment leaves the block out of
///   it (`leaving_out`), so it weighs the low block, the filler and the region at zero;
/// - the cover's sum mixed by `mix` with the same sum over the second half (`[cover_sum, cover_other]`), on the
///   region's odd values alone;
/// - the region's extension at the mask sumcheck's point, on the region alone.
///
/// The filler past the low block is weighed by none.
fn opened(
    region: Region,
    linear: WeightedClaim<Challenge>,
    cover: &[Challenge],
    mix: Challenge,
    [cover_sum, cover_other]: [Challenge; 2],
    point: &[Challenge],
    value: Challenge,
) -> [WeightedClaim<Challenge>; 3] {
    // The half's bit is the region's highest, and the odd values' its lowest.
    let mut at = alloc::vec![mix];
    at.extend(cover);
    at.push(Challenge::ONE);
    let mixed = cover_sum + mix * (cover_sum + cover_other);
    [
        turned(linear),
        region.claim(&at, mixed),
        region.claim(point, value),
    ]
}

/// The shapes of the three claims a hidden proof of `batch` opens, each coordinate free or fixed at a bit:
/// the linear check's, the cover's and the mask's. A circuit that checks such a proof is sized by them, with
/// no proof in hand.
///
/// # Errors
///
/// The opening's schedule has no witness of this size.
pub fn claim_shapes(
    config: &FlockConfig,
    batch: &Batch<'_>,
) -> Result<[Vec<Option<bool>>; 3], ProvingError> {
    let log_n = batch.log_n();
    let pcs = keccak320::witness_commitment(log_n, &config.pcs, 3)?;
    let region = Region::of(log_n, block_log_words(&pcs));
    // A point of no bit shows which coordinates are fixed; the limbs' point is fixed too.
    let free = Challenge::from(Poly64::new(2));
    let log_values = region.log_values;
    let (cover, point) = (
        alloc::vec![free; log_values - 2],
        alloc::vec![free; log_values],
    );
    let linear = WeightedClaim {
        opening: WeightedOpening {
            high: Point::new(alloc::vec![free; log_n - 6]),
            low_weights: Vec::new(),
        },
        value: free,
    };
    let limbs = limb_point();
    let shape = |claim: WeightedClaim<Challenge>| {
        let fixed = |&at: &Challenge| match at {
            at if at == free || at == free + Challenge::ONE || limbs.contains(&at) => None,
            at => Some(at == Challenge::ONE),
        };
        claim.opening.high.as_slice().iter().map(fixed).collect()
    };
    Ok(opened(region, linear, &cover, free, [free; 2], &point, free).map(shape))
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

/// The words of the low block, as a power of two: for each row the first fold binds, a seed of one word for
/// each leaf the first round opens, and two mask values.
///
/// The low block is the last words of the witness, past the circuit's own, and the first of the committed words,
/// which are the witness's from its end: there the block is the lowest coefficients of every row, so the
/// leaves the first round opens are uniform whatever the witness holds.
fn block_log_words(pcs: &keccak320::WitnessCommitment) -> usize {
    let (folds, rows, _) = pcs.pcs().schedule();
    ((rows[0] + 2 * WIDTH) << folds[0])
        .next_power_of_two()
        .trailing_zeros() as usize
}

/// A claim on the witness as the claim on the committed words: every coordinate's other value.
fn turned(mut claim: WeightedClaim<Challenge>) -> WeightedClaim<Challenge> {
    let high = claim.opening.high.as_slice().iter();
    claim.opening.high = Point::new(high.map(|&r| r + Challenge::ONE).collect());
    claim
}

/// Refuse a batch whose proof the random words would not cover, or with no room for the block of `2^block`
/// words.
fn covered(config: &FlockConfig, batch: &Batch<'_>, block: usize) -> Result<(), ProvingError> {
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
    // The linear check's slice and the zerocheck's last values are hidden together by a cube of free words whose
    // index has its low bit 0 and its kind's top bit 1, where the region has 1 and 0: the bits between, and the
    // copies' and instances' bits.
    let (kind, log_copies) = first_kind(batch);
    let cube = kind.saturating_sub(8) + log_copies + batch.log_instances();
    if !cfg!(feature = "blind") && cube < LOG_CUBE {
        return Err(ProvingError::NoCube { log_words: cube });
    }
    if config.random_gates > 0 {
        let gates = *Blind::circuit().padded(kind_log_bits(config)).digest();
        let parts = circuit
            .parts()
            .iter()
            .filter(|part| *part.kind().digest() == gates);
        let log_copies = parts.map(|part| part.log_copies()).max();
        if log_copies.is_none_or(|copies| copies < config.random_gates) {
            let (log_copies, wanted) = (log_copies.unwrap_or(0), config.random_gates);
            return Err(ProvingError::FewGates { log_copies, wanted });
        }
    }
    // No gate writes past the circuit's useful bits, and the public words and the links name its gates' slots:
    // the block lies past them.
    let room = (1usize << circuit.k_log()) - circuit.useful_bits();
    if room < 64 << block {
        return Err(ProvingError::NoRoom { low: block, room });
    }
    Ok(())
}

/// Prove the batch with a masked zerocheck.
///
/// The batch is of a padded circuit and the witness its own (`Witness::padded`), the free words drawn at
/// random for this proof alone, as `random` draws the low block's.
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
    mut random: impl FnMut() -> u64,
) -> Result<HiddenProof, ProvingError> {
    // The witness and its masks are wiped however this ends; the commitment's copy when its opening is done.
    let mut witness = Zeroizing::new(witness);
    let log_n = batch.log_n();
    let pcs = keccak320::witness_commitment(log_n, &config.pcs, 3)?;
    let low = block_log_words(&pcs);
    let region = Region::of(log_n, low);
    covered(config, batch, region.block())?;
    let pcs = pcs.leaving_out(0, region.block()).hiding()?;
    public.bind(batch, wiring, challenger)?;
    challenger.observe(Poly64::new(low as u64));
    let z = Zeroizing::new(witness.take_z());
    public.check_words(batch, &z)?;
    wiring.check(batch)?;
    wiring.broken(batch, &z).map_or(Ok(()), Err)?;
    // The zerocheck and the linear check run on the witness, whose last words are zero; the opening's claim
    // on it leaves the block out. The first fold's mask is in the low block, drawn after it.
    let mut committed = region.committed(&z, &mut random);
    pcs.mask(&mut committed, &mut random);
    let mut m = region.values(&committed);
    let (commitment, data) = pcs.commit(committed, challenger)?;

    // The zerocheck with the mask added, then replayed as the verifier will, for the mask's weights.
    // The first half is sized for a linear check of at most as many rounds as the witness has variables past
    // the skip, which `Wiring::check` holds to.
    let rounds = lincheck::rounds(batch, public, wiring);
    let first = zerocheck_values(log_n);
    let mut values: Vec<Challenge> = (0..first + 2 * rounds).map(|value| m[2 * value]).collect();
    let mut replay = challenger.clone();
    let (zerocheck, claims) = zerocheck::prove_masked(
        batch,
        &witness,
        &values[..first],
        config.pow_bits,
        challenger,
    );
    let replayed = zerocheck::verify_masked(batch, &zerocheck, config.pow_bits, &mut replay);
    if replayed.is_err() {
        p3_util::wipe(&mut m);
        p3_util::wipe(&mut values);
    }
    let (_, mut running, mut weights) = replayed?;

    // The linear check with its masks added; what they leave is sent, and joins the zerocheck's remainder
    // under a draw made once both are fixed.
    let (lincheck, claim, line) = lincheck::prove_masked(
        batch,
        &z,
        &claims,
        public,
        wiring,
        &values[first..],
        challenger,
    );
    let line = lincheck::left_weights(&line);
    let lincheck_left: Challenge = line
        .iter()
        .zip(&values[first..])
        .map(|(&w, &m)| w * m)
        .sum();
    p3_util::wipe(&mut values);
    observe(challenger, &[lincheck_left]);
    let join: Challenge = challenger.sample();
    running += join * lincheck_left;
    weights.extend(line.iter().map(|&weight| join * weight));

    // The mask's sumcheck: the weights against the region's values.
    let mut w = Challenge::zero_vec(m.len());
    for (value, &weight) in weights.iter().enumerate() {
        w[2 * value] = weight;
    }
    // The cover weighs the first half's odd values; the second half weighs nothing, and its odd values under the
    // same weights give the sum the cover's is opened mixed with.
    let (cover, half) = (cover_point(challenger, log_n), m.len() / 2);
    let (mut cover_sum, mut cover_other) = (Challenge::ZERO, Challenge::ZERO);
    for value in (1..half).step_by(2) {
        w[value] = eq_at(&cover, value / 2);
        cover_sum += w[value] * m[value];
        cover_other += w[value] * m[half + value];
    }
    observe(challenger, &[cover_other]);
    // The lowest variable first: it pairs each mask value with a cover value, so every later table mixes the two.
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
    // Drawn once both sums are sent: a false sum of the cover's survives one value of it.
    let mix: Challenge = challenger.sample();

    let claims = opened(
        region,
        claim.into_weighted(),
        &cover,
        mix,
        [cover_sum, cover_other],
        &point,
        mask_value,
    );
    // The later oracles' masks, seeds and pads, and the last word's mask, are drawn as the opening goes.
    let mut draw = || Poly320::new(core::array::from_fn(|_| Poly64::new(random())));
    let opening = pcs.open_hidden(
        data,
        &claims,
        &[None, None, None],
        Some(&mut draw),
        challenger,
    )?;
    Ok(HiddenProof {
        commitment,
        zerocheck,
        lincheck,
        lincheck_left,
        cover_sum,
        cover_other,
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
    let left = proof.lincheck_left;
    let lincheck = |claims: &ZerocheckClaims, challenger: &mut FlockChallenger| {
        lincheck::verify_masked(
            batch,
            claims,
            public,
            wiring,
            &proof.lincheck,
            left,
            challenger,
        )
        .map(|(claim, point)| (claim, (), point))
    };
    checked(config, batch, public, wiring, proof, challenger, lincheck)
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
        lincheck::reduce_masked(
            batch,
            claims,
            public,
            wiring,
            &proof.lincheck,
            proof.lincheck_left,
            challenger,
            target,
        )
        .map(|(claim, settling)| {
            let point = settling.point.clone();
            (claim, settling, point)
        })
    };
    checked(config, batch, public, wiring, proof, challenger, lincheck)
}

/// A hidden proof's check, the lincheck's own given by `lincheck`, which returns its claim, what it leaves and
/// its rounds' challenges.
fn checked<T>(
    config: &FlockConfig,
    batch: &Batch<'_>,
    public: &PublicPorts,
    wiring: &Wiring,
    proof: &HiddenProof,
    challenger: &mut FlockChallenger,
    lincheck: impl FnOnce(
        &ZerocheckClaims,
        &mut FlockChallenger,
    ) -> Result<(QuirkyClaim, T, Vec<Challenge>), LincheckError>,
) -> Result<T, VerificationError> {
    checked_as(
        config, batch, public, wiring, proof, challenger, lincheck, [true; 2],
    )
}

/// [`checked`], the claims turned to the committed words and the first leaving the low block out as `form`
/// says: both, but in a test of what a verifier without one of them makes of a proof. Outside a test build
/// `form` is not read.
#[allow(clippy::too_many_arguments)]
fn checked_as<T>(
    config: &FlockConfig,
    batch: &Batch<'_>,
    public: &PublicPorts,
    wiring: &Wiring,
    proof: &HiddenProof,
    challenger: &mut FlockChallenger,
    lincheck: impl FnOnce(
        &ZerocheckClaims,
        &mut FlockChallenger,
    ) -> Result<(QuirkyClaim, T, Vec<Challenge>), LincheckError>,
    form: [bool; 2],
) -> Result<T, VerificationError> {
    let [turn, cut] = if cfg!(test) { form } else { [true; 2] };
    let log_n = batch.log_n();
    let pcs = keccak320::witness_commitment(log_n, &config.pcs, 3)?;
    let low = block_log_words(&pcs);
    let region = Region::of(log_n, low);
    let pcs = if cut {
        (pcs.leaving_out(0, region.block()).hiding()).map_err(|_| VerificationError::Shape)?
    } else {
        pcs
    };
    // The shapes a prover refuses, refused here too: that no wire of the circuit reaches the block is then a
    // fact of every proof taken, not of an honest prover alone.
    covered(config, batch, region.block()).map_err(|_| VerificationError::Shape)?;
    public.bind(batch, wiring, challenger)?;
    challenger.observe(Poly64::new(low as u64));
    pcs.observe(&proof.commitment, challenger);

    let (claims, mut running, mut weights) =
        zerocheck::verify_masked(batch, &proof.zerocheck, config.pow_bits, challenger)?;
    let (claim, left, line) = lincheck(&claims, challenger)?;
    // The linear check's last check held with `lincheck_left` taken off: that the masks sum to it is shown with
    // the zerocheck's remainder, under a draw made once both are fixed.
    observe(challenger, &[proof.lincheck_left]);
    let join: Challenge = challenger.sample();
    running += join * proof.lincheck_left;
    weights.extend(
        lincheck::left_weights(&line)
            .into_iter()
            .map(|weight| join * weight),
    );

    let log_values = region.log_values;
    if proof.mask_rounds.len() != log_values - 1 {
        return Err(VerificationError::Mask);
    }
    let cover = cover_point(challenger, log_n);
    observe(challenger, &[proof.cover_other]);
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
    // The weights' own extension at the point: each sits at one even value.
    let at_point: Challenge = (weights.iter().enumerate())
        .map(|(value, &weight)| weight * eq_at(&point, 2 * value))
        .sum();
    // The cover's weights there: the equality of the two points, on the first half's odd values.
    let odd_of_first = (point[0] + Challenge::ONE) * point[log_values - 1];
    let cover_at_point = cover
        .iter()
        .zip(&point[1..])
        .fold(odd_of_first, |acc, (&c, &p)| {
            acc * (c * p + (c + Challenge::ONE) * (p + Challenge::ONE))
        });
    if running != (at_point + cover_at_point) * proof.mask_value {
        return Err(VerificationError::Mask);
    }

    let mix: Challenge = challenger.sample();
    let sums = [proof.cover_sum, proof.cover_other];
    let linear = claim.into_weighted();
    let mut claims = opened(
        region,
        linear.clone(),
        &cover,
        mix,
        sums,
        &point,
        proof.mask_value,
    );
    if !turn {
        claims[0] = linear;
    }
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
    /// bits, the first kind, and the region's values.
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
                region_log_values(batch.log_n()),
                claim_shapes(&config, &batch)
                    .unwrap()
                    .map(|shape| shape.len()),
                SKIP_SIZE,
                K_SKIP
            )
        );
    }

    #[test]
    #[ignore = "the verifier's circuit does not take the low block yet"]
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
            || 7,
        )
        .unwrap();
        verify(&config, &batch, &public, &wiring, &proof, &mut challenger()).unwrap();

        // The verifier's steps before the mask, and the state its first draw reads: eight lanes from the last.
        let mut seen = challenger();
        public.bind(&batch, &wiring, &mut seen).unwrap();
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
            rounds: region_log_values(batch.log_n()),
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
    #[ignore = "the verifier's circuit does not take the low block yet"]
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
        public.bind(batch, wiring, &mut seen).unwrap();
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
            let stated = verifier::Stated::new(config, batch, wiring, &[shapes[0].len()])
                .expect("a statement");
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
        let proof = prove(
            config,
            batch,
            &public,
            wiring,
            witness,
            &mut challenger(),
            || 7,
        )
        .unwrap();

        // The verifier's own run, to the opening.
        let lanes = |bytes: &[u8]| -> Vec<u64> {
            bytes
                .chunks(8)
                .map(|lane| u64::from_le_bytes(lane.try_into().unwrap()))
                .collect()
        };
        let mut seen = challenger();
        public.bind(batch, wiring, &mut seen).unwrap();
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
        let mix: Challenge = seen.sample();
        let sums = [proof.cover_sum, proof.cover_other];
        let pcs_low = keccak320::witness_commitment(batch.log_n(), &config.pcs, 3).unwrap();
        let region = Region::of(batch.log_n(), block_log_words(&pcs_low));
        let opened = opened(
            region,
            claim.into_weighted(),
            &cover,
            mix,
            sums,
            &point,
            proof.mask_value,
        );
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
        assert_eq!(shapes, claim_shapes(config, batch).unwrap());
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
                let stated =
                    verifier::Stated::new(config, batch, wiring, &widths).expect("a statement");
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
        let kind = c.finish();
        let rows: Vec<Vec<u64>> = (0..1 << log_n)
            .map(|_| alloc::vec![rng.next_u64(), rng.next_u64()])
            .collect();
        // Three quarters of the table: the last quarter is the room the low block takes.
        let circuit = crate::Circuit::composite(alloc::vec![
            (kind.clone(), log_n),
            (kind.clone(), log_n - 1)
        ]);
        let copies = |log: usize| {
            Witness::generate(&kind, log, &rows[..1 << log], &rows[0], |row, words| {
                words.copy_from_slice(row)
            })
        };
        let made = || Witness::composite(&circuit, &[copies(log_n), copies(log_n - 1)]);
        let config = FlockConfig::default();
        let log_bits = kind_log_bits(&config);
        let padded = circuit.padded(log_bits);
        let batch = Batch::new(&padded, 0).unwrap();
        let witness = made().padded(&circuit, log_bits, || rng.next_u64());
        let challenger = || FlockChallenger::from_hasher(Vec::new(), Shake256Hash);
        let (public, wiring) = (PublicPorts::default(), Wiring::default());

        if !cfg!(feature = "blind") {
            // Invariant: a circuit too small for its random words to cover is refused, not proven.
            let small = circuit.padded(0);
            let witness = made().padded(&circuit, 0, || rng.next_u64());
            let refused = prove(
                &config,
                &Batch::new(&small, 0).unwrap(),
                &public,
                &wiring,
                witness,
                &mut challenger(),
                || 7,
            );
            assert!(matches!(refused, Err(ProvingError::TooSmall { .. })));
            // Invariant: so is one whose table its own words fill, with no room for the low block.
            let full = kind.padded(log_bits);
            let witness = copies(log_n).padded(&kind, log_bits, || rng.next_u64());
            let refused = prove(
                &config,
                &Batch::new(&full, log_n).unwrap(),
                &public,
                &wiring,
                witness,
                &mut challenger(),
                || 7,
            );
            assert!(matches!(refused, Err(ProvingError::NoRoom { .. })));
        }
        // Invariant: the block's words are the prover's alone: other words there, the same proof to a verifier.
        let other = prove(
            &config,
            &batch,
            &public,
            &wiring,
            witness.clone(),
            &mut challenger(),
            || 11,
        )
        .unwrap();
        verify(&config, &batch, &public, &wiring, &other, &mut challenger()).unwrap();
        let proof = prove(
            &config,
            &batch,
            &public,
            &wiring,
            witness,
            &mut challenger(),
            || 7,
        )
        .unwrap();
        verify(&config, &batch, &public, &wiring, &proof, &mut challenger()).unwrap();
        // Invariant: the first fold's mask is bound: another sum is refused, and so is none.
        let mask_sum = proof
            .opening
            .opening
            .initial_sumcheck
            .mask_sum
            .expect("a hidden proof's first fold is masked");
        for sum in [Some(mask_sum + Challenge::ONE), None] {
            let mut changed = proof.clone();
            changed.opening.opening.initial_sumcheck.mask_sum = sum;
            assert!(
                verify(
                    &config,
                    &batch,
                    &public,
                    &wiring,
                    &changed,
                    &mut challenger()
                )
                .is_err()
            );
        }
        assert_ne!(
            postcard::to_allocvec(&proof.commitment).unwrap(),
            postcard::to_allocvec(&other.commitment).unwrap()
        );
        // Invariant: a verifier that does not turn the claims, or does not leave the block out, refuses it.
        for form in [[true, true], [false, true], [true, false], [false, false]] {
            let lincheck = |claims: &ZerocheckClaims, challenger: &mut FlockChallenger| {
                lincheck::verify_masked(
                    &batch,
                    claims,
                    &public,
                    &wiring,
                    &proof.lincheck,
                    proof.lincheck_left,
                    challenger,
                )
                .map(|(claim, point)| (claim, (), point))
            };
            let checked = checked_as(
                &config,
                &batch,
                &public,
                &wiring,
                &proof,
                &mut challenger(),
                lincheck,
                form,
            );
            assert_eq!(checked.is_ok(), form == [true, true], "{form:?}");
        }

        // Invariant: the masked messages differ from the plain ones, and a changed mask value is refused.
        let mut wrong = proof.clone();
        wrong.cover_sum += Challenge::ONE;
        assert!(verify(&config, &batch, &public, &wiring, &wrong, &mut challenger()).is_err());
        // The second half's sum is bound too: the mix is drawn after it, and the opening proves the mixed sum.
        let mut wrong = proof.clone();
        wrong.cover_other += Challenge::ONE;
        assert!(verify(&config, &batch, &public, &wiring, &wrong, &mut challenger()).is_err());
        // Both sums changed together: the line through them is another, and the cover's sum is in the sumcheck's
        // first round besides, so the pair is refused whatever the mix would have been.
        let mut wrong = proof.clone();
        wrong.cover_sum += Challenge::ONE;
        wrong.cover_other += Challenge::from(Poly64::new(2));
        assert!(verify(&config, &batch, &public, &wiring, &wrong, &mut challenger()).is_err());
        // The linear check's rounds are sent masked: what the masks leave is bound, and so is each round.
        let mut wrong = proof.clone();
        wrong.lincheck_left += Challenge::ONE;
        assert!(verify(&config, &batch, &public, &wiring, &wrong, &mut challenger()).is_err());
        let mut wrong = proof.clone();
        wrong.lincheck.rounds[0][1] += Challenge::ONE;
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

    /// The block is drawn whole, the filler between the low block and the region too, and the words above it are
    /// the witness's from its end.
    #[test]
    fn the_block_is_drawn_whole() {
        let region = Region::of(23, 13);
        assert_eq!((region.start, region.block()), (15, 16));
        let z: Vec<u64> = (0..1u64 << 17).map(|word| word << 32).collect();
        let mut drawn = 0;
        let committed = region.committed(&z, || {
            drawn += 1;
            drawn
        });
        assert!((0..1 << 16).all(|word| committed[word] == word as u64 + 1));
        assert!((1 << 16..1 << 17).all(|word| committed[word] == z[(1 << 17) - 1 - word]));
    }

    /// The region's two claims weigh the region alone, not the low block or the filler, and read it as its
    /// values: what they weigh of the committed words is the values' extension at their point.
    #[test]
    fn the_region_claims_weigh_the_region_alone() {
        use rand::RngExt;
        let mut rng = SmallRng::seed_from_u64(5);
        let (log_n, low) = (23, 13);
        let region = Region::of(log_n, low);
        let committed: Vec<u64> = (0..1 << region.block()).map(|_| rng.random()).collect();
        let values = region.values(&committed);
        let point: Vec<Challenge> = (0..region.log_values).map(|_| rng.random()).collect();
        let at: Challenge = (values.iter().enumerate())
            .map(|(value, &v)| eq_at(&point, value) * v)
            .sum();
        let claim = region.claim(&point, at);
        let high = claim.opening.high.as_slice();
        let weighs = |word: usize| eq_at(high, word);
        assert!((0..1 << region.start).all(|word| weighs(word) == Challenge::ZERO));
        let weighed: Challenge = (0..1 << region.block())
            .map(|word| weighs(word) * Challenge::from(Poly64::new(committed[word])))
            .sum();
        assert_eq!(weighed, claim.value);
    }

    /// The eight weights a value's words are read at span the challenge field over a word's, so eight uniform
    /// words make a uniform value.
    #[test]
    fn a_values_eight_weights_span_the_field() {
        let mut rows: Vec<[Poly64; 5]> = (0..1 << LOG_LIMBS)
            .map(|limb| eq_at(&limb_point(), limb).coefficients())
            .collect();
        let mut rank = 0;
        for column in 0..5 {
            let Some(pivot) = (rank..rows.len()).find(|&row| rows[row][column] != Poly64::ZERO)
            else {
                continue;
            };
            rows.swap(rank, pivot);
            let inverse =
                p3_field::Field::try_inverse(&rows[rank][column]).expect("a pivot is not zero");
            for row in 0..rows.len() {
                if row != rank && rows[row][column] != Poly64::ZERO {
                    let times = rows[row][column] * inverse;
                    for at in 0..5 {
                        let take = rows[rank][at] * times;
                        rows[row][at] += take;
                    }
                }
            }
            rank += 1;
        }
        assert_eq!(rank, 5);
    }

    /// A shape whose first kind has no cube for the linear check's slice, or with fewer random gates than the
    /// configuration asks for, is refused by name; a wiring of a block larger than the batch is refused before
    /// any mask is taken, so the linear check never has more rounds than the region has masks for.
    #[test]
    fn a_shape_without_its_cube_or_its_random_gates_is_refused() {
        use crate::gadgets::merkle;

        let mut c = Builder::new(&[64, 64], &[64]);
        let (x, y) = (c.input(0).to_vec(), c.input(1).to_vec());
        for (bit, wire) in c.and_word(&x, &y).iter().copied().enumerate() {
            c.output(0, bit, wire);
        }
        let kind = c.finish();
        let config = FlockConfig::default();
        let log_bits = kind_log_bits(&config);
        // Instances enough for a cube one bit short of its size.
        let lone = kind.padded(log_bits);
        let between = first_kind(&Batch::new(&lone, 0).unwrap()).0 - 8;
        let short = Batch::new(&lone, LOG_CUBE - 1 - between).unwrap();
        if !cfg!(feature = "blind") {
            let refused = covered(&config, &short, 0);
            let log_words = LOG_CUBE - 1;
            assert!(
                matches!(refused, Err(ProvingError::NoCube { log_words: w }) if w == log_words)
            );
        }
        let asks = |random_gates| FlockConfig {
            random_gates,
            ..config
        };
        let composite =
            crate::Circuit::composite(alloc::vec![(kind.clone(), 11), (kind.clone(), 10)]);
        let plain = composite.padded(log_bits);
        let none = covered(&asks(8), &Batch::new(&plain, 0).unwrap(), 0);
        assert!(matches!(
            none,
            Err(ProvingError::FewGates {
                log_copies: 0,
                wanted: 8
            })
        ));
        let gated = merkle::circuit_with(4, alloc::vec![(Blind::circuit(), 4)]).padded(log_bits);
        let gated = Batch::new(&gated, 0).unwrap();
        let few = covered(&asks(8), &gated, 0);
        assert!(matches!(
            few,
            Err(ProvingError::FewGates {
                log_copies: 4,
                wanted: 8
            })
        ));
        assert!(covered(&asks(4), &gated, 0).is_ok());

        let rows: Vec<Vec<u64>> = (0..1 << 11).map(|row| alloc::vec![row, 3]).collect();
        let copies = |log: usize| {
            Witness::generate(&kind, log, &rows[..1 << log], &rows[0], |row, words| {
                words.copy_from_slice(row)
            })
        };
        let witness = Witness::composite(&composite, &[copies(11), copies(10)]).padded(
            &composite,
            log_bits,
            || 7,
        );
        let wide = Wiring::new(1, Vec::new());
        let refused = prove(
            &config,
            &Batch::new(&plain, 0).unwrap(),
            &PublicPorts::default(),
            &wide,
            witness,
            &mut FlockChallenger::from_hasher(Vec::new(), Shake256Hash),
            || 7,
        );
        assert!(matches!(refused, Err(ProvingError::Wiring(_))));
    }

    /// A tree path of sixteen levels with its parts of random gates, proven hidden.
    #[test]
    fn a_path_with_random_gates_verifies() {
        // Sixteen parts: the tree of this test is smaller than a payment's 256 parts together. Its 64 levels
        // leave the block its room past the circuit's words.
        const COPIES: usize = 4;
        const LEVELS: usize = 6;
        use crate::Gadget;
        use crate::gadgets::blind::Blind;
        use crate::gadgets::merkle::{self, MerklePath};

        let mut rng = SmallRng::seed_from_u64(9);
        let start: [u64; 25] = core::array::from_fn(|_| rng.next_u64());
        let path = MerklePath {
            leaf: core::array::from_fn(|_| rng.next_u64()),
            index: 1,
            siblings: (0..1 << LEVELS)
                .map(|_| core::array::from_fn(|_| rng.next_u64()))
                .collect(),
        };
        fn words<const N: usize>() -> [u64; N] {
            core::array::from_fn(|i| 0x9E37_79B9_7F4A_7C15u64.wrapping_mul(i as u64 + 1))
        }
        let blinds: Vec<Blind> = (0..1 << COPIES)
            .map(|_| Blind {
                left: words(),
                right: words(),
                pad: words(),
            })
            .collect();
        let circuit = merkle::circuit_with(LEVELS, alloc::vec![(Blind::circuit(), COPIES)]);
        let random = Blind::witness(circuit.parts()[2].kind(), COPIES, &blinds, &blinds[0]);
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
            || 7,
        )
        .unwrap();
        verify(&config, &batch, &public, &wiring, &proof, &mut challenger()).unwrap();
    }

    /// The zerocheck's three last values hidden by the random gates, at the payments' own layouts, for 32 draws of
    /// the point (the coin's `docs/zero-knowledge-binary.md`, "The zerocheck's last values"), at 2 and 2 and at 16
    /// and 16. Each gate has a zero factor (`s * 0`, `0 * t`), so its product is zero whatever `s` and `t` are, and
    /// the three values are linear in the drawn bits. The factors' bits move `A z` and `B z` over all 640 bits of
    /// the two, and with the pad's the three over all 960 together. A change to the gates' order, their ports or the
    /// padding that loses either span fails here.
    #[test]
    fn the_random_gates_move_the_zerocheck_values_independently_at_the_payment_layout() {
        use crate::QuirkyPoint;
        use crate::gadgets::blind::{self, Blind, PAD, WORDS};
        use crate::gadgets::payment;
        use crate::skip::K_SKIP;
        use p3_multilinear_util::poly::Poly;

        let mut config = FlockConfig::default();
        config.pcs.first_folding = 5;
        let log_bits = kind_log_bits(&config);
        for circuit in [payment::signed::<2>(), payment::signed::<16>()] {
            let padded = circuit.padded(log_bits);
            let gates = Blind::circuit();
            let wide = gates.padded(log_bits);
            let part = padded
                .parts()
                .iter()
                .find(|part| part.kind().digest() == wide.digest())
                .unwrap();
            assert_eq!(part.log_copies(), blind::LOG_COPIES);
            let kind = part.kind();
            // The bits the prover draws: the left and right factors, then the pad's unread words.
            let slots = |words: core::ops::Range<usize>| -> Vec<usize> {
                words
                    .flat_map(|word| {
                        let at = gates.padded_at(log_bits, word).unwrap();
                        (0..64).map(move |bit| 64 * at + bit)
                    })
                    .collect()
            };
            let (factors, pad) = (slots(0..2 * WORDS), slots(3 * WORDS..3 * WORDS + PAD));
            let local = kind.k_log() - K_SKIP;
            let vars = padded.k_log() - K_SKIP;
            let mut rng = SmallRng::seed_from_u64(3);
            let mut draw = || Poly320::new(core::array::from_fn(|_| Poly64::new(rng.next_u64())));
            // The table splits as the high coordinates' weight times the low ones'.
            let point: Vec<Challenge> = (0..4).map(|_| draw()).collect();
            let (whole, high, low) = (
                Poly::new_from_point(&point, Challenge::ONE),
                Poly::new_from_point(&point[..2], Challenge::ONE),
                Poly::new_from_point(&point[2..], Challenge::ONE),
            );
            for i in 0..16 {
                assert_eq!(
                    whole.as_slice()[i],
                    high.as_slice()[i >> 2] * low.as_slice()[i & 3]
                );
            }
            for _ in 0..32 {
                let point = QuirkyPoint {
                    skip: draw(),
                    rest: (0..vars).map(|_| draw()).collect(),
                };
                let (high, low) = point.rest.split_at(vars - local);
                let near = QuirkyPoint {
                    skip: point.skip,
                    rest: low.to_vec(),
                }
                .eq_weights(local);
                let far = Poly::new_from_point(high, Challenge::ONE);
                let (mut moved, mut all) = (Vec::new(), Vec::new());
                for copy in 0..1 << part.log_copies() {
                    let base = part.word(copy, 0);
                    assert_eq!(base % (1 << local), 0, "a copy at an aligned offset");
                    let u: Vec<Challenge> = near
                        .iter()
                        .map(|&w| w * far.as_slice()[base >> local])
                        .collect();
                    let (mut a, mut b) =
                        (Challenge::zero_vec(u.len()), Challenge::zero_vec(u.len()));
                    kind.add_fold_transpose(Challenge::ONE, Challenge::ZERO, &u, &mut a);
                    kind.add_fold_transpose(Challenge::ZERO, Challenge::ONE, &u, &mut b);
                    let bits = |values: &[Challenge]| -> Vec<u64> {
                        let words = values.iter().flat_map(|value| value.coefficients());
                        words.map(|word| word.to_bits()).collect()
                    };
                    for &slot in &factors {
                        add(&mut moved, bits(&[a[slot], b[slot]]));
                    }
                    for &slot in factors.iter().chain(&pad) {
                        add(&mut all, bits(&[a[slot], b[slot], u[slot]]));
                    }
                    if moved.len() == 640 && all.len() == 960 {
                        break;
                    }
                }
                assert_eq!(
                    moved.len(),
                    640,
                    "the factors move A z and B z over the whole field"
                );
                assert_eq!(
                    all.len(),
                    960,
                    "with the pad, the three values over the whole field together"
                );
            }
        }

        /// `v` added to a basis kept in echelon form, each vector's lowest set bit its pivot, if it is not in its span.
        fn add(basis: &mut Vec<Vec<u64>>, mut v: Vec<u64>) {
            for row in basis.iter() {
                let pivot = row.iter().position(|&w| w != 0).unwrap();
                let bit = row[pivot] & row[pivot].wrapping_neg();
                if v[pivot] & bit != 0 {
                    v.iter_mut().zip(row).for_each(|(x, y)| *x ^= y);
                }
            }
            if v.iter().any(|&w| w != 0) {
                basis.push(v);
            }
        }
    }
}

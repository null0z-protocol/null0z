//! Lincheck tests: completeness, soundness, and the fast paths against their definitions.

use alloc::vec;
use alloc::vec::Vec;

use p3_binary_field::{Poly64, Poly320};
use p3_challenger::CanSample;
use p3_field::PrimeCharacteristicRing;
use p3_keccak::Shake256Hash;
use p3_multilinear_util::poly::Poly;
use rand::rngs::SmallRng;
use rand::{RngExt, SeedableRng};

use super::transcript::LincheckShape;
use super::*;
use crate::skip::{SKIP_SIZE, lagrange_weights};
use crate::tests::{random_circuit, random_rows};
use crate::wiring::Wiring;
use crate::zerocheck::{MIN_LOG_N, ZerocheckClaims};
use crate::{Circuit, FlockChallenger, Port, PublicPorts, Witness};

/// Challenge field.
type E = Challenge;

/// A fresh sponge.
fn challenger() -> FlockChallenger {
    FlockChallenger::from_hasher(Vec::new(), Shake256Hash)
}

/// A quirky point over `m` variables, drawn from a transcript.
fn sampled_point(seed: u8, m: usize) -> QuirkyPoint {
    let mut sponge = FlockChallenger::from_hasher(vec![seed], Shake256Hash);
    let mut draw = || -> E {
        let c: [Poly64; 5] = core::array::from_fn(|_| sponge.sample());
        Poly320::new(c)
    };
    QuirkyPoint {
        skip: draw(),
        rest: (0..m - K_SKIP).map(|_| draw()).collect(),
    }
}

/// The extension of packed bits at a quirky point, bit by bit from the definition.
fn slow_eval(bits: &[u64], point: &QuirkyPoint) -> E {
    let lagrange = lagrange_weights(point.skip, SKIP_SIZE);
    let eq_rest = Poly::new_from_point(&point.rest, E::ONE);
    (0..64 * bits.len())
        .filter(|&x| (bits[x / 64] >> (x % 64)) & 1 == 1)
        .map(|x| lagrange[x % SKIP_SIZE] * eq_rest.as_slice()[x / SKIP_SIZE])
        .sum()
}

/// A circuit batch with its witness and the zerocheck's honest claims.
struct Fixture {
    circuit: Circuit,
    log_instances: usize,
    witness: Witness,
    claims: ZerocheckClaims,
}

impl Fixture {
    fn new(seed: u64, max_gates: u32, log_instances: usize) -> Self {
        let mut rng = SmallRng::seed_from_u64(seed);
        let circuit = random_circuit(&mut rng, max_gates);
        // The batch reaches the zerocheck's minimum size.
        let log_instances = log_instances.max(MIN_LOG_N.saturating_sub(circuit.k_log()));
        let (rows, padding) = random_rows(&mut rng, (1 << log_instances) - 1);
        let witness = Witness::generate(&circuit, log_instances, &rows, &padding, |row, words| {
            words.copy_from_slice(row);
        });
        let point = sampled_point(seed as u8, circuit.k_log() + log_instances);
        let claims = ZerocheckClaims {
            a: slow_eval(witness.az(), &point),
            b: slow_eval(witness.bz(), &point),
            c: slow_eval(witness.z(), &point),
            point,
        };
        Self {
            circuit,
            log_instances,
            witness,
            claims,
        }
    }

    fn batch(&self) -> Batch<'_> {
        Batch::new(&self.circuit, self.log_instances).unwrap()
    }

    fn prove(&self, witness: &Witness) -> (LincheckProof, QuirkyClaim) {
        prove(
            &self.batch(),
            witness,
            &self.claims,
            &PublicPorts::default(),
            &Wiring::default(),
            &mut challenger(),
        )
    }

    fn verify(&self, proof: &LincheckProof) -> Result<QuirkyClaim, LincheckError> {
        self.verify_claims(&self.claims, proof)
    }

    fn verify_claims(
        &self,
        claims: &ZerocheckClaims,
        proof: &LincheckProof,
    ) -> Result<QuirkyClaim, LincheckError> {
        verify(
            &self.batch(),
            claims,
            &PublicPorts::default(),
            &Wiring::default(),
            proof,
            &mut challenger(),
        )
    }
}

#[test]
fn the_fast_evaluation_is_the_definition() {
    // Fixture state: one instance, fewer than a stripe, whole stripes, whole tiles.
    let mut rng = SmallRng::seed_from_u64(0xE7A1);
    for (k_log, log_instances) in [(6, 0), (7, 2), (8, 3), (6, 6), (9, 7)] {
        let bits: Vec<u64> = (0..1 << (k_log + log_instances - 6))
            .map(|_| rng.random())
            .collect();
        let point = sampled_point(k_log as u8, k_log + log_instances);
        assert_eq!(
            point.evaluate_packed(&bits, k_log),
            slow_eval(&bits, &point),
            "{k_log} {log_instances}"
        );
    }
}

#[test]
fn the_backward_walk_is_the_transpose_of_the_forward_walk() {
    // Invariant: the backward walk gives A_0^T E + alpha B_0^T E, E the quirky eq table.
    let mut rng = SmallRng::seed_from_u64(0xBAC4);
    let circuit = random_circuit(&mut rng, 200);
    let k_log = circuit.k_log();
    let n = 1 << k_log;
    let point = sampled_point(3, k_log);
    let eq = point.eq_weights(point.rest.len());
    let alpha: E = rng.random();

    // Column j of A_0 and B_0 by a forward walk of its unit vector.
    let dense: Vec<E> = (0..n)
        .map(|j| {
            let mut unit = vec![Poly64::ZERO; n];
            unit[j] = Poly64::ONE;
            let mut sum = E::ZERO;
            circuit.walk_rows(&unit, |s, a, b| sum += eq[s] * (alpha * b + a));
            sum
        })
        .collect();
    let mut folded = vec![E::ZERO; n];
    circuit.add_fold_transpose(E::ONE, alpha, &eq, &mut folded);
    assert_eq!(folded, dense);
}

#[test]
fn an_honest_batch_reduces_to_a_true_claim() {
    // Fixture state, (seed, gates, log instances): batches raised to the minimum size, up to whole GFNI tiles.
    for (seed, gates, log_instances) in [
        (1, 30, 0),
        (2, 200, 2),
        (3, 600, 3),
        (4, 1500, 6),
        (5, 300, 7),
    ] {
        let f = Fixture::new(seed, gates, log_instances);
        let (proof, claim) = f.prove(&f.witness);
        let verified = f
            .verify(&proof)
            .unwrap_or_else(|e| panic!("seed {seed}: {e:?}"));
        assert_eq!(verified, claim, "seed {seed}");
        assert_eq!(
            claim.point.rest.len() + K_SKIP,
            f.circuit.k_log() + f.log_instances
        );
        assert_eq!(
            claim.value,
            slow_eval(f.witness.z(), &claim.point),
            "seed {seed}"
        );

        // The slices are the witness at the instance and sumcheck coordinates, per low bit pattern.
        let rest = &claim.point.rest;
        let eq_rest = Poly::new_from_point(rest, E::ONE);
        for (v, &slice) in proof.slices.iter().enumerate() {
            let want: E = (0..eq_rest.num_evals())
                .filter(|&i| {
                    let x = i * SKIP_SIZE + v;
                    (f.witness.z()[x / 64] >> (x % 64)) & 1 == 1
                })
                .map(|i| eq_rest.as_slice()[i])
                .sum();
            assert_eq!(slice, want, "seed {seed}, slice {v}");
        }
    }
}

#[test]
fn every_tampered_proof_field_is_refused() {
    let f = Fixture::new(7, 600, 3);
    let (proof, _) = f.prove(&f.witness);
    assert!(f.circuit.k_log() > K_SKIP, "the fixture has rounds");

    // Mutation: each round coefficient, then each slice, one off.
    for round in 0..proof.rounds.len() {
        for coefficient in 0..2 {
            let mut bad = proof.clone();
            bad.rounds[round][coefficient] += E::ONE;
            assert_eq!(
                f.verify(&bad),
                Err(LincheckError::FinalCheck),
                "round {round}"
            );
        }
    }
    for slice in 0..SKIP_SIZE {
        let mut bad = proof.clone();
        bad.slices[slice] += E::ONE;
        // Every slice carries a nonzero Lagrange weight in the C term.
        assert_eq!(
            f.verify(&bad),
            Err(LincheckError::FinalCheck),
            "slice {slice}"
        );
    }

    // Mutation: a round or a slice missing.
    let mut short = proof.clone();
    short.rounds.pop();
    assert!(matches!(
        f.verify(&short),
        Err(LincheckError::RoundCount { .. })
    ));
    let mut short = proof;
    short.slices.pop();
    assert!(matches!(
        f.verify(&short),
        Err(LincheckError::SliceCount { .. })
    ));
}

#[test]
fn a_false_input_claim_is_refused() {
    let f = Fixture::new(8, 400, 4);
    let (proof, _) = f.prove(&f.witness);
    for which in 0..4 {
        let mut claims = f.claims.clone();
        match which {
            0 => claims.a += E::ONE,
            1 => claims.b += E::ONE,
            2 => claims.c += E::ONE,
            _ => claims.point.skip += E::ONE,
        }
        assert_eq!(
            f.verify_claims(&claims, &proof),
            Err(LincheckError::FinalCheck),
            "{which}"
        );
        // A prover replaying the false claims honestly fails the same way.
        let (proof, _) = prove(
            &f.batch(),
            &f.witness,
            &claims,
            &PublicPorts::default(),
            &Wiring::default(),
            &mut challenger(),
        );
        assert_eq!(
            f.verify_claims(&claims, &proof),
            Err(LincheckError::FinalCheck),
            "{which}"
        );
    }

    // A point of the wrong width is refused before the transcript moves.
    let mut claims = f.claims.clone();
    claims.point.rest.pop();
    assert!(matches!(
        f.verify_claims(&claims, &proof),
        Err(LincheckError::PointArity { .. })
    ));
}

#[test]
fn a_witness_off_by_one_bit_is_refused() {
    // Mutation: one committed product bit of one instance flipped, the claims kept honest.
    let f = Fixture::new(9, 600, 4);
    let slot = f.circuit.useful_bits() - 1;
    let words = (1 << f.circuit.k_log()) / 64;
    for instance in [0, 5, 15] {
        let mut w = f.witness.clone();
        w.tables_mut()[0][instance * words + slot / 64] ^= 1 << (slot % 64);
        let (proof, _) = f.prove(&w);
        assert_eq!(
            f.verify(&proof),
            Err(LincheckError::FinalCheck),
            "{instance}"
        );
    }

    // Mutation: the constant wire cleared in one instance, which the pin alone catches.
    let pin = f.circuit.const_pos();
    let mut w = f.witness.clone();
    w.tables_mut()[0][3 * words + pin / 64] ^= 1 << (pin % 64);
    let (proof, _) = f.prove(&w);
    assert_eq!(f.verify(&proof), Err(LincheckError::FinalCheck));
}

#[test]
fn the_transcript_binds_the_circuit_and_the_batch() {
    let f = Fixture::new(10, 400, 3);
    let (proof, _) = f.prove(&f.witness);
    // Another circuit of the same width replays other challenges.
    let other = random_circuit(&mut SmallRng::seed_from_u64(11), 400);
    if other.k_log() == f.circuit.k_log() {
        let batch = Batch::new(&other, f.log_instances).unwrap();
        assert!(
            verify(
                &batch,
                &f.claims,
                &PublicPorts::default(),
                &Wiring::default(),
                &proof,
                &mut challenger()
            )
            .is_err()
        );
    }
    // A sponge that saw something first replays other challenges.
    let mut seeded = FlockChallenger::from_hasher(vec![1], Shake256Hash);
    assert!(
        verify(
            &f.batch(),
            &f.claims,
            &PublicPorts::default(),
            &Wiring::default(),
            &proof,
            &mut seeded
        )
        .is_err()
    );
}

#[test]
fn the_transcript_binds_the_public_values() {
    let f = Fixture::new(12, 400, 3);
    let batch = f.batch();
    let words = 1 << (f.circuit.k_log() - 6);
    // The first word of every instance, with bit `flip` of instance 0 toggled.
    let public = |flip: u64| {
        PublicPorts::new(&batch, &[Port::Input(0)], |i, out| {
            out[0] = f.witness.z()[i * words] ^ if i == 0 { flip } else { 0 };
        })
    };
    // The lincheck's own seed differs, not only the outer statement's.
    let seed =
        |flip| LincheckShape::new(&batch, &public(flip), &Wiring::default()).domain_separator();
    assert_ne!(seed(1), seed(0));
}

/// The verifier's walk of each kind once gives the form the flat walk of every copy gives.
#[test]
fn form_by_kind_is_the_flat_form() {
    use crate::Gadget;
    use crate::gadgets::keccak_rounds::KeccakRounds;
    use crate::gadgets::mul64::Mul64;

    let composite = Circuit::composite(vec![(KeccakRounds::circuit(), 1), (Mul64::circuit(), 3)]);
    assert_eq!(composite.k_log(), 15);
    let apart = Circuit::spaced(vec![(Mul64::circuit(), 1), (KeccakRounds::circuit(), 1)]);
    assert!(
        apart.parts()[1].first_word() > apart.parts()[0].word(2, 0),
        "zeros between them"
    );
    for (seed, circuit) in [(1, &composite), (2, &Mul64::circuit()), (3, &apart)] {
        let words = circuit.k_log() - K_SKIP;
        let zerocheck = sampled_point(seed, circuit.k_log());
        let other = sampled_point(seed + 100, circuit.k_log() + SKIP_SIZE);
        let (point, s) = other.rest.split_at(words);
        let alpha = other.skip;

        let u = zerocheck.eq_weights(words);
        let w: Vec<E> = Poly::new_from_point(point, E::ONE)
            .iter()
            .flat_map(|&e| s.iter().map(move |&v| e * v))
            .collect();
        let mut flat = E::ZERO;
        circuit.walk_rows(&w, |row, a, b| flat += u[row] * (a + alpha * b));

        let constant = w[circuit.const_pos()];
        assert_eq!(
            super::verifier::eq_at(point, circuit.const_pos() / SKIP_SIZE)
                * s[circuit.const_pos() % SKIP_SIZE],
            constant
        );
        assert_eq!(
            super::verifier::form(
                circuit,
                &zerocheck,
                &zerocheck.rest,
                point,
                s,
                alpha,
                constant
            ),
            flat
        );
    }
}

/// One large composite instance proved without its tables is proved the same: kinds longer than what the early
/// rounds leave of the instance and kinds shorter than a chunk, bits past them and between them, and links on words
/// of every kind and of none.
#[test]
fn the_early_rounds_without_tables_are_the_rounds_with_them() {
    use core::cmp::Reverse;

    use super::prover::{prove_bits, prove_folded};
    use crate::Gadget;
    use crate::gadgets::keccak_rounds::KeccakRounds;
    use crate::gadgets::mul64::Mul64;
    use crate::wiring::Link;

    let mut rng = SmallRng::seed_from_u64(0xEA);
    let small = random_circuit(&mut rng, 100);
    assert!(small.k_log() < 12, "shorter than a chunk");
    let few = vec![(KeccakRounds::circuit(), 1), (Mul64::circuit(), 2)];
    let many = vec![
        (KeccakRounds::circuit(), 5),
        (Mul64::circuit(), 5),
        (small.clone(), 8),
        (small.clone(), 1),
    ];
    let apart = vec![
        (small.clone(), 1),
        (KeccakRounds::circuit(), 2),
        (small, 0),
        (Mul64::circuit(), 4),
    ];
    let sorted = [few, many].map(|mut kinds| {
        kinds.sort_by_key(|(kind, log_copies)| Reverse(kind.k_log() + log_copies));
        Circuit::composite(kinds)
    });
    for circuit in sorted.into_iter().chain([Circuit::spaced(apart)]) {
        let k_log = circuit.k_log();
        let batch = Batch::new(&circuit, 0).unwrap();
        let words = 1 << (k_log - K_SKIP);
        let z: Vec<u64> = (0..words).map(|_| rng.random()).collect();
        let claims = ZerocheckClaims {
            a: rng.random(),
            b: rng.random(),
            c: rng.random(),
            point: sampled_point(7, k_log),
        };
        // Words that share a place in several prefixes, and one with the constant's.
        let links = [
            0,
            1,
            77,
            words / 128 + 77,
            words / 2 + 77,
            words - 11,
            words - 1,
            circuit.const_pos() / SKIP_SIZE,
        ]
        .map(|word| Link::fixed((0, word), z[word]))
        .to_vec();
        for wiring in [Wiring::default(), Wiring::new(0, links)] {
            let public = PublicPorts::default();
            let (early, early_claim) =
                prove_bits(&batch, &z, &claims, &public, &wiring, &mut challenger());
            let (whole, claim, _) =
                prove_folded(&batch, &z, &claims, &public, &wiring, &mut challenger());
            assert_eq!((early, early_claim), (whole, claim));
        }
    }
}

/// The sum that hides which bits are set is the sum over those that are.
#[test]
fn the_masked_sum_is_the_sum_over_the_set_bits() {
    let mut rng = SmallRng::seed_from_u64(0x5E7);
    let weights: [E; SKIP_SIZE] = core::array::from_fn(|_| rng.random());
    let mut words: Vec<u64> = (0..100).map(|_| rng.random()).collect();
    words.extend([0, u64::MAX, 1, 1 << 63]);
    let before: Vec<E> = words.iter().map(|_| rng.random()).collect();
    let mut sums = before.clone();
    early::add_set(&mut sums, words.iter(), &weights);
    for ((&word, before), sum) in words.iter().zip(before).zip(sums) {
        let set = (0..SKIP_SIZE).filter(|bit| word >> bit & 1 == 1);
        let plain = set.map(|bit| weights[bit]).sum::<E>();
        assert_eq!(sum, before + plain, "{word:x}");
        assert_eq!(early::set(word, &weights), plain, "{word:x} alone");
    }
}

/// The sums a block's rounds start from are those over its bits that are set: every block, slot and word, with more
/// words to a block than are summed at once.
#[test]
fn a_blocks_sums_are_the_sums_over_its_set_bits() {
    let mut rng = SmallRng::seed_from_u64(0xB10C);
    let (words, slots, blocks) = (512, 4, 4);
    let mut weights = |many: usize| -> Vec<E> { (0..many).map(|_| rng.random()).collect() };
    let (own, linked) = (weights(words * SKIP_SIZE), weights(words * slots));
    let (skip, blocks_at, slot_at) = (weights(SKIP_SIZE), weights(2), weights(2));
    let z: Vec<u64> = (0..words * slots * blocks).map(|_| rng.random()).collect();
    let of_block = Poly::new_from_point(&blocks_at, E::ONE);
    let of_slot = Poly::new_from_point(&slot_at, E::ONE);
    let sum = |weight: &dyn Fn(usize, usize) -> E| -> E {
        let bits = (0..64 * z.len()).filter(|&bit| z[bit / 64] >> (bit % 64) & 1 == 1);
        bits.map(|bit| {
            let (block, word) = (bit / 64 / (words * slots), bit / 64 % (words * slots));
            of_block.as_slice()[block] * weight(word, bit % 64)
        })
        .sum()
    };
    let circuit =
        sum(&|word, bit| of_slot.as_slice()[word / words] * own[word % words * SKIP_SIZE + bit]);
    let links = sum(&|word, bit| linked[word] * skip[bit]);
    let points = [&blocks_at[..], &slot_at];
    let alone = linked::Linked::new(&z, own.clone(), points, None);
    assert_eq!(alone.claim(), circuit);
    let both = linked::Linked::new(
        &z,
        own.clone(),
        points,
        Some((linked.clone(), skip.clone())),
    );
    assert_eq!(both.claim(), circuit + links);
}

#[test]
fn a_settling_of_other_lengths_is_refused_before_any_table() {
    // Coordinates 40 to 60 long once sized tables of 2^40 entries and more, an allocation that aborts past
    // `catch_unwind`; past 64 the arithmetic panicked instead. Each method refuses such a settling first.
    let f = Fixture::new(2, 200, 2);
    let (batch, public) = (f.batch(), PublicPorts::default());
    let wiring = Wiring::new(f.log_instances, vec![crate::wiring::Link::fixed((0, 0), 0)]);
    let (proof, _) = super::prove(
        &batch,
        &f.witness,
        &f.claims,
        &public,
        &wiring,
        &mut challenger(),
    );
    let pass = |_: &[E], _: &[E], _: E| E::ZERO;
    let (_, settling) = reduce(
        &batch,
        &f.claims,
        &public,
        &wiring,
        &proof,
        &mut challenger(),
        pass,
    )
    .unwrap();
    assert!(settling.fits(&batch, &public, &wiring));
    let spoils: [fn(&mut Settling); 5] = [
        |s| s.ports = vec![E::ONE; 50],
        |s| s.wires.extend([E::ONE; 45]),
        |s| s.point.extend([E::ONE; 40]),
        |s| s.slices.push(E::ONE),
        |s| s.zerocheck.rest.extend([E::ONE; 60]),
    ];
    for spoil in spoils {
        let mut spoiled = settling.clone();
        spoil(&mut spoiled);
        assert!(!spoiled.fits(&batch, &public, &wiring));
        assert!(!spoiled.holds(&batch, &public, &wiring));
        assert!(spoiled.target(&batch, &public, &wiring).is_none());
        assert!(spoiled.weighed(&batch, &public, &wiring, E::ONE).is_none());
        assert!(
            spoiled
                .constants(&batch, &public, &wiring, E::ONE)
                .is_none()
        );
    }
}

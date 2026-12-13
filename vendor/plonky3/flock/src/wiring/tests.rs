use alloc::vec::Vec;

use p3_binary_field::{Poly64, Poly320};
use p3_keccak::Shake256Hash;
use rand::rngs::SmallRng;
use rand::{RngExt, SeedableRng};

use super::*;
use crate::gadgets::keccak_rounds::{KeccakRounds, ROUNDS};
use crate::gadgets::mul64::{Mul64, SLOTS};
use crate::gadgets::mul320::Mul320;
use crate::lincheck::{self, LincheckError, LincheckProof};
use crate::piop::tests::reference;
use crate::point::QuirkyClaim;
use crate::zerocheck::{self, ZerocheckProof};
use crate::{
    Circuit, FlockChallenger, FlockConfig, Gadget, Port, ProvingError, PublicPorts,
    VerificationError, Witness,
};
use crate::{prove_wired, verify_wired};

/// Instances per batch.
const LOG_N: usize = 7;

/// Instances per block.
const LOG_BLOCK: usize = 2;

/// A fresh sponge.
fn sponge() -> FlockChallenger {
    FlockChallenger::from_hasher(Vec::new(), Shake256Hash)
}

/// Each multiplier's product is the next one's first factor, three times a block.
fn chain(circuit: &Circuit) -> Wiring {
    let (product, factor) = (
        circuit.port(Port::Output(0)).unwrap(),
        circuit.port(Port::Input(0)).unwrap(),
    );
    let links = (0..3)
        .flat_map(|slot| (0..5).map(move |i| (slot, i)))
        .map(|(slot, i)| Link::equal((slot, product.start + i), (slot + 1, factor.start + i)))
        .collect();
    Wiring::new(LOG_BLOCK, links)
}

/// Multipliers whose blocks obey the chain.
fn chained(rng: &mut SmallRng) -> Vec<Mul320> {
    let mut rows: Vec<Mul320> = Vec::new();
    for i in 0..1 << LOG_N {
        let a = match rows.last() {
            Some(last) if i % (1 << LOG_BLOCK) != 0 => (Poly320::new(last.0.map(Poly64::new))
                * Poly320::new(last.1.map(Poly64::new)))
            .coefficients()
            .map(Poly64::to_bits),
            _ => rng.random(),
        };
        rows.push(Mul320(a, rng.random()));
    }
    rows
}

/// The circuit, a chained witness and its wiring.
fn setup(seed: u64) -> (Circuit, Vec<Mul320>, Wiring) {
    let circuit = Mul320::circuit();
    let rows = chained(&mut SmallRng::seed_from_u64(seed));
    let wiring = chain(&circuit);
    (circuit, rows, wiring)
}

/// The zerocheck and the lincheck with a wiring on rows, checked against the links or not, with the witness words.
fn reduced(
    circuit: &Circuit,
    rows: &[Mul320],
    wiring: &Wiring,
) -> (ZerocheckProof, LincheckProof, QuirkyClaim, Vec<u64>) {
    let batch = Batch::new(circuit, LOG_N).unwrap();
    let witness: Witness = Mul320::witness(circuit, LOG_N, rows, &rows[0]);
    let mut challenger = sponge();
    let (zerocheck, claims) = zerocheck::prove(&batch, &witness, 0, &mut challenger);
    let (proof, claim) = lincheck::prove(
        &batch,
        &witness,
        &claims,
        &PublicPorts::default(),
        wiring,
        &mut challenger,
    );
    (zerocheck, proof, claim, witness.z().to_vec())
}

/// The verifier's replay of [`reduced`].
fn replay(
    circuit: &Circuit,
    wiring: &Wiring,
    zerocheck: &ZerocheckProof,
    proof: &LincheckProof,
) -> Result<QuirkyClaim, LincheckError> {
    let batch = Batch::new(circuit, LOG_N).unwrap();
    let mut challenger = sponge();
    let claims = zerocheck::verify(&batch, zerocheck, 0, &mut challenger).unwrap();
    lincheck::verify(
        &batch,
        &claims,
        &PublicPorts::default(),
        wiring,
        proof,
        &mut challenger,
    )
}

#[test]
fn a_chained_batch_proves_and_verifies() {
    let (circuit, rows, wiring) = setup(1);
    let batch = Batch::new(&circuit, LOG_N).unwrap();
    let config = FlockConfig::default();
    let witness = Mul320::witness(&circuit, LOG_N, &rows, &rows[0]);
    let proof = prove_wired(
        &config,
        &batch,
        &PublicPorts::default(),
        &wiring,
        witness,
        &mut sponge(),
    )
    .unwrap();
    verify_wired(
        &config,
        &batch,
        &PublicPorts::default(),
        &wiring,
        &proof,
        &mut sponge(),
    )
    .unwrap();

    // Another wiring, or a changed message, is another transcript or a failed check.
    let mut other = wiring.clone();
    other.constants.pop();
    other.ends.pop();
    other
        .words
        .truncate(other.ends.last().map_or(0, |&end| end as usize));
    assert!(
        verify_wired(
            &config,
            &batch,
            &PublicPorts::default(),
            &other,
            &proof,
            &mut sponge()
        )
        .is_err()
    );
    let mut bad = proof.clone();
    bad.piop.lincheck.slices[3] += Challenge::ONE;
    assert!(
        verify_wired(
            &config,
            &batch,
            &PublicPorts::default(),
            &wiring,
            &bad,
            &mut sponge()
        )
        .is_err()
    );
    let mut bad = proof;
    bad.piop.lincheck.rounds[0][1] += Challenge::ONE;
    assert!(matches!(
        verify_wired(
            &config,
            &batch,
            &PublicPorts::default(),
            &wiring,
            &bad,
            &mut sponge()
        ),
        Err(VerificationError::Lincheck(LincheckError::FinalCheck))
    ));
}

#[test]
fn the_claim_is_true_of_the_committed_words() {
    let (circuit, rows, wiring) = setup(2);
    let (zerocheck, proof, claim, z) = reduced(&circuit, &rows, &wiring);
    let replayed = replay(&circuit, &wiring, &zerocheck, &proof).unwrap();
    assert_eq!(replayed, claim);
    let claim = claim.into_weighted();
    assert_eq!(reference(&z, &claim.opening), claim.value);
}

#[test]
fn a_broken_link_is_refused_by_the_prover_and_caught_by_the_verifier() {
    let (circuit, mut rows, wiring) = setup(3);
    // Block 5, slot 2: its first factor no longer the product before it. Link 5 + 1 reads its second word.
    rows[22].0[1] ^= 1 << 17;
    let batch = Batch::new(&circuit, LOG_N).unwrap();
    let witness = Mul320::witness(&circuit, LOG_N, &rows, &rows[0]);
    let refused = prove_wired(
        &FlockConfig::default(),
        &batch,
        &PublicPorts::default(),
        &wiring,
        witness,
        &mut sponge(),
    );
    assert!(matches!(
        refused,
        Err(ProvingError::Wiring(WiringError::Broken {
            block: 5,
            link: 6
        }))
    ));

    // A prover that goes on anyway sends a sumcheck whose end the links do not meet.
    let (zerocheck, proof, _, _) = reduced(&circuit, &rows, &wiring);
    assert_eq!(
        replay(&circuit, &wiring, &zerocheck, &proof),
        Err(LincheckError::FinalCheck)
    );
}

#[test]
fn a_wiring_outside_the_batch_is_refused() {
    let circuit = Mul320::circuit();
    let batch = Batch::new(&circuit, LOG_N).unwrap();
    let words = 1 << (circuit.k_log() - K_SKIP);
    let link = |from, to| Wiring::new(LOG_BLOCK, alloc::vec![Link::equal(from, to)]);
    assert_eq!(
        link((0, 0), (4, 0)).check(&batch),
        Err(WiringError::OutOfBlock { link: 0 })
    );
    assert_eq!(
        link((0, words), (1, 0)).check(&batch),
        Err(WiringError::OutOfBlock { link: 0 })
    );
    assert_eq!(link((3, words - 1), (0, 0)).check(&batch), Ok(()));
    assert!(matches!(
        Wiring::new(LOG_N + 1, Vec::new()).check(&batch),
        Err(WiringError::BlockSize { .. })
    ));
}

#[test]
fn a_link_pins_a_word_and_another_makes_one_the_xor_of_two() {
    let (circuit, mut rows, _) = setup(4);
    let factor = circuit.port(Port::Input(1)).unwrap().start;
    // Slot 1's second factor is pinned; slot 3's is the XOR of slot 0's and slot 2's.
    let pin = 0x0123_4567_89AB_CDEF;
    for block in rows.chunks_exact_mut(1 << LOG_BLOCK) {
        block[1].1[0] = pin;
        block[3].1[0] = block[0].1[0] ^ block[2].1[0];
    }
    let xor = Link {
        words: alloc::vec![(0, factor), (2, factor), (3, factor)],
        constant: 0,
    };
    let wiring = Wiring::new(
        LOG_BLOCK,
        alloc::vec![Link::fixed((1, factor), pin), xor.clone()],
    );
    let (zerocheck, proof, claim, z) = reduced(&circuit, &rows, &wiring);
    assert_eq!(
        replay(&circuit, &wiring, &zerocheck, &proof),
        Ok(claim.clone())
    );
    let claim = claim.into_weighted();
    assert_eq!(reference(&z, &claim.opening), claim.value);

    // Another constant is another statement: the same proof does not meet it, nor does a prover that carries on.
    let other = Wiring::new(
        LOG_BLOCK,
        alloc::vec![Link::fixed((1, factor), pin ^ 1), xor],
    );
    assert!(replay(&circuit, &other, &zerocheck, &proof).is_err());
    let (zerocheck, forced, _, _) = reduced(&circuit, &rows, &other);
    assert_eq!(
        replay(&circuit, &other, &zerocheck, &forced),
        Err(LincheckError::FinalCheck)
    );
}

#[test]
fn two_multiplications_of_thirteen_products_chain() {
    let circuit = Mul64::circuit();
    let mut rng = SmallRng::seed_from_u64(7);
    let product = |a: [u64; 5], b: [u64; 5]| {
        (Poly320::new(a.map(Poly64::new)) * Poly320::new(b.map(Poly64::new)))
            .coefficients()
            .map(Poly64::to_bits)
    };
    // Blocks of two multiplications, the first one's product the second one's first factor.
    let mut rows: Vec<Mul64> = Vec::new();
    for _ in 0..(1 << LOG_N) / (2 * SLOTS) {
        let (a, b): ([u64; 5], [u64; 5]) = (rng.random(), rng.random());
        rows.extend(Mul64::instances(a, b));
        rows.extend(Mul64::instances(product(a, b), rng.random()));
    }
    let links = [
        Mul64::links(&circuit, 0, None),
        Mul64::links(&circuit, SLOTS, Some(0)),
    ]
    .concat();
    assert_eq!(links.len(), 2 * 16 + 5);
    let wiring = Wiring::new(5, links);
    let batch = Batch::new(&circuit, LOG_N).unwrap();
    let config = FlockConfig::default();
    let public = PublicPorts::default();
    let witness = Mul64::witness(&circuit, LOG_N, &rows, &rows[0]);
    let proof = prove_wired(&config, &batch, &public, &wiring, witness, &mut sponge()).unwrap();
    verify_wired(&config, &batch, &public, &wiring, &proof, &mut sponge()).unwrap();

    // A second multiplication on another factor breaks the chain, at the first coordinate's link.
    rows.splice(
        3 * SLOTS..4 * SLOTS,
        Mul64::instances(rng.random(), rng.random()),
    );
    let witness = Mul64::witness(&circuit, LOG_N, &rows, &rows[0]);
    assert!(matches!(
        prove_wired(&config, &batch, &public, &wiring, witness, &mut sponge()),
        Err(ProvingError::Wiring(WiringError::Broken {
            block: 1,
            link: 32
        }))
    ));
}

/// Blocks of one permutation in eight pieces and one multiplication whose first factor is its first lanes.
#[test]
fn a_block_of_two_kinds_is_wired_across_them() {
    const LOG_BLOCKS: usize = 2;
    let (rounds, mul) = (KeccakRounds::circuit(), Mul64::circuit());
    let circuit = Circuit::composite(vec![(rounds.clone(), 3), (mul.clone(), 4)]);
    let (pieces, products) = (&circuit.parts()[0], &circuit.parts()[1]);
    let mut rng = SmallRng::seed_from_u64(11);

    let mut hash_rows: Vec<KeccakRounds> = Vec::new();
    let mut mul_rows: Vec<Mul64> = Vec::new();
    for _ in 0..1 << LOG_BLOCKS {
        let mut state: [u64; 25] = rng.random();
        for piece in 0..8 {
            let row = KeccakRounds {
                state,
                constants: KeccakRounds::constants(ROUNDS * piece),
            };
            let one = KeccakRounds::witness(&rounds, 0, &[row], &row);
            state = KeccakRounds::decode_output(rounds.output_words(one.z()));
            hash_rows.push(row);
        }
        let lanes: [u64; 5] = core::array::from_fn(|i| state[i]);
        mul_rows.extend(Mul64::instances(lanes, rng.random()));
    }

    let word = |c: &Circuit, port| c.port(port).unwrap().start;
    let (state_in, constants, state_out) = (
        word(&rounds, Port::Input(0)),
        word(&rounds, Port::Input(1)),
        word(&rounds, Port::Output(0)),
    );
    let mut links: Vec<Link> = Vec::new();
    for piece in 0..8 {
        links.push(Link::fixed(
            (0, pieces.word(piece, constants)),
            KeccakRounds::constants(ROUNDS * piece),
        ));
        if piece > 0 {
            links.extend((0..25).map(|i| {
                Link::equal(
                    (0, pieces.word(piece - 1, state_out + i)),
                    (0, pieces.word(piece, state_in + i)),
                )
            }));
        }
    }
    links.extend(Mul64::links(&mul, 0, None).into_iter().map(|link| {
        Link {
            words: link
                .words
                .iter()
                .map(|&(copy, word)| (0, products.word(copy, word)))
                .collect(),
            constant: 0,
        }
    }));
    let across = links.len();
    links.extend((0..5).map(|i| {
        Link::equal(
            (0, pieces.word(7, state_out + i)),
            (
                0,
                products.word(Mul64::coordinate(i), word(&mul, Port::Input(0))),
            ),
        )
    }));
    let wiring = Wiring::new(0, links);

    let batch = Batch::new(&circuit, LOG_BLOCKS).unwrap();
    let config = FlockConfig::default();
    let public = PublicPorts::default();
    let witness = |mul_rows: &[Mul64]| {
        Witness::composite(
            &circuit,
            &[
                KeccakRounds::witness(&rounds, LOG_BLOCKS + 3, &hash_rows, &hash_rows[0]),
                Mul64::witness(&mul, LOG_BLOCKS + 4, mul_rows, &mul_rows[0]),
            ],
        )
    };
    let proof = prove_wired(
        &config,
        &batch,
        &public,
        &wiring,
        witness(&mul_rows),
        &mut sponge(),
    )
    .unwrap();
    verify_wired(&config, &batch, &public, &wiring, &proof, &mut sponge()).unwrap();

    // A copy's own constant slot is not free: a one there is refused.
    let mut forged = witness(&mul_rows);
    forged.tables_mut()[0][products.word(1, mul.const_pos() / 64)] |= 1;
    let refused = prove_wired(&config, &batch, &public, &wiring, forged, &mut sponge())
        .map_or(true, |proof| {
            verify_wired(&config, &batch, &public, &wiring, &proof, &mut sponge()).is_err()
        });
    assert!(refused);

    // A multiplication on other lanes breaks the first wire across the kinds.
    mul_rows.splice(
        SLOTS..2 * SLOTS,
        Mul64::instances(rng.random(), rng.random()),
    );
    assert!(matches!(
        prove_wired(&config, &batch, &public, &wiring, witness(&mul_rows), &mut sponge()),
        Err(ProvingError::Wiring(WiringError::Broken { block: 1, link })) if link == across
    ));
}

/// The verifier's sponge as the rounds' circuit takes it: what it has bound since it last gave bytes, which
/// after a draw is its state alone.
struct Seen {
    /// What the next hash takes.
    input: Vec<u8>,
    /// The last hash, and how many of its bytes are not yet given.
    out: ([u8; 64], usize),
    /// `input` as it stood at each step, for who cannot reach the sponge.
    shown: alloc::rc::Rc<core::cell::RefCell<Vec<u8>>>,
}

impl p3_challenger::CanObserve<Poly64> for Seen {
    fn observe(&mut self, value: Poly64) {
        self.out.1 = 0;
        self.input.extend(value.to_bits().to_le_bytes());
        self.shown.replace(self.input.clone());
    }
}

impl p3_challenger::CanSample<Poly64> for Seen {
    fn sample(&mut self) -> Poly64 {
        use p3_symmetric::CryptographicHasher;
        let bytes = core::array::from_fn(|_| {
            if self.out.1 == 0 {
                self.out = (Shake256Hash.hash_iter(self.input.iter().copied()), 64);
                self.input = self.out.0.to_vec();
            }
            self.out.1 -= 1;
            self.out.0[self.out.1]
        });
        self.shown.replace(self.input.clone());
        Poly64::new(u64::from_le_bytes(bytes))
    }
}

/// The rounds' circuit runs a real proof's rounds: from the sponge's state and the claim the lincheck starts
/// at, with the proof's messages, it draws the verifier's challenges and ends at the verifier's claim.
#[test]
fn the_rounds_circuit_runs_a_proofs_own_rounds() {
    use p3_challenger::{CanObserve, CanSample};
    use p3_field::PrimeCharacteristicRing;

    use crate::gadgets::rounds;

    let (circuit, rows, wiring) = setup(31);
    let (batch, public) = (Batch::new(&circuit, LOG_N).unwrap(), PublicPorts::default());
    let witness: Witness = Mul320::witness(&circuit, LOG_N, &rows, &rows[0]);
    // Both sides bind a word and draw the sponge's whole state before the lincheck, so that the test has it.
    let drawn = |challenger: &mut FlockChallenger| -> Vec<u8> {
        challenger.observe(Poly64::new(0));
        let words: [Poly64; 8] = core::array::from_fn(|_| challenger.sample());
        let mut state: Vec<u8> = words
            .iter()
            .flat_map(|word| word.to_bits().to_le_bytes())
            .collect();
        state.reverse();
        state
    };
    let mut prover = sponge();
    let (zerocheck, claims) = zerocheck::prove(&batch, &witness, 0, &mut prover);
    drawn(&mut prover);
    let (proof, _) = lincheck::prove(&batch, &witness, &claims, &public, &wiring, &mut prover);

    let mut verifier = sponge();
    let claims = zerocheck::verify(&batch, &zerocheck, 0, &mut verifier).unwrap();
    let state = drawn(&mut verifier);
    let seen = |shown: &alloc::rc::Rc<core::cell::RefCell<Vec<u8>>>| Seen {
        input: state.clone(),
        out: ([0; 64], 0),
        shown: shown.clone(),
    };
    // Once for the target, which is the circuit's to give; once with it, the sponge's state kept as the rounds
    // start.
    let shown = alloc::rc::Rc::default();
    let reduce = |told: &dyn Fn() -> Challenge| {
        lincheck::reduce(
            &batch,
            &claims,
            &public,
            &wiring,
            &proof,
            &mut seen(&shown),
            |_, _, _| told(),
        )
        .unwrap()
        .1
    };
    let target = reduce(&|| Challenge::ZERO)
        .target(&batch, &public, &wiring)
        .unwrap();
    let before = core::cell::RefCell::new(Vec::new());
    let settling = reduce(&|| {
        before.replace(shown.borrow().clone());
        target
    });
    assert!(
        settling.holds(&batch, &public, &wiring),
        "the sponge as the test has it is the proof's"
    );
    // The links unread: told the wiring's weight, the settling gives the claim of it, which holds and folds; told
    // another, it gives none.
    let told = fold::WiringClaim {
        links: settling.wires[1..].to_vec(),
        words: settling.point.clone(),
        value: Challenge::ZERO,
    };
    let weight = wiring.weight(&told);
    let claim = settling
        .weighed(&batch, &public, &wiring, weight)
        .expect("the wiring's own weight");
    assert!(wiring.holds(&claim));
    assert_eq!(
        settling.weighed(&batch, &public, &wiring, weight + Challenge::ONE),
        None
    );
    let both = [claim.clone(), claim];
    let (folding, one) = wiring.fold(&batch, &both, &mut sponge());
    assert_eq!(
        Wiring::folded(&both, &folding, &mut sponge()),
        Ok(one.clone())
    );
    assert!(wiring.holds(&one));
    // The constants alike: the target taken is the public words' sum and the claim's value.
    let mut told = fold::ConstantsClaim {
        links: settling.wires[1..].to_vec(),
        bits: crate::skip::lagrange_weights(settling.wires[0], 64).to_vec(),
        value: Challenge::ZERO,
    };
    told.value = wiring.constants(&told);
    assert_eq!(
        settling.constants(&batch, &public, &wiring, told.value),
        Some(told.clone())
    );
    assert_eq!(
        settling.constants(&batch, &public, &wiring, told.value + Challenge::ONE),
        None
    );
    let both = [told.clone(), told];
    let (folding, one) = wiring.fold_constants(&both, &mut sponge());
    assert_eq!(
        Wiring::folded_constants(&both, &folding, &mut sponge()),
        Ok(one.clone())
    );
    assert_eq!(wiring.constants(&one), one.value);

    let limbs = |element: Challenge| element.coefficients().map(Poly64::to_bits);
    let alpha = settling.alpha;
    let start = claims.a + alpha * claims.b + alpha.square() * claims.c + alpha.cube() + target;
    let messages: Vec<[[u64; 5]; 2]> = proof.rounds.iter().map(|round| round.map(limbs)).collect();
    let before = before.into_inner();
    let state = core::array::from_fn(|lane| {
        u64::from_le_bytes(core::array::from_fn(|byte| before[8 * lane + byte]))
    });
    let rounds = rounds::circuit(messages.len());
    let (made, ran) = rounds::witness(&rounds, state, limbs(start), &messages);
    assert_eq!(
        ran.challenges,
        settling.point.iter().map(|&r| limbs(r)).collect::<Vec<_>>()
    );
    assert_eq!(ran.claim, limbs(settling.expected));
    let links = rounds::links(&rounds, 0, messages.len());
    assert!(
        Wiring::new(0, links)
            .broken(&Batch::new(&rounds, 0).unwrap(), made.z())
            .is_none()
    );
}

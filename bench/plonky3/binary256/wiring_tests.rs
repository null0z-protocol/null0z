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
    other.links.pop();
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

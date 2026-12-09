//! The rounds of a product sumcheck as who checks a proof runs them (`lincheck::reduce`), written as a circuit:
//! the first part of a proof's check that another proof can hold (spec: "Scalability"; the plan is the coin's
//! `docs/recursion.md`, "The check in two").
//!
//! A round has two messages, the round's polynomial at 0 and at infinity, and a challenge `r`. With `running`
//! the claim so far, the polynomial at 1 is `running + q0`, and the claim after is its value at `r`:
//!
//! ```text
//!     running' = q0 + r (running + q_inf + r q_inf)
//! ```
//!
//! Two products in `GF(2^320)` a round, each thirteen products in `GF(2^64)` ([`Mul64`]) whose factors and sums
//! are links, which cost no gates. The claim the rounds start from, the messages, the challenges and the claim
//! they end at are held free ([`Hold`]): the transcript that draws the challenges and whatever gives the first
//! claim are other parts of the check.

use alloc::vec;
use alloc::vec::Vec;
use core::ops::Range;

use super::Gadget;
use super::mul64::{Mul64, SLOTS};
use p3_binary_field::{Poly64, Poly320};

use crate::Witness;
use crate::circuit::{Builder, Circuit, Part, Port};
use crate::wiring::Link;

/// Words of an element of the challenge field.
pub const LIMBS: usize = 5;

/// An element held for links to read: a message at 0, or the claim at either end.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Hold(pub [u64; LIMBS]);

impl Gadget for Hold {
    const INPUT_WORDS: usize = LIMBS;

    type Output = ();

    fn circuit() -> Circuit {
        Builder::new(&[64 * LIMBS], &[]).finish()
    }

    fn write_input(&self, words: &mut [u64]) {
        words.copy_from_slice(&self.0);
    }

    fn decode_output(_: &[u64]) {}

    fn write_output((): &(), _: &mut [u64]) {}
}

/// The circuit of `rounds` rounds: two products a round, and an element held for each round's two messages and
/// its challenge, and for the claims at the two ends.
#[must_use]
pub fn circuit(rounds: usize) -> Circuit {
    let log = |copies: usize| copies.next_power_of_two().ilog2() as usize;
    Circuit::composite(vec![
        (Mul64::circuit(), log(2 * SLOTS * rounds)),
        (Hold::circuit(), log(3 * rounds + 2)),
    ])
}

/// The words of the rounds' free values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Words {
    /// The claim the rounds start from.
    pub start: Range<usize>,
    /// Each round's messages: at 0, then at infinity.
    pub messages: Vec<[Range<usize>; 2]>,
    /// Each round's challenge.
    pub challenges: Vec<Range<usize>>,
    /// The claim the rounds end at.
    pub end: Range<usize>,
}

/// The two parts of [`circuit`]: the products, and the elements held.
fn parts(circuit: &Circuit) -> [&Part; 2] {
    [&circuit.parts()[0], &circuit.parts()[1]]
}

/// Where the free values of `rounds` rounds are.
///
/// # Panics
///
/// The circuit is not [`circuit`]'s.
#[must_use]
pub fn words(circuit: &Circuit, rounds: usize) -> Words {
    let [_, held] = parts(circuit);
    let held = |copy: usize| held.word(copy, 0)..held.word(copy, LIMBS);
    Words {
        start: held(3 * rounds),
        messages: (0..rounds)
            .map(|round| [held(3 * round), held(3 * round + 1)])
            .collect(),
        challenges: (0..rounds).map(|round| held(3 * round + 2)).collect(),
        end: held(3 * rounds + 1),
    }
}

/// An element as links read it: the words that sum to each of its limbs.
type Element = Vec<Vec<usize>>;

/// The links of `rounds` rounds, an instance at `slot` of a block.
///
/// # Panics
///
/// The circuit is not [`circuit`]'s.
#[must_use]
pub fn links(circuit: &Circuit, slot: usize, rounds: usize) -> Vec<Link> {
    let ([products, _], free) = (parts(circuit), words(circuit, rounds));
    let word = |copy: usize, port: Port| {
        products.word(copy, products.kind().port(port).expect("a product").start)
    };
    let held = |of: &Range<usize>| -> Element { of.clone().map(|word| vec![word]).collect() };
    let sum = |terms: &[&Element]| -> Element {
        (0..LIMBS)
            .map(|limb| terms.iter().flat_map(|term| term[limb].clone()).collect())
            .collect()
    };
    let zero = |words: Vec<usize>| Link {
        words: words.into_iter().map(|word| (slot, word)).collect(),
        constant: 0,
    };
    let mut links = Vec::new();
    // Product `at` of the factors `a` and `b`: each of its thirteen has the sums of their limbs for factors.
    let mut product = |at: usize, factors: [&Element; 2]| -> Element {
        for (p, limbs) in Mul64::factors().into_iter().enumerate() {
            for (port, factor) in factors.into_iter().enumerate() {
                let of = limbs.iter().flat_map(|&limb| factor[limb].clone());
                links.push(zero(
                    of.chain([word(SLOTS * at + p, Port::Input(port))])
                        .collect(),
                ));
            }
        }
        (Mul64::sums().into_iter())
            .map(|sum| {
                sum.into_iter()
                    .map(|p| word(SLOTS * at + p, Port::Output(0)))
                    .collect()
            })
            .collect()
    };
    let mut running = held(&free.start);
    for round in 0..rounds {
        let [at_zero, at_infinity] = free.messages[round].each_ref().map(held);
        let r = held(&free.challenges[round]);
        // `r q_inf`, then `r (running + q_inf + r q_inf)`.
        let inner = product(2 * round, [&r, &at_infinity]);
        let outer = product(2 * round + 1, [&r, &sum(&[&running, &at_infinity, &inner])]);
        running = sum(&[&at_zero, &outer]);
    }
    let end = sum(&[&running, &held(&free.end)]);
    links.extend(end.into_iter().map(zero));
    links
}

/// The witness of rounds from the claim `start` with these `messages` (at 0, at infinity) and `challenges`, one
/// instance; and the claim they end at.
///
/// # Panics
///
/// The circuit is not [`circuit`]'s of as many rounds, or a challenge is missing.
#[must_use]
pub fn witness(
    circuit: &Circuit,
    start: [u64; LIMBS],
    messages: &[[[u64; LIMBS]; 2]],
    challenges: &[[u64; LIMBS]],
) -> (Witness, [u64; LIMBS]) {
    assert_eq!(messages.len(), challenges.len(), "a challenge a round");
    let [products, held] = parts(circuit);
    let element = |limbs: [u64; LIMBS]| Poly320::new(limbs.map(Poly64::new));
    let limbs = |element: Poly320| element.coefficients().map(Poly64::to_bits);
    let (mut rows, mut holds, mut running) = (Vec::new(), Vec::new(), element(start));
    for (&[at_zero, at_infinity], &r) in messages.iter().zip(challenges) {
        let inner = element(r) * element(at_infinity);
        let by = running + element(at_infinity) + inner;
        rows.extend(Mul64::instances(r, at_infinity));
        rows.extend(Mul64::instances(r, limbs(by)));
        holds.extend([at_zero, at_infinity, r].map(Hold));
        running = element(at_zero) + element(r) * by;
    }
    holds.extend([Hold(start), Hold(limbs(running))]);
    let products = Mul64::witness(products.kind(), products.log_copies(), &rows, &rows[0]);
    let held = Hold::witness(held.kind(), held.log_copies(), &holds, &holds[0]);
    (
        Witness::composite(circuit, &[products, held]),
        limbs(running),
    )
}

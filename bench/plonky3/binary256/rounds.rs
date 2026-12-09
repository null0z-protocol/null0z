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
//! Two products in `GF(2^320)` a round ([`Mul320`]); the sums are links, which cost no gates. The claim the
//! rounds start from, the messages, the challenges and the claim they end at are left free: the transcript that
//! draws the challenges and whatever gives the first claim are other parts of the check.

use alloc::vec;
use alloc::vec::Vec;
use core::ops::Range;

use super::Gadget;
use super::mul320::Mul320;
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

/// The circuit of `rounds` rounds: two products a round, and an element held for each round's message at 0 and
/// for the claims at the two ends.
#[must_use]
pub fn circuit(rounds: usize) -> Circuit {
    let log = |copies: usize| copies.next_power_of_two().ilog2() as usize;
    Circuit::composite(vec![
        (Mul320::circuit(), log(2 * rounds)),
        (Hold::circuit(), log(rounds + 2)),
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

/// The words of port `port` of copy `copy` of a part.
fn at(part: &Part, copy: usize, port: Port) -> Range<usize> {
    let port = part.kind().port(port).expect("a port of the part");
    part.word(copy, port.start)..part.word(copy, port.end)
}

/// Where the free values of `rounds` rounds are.
///
/// # Panics
///
/// The circuit is not [`circuit`]'s.
#[must_use]
pub fn words(circuit: &Circuit, rounds: usize) -> Words {
    let [products, held] = parts(circuit);
    let held = |copy: usize| at(held, copy, Port::Input(0));
    Words {
        start: held(rounds),
        messages: (0..rounds)
            .map(|round| [held(round), at(products, 2 * round, Port::Input(1))])
            .collect(),
        challenges: (0..rounds)
            .map(|round| at(products, 2 * round, Port::Input(0)))
            .collect(),
        end: held(rounds + 1),
    }
}

/// The links of `rounds` rounds, an instance at `slot` of a block.
///
/// # Panics
///
/// The circuit is not [`circuit`]'s.
#[must_use]
pub fn links(circuit: &Circuit, slot: usize, rounds: usize) -> Vec<Link> {
    let ([products, _], free) = (parts(circuit), words(circuit, rounds));
    let sum = |terms: Vec<&Range<usize>>| -> Vec<Link> {
        (0..LIMBS)
            .map(|limb| Link {
                words: terms.iter().map(|term| (slot, term.start + limb)).collect(),
                constant: 0,
            })
            .collect()
    };
    // The claim before a round is the first, or the last round's message at 0 and its second product.
    let (mut links, mut running) = (Vec::new(), vec![free.start.clone()]);
    for round in 0..rounds {
        let [first, second] = [0, 1].map(|product| 2 * round + product);
        let port = |copy: usize, port: Port| at(products, copy, port);
        let [at_zero, at_infinity] = &free.messages[round];
        // `r q_inf`, then `r (running + q_inf + r q_inf)`.
        links.extend(sum(vec![
            &free.challenges[round],
            &port(second, Port::Input(0)),
        ]));
        let (inner, by) = (port(first, Port::Output(0)), port(second, Port::Input(1)));
        links.extend(sum(running
            .iter()
            .chain([at_infinity, &inner, &by])
            .collect()));
        running = vec![at_zero.clone(), port(second, Port::Output(0))];
    }
    links.extend(sum(running.iter().chain([&free.end]).collect()));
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
    let one = |row: Mul320| -> [u64; LIMBS] {
        let made = Mul320::witness(products.kind(), 0, &[row], &row);
        Mul320::decode_output(products.kind().output_words(made.z()))
    };
    let add = |a: [u64; LIMBS], b: [u64; LIMBS]| -> [u64; LIMBS] {
        core::array::from_fn(|limb| a[limb] ^ b[limb])
    };
    let (mut rows, mut running) = (Vec::new(), start);
    for (&[at_zero, at_infinity], &r) in messages.iter().zip(challenges) {
        let first = Mul320(r, at_infinity);
        let second = Mul320(r, add(add(running, at_infinity), one(first)));
        running = add(at_zero, one(second));
        rows.extend([first, second]);
    }
    let mut holds: Vec<Hold> = messages.iter().map(|message| Hold(message[0])).collect();
    holds.extend([Hold(start), Hold(running)]);
    let products = Mul320::witness(products.kind(), products.log_copies(), &rows, &rows[0]);
    let held = Hold::witness(held.kind(), held.log_copies(), &holds, &holds[0]);
    (Witness::composite(circuit, &[products, held]), running)
}

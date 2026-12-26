//! A private contract's rule: its orders one by one, and a payment that calls one, by its links.

use alloc::vec;
use alloc::vec::Vec;

use rand::rngs::SmallRng;
use rand::{RngExt, SeedableRng};

use super::super::called::{BACK, Called, Caller, KEYED, SEALED, STATE};
use super::super::orders::{NUMBERS, ORDERS, Orders, TOGETHER};
use super::super::payment::{self, Input, Output, Payment};
use super::super::rule::{self, Call, LIST};
use super::super::shadow::NAMED;
use super::super::{blake2b, sponge};
use super::{Batch, run};
use crate::Wiring;
use crate::gadgets::blind::{self, Blind};
use crate::gadgets::{Gadget, lock};

/// What an order does, by its three bits.
const AND: u64 = 0;
const XOR: u64 = 1;
const ADD: u64 = 2;
const SUB: u64 = 3;
const UP: u64 = 4;
const DOWN: u64 = 5;
const COMPARE: u64 = 6;
const COPY: u64 = 7;

/// Number `to` becomes `thing` of numbers `a` and `b`.
fn order(thing: u64, a: u64, b: u64, to: u64) -> u64 {
    thing | a << 3 | b << 7 | to << 11
}

/// As [`order`], with the constant `own` for the second number.
fn own(thing: u64, a: u64, own: u64, to: u64) -> u64 {
    thing | a << 3 | to << 11 | 1 << 15 | own << 16
}

/// As [`order`], with the word at hand for the second number.
fn hand(thing: u64, a: u64, to: u64) -> u64 {
    thing | a << 3 | to << 11 | 1 << 16
}

/// Invariant: each order does the one thing it names, and nothing to any other number.
#[test]
fn an_order_does_what_it_names() {
    let circuit = Orders::circuit();
    let done = |of: &Orders| {
        assert_eq!(run(&circuit, of), of.done());
        of.done()
    };
    let alone = |a: u64, b: u64, order: u64, hand: u64| {
        let mut of = Orders {
            numbers: core::array::from_fn(|at| 0x1111 * at as u64),
            orders: [0; TOGETHER],
            hands: [0; TOGETHER],
        };
        (of.numbers[3], of.numbers[9]) = (a, b);
        (of.orders[5], of.hands[5]) = (order, hand);
        let after = done(&of);
        for at in (0..NUMBERS).filter(|&at| at != 14) {
            assert_eq!(after[at], of.numbers[at], "number {at}");
        }
        after[14]
    };
    let high = 1 << 63;
    for (a, b, made) in [
        (0, 0, [0, 0, 0, 0, 0, 0, 2, 0]),
        (12, 10, [8, 6, 22, 2, 12 << 10, 0, 0, 10]),
        (10, 12, [8, 6, 22, u64::MAX - 1, 10 << 12, 0, 1, 12]),
        (
            u64::MAX,
            1,
            [
                1,
                u64::MAX - 1,
                0,
                u64::MAX - 1,
                u64::MAX - 1,
                high - 1,
                0,
                1,
            ],
        ),
        (1, u64::MAX, [1, u64::MAX - 1, 0, 2, high, 0, 1, u64::MAX]),
        (high, high, [high, 0, 0, 0, high, high, 2, high]),
        (
            high,
            high - 1,
            [0, u64::MAX, u64::MAX, 1, 0, 1, 0, high - 1],
        ),
        // A shift is by the low six bits.
        (5, 66, [0, 71, 71, u64::MAX - 60, 20, 1, 1, 66]),
    ] {
        for (thing, made) in (0..8).zip(made) {
            let named = (a, b, thing);
            assert_eq!(alone(a, b, order(thing, 3, 9, 14), 77), made, "{named:?}");
            assert_eq!(
                alone(a, 77, hand(thing, 3, 14), b),
                made,
                "{named:?}, at hand"
            );
            if b < 1 << 48 {
                assert_eq!(
                    alone(a, 77, own(thing, 3, b, 14), 78),
                    made,
                    "{named:?}, its own"
                );
            }
        }
    }

    // One after another, each on what those before it left, whatever they say.
    let mut rng = SmallRng::seed_from_u64(0x0de);
    for _ in 0..64 {
        done(&Orders {
            numbers: rng.random(),
            orders: rng.random(),
            hands: rng.random(),
        });
    }
    let idle = Orders {
        numbers: rng.random(),
        orders: [0; TOGETHER],
        hands: rng.random(),
    };
    // An order of zeros is `and` of number 0 with itself.
    assert_eq!(done(&idle), idle.numbers);
}

/// A program being written: each word of the list is at hand once in [`LIST`] orders.
#[derive(Default)]
struct Program(Vec<u64>);

impl Program {
    /// `thing` of number `a` and word `word` of the list, to number `to`.
    fn read(&mut self, word: usize, thing: u64, a: u64, to: u64) -> &mut Self {
        while self.0.len() % LIST != word {
            self.0.push(0);
        }
        self.then(hand(thing, a, to))
    }

    fn then(&mut self, order: u64) -> &mut Self {
        self.0.push(order);
        self
    }

    /// Number 0 becomes whether numbers `1..=checks` are all zero, which is a yes.
    fn yes_if_zero(&mut self, checks: u64) -> Vec<u64> {
        // `x | y` is `(x ^ y) ^ (x & y)`.
        for at in 2..=checks {
            self.then(order(AND, 1, at, 15));
            self.then(order(XOR, 1, at, 1)).then(order(XOR, 1, 15, 1));
        }
        self.then(own(COMPARE, 1, 0, 0)).then(own(DOWN, 0, 1, 0));
        let mut orders = self.0.clone();
        assert!(orders.len() <= ORDERS);
        orders.resize(ORDERS, 0);
        orders
    }
}

/// Where the list has each thing, as a program's writer is told it.
const fn before(place: usize) -> usize {
    2 * STATE * place
}
const fn after(place: usize) -> usize {
    before(place) + STATE
}
/// Whether a note is taken, its value, its amount, whether one goes on, the way back's height and its person.
const fn place(place: usize) -> usize {
    4 * STATE + 13 * place
}
/// The value, the amount and `inner` of an output.
const fn made(output: usize) -> usize {
    4 * STATE + 26 + 10 * output
}
const ASSET: usize = 4 * STATE + 66;
const CALLER: usize = ASSET + 8;
const NOT_BEFORE: usize = CALLER + 8;
const TOLD: usize = NOT_BEFORE + 1;
const TOLD_HASH: usize = TOLD + STATE;

fn bytes(lanes: &[u64]) -> Vec<u8> {
    lanes.iter().flat_map(|lane| lane.to_le_bytes()).collect()
}

fn lanes(bytes: &[u8]) -> [u64; 8] {
    core::array::from_fn(|at| u64::from_le_bytes(bytes[8 * at..][..8].try_into().unwrap()))
}

fn digest(from: u8) -> [u8; 64] {
    core::array::from_fn(|at| from.wrapping_add(at as u8))
}

/// The hashes as a caller works them out, from states drawn for the test.
struct Hashes(payment::Starts);

impl Hashes {
    fn new(rng: &mut SmallRng) -> Self {
        let mut state = || -> [u64; 25] { rng.random() };
        let hashes = [(); 5].map(|()| state());
        let rule = rule::Starts {
            hashes: [(); 3].map(|()| state()),
            told: state(),
            pads: [(); 2].map(|()| state()),
            owner2: super::shadow_start(b"rule2"),
        };
        Self(payment::Starts {
            node: state(),
            leaf: state(),
            nf: state(),
            dummy: state(),
            hashes,
            sale: state(),
            moved: state(),
            shadow: super::shadow_start(b"cm2"),
            inner2: super::shadow_start(b"inner2"),
            rule,
        })
    }

    fn of(start: &[u64; 25], message: &[&[u8]]) -> [u64; 8] {
        let parts: Vec<usize> = message.iter().map(|part| part.len()).collect();
        let message: Vec<Vec<u8>> = message.iter().map(|part| part.to_vec()).collect();
        sponge::rows(&parts, &message, start).2
    }

    /// The program's hash and a state's.
    fn named(&self, program: &[u64], state: &[u64]) -> [[u64; 8]; 2] {
        let starts = &self.0.rule.hashes;
        [
            Self::of(&starts[0], &[&bytes(program)]),
            Self::of(&starts[1], &[&bytes(state)]),
        ]
    }

    /// Who a contract's note is paid to.
    fn owner(&self, call: &Call, state: &[u64]) -> [u8; 64] {
        let [program, state] = self.named(&call.program, state).map(|hash| bytes(&hash));
        let owner = Self::of(&self.0.rule.hashes[2], &[&program, &state, &call.key]);
        bytes(&owner).try_into().unwrap()
    }

    /// BLAKE2b of `message` after a name's block.
    fn second(start: &[u64; 8], message: &[u8]) -> [u64; 8] {
        let blocks = message.len().div_ceil(128);
        let mut state = *start;
        for (at, block) in message.chunks(128).enumerate() {
            let words = core::array::from_fn(|word| {
                let byte = |at: usize| block.get(8 * word + at).copied().unwrap_or(0);
                u64::from_le_bytes(core::array::from_fn(byte))
            });
            let end = (NAMED + message.len().min(128 * (at + 1))) as u64;
            state = blake2b::native(&state, &words, end, at + 1 == blocks);
        }
        state
    }

    /// `inner` and `inner2` of the note that goes on at `place`.
    fn inners(&self, call: &Call, place: usize) -> [[u8; 64]; 2] {
        let (state, r, lock) = (&call.states[1][place], &call.r[place], &call.locks[place]);
        let inner = Self::of(&self.0.hashes[2], &[&self.owner(call, state), r, lock]);
        let [program, state] = self.named(&call.program, state).map(|hash| bytes(&hash));
        let tag = Self::second(
            &self.0.rule.owner2,
            &[&program[..], &state, &call.key].concat(),
        );
        let inner2 = Self::second(&self.0.inner2, &[&bytes(&tag)[..], r, lock].concat());
        [inner, inner2].map(|inner| bytes(&inner).try_into().unwrap())
    }

    /// The seals of the note that goes on at `place`, whose commitment is `cm`.
    fn seals(&self, call: &Call, place: usize, note: &Output, cm: &[u64]) -> [u64; SEALED] {
        let (state, lock) = (&call.states[1][place], &call.locks[place]);
        let held = [bytes(&[note.value, note.amount]), note.asset.to_vec()].concat();
        let held = [&held[..], &call.r[place]].concat();
        let mut keyed = [&bytes(state)[..], &held, lock].concat();
        keyed.resize(8 * KEYED, 0);
        let mut back = [&self.owner(call, state)[..], &held, &lock[32..40]].concat();
        back.resize(8 * BACK, 0);
        let mut seals: Vec<u8> = Vec::new();
        for (from, (secret, open)) in [(&call.key[..], keyed), (&lock[..32], back)]
            .iter()
            .enumerate()
        {
            for part in open.chunks(64) {
                let index = (seals.len() as u32 / 64).to_le_bytes();
                let pad = Self::of(&self.0.rule.pads[from], &[secret, &bytes(cm), &index]);
                seals.extend(part.iter().zip(bytes(&pad)).map(|(open, pad)| open ^ pad));
            }
        }
        core::array::from_fn(|at| lanes(&seals[at / 8 * 64..][..64])[at % 8])
    }
}

/// Invariant: at a place, a note is taken as the rule says and one goes on as the caller says, or the call is refused;
/// where neither happens nothing is held to anything. The list has zeros for what is not there.
#[test]
fn a_place_is_held_to_what_is_said_of_it() {
    let mut rng = SmallRng::seed_from_u64(0x91ace);
    let circuit = Called::circuit();
    let mut lock: [u64; 14] = rng.random();
    lock[13] = 3;
    let (owner, inners) = (rng.random(), rng.random());
    let words = |rng: &mut SmallRng| -> [u64; SEALED] { core::array::from_fn(|_| rng.random()) };
    let (mut opening, pads) = (words(&mut rng), words(&mut rng));
    opening[KEYED - 14..KEYED].copy_from_slice(&lock);
    let good = Called {
        lock,
        owners: [owner; 2],
        held: [0, 9],
        state: rng.random(),
        which: 0b11,
        yes: 1,
        inners,
        worked: inners,
        opening,
        pads,
        seals: core::array::from_fn(|at| opening[at] ^ pads[at]),
        other: rng.random(),
        beside: 0,
    };
    let says = |of: &Called| {
        let (refused, list) = run(&circuit, of);
        assert_eq!(list, of.listed());
        refused == 0
    };
    assert!(says(&good));
    let both = [
        &good.state[..],
        &opening[..STATE],
        &[1, 0, 9, 1],
        &lock[4..13],
    ]
    .concat();
    assert_eq!(good.listed()[..], both);

    // What is wrong with a call that takes a note, with one that goes on, and with one that does both.
    let bit = |rng: &mut SmallRng| 1 << rng.random_range(0..64);
    let mut wrongs: Vec<(Called, [bool; 3])> = Vec::new();
    for (word, of) in (0..8).flat_map(|word| [(word, 0), (word, 1)]) {
        let [mut owners, mut inners, mut worked] = [good; 3];
        owners.owners[of][word] ^= bit(&mut rng);
        inners.inners[of][word] ^= bit(&mut rng);
        worked.worked[of][word] ^= bit(&mut rng);
        wrongs.push((owners, [true, false, true]));
        wrongs.extend([inners, worked].map(|wrong| (wrong, [false, true, true])));
    }
    for yes in [0, 2, 3, u64::MAX, 1 | 1 << 63] {
        wrongs.push((Called { yes, ..good }, [true, false, true]));
    }
    for word in 0..SEALED {
        let [mut opening, mut pads, mut seals] = [good; 3];
        opening.opening[word] ^= bit(&mut rng);
        pads.pads[word] ^= bit(&mut rng);
        seals.seals[word] ^= bit(&mut rng);
        wrongs.extend([opening, pads, seals].map(|wrong| (wrong, [false, true, true])));
    }
    // Another way back in the note taken is that note's own; one that goes on after it has the same.
    for word in 0..13 {
        let mut wrong = good;
        wrong.lock[word] ^= bit(&mut rng);
        wrongs.push((wrong, [false, false, true]));
    }
    for kind in [0, 1, 2, 7, 11, 0x83, 0x103, 3 | 1 << 63] {
        let mut wrong = good;
        wrong.lock[13] = kind;
        (wrong.opening[KEYED - 1], wrong.seals[KEYED - 1]) = (kind, kind ^ pads[KEYED - 1]);
        wrongs.push((wrong, [true; 3]));
    }
    for (wrong, refused) in wrongs {
        for (which, refused) in [1, 2, 3].into_iter().zip(refused) {
            assert_eq!(
                says(&Called { which, ..wrong }),
                !refused,
                "{which}: {wrong:?}"
            );
        }
        // The rest of the caller's word says nothing.
        assert!(says(&Called { which: 0, ..wrong }) && says(&Called { which: 4, ..wrong }));
    }

    // Where none is taken here, one that goes on has the way back of the one taken at the other place, if one is.
    let follows = Called {
        which: 2,
        beside: 1,
        other: lock,
        lock: rng.random(),
        ..good
    };
    assert!(
        says(&follows)
            && says(&Called {
                beside: 3,
                ..follows
            })
    );
    for word in 0..14 {
        let mut wrong = follows;
        wrong.other[word] ^= bit(&mut rng);
        assert!(!says(&wrong), "word {word} of the other's lock");
        for beside in [0, 2] {
            assert!(says(&Called { beside, ..wrong }), "none is taken there");
        }
        assert!(
            says(&Called { which: 0, ..wrong })
                && says(&Called {
                    which: 3,
                    lock,
                    ..wrong
                })
        );
    }
}

/// Invariant: a caller is the spender's own note's owner, and nobody where that note is another's, empty or locked.
#[test]
fn a_caller_is_whose_open_note_is_spent() {
    let mut rng = SmallRng::seed_from_u64(0xca);
    let (circuit, tag) = (Caller::circuit(), rng.random());
    let good = Caller {
        spender: tag,
        owner: tag,
        held: [0, 1 << 63],
        lock: [0; 14],
    };
    let says = |of: &Caller| {
        assert_eq!(run(&circuit, of), of.tag());
        of.tag()
    };
    assert_eq!(says(&good), tag);
    assert_eq!(
        says(&Caller {
            held: [1, 0],
            ..good
        }),
        tag
    );
    assert_eq!(
        says(&Caller {
            held: [0; 2],
            ..good
        }),
        [0; 8]
    );
    for word in 0..14 {
        let (mut locked, mut other) = (good, good);
        locked.lock[word] = 1 << rng.random_range(0..64);
        other.owner[word % 8] ^= 1 << rng.random_range(0..64);
        assert_eq!([says(&locked), says(&other)], [[0; 8]; 2]);
    }
}

/// A lock of a rule's kind.
fn way_back(secret: u8, height: u64, person: &[u8; 64]) -> [u8; lock::BYTES] {
    let secret: [u8; 32] = core::array::from_fn(|at| secret.wrapping_add(at as u8));
    let lock = [&secret[..], &height.to_le_bytes(), person, &[3]].concat();
    lock.try_into().unwrap()
}

/// A payment of four notes that calls a contract, by its links: a jar that anybody adds to, whose state counts how
/// often and names the last who did.
#[test]
fn a_payment_calls_a_contract_as_its_rule_says() {
    let mut rng = SmallRng::seed_from_u64(0xca11);
    let hashes = Hashes::new(&mut rng);
    let circuit = payment::circuit::<4>();
    let (batch, at) = (
        Batch::new(&circuit, 0).unwrap(),
        payment::statement::<4>(&circuit),
    );
    let blinds: Vec<Blind> = (0..1 << blind::LOG_COPIES)
        .map(|_| Blind {
            left: rng.random(),
            right: rng.random(),
            pad: rng.random(),
        })
        .collect();
    let made_of =
        |of: &Payment<4>| payment::witness(&circuit, core::slice::from_ref(of), &blinds, &hashes.0);
    let words = |of: &Payment<4>, at: core::ops::Range<usize>| -> [u64; 8] {
        made_of(of).z()[at].try_into().unwrap()
    };

    // The jar's program: the count goes up by one; the value by what the caller says, which is not nothing; the
    // state keeps the caller's tag; nothing is taken or left at the second place; the payment waits for block 30.
    let mut program = Program::default();
    program
        .read(before(0), COPY, 0, 1)
        .then(own(ADD, 1, 1, 1))
        .read(after(0), XOR, 1, 1)
        .read(place(0), COPY, 0, 2)
        .then(own(XOR, 2, 1, 2))
        .read(place(0) + 1, COPY, 0, 3)
        .read(place(0) + 3, COPY, 0, 4)
        .then(own(XOR, 4, 1, 4))
        .read(place(1), COPY, 0, 5)
        .read(place(1) + 3, COPY, 0, 6)
        .read(made(0), SUB, 3, 3)
        .read(NOT_BEFORE, COPY, 0, 7)
        .then(own(XOR, 7, 30, 7))
        .read(TOLD, ADD, 3, 3)
        .read(TOLD, COPY, 0, 8)
        .then(own(COMPARE, 8, 0, 8))
        .read(after(0) + 8, COPY, 0, 9)
        .read(CALLER, XOR, 9, 9)
        .read(CALLER, COPY, 0, 10)
        .then(own(COMPARE, 10, 0, 10));
    let program = program.yes_if_zero(10);

    let (person, count) = (digest(70), |from: u8, len: usize| -> Vec<u8> {
        (0..len).map(|at| from.wrapping_add(at as u8)).collect()
    });
    let mut call = Call {
        program,
        key: core::array::from_fn(|at| 200 - at as u8),
        which: [0b11, 0],
        ..Call::default()
    };
    call.states[0][0][0] = 6;
    call.states[1][0][0] = 7;
    call.told[0] = 250;
    call.r[0] = digest(33);
    call.locks[0] = way_back(90, 1_000, &person);
    let empty = |of: usize| Input {
        ml_dsa: count(3, 2592),
        slh_dsa: count(5, 64),
        enroll_cm: digest(17),
        move_cm: digest(18),
        index: 9,
        nk: digest(7),
        r: digest(11 + of as u8),
        value: 0,
        amount: 0,
        asset: [0; 64],
        rho: digest(23 + of as u8),
        owner: None,
        lock: [0; lock::BYTES],
        cm2: lanes(&digest(50 + of as u8)),
        owner2: digest(60),
        position: of as u64,
        siblings: (0..payment::DEPTH)
            .map(|level| lanes(&digest(100 + level as u8)))
            .collect(),
    };
    let mut inputs: [Input; 4] = core::array::from_fn(empty);
    (inputs[0].value, inputs[2].value) = (1_000, 300);
    (inputs[2].amount, inputs[2].asset) = (8, digest(80));
    inputs[0].lock = call.locks[0];
    let output = |value: u64, amount: u64| Output {
        inner: digest(40 + value as u8),
        inner2: digest(41 + value as u8),
        value,
        amount,
        asset: if amount == 0 { [0; 64] } else { digest(80) },
    };
    let calling = Payment::<4> {
        inputs,
        anchor: [0; 8],
        outputs: [output(1_250, 0), output(0, 0), output(5, 3), output(35, 5)],
        t_in: 0,
        t_out: 0,
        fee: 10,
        crosses: [0; 2],
        crossing: [0; 64],
        reveal: [[0; 4]; 2],
        not_before: 30,
        call: Some(call),
        seals: core::array::from_fn(|_| core::array::from_fn(|_| rng.random())),
    };
    // The caller's tag is one of the payment's own words, so it is read off it.
    let spender = words(&calling, payment::spender::<4>(&circuit, 2));
    // The two notes that hold something side by side in the tree, and what the contract goes on in as it is to be.
    let seated = |mut of: Payment<4>| {
        let call = of.call.clone().unwrap();
        for (place, input) in of.inputs.iter_mut().enumerate().take(rule::PLACES) {
            if call.which[place] & 1 == 1 && input.owner.is_none() {
                input.owner = Some(hashes.owner(&call, &call.states[0][place]));
            }
        }
        for (place, output) in of.outputs.iter_mut().enumerate().take(rule::PLACES) {
            if call.which[place] >> 1 == 1 {
                [output.inner, output.inner2] = hashes.inners(&call, place);
            }
        }
        // The first note and the caller's, or the contract's two.
        let second = if call.which[1] & 1 == 1 { 1 } else { 2 };
        (of.inputs[0].position, of.inputs[second].position) = (6, 7);
        let leaves = [0, second].map(|note| words(&of, payment::leaf::<4>(&circuit, note)));
        (of.inputs[0].siblings[0], of.inputs[second].siblings[0]) = (leaves[1], leaves[0]);
        of.anchor = words(&of, payment::root::<4>(&circuit, second));
        let z = made_of(&of);
        for place in (0..rule::PLACES).filter(|&place| call.which[place] >> 1 == 1) {
            let cm = &z.z()[at.commitments[place].clone()];
            of.seals[place] = hashes.seals(&call, place, &of.outputs[place], cm);
        }
        of
    };
    let holds = |of: &Payment<4>| {
        let witness = made_of(of);
        let stated: Vec<u64> = at.words().map(|word| witness.z()[word]).collect();
        let mut links = payment::links::<4>(&circuit, 0, &hashes.0);
        links.extend(at.public(0, &stated));
        Wiring::new(0, links).broken(&batch, witness.z()).is_none()
    };
    let mut calling = calling;
    calling.call.as_mut().unwrap().states[1][0][8] = spender[0];
    let good = seated(calling.clone());
    assert!(holds(&good));

    // Invariant: a payment that calls nothing says nothing: its seals are any words.
    let mut plain = calling.clone();
    plain.call = None;
    (plain.inputs[0].lock, plain.outputs[2].value) = ([0; lock::BYTES], 5);
    plain.inputs[0].position = 6;
    plain.inputs[2].position = 7;
    let leaves = [0, 2].map(|note| words(&plain, payment::leaf::<4>(&circuit, note)));
    (plain.inputs[0].siblings[0], plain.inputs[2].siblings[0]) = (leaves[1], leaves[0]);
    plain.anchor = words(&plain, payment::root::<4>(&circuit, 2));
    assert!(holds(&plain));

    // Invariant: the program decides. Each change alone is one it refuses, though the rest is made to fit it.
    let changed = |change: &dyn Fn(&mut Payment<4>, &mut Call)| {
        let mut of = calling.clone();
        let mut call = of.call.take().unwrap();
        change(&mut of, &mut call);
        of.call = Some(call);
        holds(&seated(of))
    };
    assert!(changed(&|_, _| ()));
    assert!(!changed(&|_, call| call.states[1][0][0] = 8), "the count");
    assert!(
        !changed(&|_, call| call.told[0] = 251),
        "another sum than it says"
    );
    assert!(!changed(&|of, _| of.not_before = 31), "another height");
    assert!(
        !changed(&|_, call| call.states[1][0][8] ^= 1),
        "another's name"
    );
    assert!(!changed(&|_, call| {
        (call.which[1], call.locks[1]) = (0b10, way_back(91, 1_000, &person));
    }));
    assert!(
        changed(&|_, call| call.states[1][0][9] = 5),
        "what it does not look at"
    );

    // Invariant: the note taken is of the program, the key and the state the caller names, and no other.
    let owned = |of: &mut Payment<4>| {
        let call = calling.call.as_ref().unwrap();
        of.inputs[0].owner = Some(hashes.owner(call, &call.states[0][0]));
    };
    assert!(changed(&|of, _| owned(of)));
    assert!(!changed(&|of, call| {
        owned(of);
        call.program[ORDERS - 1] = own(COPY, 0, 1, 0);
    }));
    assert!(!changed(&|of, call| {
        owned(of);
        call.key[31] ^= 1;
    }));
    assert!(!changed(&|of, call| {
        owned(of);
        call.states[0][0][15] ^= 1;
    }));
    // Nor is it one of the caller's word alone: a note under no lock, or a swap's, is not a contract's.
    assert!(!changed(&|of, _| of.inputs[0].lock = [0; lock::BYTES]));
    assert!(!changed(&|of, _| of.inputs[0].lock[104] = 1));
    // And one that a rule takes is in the tree though it holds nothing.
    let mut bare = calling.clone();
    (bare.inputs[0].value, bare.inputs[2].value) = (0, 1_300);
    (bare.outputs[0].value, bare.outputs[3].value) = (250, 1_035);
    let bare = seated(bare);
    assert!(holds(&bare));
    let mut nowhere = bare.clone();
    nowhere.inputs[0].siblings[9][0] ^= 1;
    assert!(!holds(&nowhere));

    // Invariant: what goes on is as the caller's words make it, its way back is the one it had, and its seals open.
    for wrong in [
        &(|of: &mut Payment<4>| of.outputs[0].inner[5] ^= 1) as &dyn Fn(&mut Payment<4>),
        &|of| of.outputs[0].inner2[60] ^= 1,
        &|of| of.call.as_mut().unwrap().r[0][3] ^= 1,
    ] {
        let mut of = good.clone();
        wrong(&mut of);
        assert!(!holds(&of));
    }
    for change in [0, 35, 60, 104] {
        assert!(
            !changed(&|_, call| call.locks[0][change] ^= 1),
            "byte {change} of the lock"
        );
    }
    for word in [0, KEYED - 1, KEYED, SEALED - 1] {
        let mut of = good.clone();
        of.seals[0][word] ^= 1;
        assert!(!holds(&of), "word {word} of the seals");
        of.seals[0][word] = good.seals[0][word];
        of.seals[1][word] ^= 1;
        assert!(holds(&of), "nothing goes on at the second place");
    }

    // The way back: whom the lock names spends the note once its height is reached, whatever the rule says. The
    // nullifier is the one the rule's own spend has, so that one of the two can happen.
    let nullifier = |of: &Payment<4>| words(of, at.nullifiers[0].clone());
    let back = |height: u64, person: [u8; 64]| {
        let (mut of, call) = (calling.clone(), calling.call.as_ref().unwrap());
        of.inputs[0].owner = Some(hashes.owner(call, &call.states[0][0]));
        of.inputs[0].lock = way_back(90, 1_000, &person);
        (of.call, of.not_before) = (Some(Call::default()), height);
        seated(of)
    };
    let mine: [u8; 64] = bytes(&spender).try_into().unwrap();
    assert!(holds(&back(1_000, mine)));
    assert!(!holds(&back(999, mine)));
    assert!(!holds(&back(1_000, person)));
    let mut taken = calling.clone();
    taken.inputs[0].lock = way_back(90, 1_000, &mine);
    taken.call.as_mut().unwrap().locks[0] = taken.inputs[0].lock;
    let taken = seated(taken);
    assert!(holds(&taken));
    assert_eq!(nullifier(&taken), nullifier(&back(1_000, mine)));

    // Invariant: the list has each thing at its place. A program that says yes to these very words and no others.
    let mut full = calling.clone();
    let told = {
        let call = full.call.as_mut().unwrap();
        call.which = [0b11, 0b10];
        call.states = core::array::from_fn(|when| {
            [0, 1].map(|place| core::array::from_fn(|at| 1 + (when * 100 + place * 50 + at) as u64))
        });
        call.told = core::array::from_fn(|at| 900 + at as u64);
        call.r[1] = digest(34);
        call.locks[1] = call.locks[0];
        bytes(&call.told)
    };
    (full.outputs[1].value, full.outputs[3].value) = (20, 15);
    (full.outputs[1].amount, full.outputs[1].asset) = (1, digest(80));
    full.outputs[3].amount = 4;
    let list = {
        let call = full.call.as_ref().unwrap();
        let mut list = vec![0; LIST];
        let mut put = |at: usize, words: &[u64]| list[at..at + words.len()].copy_from_slice(words);
        put(before(0), &call.states[0][0]);
        for at in 0..rule::PLACES {
            put(after(at), &call.states[1][at]);
        }
        put(place(0), &[1, 1_000, 0, 1, 1_000]);
        put(place(0) + 5, &lanes(&person));
        put(place(1), &[0, 0, 0, 1, 1_000]);
        put(place(1) + 5, &lanes(&person));
        for (output, paid) in [[1_250, 0], [20, 1], [5, 3], [15, 4]].iter().enumerate() {
            put(made(output), paid);
        }
        for output in 2..rule::SEEN {
            put(made(output) + 2, &lanes(&full.outputs[output].inner));
        }
        put(ASSET, &lanes(&digest(80)));
        put(CALLER, &spender);
        put(NOT_BEFORE, &[30]);
        put(TOLD, &call.told);
        put(TOLD_HASH, &Hashes::of(&hashes.0.rule.told, &[&told]));
        list
    };
    // The notes that go on have an `inner` that is of the program, so a program cannot name it.
    let own_inner = |word: usize| (0..2).any(|at| (made(at) + 2..made(at) + 10).contains(&word));
    // Each word less what it should be, all their differences together in number 1; a sixteenth of the list at a time.
    let looks = |list: &[u64], words: &[usize]| {
        let mut program = Program::default();
        for &word in words {
            // The word less its low and its high half, which are the program's own.
            program.read(word, COPY, 0, 2);
            program
                .then(own(COPY, 0, list[word] >> 32, 3))
                .then(own(UP, 3, 32, 3));
            program.then(own(ADD, 3, list[word] & 0xffff_ffff, 3));
            program.then(order(XOR, 2, 3, 2)).then(order(AND, 1, 2, 15));
            program.then(order(XOR, 1, 2, 1)).then(order(XOR, 1, 15, 1));
        }
        program.yes_if_zero(1)
    };
    let says = |list: &[u64], words: &[usize]| {
        let mut of = full.clone();
        of.call.as_mut().unwrap().program = looks(list, words);
        holds(&seated(of))
    };
    let all: Vec<usize> = (0..LIST).filter(|&word| !own_inner(word)).collect();
    for first in 0..16 {
        let words: Vec<usize> = all
            .iter()
            .copied()
            .filter(|word| word % 16 == first)
            .collect();
        assert!(says(&list, &words), "words {first} of each sixteen");
        let mut other = list.clone();
        other[words[first % words.len()]] ^= 1 << (4 * first);
        assert!(!says(&other, &words));
    }

    // Both places' notes taken, each with a way back of its own, and coins alone moved: the thing the prover names
    // beside them is nothing to the program.
    let mut two = full.clone();
    {
        let call = two.call.as_mut().unwrap();
        call.which = [0b11; 2];
        call.locks[1] = way_back(91, 2_000, &digest(71));
        two.inputs[1].lock = call.locks[1];
    }
    (two.inputs[1].value, two.inputs[2].value) = (300, 0);
    for note in &mut two.inputs {
        (note.amount, note.asset) = (0, [0; 64]);
    }
    for note in &mut two.outputs {
        (note.amount, note.asset) = (0, [0; 64]);
    }
    let mut list = list;
    list[before(1)..][..STATE].copy_from_slice(&two.call.as_ref().unwrap().states[0][1]);
    list[place(1)..][..5].copy_from_slice(&[1, 300, 0, 1, 2_000]);
    list[place(1) + 5..][..8].copy_from_slice(&lanes(&digest(71)));
    list[ASSET..CALLER].fill(0);
    let says = |of: &Payment<4>, list: &[u64], words: &[usize]| {
        let mut of = of.clone();
        of.call.as_mut().unwrap().program = looks(list, words);
        holds(&seated(of))
    };
    for words in [
        before(1)..before(1) + STATE,
        place(0)..place(1),
        place(1)..made(0),
        ASSET..CALLER,
    ] {
        assert!(says(&two, &list, &words.collect::<Vec<_>>()));
    }
    let mut named = two.clone();
    named.crossing = digest(80);
    let asset: Vec<usize> = (ASSET..CALLER).collect();
    assert!(says(&named, &list, &asset), "still nothing");
    list[ASSET..CALLER].copy_from_slice(&lanes(&digest(80)));
    assert!(
        !says(&named, &list, &asset),
        "no asset is told where none moves"
    );

    // A note taken at one place that goes on at the other keeps its way back, and with none taken the payer says it.
    let across = |from: usize, change: &dyn Fn(&mut Call)| {
        let mut of = two.clone();
        let call = of.call.as_mut().unwrap();
        (call.which[from], call.which[1 - from]) = (0b01, 0b10);
        call.locks[1 - from] = call.locks[from];
        call.program = Program::default().yes_if_zero(1);
        change(call);
        if from == 1 {
            // The first is then a note of the payer's that holds nothing, and the coins are the second's.
            (of.inputs[0].value, of.inputs[1].value) = (0, 1_300);
            of.inputs[0].lock = [0; lock::BYTES];
        } else {
            (of.inputs[0].value, of.inputs[1].value) = (1_300, 0);
            of.inputs[1].lock = [0; lock::BYTES];
        }
        holds(&seated(of))
    };
    for from in 0..2 {
        assert!(across(from, &|_| ()), "from {from}");
        for byte in [0, 35, 60] {
            assert!(
                !across(from, &|call| call.locks[1 - from][byte] ^= 1),
                "byte {byte} from {from}"
            );
        }
    }

    // Invariant: what a program is told is so. Its orders have the list over and over: each word of it, changed where
    // they read it, leaves a link broken.
    let mut plain = two.clone();
    plain.call.as_mut().unwrap().program = Program::default().yes_if_zero(1);
    let plain = seated(plain);
    let (yes, hands) = payment::told::<4>(&circuit);
    let linked = |of: &Payment<4>| {
        let witness = made_of(of);
        let stated: Vec<u64> = at.words().map(|word| witness.z()[word]).collect();
        let mut links = payment::links::<4>(&circuit, 0, &hashes.0);
        links.extend(at.public(0, &stated));
        (Wiring::new(0, links), witness.z().to_vec())
    };
    let (wiring, mut z) = linked(&plain);
    assert!(wiring.broken(&batch, &z).is_none());
    assert_eq!(hands.len(), ORDERS);
    for word in 0..LIST {
        let read = hands[word + LIST * rng.random_range(0..ORDERS / LIST)];
        let bit = 1 << rng.random_range(0..64);
        z[read] ^= bit;
        assert!(wiring.broken(&batch, &z).is_some(), "word {word}");
        z[read] ^= bit;
    }
    // The thing moved is the one word of the list that no note and nothing in the open holds where no amount is: the
    // prover names one beside its coins, and tells the program that one.
    let mut named = plain.clone();
    named.crossing = digest(80);
    let (wiring, mut z) = linked(&named);
    assert!(wiring.broken(&batch, &z).is_none());
    for (at, &read) in hands.iter().enumerate() {
        if (ASSET..CALLER).contains(&(at % LIST)) {
            z[read] = lanes(&digest(80))[at % LIST - ASSET];
        }
    }
    assert!(
        wiring.broken(&batch, &z).is_some(),
        "a thing told where none moves"
    );

    // Invariant: nor does a prover that makes the rest of the proof fit what it tells get by. Each lies about one
    // word of a payment that holds, under that payment's own statement, to a program that says yes to anything.
    let lies = |honest: &Payment<4>, word: usize, change: &dyn Fn(&mut Payment<4>, &mut Call)| {
        let (wiring, z) = linked(honest);
        assert!(
            wiring.broken(&batch, &z).is_none(),
            "word {word}: the payment itself"
        );
        let mut of = honest.clone();
        let mut call = of.call.take().unwrap();
        change(&mut of, &mut call);
        of.call = Some(call);
        let lie = made_of(&of);
        assert_ne!(
            lie.z()[hands[word]],
            z[hands[word]],
            "word {word}: not told"
        );
        assert_eq!(lie.z()[yes] & 1, 1, "word {word}: the program says yes");
        assert!(
            wiring.broken(&batch, lie.z()).is_some(),
            "word {word}: taken for the truth"
        );
    };
    for at in 0..rule::PLACES {
        lies(&plain, before(at) + 3, &|_, call| {
            call.states[0][at][3] ^= 1
        });
        lies(&plain, after(at) + 3, &|_, call| call.states[1][at][3] ^= 1);
        lies(&plain, place(at), &|_, call| call.which[at] = 0b10);
        lies(&plain, place(at) + 1, &|of, _| of.inputs[at].value += 1);
        lies(&plain, place(at) + 2, &|of, _| of.inputs[at].amount = 1);
        lies(&plain, place(at) + 4, &|_, call| call.locks[at][32] ^= 1);
        lies(&plain, place(at) + 5, &|_, call| call.locks[at][40] ^= 1);
        // Its way back changed in the note taken as well.
        lies(&plain, place(at) + 4, &|of, call| {
            call.locks[at][32] ^= 1;
            of.inputs[at].lock = call.locks[at];
        });
    }
    for output in 0..rule::SEEN {
        lies(&plain, made(output), &|of, _| of.outputs[output].value += 1);
        lies(&plain, made(output) + 1, &|of, _| {
            of.outputs[output].amount = 1
        });
        lies(&plain, made(output) + 2, &|of, _| {
            of.outputs[output].inner[0] ^= 1
        });
    }
    lies(&plain, NOT_BEFORE, &|of, _| of.not_before = 31);
    // That a contract's note goes on, of one that is not the contract's.
    let mut leaves = two.clone();
    let call = leaves.call.as_mut().unwrap();
    (call.which[1], call.program) = (0b01, Program::default().yes_if_zero(1));
    lies(&seated(leaves), place(1) + 3, &|_, call| {
        call.which[1] = 0b11
    });
    // A thing moved that is another, and a caller that is somebody else, nobody, or somebody where there is none.
    let mut calls = calling.clone();
    calls.call.as_mut().unwrap().program = Program::default().yes_if_zero(1);
    let calls = seated(calls);
    lies(&calls, ASSET, &|of, _| {
        of.inputs.iter_mut().for_each(|note| note.asset[0] ^= 1);
        of.outputs.iter_mut().for_each(|note| note.asset[0] ^= 1);
    });
    lies(&calls, CALLER, &|of, _| of.inputs[2].index += 1);
    lies(&calls, CALLER, &|of, _| {
        of.inputs[2].owner = Some(digest(60))
    });
    lies(&calls, CALLER, &|of, _| {
        of.inputs[2].lock = way_back(1, 0, &mine)
    });
    lies(&plain, CALLER, &|of, _| of.inputs[2].value = 1);
}

/// An order done over every number and every kind is the order done at the places it names.
#[test]
fn an_order_done_at_every_place_is_the_one_it_names() {
    let mut rng = SmallRng::seed_from_u64(0x0DE);
    for _ in 0..4096 {
        // Small numbers too, or no two would ever be equal.
        let few = rng.random_range(0..64);
        let numbers: [u64; NUMBERS] = core::array::from_fn(|_| rng.random::<u64>() >> few);
        let (order, hand): (u64, u64) = (rng.random(), rng.random());
        let at = |from: u32| (order >> from & 15) as usize;
        let a = numbers[at(3)];
        let b = match order >> 15 & 3 {
            0 => numbers[at(7)],
            2 => hand,
            _ => order >> 16,
        };
        let mut plain = numbers;
        plain[at(11)] = match order & 7 {
            0 => a & b,
            1 => a ^ b,
            2 => a.wrapping_add(b),
            3 => a.wrapping_sub(b),
            4 => a << (b % 64),
            5 => a >> (b % 64),
            6 => u64::from(a < b) | u64::from(a == b) << 1,
            _ => b,
        };
        // The rest change nothing: number 0 and itself, into number 0.
        let mut of = Orders {
            numbers,
            orders: [self::order(AND, 0, 0, 0); TOGETHER],
            hands: [hand; TOGETHER],
        };
        of.orders[0] = order;
        assert_eq!(of.done(), plain, "{order:x}");
    }
}

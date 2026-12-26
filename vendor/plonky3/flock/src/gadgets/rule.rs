//! A private contract's rule in a payment: the coin's spec, "Private contracts". A payment of four notes or of
//! sixteen has these parts whether it calls a contract or not, so that nothing says which does.
//!
//! ```text
//!     owner  = hash(rule, hash(program, orders), hash(state, state), key)
//!     owner2 = BLAKE2b-512(the name's block, the two hashes, key)
//!     seal   = what opens the note that goes on ^ hash(seal, key, cm, i), 64 bytes for each i
//! ```
//!
//! The first two notes in are the contract's to take, the first two out the ones it goes on in, each with its state
//! ([`Called`]). The third in is the caller's. The orders ([`Orders`]) are run over a list of [`LIST`] words, of
//! which order `i` has word `i % LIST` at hand.

use alloc::vec;
use alloc::vec::Vec;

use super::Gadget;
use super::blake2b::{compress, native};
use super::called::{Called, Caller, KEYED, LISTED, SEALED, STATE};
use super::keccak_rounds::{KeccakRounds, ROUNDS};
use super::lock;
use super::merkle::DIGEST;
use super::orders::{NUMBERS, ORDERS, Orders, TOGETHER};
use super::payment::placed;
use super::shadow::{Inner, NAMED};
use super::sponge::{self, Place};
use crate::Witness;
use crate::circuit::{Builder, Circuit, Part, Port, Word};
use crate::wiring::Link;
use zeroize::Zeroize;

/// The places of a contract's notes, in and out.
pub const PLACES: usize = 2;

/// The outputs a program can ask about.
pub const SEEN: usize = 4;

/// Words of the list a program reads.
pub const LIST: usize = 256;

/// Bytes of a contract's key.
pub const KEY: usize = 32;

/// The word of a lock its height is.
const HEIGHT: usize = 4;

/// Instances of [`KeccakRounds`] in one permutation.
const PIECES: usize = 24 / ROUNDS;

/// Copies of [`Orders`].
const PARTS: usize = ORDERS / TOGETHER;

/// The parts of each hash, in bytes: the program, a state (and the caller's words), an owner, `inner`, a pad. A
/// pad is of the contract's key, or of the way back's secret.
const HASHES: [&[usize]; 5] = [
    &[8 * ORDERS],
    &[8 * STATE],
    &[64, 64, KEY],
    &[64, 64, lock::BYTES],
    &[KEY, 64, 4],
];

/// Words of one pad.
const PAD: usize = DIGEST;

/// The hashes of each kind: the states and the owners before and after, the caller's words after the states.
const COUNTS: [usize; 5] = [1, 2 * PLACES + 1, 2 * PLACES, PLACES, PLACES * SEALED / PAD];

/// The states the hashes start from, beside the payment's own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Starts {
    /// Of the program, a state, an owner.
    pub hashes: [[u64; 25]; 3],
    /// Of the caller's words.
    pub told: [u64; 25],
    /// Of a pad under the contract's key, and of one under the way back's secret.
    pub pads: [[u64; 25]; 2],
    /// Of an owner under the second hash.
    pub owner2: [u64; DIGEST],
}

/// What a caller gives: zeros in a payment that calls nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Call {
    /// The program's orders.
    pub program: Vec<u64>,
    /// The contract's key.
    pub key: [u8; KEY],
    /// The states of the notes taken, and of those that go on.
    pub states: [[[u64; STATE]; PLACES]; 2],
    /// At each place, whether the note that comes in is taken by the rule (bit 0) and whether one goes on (bit 1).
    pub which: [u64; PLACES],
    /// The randomness of the notes that go on.
    pub r: [[u8; 64]; PLACES],
    /// Their locks.
    pub locks: [[u8; lock::BYTES]; PLACES],
    /// The words the caller gives the program.
    pub told: [u64; STATE],
}

impl Default for Call {
    fn default() -> Self {
        Self {
            program: vec![0; ORDERS],
            key: [0; KEY],
            states: [[[0; STATE]; PLACES]; 2],
            which: [0; PLACES],
            r: [[0; 64]; PLACES],
            locks: [[0; lock::BYTES]; PLACES],
            told: [0; STATE],
        }
    }
}

/// An owner under the second hash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Owner2 {
    /// The state after the name's block.
    pub start: [u64; DIGEST],
    /// The program's hash and the state's.
    pub hashes: [[u64; DIGEST]; 2],
    /// The contract's key.
    pub key: [u64; KEY / 8],
}

impl Owner2 {
    /// Bytes hashed after the name.
    const BYTES: usize = 128 + KEY;
}

impl Gadget for Owner2 {
    /// The start, the two hashes, the key.
    const INPUT_WORDS: usize = 3 * DIGEST + KEY / 8;

    /// The owner, as lanes.
    type Output = [u64; DIGEST];

    fn circuit() -> Circuit {
        let mut c = Builder::new(&[512, 1024, 8 * KEY], &[512]);
        let first = Word::split_u64(c.input(1));
        let mut last = Word::split_u64(c.input(2));
        last.resize(16, c.literal(0, 64));
        let start = Word::split_u64(c.input(0));
        let half = compress(&mut c, &start, &first, NAMED as u64 + 128, false);
        let end = (NAMED + Self::BYTES) as u64;
        let out = compress(&mut c, &half, &last, end, true);
        for (lane, word) in out.iter().enumerate() {
            for (bit, &wire) in word.iter().enumerate() {
                c.output(0, 64 * lane + bit, wire);
            }
        }
        c.finish()
    }

    fn write_input(&self, words: &mut [u64]) {
        let all = self.start.iter().chain(self.hashes.as_flattened());
        let all = all.chain(&self.key);
        words
            .iter_mut()
            .zip(all)
            .for_each(|(word, &value)| *word = value);
    }

    fn decode_output(words: &[u64]) -> Self::Output {
        core::array::from_fn(|at| words[at])
    }

    fn write_output(output: &Self::Output, words: &mut [u64]) {
        words[..DIGEST].copy_from_slice(output);
    }
}

/// The words of the payment that the rule's parts are tied to.
pub(super) struct Beside {
    /// Of the contract's places: the note's lock, its owner, its value and its amount.
    pub taken: [(usize, usize, [usize; 2]); PLACES],
    /// Of the caller's note: the spender's tag, the note's, its value and its amount, its lock.
    pub caller: (usize, usize, [usize; 2], usize),
    /// Of the outputs a program can ask about: the value, the amount, `inner`.
    pub made: [(usize, usize, usize); SEEN],
    /// Of the outputs that may go on: `cm`, `inner2`, and the thing it holds.
    pub on: [[usize; 3]; PLACES],
    /// The thing the payment moves, zeros where no amount is.
    pub asset: usize,
    /// The height the transaction waits for.
    pub not_before: usize,
}

/// The values of a payment that [`Rule::rows`] needs.
pub(super) struct Given {
    /// Of the contract's places: the note's lock, its owner, its value and its amount.
    pub taken: [([u8; lock::BYTES], [u64; DIGEST], [u64; 2]); PLACES],
    /// Of the caller's note, as [`Caller`] has it.
    pub caller: Caller,
    /// Of the outputs a program can ask about: the value and the amount, then `inner`.
    pub made: [([u64; 2], [u64; DIGEST]); SEEN],
    /// Of the outputs that may go on: `cm`, `inner2`, and the thing it holds.
    pub on: [[[u64; DIGEST]; 3]; PLACES],
    /// The thing the payment moves, zeros if none.
    pub asset: [u64; DIGEST],
    /// The height the transaction waits for.
    pub not_before: u64,
}

/// The rule's parts in a payment.
pub(super) struct Rule<'a> {
    /// In the order of [`kinds`].
    parts: Vec<&'a Part>,
    /// The kinds of [`KeccakRounds`].
    bins: usize,
    /// Each hash's kind of pieces and its first permutation there, the hashes in order of their kinds.
    items: Vec<(usize, usize)>,
}

/// Where a kind stands among [`Rule::parts`] after the pieces' kinds and [`Orders`].
const PACKS: usize = 1;
const CALLED: usize = PACKS + HASHES.len();
const CALLER: usize = CALLED + 1;
const OWNER2: usize = CALLER + 1;
const INNER2: usize = OWNER2 + 1;

/// The permutations of each hash.
fn sizes() -> Vec<usize> {
    let kinds = HASHES.iter().zip(COUNTS);
    kinds
        .flat_map(|(parts, count)| vec![sponge::blocks(parts); count])
        .collect()
}

/// The kinds, each with its copies as a power of two.
pub(super) fn kinds() -> Vec<(Circuit, usize)> {
    let log = |copies: usize| copies.next_power_of_two().ilog2() as usize;
    let bins = placed(&sizes()).0;
    let mut kinds: Vec<_> = (bins.into_iter())
        .map(|bin| (KeccakRounds::circuit(), log(PIECES * bin)))
        .collect();
    kinds.push((Orders::circuit(), log(PARTS)));
    kinds.extend(
        (HASHES.iter().zip(COUNTS)).map(|(parts, count)| (sponge::pack(parts), log(count))),
    );
    kinds.push((Called::circuit(), log(PLACES)));
    kinds.push((Caller::circuit(), 0));
    kinds.push((Owner2::circuit(), log(PLACES)));
    kinds.push((Inner::circuit(), log(PLACES)));
    kinds
}

/// Bytes as lanes, low byte first, the last filled with zeros.
pub(super) fn lanes<const WORDS: usize>(bytes: &[u8]) -> [u64; WORDS] {
    core::array::from_fn(|at| {
        let word = bytes.get(8 * at..).unwrap_or_default().iter().take(8).rev();
        word.fold(0, |word, &byte| word << 8 | u64::from(byte))
    })
}

/// Lanes as their bytes.
fn bytes(words: &[u64]) -> Vec<u8> {
    words.iter().flat_map(|word| word.to_le_bytes()).collect()
}

impl<'a> Rule<'a> {
    /// The parts `at` of `payment`, in the order of [`kinds`].
    pub(super) fn within(payment: &'a Circuit, at: &[usize]) -> Self {
        let (bins, items) = placed(&sizes());
        Self {
            parts: at.iter().map(|&place| &payment.parts()[place]).collect(),
            bins: bins.len(),
            items,
        }
    }

    fn part(&self, kind: usize) -> &'a Part {
        self.parts[self.bins + kind]
    }

    /// The words of port `port` of copy `copy` of `kind`.
    fn port(&self, kind: usize, copy: usize, port: Port) -> core::ops::Range<usize> {
        let part = self.part(kind);
        let words = part.kind().port(port).expect("a part's port");
        part.word(copy, words.start)..part.word(copy, words.start) + words.len()
    }

    /// Hash `at` of those of kind `hash`.
    fn hash(&self, hash: usize, at: usize) -> Place<'a> {
        let (bin, first) = self.items[COUNTS[..hash].iter().sum::<usize>() + at];
        Place {
            pieces: self.parts[bin],
            first: PIECES * first,
            packed: self.part(PACKS + hash),
            copy: at,
        }
    }

    /// The digest of hash `at` of kind `hash`.
    fn digest(&self, hash: usize, at: usize) -> usize {
        self.hash(hash, at).digest(HASHES[hash]).start
    }

    /// The state each hash starts from, those of kind `hash` in order.
    fn start<'s>(
        starts: &'s Starts,
        inner: &'s [u64; 25],
        hash: usize,
        at: usize,
    ) -> &'s [u64; 25] {
        match hash {
            1 if at == 2 * PLACES => &starts.told,
            3 => inner,
            4 => &starts.pads[usize::from(at % (SEALED / PAD) >= KEYED / PAD)],
            _ => &starts.hashes[hash],
        }
    }

    /// The seals of each place, a statement's.
    pub(super) fn seals(&self) -> [core::ops::Range<usize>; PLACES] {
        core::array::from_fn(|place| self.port(CALLED, place, Port::Input(10)))
    }

    /// The word that says what place `place` does, whose low bit the note's lock reads.
    pub(super) fn which(&self, place: usize) -> usize {
        self.port(CALLED, place, Port::Input(4)).start
    }

    /// The words of the list, `None` for one that is always 0.
    fn list(&self, beside: &Beside) -> Vec<Option<usize>> {
        let listed = |place| self.port(CALLED, place, Port::Output(1));
        let mut list: Vec<usize> = (0..PLACES)
            .flat_map(|place| listed(place).take(2 * STATE))
            .collect();
        list.extend((0..PLACES).flat_map(|place| listed(place).skip(2 * STATE)));
        for &(value, amount, inner) in &beside.made {
            list.extend([value, amount].into_iter().chain(inner..inner + DIGEST));
        }
        list.extend(beside.asset..beside.asset + DIGEST);
        list.extend(self.port(CALLER, 0, Port::Output(0)));
        list.push(beside.not_before);
        let told = self.hash(1, 2 * PLACES);
        list.extend(told.part(0).chain(told.digest(HASHES[1])));
        let mut list: Vec<Option<usize>> = list.into_iter().map(Some).collect();
        list.resize(LIST, None);
        list
    }

    /// The links between the rule's parts and to the payment's words `beside`. `inner` and `inner2` are the states
    /// the payment's own hashes of those names start from.
    pub(super) fn links(
        &self,
        slot: usize,
        beside: &Beside,
        starts: &Starts,
        (inner, inner2): (&[u64; 25], &[u64; DIGEST]),
    ) -> Vec<Link> {
        let equal = |from: usize, to: usize, words: usize| {
            (0..words).map(move |at| Link::equal((slot, from + at), (slot, to + at)))
        };
        let fixed = |word: usize, value: u64| Link::fixed((slot, word), value);
        let input = |kind, copy, port| self.port(kind, copy, Port::Input(port)).start;
        let output = |kind, copy, port| self.port(kind, copy, Port::Output(port)).start;
        let mut links = Vec::new();
        for (hash, parts) in HASHES.iter().enumerate() {
            for at in 0..COUNTS[hash] {
                let start = Self::start(starts, inner, hash, at);
                links.extend(sponge::links_at(&self.hash(hash, at), parts, slot, start));
            }
        }

        // The orders are the program's, one part after another, each with its word of the list.
        let (program, list) = (self.hash(0, 0).part(0).start, self.list(beside));
        for at in 0..PARTS {
            let numbers = input(0, at, 0);
            if at == 0 {
                links.extend((0..NUMBERS).map(|number| fixed(numbers + number, 0)));
            } else {
                links.extend(equal(output(0, at - 1, 0), numbers, NUMBERS));
            }
            links.extend(equal(
                program + TOGETHER * at,
                input(0, at, NUMBERS),
                TOGETHER,
            ));
            let hands = input(0, at, NUMBERS + TOGETHER);
            links.extend((0..TOGETHER).map(|order| {
                let hand = hands + order;
                list[(TOGETHER * at + order) % LIST].map_or(fixed(hand, 0), |word| {
                    Link::equal((slot, word), (slot, hand))
                })
            }));
        }

        // Every owner is of the one program and the one key, and of its own state: the notes taken, then those that
        // go on.
        let key = self.hash(2, 0).part(2).start;
        for at in 0..2 * PLACES {
            let owner = self.hash(2, at);
            links.extend(equal(self.digest(0, 0), owner.part(0).start, DIGEST));
            links.extend(equal(self.digest(1, at), owner.part(1).start, DIGEST));
            if at > 0 {
                links.extend(equal(key, owner.part(2).start, KEY / 8));
            }
        }
        for place in 0..PLACES {
            let called = |port| input(CALLED, place, port);
            let (lock, owner, held) = beside.taken[place];
            links.extend(equal(lock, called(0), lock::BYTES.div_ceil(8)));
            links.extend(equal(owner, called(1), DIGEST));
            links.extend(equal(self.digest(2, place), called(1) + DIGEST, DIGEST));
            links.extend([0, 1].map(|at| Link::equal((slot, held[at]), (slot, called(2) + at))));
            links.extend(equal(self.hash(1, place).part(0).start, called(3), STATE));
            links.push(Link::equal(
                (slot, output(0, PARTS - 1, 0)),
                (slot, called(5)),
            ));
            links.push(fixed(output(CALLED, place, 0), 0));
            let other = PLACES - 1 - place;
            links.extend(equal(
                beside.taken[other].0,
                called(11),
                lock::BYTES.div_ceil(8),
            ));
            links.push(Link::equal((slot, self.which(other)), (slot, called(12))));

            // The note that goes on, under both hashes.
            let on = self.hash(3, place);
            let after = self.digest(2, PLACES + place);
            links.extend(equal(after, on.part(0).start, DIGEST));
            let (tag, second) = (
                |port| input(OWNER2, place, port),
                |port| input(INNER2, place, port),
            );
            let first = starts.owner2.iter().enumerate();
            links.extend(first.map(|(at, &value)| fixed(tag(0) + at, value)));
            links.extend(equal(self.digest(0, 0), tag(1), DIGEST));
            links.extend(equal(
                self.digest(1, PLACES + place),
                tag(1) + DIGEST,
                DIGEST,
            ));
            links.extend(equal(key, tag(2), KEY / 8));
            let first = inner2.iter().enumerate();
            links.extend(first.map(|(at, &value)| fixed(second(0) + at, value)));
            links.extend(equal(output(OWNER2, place, 0), second(1), DIGEST));
            links.extend(equal(on.part(1).start, second(2), DIGEST));
            links.extend(equal(on.part(2).start, second(3), on.part(2).len()));
            let ([cm, made2, asset], (value, amount, made)) =
                (beside.on[place], beside.made[place]);
            links.extend(equal(made, called(6), DIGEST));
            links.extend(equal(made2, called(6) + DIGEST, DIGEST));
            links.extend(equal(self.digest(3, place), called(7), DIGEST));
            links.extend(equal(output(INNER2, place, 0), called(7) + DIGEST, DIGEST));

            // What the seals hold, in order, and their pads.
            let opened = [value..value + 1, amount..amount + 1];
            let opened = opened
                .into_iter()
                .chain([asset..asset + DIGEST, on.part(1)]);
            let state = self.hash(1, PLACES + place).part(0);
            let held = core::iter::once(state)
                .chain(opened.clone())
                .chain([on.part(2)]);
            let held = held.chain([after..after + DIGEST]).chain(opened);
            let height = on.part(2).start + HEIGHT;
            let held = held.chain([height..height + 1]);
            let filled = held.flatten().zip(called(8)..);
            let filled: Vec<Link> = filled
                .map(|(from, to)| Link::equal((slot, from), (slot, to)))
                .collect();
            let zeros = called(8) + filled.len()..called(8) + SEALED;
            links.extend(filled);
            links.extend(zeros.map(|word| fixed(word, 0)));
            for at in 0..SEALED / PAD {
                let pad = self.hash(4, SEALED / PAD * place + at);
                let back = at >= KEYED / PAD;
                let secret = if back { on.part(2).start } else { key };
                links.extend(equal(secret, pad.part(0).start, KEY / 8));
                links.extend(equal(cm, pad.part(1).start, DIGEST));
                links.push(fixed(pad.part(2).start, at as u64));
                links.extend(equal(
                    pad.digest(HASHES[4]).start,
                    called(9) + PAD * at,
                    PAD,
                ));
            }
        }
        let (spender, owner, held, lock) = beside.caller;
        let caller = |port| input(CALLER, 0, port);
        links.extend(equal(spender, caller(0), DIGEST));
        links.extend(equal(owner, caller(1), DIGEST));
        links.extend([0, 1].map(|at| Link::equal((slot, held[at]), (slot, caller(2) + at))));
        links.extend(equal(lock, caller(3), lock::BYTES.div_ceil(8)));
        links
    }

    /// The parts' witnesses for `call` beside a payment's `given`, with the `seals` it shows, in the order of [`kinds`].
    pub(super) fn rows(
        &self,
        call: &Call,
        given: &Given,
        seals: &[[u64; SEALED]; PLACES],
        starts: &Starts,
        (inner, inner2): (&[u64; 25], &[u64; DIGEST]),
    ) -> Vec<Witness> {
        let mut made: Vec<Vec<KeccakRounds>> = Vec::new();
        let mut packed: [Vec<Vec<u64>>; HASHES.len()] = Default::default();
        let mut hashed = |hash: usize, message: &[Vec<u8>]| -> [u64; DIGEST] {
            let start = Self::start(starts, inner, hash, packed[hash].len());
            let (rounds, input, out) = sponge::rows(HASHES[hash], message, start);
            made.push(rounds);
            packed[hash].push(input);
            out
        };
        // The hashes kind by kind, as [`Self::items`] has them.
        let program = hashed(0, &[bytes(&call.program)]);
        let states = call.states.as_flattened();
        let digests: Vec<_> = states
            .iter()
            .map(|state| hashed(1, &[bytes(state)]))
            .collect();
        let told = hashed(1, &[bytes(&call.told)]);
        let owners: Vec<_> = (digests.iter())
            .map(|state| hashed(2, &[bytes(&program), bytes(state), call.key.to_vec()]))
            .collect();
        let on = |place: usize| (call.r[place].to_vec(), call.locks[place].to_vec());
        let inners: Vec<_> = (0..PLACES)
            .map(|place| {
                let (r, lock) = on(place);
                hashed(3, &[bytes(&owners[PLACES + place]), r, lock])
            })
            .collect();
        let pads: Vec<[u64; SEALED]> = (0..PLACES)
            .map(|place| {
                let mut pads = [0; SEALED];
                for (at, pad) in pads.chunks_mut(PAD).enumerate() {
                    let back = at >= KEYED / PAD;
                    let secret = if back {
                        &call.locks[place][..KEY]
                    } else {
                        &call.key[..]
                    };
                    let index = (at as u32).to_le_bytes().to_vec();
                    let message = [secret.to_vec(), bytes(&given.on[place][0]), index];
                    pad.copy_from_slice(&hashed(4, &message));
                }
                pads
            })
            .collect();

        let key = lanes(&call.key);
        let seconds: Vec<(Owner2, Inner)> = (0..PLACES)
            .map(|place| {
                let hashes = [program, digests[PLACES + place]];
                let owner = Owner2 {
                    start: starts.owner2,
                    hashes,
                    key,
                };
                let mut last = [0; 16];
                last[..key.len()].copy_from_slice(&key);
                let first = core::array::from_fn(|at| hashes.as_flattened()[at]);
                let half = native(&owner.start, &first, NAMED as u64 + 128, false);
                let tag = native(&half, &last, (NAMED + Owner2::BYTES) as u64, true);
                let (r, lock) = (lanes(&call.r[place]), call.locks[place]);
                (
                    owner,
                    Inner {
                        start: *inner2,
                        owner: tag,
                        r,
                        lock,
                    },
                )
            })
            .collect();

        // What lies at each place does not wait for the program: only its yes does.
        let mut called: Vec<Called> = (0..PLACES)
            .map(|place| {
                let ((lock, owner, held), (paid, made)) = (given.taken[place], given.made[place]);
                let r: [u64; DIGEST] = lanes(&call.r[place]);
                let opened = [&paid[..], &given.on[place][2], &r].concat();
                let lock_on: [u64; 14] = lanes(&call.locks[place]);
                let after = &owners[PLACES + place];
                let state = &call.states[1][place];
                let mut opening = [
                    state,
                    &opened[..],
                    &lock_on,
                    after,
                    &opened,
                    &lock_on[HEIGHT..=HEIGHT],
                ]
                .concat();
                opening.resize(SEALED, 0);
                Called {
                    lock: lanes(&lock),
                    owners: [owner, owners[place]],
                    held,
                    state: call.states[0][place],
                    which: call.which[place],
                    yes: 0,
                    inners: [made, given.on[place][1]],
                    worked: [inners[place], seconds[place].1.native()],
                    opening: core::array::from_fn(|at| opening[at]),
                    pads: pads[place],
                    seals: seals[place],
                    other: lanes(&given.taken[PLACES - 1 - place].0),
                    beside: call.which[PLACES - 1 - place],
                }
            })
            .collect();
        let caller = given.caller.tag();
        let listed: Vec<[u64; LISTED]> = called.iter().map(Called::listed).collect();
        let mut list: Vec<u64> = listed
            .iter()
            .flat_map(|at| &at[..2 * STATE])
            .copied()
            .collect();
        list.extend(listed.iter().flat_map(|at| &at[2 * STATE..]));
        for (paid, inner) in &given.made {
            list.extend(paid.iter().chain(inner));
        }
        list.extend(given.asset.iter().chain(&caller).chain([&given.not_before]));
        list.extend(call.told.iter().chain(&told));
        list.resize(LIST, 0);
        let (mut orders, mut numbers) = (Vec::with_capacity(PARTS), [0; NUMBERS]);
        for at in 0..PARTS {
            let from = TOGETHER * at;
            let part = Orders {
                numbers,
                orders: core::array::from_fn(|order| call.program[from + order]),
                hands: core::array::from_fn(|order| list[(from + order) % LIST]),
            };
            numbers = part.done();
            orders.push(part);
        }
        called.iter_mut().for_each(|called| called.yes = numbers[0]);

        let mut pieces: Vec<Vec<KeccakRounds>> = (self.parts[..self.bins].iter())
            .map(|part| vec![made[0][0]; 1 << part.log_copies()])
            .collect();
        for (&(bin, first), of) in self.items.iter().zip(&made) {
            pieces[bin][PIECES * first..][..of.len()].copy_from_slice(of);
        }
        let mut kinds: Vec<Witness> = (self.parts.iter().zip(&pieces))
            .map(|(part, rows)| {
                KeccakRounds::witness(part.kind(), part.log_copies(), rows, &rows[0])
            })
            .collect();
        kinds.push(of(self.part(0), &orders));
        kinds.extend(packed.iter().enumerate().map(|(hash, rows)| {
            let part = self.part(PACKS + hash);
            Witness::generate(
                part.kind(),
                part.log_copies(),
                rows,
                &rows[0],
                |row, words| {
                    words.copy_from_slice(row);
                },
            )
        }));
        let (owners, inners): (Vec<_>, Vec<_>) = seconds.into_iter().unzip();
        kinds.push(of(self.part(CALLED), &called));
        kinds.push(of(self.part(CALLER), &[given.caller]));
        kinds.extend([
            of(self.part(OWNER2), &owners),
            of(self.part(INNER2), &inners),
        ]);
        kinds
    }
}

impl Zeroize for Call {
    fn zeroize(&mut self) {
        self.program.zeroize();
        self.key.zeroize();
        self.states.zeroize();
        self.which.zeroize();
        self.r.zeroize();
        self.locks.zeroize();
        self.told.zeroize();
    }
}

/// What the tests of a payment's links ask of the rule's.
#[cfg(test)]
impl Rule<'_> {
    /// The words a caller chooses: the program, the states, its own words and the key, which the owners are of; `r`
    /// and the lock of what goes on, which its `inner` is of; and what each place does.
    pub(super) fn chosen(&self) -> Vec<usize> {
        let states = (0..COUNTS[1]).flat_map(|at| self.hash(1, at).part(0));
        let on = (0..PLACES).flat_map(|place| [1, 2].map(|part| self.hash(3, place).part(part)));
        let words = self
            .hash(0, 0)
            .part(0)
            .chain(states)
            .chain(self.hash(2, 0).part(2));
        let words = words.chain(on.flatten());
        words
            .chain((0..PLACES).map(|place| self.which(place)))
            .collect()
    }

    /// The links that settle no word and refuse a call, by their words.
    pub(super) fn refusals(&self) -> Vec<Vec<usize>> {
        (0..PLACES)
            .map(|place| vec![self.port(CALLED, place, Port::Output(0)).start])
            .collect()
    }

    /// The word that has the program's yes, and those its orders have the list in, over and over.
    pub(super) fn told(&self) -> (usize, Vec<usize>) {
        let hands = (0..PARTS).flat_map(|at| {
            let first = self.port(0, at, Port::Input(NUMBERS + TOGETHER)).start;
            first..first + TOGETHER
        });
        let yes = self.port(CALLED, 0, Port::Input(5)).start;
        (yes, hands.collect())
    }

    /// The copies in use of each kind that has more.
    pub(super) fn used(&self) -> Vec<(usize, usize)> {
        let packed = COUNTS.iter().enumerate();
        packed
            .map(|(hash, &count)| (self.bins + PACKS + hash, count))
            .collect()
    }
}

/// The witness of a kind's copies, the first of them `rows`.
fn of<G: Gadget + Sync>(part: &Part, rows: &[G]) -> Witness {
    G::witness(part.kind(), part.log_copies(), rows, &rows[0])
}

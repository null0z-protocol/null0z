//! ML-DSA-87's check of a signature (FIPS 204, algorithms 7 and 8) as one composite circuit: the matrix from
//! the key's seed, the key's and the message's hashes, the challenge, `A z - c t` through the transform, the
//! hints, and the hash that must come back to the challenge. The signature the coin's spend proof checks
//! (spec: "Transaction and spend circuit", step 4).
//!
//! The message is the coin's: a transaction's id under the context `null0z-tx`, as `crates/keys` signs it. The
//! key and the id are left free: what they must equal is the caller's to wire. The signature is the prover's.

use alloc::vec;
use alloc::vec::Vec;

use super::Gadget;
use super::expand::{self, BLOCKS, GIVEN, SAMPLES, Sample};
use super::keccak_rounds::KeccakRounds;
use super::mldsa::{Ball, K, PICKED, PICKS, PLACES, Picks, Places, Response, T1, UseHint};
use super::modq::{
    Back, Fore, L, N, ROOTED, Rooted, Row, STEPS, Steps, butterflies, butterfly, place,
};
use super::payment::HIDDEN;
use super::sponge::{self, PIECES, Place};
use crate::Witness;
use crate::circuit::{Circuit, Part, Port};
use crate::wiring::Link;

/// Bytes in a key and in a signature.
pub const KEY: usize = 2_592;
/// Bytes in a signature: the challenge's hash, the response, the hints.
pub const SIGNATURE: usize = 4_627;

/// What the signed message opens with: no pre-hash, then the context's length and the context.
const PREFIX: [u8; 11] = *b"\x00\x09null0z-tx";

/// The parts of the four hashes: the key's, the message's, the challenge's sampling, the challenge's own.
const HASHES: [&[usize]; 4] = [
    &[32, KEY - 32],
    &[64, PREFIX.len(), 64],
    &[64],
    &[64, K * N / 2],
];

/// The kinds, as [`Signature::part`] names them: a row of the matrix times the response, the permutations'
/// pieces, the transform's butterflies and those of it taken back, an entry's sampling, the hints' use, the response's unpacking, the
/// hints', the challenge's sampling, the key's unpacking; the hashes' packings follow.
#[rustfmt::skip]
const ROW: usize = 0;
const ROUNDS: usize = 1;
const FORE: usize = 2;
const BACK: usize = 3;
const FORE_ROOTED: usize = 4;
const BACK_ROOTED: usize = 5;
const SAMPLE: usize = 6;
const USE: usize = 7;
const RESPONSE: usize = 8;
const HINTS: usize = 9;
const BALL: usize = 10;
const KEYS: usize = 11;
const TAKE: usize = 12;
const PACK: usize = 13;

/// The check's circuit and where each kind is in it.
#[derive(Clone, Debug)]
pub struct Signature {
    /// The circuit.
    circuit: Circuit,
    /// Each kind's part of it.
    at: Vec<usize>,
}

/// The words a caller wires or reads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Words {
    /// The key: its seed, then `t1`.
    pub key: [core::ops::Range<usize>; 2],
    /// The transaction's id.
    pub id: core::ops::Range<usize>,
}

/// Bytes as words, low byte first.
fn lanes(bytes: &[u8]) -> Vec<u64> {
    bytes
        .chunks(8)
        .map(|chunk| {
            chunk
                .iter()
                .rev()
                .fold(0, |lane, &byte| lane << 8 | u64::from(byte))
        })
        .collect()
}

/// The witness of a kind of butterflies taking each of `polys` through the transform, and what each comes to.
fn through<const BACK: bool>(
    parts: [&Part; 2],
    mut polys: Vec<[u64; N]>,
) -> ([Witness; 2], Vec<[u64; N]>) {
    let (mut steps, mut rooted) = (Vec::new(), Vec::new());
    for poly in &mut polys {
        let (mut some, mut most) = ([[[0; 3]; STEPS]; N / 4], [[[0; 2]; ROOTED]; N / 16]);
        for (step, (x, y, by)) in butterflies(BACK).into_iter().enumerate() {
            let read = [poly[x], poly[y], by];
            match place(BACK, step, x, y) {
                (true, copy, at) => most[copy][at] = [read[0], read[1]],
                (false, copy, at) => some[copy][at] = read,
            }
            [poly[x], poly[y]] = butterfly(BACK, read);
        }
        steps.extend(some.map(Steps::<BACK>));
        rooted.extend(most.map(Rooted::<BACK>));
    }
    let made = [
        Steps::<BACK>::witness(parts[0].kind(), parts[0].log_copies(), &steps, &steps[0]),
        Rooted::<BACK>::witness(parts[1].kind(), parts[1].log_copies(), &rooted, &rooted[0]),
    ];
    (made, polys)
}

/// What one copy of a kind puts out.
fn one<G: Gadget + Sync>(part: &Part, row: &G) -> G::Output {
    let witness = G::witness(part.kind(), 0, core::slice::from_ref(row), row);
    G::decode_output(part.kind().output_words(witness.z()))
}

/// A kind's witness over its copies, the first of them `rows`, and what each of those puts out.
fn made<G: Gadget + Sync>(part: &Part, rows: &[G]) -> (Witness, Vec<G::Output>) {
    let (kind, witness) = (
        part.kind(),
        G::witness(part.kind(), part.log_copies(), rows, &rows[0]),
    );
    let copies = witness.z().chunks(1 << (kind.k_log() - 6)).take(rows.len());
    let out = copies
        .map(|z| G::decode_output(kind.output_words(z)))
        .collect();
    (witness, out)
}

impl Default for Signature {
    fn default() -> Self {
        Self::new()
    }
}

impl Signature {
    /// The circuit, its kinds in order of size.
    ///
    /// # Panics
    ///
    /// Never: the kinds are fixed.
    #[must_use]
    pub fn new() -> Self {
        let kinds = kinds();
        // By size in a hidden proof, then by size, as a payment's kinds are.
        let mut order: Vec<usize> = (0..kinds.len()).collect();
        order.sort_by_key(|&kind| {
            let (k_log, copies) = (kinds[kind].0.k_log(), kinds[kind].1);
            core::cmp::Reverse(((k_log + 1).max(HIDDEN) + copies, k_log + copies))
        });
        let mut at = vec![0; kinds.len()];
        order
            .iter()
            .enumerate()
            .for_each(|(place, &kind)| at[kind] = place);
        let circuit = Circuit::composite(order.iter().map(|&kind| kinds[kind].clone()).collect());
        Self { circuit, at }
    }

    /// The check inside `circuit`, a composite that has the check's kinds at the parts `at`.
    pub(super) fn within(circuit: &Circuit, at: Vec<usize>) -> Self {
        Self {
            circuit: circuit.clone(),
            at,
        }
    }
}

/// The kinds that have more copies than the check uses, each with those it uses.
#[cfg(test)]
pub(super) fn used() -> [(usize, usize); 4] {
    let blocks: usize = HASHES.iter().map(|parts| sponge::blocks_plain(parts)).sum();
    [
        (ROUNDS, PIECES * (K * L * BLOCKS + blocks)),
        (SAMPLE, K * L * SAMPLES),
        (RESPONSE, L * N / 16),
        (HINTS, PLACES),
    ]
}

/// The check's kinds, in the order [`Signature::part`] names them, each with its copies as a power of two.
pub(super) fn kinds() -> Vec<(Circuit, usize)> {
    {
        let log = |copies: usize| copies.next_power_of_two().ilog2() as usize;
        let permutations = K * L * BLOCKS
            + HASHES
                .iter()
                .map(|parts| sponge::blocks_plain(parts))
                .sum::<usize>();
        let mut kinds = vec![
            (Row::circuit(), log(K * N)),
            (KeccakRounds::circuit(), log(PIECES * permutations)),
            (Fore::circuit(), log((L + 1 + K) * N / 4)),
            (Back::circuit(), log(K * N / 4)),
            (Rooted::<false>::circuit(), log((L + 1 + K) * N / 16)),
            (Rooted::<true>::circuit(), log(K * N / 16)),
            (Sample::circuit(), log(K * L * SAMPLES)),
            (UseHint::circuit(), log(K * N / 16)),
            (Response::circuit(), log(L * N / 16)),
            (Places::circuit(), log(PLACES)),
            (Ball::circuit(), 0),
            (T1::circuit(), log(K)),
            (Picks::circuit(), log(PICKS)),
        ];
        kinds.extend(HASHES.iter().map(|parts| (sponge::pack_plain(parts), 0)));
        kinds
    }
}

impl Signature {
    /// The circuit.
    #[must_use]
    pub const fn circuit(&self) -> &Circuit {
        &self.circuit
    }

    /// The part of a kind.
    fn part(&self, kind: usize) -> &Part {
        &self.circuit.parts()[self.at[kind]]
    }

    /// Word `word` of the input ports of a copy of a kind.
    fn input(&self, kind: usize, copy: usize, word: usize) -> usize {
        let part = self.part(kind);
        part.word(
            copy,
            part.kind().port(Port::Input(0)).expect("an input").start + word,
        )
    }

    /// Word `word` of the output ports of a copy of a kind.
    fn output(&self, kind: usize, copy: usize, word: usize) -> usize {
        let part = self.part(kind);
        part.word(
            copy,
            part.kind().port(Port::Output(0)).expect("an output").start + word,
        )
    }

    /// Where a matrix entry's permutations and sampling are.
    fn entry(&self, entry: usize) -> Place<'_> {
        Place {
            pieces: self.part(ROUNDS),
            first: PIECES * BLOCKS * entry,
            packed: self.part(SAMPLE),
            copy: SAMPLES * entry,
        }
    }

    /// Where a hash's permutations and packing are: after the entries', in order.
    fn hash(&self, hash: usize) -> Place<'_> {
        let before: usize = HASHES[..hash]
            .iter()
            .map(|parts| sponge::blocks_plain(parts))
            .sum();
        Place {
            pieces: self.part(ROUNDS),
            first: PIECES * (K * L * BLOCKS + before),
            packed: self.part(PACK + hash),
            copy: 0,
        }
    }

    /// The words a caller wires.
    #[must_use]
    pub fn words(&self) -> Words {
        Words {
            key: [self.hash(0).part(0), self.hash(0).part(1)],
            id: self.hash(1).part(2),
        }
    }

    /// The links of transform `poly` of a kind of butterflies over the 256 words `from` names: each butterfly
    /// reads the words that last held its two places and its root, fixed. The words the transform ends in.
    fn transform(
        &self,
        back: bool,
        poly: usize,
        slot: usize,
        from: impl Fn(usize) -> usize,
        links: &mut Vec<Link>,
    ) -> Vec<usize> {
        let mut words: Vec<usize> = (0..N).map(from).collect();
        for (step, (x, y, by)) in butterflies(back).into_iter().enumerate() {
            let (rooted, copy, at) = place(back, step, x, y);
            let (kind, copy, ports) = match (rooted, back) {
                (true, false) => (FORE_ROOTED, N / 16 * poly + copy, 2),
                (true, true) => (BACK_ROOTED, N / 16 * poly + copy, 2),
                (false, false) => (FORE, N / 4 * poly + copy, 3),
                (false, true) => (BACK, N / 4 * poly + copy, 3),
            };
            for (port, word) in [words[x], words[y]].into_iter().enumerate() {
                links.push(Link::equal(
                    (slot, word),
                    (slot, self.input(kind, copy, ports * at + port)),
                ));
            }
            if !rooted {
                links.push(Link::fixed((slot, self.input(kind, copy, 3 * at + 2)), by));
            }
            (words[x], words[y]) = (
                self.output(kind, copy, 2 * at),
                self.output(kind, copy, 2 * at + 1),
            );
        }
        words
    }

    /// The links inside the check, an instance at `slot` of a block.
    #[must_use]
    pub fn links(&self, slot: usize) -> Vec<Link> {
        let equal = |a: usize, b: usize| Link::equal((slot, a), (slot, b));
        let fixed = |word: usize, value: u64| Link::fixed((slot, word), value);
        let hashes: [Place<'_>; 4] = core::array::from_fn(|hash| self.hash(hash));
        let digest = |hash: usize| hashes[hash].output(HASHES[hash]);
        let mut links = Vec::new();
        for (place, parts) in hashes.iter().zip(HASHES) {
            links.extend(sponge::links_plain(place, parts, slot));
        }
        let [seed, t1] = self.words().key;

        // The message's hash takes the key's, then the prefix; the challenge's takes the message's.
        links.extend(digest(0).zip(hashes[1].part(0)).map(|(a, b)| equal(a, b)));
        links.extend(
            hashes[1]
                .part(1)
                .zip(lanes(&PREFIX))
                .map(|(word, lane)| fixed(word, lane)),
        );
        links.extend(digest(1).zip(hashes[3].part(0)).map(|(a, b)| equal(a, b)));
        // The challenge is sampled from the hash the signature gives, which the last hash must come back to.
        links.extend(digest(3).zip(hashes[2].part(0)).map(|(a, b)| equal(a, b)));
        let block: Vec<usize> = digest(2).collect();
        for copy in 0..PICKS {
            links.extend((0..9).map(|word| match copy.checked_sub(1) {
                Some(before) => equal(
                    self.output(TAKE, before, word),
                    self.input(TAKE, copy, word),
                ),
                None => fixed(
                    self.input(TAKE, 0, word),
                    if word == 8 { PICKED[0] } else { 0 },
                ),
            }));
            links.push(equal(block[0], self.input(TAKE, copy, 9)));
            links.push(equal(block[1 + copy], self.input(TAKE, copy, 10)));
        }
        links.push(fixed(self.output(TAKE, PICKS - 1, 8), PICKED[1]));
        links.extend((0..8).map(|word| {
            equal(
                self.output(TAKE, PICKS - 1, word),
                self.input(BALL, 0, word),
            )
        }));

        // The transforms take the response, the challenge, then the key.
        let mut hat = Vec::new();
        for poly in 0..L {
            let from = |at: usize| self.output(RESPONSE, 16 * poly + at / 16, at % 16);
            hat.push(self.transform(false, poly, slot, from, &mut links));
        }
        links.extend((0..L * N / 16).map(|copy| fixed(self.output(RESPONSE, copy, 16), 0)));
        hat.push(self.transform(false, L, slot, |at| self.output(BALL, 0, at), &mut links));
        for row in 0..K {
            links.extend(
                (0..40).map(|word| equal(t1.start + 40 * row + word, self.input(KEYS, row, word))),
            );
            hat.push(self.transform(
                false,
                L + 1 + row,
                slot,
                |at| self.output(KEYS, row, at),
                &mut links,
            ));
        }

        // Each entry of the matrix from the seed, and each coefficient of each row of `A z - c t`.
        for entry in 0..K * L {
            let place = self.entry(entry);
            links.extend(expand::links_at(
                &place,
                slot,
                (entry / L) as u8,
                (entry % L) as u8,
            ));
            links.extend(
                expand::words_at(&place)
                    .0
                    .zip(seed.clone())
                    .map(|(a, b)| equal(a, b)),
            );
        }
        let entries: Vec<Vec<usize>> = (0..K * L)
            .map(|entry| expand::words_at(&self.entry(entry)).1)
            .collect();
        for row in 0..K {
            for at in 0..N {
                let copy = N * row + at;
                for column in 0..L {
                    links.push(equal(
                        entries[L * row + column][at],
                        self.input(ROW, copy, column),
                    ));
                    links.push(equal(hat[column][at], self.input(ROW, copy, L + column)));
                }
                links.push(equal(hat[L][at], self.input(ROW, copy, 2 * L)));
                links.push(equal(
                    hat[L + 1 + row][at],
                    self.input(ROW, copy, 2 * L + 1),
                ));
            }
            // Back from the transform, the hints are used on it.
            let w = self.transform(
                true,
                row,
                slot,
                |at| self.output(ROW, N * row + at, 0),
                &mut links,
            );
            links.extend(
                (0..N).map(|at| equal(w[at], self.input(USE, 16 * row + at / 16, at % 16))),
            );
        }
        // The hints' places a word a copy, each with the rows the one before made, the word before its own,
        // and the two words of the counts.
        for copy in 0..PLACES {
            links.extend((0..4 * K).map(|word| match copy.checked_sub(1) {
                Some(before) => equal(
                    self.output(HINTS, before, word),
                    self.input(HINTS, copy, word),
                ),
                None => fixed(self.input(HINTS, 0, word), 0),
            }));
            if let Some(before) = copy.checked_sub(1) {
                links.push(equal(
                    self.input(HINTS, before, 4 * K),
                    self.input(HINTS, copy, 4 * K + 1),
                ));
                links.push(equal(
                    self.input(HINTS, 0, 4 * K + 3),
                    self.input(HINTS, copy, 4 * K + 3),
                ));
            }
            links.push(equal(
                self.input(HINTS, PLACES - 1, 4 * K),
                self.input(HINTS, copy, 4 * K + 2),
            ));
            links.push(fixed(self.input(HINTS, copy, 4 * K + 4), copy as u64));
            links.push(fixed(self.output(HINTS, copy, 4 * K), 0));
        }
        for copy in 0..K * N / 16 {
            links.push(equal(
                self.output(HINTS, PLACES - 1, copy / 4),
                self.input(USE, copy, 16),
            ));
            links.push(fixed(self.input(USE, copy, 17), copy as u64 % 4));
            links.push(equal(
                self.output(USE, copy, 0),
                hashes[3].part(1).start + copy,
            ));
        }
        links
    }

    /// The words the signature is: the challenge's hash, which the last hash must come back to, the response, and the
    /// hints with their counts, whose form the parts refuse.
    #[cfg(test)]
    pub(super) fn chosen(&self) -> Vec<usize> {
        let mut words: Vec<usize> = self.hash(2).part(0).collect();
        words.extend((0..5 * L * N / 16).map(|at| self.input(RESPONSE, at / 5, at % 5)));
        words.extend((0..PLACES).map(|copy| self.input(HINTS, copy, 4 * K)));
        // The rest of the counts: every copy reads the first's, and refuses counts that fall or end above the most.
        words.push(self.input(HINTS, 0, 4 * K + 3));
        // The word before the first: that copy starts a row at its first place, so it does not compare the two.
        words.push(self.input(HINTS, 0, 4 * K + 1));
        words
    }

    /// The links that settle no word and refuse what is no signature, by their words.
    #[cfg(test)]
    pub(super) fn refusals(&self) -> Vec<Vec<usize>> {
        // The last hash is the challenge's.
        let digest = self.hash(3).output(HASHES[3]).zip(self.hash(2).part(0));
        let mut words: Vec<Vec<usize>> = digest.map(|(a, b)| vec![a, b]).collect();
        // A response out of bounds, hints packed as none are, too few picks, an entry with too few numbers.
        words.extend((0..L * N / 16).map(|copy| vec![self.output(RESPONSE, copy, 16)]));
        words.extend((0..PLACES).map(|copy| vec![self.output(HINTS, copy, 4 * K)]));
        words.push(vec![self.output(TAKE, PICKS - 1, 8)]);
        let sample = self.part(SAMPLE);
        let short = sample
            .kind()
            .port(Port::Output(GIVEN + 1))
            .expect("a sample")
            .start;
        words.extend((0..K * L * SAMPLES).map(|copy| vec![sample.word(copy, short)]));
        words
    }

    /// The witness of `signature` by `key` over the transaction `id`, one instance. A signature that is not
    /// the key's leaves a link broken.
    #[must_use]
    pub fn witness(&self, key: &[u8; KEY], id: &[u8; 64], signature: &[u8; SIGNATURE]) -> Witness {
        let mut order: Vec<usize> = (0..self.at.len()).collect();
        order.sort_by_key(|&kind| self.at[kind]);
        let mut kinds: Vec<Option<Witness>> = self
            .rows(key, id, signature)
            .into_iter()
            .map(Some)
            .collect();
        let sorted: Vec<Witness> = order
            .iter()
            .map(|&kind| kinds[kind].take().expect("each kind once"))
            .collect();
        Witness::composite(&self.circuit, &sorted)
    }

    /// Each kind's witness, in the order of [`kinds`].
    pub(super) fn rows(
        &self,
        key: &[u8; KEY],
        id: &[u8; 64],
        signature: &[u8; SIGNATURE],
    ) -> Vec<Witness> {
        let kind = |kind: usize| self.part(kind).kind();
        let (challenge, rest) = signature.split_at(64);
        let (response, hints) = rest.split_at(L * N * 20 / 8);
        let seed: [u64; 4] = core::array::from_fn(|lane| lanes(&key[..32])[lane]);

        let part = |kind: usize| self.part(kind);

        // The matrix.
        let (mut rounds, mut samples) = (Vec::new(), Vec::new());
        for entry in 0..K * L {
            let (of, sample) = expand::rows(seed, (entry / L) as u8, (entry % L) as u8);
            rounds.extend(of);
            samples.extend(sample);
        }
        let (samples, matrix) = made(part(SAMPLE), &samples);

        // The hashes, in order.
        let mut packs = Vec::new();
        let mut hash = |message: Vec<Vec<u8>>| {
            let (of, input, out) = sponge::rows_plain(HASHES[packs.len()], &message);
            rounds.extend(of);
            packs.push(input);
            out
        };
        let bytes = |digest: &[u64]| -> Vec<u8> {
            digest[..8]
                .iter()
                .flat_map(|lane| lane.to_le_bytes())
                .collect()
        };
        let of_key = hash(vec![key[..32].to_vec(), key[32..].to_vec()]);
        let of_message = hash(vec![bytes(&of_key), PREFIX.to_vec(), id.to_vec()]);
        let block = hash(vec![challenge.to_vec()]);
        let (mut state, mut picks) = (([[0; 4]; 2], PICKED[0]), Vec::new());
        for copy in 0..PICKS {
            picks.push(Picks {
                filled: state.0,
                step: state.1,
                signs: block[0],
                places: block[1 + copy],
            });
            state = one(part(TAKE), &picks[copy]);
        }
        let (picks, _) = made(part(TAKE), &picks);
        let (ball, challenge) = made(part(BALL), &[Ball(state.0)]);

        // The response, the challenge and the key through the transform.
        let packed =
            |bytes: &[u8], of: usize| -> Vec<Vec<u64>> { bytes.chunks(of).map(lanes).collect() };
        let responses: Vec<Response> = packed(response, 40)
            .iter()
            .map(|packed| Response(core::array::from_fn(|lane| packed[lane])))
            .collect();
        let keys: Vec<T1> = packed(&key[32..], 320)
            .iter()
            .map(|packed| T1(core::array::from_fn(|lane| packed[lane])))
            .collect();
        let (responses, unpacked) = made(part(RESPONSE), &responses);
        let (keys, shifted) = made(part(KEYS), &keys);
        let mut polys: Vec<[u64; N]> = unpacked
            .chunks(16)
            .map(|poly| core::array::from_fn(|at| poly[at / 16].0[at % 16]))
            .collect();
        polys.push(challenge[0]);
        polys.extend(shifted);
        let ([ntts, fore], hat) = through::<false>([part(FORE), part(FORE_ROOTED)], polys);

        // `A z - c t`, back from the transform, and the hints used on it.
        let rows: Vec<Row> = (0..K * N)
            .map(|copy| {
                let (row, at) = (copy / N, copy % N);
                Row {
                    a: core::array::from_fn(|column| {
                        matrix[SAMPLES * (L * row + column) + at / GIVEN].0[at % GIVEN]
                    }),
                    z: core::array::from_fn(|column| hat[column][at]),
                    c: hat[L][at],
                    t: hat[L + 1 + row][at],
                }
            })
            .collect();
        let (rows, products) = made(part(ROW), &rows);
        let products = products
            .chunks(N)
            .map(|poly| core::array::from_fn(|at| poly[at]))
            .collect();
        let ([intts, back], w) = through::<true>([part(BACK), part(BACK_ROOTED)], products);
        let packed: Vec<u64> = hints.chunks(8).map(|bytes| lanes(bytes)[0]).collect();
        let (mut hint, mut places) = ([[0; 4]; K], Vec::new());
        for copy in 0..PLACES {
            places.push(Places {
                rows: hint,
                word: [
                    packed[copy],
                    copy.checked_sub(1).map_or(0, |before| packed[before]),
                ],
                counts: [packed[PLACES - 1], packed[PLACES]],
                copy: copy as u64,
            });
            hint = one(part(HINTS), &places[copy]).0;
        }
        let (hints, _) = made(part(HINTS), &places);
        let uses: Vec<UseHint> = (0..K * N / 16)
            .map(|copy| UseHint {
                w: core::array::from_fn(|at| w[copy / 16][16 * (copy % 16) + at]),
                hints: hint[copy / 16][copy / 4 % 4],
                quarter: copy as u64 % 4,
            })
            .collect();
        let (uses, w1) = made(part(USE), &uses);
        let w1: Vec<u8> = w1.into_iter().flat_map(u64::to_le_bytes).collect();
        let _ = hash(vec![bytes(&of_message), w1]);

        let rounds =
            KeccakRounds::witness(kind(ROUNDS), part(ROUNDS).log_copies(), &rounds, &rounds[0]);
        let mut kinds = vec![
            rows, rounds, ntts, intts, fore, back, samples, uses, responses, hints, ball, keys,
            picks,
        ];
        for (hash, input) in packs.iter().enumerate() {
            let write = |row: &Vec<u64>, words: &mut [u64]| words.copy_from_slice(row);
            kinds.push(Witness::generate(
                kind(PACK + hash),
                0,
                core::slice::from_ref(input),
                input,
                write,
            ));
        }
        kinds
    }
}

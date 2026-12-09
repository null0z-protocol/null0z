//! ML-DSA-87's check of a signature (FIPS 204, algorithms 7 and 8) as one composite circuit: the matrix from
//! the key's seed, the key's and the message's hashes, the challenge, `A z - c t` through the transform, the
//! hints, and the hash that must come back to the challenge. The signature the coin's spend proof checks
//! (spec: "Transaction and spend circuit", step 4).
//!
//! The message is the coin's: a transaction's id under the context `coin-tx`, as `crates/keys` signs it. The
//! key and the id are left free: what they must equal is the caller's to wire. The signature is the prover's.

use alloc::vec;
use alloc::vec::Vec;

use super::Gadget;
use super::expand::{self, BLOCKS, Sample};
use super::keccak_rounds::KeccakRounds;
use super::mldsa::{Ball, Hints, K, Response, T1, UseHint};
use super::modq::{Intt, L, N, Ntt, Row};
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
const PREFIX: [u8; 9] = *b"\x00\x07coin-tx";

/// The parts of the four hashes: the key's, the message's, the challenge's sampling, the challenge's own.
const HASHES: [&[usize]; 4] = [
    &[32, KEY - 32],
    &[64, PREFIX.len(), 64],
    &[64],
    &[64, K * N / 2],
];

/// The kinds, as [`Signature::part`] names them: a row of the matrix times the response, the permutations'
/// pieces, the transform and its inverse, an entry's sampling, the hints' use, the response's unpacking, the
/// hints', the challenge's sampling, the key's unpacking; the hashes' packings follow.
#[rustfmt::skip]
const ROW: usize = 0;
const ROUNDS: usize = 1;
const NTT: usize = 2;
const INTT: usize = 3;
const SAMPLE: usize = 4;
const USE: usize = 5;
const RESPONSE: usize = 6;
const HINTS: usize = 7;
const BALL: usize = 8;
const KEYS: usize = 9;
const PACK: usize = 10;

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

/// What `gadget` puts out.
fn run<G: Gadget + Sync + Copy>(kind: &Circuit, gadget: &G) -> G::Output {
    G::decode_output(kind.output_words(G::witness(kind, 0, &[*gadget], gadget).z()))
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
            (Ntt::circuit(), log(L + 1 + K)),
            (Intt::circuit(), log(K)),
            (Sample::circuit(), log(K * L)),
            (UseHint::circuit(), log(K * N / 64)),
            (Response::circuit(), log(L * N / 16)),
            (Hints::circuit(), 0),
            (Ball::circuit(), 0),
            (T1::circuit(), log(K)),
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
            copy: entry,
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
        links.extend(
            digest(2)
                .enumerate()
                .map(|(lane, word)| equal(word, self.input(BALL, 0, lane))),
        );
        links.push(fixed(self.output(BALL, 0, N), 0));

        // The transforms take the response, the challenge, then the key.
        for copy in 0..L * N / 16 {
            let (poly, first) = (copy / 16, 16 * (copy % 16));
            links.extend((0..16).map(|at| {
                equal(
                    self.output(RESPONSE, copy, at),
                    self.input(NTT, poly, first + at),
                )
            }));
            links.push(fixed(self.output(RESPONSE, copy, 16), 0));
        }
        links.extend((0..N).map(|at| equal(self.output(BALL, 0, at), self.input(NTT, L, at))));
        for row in 0..K {
            links.extend(
                (0..40).map(|word| equal(t1.start + 40 * row + word, self.input(KEYS, row, word))),
            );
            links.extend(
                (0..N)
                    .map(|at| equal(self.output(KEYS, row, at), self.input(NTT, L + 1 + row, at))),
            );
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
        for row in 0..K {
            for at in 0..N {
                let copy = N * row + at;
                for column in 0..L {
                    let entry = expand::words_at(&self.entry(L * row + column)).1.start;
                    links.push(equal(entry + at, self.input(ROW, copy, column)));
                    links.push(equal(
                        self.output(NTT, column, at),
                        self.input(ROW, copy, L + column),
                    ));
                }
                links.push(equal(self.output(NTT, L, at), self.input(ROW, copy, 2 * L)));
                links.push(equal(
                    self.output(NTT, L + 1 + row, at),
                    self.input(ROW, copy, 2 * L + 1),
                ));
                links.push(equal(self.output(ROW, copy, 0), self.input(INTT, row, at)));
                // Back from the transform, the hints are used on it.
                links.push(equal(
                    self.output(INTT, row, at),
                    self.input(USE, 4 * row + at / 64, at % 64),
                ));
            }
        }
        links.push(fixed(self.output(HINTS, 0, 4 * K), 0));
        for copy in 0..4 * K {
            links.push(equal(
                self.output(HINTS, 0, copy),
                self.input(USE, copy, 64),
            ));
            links.extend((0..4).map(|at| {
                equal(
                    self.output(USE, copy, at),
                    hashes[3].part(1).start + 4 * copy + at,
                )
            }));
        }
        links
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

        // The matrix.
        let (mut rounds, mut samples, mut matrix) = (Vec::new(), Vec::new(), Vec::new());
        for entry in 0..K * L {
            let (of, sample) =
                expand::rows(kind(ROUNDS), seed, (entry / L) as u8, (entry % L) as u8);
            rounds.extend(of);
            matrix.push(run(kind(SAMPLE), &sample).0);
            samples.push(sample);
        }

        // The hashes, in order.
        let mut packs = Vec::new();
        let mut hash = |message: Vec<Vec<u8>>| {
            let (of, input, out) = sponge::rows_plain(kind(ROUNDS), HASHES[packs.len()], &message);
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
        let ball = Ball(hash(vec![challenge.to_vec()]));

        // The response, the challenge and the key through the transform.
        let responses: Vec<Response> = response
            .chunks(40)
            .map(|packed| Response(core::array::from_fn(|lane| lanes(packed)[lane])))
            .collect();
        let keys: Vec<T1> = key[32..]
            .chunks(320)
            .map(|packed| T1(core::array::from_fn(|lane| lanes(packed)[lane])))
            .collect();
        let unpacked: Vec<[u64; 16]> = responses
            .iter()
            .map(|packed| run(kind(RESPONSE), packed).0)
            .collect();
        let mut ntts: Vec<Ntt> = unpacked
            .chunks(16)
            .map(|poly| Ntt(core::array::from_fn(|at| poly[at / 16][at % 16])))
            .collect();
        ntts.push(Ntt(run(kind(BALL), &ball).0));
        ntts.extend(keys.iter().map(|packed| Ntt(run(kind(KEYS), packed))));
        let hat: Vec<[u64; N]> = ntts.iter().map(|poly| run(kind(NTT), poly)).collect();

        // `A z - c t`, back from the transform, and the hints used on it.
        let rows: Vec<Row> = (0..K * N)
            .map(|copy| {
                let (row, at) = (copy / N, copy % N);
                Row {
                    a: core::array::from_fn(|column| matrix[L * row + column][at]),
                    z: core::array::from_fn(|column| hat[column][at]),
                    c: hat[L][at],
                    t: hat[L + 1 + row][at],
                }
            })
            .collect();
        let products: Vec<u64> = rows.iter().map(|row| run(kind(ROW), row)).collect();
        let intts: Vec<Intt> = products
            .chunks(N)
            .map(|poly| Intt(core::array::from_fn(|at| poly[at])))
            .collect();
        let hints = Hints(core::array::from_fn(|at| hints[at]));
        let hint = run(kind(HINTS), &hints).0;
        let uses: Vec<UseHint> = intts
            .iter()
            .enumerate()
            .flat_map(|(row, poly)| {
                let w = run(kind(INTT), poly);
                (0..4).map(move |part| UseHint {
                    w: core::array::from_fn(|at| w[64 * part + at]),
                    hints: hint[row][part],
                })
            })
            .collect();
        let w1: Vec<u8> = uses
            .iter()
            .flat_map(|copy| run(kind(USE), copy))
            .flat_map(u64::to_le_bytes)
            .collect();
        let _ = hash(vec![bytes(&of_message), w1]);

        let copies = |kind: usize| self.part(kind).log_copies();
        let mut kinds = vec![
            Row::witness(kind(ROW), copies(ROW), &rows, &rows[0]),
            KeccakRounds::witness(kind(ROUNDS), copies(ROUNDS), &rounds, &rounds[0]),
            Ntt::witness(kind(NTT), copies(NTT), &ntts, &ntts[0]),
            Intt::witness(kind(INTT), copies(INTT), &intts, &intts[0]),
            Sample::witness(kind(SAMPLE), copies(SAMPLE), &samples, &samples[0]),
            UseHint::witness(kind(USE), copies(USE), &uses, &uses[0]),
            Response::witness(kind(RESPONSE), copies(RESPONSE), &responses, &responses[0]),
            Hints::witness(kind(HINTS), 0, &[hints], &hints),
            Ball::witness(kind(BALL), 0, &[ball], &ball),
            T1::witness(kind(KEYS), copies(KEYS), &keys, &keys[0]),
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

//! The product sumcheck's first rounds over one large composite instance, without its tables.
//!
//! A table holds a field value for every bit of an instance, and a payment is one instance of hundreds of
//! millions of bits. But its weights are few distinct things: a kind's own weights times each copy's, the
//! equality weights past the kinds, and the words that are public or linked. And its witness is bits. So the
//! first [`EARLY`] rounds never make the tables. A prefix fixes the variables of those rounds, and one pass sums
//! each prefix's weights over the set bits of every prefix's witness, which gives all of the rounds. Prefixes
//! that lie in copies of one kind read the same weights but for a factor each, so those are summed once for all
//! of them. A second pass, the challenges known, writes both tables with those rounds bound. The proof is the
//! same.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use p3_binary_field::{Poly64, fold_rows};
use p3_field::PrimeCharacteristicRing;
use p3_maybe_rayon::prelude::*;
use p3_multilinear_util::poly::Poly;

use super::sumcheck::ProductSumcheck;
use super::verifier::eq_at;
use crate::Challenge;
use crate::circuit::Circuit;
use crate::point::QuirkyPoint;
use crate::skip::{K_SKIP, SKIP_SIZE};

/// Rounds done without the tables.
pub(crate) const EARLY: usize = 7;

/// Prefixes, one for each value of the variables those rounds bind.
const PREFIXES: usize = 1 << EARLY;

/// Bits of a prefix a thread takes at once, at most.
const CHUNK: usize = 1 << 12;

/// The copies of one kind, or the bits past the kinds: where they lie, and what each bit of each weighs.
struct Kind {
    /// The first copy's first bit.
    start: usize,
    /// The bit past the last copy's.
    end: usize,
    /// Each copy's weight.
    copies: Vec<Challenge>,
    /// The weights of a copy's bits, by which its own is taken; as many as a chunk's or more.
    table: Vec<Challenge>,
}

/// A word that is public or linked.
struct Word {
    /// Its place within its prefix.
    place: usize,
    /// Its prefix.
    prefix: usize,
    /// What it weighs as a public word, and as a linked one.
    weights: [Challenge; 2],
}

/// The sum of the `weights` of the bits set of `word`, a word of weights of its own: [`add_set`] for one.
pub(super) fn set(word: u64, weights: &[Challenge]) -> Challenge {
    let sum = (weights.iter().enumerate()).fold([0; 5], |sum, (bit, weight)| {
        let (mask, weight) = ((word >> bit & 1).wrapping_neg(), weight.coefficients());
        core::array::from_fn(|at| sum[at] ^ weight[at].to_bits() & mask)
    });
    Challenge::new(sum.map(Poly64::new))
}

/// Adds to each sum the `weights` of the bits set of its word. Every bit is read and every weight added, masked: the
/// words are a witness, a spender's secrets among them, so neither the time nor what is read may follow their bits.
pub(super) fn add_set<'a>(
    sums: &mut [Challenge],
    words: impl Iterator<Item = &'a u64>,
    weights: &[Challenge; SKIP_SIZE],
) {
    // The weights by their coordinates, which many bits are masked in at once.
    let mut columns = [[0; SKIP_SIZE]; 5];
    for (bit, weight) in weights.iter().enumerate() {
        for (column, coordinate) in columns.iter_mut().zip(weight.coefficients()) {
            column[bit] = coordinate.to_bits();
        }
    }
    for (sum, &word) in sums.iter_mut().zip(words) {
        *sum += Challenge::new(columns.each_ref().map(|column| {
            let bits = column.iter().enumerate();
            Poly64::new(bits.fold(0, |sum, (bit, weight)| {
                sum ^ (weight & (word >> bit & 1).wrapping_neg())
            }))
        }));
    }
}

/// The weights of an instance, made on demand, and its first rounds.
pub(crate) struct Early<'a> {
    /// The witness.
    z: &'a [u64],
    /// Bits of a prefix taken at once: a chunk lies in one copy of one kind.
    chunk: usize,
    /// The kinds in order of their bits, from the instance's first to its last.
    kinds: Vec<Kind>,
    /// The Lagrange weights of the public words' and of the links' point.
    skips: [Vec<Challenge>; 2],
    /// The words that are public or linked, by their place within a prefix.
    words: Vec<Word>,
    /// The constant's bit and what is added there.
    constant: (usize, Challenge),
    /// The sum of prefix `b`'s weights over the set bits of prefix `c`, at `b << EARLY | c`.
    sums: Vec<Challenge>,
}

impl<'a> Early<'a> {
    /// The weights of `circuit` at the claims' `point` under `alpha`, and the first pass over `z`.
    ///
    /// `skips` are the Lagrange weights of the point, the public words and the links; `words` each public or
    /// linked word with its two weights.
    pub(crate) fn new(
        circuit: &Circuit,
        z: &'a [u64],
        point: &QuirkyPoint,
        alpha: Challenge,
        [skip, public, linked]: [Vec<Challenge>; 3],
        words: impl IntoIterator<Item = (usize, [Challenge; 2])>,
    ) -> Self {
        let (alpha_sq, k_log) = (alpha.square(), circuit.k_log());
        let inner = &point.rest[point.rest.len() - (k_log - K_SKIP)..];
        // A chunk is no longer than any kind's copies together, all of which lie at a multiple of their length.
        let len = (SKIP_SIZE * z.len()) >> EARLY;
        let least = circuit
            .parts()
            .iter()
            .map(|part| part.kind().k_log() + part.log_copies())
            .min();
        let chunk = least.map_or(len, |log| len.min(1 << log)).min(CHUNK);
        // The copies from bit `start`, each of the bits `own` weighs. A copy shorter than a chunk is taken with
        // those beside it.
        let kind = |start: usize, end: usize, own: Vec<Challenge>| {
            let log = own.len().max(chunk).ilog2() as usize;
            let (high, beside) = inner[..k_log - own.len().ilog2() as usize].split_at(k_log - log);
            let (high, beside) = (
                Poly::new_from_point(high, Challenge::ONE),
                Poly::new_from_point(beside, Challenge::ONE),
            );
            Kind {
                start,
                end,
                copies: high.as_slice()[start >> log..end >> log].to_vec(),
                table: (beside.as_slice().iter())
                    .flat_map(|&e| own.iter().map(move |&t| e * t))
                    .collect(),
            }
        };
        // Past the kinds and between them a bit is its own column alone.
        let alone = || skip.iter().map(|&l| alpha_sq * l).collect();
        let (mut kinds, mut start, mut constant) = (Vec::new(), 0, Challenge::ZERO);
        for part in circuit.parts() {
            let first = 64 * part.first_word();
            if start < first {
                kinds.push(kind(start, first, alone()));
            }
            // A copy's rows weigh as the kind's own low variables, times the copy's at the high ones.
            let of = part.kind();
            let u = point.eq_weights(of.k_log() - K_SKIP);
            let (mut table, mut adj) = (
                Challenge::zero_vec(u.len()),
                Challenge::zero_vec(of.num_gates()),
            );
            let own = of.walk(Challenge::ONE, alpha, &u, &mut table, &mut adj, false);
            table
                .iter_mut()
                .zip(&u)
                .for_each(|(t, &u)| *t += alpha_sq * u);
            let end = first + (1 << (of.k_log() + part.log_copies()));
            // Copies taken together weigh, in sum, what the bits they share do.
            let made = kind(first, end, table);
            constant += own * made.copies.iter().copied().sum::<Challenge>();
            kinds.push(made);
            start = end;
        }
        if start < 1 << k_log {
            kinds.push(kind(start, 1 << k_log, alone()));
        }
        // The constant reads its own row once, and is pinned at `alpha^3`.
        let at = circuit.const_pos();
        let eq = eq_at(inner, at / SKIP_SIZE) * skip[at % SKIP_SIZE];
        constant += (Challenge::ONE + alpha) * eq + alpha_sq * alpha;

        let mut words: Vec<Word> = words
            .into_iter()
            .map(|(word, weights)| Word {
                place: word % (len / SKIP_SIZE),
                prefix: word / (len / SKIP_SIZE),
                weights,
            })
            .collect();
        words.sort_unstable_by_key(|word| (word.place, word.prefix));
        let mut early = Self {
            z,
            chunk,
            kinds,
            skips: [public, linked],
            words,
            constant: (at, constant),
            sums: Vec::new(),
        };
        early.sums = early.sum();
        early
    }

    /// Bits of a prefix, and of a table once the early rounds are bound.
    fn len(&self) -> usize {
        (SKIP_SIZE * self.z.len()) >> EARLY
    }

    /// Where the weights of the chunk from bit `at` stand, a kind and a place in its table, and the factor they
    /// are taken by.
    fn source(&self, at: usize) -> ((usize, usize), Challenge) {
        let which = self.kinds.partition_point(|kind| kind.end <= at);
        let Kind {
            start,
            copies,
            table,
            ..
        } = &self.kinds[which];
        let at = at - start;
        ((which, at % table.len()), copies[at / table.len()])
    }

    /// The public and linked words of chunk `chunk` of every prefix.
    fn words(&self, chunk: usize) -> &[Word] {
        let from = |chunk: usize| {
            (self.words).partition_point(|word| SKIP_SIZE * word.place < chunk * self.chunk)
        };
        &self.words[from(chunk)..from(chunk + 1)]
    }

    /// For each prefix, the sum of `weights` over the bits set of the words from bit `at` of it.
    fn over(&self, at: usize, weights: &[Challenge]) -> Vec<Challenge> {
        let mut sums = Challenge::zero_vec(PREFIXES);
        for (weights, word) in weights.as_chunks().0.iter().zip(at / SKIP_SIZE..) {
            let of = self.z[word..].iter().step_by(self.len() / SKIP_SIZE);
            add_set(&mut sums, of, weights);
        }
        sums
    }

    /// The first pass: every prefix's weights summed over every prefix's set bits.
    fn sum(&self) -> Vec<Challenge> {
        let mut sums = (0..self.len() / self.chunk)
            .into_par_iter()
            .par_fold_reduce(
                || Challenge::zero_vec(PREFIXES * PREFIXES),
                |mut sums, chunk| {
                    let (at, mut made) = (chunk * self.chunk, BTreeMap::new());
                    for (prefix, sums) in sums.chunks_exact_mut(PREFIXES).enumerate() {
                        let ((kind, from), factor) = self.source(prefix * self.len() + at);
                        let over = made.entry((kind, from)).or_insert_with(|| {
                            self.over(at, &self.kinds[kind].table[from..][..self.chunk])
                        });
                        (sums.iter_mut().zip(over)).for_each(|(sum, over)| *sum += factor * *over);
                    }
                    for same in self.words(chunk).chunk_by(|a, b| a.place == b.place) {
                        let [public, linked] = (self.skips.each_ref())
                            .map(|skip| self.over(SKIP_SIZE * same[0].place, skip));
                        for &Word {
                            prefix,
                            weights: [p, l],
                            ..
                        } in same
                        {
                            let sums = &mut sums[prefix * PREFIXES..][..PREFIXES];
                            for ((sum, &public), &linked) in
                                sums.iter_mut().zip(&public).zip(&linked)
                            {
                                *sum += p * public + l * linked;
                            }
                        }
                    }
                    sums
                },
                |mut x, y| {
                    x.iter_mut().zip(&y).for_each(|(x, &y)| *x += y);
                    x
                },
            );
        let (at, constant) = self.constant;
        let (prefix, at) = (at / self.len(), at % self.len());
        let mut weights = [Challenge::ZERO; SKIP_SIZE];
        weights[at % SKIP_SIZE] = constant;
        let of = self.z[at / SKIP_SIZE..]
            .iter()
            .step_by(self.len() / SKIP_SIZE);
        add_set(&mut sums[prefix * PREFIXES..][..PREFIXES], of, &weights);
        sums
    }

    /// The whole sum.
    pub(crate) fn claim(&self) -> Challenge {
        (0..PREFIXES)
            .map(|prefix| self.sums[prefix << EARLY | prefix])
            .sum()
    }

    /// The round's `(q(1), q(inf))` after the challenges `bound`, fewer than [`EARLY`].
    pub(crate) fn round(&self, bound: &[Challenge]) -> (Challenge, Challenge) {
        // A prefix is the variables bound, the round's own, and those still free, which the two sides share.
        let eq = Poly::new_from_point(bound, Challenge::ONE);
        let free = EARLY - bound.len() - 1;
        let at =
            |bound: usize, own: usize, free_bits: usize| (bound << 1 | own) << free | free_bits;
        let (mut one, mut inf) = (Challenge::ZERO, Challenge::ZERO);
        for (b, &eb) in eq.as_slice().iter().enumerate() {
            for (c, &ec) in eq.as_slice().iter().enumerate() {
                let (mut ones, mut all) = (Challenge::ZERO, Challenge::ZERO);
                for rest in 0..1 << free {
                    ones += self.sums[at(b, 1, rest) << EARLY | at(c, 1, rest)];
                    all += (0..4)
                        .map(|own| self.sums[at(b, own & 1, rest) << EARLY | at(c, own >> 1, rest)])
                        .sum::<Challenge>();
                }
                one += eb * ec * ones;
                inf += eb * ec * all;
            }
        }
        (one, inf)
    }

    /// The second pass: both tables with the [`EARLY`] challenges `bound`.
    pub(crate) fn tables(&self, bound: &[Challenge]) -> ProductSumcheck {
        let eq = Poly::new_from_point(bound, Challenge::ONE);
        let mut comb = Challenge::zero_vec(self.len());
        comb.par_chunks_exact_mut(self.chunk)
            .enumerate()
            .for_each(|(chunk, comb)| {
                let (at, mut factors) = (chunk * self.chunk, BTreeMap::new());
                for (prefix, &e) in eq.as_slice().iter().enumerate() {
                    let (source, factor) = self.source(prefix * self.len() + at);
                    *factors.entry(source).or_insert(Challenge::ZERO) += e * factor;
                }
                for ((kind, from), factor) in factors {
                    let weights = &self.kinds[kind].table[from..];
                    (comb.iter_mut().zip(weights)).for_each(|(c, &t)| *c += factor * t);
                }
                for word in self.words(chunk) {
                    let [p, l] = word
                        .weights
                        .map(|weight| eq.as_slice()[word.prefix] * weight);
                    let comb = &mut comb[SKIP_SIZE * word.place - at..][..SKIP_SIZE];
                    for ((c, &public), &linked) in
                        comb.iter_mut().zip(&self.skips[0]).zip(&self.skips[1])
                    {
                        *c += p * public + l * linked;
                    }
                }
            });
        let (at, constant) = self.constant;
        comb[at % self.len()] += eq.as_slice()[at / self.len()] * constant;
        let log_len = self.len().ilog2() as usize;
        ProductSumcheck::new(comb, fold_rows(self.z, log_len, self.len(), eq.as_slice()))
    }
}

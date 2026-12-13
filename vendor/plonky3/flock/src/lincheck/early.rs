//! The product sumcheck's first rounds over one large composite instance, without its tables.
//!
//! A table holds a field value for every bit of an instance, and a payment is one instance of hundreds of
//! millions of bits. But its weights are few distinct things: a kind's own weights times each copy's, the
//! equality weights past the kinds, and the words that are public or linked. And its witness is bits. So the
//! first [`EARLY`] rounds read the weights as they are made and never keep them: one pass sums each sixteenth
//! of the weights over the set bits of each sixteenth of the witness, which gives every one of those rounds;
//! a second pass, the challenges known, writes both tables a sixteenth the size. The proof is the same.

use alloc::vec::Vec;

use p3_field::PrimeCharacteristicRing;
use p3_maybe_rayon::prelude::*;
use p3_multilinear_util::poly::Poly;

use super::sumcheck::ProductSumcheck;
use crate::Challenge;
use crate::circuit::Circuit;
use crate::point::QuirkyPoint;
use crate::skip::{K_SKIP, SKIP_SIZE};

/// Rounds done without the tables.
pub(crate) const EARLY: usize = 4;

/// Bits of a table a thread makes at once.
const CHUNK: usize = 1 << 12;

/// The copies of one kind: where they start, and what each bit of each weighs.
struct Kind {
    /// The first copy's first bit, and the bit past the last copy's.
    bits: core::ops::Range<usize>,
    /// Bits of a copy, as a power of two.
    k_log: usize,
    /// Each copy's weight.
    copies: Vec<Challenge>,
    /// A copy's column weights of `A_0 + alpha B_0 + alpha^2 I`.
    table: Vec<Challenge>,
}

/// The weights of an instance, made on demand, and its first rounds.
pub(crate) struct Early<'a> {
    /// The witness.
    z: &'a [u64],
    /// The kinds, in order of their bits, from the instance's first.
    kinds: Vec<Kind>,
    /// The equality weights of a word's high and low variables, for the bits past the kinds.
    past: [Vec<Challenge>; 2],
    /// What an equality weight is taken by: `alpha^2`.
    alpha_sq: Challenge,
    /// The Lagrange weights of the claims' point, of the public words' and of the links'.
    skips: [Vec<Challenge>; 3],
    /// The words that are public or linked, in order, with their two weights.
    words: Vec<(usize, [Challenge; 2])>,
    /// The constant's bit and what is added there.
    constant: (usize, Challenge),
    /// The sum of prefix `b`'s weights over the set bits of prefix `c`, at `b << EARLY | c`.
    sums: Vec<Challenge>,
}

impl<'a> Early<'a> {
    /// The weights of `circuit` at the claims' `point` under `alpha`, and the first pass over `z`.
    ///
    /// `skips` are the Lagrange weights of the point, the public words and the links; `words` each public or
    /// linked word with its two weights, in order.
    pub(crate) fn new(
        circuit: &Circuit,
        z: &'a [u64],
        point: &QuirkyPoint,
        alpha: Challenge,
        skips: [Vec<Challenge>; 3],
        words: Vec<(usize, [Challenge; 2])>,
    ) -> Self {
        let (alpha_sq, vars) = (alpha.square(), circuit.k_log() - K_SKIP);
        let inner = &point.rest[point.rest.len() - vars..];
        let (mut kinds, mut start, mut constant) = (Vec::new(), 0, Challenge::ZERO);
        for part in circuit.parts() {
            let (kind, k_log) = (part.kind(), part.kind().k_log());
            // A copy's rows weigh as the kind's own low variables, times the copy's at the high ones.
            let u = point.eq_weights(k_log - K_SKIP);
            let (mut table, mut adj) = (
                Challenge::zero_vec(u.len()),
                Challenge::zero_vec(kind.num_gates()),
            );
            let own = kind.walk(Challenge::ONE, alpha, &u, &mut table, &mut adj, false);
            table
                .iter_mut()
                .zip(&u)
                .for_each(|(t, &u)| *t += alpha_sq * u);
            let high = Poly::new_from_point(&inner[..vars + K_SKIP - k_log], Challenge::ONE);
            let copies = high.as_slice()[start >> k_log..][..1 << part.log_copies()].to_vec();
            constant += own * copies.iter().copied().sum::<Challenge>();
            let bits = start..start + (1 << (k_log + part.log_copies()));
            start = bits.end;
            kinds.push(Kind {
                bits,
                k_log,
                copies,
                table,
            });
        }
        let low = vars / 2;
        let table = |point: &[Challenge]| {
            Poly::new_from_point(point, Challenge::ONE)
                .as_slice()
                .to_vec()
        };
        let past = [table(&inner[..vars - low]), table(&inner[vars - low..])];
        // The constant reads its own row once, and is pinned at `alpha^3`.
        let at = circuit.const_pos();
        let word = at / SKIP_SIZE;
        let eq = past[0][word >> low] * past[1][word & ((1 << low) - 1)] * skips[0][at % SKIP_SIZE];
        constant += (Challenge::ONE + alpha) * eq + alpha_sq * alpha;
        let mut early = Self {
            z,
            kinds,
            past,
            alpha_sq,
            skips,
            words,
            constant: (at, constant),
            sums: Vec::new(),
        };
        early.sums = early.sum();
        early
    }

    /// Bits of a table once the early rounds are bound.
    fn len(&self) -> usize {
        (SKIP_SIZE * self.z.len()) >> EARLY
    }

    /// The weights of the bits from `start`, whole words.
    fn fill(&self, start: usize, out: &mut [Challenge]) {
        let (end, low) = (start + out.len(), self.past[1].len());
        let mut at = start;
        while at < end {
            let run;
            if let Some(kind) = self
                .kinds
                .get(self.kinds.partition_point(|kind| kind.bits.end <= at))
            {
                let (copy, bit) = (
                    (at - kind.bits.start) >> kind.k_log,
                    (at - kind.bits.start) % (1 << kind.k_log),
                );
                run = (end - at).min((1 << kind.k_log) - bit);
                let weight = kind.copies[copy];
                out[at - start..][..run]
                    .iter_mut()
                    .zip(&kind.table[bit..])
                    .for_each(|(o, &t)| *o = weight * t);
            } else {
                run = end - at;
                for (word, out) in
                    (at / SKIP_SIZE..).zip(out[at - start..].chunks_exact_mut(SKIP_SIZE))
                {
                    let eq = self.alpha_sq * self.past[0][word / low] * self.past[1][word % low];
                    out.iter_mut()
                        .zip(&self.skips[0])
                        .for_each(|(o, &l)| *o = eq * l);
                }
            }
            at += run;
        }
        let first = self
            .words
            .partition_point(|&(word, _)| SKIP_SIZE * word < start);
        for &(word, [public, linked]) in self.words[first..]
            .iter()
            .take_while(|&&(word, _)| SKIP_SIZE * word < end)
        {
            let out = &mut out[SKIP_SIZE * word - start..][..SKIP_SIZE];
            for ((o, &p), &l) in out.iter_mut().zip(&self.skips[1]).zip(&self.skips[2]) {
                *o += public * p + linked * l;
            }
        }
        if (start..end).contains(&self.constant.0) {
            out[self.constant.0 - start] += self.constant.1;
        }
    }

    /// The weights of chunk `chunk` under every prefix, one prefix after another, and for each of the chunk's
    /// bits the prefixes whose witness bit is set.
    fn rows(&self, chunk: usize, weights: &mut [Challenge], set: &mut [u16]) {
        let size = set.len();
        set.fill(0);
        for (prefix, weights) in weights.chunks_exact_mut(size).enumerate() {
            let start = prefix * self.len() + chunk * size;
            self.fill(start, weights);
            for (set, &word) in set
                .chunks_exact_mut(SKIP_SIZE)
                .zip(&self.z[start / SKIP_SIZE..])
            {
                set.iter_mut()
                    .enumerate()
                    .for_each(|(bit, set)| *set |= ((word >> bit & 1) as u16) << prefix);
            }
        }
    }

    /// The buffers [`Self::rows`] fills, and how many chunks there are.
    fn chunks(
        &self,
    ) -> (
        usize,
        impl Fn() -> (Vec<Challenge>, Vec<u16>) + Sync + Send + use<>,
    ) {
        let size = CHUNK.min(self.len());
        (self.len() / size, move || {
            (Challenge::zero_vec(size << EARLY), alloc::vec![0; size])
        })
    }

    /// The first pass: every prefix's weights summed over every prefix's set bits.
    fn sum(&self) -> Vec<Challenge> {
        let (chunks, buffers) = self.chunks();
        let zero = || Challenge::zero_vec(1 << (2 * EARLY));
        (0..chunks)
            .into_par_iter()
            .map_init(buffers, |(weights, set), chunk| {
                self.rows(chunk, weights, set);
                let mut sums = zero();
                for (prefix, weights) in weights.chunks_exact(set.len()).enumerate() {
                    for (&weight, &set) in weights.iter().zip(set.iter()) {
                        let mut left = set;
                        while left != 0 {
                            sums[prefix << EARLY | left.trailing_zeros() as usize] += weight;
                            left &= left - 1;
                        }
                    }
                }
                sums
            })
            .reduce(zero, |mut x, y| {
                x.iter_mut().zip(&y).for_each(|(x, &y)| *x += y);
                x
            })
    }

    /// The whole sum.
    pub(crate) fn claim(&self) -> Challenge {
        (0..1 << EARLY)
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
        // The witness under the prefixes whose bit is set: the sum of their weights.
        let mut of_set = Challenge::zero_vec(1 << (1 << EARLY));
        for set in 1..of_set.len() {
            of_set[set] = of_set[set & (set - 1)] + eq.as_slice()[set.trailing_zeros() as usize];
        }
        let (mut comb, mut z) = (
            Challenge::zero_vec(self.len()),
            Challenge::zero_vec(self.len()),
        );
        let (_, buffers) = self.chunks();
        let size = CHUNK.min(self.len());
        comb.par_chunks_exact_mut(size)
            .zip(z.par_chunks_exact_mut(size))
            .enumerate()
            .for_each_init(buffers, |(weights, set), (chunk, (comb, z))| {
                self.rows(chunk, weights, set);
                for (weights, &e) in weights.chunks_exact(size).zip(eq.as_slice()) {
                    comb.iter_mut().zip(weights).for_each(|(c, &w)| *c += e * w);
                }
                z.iter_mut()
                    .zip(set.iter())
                    .for_each(|(z, &set)| *z = of_set[set as usize]);
            });
        ProductSumcheck::new(comb, z)
    }
}

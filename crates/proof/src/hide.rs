//! Zero knowledge for the spend proof (spec: "Transaction and spend circuit"; the design and why it hides:
//! `docs/zero-knowledge.md`). The trace is one multilinear polynomial, committed and opened through Plonky3's hiding
//! WHIR and so seen only at the points asked for. Its last rows are random. A zerocheck shows the constraints on
//! the rows before them and ends in every column's value at one row point; a second sumcheck carries those to one
//! opening. Both sumchecks are masked by polynomials that sit in the same commitment.
//!
//! Designed and built here from published parts, and not yet reviewed by anyone else.

use crate::spend::{SPARE, Spend};
use crate::{BITS, Challenger, EF, F, FOLD, Mmcs, POW, RATE, Sponge, challenger};
use p3_air::{Air, AirBuilder, RowWindow};
use p3_challenger::{CanObserve, FieldChallenger};
use p3_commit::MultilinearPcs;
use p3_dft::Radix2DFTSmallBatch;
use p3_field::{BasedVectorSpace, ExtensionField, Field, PrimeCharacteristicRing};
use p3_keccak::KeccakF;
use p3_matrix::dense::RowMajorMatrix;
use p3_multilinear_util::point::Point;
use p3_multilinear_util::poly::Poly;
use p3_symmetric::{CompressionFunctionFromHasher, SerializingHasher};
use p3_whir::{
    FoldingFactor, HidingWhirPcs, ProtocolParameters, SecurityAssumption, ZkParameters, ZkWhirConfig, ZkWhirProof,
};
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};
use serde::{Deserialize, Serialize};
use std::hint::black_box;
use std::iter::repeat_n;
use std::num::NonZero;
use std::thread;

/// Columns of the committed table, as the log of their number: the least power of two that holds the trace's.
const COLUMNS: usize = 12;
/// The degree of a zerocheck round in its variable: the constraints' and one for the weight.
const DEGREE: usize = 4;
/// Variables of one mask, of which a sumcheck sets as many as its rounds' degree to its challenge.
const FREE: usize = 4;
/// Rows the masks take, the table's last, as the log of their number; the spare rows before them are the random
/// rows.
const MASKED: usize = 8;
/// Bits of a mask's number.
const NUMBER: usize = 5;
/// The mask of the second sumcheck's first round: the zerocheck's masks come before it.
const SECOND: usize = 16;
/// Columns the masks take, the table's last, which no constraint reads: so what a sumcheck sums never depends on
/// its masks.
const UNREAD: usize = 1 << (3 + NUMBER + FREE - MASKED);

type Pcs = HidingWhirPcs<EF, F, Radix2DFTSmallBatch<F>, Mmcs, Challenger, StdRng>;

/// A proof that a trace meets the spend's constraints, which shows nothing else of the trace.
#[derive(Serialize, Deserialize)]
pub struct Proof {
    commitment: <Mmcs as p3_commit::Mmcs<F>>::Commitment,
    zero: Sumcheck,
    values: Vec<EF>,
    nexts: Vec<EF>,
    join: Sumcheck,
    opening: ZkWhirProof<F, EF, Mmcs>,
}

/// A masked sumcheck as sent: the sum of its mask, and each round's polynomial at 0, 1 and on to its degree.
#[derive(Serialize, Deserialize)]
struct Sumcheck {
    mask: EF,
    rounds: Vec<Vec<EF>>,
}

impl Sumcheck {
    /// The point, the claim left at it and the mask's weight, if the rounds lead there from `sum`.
    fn check(&self, sum: EF, n: usize, degree: usize, challenger: &mut Challenger) -> Option<(Vec<EF>, EF, EF)> {
        (self.rounds.len() == n && self.rounds.iter().all(|round| round.len() == degree + 1)).then_some(())?;
        challenger.observe_algebra_element(self.mask);
        let rho: EF = challenger.sample_algebra_element();
        let (mut claim, mut point) = (sum + rho * self.mask, vec![]);
        for round in &self.rounds {
            (round[0] + round[1] == claim).then_some(())?;
            challenger.observe_algebra_slice(round);
            point.push(challenger.sample_algebra_element());
            claim = interpolate(round, point[point.len() - 1]);
        }
        Some((point, claim, rho))
    }
}

/// The prover's side of a masked sumcheck (Libra's, with a mask that is a sum of one polynomial a variable).
struct Masked<'a> {
    challenger: &'a mut Challenger,
    /// Each variable's mask at 0, 1 and on to the degree.
    masks: Vec<Vec<EF>>,
    rho: EF,
    /// The masks of the rounds done, at their challenges.
    head: EF,
    point: Vec<EF>,
    sent: Sumcheck,
}

impl<'a> Masked<'a> {
    fn new(challenger: &'a mut Challenger, masks: Vec<Vec<EF>>) -> Self {
        let mask = total(&masks);
        challenger.observe_algebra_element(mask);
        let rho = challenger.sample_algebra_element();
        Masked { challenger, masks, rho, head: EF::ZERO, point: vec![], sent: Sumcheck { mask, rounds: vec![] } }
    }

    /// What the masks add to the round's polynomial at 0, 1 and on: the round's own mask, those of the rounds done
    /// at their challenges, and half the two ends of each to come, over what is left of the cube.
    fn term(&self) -> Vec<EF> {
        let round = self.point.len();
        let tail: EF = self.masks[round + 1..].iter().map(|mask| mask[0] + mask[1]).sum();
        let scale = self.rho * EF::TWO.exp_u64((self.masks.len() - 1 - round) as u64);
        self.masks[round].iter().map(|&mask| scale * (mask + self.head + tail.halve())).collect()
    }

    /// Takes the round's challenge.
    fn bind(&mut self, r: EF) {
        self.head += interpolate(&self.masks[self.point.len()], r);
        self.point.push(r);
    }

    /// Sends a round whose unmasked polynomial is `sums` at 0, 1 and on, and gives the challenge.
    fn round(&mut self, mut sums: Vec<EF>) -> EF {
        sums.iter_mut().zip(self.term()).for_each(|(sum, term)| *sum += term);
        self.challenger.observe_algebra_slice(&sums);
        let r = self.challenger.sample_algebra_element();
        self.bind(r);
        self.sent.rounds.push(sums);
        r
    }
}

/// The sum over the cube of the masks, each of its own variable.
fn total(masks: &[Vec<EF>]) -> EF {
    masks.iter().map(|mask| mask[0] + mask[1]).sum::<EF>() * EF::TWO.exp_u64(masks.len() as u64 - 1)
}

/// The polynomial that is `values` at 0, 1 and on, at `r`.
fn interpolate(values: &[EF], r: EF) -> EF {
    let terms = values.iter().enumerate().map(|(i, &value)| {
        let others = (0..values.len()).filter(|&j| j != i);
        others.fold(value, |term, j| term * (r - EF::from_usize(j)) * (F::from_usize(i) - F::from_usize(j)).inverse())
    });
    terms.sum()
}

/// The weight of each row at `point`, whose first variable is the row's top bit.
fn eq(point: &[EF]) -> Vec<EF> {
    point.iter().fold(vec![EF::ONE], |weights, &p| weights.iter().flat_map(|&w| [w - w * p, w * p]).collect())
}

fn dot<T: Field>(weights: &[EF], values: &[T]) -> EF
where
    EF: ExtensionField<T>,
{
    weights.iter().zip(values).map(|(&weight, &value)| weight * value).sum()
}

/// A table with its first variable set to `r`.
fn mix<T: Field>(values: &[T], r: EF) -> Vec<EF>
where
    EF: ExtensionField<T>,
{
    let (lo, hi) = values.split_at(values.len() / 2);
    lo.iter().zip(hi).map(|(&lo, &hi)| r * (hi - lo) + lo).collect()
}

/// What the zerocheck folds: the trace by rows, the row after its last, the fixed columns by rows, and each row's
/// weight.
struct Tables<T> {
    main: Vec<T>,
    last: Vec<T>,
    fixed: Vec<T>,
    weight: Vec<EF>,
}

/// The tables with their first variable set to `r`. The row after a row is the next of the table, and after the
/// last it is `last`, so the half kept needs only the one row the other half began with.
fn bind<T: Field>(tables: &Tables<T>, r: EF) -> Tables<EF>
where
    EF: ExtensionField<T>,
{
    let middle = &tables.main[tables.main.len() / 2..][..tables.last.len()];
    Tables {
        last: tables.last.iter().zip(middle).map(|(&last, &middle)| r * (last - middle) + middle).collect(),
        main: mix(&tables.main, r),
        fixed: mix(&tables.fixed, r),
        weight: mix::<EF>(&tables.weight, r),
    }
}

/// Sums the constraints of one row, each times its power of the batching challenge.
struct Fold<'a, T> {
    main: RowWindow<'a, T>,
    none: RowWindow<'a, T>,
    /// The fixed columns, then whether the row is the first, the last, and one with a next.
    fixed: &'a [T],
    public: &'a [T],
    powers: &'a [EF],
    sum: EF,
    count: usize,
}

impl<'a, T: Field> AirBuilder for Fold<'a, T>
where
    EF: ExtensionField<T>,
{
    type F = T;
    type Expr = T;
    type Var = T;
    type PreprocessedWindow = RowWindow<'a, T>;
    type MainWindow = RowWindow<'a, T>;
    type PublicVar = T;
    type PeriodicVar = T;

    fn main(&self) -> Self::MainWindow {
        self.main
    }

    fn preprocessed(&self) -> &Self::PreprocessedWindow {
        &self.none
    }

    fn is_first_row(&self) -> T {
        self.fixed[self.fixed.len() - 3]
    }

    fn is_last_row(&self) -> T {
        self.fixed[self.fixed.len() - 2]
    }

    fn is_transition(&self) -> T {
        self.fixed[self.fixed.len() - 1]
    }

    fn assert_zero<I: Into<T>>(&mut self, x: I) {
        if let Some(&power) = self.powers.get(self.count) {
            self.sum += power * x.into();
        }
        self.count += 1;
    }

    fn public_values(&self) -> &[T] {
        self.public
    }

    fn periodic_values(&self) -> &[T] {
        &self.fixed[..self.fixed.len() - 3]
    }
}

/// The constraints' batched sum at a row, its next and its fixed columns, and how many they are.
fn constraints<T: Field>(air: &Spend, rows: [&[T]; 3], public: &[T], powers: &[EF]) -> (EF, usize)
where
    EF: ExtensionField<T>,
{
    let [row, next, fixed] = rows;
    let (main, none) = (RowWindow::from_two_rows(row, next), RowWindow::from_two_rows(&[], &[]));
    let mut fold = Fold { main, none, fixed, public, powers, sum: EF::ZERO, count: 0 };
    air.eval(&mut fold);
    (fold.sum, fold.count)
}

/// The powers of `alpha` the constraints are batched with.
fn powers(air: &Spend, public: &[F], alpha: EF) -> Vec<EF> {
    let (row, fixed) = (vec![F::ZERO; 1 << COLUMNS], fixed(air, 0));
    alpha.powers().take(constraints(air, [&row, &row, &fixed], public, &[]).1).collect()
}

/// The fixed columns at `row`, then whether it is the first row, the last the constraints hold on, and one before.
fn fixed(air: &Spend, row: usize) -> Vec<F> {
    let last = air.rows() - SPARE - 1;
    let mut fixed = air.fixed(row);
    fixed.extend([row == 0, row == last, row < last].map(F::from_bool));
    fixed
}

/// A zerocheck round before its mask: the sum over the rows of weight times constraints, with the first variable at
/// 0, 1 and on to the degree.
fn sums<T: ExtensionField<F>>(air: &Spend, tables: &Tables<T>, public: &[F], powers: &[EF]) -> Vec<EF>
where
    EF: ExtensionField<T>,
{
    let half = tables.weight.len() / 2;
    let (width, fixed) = (tables.last.len(), tables.fixed.len() / (2 * half));
    let public: Vec<T> = public.iter().map(|&value| T::from(value)).collect();
    let row = |table: &[T], width: usize, at: usize| table[at * width..][..width].to_vec();
    let sum = |pair: usize| {
        let (lo, hi) = (tables.weight[pair], tables.weight[pair + half]);
        let mut sums = vec![EF::ZERO; DEGREE + 1];
        if lo.is_zero() && hi.is_zero() {
            return sums;
        }
        let after = if pair + 1 < half { row(&tables.main, width, pair + half + 1) } else { tables.last.clone() };
        let mut at =
            [row(&tables.main, width, pair), row(&tables.main, width, pair + 1), row(&tables.fixed, fixed, pair)];
        let mut to = [row(&tables.main, width, pair + half), after, row(&tables.fixed, fixed, pair + half)];
        for (x, sum) in sums.iter_mut().enumerate() {
            // Each step adds the difference, which takes the place of the far end.
            if x == 1 {
                to.iter_mut().zip(&at).for_each(|(to, at)| to.iter_mut().zip(at).for_each(|(to, &at)| *to -= at));
            }
            if x > 0 {
                at.iter_mut().zip(&to).for_each(|(at, to)| at.iter_mut().zip(to).for_each(|(at, &to)| *at += to));
            }
            let weight = lo + (hi - lo) * F::from_usize(x);
            *sum = weight * constraints(air, [&at[0], &at[1], &at[2]], &public, powers).0;
        }
        sums
    };
    let add = |mut sums: Vec<EF>, more: Vec<EF>| {
        sums.iter_mut().zip(more).for_each(|(sum, more)| *sum += more);
        sums
    };
    let pairs: Vec<usize> = (0..half).collect();
    let threads = thread::available_parallelism().map_or(1, NonZero::get);
    thread::scope(|scope| {
        let work = pairs.chunks(half.div_ceil(threads)).map(|pairs| {
            scope.spawn(move || pairs.iter().fold(vec![EF::ZERO; DEGREE + 1], |sums, &pair| add(sums, sum(pair))))
        });
        let work: Vec<_> = work.collect();
        work.into_iter().fold(vec![EF::ZERO; DEGREE + 1], |sums, work| add(sums, work.join().expect("a worker ends")))
    })
}

/// Where in the masks' block of the commitment a sumcheck reads a mask: the block's variables are three that take
/// the base field's cells to the extension's (at a point whose weights span it), the mask's number, and the mask's
/// own, of which `count` are `x` and the rest 0.
fn mask(number: usize, x: EF, count: usize) -> Vec<EF> {
    let theta = <EF as BasedVectorSpace<F>>::ith_basis_element(1).expect("the extension has a generator");
    let bits = (0..NUMBER).rev().map(|bit| EF::from_bool(number >> bit & 1 == 1));
    let own = (0..FREE).map(|variable| if variable < count { x } else { EF::ZERO });
    [theta, theta.square(), theta.exp_u64(4)].into_iter().chain(bits).chain(own).collect()
}

/// A point of the masks' block as a point of the commitment: the block is the table's last columns on its last
/// rows, where every higher bit of both is 1.
fn lift(air: &Spend, point: &[EF]) -> Point<EF> {
    let (columns, rows) = point.split_at(point.len() - MASKED);
    let ones = |count: usize| repeat_n(EF::ONE, count);
    let high = (ones(COLUMNS - columns.len()), ones(air.rows().ilog2() as usize - MASKED));
    Point::new(high.0.chain(columns.iter().copied()).chain(high.1).chain(rows.iter().copied()).collect())
}

/// The points the commitment is opened at: the table's, then each round's mask at its challenge.
fn points(air: &Spend, column: &[EF], zero: &[EF], join: &[EF]) -> Vec<Point<EF>> {
    let masks = |from: usize, point: &[EF], count: usize| -> Vec<Point<EF>> {
        point.iter().zip(from..).map(|(&r, number)| lift(air, &mask(number, r, count))).collect()
    };
    let table = Point::new([column, join].concat());
    [vec![table], masks(0, zero, DEGREE), masks(SECOND, join, 2)].concat()
}

/// The transcript after what both sides know: the shape, which fixes the constraints, and the public values.
fn transcript(air: &Spend, public: &[F]) -> Challenger {
    let mut challenger = challenger();
    challenger.observe_slice(&[air.inputs, air.outputs].map(F::from_usize));
    challenger.observe_slice(public);
    challenger
}

/// The commitment's settings for a table of `rows`. The Johnson bound, proven with no conjecture, and a level of
/// the target and the work ground: what the commitment's own count gives the target at (`docs/zero-knowledge.md`).
/// At 256 bits only unique decoding reaches the target in this field, with twice the queries.
fn settings(rows: usize) -> ZkWhirConfig<EF, F, Challenger> {
    let variables = COLUMNS + rows.ilog2() as usize;
    let folding_factor = FoldingFactor::Constant(FOLD);
    let schedule = folding_factor.compute_folding_schedule(variables).expect("the table folds");
    let rates = schedule.iter().take(schedule.len() - 1).scan(RATE, |rate, fold| {
        *rate += fold - 1;
        Some(*rate)
    });
    let parameters = ProtocolParameters {
        security_level: BITS + POW,
        pow_bits: POW,
        round_log_inv_rates: rates.collect(),
        folding_factor,
        soundness_type: SecurityAssumption::JohnsonBound,
        starting_log_inv_rate: RATE,
    };
    let hiding = ZkParameters { ell_zk: 4, mask_log_inv_rate: 2 };
    ZkWhirConfig::new(variables, parameters, hiding).expect("the settings are sound")
}

/// The hiding commitment for a table of `rows`, drawing its masks from `rng`.
fn pcs(rows: usize, rng: StdRng) -> Pcs {
    let sponge = Sponge::new(KeccakF {});
    let mmcs = Mmcs::new(SerializingHasher::new(sponge), CompressionFunctionFromHasher::new(sponge), 0);
    Pcs::new(settings(rows), Radix2DFTSmallBatch::default(), mmcs, rng)
}

/// Overwrites what held the witness, so that it does not stay in memory the prover has given back. As far as
/// safe code can: the compiler is asked, not forced, to keep the writes.
pub(crate) fn wipe<T: Field>(values: &mut [T]) {
    values.fill(T::ZERO);
    black_box(values);
}

/// Proves that `trace` meets the constraints of `air` with `public`, hiding it with randomness drawn from `seed`.
/// The table and what is folded from it are wiped before it returns.
///
/// # Panics
/// If the trace is not of the shape `air` has.
pub fn prove(air: &Spend, trace: &RowMajorMatrix<F>, public: &[F], seed: &[u8; 32]) -> Proof {
    let (rows, width, mut rng) = (air.rows(), 1 << COLUMNS, StdRng::from_seed(*seed));
    let (n, active) = (rows.ilog2() as usize, rows - SPARE);
    assert!(n <= SECOND && trace.width <= width - UNREAD, "the masks are apart from each other and from the trace");
    let mut table = F::zero_vec(rows * width);
    for (row, values) in table.chunks_mut(width).zip(trace.values.chunks(trace.width)) {
        row[..values.len()].copy_from_slice(values);
    }
    table[active * width..].fill_with(|| rng.random());
    let cell =
        |cell: usize| table[(rows - (1 << MASKED) + cell % (1 << MASKED)) * width + width - UNREAD + (cell >> MASKED)];
    let block = Poly::new((0..1 << (3 + NUMBER + FREE)).map(cell).collect::<Vec<F>>());
    let masks = |from: usize, count: usize| -> Vec<Vec<EF>> {
        let at = |number, x| block.eval_base(&Point::new(mask(number, EF::from_usize(x), count)));
        (from..from + n).map(|number| (0..=count).map(|x| at(number, x)).collect()).collect()
    };
    let pcs = pcs(rows, rng);
    let mut challenger = transcript(air, public);
    let table = RowMajorMatrix::new(table, width);
    let committed = Poly::new(table.transpose().values);
    let (commitment, data) = pcs.commit(committed, &mut challenger).expect("the table is of the committed size");

    // The zerocheck: over the rows the constraints hold on, the sum of weight times constraints is 0.
    let tau: Vec<EF> = (0..n).map(|_| challenger.sample_algebra_element()).collect();
    let powers = powers(air, public, challenger.sample_algebra_element());
    let mut weight = eq(&tau);
    weight[active..].fill(EF::ZERO);
    let fixed = (0..rows).flat_map(|row| fixed(air, row)).collect();
    let mut first = Tables { last: table.values[..width].to_vec(), main: table.values, fixed, weight };
    let mut zero = Masked::new(&mut challenger, masks(0, DEGREE));
    let r = zero.round(sums(air, &first, public, &powers));
    let mut tables = bind(&first, r);
    for _ in 1..n {
        let r = zero.round(sums(air, &tables, public, &powers));
        tables = bind(&tables, r);
    }
    let (zero, point, values, nexts) = (zero.sent, zero.point, tables.main, tables.last);
    challenger.observe_algebra_slice(&values);
    challenger.observe_algebra_slice(&nexts);

    // The second sumcheck: every column's value at the zerocheck's point and at the row after, as one sum over
    // the rows of the columns joined at a random point.
    let column: Vec<EF> = (0..COLUMNS).map(|_| challenger.sample_algebra_element()).collect();
    let lambda: EF = challenger.sample_algebra_element();
    let (by, at) = (eq(&column), eq(&point));
    let mut joined: Vec<EF> = first.main.chunks(width).map(|row| dot(&by, row)).collect();
    let mut kernel: Vec<EF> = (0..rows).map(|row| at[row] + lambda * at[(row + rows - 1) % rows]).collect();
    let mut join = Masked::new(&mut challenger, masks(SECOND, 2));
    for _ in 0..n {
        let half = joined.len() / 2;
        let pair = |pair: usize| [(joined[pair], joined[pair + half]), (kernel[pair], kernel[pair + half])];
        let sums = (0..half).map(pair).fold(vec![EF::ZERO; 3], |mut sums, [(a, b), (c, d)]| {
            sums[0] += a * c;
            sums[1] += b * d;
            sums[2] += (b.double() - a) * (d.double() - c);
            sums
        });
        let r = join.round(sums);
        (joined, kernel) = (mix(&joined, r), mix(&kernel, r));
    }
    let (join, points) = (join.sent, points(air, &column, &point, &join.point));
    wipe(&mut first.main);
    wipe(&mut first.last);
    wipe(&mut joined);
    pcs.observe_commitment(&commitment, &mut challenger);
    let opening = pcs.open(data, points, &mut challenger).expect("the points are the commitment's");
    Proof { commitment, zero, values, nexts, join, opening }
}

/// Whether `proof` shows that a trace meets the constraints of `air` with `public`.
pub fn verify(air: &Spend, public: &[F], proof: &Proof) -> bool {
    checked(air, public, proof).is_some()
}

fn checked(air: &Spend, public: &[F], proof: &Proof) -> Option<()> {
    let (rows, width) = (air.rows(), 1 << COLUMNS);
    let (n, active) = (rows.ilog2() as usize, rows - SPARE);
    (proof.values.len() == width && proof.nexts.len() == width).then_some(())?;
    let pcs = pcs(rows, StdRng::from_seed([0; 32]));
    let mut challenger = transcript(air, public);
    pcs.observe_commitment(&proof.commitment, &mut challenger);
    let tau: Vec<EF> = (0..n).map(|_| challenger.sample_algebra_element()).collect();
    let powers = powers(air, public, challenger.sample_algebra_element());
    let (point, zero, rho) = proof.zero.check(EF::ZERO, n, DEGREE, &mut challenger)?;
    challenger.observe_algebra_slice(&proof.values);
    challenger.observe_algebra_slice(&proof.nexts);
    let column: Vec<EF> = (0..COLUMNS).map(|_| challenger.sample_algebra_element()).collect();
    let lambda: EF = challenger.sample_algebra_element();
    let by = eq(&column);
    let sum = dot(&by, &proof.values) + lambda * dot(&by, &proof.nexts);
    let (second, join, sigma) = proof.join.check(sum, n, 2, &mut challenger)?;
    pcs.verify(&proof.commitment, &proof.opening, &mut challenger, points(air, &column, &point, &second)).ok()?;
    let (table, masks) = proof.opening.evals.split_first()?;
    let (zeros, joins) = masks.split_at(n);

    // The zerocheck ends in weight times constraints at its point, of the values the second sumcheck vouches for.
    let (at, to) = (eq(&point), eq(&second));
    let weight = dot(&eq(&tau)[..active], &at[..active]);
    let fixed = (0..rows).fold(vec![EF::ZERO; fixed(air, 0).len()], |mut sums, row| {
        sums.iter_mut().zip(fixed(air, row)).for_each(|(sum, fixed)| *sum += at[row] * fixed);
        sums
    });
    let public: Vec<EF> = public.iter().map(|&value| EF::from(value)).collect();
    let met = constraints(air, [&proof.values, &proof.nexts, &fixed], &public, &powers).0;
    (zero - rho * zeros.iter().copied().sum::<EF>() == weight * met).then_some(())?;
    let after: EF = (0..rows).map(|row| at[row] * to[(row + 1) % rows]).sum();
    (join - sigma * joins.iter().copied().sum::<EF>() == *table * (dot(&at, &to) + lambda * after)).then_some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::spend::tests::padded;
    use crate::spend::{MOST, public, trace};

    /// The lemma under the masked sumcheck (`docs/zero-knowledge.md`): at fixed challenges, the mask's sum, each
    /// round's polynomial and each mask's value at its challenge are a one-to-one image of the masks, and the
    /// verifier's checks, one a round and one at the end, leave them exactly as many free values as the masks have.
    /// So with uniform masks they are uniform among what passes the checks, whatever is being summed.
    #[test]
    fn a_masked_sumcheck_shows_only_its_end() {
        let (n, degree, mut rng) = (3, 4, StdRng::seed_from_u64(1));
        let (rho, point): (EF, Vec<EF>) = (rng.random(), (0..n).map(|_| rng.random()).collect());
        let shown = |masks: Vec<Vec<EF>>| {
            let (mut challenger, sent) = (challenger(), Sumcheck { mask: total(&masks), rounds: vec![] });
            let mut masked = Masked { challenger: &mut challenger, masks, rho, head: EF::ZERO, point: vec![], sent };
            point.iter().fold(vec![masked.sent.mask], |mut shown, &r| {
                shown.extend(masked.term());
                shown.push(interpolate(&masked.masks[masked.point.len()], r));
                masked.bind(r);
                shown
            })
        };
        let one = |at: usize| (0..n * (degree + 1)).map(|value| EF::from_bool(value == at)).collect::<Vec<EF>>();
        let masks = |at: usize| one(at).chunks(degree + 1).map(<[EF]>::to_vec).collect();
        let mut rows: Vec<Vec<EF>> = (0..n * (degree + 1)).map(|at| shown(masks(at))).collect();
        let mut rank = 0;
        for column in 0..rows[0].len() {
            let Some(pivot) = (rank..rows.len()).find(|&row| !rows[row][column].is_zero()) else { continue };
            rows.swap(rank, pivot);
            let lead = rows[rank].clone();
            for row in &mut rows[rank + 1..] {
                let factor = row[column] * lead[column].inverse();
                row.iter_mut().zip(&lead).for_each(|(value, &lead)| *value -= factor * lead);
            }
            rank += 1;
        }
        assert_eq!(rank, n * (degree + 1), "the masks can be read off what is shown");
        assert_eq!(rows[0].len(), rank + n + 1, "and the checks leave nothing else free");
    }

    /// The count is Plonky3's own of its hiding commitment, which it calls a diagnostic and not a certificate.
    #[test]
    fn the_commitment_counts_the_target_at_every_shape() {
        for shape in [1, 2, 4, 8, MOST] {
            let rows = Spend { inputs: shape, outputs: shape }.rows();
            let report = settings(rows).hiding_base_case_security_report();
            assert!(
                report
                    .round_by_round
                    .bits
                    .is_some_and(|bits| u32::try_from(BITS).is_ok_and(|target| bits >= f64::from(target))),
                "{shape}: {report:?}"
            );
            assert!(settings(rows).validate_initial_claims(1 + 2 * rows.ilog2() as usize).is_ok(), "{shape}");
        }
    }

    /// A shape whose last constrained row falls inside a permutation. And every value a proof shows of the table
    /// has the random rows in it: a column of zeros would else show a zero.
    #[test]
    fn a_larger_shape_is_proven_and_what_it_shows_is_random() {
        let (air, (witness, statement)) = (Spend { inputs: 4, outputs: 4 }, padded(4));
        let proof = prove(&air, &trace(&witness, &statement), &public(&statement), &[2; 32]);
        assert!(verify(&air, &public(&statement), &proof));
        assert!(proof.values.iter().chain(&proof.nexts).all(|value| !value.is_zero()));
    }

    /// The largest shape, which takes over a minute optimized: run with `--release -- --ignored`.
    #[test]
    #[ignore = "slow"]
    fn the_largest_shape_is_proven() {
        let (air, (witness, statement)) = (Spend { inputs: MOST, outputs: MOST }, padded(MOST));
        assert!(verify(
            &air,
            &public(&statement),
            &prove(&air, &trace(&witness, &statement), &public(&statement), &[3; 32])
        ));
    }
}

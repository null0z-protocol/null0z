//! An opening whole, as who checks it runs it (`WhirVerifier::replay`), in one circuit (the coin's
//! `docs/recursion.md`, "The opening joined").
//!
//! The steps in the verifier's order: the first folds' rounds; for each round, the round ([`Round`]) and the
//! next folds' rounds; the last round ([`Last`]); the last folds' rounds; the closing check. Joined by links:
//!
//! - the transcript's state runs through, each step from where the one before left it;
//! - the root a round binds is the root the next round's rows are under;
//! - the rows of a round are folded at the challenges of the folds before it, reversed (the opening binds
//!   its variables last first), and the polynomial sent is taken at the last folds' challenges, reversed;
//! - a round's weights are taken at the challenges of all the folds after it, reversed;
//! - the claim a run of folds starts from is the claim the run before ended at plus the round's sum;
//! - the closing check's claim is the last folds', and its weights are every round's and the first
//!   constraint's, summed.
//!
//! The first constraint is not here: the transcript's state and the claim the first folds start from, the
//! first commitment's root, and that constraint's weights at the folding point are left free, with what the
//! proof carries.

use alloc::vec::Vec;
use core::ops::Range;

use super::Gadget;
pub use super::layout::Dealt;
use super::layout::{Layout, Rows, Run};
use super::merkle::DIGEST;
use super::mul64::Mul64;
use super::opening::{self, Last, Round};
use super::rounds::{self, Hold, LIMBS};
use super::{claims, closing, folds, query};
use crate::Witness;
use crate::circuit::Circuit;
use crate::wiring::Link;

/// An opening's shape.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opening {
    /// The rounds of each run of folds but the last: the first, then the one after each round.
    pub folds: Vec<usize>,
    /// The rounds.
    pub rounds: Vec<Round>,
    /// The last round.
    pub last: Last,
    /// The variables of the polynomial sent: the rounds of the last run of folds.
    pub closing: usize,
    /// Each claim opened: its point's coordinates, the commitment's own, free or fixed at a bit.
    pub claims: Vec<Vec<claims::Fixed>>,
}

/// The opening's runs: each run of folds', each round's, the last round's, the closing check's (products,
/// elements held), the element held for the first constraint's weights, and the runs that work those weights
/// out ([`claims`]).
pub(super) struct Runs {
    folds: Vec<folds::Runs>,
    rounds: Vec<opening::Runs>,
    last: opening::Closing,
    closed: [Run; 2],
    weight: Run,
    claims: claims::Runs,
}

/// The words of an opening's free values, and of its steps.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Words {
    /// The transcript's state and the claim before the first folds.
    pub start: [Range<usize>; 2],
    /// The first commitment's root.
    pub root: Range<usize>,
    /// The first constraint's weights at the folding point.
    pub weight: Range<usize>,
    /// The transcript's state after the last folds.
    pub end: Range<usize>,
    /// Each run of folds' words: their messages are free.
    pub folds: Vec<rounds::Words>,
    /// Each round's words: the root it binds, its answer and its grind's witness are free.
    pub rounds: Vec<opening::Words>,
    /// The last round's words: the grind's witness and the polynomial sent are free.
    pub last: (Range<usize>, Range<usize>, query::Words),
    /// The closing check's words.
    pub closed: closing::Words,
    /// The words of the first constraint's weights' working: each claim's point, the batching point and the
    /// challenge the claims are weighed by are free.
    pub claims: claims::Words,
}

/// A row as the proof carries it: its values, its leaf's salt and its path.
pub type Shown = (Vec<[u64; LIMBS]>, Vec<u64>, Vec<[u64; DIGEST]>);

/// What a proof of an opening carries, with what the opening starts from.
#[derive(Clone, Debug)]
pub struct Proof<'a> {
    /// The transcript's state and the claim before the first folds.
    pub start: ([u64; DIGEST], [u64; LIMBS]),
    /// The reduction before the opening: for each claim opened its point, the coordinates the commitment
    /// keeps, the element sent for it, a word a row, and the weights of a word's bits; then the batching point
    /// and the challenge the claims are weighed by. The first constraint's weights, the values claimed and the
    /// sum the folds start from are worked out from them.
    pub claims: (&'a [claims::Given<'a>], &'a [[u64; LIMBS]], [u64; LIMBS]),
    /// Each run of folds' messages, the last run's too.
    pub folds: &'a [Vec<[[u64; LIMBS]; 2]>],
    /// Each round's root, answer and grind's witness.
    pub rounds: &'a [([u64; DIGEST], [u64; LIMBS], u64)],
    /// The polynomial sent, and the last grind's witness.
    pub sent: (&'a [[u64; LIMBS]], u64),
}

/// What an opening comes to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ran {
    /// Every fold's challenge, in the order drawn.
    pub challenges: Vec<[u64; LIMBS]>,
    /// The transcript's state after the last folds.
    pub state: [u64; DIGEST],
    /// The claim the last folds end at.
    pub claim: [u64; LIMBS],
    /// The first constraint's weights at the folding point.
    pub weight: [u64; LIMBS],
    /// The value each element the reduction sent stands for: the claims opened.
    pub values: Vec<[u64; LIMBS]>,
    /// The rounds' weights at the folding point, summed.
    pub weights: [u64; LIMBS],
    /// The weights by the polynomial sent at the last folds' point: the claim, in an honest proof.
    pub closes: [u64; LIMBS],
}

/// The sum of two elements.
fn add(a: [u64; LIMBS], b: [u64; LIMBS]) -> [u64; LIMBS] {
    core::array::from_fn(|limb| a[limb] ^ b[limb])
}

impl Opening {
    /// The rounds of every run of folds, the last too.
    fn runs(&self) -> Vec<usize> {
        self.folds.iter().copied().chain([self.closing]).collect()
    }

    /// The layout, and each step's runs in it.
    ///
    /// # Panics
    ///
    /// The shape is not an opening's: a run of folds for each round and one more, each round's rows as wide
    /// as the folds before it and its weights over the variables left after it.
    fn take(&self) -> (Layout, Runs) {
        let mut layout = Layout::default();
        let runs = self.take_in(&mut layout);
        (layout, runs)
    }

    /// The opening's runs in a layout that may hold more.
    ///
    /// # Panics
    ///
    /// As the shape's own check.
    pub(super) fn take_in(&self, layout: &mut Layout) -> Runs {
        let (runs, n) = (self.runs(), self.rounds.len());
        assert_eq!(
            self.folds.len(),
            n + 1,
            "a run of folds before each round and the last"
        );
        let left = |after: usize| runs[after..].iter().sum::<usize>();
        for (at, rows) in self
            .rounds
            .iter()
            .map(|round| &round.rows)
            .chain([&self.last.rows])
            .enumerate()
        {
            assert_eq!(
                (rows.log_width, rows.variables),
                (runs[at], left(at + 1)),
                "round {at}'s rows"
            );
        }
        let mut taken = alloc::vec![folds::take(layout, runs[0])];
        let mut rounds = Vec::new();
        for (at, round) in self.rounds.iter().enumerate() {
            rounds.push(round.take(layout));
            taken.push(folds::take(layout, runs[at + 1]));
        }
        let last = self.last.take(layout);
        taken.push(folds::take(layout, self.closing));
        let [products, held] = closing::copies(self.closing);
        let closed = [
            layout.take("mul64", Mul64::circuit, products),
            layout.take("hold", Hold::circuit, held),
        ];
        let weight = layout.take("hold", Hold::circuit, 1);
        assert_eq!(
            self.claims[0].len(),
            runs.iter().sum::<usize>(),
            "a coordinate of a claim for each fold"
        );
        let claims = claims::take(layout, &self.claims);
        Runs {
            folds: taken,
            rounds,
            last,
            closed,
            weight,
            claims,
        }
    }

    /// The circuit of the opening.
    ///
    /// # Panics
    ///
    /// The shape is not an opening's.
    #[must_use]
    pub fn circuit(&self) -> Circuit {
        self.take().0.circuit()
    }

    /// Where the opening's values are.
    ///
    /// # Panics
    ///
    /// The circuit is not [`Opening::circuit`]'s.
    #[must_use]
    pub fn words(&self, circuit: &Circuit) -> Words {
        let (layout, runs) = self.take();
        self.words_at(&layout, circuit, &runs)
    }

    /// [`Opening::words`] in a layout.
    pub(super) fn words_at(&self, layout: &Layout, circuit: &Circuit, runs: &Runs) -> Words {
        let folds: Vec<rounds::Words> = (self.runs().iter().zip(&runs.folds))
            .map(|(&rounds, runs)| folds::words_at(layout, circuit, runs, rounds))
            .collect();
        let rounds: Vec<opening::Words> = (self.rounds.iter().zip(&runs.rounds))
            .map(|(round, runs)| round.words_at(layout, circuit, runs))
            .collect();
        let last = self.last.words_at(layout, circuit, &runs.last);
        let weight = layout.part(circuit, runs.weight);
        Words {
            start: folds[0].start.clone(),
            root: rounds
                .first()
                .map_or(&last.2.root, |round| &round.rows.root)
                .clone(),
            weight: weight.word(0, 0)..weight.word(0, LIMBS),
            end: folds[folds.len() - 1].end[0].clone(),
            closed: closing::words_at(&layout.part(circuit, runs.closed[1]), self.closing),
            claims: claims::words_at(&claims::parts(layout, circuit, &runs.claims), &self.claims),
            folds,
            rounds,
            last,
        }
    }

    /// The links of the opening, an instance at `slot` of a block.
    ///
    /// # Panics
    ///
    /// The circuit is not [`Opening::circuit`]'s.
    #[must_use]
    pub fn links(&self, circuit: &Circuit, slot: usize) -> Vec<Link> {
        let (layout, runs) = self.take();
        self.links_at(&layout, circuit, &runs, slot)
    }

    /// [`Opening::links`] of an opening whose runs in a layout are `runs`.
    pub(super) fn links_at(
        &self,
        layout: &Layout,
        circuit: &Circuit,
        runs: &Runs,
        slot: usize,
    ) -> Vec<Link> {
        let n = self.rounds.len();
        let free = self.words_at(layout, circuit, runs);
        let mut links = Vec::new();
        for (&rounds, runs) in self.runs().iter().zip(&runs.folds) {
            links.extend(folds::links_at(
                layout,
                circuit,
                runs,
                slot,
                rounds,
                &folds::seed(rounds),
            ));
        }
        for (round, runs) in self.rounds.iter().zip(&runs.rounds) {
            links.extend(round.links_at(layout, circuit, runs, slot));
        }
        links.extend(self.last.links_at(layout, circuit, &runs.last, slot));
        let closed = runs.closed.map(|run| layout.part(circuit, run));
        links.extend(closing::links_at(
            [&closed[0], &closed[1]],
            slot,
            self.closing,
        ));

        let mut equal: Vec<(&Range<usize>, &Range<usize>)> = Vec::new();
        let mut zero: Vec<Vec<&Range<usize>>> = Vec::new();
        let drawn: Vec<&Range<usize>> = free.folds.iter().flat_map(|run| &run.challenges).collect();
        // The first constraint's weights: worked out at every challenge, the last first, and held.
        let parts = claims::parts(layout, circuit, &runs.claims);
        links.extend(claims::links_at(&parts, slot, &self.claims));
        equal.extend(free.claims.folding.iter().zip(drawn.iter().rev().copied()));
        equal.push((&free.claims.weight, &free.weight));
        // The sum of the elements the reduction sent is the claim the first folds start from.
        equal.push((&free.claims.sum, &free.start[1]));
        // A step's rows, their root and the transcript where they start, folded at the folds before.
        let rows = |at: usize| {
            if at < n {
                &free.rounds[at].rows
            } else {
                &free.last.2
            }
        };
        for at in 0..=n {
            let (before, after) = (&free.folds[at], &free.folds[at + 1]);
            equal.extend(rows(at).point.iter().zip(before.challenges.iter().rev()));
            if at < n {
                let round = &free.rounds[at];
                equal.push((&before.end[0], &round.transcript[0]));
                equal.push((&round.transcript[1], &after.start[0]));
                equal.push((&round.root, &rows(at + 1).root));
                equal.extend(round.rows.at.iter().zip(drawn.iter().rev().copied()));
                zero.push(alloc::vec![
                    &before.end[1],
                    &round.rows.sum,
                    &after.start[1]
                ]);
            } else {
                equal.push((&before.end[0], &free.last.0));
                equal.push((&free.last.2.transcript[1], &after.start[0]));
                equal.push((&before.end[1], &after.start[1]));
            }
        }
        // The closing check: the polynomial sent at the last folds' challenges, the claim they end at, and
        // every constraint's weights.
        let last = &free.folds[n + 1];
        equal.extend(free.closed.point.iter().zip(last.challenges.iter().rev()));
        equal.extend(free.closed.sent.iter().zip(&free.last.2.at));
        equal.push((&free.closed.claim, &last.end[1]));
        let weights = free.rounds.iter().map(|round| &round.rows.weight);
        zero.push(
            [&free.closed.weights, &free.weight]
                .into_iter()
                .chain(weights)
                .collect(),
        );
        for (from, to) in equal {
            links.extend(
                from.clone()
                    .zip(to.clone())
                    .map(|(from, to)| Link::equal((slot, from), (slot, to))),
            );
        }
        for terms in zero {
            links.extend(
                (0..LIMBS).map(|limb| {
                    rounds::zero(slot, terms.iter().map(|of| of.start + limb).collect())
                }),
            );
        }
        links
    }

    /// The witness of the opening, one instance, and what it comes to. `shown` gives the rows of a step
    /// (a round, or the last after them) at the indices drawn for it.
    ///
    /// # Panics
    ///
    /// The circuit is not [`Opening::circuit`]'s, or the proof is not of the opening's shape.
    #[must_use]
    pub fn witness(
        &self,
        circuit: &Circuit,
        proof: &Proof<'_>,
        shown: &mut dyn FnMut(usize, &[usize]) -> Vec<Shown>,
    ) -> (Witness, Ran) {
        let (layout, runs) = self.take();
        let (filled, ran) = self.filled(&runs, proof, shown);
        (layout.witness(circuit, &filled), ran)
    }

    /// The opening dealt over a block of `2^log_block` instances: [`Opening::links`] of the whole circuit go
    /// through [`Dealt::wiring`].
    ///
    /// # Panics
    ///
    /// The shape is not an opening's.
    #[must_use]
    pub fn dealt(&self, log_block: usize) -> Dealt {
        self.take().0.deal(log_block)
    }

    /// [`Opening::witness`] of a block of instances.
    ///
    /// # Panics
    ///
    /// The proof is not of the opening's shape.
    #[must_use]
    pub fn witness_dealt(
        &self,
        dealt: &Dealt,
        proof: &Proof<'_>,
        shown: &mut dyn FnMut(usize, &[usize]) -> Vec<Shown>,
    ) -> (Witness, Ran) {
        let (filled, ran) = self.filled(&self.take().1, proof, shown);
        (dealt.witness(&filled), ran)
    }

    /// Each kind of the opening: its name, its copies, a copy's bits as a power of two and its products.
    #[cfg(test)]
    pub(super) fn kinds(&self) -> Vec<(alloc::string::String, usize, usize, usize)> {
        self.take().0.kinds()
    }

    /// The kind, the copy and the word in it that each word of the circuit is: for a test to say what a link
    /// joins.
    #[cfg(test)]
    pub(super) fn named(
        &self,
        circuit: &Circuit,
        words: &[usize],
    ) -> Vec<(alloc::string::String, usize, usize)> {
        self.take().0.named(circuit, words)
    }

    /// What the opening comes to, without its witness.
    ///
    /// # Panics
    ///
    /// The proof is not of the opening's shape.
    #[must_use]
    pub fn ran(
        &self,
        proof: &Proof<'_>,
        shown: &mut dyn FnMut(usize, &[usize]) -> Vec<Shown>,
    ) -> Ran {
        self.filled(&self.take().1, proof, shown).1
    }

    /// Each kind's copies, and what the opening comes to.
    fn filled(
        &self,
        runs: &Runs,
        proof: &Proof<'_>,
        shown: &mut dyn FnMut(usize, &[usize]) -> Vec<Shown>,
    ) -> (Rows, Ran) {
        let mut filled = Rows::default();
        let ran = self.fill(runs, &mut filled, proof, shown);
        (filled, ran)
    }

    /// The copies of each run, into `filled`; and what the opening comes to.
    pub(super) fn fill(
        &self,
        runs: &Runs,
        filled: &mut Rows,
        proof: &Proof<'_>,
        shown: &mut dyn FnMut(usize, &[usize]) -> Vec<Shown>,
    ) -> Ran {
        // A round's weights are taken at challenges drawn after it: the transcript is run once to learn them,
        // then again to fill the copies.
        let total = self.runs().iter().sum();
        let mut kept: Vec<Vec<Shown>> = Vec::new();
        let mut keep = |at: usize, indices: &[usize]| {
            kept.push(shown(at, indices));
            kept[at].clone()
        };
        let first = self.pass(
            runs,
            // A copy: what others filled before stays as it is.
            &mut filled.clone(),
            proof,
            &mut keep,
            &alloc::vec![[0; LIMBS]; total],
        );
        self.pass(
            runs,
            filled,
            proof,
            &mut |at, _| kept[at].clone(),
            &first.challenges,
        )
    }

    /// The transcript run through, each step's copies into `filled`, the rounds' weights taken at `drawn`.
    fn pass(
        &self,
        runs: &Runs,
        filled: &mut Rows,
        proof: &Proof<'_>,
        shown: &mut dyn FnMut(usize, &[usize]) -> Vec<Shown>,
        drawn: &[[u64; LIMBS]],
    ) -> Ran {
        let (rounds, n) = (self.runs(), self.rounds.len());
        assert_eq!(
            (proof.folds.len(), proof.rounds.len()),
            (n + 2, n),
            "the proof's steps"
        );
        let (mut challenges, mut weights) = (Vec::new(), [0; LIMBS]);
        let (mut state, mut claim) = proof.start;
        for at in 0..=n + 1 {
            let seed = folds::seed(rounds[at]);
            let ran = folds::fill(
                &runs.folds[at],
                filled,
                &seed,
                state,
                claim,
                &proof.folds[at],
            );
            let point: Vec<[u64; LIMBS]> = ran.challenges.iter().rev().copied().collect();
            challenges.extend(ran.challenges);
            (state, claim) = (ran.state, ran.claim);
            if at < n {
                let (round, (bound, answer, ground)) = (&self.rounds[at], proof.rounds[at]);
                let given = ([state, bound], answer, ground);
                let rows = shown(at, &round.indices(given));
                let rows: Vec<query::Row<'_>> = rows
                    .iter()
                    .map(|(row, salt, path)| (&row[..], &salt[..], &path[..]))
                    .collect();
                let weighed: Vec<[u64; LIMBS]> = drawn
                    .iter()
                    .rev()
                    .take(round.rows.variables)
                    .copied()
                    .collect();
                let (made, _, after) =
                    round.fill(&runs.rounds[at], filled, given, &rows, [&point, &weighed]);
                (state, claim, weights) = (after, add(claim, made.sum), add(weights, made.weight));
            } else if at == n {
                let given = (state, proof.sent.0, proof.sent.1);
                let rows = shown(at, &self.last.indices(given));
                let rows: Vec<query::Row<'_>> = rows
                    .iter()
                    .map(|(row, salt, path)| (&row[..], &salt[..], &path[..]))
                    .collect();
                state = self.last.fill(&runs.last, filled, given, &rows, &point).1;
            } else {
                let folding: Vec<[u64; LIMBS]> = challenges.iter().rev().copied().collect();
                let (given, batching, lambda) = proof.claims;
                let made = claims::rows(&self.claims, given, &folding, batching, lambda);
                let (weight, values) = (made.weight, made.values.clone());
                let (products, held, closes) =
                    closing::rows(proof.sent.0, &point, add(weights, weight));
                filled.put_all(runs.closed[0], &products);
                filled.put_all(runs.closed[1], &held);
                filled.put_all(runs.weight, &[Hold(weight)]);
                claims::put(filled, &runs.claims, made);
                return Ran {
                    challenges,
                    state,
                    claim,
                    weight,
                    values,
                    weights,
                    closes,
                };
            }
        }
        unreachable!("the last folds close the opening")
    }
}

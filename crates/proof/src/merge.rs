//! A block's payments merged into one proof (spec: "Scalability"; `docs/recursion.md`): a proof that the
//! payments' own proofs check, so who checks a block reads the transactions and the merge, not the proofs.
//!
//! The payments are merged in twos, and the merges in twos, to one. A tree has two shapes of merge: of two
//! payments, and of two merges, which is its own child from the second level up.

use crate::{hiding, shape, sponge, stated};
use p3_flock::gadgets::payment;
use p3_flock::gadgets::taken::Taken;
use p3_flock::gadgets::tree::{self, Carried, Level, Merged as Under, Shape};
use p3_flock::gadgets::verifier::{Stated, Verifier};
use p3_flock::hidden::HiddenProof;
use p3_flock::wiring::fold::FoldProof;
use p3_flock::{Batch, Circuit, FlockConfig, FlockProof, PublicPorts, Wiring, verify_wired};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::LazyLock;
use tx::Paid;

/// The instances a merge is dealt over, as a power of two (`docs/recursion.md`: measured at 2^8 to 2^10).
const LOG_BLOCK: usize = 9;

/// What merges payments of `N` notes and checks the merges: the payment's circuit and links, and the two
/// shapes of merge. Seconds to make, so made once.
pub struct Merger<const N: usize> {
    config: FlockConfig,
    /// A payment's circuit, padded as its proof hides it.
    payment: Circuit,
    /// Every payment's links, the public words unpinned.
    links: Wiring,
    /// The merge of two payments, and the merge of two merges.
    levels: [Level; 2],
    /// What a merge of two merges states: what a merge above it holds it to.
    above: Stated,
}

/// Payments merged: the top merge's proof, and what stands in for every proof under it.
pub struct Merged {
    proof: FlockProof,
    /// Of each proof under the top, a merge before what it merges: what its linear check came to, and the two
    /// sums its checker is told.
    carried: Vec<Carried>,
    /// For each shape, the fold of its proofs' claims of their links, weighed once.
    folds: Vec<Option<[FoldProof; 2]>>,
}

/// What is carried of a tree's proofs, a merge before what it merges.
fn flat(under: &[Under], carried: &mut Vec<Carried>) {
    for node in under {
        if let Under::Node(_, under, of) = node {
            carried.push(of.clone());
            flat(under, carried);
        }
    }
}

impl<const N: usize> Merger<N> {
    /// The merger of the coin's settings; `None` if a payment's circuit does not fit them.
    #[must_use]
    pub fn new() -> Option<Self> {
        let (circuit, (config, log_bits)) = (payment::signed::<N>(), hiding());
        let (payment, links) = (circuit.padded(log_bits), shape::<N>(&circuit, log_bits));
        let first = Level::new(&config, &Batch::new(&payment, 0).ok()?, &links, true, 2, LOG_BLOCK)?;
        let second = Level::new(&config, &first.batch(), &first.unpinned, false, 2, LOG_BLOCK)?;
        let (_, above) = Verifier::of(&config, &second.batch(), &second.unpinned, false)?;
        Some(Self { config, payment, links, levels: [first, second], above })
    }

    /// The level that merges `payments` payments to one: the first for two, the second for more.
    fn level(&self, payments: usize) -> &Level {
        &self.levels[usize::from(payments > 2)]
    }

    /// The shapes the walk settles: a payment, a merge of two payments, a merge of two merges.
    fn shapes(&self) -> Option<[Shape<'_>; 3]> {
        let [first, second] = &self.levels;
        Some([
            Shape { batch: Batch::new(&self.payment, 0).ok()?, unpinned: &self.links, stated: &first.under },
            Shape { batch: first.batch(), unpinned: &first.unpinned, stated: &second.under },
            Shape { batch: second.batch(), unpinned: &second.unpinned, stated: &self.above },
        ])
    }

    /// The merge of `txs`, whose proofs the transactions carry: its proof, and what it merges as the walk
    /// takes it.
    fn merged(&self, txs: &[Paid<'_>]) -> Option<(FlockProof, Vec<Under>)> {
        let level = self.level(txs.len());
        let (taken, under): (Vec<Taken>, Vec<Under>) = if let &[one, other] = txs {
            let batch = Batch::new(&self.payment, 0).ok()?;
            let read = |(tx, t_in): Paid<'_>| {
                let (proof, values) = (postcard::from_bytes::<HiddenProof>(&tx.proof).ok()?, stated(tx, t_in));
                let taken = Taken::hidden(&self.config, &batch, &self.links.pinned(&values), &proof)?;
                let carried = Carried::of(&self.links, taken.settling.clone())?;
                Some((taken, Under::Node(0, vec![Under::Leaf(values)], carried)))
            };
            [read(one)?, read(other)?].into_iter().unzip()
        } else {
            let (shape, below) = (1 + usize::from(txs.len() > 4), self.level(txs.len() / 2));
            let read = |txs: &[Paid<'_>]| {
                let (proof, under) = self.merged(txs)?;
                let pins = tree::pins(&self.shapes()?, &under, &mut vec![Default::default(); 3])?;
                let taken = Taken::wired(&self.config, &below.batch(), &below.unpinned.pinned(&pins), &proof)?;
                let carried = Carried::of(&below.unpinned, taken.settling.clone())?;
                Some((taken, Under::Node(shape, under, carried)))
            };
            let (left, right) = txs.split_at(txs.len() / 2);
            [read(left)?, read(right)?].into_iter().unzip()
        };
        Some((level.prove(&self.config, &taken).ok()?.0, under))
    }

    /// The merge of the payments of `txs`, whose proofs the transactions carry; `None` if they are not a power
    /// of two and at least two, or one's proof is not of its transaction's shape.
    #[must_use]
    pub fn merge(&self, txs: &[Paid<'_>]) -> Option<Merged> {
        if txs.len() < 2 || !txs.len().is_power_of_two() {
            return None;
        }
        let (proof, under) = self.merged(txs)?;
        let (shapes, mut claims, mut carried) = (self.shapes()?, vec![Default::default(); 3], Vec::new());
        tree::pins(&shapes, &under, &mut claims)?;
        flat(&under, &mut carried);
        Some(Merged { proof, carried, folds: tree::fold(&shapes, &claims, &mut sponge()) })
    }

    /// What a merge of `txs` merges, as the walk takes it, from what is carried.
    fn under<'a>(txs: &[Paid<'_>], carried: &mut impl Iterator<Item = &'a Carried>) -> Option<Vec<Under>> {
        if txs.len() == 2 {
            let leaf = |&(tx, t_in): &Paid<'_>| {
                Some(Under::Node(0, vec![Under::Leaf(stated(tx, t_in))], carried.next()?.clone()))
            };
            return txs.iter().map(leaf).collect();
        }
        let shape = 1 + usize::from(txs.len() > 4);
        let half = |txs: &[Paid<'_>]| {
            let of = carried.next()?.clone();
            Some(Under::Node(shape, Self::under(txs, carried)?, of))
        };
        txs.chunks(txs.len() / 2).map(half).collect()
    }

    /// Whether `merged` is a merge of these transactions' payments, their own proofs unread.
    #[must_use]
    pub fn checks(&self, txs: &[Paid<'_>], merged: &Merged) -> bool {
        if txs.len() < 2 || !txs.len().is_power_of_two() {
            return false;
        }
        let (mut carried, mut claims) = (merged.carried.iter(), vec![Default::default(); 3]);
        let (Some(shapes), Some(under)) = (self.shapes(), Self::under(txs, &mut carried)) else { return false };
        let Some(pins) = tree::pins(&shapes, &under, &mut claims) else { return false };
        let (level, public) = (self.level(txs.len()), PublicPorts::default());
        let links = level.unpinned.pinned(&pins);
        carried.next().is_none()
            && tree::holds(&shapes, &claims, &merged.folds, &mut sponge())
            && verify_wired(&self.config, &level.batch(), &public, &links, &merged.proof, &mut sponge()).is_ok()
    }
}

/// The merger of payments of two notes, the only shape merged so far. Seconds and gigabytes to make, so made
/// when the first merge is asked for.
static MERGER: LazyLock<Option<Merger<2>>> = LazyLock::new(Merger::new);

/// Whether `paid` are payments of two notes each.
fn fits(paid: &[Paid<'_>]) -> bool {
    paid.iter().all(|(tx, _)| (tx.nullifiers.len(), tx.outputs.len()) == (2, 2))
}

/// A merge on the wire: the top proof, what is carried, the folds.
type Wire = (FlockProof, Vec<Carried>, Vec<Option<[FoldProof; 2]>>);

/// The runs `paid` are merged in, each to one proof: the powers of two that make their count, the greatest
/// first, so any even count is merged. `None` for an odd count or none: who merges leaves one payment its proof.
fn runs<'a, 'b>(mut paid: &'a [Paid<'b>]) -> Option<Vec<&'a [Paid<'b>]>> {
    let (count, powers) = (paid.len(), (1..usize::BITS).rev().map(|bit| 1 << bit));
    if count < 2 || count % 2 == 1 || !fits(paid) {
        return None;
    }
    let run = |run| {
        let (of, rest) = paid.split_at(run);
        paid = rest;
        of
    };
    Some(powers.filter(|run| count & run > 0).map(run).collect())
}

/// The merge of the payments `paid`, whose proofs the transactions carry, as a block's wire bytes; `None` unless
/// they are an even count, of two notes each, and each proof is its transaction's.
#[must_use]
pub fn merged(paid: &[Paid<'_>]) -> Option<Vec<u8>> {
    let merged = || {
        let merged = |run| MERGER.as_ref()?.merge(run).map(|merged| (merged.proof, merged.carried, merged.folds));
        let wire: Vec<Wire> = runs(paid)?.into_iter().map(merged).collect::<Option<_>>()?;
        postcard::to_allocvec(&wire).ok()
    };
    catch_unwind(AssertUnwindSafe(merged)).ok().flatten()
}

/// Whether `merge` is the merge of the payments `paid`, their own proofs unread. The bytes come from strangers
/// and the verifier is not yet fuzzed, so if it panics on a merge whose parts have a shape it did not expect,
/// that is a merge of nothing.
#[must_use]
pub fn checks(paid: &[Paid<'_>], merge: &[u8]) -> bool {
    let checked = || {
        let (Some(merger), Some(runs)) = (MERGER.as_ref(), runs(paid)) else { return false };
        let Ok((wire, [])) = postcard::take_from_bytes::<Vec<Wire>>(merge) else { return false };
        let holds =
            |(run, (proof, carried, folds)): (&[Paid<'_>], Wire)| merger.checks(run, &Merged { proof, carried, folds });
        wire.len() == runs.len() && runs.into_iter().zip(wire).all(holds)
    };
    catch_unwind(AssertUnwindSafe(checked)).unwrap_or(false)
}

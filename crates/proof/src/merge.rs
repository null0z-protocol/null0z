//! A block's payments merged into one proof (spec: "Scalability"; `docs/recursion.md`): a proof that the
//! payments' own proofs check, so who checks a block reads the transactions and the merge, not the proofs.
//!
//! The payments are merged in twos, and the merges in twos, to one. A tree has two shapes of merge: of two
//! payments, and of two merges, which is its own child from the second level up. A count that is not a power
//! of two is filled to one with the last payment again: where a merge's two halves are the same payments, the
//! half is merged once and taken twice, and carried once, so the filling costs one merge a level.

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

/// Whether two halves of a merge are the same payments: the filling of a count that is not a power of two.
fn twins(one: &[Paid<'_>], other: &[Paid<'_>]) -> bool {
    one.iter().zip(other).all(|(one, other)| std::ptr::eq(one.0, other.0) && one.1 == other.1)
}

/// What is carried of the proofs under a merge of `txs`, a merge before what it merges, a twin left out.
fn flat(txs: &[Paid<'_>], under: &[Under], carried: &mut Vec<Carried>) {
    let (left, right) = txs.split_at(txs.len() / 2);
    for (txs, node) in [left, right].into_iter().zip(under).take(2 - usize::from(twins(left, right))) {
        if let Under::Node(_, under, of) = node {
            carried.push(of.clone());
            if txs.len() > 1 {
                flat(txs, under, carried);
            }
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
            let first = read(one)?;
            let second = if twins(&[one], &[other]) { first.clone() } else { read(other)? };
            [first, second].into_iter().unzip()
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
            let first = read(left)?;
            let second = if twins(left, right) { first.clone() } else { read(right)? };
            [first, second].into_iter().unzip()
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
        flat(txs, &under, &mut carried);
        Some(Merged { proof, carried, folds: tree::fold(&shapes, &claims, &mut sponge()) })
    }

    /// What a merge of `txs` merges, as the walk takes it, from what is carried: a twin is its twin's.
    fn under<'a>(txs: &[Paid<'_>], carried: &mut impl Iterator<Item = &'a Carried>) -> Option<Vec<Under>> {
        let (shape, (left, right)) =
            (usize::from(txs.len() > 2) + usize::from(txs.len() > 4), txs.split_at(txs.len() / 2));
        let mut half = |txs: &[Paid<'_>]| {
            let of = carried.next()?.clone();
            let under =
                if let &[(tx, t_in)] = txs { vec![Under::Leaf(stated(tx, t_in))] } else { Self::under(txs, carried)? };
            Some(Under::Node(shape, under, of))
        };
        let first = half(left)?;
        let second = if twins(left, right) { first.clone() } else { half(right)? };
        Some(vec![first, second])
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

/// The leaves `paid` are merged as: themselves, and the last again up to a power of two. `None` for fewer than
/// two, or one that is not of two notes.
fn filled<'a>(paid: &[Paid<'a>]) -> Option<Vec<Paid<'a>>> {
    let fill = std::iter::repeat_n(*paid.last()?, paid.len().next_power_of_two() - paid.len());
    (paid.len() > 1 && fits(paid)).then(|| paid.iter().copied().chain(fill).collect())
}

/// The merge of the payments `paid`, whose proofs the transactions carry, as a block's wire bytes; `None` unless
/// they are two or more, of two notes each, and each proof is its transaction's.
#[must_use]
pub fn merged(paid: &[Paid<'_>]) -> Option<Vec<u8>> {
    let merged = || {
        let merged = MERGER.as_ref()?.merge(&filled(paid)?)?;
        postcard::to_allocvec::<Wire>(&(merged.proof, merged.carried, merged.folds)).ok()
    };
    catch_unwind(AssertUnwindSafe(merged)).ok().flatten()
}

/// Whether `merge` is the merge of the payments `paid`, their own proofs unread. The bytes come from strangers
/// and the verifier is not yet fuzzed, so if it panics on a merge whose parts have a shape it did not expect,
/// that is a merge of nothing.
#[must_use]
pub fn checks(paid: &[Paid<'_>], merge: &[u8]) -> bool {
    let checked = || {
        let (Some(merger), Some(paid)) = (MERGER.as_ref(), filled(paid)) else { return false };
        let Ok(((proof, carried, folds), [])) = postcard::take_from_bytes::<Wire>(merge) else { return false };
        merger.checks(&paid, &Merged { proof, carried, folds })
    };
    catch_unwind(AssertUnwindSafe(checked)).unwrap_or(false)
}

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
use tx::{Paid, Tx};

/// The code rate of a merge's own proofs, as the log of its inverse: a quarter (protocol 15; a sixteenth before,
/// the payment's). Measured at 256 bits: a merge of four in 12.6 GB and 58 s, 1,029 kB, against 22.5 GB, 87 s and
/// 714 kB at a sixteenth; soundness is the same opening term at both. A merge is a small part of a block's proof
/// room, so the bytes count for less than how many machines can merge.
const MERGE_RATE: usize = 2;

/// The instances a merge is dealt over, as a power of two (`docs/recursion.md`: measured at 2^8 to 2^10).
const LOG_BLOCK: usize = 9;

/// What merges payments of `N` notes and checks the merges: the payment's circuit and links, and the two
/// shapes of merge. Seconds to make, so made once.
pub struct Merger {
    config: FlockConfig,
    /// The settings of the merge's own proofs: the payment's at `MERGE_RATE`.
    merge: FlockConfig,
    /// A payment's circuit, padded as its proof hides it.
    payment: Circuit,
    /// Every payment's links, the public words unpinned, and how many words it pins.
    links: Wiring,
    pins: usize,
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

/// A merge's proof and what it merges, as the walk takes it.
type Whole = (FlockProof, Vec<Under>);

/// A merge's proof and what is carried of the proofs under it: what one machine hands another.
type Part = (FlockProof, Vec<Carried>);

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

impl Merger {
    /// The merger of the coin's settings; `None` if a payment's circuit does not fit them.
    #[must_use]
    pub fn new<const N: usize>() -> Option<Self> {
        let (circuit, (config, log_bits)) = (payment::signed::<N>(), hiding());
        let (payment, (links, pins)) = (circuit.padded(log_bits), shape::<N>(&circuit, log_bits));
        let first = Level::new(&config, &Batch::new(&payment, 0).ok()?, &links, true, 2, LOG_BLOCK)?;
        let mut merge = config;
        merge.pcs.log_inv_rate = MERGE_RATE;
        let second = Level::new(&merge, &first.batch(), &first.unpinned, false, 2, LOG_BLOCK)?;
        let (_, above) = Verifier::of(&merge, &second.batch(), &second.unpinned, false)?;
        Some(Self { config, merge, payment, links, pins, levels: [first, second], above })
    }

    /// The level that merges `payments` payments to one: the first for two, the second for more.
    fn level(&self, payments: usize) -> &Level {
        &self.levels[usize::from(payments > 2)]
    }

    /// The shapes the walk settles: a payment, a merge of two payments, a merge of two merges.
    fn shapes(&self) -> Option<[Shape<'_>; 3]> {
        let [first, second] = &self.levels;
        Some([
            Shape {
                batch: Batch::new(&self.payment, 0).ok()?,
                unpinned: &self.links,
                pins: self.pins,
                stated: &first.under,
            },
            Shape { batch: first.batch(), unpinned: &first.unpinned, pins: first.pins, stated: &second.under },
            Shape { batch: second.batch(), unpinned: &second.unpinned, pins: second.pins, stated: &self.above },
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
            let (left, right) = txs.split_at(txs.len() / 2);
            let other = if twins(left, right) { None } else { Some(self.merged(right)?) };
            return self.above(txs.len(), self.merged(left)?, other);
        };
        Some((level.prove(&self.merge, &taken).ok()?.0, under))
    }

    /// The merge of two merges, of `leaves` payments together, from their proofs and what they merge; with no
    /// second, of the first twice.
    fn above(&self, leaves: usize, first: Whole, second: Option<Whole>) -> Option<Whole> {
        let (shape, below) = (1 + usize::from(leaves > 4), self.level(leaves / 2));
        let read = |(proof, under): Whole| {
            let pins = tree::pins(&self.shapes()?, &under, &mut vec![Default::default(); 3])?;
            let taken = Taken::wired(&self.merge, &below.batch(), &below.unpinned.pinned(&pins), &proof)?;
            let carried = Carried::of(&below.unpinned, taken.settling.clone())?;
            Some((taken, Under::Node(shape, under, carried)))
        };
        let first = read(first)?;
        let second = match second {
            Some(second) => read(second)?,
            None => first.clone(),
        };
        let (taken, under): (Vec<Taken>, Vec<Under>) = [first, second].into_iter().unzip();
        Some((self.level(leaves).prove(&self.merge, &taken).ok()?.0, under))
    }

    /// A part of a merge, for many machines to make one together: the merge of `txs`, a power of two of a
    /// tree's leaves, with what is carried under it. From the payments' proofs, or from the parts of its two
    /// halves if they are given: the second `None` where the halves are the same payments.
    fn part(&self, txs: &[Paid<'_>], halves: Option<(Part, Option<Part>)>) -> Option<Part> {
        let (left, right) = txs.split_at(txs.len() / 2);
        let whole = |txs: &[Paid<'_>], (proof, carried): Part| Some((proof, Self::under(txs, &mut carried.iter())?));
        let (proof, under) = match halves {
            None => self.merged(txs)?,
            Some((first, None)) if twins(left, right) => self.above(txs.len(), whole(left, first)?, None)?,
            Some((first, Some(second))) => self.above(txs.len(), whole(left, first)?, Some(whole(right, second)?))?,
            Some(_) => return None,
        };
        let mut carried = Vec::new();
        flat(txs, &under, &mut carried);
        Some((proof, carried))
    }

    /// The merge of the payments of `txs`, whose proofs the transactions carry; `None` if they are not a power
    /// of two and at least two, or one's proof is not of its transaction's shape.
    #[must_use]
    pub fn merge(&self, txs: &[Paid<'_>]) -> Option<Merged> {
        if !(2..=MOST).contains(&txs.len()) || !txs.len().is_power_of_two() {
            return None;
        }
        self.whole(txs, self.part(txs, None)?)
    }

    /// The merge that the top part of `txs` makes: with the fold of every proof's claims.
    fn whole(&self, txs: &[Paid<'_>], (proof, carried): Part) -> Option<Merged> {
        let (shapes, mut claims) = (self.shapes()?, vec![Default::default(); 3]);
        tree::pins(&shapes, &Self::under(txs, &mut carried.iter())?, &mut claims)?;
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
        if pins.len() != level.pins {
            return false;
        }
        let links = level.unpinned.pinned(&pins);
        carried.next().is_none()
            && tree::holds(&shapes, &claims, &merged.folds, &mut sponge())
            && verify_wired(&self.merge, &level.batch(), &public, &links, &merged.proof, &mut sponge()).is_ok()
    }
}

/// The mergers of payments, one for each of `tx::SHAPES`: a tree is of one shape. Seconds and gigabytes to
/// make, so each is made when the first merge of its shape is asked for.
#[rustfmt::skip]
static MERGERS: [LazyLock<Option<Merger>>; 3] = [
    LazyLock::new(Merger::new::<2>),
    LazyLock::new(Merger::new::<4>),
    LazyLock::new(Merger::new::<16>),
];

/// Makes the mergers of every shape now: most of a minute and gigabytes (measured: 50 s, 4.7 GB). A node that
/// merges does it as it starts, on a thread of its own; any other when a merged block first comes.
pub fn ready() {
    for merger in &MERGERS {
        LazyLock::force(merger);
    }
}

/// The payments `paid` by shape, in their order, with each shape's merger: a shape none has is left out.
/// `None` if one is of no shape, or is the only one of its shape, or more than [`MOST`] are of one: those keep
/// their proofs.
fn shapes<'a, 'b>(paid: &'a [Paid<'b>]) -> Option<Vec<(&'static Merger, Vec<Paid<'b>>)>> {
    let of = |shape: (usize, usize)| -> Vec<Paid<'b>> {
        paid.iter().filter(|(tx, _)| (tx.nullifiers.len(), tx.outputs.len()) == shape).copied().collect()
    };
    let by: Vec<Vec<Paid<'b>>> = tx::SHAPES.map(of).into_iter().collect();
    if by.iter().map(Vec::len).sum::<usize>() != paid.len() || by.iter().any(|of| of.len() == 1 || of.len() > MOST) {
        return None;
    }
    let filled = |(merger, of): (&'static LazyLock<Option<Merger>>, Vec<Paid<'b>>)| {
        let fill = std::iter::repeat_n(*of.last()?, of.len().next_power_of_two() - of.len());
        Some((merger.as_ref()?, of.iter().copied().chain(fill).collect()))
    };
    MERGERS.iter().zip(by).filter(|(_, of)| !of.is_empty()).map(filled).collect()
}

pub(crate) type Wire = (FlockProof, Vec<Carried>, Vec<Option<[FoldProof; 2]>>);

/// The merge of the payments `paid`, whose proofs the transactions carry, as a block's wire bytes; `None` unless
/// each shape of them has two or more, and each proof is its transaction's. One tree for each shape, in the
/// order of `tx::SHAPES`.
#[must_use]
pub fn merged(paid: &[Paid<'_>]) -> Option<Vec<u8>> {
    let merged = || {
        let merged = |(merger, of): (&Merger, Vec<Paid<'_>>)| {
            merger.merge(&of).map(|merged| (merged.proof, merged.carried, merged.folds))
        };
        let wire: Vec<Wire> = shapes(paid)?.into_iter().map(merged).collect::<Option<_>>()?;
        (!wire.is_empty()).then(|| postcard::to_allocvec(&wire).ok())?
    };
    catch_unwind(AssertUnwindSafe(merged)).ok().flatten()
}

/// Whether `merge` is the merge of the payments `paid`, their own proofs unread. The bytes come from strangers
/// and the verifier has been tried on spoiled merges only by the hundred, so if it panics on one whose parts have
/// a shape it did not expect,
/// that is a merge of nothing.
#[must_use]
pub fn checks(paid: &[Paid<'_>], merge: &[u8]) -> bool {
    let checked = || {
        let Some(shapes) = shapes(paid) else { return false };
        let Ok((wire, [])) = postcard::take_from_bytes::<Vec<Wire>>(merge) else { return false };
        let holds = |((merger, of), (proof, carried, folds)): ((&Merger, Vec<Paid<'_>>), Wire)| {
            merger.checks(&of, &Merged { proof, carried, folds })
        };
        !wire.is_empty() && wire.len() == shapes.len() && shapes.into_iter().zip(wire).all(holds)
    };
    catch_unwind(AssertUnwindSafe(checked)).unwrap_or(false)
}

/// A piece of a merge for one machine (`docs/block.md`, "Many machines"): the shape's place in `tx::SHAPES`, the
/// leaves it merges, their transactions and what each brings, the last standing for the leaves after it, and the
/// parts of its two halves. With no halves the transactions carry their proofs.
type Job = (u8, u32, Vec<(Vec<u8>, u64)>, Option<(Part, Option<Part>)>);

/// The most leaves a tree of one shape has (`tx::MERGED_MOST`): the second level verifies merges of two, so a
/// merge of two merges of four, which a tree of eight needs, is of a shape no level reads.
const MOST: usize = tx::MERGED_MOST;

/// Does a job, as [`merged_by`] cut it, and gives its part as bytes. The bytes come from whoever reaches the
/// machine, so a job of no shape, or one the prover panics on, is `None`.
#[must_use]
pub fn work(job: &[u8]) -> Option<Vec<u8>> {
    let work = || {
        let ((shape, leaves, txs, halves), []) = postcard::take_from_bytes::<Job>(job).ok()? else { return None };
        let (merger, leaves) = (MERGERS.get(usize::from(shape))?.as_ref()?, usize::try_from(leaves).ok()?);
        let of =
            (leaves.is_power_of_two() && (2..=MOST).contains(&leaves)).then_some(tx::SHAPES[usize::from(shape)])?;
        let txs: Vec<(Tx, u64)> = txs.iter().map(|(tx, t_in)| Some((Tx::decode(tx)?, *t_in))).collect::<Option<_>>()?;
        let paid: Vec<Paid<'_>> = txs.iter().map(|(tx, t_in)| (tx, *t_in)).collect();
        let fits = paid.len() <= leaves && paid.iter().all(|(tx, _)| (tx.nullifiers.len(), tx.outputs.len()) == of);
        let fill = std::iter::repeat_n(*paid.last().filter(|_| fits)?, leaves - paid.len());
        let part = merger.part(&paid.iter().copied().chain(fill).collect::<Vec<_>>(), halves)?;
        postcard::to_allocvec(&part).ok()
    };
    catch_unwind(AssertUnwindSafe(work)).ok().flatten()
}

/// One shape's tree made by many machines: the leaves in twos, then the merges in twos, each round's jobs at
/// once. `work` takes a job to a machine and brings its part back; a part made once serves its twins.
fn tree_by(shape: u8, txs: &[Paid<'_>], work: &(dyn Fn(&[u8]) -> Option<Vec<u8>> + Sync)) -> Option<Part> {
    let (mut parts, mut leaves): (Vec<Part>, usize) = (Vec::new(), 2);
    while leaves <= txs.len() {
        let chunks: Vec<&[Paid<'_>]> = txs.chunks(leaves).collect();
        let job = |at: usize| {
            let (of, (left, right)) = (chunks[at], chunks[at].split_at(leaves / 2));
            let ends = of.iter().position(|one| twins(&[*one], &of[of.len() - 1..]))?;
            let bytes = |(tx, t_in): &Paid<'_>| (if leaves == 2 { tx.encode() } else { tx.light() }, *t_in);
            let second = || (!twins(left, right)).then(|| parts[2 * at + 1].clone());
            let halves = (leaves > 2).then(|| (parts[2 * at].clone(), second()));
            let job: Job = (shape, u32::try_from(leaves).ok()?, of[..=ends].iter().map(bytes).collect(), halves);
            postcard::from_bytes::<Part>(&work(&postcard::to_allocvec(&job).ok()?)?).ok()
        };
        // A chunk that is its neighbour's twin is all filling, as is every chunk after it.
        let own = (1..chunks.len()).find(|&at| twins(chunks[at - 1], chunks[at])).unwrap_or(chunks.len());
        let made: Vec<Option<Part>> = std::thread::scope(|scope| {
            let jobs: Vec<_> = (0..own).map(|at| scope.spawn(move || job(at))).collect();
            jobs.into_iter().map(|job| job.join().ok().flatten()).collect()
        });
        let made: Vec<Part> = made.into_iter().collect::<Option<_>>()?;
        parts = (0..chunks.len()).map(|at| made[at.min(own - 1)].clone()).collect();
        leaves *= 2;
    }
    parts.pop()
}

/// The merge of [`merged`], made by many machines: `work` takes a job's bytes to a machine that answers with
/// [`work`]'s, and is called for many jobs at once. The merge is checked before it is given, so a machine that
/// answers wrongly costs the merge and nothing more.
#[must_use]
pub fn merged_by(paid: &[Paid<'_>], work: &(dyn Fn(&[u8]) -> Option<Vec<u8>> + Sync)) -> Option<Vec<u8>> {
    let merged = || {
        let tree = |(merger, of): (&Merger, Vec<Paid<'_>>)| {
            let shape = (of[0].0.nullifiers.len(), of[0].0.outputs.len());
            let shape = u8::try_from(tx::SHAPES.iter().position(|of| *of == shape)?).ok()?;
            merger.whole(&of, tree_by(shape, &of, work)?).map(|merged| (merged.proof, merged.carried, merged.folds))
        };
        let wire: Vec<Wire> = shapes(paid)?.into_iter().map(tree).collect::<Option<_>>()?;
        (!wire.is_empty()).then(|| postcard::to_allocvec(&wire).ok())?
    };
    catch_unwind(AssertUnwindSafe(merged)).ok().flatten().filter(|merge| checks(paid, merge))
}

//! A hidden proof's whole verifier as one circuit: the sumchecks, the lead into the opening and the opening,
//! with the three claims the sumchecks leave handed on (`hidden::checked`; the coin's `docs/recursion.md`,
//! "The whole verifier").
//!
//! The claims opened are the linear check's, on the zerocheck's point over the instances then the point of
//! its own rounds, with the Lagrange basis at its skip coordinate for a word's bits; the cover's, on the cover's point, of the cover's sum; and the
//! mask's, on the mask's point, of the mask's value. The last two read a word as an element: bit `b` weighs
//! `x^b`. Where a claim's coordinate is fixed the transcript binds a zero or a one.
//!
//! The lead starts from the mask's last state and binds the mask's value; the opening starts from the lead's
//! last state, under the root the transcript bound first, and takes the lead's batching point and challenge.
//!
//! Left free: what the transcript binds first, whose last words are the commitment's root; the four headers;
//! the proof's messages; and what the linear check is told the public words and the links come to, which
//! who checks the circuit's proof works out.

use alloc::vec::Vec;
use core::ops::Range;

use super::claims::{self, Fixed};
use super::joined::{self, Dealt, Opening};
use super::layout::{Layout, Rows};
use super::lead::{self, Lead};
use super::merkle::DIGEST;
use super::read::{self, Read};
use super::rounds::LIMBS;
use super::sumchecks::{self, Sumchecks};
use p3_binary_field::Poly64;

use crate::Witness;
use crate::circuit::Circuit;
use crate::lincheck::{self, Settling};
use crate::ports::PublicPorts;
use crate::skip::K_SKIP;
use crate::wiring::Link;
use crate::wiring::Wiring;
use crate::{Batch, FlockChallenger, FlockConfig, zerocheck};
use p3_binary_pcs::whir::preset::keccak320;
use p3_keccak::Shake256Hash;

/// The claims a hidden proof opens.
const CLAIMS: usize = 3;

/// The bits of a word.
const WORD: usize = 64;

/// The verifier's shape.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verifier {
    /// The sumchecks'.
    pub sumchecks: Sumchecks,
    /// The words of the reduction's header and of the opening's.
    pub headers: [usize; 2],
    /// The opening's, of three claims.
    pub opening: Opening,
}

/// The runs of each piece.
pub(super) struct Runs {
    sumchecks: sumchecks::Runs,
    lead: lead::Runs,
    opening: joined::Runs,
}

/// A claim's point as the transcript binds it: the free coordinates' values in their places, a zero or a one
/// in the fixed ones'.
fn spread(shape: &[Fixed], free: &[[u64; LIMBS]]) -> Vec<[u64; LIMBS]> {
    let mut free = free.iter().copied();
    let at = |fixed: &Fixed| match fixed {
        Some(bit) => [u64::from(*bit), 0, 0, 0, 0],
        None => free.next().expect("a value for each free coordinate"),
    };
    shape.iter().map(at).collect()
}

impl Verifier {
    /// The verifier of every proof of `batch` under links as many as `wiring`'s and of its block, hidden
    /// (`masked`) or not, from the circuit and the parameters alone; and what such a proof states.
    #[must_use]
    pub fn of(
        config: &FlockConfig,
        batch: &Batch<'_>,
        wiring: &Wiring,
        masked: bool,
    ) -> Option<(Self, Stated)> {
        let claims = if masked {
            crate::hidden::claim_shapes(config, batch).ok()?.to_vec()
        } else {
            alloc::vec![alloc::vec![None; batch.log_n().checked_sub(6)?]]
        };
        let widths: Vec<usize> = claims.iter().map(Vec::len).collect();
        let stated = Stated::new(config, batch, wiring, &widths)?;
        let pcs = keccak320::witness_commitment(batch.log_n(), &config.pcs, claims.len()).ok()?;
        let linear = lincheck::header(batch, &PublicPorts::default(), wiring).len();
        let sumchecks = Sumchecks {
            variables: batch.log_n() - K_SKIP,
            rounds: wiring.log_block() + batch.circuit().k_log() - K_SKIP,
            drawn: [0, wiring.coordinates()],
            bound: stated.bound.len() + DIGEST,
            headers: [stated.headers[0].len(), linear],
            masked,
        };
        let verifier = Self {
            sumchecks,
            headers: [stated.headers[1].len(), stated.headers[2].len()],
            // A payment's hidden proof shows its rows salted; a merge's own, plain (protocol 15).
            opening: read::shape(
                &pcs,
                &config.pcs,
                batch.log_n(),
                &claims,
                if masked { keccak320::SALT } else { 0 },
            )?,
        };
        Some((verifier, stated))
    }

    /// The lead: it binds the mask's last state and its value first.
    fn lead(&self) -> Lead {
        Lead {
            bound: DIGEST + if self.sumchecks.masked { LIMBS } else { 0 },
            headers: self.headers,
            claims: self.opening.claims.iter().map(Vec::len).collect(),
        }
    }

    /// The layout, and each piece's runs in it.
    ///
    /// # Panics
    ///
    /// The opening is not of three claims, or as each piece's.
    fn take(&self) -> (Layout, Runs) {
        let mut layout = Layout::default();
        let runs = self.take_in(&mut layout);
        (layout, runs)
    }

    /// The verifier's runs in a layout that may hold more.
    ///
    /// # Panics
    ///
    /// The opening is not of three claims, or as each piece's.
    pub(super) fn take_in(&self, layout: &mut Layout) -> Runs {
        assert_eq!(
            self.opening.claims.len(),
            if self.sumchecks.masked { CLAIMS } else { 1 },
            "the linear check's claim, and a hidden proof's cover's and mask's"
        );
        Runs {
            sumchecks: self.sumchecks.take(layout),
            lead: self.lead().take(layout),
            opening: self.opening.take_in(layout),
        }
    }

    /// The circuit of the verifier.
    ///
    /// # Panics
    ///
    /// As [`Verifier::take`].
    #[must_use]
    pub fn circuit(&self) -> Circuit {
        self.take().0.circuit()
    }

    /// Where the free values are, in [`Verifier::circuit`].
    ///
    /// # Panics
    ///
    /// The circuit is not [`Verifier::circuit`]'s.
    #[must_use]
    pub fn words(&self, circuit: &Circuit) -> Words {
        let (layout, runs) = self.take();
        self.words_at(&layout, circuit, &runs)
    }

    /// [`Verifier::words`] in a layout.
    pub(super) fn words_at(&self, layout: &Layout, circuit: &Circuit, runs: &Runs) -> Words {
        Words {
            sumchecks: self.sumchecks.words_at(layout, circuit, &runs.sumchecks).0,
            lead: self.lead().words_at(layout, circuit, &runs.lead),
            opening: self.opening.words_at(layout, circuit, &runs.opening),
        }
    }

    /// The links of the verifier, an instance at `slot` of a block.
    ///
    /// # Panics
    ///
    /// The circuit is not [`Verifier::circuit`]'s.
    #[must_use]
    pub fn links(&self, circuit: &Circuit, slot: usize) -> Vec<Link> {
        let (layout, runs) = self.take();
        self.links_at(&layout, circuit, &runs, slot)
    }

    /// [`Verifier::links`] of a verifier whose runs in a layout are `runs`.
    pub(super) fn links_at(
        &self,
        layout: &Layout,
        circuit: &Circuit,
        runs: &Runs,
        slot: usize,
    ) -> Vec<Link> {
        let free = self.words_at(layout, circuit, runs);
        let mut links = self
            .sumchecks
            .links_at(layout, circuit, &runs.sumchecks, slot);
        links.extend(self.lead().links_at(layout, circuit, &runs.lead, slot));
        links.extend(self.opening.links_at(layout, circuit, &runs.opening, slot));
        let fixed = |links: &mut Vec<Link>, of: &Range<usize>, value: [u64; LIMBS]| {
            links.extend(
                of.clone()
                    .zip(value)
                    .map(|(word, value)| Link::fixed((slot, word), value)),
            );
        };
        let equal = |links: &mut Vec<Link>, a: &[usize], b: &Range<usize>| {
            assert_eq!(a.len(), b.len(), "the same words");
            links.extend(
                a.iter()
                    .zip(b.clone())
                    .map(|(&a, b)| Link::equal((slot, a), (slot, b))),
            );
        };
        let same = |links: &mut Vec<Link>, a: &Range<usize>, b: &Range<usize>| {
            equal(links, &a.clone().collect::<Vec<_>>(), b);
        };
        let (sums, lead, opening) = (&free.sumchecks, &free.lead, &free.opening);
        let (linear, mask) = (&sums.lincheck, &sums.mask);
        let instances = self.opening.claims[0].len() - linear.challenges.len();
        let outer = sums.zerocheck.challenges.iter().rev().take(instances);
        // The lead starts from the mask's last state and its value; the opening from the lead's last state,
        // under the root bound first, with the lead's batching point and challenge.
        if let Some(mask) = mask {
            equal(&mut links, &lead.bound[..DIGEST], &mask.end);
            equal(&mut links, &lead.bound[DIGEST..], &mask.value);
        } else {
            equal(&mut links, &lead.bound, &linear.end);
        }
        same(&mut links, &lead.end, &opening.start[0]);
        equal(
            &mut links,
            &sums.bound[sums.bound.len() - DIGEST..],
            &opening.root,
        );
        same(&mut links, &lead.lambda, &opening.claims.lambda);
        for (drawn, taken) in lead.batching.iter().zip(&opening.claims.claims[0].batching) {
            same(&mut links, drawn, taken);
        }
        // Each claim: its free coordinates, the value there, and whether a word's bits weigh as the basis.
        let mut own = alloc::vec![(
            outer.chain(&linear.challenges).collect::<Vec<_>>(),
            &linear.value,
            true,
        )];
        if let Some(mask) = mask {
            own.push((mask.cover.iter().collect(), &mask.messages[0][0], false));
            own.push((mask.challenges.iter().rev().collect(), &mask.value, false));
        }
        let claims = lead
            .claims
            .iter()
            .zip(&opening.claims.claims)
            .zip(&self.opening.claims);
        for (((bound, taken), shape), (free, value, basis)) in claims.zip(own) {
            let (point, low, sent) = bound;
            let mut at = 0;
            for (coordinate, fixes) in point.iter().zip(shape) {
                if let Some(bit) = fixes {
                    fixed(&mut links, coordinate, [u64::from(*bit), 0, 0, 0, 0]);
                } else {
                    same(&mut links, coordinate, free[at]);
                    same(&mut links, coordinate, &taken.point[at]);
                    at += 1;
                }
            }
            assert_eq!(at, free.len(), "a value for each free coordinate");
            for bit in 0..WORD {
                same(&mut links, &low[bit], &taken.low[bit]);
                if basis {
                    same(&mut links, &low[bit], &linear.basis[bit]);
                } else {
                    fixed(&mut links, &low[bit], [1 << bit, 0, 0, 0, 0]);
                }
            }
            links.extend(
                sent.iter()
                    .zip(&taken.sent)
                    .map(|(&a, &b)| Link::equal((slot, a), (slot, b))),
            );
            same(&mut links, &taken.value, value);
        }
        links
    }

    /// The free words that who checks the circuit's proof pins to what it works out for itself, in the order
    /// of [`Told::values`]: the words bound first but the commitment's root, the four headers, and the linear
    /// check's settling, which is then held to the proven circuit by [`Settling::holds`]. With
    /// [`Verifier::links`] the pins leave free only the proof checked.
    pub(super) fn pinned_at(free: &Words) -> Vec<usize> {
        let (sums, lead) = (&free.sumchecks, &free.lead);
        let (zero, linear) = (&sums.zerocheck, &sums.lincheck);
        let elements = core::iter::once(&zero.skip)
            .chain(zero.challenges.iter().rev())
            .chain([&linear.alpha, &linear.target, &linear.expected])
            .chain(&linear.ports)
            .chain(&linear.wires)
            .chain(&linear.challenges)
            .chain(&linear.slices);
        let words = [
            &sums.bound[..sums.bound.len() - DIGEST],
            &sums.headers[0],
            &sums.headers[1],
            &lead.headers[0],
            &lead.headers[1],
        ];
        (words.into_iter().flatten().copied())
            .chain(elements.flat_map(Clone::clone))
            .collect()
    }

    /// The witness of the verifier, one instance; and what it comes to.
    ///
    /// # Panics
    ///
    /// What is given is not of the shape.
    #[must_use]
    pub fn witness(&self, circuit: &Circuit, given: &Given<'_>) -> (Witness, Ran) {
        let (layout, runs) = self.take();
        let (filled, ran) = self.filled(&runs, given);
        (layout.witness(circuit, &filled), ran)
    }

    /// The verifier dealt over a block of `2^log_block` instances: [`Verifier::links`] of the whole circuit go
    /// through [`Dealt::wiring`].
    ///
    /// # Panics
    ///
    /// As [`Verifier::circuit`].
    #[must_use]
    pub fn dealt(&self, log_block: usize) -> Dealt {
        self.take().0.deal(log_block)
    }

    /// [`Verifier::witness`] of a block of instances.
    ///
    /// # Panics
    ///
    /// What is given is not of the shape.
    #[must_use]
    pub fn witness_dealt(&self, dealt: &Dealt, given: &Given<'_>) -> (Witness, Ran) {
        let (filled, ran) = self.filled(&self.take().1, given);
        (dealt.witness(&filled), ran)
    }

    /// Each kind's copies, and what the verifier comes to.
    fn filled(&self, runs: &Runs, given: &Given<'_>) -> (Rows, Ran) {
        let mut filled = Rows::default();
        let ran = self.fill(runs, &mut filled, given);
        (filled, ran)
    }

    /// The copies of each run, into `filled`; and what the verifier comes to.
    pub(super) fn fill(&self, runs: &Runs, filled: &mut Rows, given: &Given<'_>) -> Ran {
        let sums = self
            .sumchecks
            .fill(&runs.sumchecks, filled, &given.sumchecks);
        let (linear, mask) = (&sums.lincheck, &sums.mask);
        let reversed = |of: &[[u64; LIMBS]]| of.iter().rev().copied().collect::<Vec<_>>();
        let word: Vec<[u64; LIMBS]> = (0..WORD).map(|bit| [1 << bit, 0, 0, 0, 0]).collect();
        let instances = self.opening.claims[0].len() - linear.challenges.len();
        let mut free = alloc::vec![
            [
                &reversed(&sums.zerocheck.challenges)[..instances],
                &linear.challenges[..],
            ]
            .concat()
        ];
        free.extend(
            mask.iter()
                .flat_map(|mask| [mask.cover.clone(), mask.point.clone()]),
        );
        let points: Vec<Vec<[u64; LIMBS]>> = (self.opening.claims.iter().zip(&free))
            .map(|(shape, free)| spread(shape, free))
            .collect();
        let low = [&linear.basis, &word, &word];
        let claims: Vec<claims::Given<'_>> = (0..free.len())
            .map(|claim| {
                (
                    &points[claim][..],
                    &given.read.sent[claim][..],
                    &low[claim][..],
                )
            })
            .collect();
        let bound: Vec<u64> = mask.as_ref().map_or(linear.state.to_vec(), |mask| {
            mask.state
                .into_iter()
                .chain(given.sumchecks.value)
                .collect()
        });
        let led = self.lead().fill(
            &runs.lead,
            filled,
            &lead::Given {
                bound: &bound,
                headers: given.headers,
                claims: &claims,
            },
        );
        // The sum the folds start from does not hang on the folding point.
        let folding = alloc::vec![[0; LIMBS]; points[0].len()];
        let sum = claims::rows(
            &self.opening.claims,
            &claims,
            &folding,
            &led.batching,
            led.lambda,
        )
        .sum;
        let proof = given
            .read
            .proof((led.state, sum), (&claims, &led.batching, led.lambda));
        let opening = self
            .opening
            .fill(&runs.opening, filled, &proof, &mut |at, indices| {
                given.read.shown(at, indices)
            });
        Ran {
            sumchecks: sums,
            lead: led,
            opening,
        }
    }
}

/// The words of the verifier's pieces.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Words {
    /// The sumchecks'.
    pub sumchecks: sumchecks::Words,
    /// The lead's.
    pub lead: lead::Words,
    /// The opening's.
    pub opening: joined::Words,
}

/// What who checks a merge works out of the proof merged without reading it.
#[derive(Clone, Copy, Debug)]
pub struct Told<'a> {
    /// The words the transcript binds first, without the commitment's root.
    pub bound: &'a [u64],
    /// The zerocheck's header, the linear check's, the reduction's and the opening's.
    pub headers: [&'a [u64]; 4],
    /// The linear check's settling, as the merge's maker gives it out.
    pub settling: &'a Settling,
}

/// What a proof's transcript binds that its circuit and the parameters fix: who checks a merge works it out
/// with no proof in hand.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stated {
    /// The words bound first, without the commitment's root.
    pub bound: Vec<u64>,
    /// The zerocheck's header, the reduction's and the opening's; the linear check's is each proof's own, as
    /// its links' constants are.
    pub headers: [Vec<u64>; 3],
}

impl Stated {
    /// Of a proof of `batch` under `wiring` with no public words that opens claims of `claims` coordinates each.
    #[must_use]
    pub fn new(
        config: &FlockConfig,
        batch: &Batch<'_>,
        wiring: &Wiring,
        claims: &[usize],
    ) -> Option<Self> {
        // The commitment is bound under words of its own before its root: any root shows them.
        let mut bound = FlockChallenger::from_hasher(Vec::new(), Shake256Hash);
        PublicPorts::default()
            .bind(batch, wiring, &mut bound)
            .ok()?;
        let pcs = keccak320::witness_commitment(batch.log_n(), &config.pcs, claims.len()).ok()?;
        pcs.observe(
            &p3_symmetric::MerkleCap::new(alloc::vec![[0; DIGEST]]),
            &mut bound,
        );
        let bytes = bound.inner().buffers().0;
        let lanes = bytes
            .chunks_exact(8)
            .map(|lane| u64::from_le_bytes(lane.try_into().expect("eight bytes")));
        let bound: Vec<u64> = lanes.take((bytes.len() / 8).checked_sub(DIGEST)?).collect();
        let [reduction, opening] = read::headers(&pcs, claims)?;
        let headers = [
            zerocheck::header(batch, config.pow_bits),
            reduction,
            opening,
        ];
        Some(Self { bound, headers })
    }

    /// What is told of a proof whose linear check's header is `linear` (`lincheck::header`) and settling
    /// this.
    #[must_use]
    pub fn told<'a>(&'a self, linear: &'a [u64], settling: &'a Settling) -> Told<'a> {
        let [zero, reduction, opening] = &self.headers;
        Told {
            bound: &self.bound,
            headers: [zero, linear, reduction, opening],
            settling,
        }
    }
}

impl Told<'_> {
    /// What the pinned words must hold, in the order of the words pinned.
    #[must_use]
    pub fn values(&self) -> Vec<u64> {
        let settling = self.settling;
        let elements = core::iter::once(&settling.zerocheck.skip)
            .chain(&settling.zerocheck.rest)
            .chain([&settling.alpha, &settling.target, &settling.expected])
            .chain(&settling.ports)
            .chain(&settling.wires)
            .chain(&settling.point)
            .chain(&settling.slices);
        let words = core::iter::once(self.bound)
            .chain(self.headers)
            .flatten()
            .copied();
        words
            .chain(elements.flat_map(|element| element.coefficients().map(Poly64::to_bits)))
            .collect()
    }
}

/// A hidden proof, with what its transcript binds first and the headers.
#[derive(Clone, Copy, Debug)]
pub struct Given<'a> {
    /// The proof before its opening.
    pub sumchecks: sumchecks::Given<'a>,
    /// The reduction's header and the opening's.
    pub headers: [&'a [u64]; 2],
    /// The opening's proof, read.
    pub read: &'a Read,
}

/// What the verifier comes to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ran {
    /// The sumchecks'.
    pub sumchecks: sumchecks::Ran,
    /// The lead's.
    pub lead: lead::Ran,
    /// The opening's.
    pub opening: joined::Ran,
}

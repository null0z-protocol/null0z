//! A block's payments merged into one proof (spec: "Scalability"; `docs/recursion.md`): a proof that the
//! payments' own proofs check, so who checks a block reads the transactions and the merge, not the proofs.
//!
//! So far one level: two payments of `N` notes into one merge. A tree of merges over it is the fork's
//! (`gadgets::tree`) and not yet joined here.

use crate::{hiding, shape, sponge, stated};
use p3_flock::gadgets::payment;
use p3_flock::gadgets::taken::Taken;
use p3_flock::gadgets::tree::{self, Carried, Level, Merged as Under, Shape};
use p3_flock::hidden::HiddenProof;
use p3_flock::wiring::fold::FoldProof;
use p3_flock::{Batch, Circuit, FlockConfig, FlockProof, PublicPorts, Wiring, verify_wired};
use tx::Tx;

/// What merges payments of `N` notes and checks the merges: the payment's circuit and links, and the merge's.
/// Seconds to make, so made once.
pub struct Merger<const N: usize> {
    config: FlockConfig,
    /// A payment's circuit, padded as its proof hides it.
    payment: Circuit,
    /// Every payment's links, the public words unpinned.
    links: Wiring,
    /// The merge of two payments.
    level: Level,
}

/// Two payments merged: the merge's proof, and what stands in for each payment's own.
pub struct Merged {
    proof: FlockProof,
    /// Of each payment: what its proof's linear check came to, and the two sums its checker is told.
    carried: [Carried; 2],
    /// The fold of the payments' claims of their links, weighed once.
    folds: Vec<Option<[FoldProof; 2]>>,
}

impl Merged {
    /// The bytes of the merge's proof.
    ///
    /// # Panics
    /// Never: a proof is wire bytes.
    #[must_use]
    pub fn proof_len(&self) -> usize {
        postcard::to_allocvec(&self.proof).expect("a proof is wire bytes").len()
    }
}

impl<const N: usize> Merger<N> {
    /// The merger of the coin's settings; `None` if a payment's circuit does not fit them.
    #[must_use]
    pub fn new() -> Option<Self> {
        let (circuit, (config, log_bits)) = (payment::signed::<N>(), hiding());
        let (payment, links) = (circuit.padded(log_bits), shape::<N>(&circuit, log_bits));
        let level = Level::new(&config, &Batch::new(&payment, 0).ok()?, &links, true, 2, LOG_BLOCK)?;
        Some(Self { config, payment, links, level })
    }

    /// The payments as the tree's walk takes them, given what is carried of each.
    fn under(txs: [(&Tx, u64); 2], carried: &[Carried; 2]) -> Vec<Under> {
        let node = |((tx, t_in), carried): ((&Tx, u64), &Carried)| {
            Under::Node(0, vec![Under::Leaf(stated(tx, t_in))], carried.clone())
        };
        txs.into_iter().zip(carried).map(node).collect()
    }

    /// The merge of two payments whose proofs the transactions carry; `None` if one is not a proof of its
    /// transaction's shape.
    #[must_use]
    pub fn merge(&self, txs: [(&Tx, u64); 2]) -> Option<Merged> {
        let batch = Batch::new(&self.payment, 0).ok()?;
        let read = |(tx, t_in): (&Tx, u64)| {
            let proof = postcard::from_bytes::<HiddenProof>(&tx.proof).ok()?;
            Taken::hidden(&self.config, &batch, &self.links.pinned(&stated(tx, t_in)), &proof)
        };
        let taken = [read(txs[0])?, read(txs[1])?];
        let carried = [0, 1].map(|at| Carried::of(&self.links, taken[at].settling.clone()));
        let carried = [carried[0].clone()?, carried[1].clone()?];
        let (proof, _) = self.level.prove(&self.config, &taken).ok()?;
        let shapes = [Shape { batch, unpinned: &self.links, stated: &self.level.under }];
        let mut claims = vec![Default::default()];
        tree::pins(&shapes, &Self::under(txs, &carried), &mut claims)?;
        let folds = tree::fold(&shapes, &claims, &mut sponge());
        Some(Merged { proof, carried, folds })
    }

    /// Whether `merged` is a merge of these two transactions' payments, their own proofs unread.
    #[must_use]
    pub fn checks(&self, txs: [(&Tx, u64); 2], merged: &Merged) -> bool {
        let Ok(batch) = Batch::new(&self.payment, 0) else { return false };
        let shapes = [Shape { batch, unpinned: &self.links, stated: &self.level.under }];
        let mut claims = vec![Default::default()];
        let Some(pins) = tree::pins(&shapes, &Self::under(txs, &merged.carried), &mut claims) else { return false };
        let (public, links) = (PublicPorts::default(), self.level.unpinned.pinned(&pins));
        tree::holds(&shapes, &claims, &merged.folds, &mut sponge())
            && verify_wired(&self.config, &self.level.batch(), &public, &links, &merged.proof, &mut sponge()).is_ok()
    }
}

/// The instances a merge is dealt over, as a power of two (`docs/recursion.md`: measured at 2^8 to 2^10).
const LOG_BLOCK: usize = 9;

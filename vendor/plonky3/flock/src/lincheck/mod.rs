//! The lincheck: the zerocheck's claims on `A z`, `B z` and `z`, reduced to one claim on `z` (ePrint 2026/1329, Appendix A).
//!
//! The matrices are block-diagonal, so a claim at `(s_out, s_in)` collapses to `2^k_log` terms of the witness folded at `s_out`.
//!
//! The prover forms the column weights of `A_0 + alpha B_0 + alpha^2 I` by one backward walk, pins the constant wire at `alpha^3`, weighs the public words at `alpha^4` and the wiring's links at `alpha^5`, and runs a product sumcheck over the variables of one block of the wiring past the skip (one instance, without a wiring).
//!
//! The verifier closes it by one forward walk, then folds the 64 slices left into one claim at a fresh skip coordinate.
//!
//! Soundness error at most `L (3 + 2 (k_log - 6) + 63 + log_instances) / |E|`, `L` the opening's list size; `log_instances / |E|` is the pin's.
//!
//! Public words add `L (1 + log_instances + 63 + p) / |E|`, `2^p` words the region they lie in.

mod early;
mod linked;
pub(crate) mod prover;
pub(crate) mod sumcheck;
mod transcript;
mod verifier;

#[cfg(test)]
mod tests;

use alloc::vec::Vec;

use p3_challenger::fs::TranscriptError;
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use self::prover::{prove, prove_bits, prove_folded, prove_masked};
pub(crate) use self::sumcheck::ProductSumcheck;
pub(crate) use self::verifier::eq_at;
pub use self::verifier::{Settling, left_weights, reduce, reduce_masked, verify, verify_masked};

/// The words a batch's linear check binds before its claims, which a circuit that replays it takes.
#[must_use]
pub fn header(
    batch: &crate::Batch<'_>,
    public: &crate::ports::PublicPorts,
    wiring: &crate::wiring::Wiring,
) -> alloc::vec::Vec<u64> {
    transcript::LincheckShape::new(batch, public, wiring).header()
}

/// The rounds of a batch's linear check: its sumcheck's variables past the skip.
#[must_use]
pub fn rounds(
    batch: &crate::Batch<'_>,
    public: &crate::ports::PublicPorts,
    wiring: &crate::wiring::Wiring,
) -> usize {
    transcript::LincheckShape::new(batch, public, wiring).rounds()
}

/// [`header`] of `unpinned` pinned by these constants (`Wiring::pinned`), the links not copied.
#[must_use]
pub fn header_pinned(
    batch: &crate::Batch<'_>,
    public: &crate::ports::PublicPorts,
    unpinned: &crate::wiring::Wiring,
    constants: &[u64],
) -> alloc::vec::Vec<u64> {
    transcript::LincheckShape::new(batch, public, unpinned)
        .pinned(unpinned, constants)
        .header()
}

use crate::point::{QuirkyClaim, QuirkyPoint};
use crate::ports::PortsError;
use crate::skip::{K_SKIP, interpolate};
use crate::wiring::WiringError;
use crate::{Batch, Challenge};

/// Every prover message of one lincheck.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LincheckProof {
    /// Per inner round past the skip, `q(0)` and `q(inf)`.
    pub rounds: Vec<[Challenge; 2]>,
    /// The witness at the sumcheck point, one value per low bit pattern.
    pub slices: Vec<Challenge>,
}

/// Why the lincheck verifier rejects.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum LincheckError {
    /// The zerocheck point does not name the witness variables.
    #[error("the zerocheck point names {actual} coordinates past the skip, expected {expected}")]
    PointArity {
        /// The witness variables less the skipped ones.
        expected: usize,
        /// Supplied.
        actual: usize,
    },
    /// Wrong number of sumcheck rounds.
    #[error("the proof carries {actual} rounds, expected {expected}")]
    RoundCount {
        /// The inner variables past the skip.
        expected: usize,
        /// Carried.
        actual: usize,
    },
    /// Wrong number of slices.
    #[error("the proof carries {actual} slices, expected {expected}")]
    SliceCount {
        /// One per skip point.
        expected: usize,
        /// Carried.
        actual: usize,
    },
    /// The transcript refused a message.
    #[error(transparent)]
    Transcript(#[from] TranscriptError),
    /// The public words do not fit the batch.
    #[error(transparent)]
    Ports(#[from] PortsError),
    /// The wiring does not fit the batch.
    #[error(transparent)]
    Wiring(#[from] WiringError),
    /// The sumcheck's final value is not the circuit's terms at its point.
    #[error("the sumcheck's final claim does not match the circuit")]
    FinalCheck,
}

/// Split a zerocheck point's multilinear coordinates into instance and inner ones.
///
/// # Errors
///
/// The point does not name the batch's variables past the skip.
fn split_point<'p>(
    point: &'p QuirkyPoint,
    batch: &Batch<'_>,
) -> Result<(&'p [Challenge], &'p [Challenge]), LincheckError> {
    let expected = batch.log_n() - K_SKIP;
    if point.rest.len() != expected {
        return Err(LincheckError::PointArity {
            expected,
            actual: point.rest.len(),
        });
    }
    Ok(point.rest.split_at(batch.log_instances()))
}

/// The claim the slices leave: their interpolant at a fresh skip coordinate, at the instance and sumcheck coordinates.
pub(crate) fn slice_claim(
    skip: Challenge,
    outer: &[Challenge],
    inner: &[Challenge],
    slices: &[Challenge],
) -> QuirkyClaim {
    QuirkyClaim {
        point: QuirkyPoint {
            skip,
            rest: [outer, inner].concat(),
        },
        value: interpolate(skip, slices),
    }
}

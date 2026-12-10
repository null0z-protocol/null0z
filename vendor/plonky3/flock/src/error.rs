//! Why a Flock proof cannot be made or is rejected.

use thiserror::Error;

use crate::lincheck::LincheckError;
use crate::opening::OpeningError;
use crate::piop::RegionError;
use crate::ports::PortsError;
use crate::wiring::WiringError;
use crate::zerocheck::ZerocheckError;

/// Why a proof cannot be made.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ProvingError {
    /// The commitment or its opening failed.
    #[error(transparent)]
    Opening(#[from] OpeningError),
    /// The public words do not fit the batch or the witness.
    #[error(transparent)]
    Ports(#[from] PortsError),
    /// The placement does not hold the batch.
    #[error(transparent)]
    Region(#[from] RegionError),
    /// The wiring does not fit the batch, or the witness breaks a link.
    #[error(transparent)]
    Wiring(#[from] WiringError),
    /// A hidden proof was asked for a circuit, or with a first fold, that the random words do not cover.
    #[error("a kind of 2^{k_log} bits or a first fold of {first_folding} is too small to hide")]
    TooSmall {
        /// The smallest kind's bits, as a power of two.
        k_log: usize,
        /// Variables the first round of the opening folds.
        first_folding: usize,
    },
    /// The prover's own masked zerocheck does not replay.
    #[error(transparent)]
    Zerocheck(#[from] ZerocheckError),
}

/// Why a proof is rejected.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum VerificationError {
    /// The commitment or its opening failed.
    #[error(transparent)]
    Opening(#[from] OpeningError),
    /// The zerocheck failed.
    #[error(transparent)]
    Zerocheck(#[from] ZerocheckError),
    /// The lincheck failed.
    #[error(transparent)]
    Lincheck(#[from] LincheckError),
    /// The public words or their check failed.
    #[error(transparent)]
    Ports(#[from] PortsError),
    /// The placement does not hold the batch.
    #[error(transparent)]
    Region(#[from] RegionError),
    /// The wiring check failed.
    #[error(transparent)]
    Wiring(#[from] WiringError),
    /// The mask's values do not account for what the zerocheck left.
    #[error("the mask does not account for the zerocheck")]
    Mask,
}

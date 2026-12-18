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
    /// A hidden proof was asked for a circuit whose table has no room past its own words for the block: the
    /// low block, the filler and the mask's region.
    #[error("the block of 2^{low} words has no room in the {room} bits past the circuit's")]
    NoRoom {
        /// The block's words, as a power of two.
        low: usize,
        /// The bits of an instance past the circuit's useful ones.
        room: usize,
    },
    /// A hidden proof was asked for a circuit whose first kind has no cube of free words to hide the linear
    /// check's slice with the zerocheck's last values.
    #[error("a cube of 2^{log_words} free words is too small to hide the linear check's slice")]
    NoCube {
        /// The cube's words, as a power of two.
        log_words: usize,
    },
    /// A hidden proof was asked for a circuit with fewer copies of the random gates' part than it must hold.
    #[error("2^{log_copies} copies of the random gates are fewer than the 2^{wanted} asked for")]
    FewGates {
        /// The copies the circuit holds, as a power of two; zero for none.
        log_copies: usize,
        /// The copies the configuration asks for, as a power of two.
        wanted: usize,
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
    /// The circuit's shape is one no hidden proof is made for.
    #[error("no hidden proof is made for a circuit of this shape")]
    Shape,
}

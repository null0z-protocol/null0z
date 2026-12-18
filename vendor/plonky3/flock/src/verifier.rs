//! The Flock verifier: bind the statement and the commitment, replay the PIOP, check the opening.

use p3_binary_pcs::whir::preset::keccak320;
use tracing::instrument;

use crate::Batch;
use crate::config::{FlockChallenger, FlockConfig};
use crate::error::VerificationError;
use crate::piop::{self, Placement};
use crate::ports::PublicPorts;
use crate::proof::FlockProof;
use crate::wiring::Wiring;

/// Verify that a proof's committed witness satisfies every instance of a batch and holds its public port words.
///
/// Without public words the statement is existential: some witness satisfies every instance.
///
/// # Errors
///
/// Returns the first phase that rejects.
#[instrument(skip_all, name = "flock verify", fields(log_n = batch.log_n()))]
pub fn verify(
    config: &FlockConfig,
    batch: &Batch<'_>,
    public: &PublicPorts,
    proof: &FlockProof,
    challenger: &mut FlockChallenger,
) -> Result<(), VerificationError> {
    verify_wired(config, batch, public, &Wiring::default(), proof, challenger)
}

/// As [`verify`], the witness also obeying a wiring between the instances of each block.
///
/// # Errors
///
/// Returns the first phase that rejects.
#[instrument(skip_all, name = "flock verify wired", fields(log_n = batch.log_n()))]
pub fn verify_wired(
    config: &FlockConfig,
    batch: &Batch<'_>,
    public: &PublicPorts,
    wiring: &Wiring,
    proof: &FlockProof,
    challenger: &mut FlockChallenger,
) -> Result<(), VerificationError> {
    // Bind the statement, then the commitment, where the prover did.
    public.bind(batch, wiring, challenger)?;
    let pcs = keccak320::plain_commitment(batch.log_n(), &config.pcs, 1)?;
    pcs.observe(&proof.commitment, challenger);

    // Replay the reductions down to one witness claim, then check its opening.
    #[cfg(feature = "count")]
    let start = counts();
    let claim = piop::verify(
        config.pow_bits,
        batch,
        public,
        wiring,
        &proof.piop,
        &Placement::whole(&pcs),
        challenger,
    )?;
    #[cfg(feature = "count")]
    let after_piop = counts();
    pcs.verify(&proof.commitment, &[claim], &proof.opening, challenger)?;
    #[cfg(feature = "count")]
    std::eprintln!(
        "permutations, multiplications: circuit and wiring {:?}, opening {:?}",
        diff(after_piop, start),
        diff(counts(), after_piop)
    );
    Ok(())
}

/// Permutations and field multiplications so far.
#[cfg(feature = "count")]
fn counts() -> [u64; 2] {
    use core::sync::atomic::Ordering::Relaxed;
    [
        p3_keccak::PERMUTATIONS.load(Relaxed),
        p3_binary_field::POLY320_MULS[0].load(Relaxed),
    ]
}

/// The counts between two readings.
#[cfg(feature = "count")]
fn diff(after: [u64; 2], before: [u64; 2]) -> [u64; 2] {
    [after[0] - before[0], after[1] - before[1]]
}

//! The Flock prover: bind the statement, commit, run the PIOP on the whole commitment, open.

use p3_binary_pcs::whir::preset::keccak320;
use tracing::instrument;

use crate::config::{FlockChallenger, FlockConfig};
use crate::error::ProvingError;
use crate::piop::{self, Placement};
use crate::ports::PublicPorts;
use crate::proof::FlockProof;
use crate::wiring::Wiring;
use crate::{Batch, Witness};

/// Prove that a witness satisfies every instance of a batch and holds its public port words.
///
/// # Errors
///
/// - The public words do not fit the batch, or the witness disagrees with them.
/// - The parameters admit no commitment schedule, or the witness is not the batch's.
#[instrument(skip_all, name = "flock prove", fields(log_n = batch.log_n()))]
pub fn prove(
    config: &FlockConfig,
    batch: &Batch<'_>,
    public: &PublicPorts,
    witness: Witness,
    challenger: &mut FlockChallenger,
) -> Result<FlockProof, ProvingError> {
    prove_wired(
        config,
        batch,
        public,
        &Wiring::default(),
        witness,
        challenger,
    )
}

/// As [`prove`], the witness also obeying a wiring between the instances of each block.
///
/// # Errors
///
/// - As [`prove`], or the wiring does not fit the batch, or the witness breaks a link.
#[instrument(skip_all, name = "flock prove wired", fields(log_n = batch.log_n()))]
pub fn prove_wired(
    config: &FlockConfig,
    batch: &Batch<'_>,
    public: &PublicPorts,
    wiring: &Wiring,
    mut witness: Witness,
    challenger: &mut FlockChallenger,
) -> Result<FlockProof, ProvingError> {
    // The statement first, so every challenge depends on it.
    public.bind(batch, wiring, challenger)?;

    // Then the commitment, so every challenge depends on the witness.
    let pcs = keccak320::plain_commitment(batch.log_n(), &config.pcs, 1)?;
    // The words move into the commitment, which hands them back to the PIOP.
    let (commitment, data) = pcs.commit(witness.take_z(), challenger)?;

    // The circuit, the public words and the wiring, reduced to one claim on the committed bits.
    let (piop, claim) = piop::prove(
        config.pow_bits,
        batch,
        public,
        wiring,
        &witness,
        &Placement::whole(&pcs),
        &data,
        challenger,
    )?;

    // That claim, opened.
    let opening = pcs.open(data, &[claim.claim], &[claim.split.as_ref()], challenger)?;
    Ok(FlockProof {
        commitment,
        piop,
        opening,
    })
}

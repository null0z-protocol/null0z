//! Parameters prover and verifier share, and the sponge every phase draws from.

use p3_binary_pcs::whir::CommitmentParams;
use p3_binary_pcs::whir::preset::keccak320;

/// The Fiat-Shamir sponge every Flock phase shares.
pub type FlockChallenger = keccak320::Challenger;

/// Proof parameters shared by prover and verifier.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FlockConfig {
    /// Bit commitment parameters.
    pub pcs: PcsParams,
    /// Grinding bits before every zerocheck challenge.
    pub pow_bits: usize,
    /// Copies, as a power of two, of the random gates' part a hidden proof's circuit must hold: they hide the
    /// zerocheck's three last values (`gadgets::blind`). Zero asks for none.
    pub random_gates: usize,
}

/// WHIR parameters of the bit commitment.
pub type PcsParams = CommitmentParams;

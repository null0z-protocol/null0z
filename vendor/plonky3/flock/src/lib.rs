//! Flock: batched Boolean R1CS over binary fields.
//!
//! A circuit is a gate list; a batch repeats it on independent instances.
//!
//! Reference: Bünz, Rothblum and Wang, "Flock: Fast Proving for Batch Boolean Computations", ePrint 2026/1329.

#![no_std]

extern crate alloc;
#[cfg(any(test, feature = "count"))]
extern crate std;

mod batch;
mod circuit;
mod config;
mod error;
pub mod gadgets;
pub mod hidden;
pub mod lincheck;
pub mod opening;
pub mod piop;
mod point;
pub mod ports;
mod proof;
mod prover;
mod skip;
mod stream;
mod verifier;
pub mod wiring;
mod witness;
pub mod zerocheck;

#[cfg(test)]
mod tests;
#[cfg(all(test, feature = "blind"))]
mod zk_rank;

pub use batch::{Batch, BatchError};
pub use circuit::{Builder, Circuit, Part, Port, Wire, Word};
pub use config::{FlockChallenger, FlockConfig, PcsParams};
pub use error::{ProvingError, VerificationError};
pub use gadgets::Gadget;
pub use point::{QuirkyClaim, QuirkyPoint};
pub use ports::PublicPorts;
pub use proof::FlockProof;
pub use prover::{prove, prove_wired};
pub use verifier::{verify, verify_wired};
pub use wiring::{Link, Wiring, WiringError};
pub use witness::Witness;

/// The committed field: a witness packs 64 bits per element.
pub type Val = p3_binary_field::Poly64;

/// The challenge field, a cubic extension of the committed field.
pub type Challenge = p3_binary_field::Poly320;

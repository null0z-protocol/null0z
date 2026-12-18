//! WHIR polynomial commitment scheme: commit, prove, and verify.

mod adapter;
pub(crate) mod committer;
/// The weights a hidden opening's verifier carries; public for the tests of the crates above.
#[doc(hidden)]
pub mod hidden;
pub mod proof;
pub mod prover;
mod security;
pub mod utils;
pub mod verifier;
pub mod zk;

pub use adapter::WhirProverData;

#[cfg(test)]
mod tests;

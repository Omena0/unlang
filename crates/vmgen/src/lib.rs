//! `unlang-vmgen`: turns IR into flattened VM artifacts and verifies them
//! against the reference oracle.

pub mod analysis;
pub mod crack;
mod lower;
mod metrics;
mod obfuscate;
mod verify;

pub use analysis::{fold, fold_entry, fold_program, FoldReport};
pub use crack::{crack, crack_entry, CrackResult};
pub use lower::{lower_module, GenOptions};
pub use metrics::{compare, fingerprint, measure, ArtifactMetrics, DiversityReport};
pub use verify::{verify_cases, verify_random, Divergence, Mismatch, VerifyReport};

#[cfg(test)]
mod tests;

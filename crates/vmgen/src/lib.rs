//! `unlang-vmgen`: turns IR into flattened VM artifacts and verifies them
//! against the reference oracle.

mod lower;
mod metrics;
mod obfuscate;
mod verify;

pub use lower::{lower_module, GenOptions};
pub use metrics::{compare, fingerprint, measure, ArtifactMetrics, DiversityReport};
pub use verify::{verify_cases, verify_random, Divergence, Mismatch, VerifyReport};

#[cfg(test)]
mod tests;

//! Attestation seam: verify client integrity before serving.

use crate::ClientId;

/// Evidence a client presents about its integrity (e.g. a TEE quote). Opaque
/// bytes for now.
#[derive(Clone, Debug)]
pub struct Attestation {
    pub quote: Vec<u8>,
}

#[derive(Debug)]
pub enum AttestError {
    /// The attestation was missing or did not verify.
    Invalid,
}

/// Verifies a client's attestation. A real implementation checks a signed TEE
/// quote against known measurements; the defaults here are placeholders.
pub trait Attestor: Send + Sync {
    fn verify(&self, client: &ClientId, attestation: &Attestation) -> Result<(), AttestError>;
}

/// Accept everything. Dev only — performs no verification.
pub struct TrustingAttestor;

impl Attestor for TrustingAttestor {
    fn verify(&self, _client: &ClientId, _attestation: &Attestation) -> Result<(), AttestError> {
        Ok(())
    }
}

/// Minimal placeholder: require a non-empty quote. Not real verification, but
/// it exercises the reject path and marks where quote validation goes.
pub struct NonEmptyAttestor;

impl Attestor for NonEmptyAttestor {
    fn verify(&self, _client: &ClientId, attestation: &Attestation) -> Result<(), AttestError> {
        if attestation.quote.is_empty() {
            Err(AttestError::Invalid)
        } else {
            Ok(())
        }
    }
}

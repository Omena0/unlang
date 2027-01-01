//! Attestation seam: verify client integrity *before* any key is issued.
//!
//! The handshake this enables (orchestrated in [`crate::Server::handle_fetch`]):
//!
//! 1. The server issues a fresh random nonce ([`crate::Server::challenge`]).
//! 2. The client's enclave builds a [`QuotePayload`] — the nonce, the enclave
//!    **code measurement** (hash of what is running), the client-collected
//!    [`EnvReport`] (debugger/VM signals from `unlang-guard`), the bound
//!    [`Hwid`], and platform info — and signs it with the hardware vendor key,
//!    yielding an [`Attestation`].
//! 3. The server verifies the **signature** against the vendor root of trust and
//!    the **measurement** against the set it expects. Crucially, the env report
//!    and HWID are *inside the signed payload*, so they inherit the hardware
//!    signature and cannot be spoofed in transit or forged by a bare client
//!    self-report. The server then checks nonce freshness and the env/HWID
//!    policy against that signed data.
//!
//! Only a full pass yields a session key. A genuine pass also earns a *lower
//! obfuscation level* (the enclave is the protection), while a client that
//! cannot attest at all falls back to the full obfuscation stack.
//!
//! The real vendor verification (Intel DCAP / AMD KDS / etc. — asymmetric quote
//! signatures) plugs in behind the [`Attestor`] trait. The [`MockVendorAttestor`]
//! here stands in with a **symmetric dev MAC** keyed by a shared secret: enough
//! to exercise the signature/measurement/tamper paths end-to-end, insecure by
//! construction (a real deployment never shares the signing key with clients).

use crate::{ClientId, Hwid};
use unlang_guard::EnvReport;
use unlang_ir::secure::{key_words, owf};

/// A 256-bit enclave code measurement (hash of the running code).
pub type Measurement = [u8; 32];

/// The signed evidence a client presents. An **empty** quote means "no hardware
/// attestation available" (a non-enclave client) — handled as the
/// full-obfuscation fallback, not a failure.
#[derive(Clone, Debug, Default)]
pub struct Attestation {
    pub quote: Vec<u8>,
}

impl Attestation {
    pub fn none() -> Self {
        Attestation { quote: Vec::new() }
    }
    pub fn is_present(&self) -> bool {
        !self.quote.is_empty()
    }
}

/// The attested payload, signed inside the quote.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuotePayload {
    pub nonce: [u8; 32],
    pub measurement: Measurement,
    pub env: EnvReport,
    pub hwid: Hwid,
    pub platform: String,
}

/// How much trust a verification earned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttestationStrength {
    /// A genuine vendor-signed quote verified against an expected measurement.
    Genuine,
}

/// A successful verification: the signed payload plus the trust it earned.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attested {
    pub payload: QuotePayload,
    pub strength: AttestationStrength,
}

#[derive(Debug, PartialEq, Eq)]
pub enum AttestError {
    /// Quote was malformed / could not be parsed.
    Malformed,
    /// Signature did not verify against the vendor root of trust.
    BadSignature,
    /// Code measurement is not one the server expects.
    UnknownMeasurement,
}

/// Verifies a client's attestation quote: signature against the vendor root, and
/// measurement against the expected set. Nonce freshness and env/HWID policy are
/// enforced by the server against the returned (signed) payload.
pub trait Attestor: Send + Sync {
    fn verify(&self, client: &ClientId, attestation: &Attestation)
        -> Result<Attested, AttestError>;
}

// ---- dev signer / verifier -------------------------------------------------

/// Serialize a payload to canonical bytes (signed and transmitted).
fn encode_payload(p: &QuotePayload) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&p.nonce);
    b.extend_from_slice(&p.measurement);
    put_opt_u32(&mut b, p.env.tracer_pid);
    b.push(p.env.hypervisor_flag as u8);
    put_opt_str(&mut b, p.env.hypervisor_vendor.as_deref());
    put_opt_str(&mut b, p.env.dmi_vm_hint.as_deref());
    put_str(&mut b, &p.hwid.0);
    put_str(&mut b, &p.platform);
    b
}

fn decode_payload(b: &[u8]) -> Option<QuotePayload> {
    let mut r = Reader { b, i: 0 };
    let nonce: [u8; 32] = r.take(32)?.try_into().ok()?;
    let measurement: [u8; 32] = r.take(32)?.try_into().ok()?;
    let tracer_pid = r.opt_u32()?;
    let hypervisor_flag = r.u8()? != 0;
    let hypervisor_vendor = r.opt_str()?;
    let dmi_vm_hint = r.opt_str()?;
    let hwid = Hwid(r.str()?);
    let platform = r.str()?;
    if r.i != b.len() {
        return None;
    }
    Some(QuotePayload {
        nonce,
        measurement,
        env: EnvReport {
            tracer_pid,
            hypervisor_flag,
            hypervisor_vendor,
            dmi_vm_hint,
        },
        hwid,
        platform,
    })
}

fn put_str(b: &mut Vec<u8>, s: &str) {
    b.extend_from_slice(&(s.len() as u32).to_le_bytes());
    b.extend_from_slice(s.as_bytes());
}
fn put_opt_str(b: &mut Vec<u8>, s: Option<&str>) {
    match s {
        Some(s) => {
            b.push(1);
            put_str(b, s);
        }
        None => b.push(0),
    }
}
fn put_opt_u32(b: &mut Vec<u8>, v: Option<u32>) {
    match v {
        Some(v) => {
            b.push(1);
            b.extend_from_slice(&v.to_le_bytes());
        }
        None => b.push(0),
    }
}

struct Reader<'a> {
    b: &'a [u8],
    i: usize,
}
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let s = self.b.get(self.i..self.i + n)?;
        self.i += n;
        Some(s)
    }
    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }
    fn opt_u32(&mut self) -> Option<Option<u32>> {
        match self.u8()? {
            0 => Some(None),
            _ => Some(Some(self.u32()?)),
        }
    }
    fn str(&mut self) -> Option<String> {
        let n = self.u32()? as usize;
        let s = self.take(n)?;
        String::from_utf8(s.to_vec()).ok()
    }
    fn opt_str(&mut self) -> Option<Option<String>> {
        match self.u8()? {
            0 => Some(None),
            _ => Some(Some(self.str()?)),
        }
    }
}

const MAC_LEN: usize = 32;

/// **Insecure dev MAC** standing in for an asymmetric vendor quote signature.
/// A keyed sponge over `unlang_ir::secure::owf`; the key is sandwiched around
/// the length-prefixed data. Real DCAP/KDS verification replaces this entirely.
fn vendor_mac(key: &[u8; 32], data: &[u8]) -> [u8; MAC_LEN] {
    let kw = key_words(*key);
    let mut s = [
        kw[0] ^ 0x5161_7665_6E64_6F72,
        kw[1] ^ 0x1110_9F8E_7D6C_5B4A,
        kw[2],
        kw[3],
    ];
    let permute = |s: &mut [u64; 4]| {
        for _ in 0..2 {
            s[0] = owf(s[0] ^ s[3]);
            s[1] = owf(s[1] ^ s[0]);
            s[2] = owf(s[2] ^ s[1]);
            s[3] = owf(s[3] ^ s[2]);
        }
    };
    let mut framed = (data.len() as u64).to_le_bytes().to_vec();
    framed.extend_from_slice(data);
    while framed.len() % 8 != 0 {
        framed.push(0);
    }
    for chunk in framed.chunks_exact(8) {
        s[0] ^= u64::from_le_bytes(chunk.try_into().unwrap());
        permute(&mut s);
    }
    for w in kw {
        s[0] ^= w;
        permute(&mut s);
    }
    let mut out = [0u8; MAC_LEN];
    for (i, w) in s.iter().enumerate() {
        out[i * 8..i * 8 + 8].copy_from_slice(&w.to_le_bytes());
    }
    out
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut d = 0u8;
    for (x, y) in a.iter().zip(b) {
        d |= x ^ y;
    }
    d == 0
}

/// Sign a payload with the (dev) vendor key, producing a transmittable quote.
/// In production this is the enclave + hardware vendor; here it is the
/// client-sim used by tests.
pub fn sign_quote(vendor_key: &[u8; 32], payload: &QuotePayload) -> Attestation {
    let mut quote = encode_payload(payload);
    let mac = vendor_mac(vendor_key, &quote);
    quote.extend_from_slice(&mac);
    Attestation { quote }
}

/// Verifies dev-signed quotes: MAC against a shared vendor key, then the
/// measurement against an allowed set. Stands in for real DCAP/KDS verification.
pub struct MockVendorAttestor {
    vendor_key: [u8; 32],
    allowed_measurements: Vec<Measurement>,
}

impl MockVendorAttestor {
    pub fn new(vendor_key: [u8; 32], allowed_measurements: Vec<Measurement>) -> Self {
        MockVendorAttestor {
            vendor_key,
            allowed_measurements,
        }
    }
}

impl Attestor for MockVendorAttestor {
    fn verify(
        &self,
        _client: &ClientId,
        attestation: &Attestation,
    ) -> Result<Attested, AttestError> {
        let q = &attestation.quote;
        if q.len() < MAC_LEN {
            return Err(AttestError::Malformed);
        }
        let (body, mac) = q.split_at(q.len() - MAC_LEN);
        let expected = vendor_mac(&self.vendor_key, body);
        if !ct_eq(&expected, mac) {
            return Err(AttestError::BadSignature);
        }
        let payload = decode_payload(body).ok_or(AttestError::Malformed)?;
        if !self.allowed_measurements.contains(&payload.measurement) {
            return Err(AttestError::UnknownMeasurement);
        }
        Ok(Attested {
            payload,
            strength: AttestationStrength::Genuine,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> QuotePayload {
        QuotePayload {
            nonce: [7u8; 32],
            measurement: [0xAB; 32],
            env: EnvReport::default(),
            hwid: Hwid("HW-1".into()),
            platform: "linux-x86_64".into(),
        }
    }

    #[test]
    fn payload_round_trips() {
        let p = sample();
        assert_eq!(decode_payload(&encode_payload(&p)), Some(p));
    }

    #[test]
    fn genuine_quote_verifies() {
        let key = [0x11; 32];
        let att = MockVendorAttestor::new(key, vec![[0xAB; 32]]);
        let q = sign_quote(&key, &sample());
        let v = att.verify(&ClientId::new("c"), &q).expect("verify");
        assert_eq!(v.strength, AttestationStrength::Genuine);
        assert_eq!(v.payload.hwid.0, "HW-1");
    }

    #[test]
    fn tampered_quote_fails_signature() {
        let key = [0x11; 32];
        let att = MockVendorAttestor::new(key, vec![[0xAB; 32]]);
        let mut q = sign_quote(&key, &sample());
        q.quote[40] ^= 1; // flip a byte in the signed body
        assert_eq!(att.verify(&ClientId::new("c"), &q), Err(AttestError::BadSignature));
    }

    #[test]
    fn wrong_vendor_key_fails() {
        let att = MockVendorAttestor::new([0x22; 32], vec![[0xAB; 32]]);
        let q = sign_quote(&[0x11; 32], &sample());
        assert_eq!(att.verify(&ClientId::new("c"), &q), Err(AttestError::BadSignature));
    }

    #[test]
    fn unexpected_measurement_fails() {
        let key = [0x11; 32];
        let att = MockVendorAttestor::new(key, vec![[0x01; 32]]); // expects a different build
        let q = sign_quote(&key, &sample());
        assert_eq!(att.verify(&ClientId::new("c"), &q), Err(AttestError::UnknownMeasurement));
    }
}

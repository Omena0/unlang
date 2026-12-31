//! Sealed-artifact envelope: symmetric confidentiality for the shipped bytes.
//!
//! The server serializes an artifact ([`crate::serialize`]) and *seals* it
//! before transmission; the client [`unseal`]s it with the same symmetric key
//! and runs it. This hides the artifact's contents from anyone who holds the
//! bytes but not the key.
//!
//! # Honesty about strength (read this)
//!
//! The cipher is a **keystream XOR**: a per-artifact nonce + the key seed a
//! [`SplitMix64`] keystream that is XORed over the payload. This is
//! *obfuscation-grade confidentiality*, **not** cryptographic:
//! - SplitMix64 is not a secure cipher — its output is predictable/invertible
//!   from a few words, so a determined attacker with known plaintext can attack
//!   the keystream. For real strength, swap the keystream for a vetted stream
//!   cipher (ChaCha20 is ~100 dependency-free lines) behind this same API.
//! - The integrity tag is a **self-rolled non-cryptographic hash**, so it
//!   detects wrong keys and accidental corruption, but is not a MAC and does
//!   not stop a deliberate forgery.
//!
//! And the real crux is **key custody**: with [`DevKey`] the key sits in the
//! client, so whoever owns the client owns the key and can unseal — sealing
//! then protects only the bytes *in transit*. Genuine protection needs the key
//! to live where the attacker cannot read it (a server that streams it, or a
//! TEE the CPU can use but not export). [`KeyProvider`] is the seam for that;
//! only the implementation changes.

use crate::serialize::{self, DecodeError};
use crate::Artifact;
use unlang_rtcore::rng::SplitMix64;

const MAGIC: [u8; 4] = *b"ULS1";
const VERSION: u8 = 1;
const TAG_LEN: usize = 8;

/// Supplies the symmetric key used to seal/unseal an artifact. The security of
/// the whole scheme reduces to where this key comes from (see module docs).
pub trait KeyProvider {
    /// The symmetric key. 64 bits today; widen to a byte array when a real
    /// cipher lands — callers go through this trait, so they need not change.
    fn key(&self) -> u64;
}

/// A fixed, locally-held key. **Insecure by construction**: the key is right
/// here in the process, so this protects bytes only against someone who lacks
/// it (e.g. a transit interceptor). For development and tests only.
pub struct DevKey(pub u64);

impl KeyProvider for DevKey {
    fn key(&self) -> u64 {
        self.0
    }
}

/// Failure while unsealing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SealError {
    /// Too short to contain the envelope header.
    TooShort,
    /// Magic bytes did not match.
    BadMagic,
    /// Envelope version not understood.
    BadVersion(u8),
    /// Integrity tag mismatch: wrong key, or the bytes were corrupted/tampered.
    IntegrityFailed,
    /// The decrypted payload was not a valid artifact.
    Decode(DecodeError),
}

impl core::fmt::Display for SealError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            SealError::TooShort => write!(f, "sealed blob too short"),
            SealError::BadMagic => write!(f, "bad magic (not a sealed artifact)"),
            SealError::BadVersion(v) => write!(f, "unsupported seal version {v}"),
            SealError::IntegrityFailed => {
                write!(f, "integrity check failed (wrong key or corrupted data)")
            }
            SealError::Decode(e) => write!(f, "decode after unseal: {e}"),
        }
    }
}

impl std::error::Error for SealError {}

/// A self-rolled, non-cryptographic 64-bit hash (FNV-1a core with a SplitMix
/// finalizer). Used only as an integrity/consistency tag — NOT a MAC.
fn hash64(data: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325; // FNV offset basis
    for &b in data {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01B3); // FNV prime
    }
    // Avalanche the result so small inputs still differ widely.
    let mut z = h;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// A byte keystream derived from (key, nonce) via SplitMix64.
struct Keystream {
    rng: SplitMix64,
    word: [u8; 8],
    used: usize,
}

impl Keystream {
    fn new(key: u64, nonce: u64) -> Self {
        // Mix the nonce thoroughly, then fold in the key, so both affect every
        // byte of the stream.
        let mixed = key ^ SplitMix64::new(nonce).next_u64();
        Keystream {
            rng: SplitMix64::new(mixed),
            word: [0; 8],
            used: 8,
        }
    }
    fn next_byte(&mut self) -> u8 {
        if self.used == 8 {
            self.word = self.rng.next_u64().to_le_bytes();
            self.used = 0;
        }
        let b = self.word[self.used];
        self.used += 1;
        b
    }
    fn xor(&mut self, data: &mut [u8]) {
        for byte in data.iter_mut() {
            *byte ^= self.next_byte();
        }
    }
}

/// Seal an artifact into a transmittable blob under `key.key()`.
///
/// Layout: `ULS1` + version + nonce(8, little-endian) + ciphertext, where the
/// ciphertext is `keystream(key, nonce) XOR ( tag(8) || payload )`, `payload`
/// is [`serialize::encode`], and `tag` is [`hash64`] of the payload. The nonce
/// is the artifact's generation seed, so distinct production builds get
/// distinct keystreams.
pub fn seal(artifact: &Artifact, key: &dyn KeyProvider) -> Vec<u8> {
    let payload = serialize::encode(artifact);
    let nonce = artifact.meta.seed;

    let mut plain = Vec::with_capacity(TAG_LEN + payload.len());
    plain.extend_from_slice(&hash64(&payload).to_le_bytes());
    plain.extend_from_slice(&payload);

    Keystream::new(key.key(), nonce).xor(&mut plain);

    let mut out = Vec::with_capacity(4 + 1 + 8 + plain.len());
    out.extend_from_slice(&MAGIC);
    out.push(VERSION);
    out.extend_from_slice(&nonce.to_le_bytes());
    out.extend_from_slice(&plain);
    out
}

/// Unseal a blob produced by [`seal`] with the matching key.
pub fn unseal(bytes: &[u8], key: &dyn KeyProvider) -> Result<Artifact, SealError> {
    const HEADER: usize = 4 + 1 + 8;
    if bytes.len() < HEADER + TAG_LEN {
        return Err(SealError::TooShort);
    }
    if bytes[..4] != MAGIC {
        return Err(SealError::BadMagic);
    }
    let v = bytes[4];
    if v != VERSION {
        return Err(SealError::BadVersion(v));
    }
    let mut nonce_bytes = [0u8; 8];
    nonce_bytes.copy_from_slice(&bytes[5..13]);
    let nonce = u64::from_le_bytes(nonce_bytes);

    let mut plain = bytes[HEADER..].to_vec();
    Keystream::new(key.key(), nonce).xor(&mut plain);

    let mut tag_bytes = [0u8; 8];
    tag_bytes.copy_from_slice(&plain[..TAG_LEN]);
    let expected = u64::from_le_bytes(tag_bytes);
    let payload = &plain[TAG_LEN..];
    if hash64(payload) != expected {
        return Err(SealError::IntegrityFailed);
    }

    serialize::decode(payload).map_err(SealError::Decode)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::artifact::{Control, GenMeta, NanoOp, Operand, Program, ProgramId, State};
    use unlang_ir::{IntBinOp, IntWidth};
    use unlang_rtcore::Scalar;

    fn art(seed: u64) -> Artifact {
        Artifact {
            programs: vec![Program {
                debug_name: None,
                n_slots: 3,
                param_slots: vec![0],
                ret: Some(Scalar::Int(IntWidth::I64)),
                entry: 0,
                states: vec![
                    State {
                        effect: NanoOp::Move {
                            dst: 1,
                            src: Operand::Imm(7),
                        },
                        control: Control::Next(1),
                    },
                    State {
                        effect: NanoOp::IntBin {
                            dst: 2,
                            op: IntBinOp::Add,
                            width: IntWidth::I64,
                            a: Operand::Slot(0),
                            b: Operand::Slot(1),
                        },
                        control: Control::Ret(Some(Operand::Slot(2))),
                    },
                ],
            }],
            entry: ProgramId(0),
            globals: vec![],
            host_calls: vec![],
            meta: GenMeta {
                seed,
                debug: false,
                program_count: 1,
                total_states: 2,
            },
        }
    }

    #[test]
    fn seal_unseal_round_trips() {
        let a = art(0xA5A5);
        let k = DevKey(0xDEAD_BEEF_CAFE_F00D);
        let blob = seal(&a, &k);
        let back = unseal(&blob, &k).expect("unseal");
        assert_eq!(serialize::encode(&a), serialize::encode(&back));
    }

    #[test]
    fn wrong_key_fails_integrity() {
        let a = art(0xA5A5);
        let blob = seal(&a, &DevKey(1));
        assert_eq!(
            unseal(&blob, &DevKey(2)).unwrap_err(),
            SealError::IntegrityFailed
        );
    }

    #[test]
    fn sealed_bytes_hide_the_payload() {
        // The plaintext serialization must not appear verbatim in the blob.
        let a = art(0xA5A5);
        let plain = serialize::encode(&a);
        let blob = seal(&a, &DevKey(42));
        assert!(
            blob.windows(plain.len()).all(|w| w != &plain[..]),
            "plaintext leaked into sealed blob"
        );
    }

    #[test]
    fn corruption_is_detected() {
        let a = art(0xA5A5);
        let k = DevKey(7);
        let mut blob = seal(&a, &k);
        let last = blob.len() - 1;
        blob[last] ^= 0xFF;
        assert_eq!(unseal(&blob, &k).unwrap_err(), SealError::IntegrityFailed);
    }

    #[test]
    fn distinct_seeds_give_distinct_ciphertext() {
        // Different nonce (seed) => different keystream => different bytes even
        // for structurally similar artifacts under the same key.
        let k = DevKey(99);
        let b1 = seal(&art(1), &k);
        let b2 = seal(&art(2), &k);
        assert_ne!(b1, b2);
    }
}

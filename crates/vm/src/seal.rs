//! Sealed-artifact envelope: symmetric confidentiality for the shipped bytes.
//!
//! The server serializes an artifact ([`crate::serialize`]) and *seals* it
//! before transmission; the client [`unseal`]s it with the same symmetric key
//! and runs it. This hides the artifact's contents from anyone who holds the
//! bytes but not the key.
//!
//! # Honesty about strength (read this)
//!
//! The cipher is **ChaCha20** (RFC 8439, 20 rounds): a 256-bit key and a
//! per-artifact nonce generate the keystream that is XORed over the payload.
//! That is a real, standard stream cipher — confidentiality of the bytes
//! against someone without the key is sound. Two honest caveats remain:
//! - The integrity tag is a **self-rolled non-cryptographic hash**, so it
//!   detects wrong keys and accidental corruption but is **not** an
//!   authenticator: it does not stop a deliberate forgery. (Upgrade to
//!   Poly1305 for AEAD if authentication is needed.) Nonces are per-artifact
//!   (the generation seed); never reuse a (key, nonce) pair for two payloads.
//! - The real crux is still **key custody**: with [`DevKey`] the key sits in
//!   the client, so whoever owns the client owns the key and can unseal —
//!   sealing then protects only the bytes *in transit*. Genuine protection
//!   needs the key to live where the attacker cannot read it (a server that
//!   streams it, or a TEE the CPU can use but not export). [`KeyProvider`] is
//!   the seam for that; only the implementation changes.

use crate::serialize::{self, DecodeError};
use crate::Artifact;
use unlang_rtcore::rng::SplitMix64;

const MAGIC: [u8; 4] = *b"ULS1";
const VERSION: u8 = 2; // v2: ChaCha20 keystream (v1 was SplitMix64 XOR)
const TAG_LEN: usize = 8;

/// Supplies the symmetric key used to seal/unseal an artifact. The security of
/// the whole scheme reduces to where this key comes from (see module docs).
pub trait KeyProvider {
    /// The 256-bit symmetric key for ChaCha20.
    fn key(&self) -> [u8; 32];
}

/// A fixed, locally-held key derived from a 64-bit seed. **Insecure by
/// construction**: the key is right here in the process, so this protects bytes
/// only against someone who lacks it (e.g. a transit interceptor). For
/// development and tests only; a real provider returns a key from custody.
pub struct DevKey(pub u64);

impl KeyProvider for DevKey {
    fn key(&self) -> [u8; 32] {
        // Expand the seed into 32 key bytes with SplitMix64 (a dev-only KDF).
        let mut rng = SplitMix64::new(self.0 ^ 0x6C62_272E_07BB_0142);
        let mut k = [0u8; 32];
        for chunk in k.chunks_mut(8) {
            chunk.copy_from_slice(&rng.next_u64().to_le_bytes());
        }
        k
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

// ---- ChaCha20 (RFC 8439) ---------------------------------------------------

#[inline]
fn quarter_round(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
}

/// One 64-byte ChaCha20 keystream block for (key, counter, nonce).
fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let le = |b: &[u8]| u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    let mut state = [0u32; 16];
    state[0] = 0x6170_7865;
    state[1] = 0x3320_646e;
    state[2] = 0x7962_2d32;
    state[3] = 0x6b20_6574;
    for i in 0..8 {
        state[4 + i] = le(&key[4 * i..]);
    }
    state[12] = counter;
    for i in 0..3 {
        state[13 + i] = le(&nonce[4 * i..]);
    }

    let mut w = state;
    for _ in 0..10 {
        // Column rounds.
        quarter_round(&mut w, 0, 4, 8, 12);
        quarter_round(&mut w, 1, 5, 9, 13);
        quarter_round(&mut w, 2, 6, 10, 14);
        quarter_round(&mut w, 3, 7, 11, 15);
        // Diagonal rounds.
        quarter_round(&mut w, 0, 5, 10, 15);
        quarter_round(&mut w, 1, 6, 11, 12);
        quarter_round(&mut w, 2, 7, 8, 13);
        quarter_round(&mut w, 3, 4, 9, 14);
    }

    let mut out = [0u8; 64];
    for i in 0..16 {
        let v = w[i].wrapping_add(state[i]);
        out[4 * i..4 * i + 4].copy_from_slice(&v.to_le_bytes());
    }
    out
}

/// A ChaCha20 keystream over (key, nonce), counter starting at 0.
struct Keystream {
    key: [u8; 32],
    nonce: [u8; 12],
    counter: u32,
    block: [u8; 64],
    used: usize,
}

impl Keystream {
    fn new(key: [u8; 32], nonce: [u8; 12]) -> Self {
        Keystream {
            key,
            nonce,
            counter: 0,
            block: [0; 64],
            used: 64,
        }
    }
    fn next_byte(&mut self) -> u8 {
        if self.used == 64 {
            self.block = chacha20_block(&self.key, self.counter, &self.nonce);
            self.counter = self.counter.wrapping_add(1);
            self.used = 0;
        }
        let b = self.block[self.used];
        self.used += 1;
        b
    }
    fn xor(&mut self, data: &mut [u8]) {
        for byte in data.iter_mut() {
            *byte ^= self.next_byte();
        }
    }
}

/// Derive ChaCha20's 96-bit nonce from the artifact's 64-bit generation seed.
fn nonce12(seed: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[..8].copy_from_slice(&seed.to_le_bytes());
    n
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

    Keystream::new(key.key(), nonce12(nonce)).xor(&mut plain);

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
    Keystream::new(key.key(), nonce12(nonce)).xor(&mut plain);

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
    fn chacha20_rfc8439_block_vector() {
        // RFC 8439 section 2.3.2 known-answer test for the block function.
        let mut key = [0u8; 32];
        for (i, k) in key.iter_mut().enumerate() {
            *k = i as u8;
        }
        let nonce = [
            0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00,
        ];
        let block = chacha20_block(&key, 1, &nonce);
        let expected: [u8; 64] = [
            0x10, 0xf1, 0xe7, 0xe4, 0xd1, 0x3b, 0x59, 0x15, 0x50, 0x0f, 0xdd, 0x1f, 0xa3, 0x20,
            0x71, 0xc4, 0xc7, 0xd1, 0xf4, 0xc7, 0x33, 0xc0, 0x68, 0x03, 0x04, 0x22, 0xaa, 0x9a,
            0xc3, 0xd4, 0x6c, 0x4e, 0xd2, 0x82, 0x64, 0x46, 0x07, 0x9f, 0xaa, 0x09, 0x14, 0xc2,
            0xd7, 0x05, 0xd9, 0x8b, 0x02, 0xa2, 0xb5, 0x12, 0x9c, 0xd1, 0xde, 0x16, 0x4e, 0xb9,
            0xcb, 0xd0, 0x83, 0xe8, 0xa2, 0x50, 0x3c, 0x4e,
        ];
        assert_eq!(block, expected, "ChaCha20 block does not match RFC 8439");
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

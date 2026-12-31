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
const VERSION: u8 = 3; // v3: ChaCha20-Poly1305 AEAD (v2 ChaCha20+hash, v1 XOR)
const TAG_LEN: usize = 16;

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

// ---- Poly1305 (RFC 8439) ---------------------------------------------------
//
// One-time authenticator over a 32-byte key (r‖s). 130-bit modular arithmetic
// via five 26-bit limbs (the "donna" formulation). Produces a 16-byte tag.

fn le32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

fn poly1305(msg: &[u8], key: &[u8; 32]) -> [u8; 16] {
    // Load and clamp r into 26-bit limbs.
    let r0 = le32(&key[0..]) & 0x3ff_ffff;
    let r1 = (le32(&key[3..]) >> 2) & 0x3ff_ff03;
    let r2 = (le32(&key[6..]) >> 4) & 0x3ff_c0ff;
    let r3 = (le32(&key[9..]) >> 6) & 0x3f0_3fff;
    let r4 = (le32(&key[12..]) >> 8) & 0x00f_ffff;
    let (s1, s2, s3, s4) = (r1 * 5, r2 * 5, r3 * 5, r4 * 5);

    let (mut h0, mut h1, mut h2, mut h3, mut h4) = (0u32, 0u32, 0u32, 0u32, 0u32);

    let mut i = 0;
    while i < msg.len() {
        let n = (msg.len() - i).min(16);
        let mut block = [0u8; 16];
        block[..n].copy_from_slice(&msg[i..i + n]);
        // The appended 1 bit: at bit 2^128 for a full block (limb h4 bit 24),
        // or just past the data for a final short block.
        let hibit = if n == 16 {
            1 << 24
        } else {
            block[n] = 1;
            0
        };

        h0 += le32(&block[0..]) & 0x3ff_ffff;
        h1 += (le32(&block[3..]) >> 2) & 0x3ff_ffff;
        h2 += (le32(&block[6..]) >> 4) & 0x3ff_ffff;
        h3 += (le32(&block[9..]) >> 6) & 0x3ff_ffff;
        h4 += (le32(&block[12..]) >> 8) | hibit;

        // h *= r  mod 2^130-5
        let d0 = h0 as u64 * r0 as u64
            + h1 as u64 * s4 as u64
            + h2 as u64 * s3 as u64
            + h3 as u64 * s2 as u64
            + h4 as u64 * s1 as u64;
        let d1 = h0 as u64 * r1 as u64
            + h1 as u64 * r0 as u64
            + h2 as u64 * s4 as u64
            + h3 as u64 * s3 as u64
            + h4 as u64 * s2 as u64;
        let d2 = h0 as u64 * r2 as u64
            + h1 as u64 * r1 as u64
            + h2 as u64 * r0 as u64
            + h3 as u64 * s4 as u64
            + h4 as u64 * s3 as u64;
        let d3 = h0 as u64 * r3 as u64
            + h1 as u64 * r2 as u64
            + h2 as u64 * r1 as u64
            + h3 as u64 * r0 as u64
            + h4 as u64 * s4 as u64;
        let d4 = h0 as u64 * r4 as u64
            + h1 as u64 * r3 as u64
            + h2 as u64 * r2 as u64
            + h3 as u64 * r1 as u64
            + h4 as u64 * r0 as u64;

        let mut c;
        c = d0 >> 26;
        h0 = d0 as u32 & 0x3ff_ffff;
        let d1 = d1 + c;
        c = d1 >> 26;
        h1 = d1 as u32 & 0x3ff_ffff;
        let d2 = d2 + c;
        c = d2 >> 26;
        h2 = d2 as u32 & 0x3ff_ffff;
        let d3 = d3 + c;
        c = d3 >> 26;
        h3 = d3 as u32 & 0x3ff_ffff;
        let d4 = d4 + c;
        c = d4 >> 26;
        h4 = d4 as u32 & 0x3ff_ffff;
        h0 += (c as u32) * 5;
        c = (h0 >> 26) as u64;
        h0 &= 0x3ff_ffff;
        h1 += c as u32;

        i += n;
    }

    // Full carry.
    let mut c;
    c = h1 >> 26;
    h1 &= 0x3ff_ffff;
    h2 += c;
    c = h2 >> 26;
    h2 &= 0x3ff_ffff;
    h3 += c;
    c = h3 >> 26;
    h3 &= 0x3ff_ffff;
    h4 += c;
    c = h4 >> 26;
    h4 &= 0x3ff_ffff;
    h0 += c * 5;
    c = h0 >> 26;
    h0 &= 0x3ff_ffff;
    h1 += c;

    // Compute h + -p (i.e. h - p) and select if no borrow (h >= p).
    let mut g0 = h0.wrapping_add(5);
    c = g0 >> 26;
    g0 &= 0x3ff_ffff;
    let mut g1 = h1 + c;
    c = g1 >> 26;
    g1 &= 0x3ff_ffff;
    let mut g2 = h2 + c;
    c = g2 >> 26;
    g2 &= 0x3ff_ffff;
    let mut g3 = h3 + c;
    c = g3 >> 26;
    g3 &= 0x3ff_ffff;
    let g4 = (h4 + c).wrapping_sub(1 << 26);

    // mask = 0xffffffff if g4 did NOT borrow (h >= p), else 0.
    let mask = (g4 >> 31).wrapping_sub(1);
    let nmask = !mask;
    h0 = (h0 & nmask) | (g0 & mask);
    h1 = (h1 & nmask) | (g1 & mask);
    h2 = (h2 & nmask) | (g2 & mask);
    h3 = (h3 & nmask) | (g3 & mask);
    h4 = (h4 & nmask) | (g4 & mask);

    // Serialize h to 4 x 32-bit words, then add s.
    let f0 = (h0 | (h1 << 26)) as u64;
    let f1 = ((h1 >> 6) | (h2 << 20)) as u64;
    let f2 = ((h2 >> 12) | (h3 << 14)) as u64;
    let f3 = ((h3 >> 18) | (h4 << 8)) as u64;

    let mut acc;
    let mut out = [0u8; 16];
    acc = f0 + le32(&key[16..]) as u64;
    out[0..4].copy_from_slice(&(acc as u32).to_le_bytes());
    acc = f1 + le32(&key[20..]) as u64 + (acc >> 32);
    out[4..8].copy_from_slice(&(acc as u32).to_le_bytes());
    acc = f2 + le32(&key[24..]) as u64 + (acc >> 32);
    out[8..12].copy_from_slice(&(acc as u32).to_le_bytes());
    acc = f3 + le32(&key[28..]) as u64 + (acc >> 32);
    out[12..16].copy_from_slice(&(acc as u32).to_le_bytes());
    out
}

/// Constant-time 16-byte comparison.
fn ct_eq16(a: &[u8], b: &[u8]) -> bool {
    if a.len() != 16 || b.len() != 16 {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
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
    fn new(key: [u8; 32], nonce: [u8; 12], counter: u32) -> Self {
        Keystream {
            key,
            nonce,
            counter,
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

/// The Poly1305 one-time key for (key, nonce): first 32 bytes of ChaCha20
/// keystream block 0 (RFC 8439 §2.6).
fn poly_key(key: &[u8; 32], nonce: &[u8; 12]) -> [u8; 32] {
    let block = chacha20_block(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&block[..32]);
    otk
}

/// Poly1305 MAC input for AEAD with empty AAD (RFC 8439 §2.8):
/// `ciphertext ‖ pad16(ciphertext) ‖ 0u64 ‖ len(ciphertext) as u64 LE`.
fn aead_mac(ciphertext: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(ciphertext.len() + 32);
    m.extend_from_slice(ciphertext);
    if ciphertext.len() % 16 != 0 {
        m.resize(m.len() + (16 - ciphertext.len() % 16), 0);
    }
    m.extend_from_slice(&0u64.to_le_bytes()); // AAD length (none)
    m.extend_from_slice(&(ciphertext.len() as u64).to_le_bytes());
    m
}

/// Seal an artifact into a transmittable blob under `key.key()` using
/// ChaCha20-Poly1305 AEAD.
///
/// Layout: `ULS1` + version + nonce(8, little-endian) + ciphertext + tag(16).
/// The ciphertext is ChaCha20(payload) with the data counter starting at 1,
/// `payload` is [`serialize::encode`], and `tag` is Poly1305 over the AEAD MAC
/// input keyed by block 0. The nonce is the artifact's generation seed.
pub fn seal(artifact: &Artifact, key: &dyn KeyProvider) -> Vec<u8> {
    let payload = serialize::encode(artifact);
    let seed = artifact.meta.seed;
    let k = key.key();
    let nonce = nonce12(seed);

    let mut ct = payload;
    Keystream::new(k, nonce, 1).xor(&mut ct);

    let tag = poly1305(&aead_mac(&ct), &poly_key(&k, &nonce));

    let mut out = Vec::with_capacity(4 + 1 + 8 + ct.len() + TAG_LEN);
    out.extend_from_slice(&MAGIC);
    out.push(VERSION);
    out.extend_from_slice(&seed.to_le_bytes());
    out.extend_from_slice(&ct);
    out.extend_from_slice(&tag);
    out
}

/// Unseal a blob produced by [`seal`] with the matching key. The Poly1305 tag
/// is verified (constant-time) before decryption; a wrong key, corruption or
/// forgery fails with [`SealError::IntegrityFailed`].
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
    let seed = u64::from_le_bytes(nonce_bytes);
    let nonce = nonce12(seed);
    let k = key.key();

    let ct = &bytes[HEADER..bytes.len() - TAG_LEN];
    let tag = &bytes[bytes.len() - TAG_LEN..];

    let expected = poly1305(&aead_mac(ct), &poly_key(&k, &nonce));
    if !ct_eq16(&expected, tag) {
        return Err(SealError::IntegrityFailed);
    }

    let mut payload = ct.to_vec();
    Keystream::new(k, nonce, 1).xor(&mut payload);
    serialize::decode(&payload).map_err(SealError::Decode)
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
    fn poly1305_rfc8439_vector() {
        // RFC 8439 section 2.5.2 known-answer test.
        let key: [u8; 32] = [
            0x85, 0xd6, 0xbe, 0x78, 0x57, 0x55, 0x6d, 0x33, 0x7f, 0x44, 0x52, 0xfe, 0x42, 0xd5,
            0x06, 0xa8, 0x01, 0x03, 0x80, 0x8a, 0xfb, 0x0d, 0xb2, 0xfd, 0x4a, 0xbf, 0xf6, 0xaf,
            0x41, 0x49, 0xf5, 0x1b,
        ];
        let msg = b"Cryptographic Forum Research Group";
        let tag = poly1305(msg, &key);
        let expected: [u8; 16] = [
            0xa8, 0x06, 0x1d, 0xc1, 0x30, 0x51, 0x36, 0xc6, 0xc2, 0x2b, 0x8b, 0xaf, 0x0c, 0x01,
            0x27, 0xa9,
        ];
        assert_eq!(tag, expected, "Poly1305 does not match RFC 8439");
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

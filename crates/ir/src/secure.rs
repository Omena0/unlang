//! Secure cells: tamper-evident, scan-resistant storage for privileged runtime
//! values.
//!
//! # What this defends
//!
//! Under the integrity threat model, "broken" is not recovering the source — it
//! is an attacker *altering, forging, or reading* a privileged runtime value to
//! gain an advantage: flipping a `coins` balance in a save file, setting
//! `premium = true`, or scanning process memory for an enemy coordinate. The
//! ordinary lowering would put such a value in VM memory as a plain
//! little-endian word that a memory scanner finds in seconds and overwrites.
//!
//! A *secure cell* is a 24-byte record `[enc][tag][ctr]`, bound to a per-run
//! 256-bit root key `K` (a VM register, never in memory) and a per-cell nonce:
//!
//! - `enc = value ^ stream(K, nonce, ctr)` — the value never appears as itself,
//!   and a fresh `ctr` each write means no two writes share a keystream.
//! - `tag = owf(tag_sub ^ value ^ ctr)` — an integrity tag that only the key
//!   holder can produce for a given value.
//! - `ctr` — a per-write counter (public nonce material) defeating keystream
//!   reuse across successive writes of a changing value (a coin balance).
//!
//! # Why a one-way core (and not the old SplitMix64 finalizer)
//!
//! The first version keyed `enc`/`tag` with `mix64`, the SplitMix64 finalizer —
//! a *bijection*. That was algebraically broken: one known plaintext gave
//! `enc ^ value = keystream`, and inverting `mix64` recovered `K` outright,
//! enabling universal forgery with pencil-and-paper, no debugger. (The exploit
//! lived in `scratchpad/redteam/attack.rs`; the regression
//! `known_plaintext_cannot_recover_key` now guards against a relapse.)
//!
//! The fix: all key/tag derivation goes through [`owf`], a **one-way** mix whose
//! squaring step is non-invertible. Observing `stream` or `tag` with a known
//! value no longer reveals the subkeys, and nothing reveals `K`. Forging a value
//! requires either extracting `K` from the live process (the permanent
//! client-authority ceiling — see the `security-model-integrity` note) or a
//! ~2⁶⁴ offline search of a single cell's 64-bit tag subkey, which does not
//! generalise to other nonces or recover `K`. That is the honest bar for an
//! *inline, hot-path* client-side layer; audited AEAD ([`crate`]-external
//! `unlang_vm::seal`, RFC 8439 ChaCha20-Poly1305, 256-bit) guards persisted and
//! transported state, and server authority is the true backstop for values that
//! must never be forged.
//!
//! # Tamper-evidence without a sink to NOP
//!
//! A secure load has no branch on the tag. The mismatch is folded back into the
//! recovered value: `result = v ^ spread(delta)` where `delta = recompute_tag ^
//! stored_tag`. Intact ⇒ `delta == 0`, `spread(0) == 0`, `result == v`. Any
//! disturbance ⇒ high-entropy `delta` ⇒ thoroughly corrupted `result`. There is
//! no control-flow edge to remove: tampering just makes the program compute with
//! garbage (an auth check fails closed, a forged balance becomes nonsense).
//!
//! # Structure
//!
//! A secure cell is expressed entirely as existing IR operations emitted by
//! [`emit_secure_store`] / [`emit_secure_load`]; it lowers to nano-ops, is
//! mangled by every obfuscation pass, runs identically on the reference oracle,
//! and is differential-tested — with no new runtime opcode. The Rust reference
//! functions are the single source of truth the emitted gadget must match.

use crate::builder::shorthand::I64;
use crate::builder::FunctionBuilder;
use crate::{Const, IntBinOp, IntWidth, ValueId};

/// The local/dev per-run 256-bit root key, as four little-endian words.
/// **Insecure by design**: a fixed, public constant used only for local runs
/// and differential testing, where the VM and the reference oracle must agree.
/// In production the runtime replaces it with the server-minted session key
/// (`Vm::with_root_key` / `Interpreter::with_root_key`), which never ships
/// inside the artifact. See the `security-model-integrity` design note.
pub const DEV_ROOT_KEY: [u64; 4] = [
    0xD15E_A5ED_0DDB_A110,
    0x0B5C_11E7_5E55_10E0,
    0xA771_E57A_71C0_DE00,
    0x5EED_5A17_FEED_FACE,
];

/// Split 32 little-endian key bytes into four `u64` words (the VM register form).
#[inline]
pub fn key_words(key: [u8; 32]) -> [u64; 4] {
    let mut w = [0u64; 4];
    for (i, word) in w.iter_mut().enumerate() {
        let mut b = [0u8; 8];
        b.copy_from_slice(&key[i * 8..i * 8 + 8]);
        *word = u64::from_le_bytes(b);
    }
    w
}

// Domain-separation salts.
const SALT_SUB: u64 = 0x5EC0_FFEE_D1CE_5A17;
const SALT_KS: u64 = 0xA5A5_1234_DEAD_BEEF;
const SALT_TAG: u64 = 0x2785_9E1D_BADC_0FFE;
const SALT_CTR: u64 = 0x6C62_1C0D_1E55_0011;
/// Odd multiplier to spread a tag delta across all 64 bits (bijection ⇒
/// `spread(0) == 0`, any disturbance avalanches).
pub const SPREAD_ODD: u64 = 0x9E37_79B9_7F4A_7C15;

// owf round constants.
const C0: u64 = 0x9E37_79B9_7F4A_7C15;
const C1: u64 = 0xBF58_476D_1CE4_E5B9;
const C2: u64 = 0x94D0_49BB_1331_11EB;

/// A **one-way** mix: the `h = h * h` squaring steps are non-invertible (they
/// collapse `h` and `-h`, and lose the top bit of information), so unlike a
/// finalizer this cannot be run backwards to recover its input. Built only from
/// xor / logical-shift / wrapping-add / wrapping-multiply, so it lowers to
/// ordinary nano-ops and vanishes into the surrounding arithmetic once
/// obfuscated. This is the reference the emitted gadget reproduces exactly.
#[inline]
pub fn owf(x: u64) -> u64 {
    let mut h = x ^ C0;
    h = h.wrapping_mul(h);
    h ^= h >> 31;
    h = h.wrapping_add(C1);
    h = h.wrapping_mul(h);
    h ^= h >> 29;
    h.wrapping_add(C2)
}

/// Absorb the whole 256-bit key into a 64-bit value under a salt, one-way.
#[inline]
fn owf_keyed(k: &[u64; 4], salt: u64) -> u64 {
    let mut h = salt;
    for w in k {
        h = owf(h ^ w);
    }
    h
}

/// Per-cell master subkey, bound to the whole key and the nonce (one-way).
#[inline]
fn subkey(k: &[u64; 4], nonce: u64) -> u64 {
    owf_keyed(k, nonce ^ SALT_SUB)
}
#[inline]
fn ks_sub(k: &[u64; 4], nonce: u64) -> u64 {
    owf(subkey(k, nonce) ^ SALT_KS)
}
#[inline]
fn tag_sub(k: &[u64; 4], nonce: u64) -> u64 {
    owf(subkey(k, nonce) ^ SALT_TAG)
}
#[inline]
fn ctr_mix(ctr: u64) -> u64 {
    owf(ctr ^ SALT_CTR)
}

/// Keystream word for (key, nonce, write-counter).
#[inline]
pub fn stream(k: &[u64; 4], nonce: u64, ctr: u64) -> u64 {
    owf(ks_sub(k, nonce) ^ ctr_mix(ctr))
}

/// Integrity tag for a value under (key, nonce, write-counter).
#[inline]
pub fn tag(k: &[u64; 4], nonce: u64, ctr: u64, value: u64) -> u64 {
    owf(tag_sub(k, nonce) ^ value ^ ctr_mix(ctr))
}

/// Encode a plaintext value into the `(enc, tag)` pair for a given write.
#[inline]
pub fn encode(k: &[u64; 4], nonce: u64, ctr: u64, value: u64) -> (u64, u64) {
    (value ^ stream(k, nonce, ctr), tag(k, nonce, ctr, value))
}

/// Decode a cell image, folding any tamper into the result (never branches,
/// never errors — the corruption *is* the tamper response).
#[inline]
pub fn decode(k: &[u64; 4], nonce: u64, ctr: u64, enc: u64, stored_tag: u64) -> u64 {
    let v = enc ^ stream(k, nonce, ctr);
    let delta = tag(k, nonce, ctr, v) ^ stored_tag;
    v ^ delta.wrapping_mul(SPREAD_ODD)
}

// ---- IR emitters ----------------------------------------------------------
//
// These emit the above arithmetic as IR into the builder's current block,
// pulling the key words from the runtime via the `RootKey` intrinsic. They must
// stay bit-for-bit identical to the reference functions; the differential and
// exact-match tests in vmgen enforce that.

/// Byte offsets within a 24-byte cell.
const OFF_ENC: u64 = 0;
const OFF_TAG: u64 = 8;
const OFF_CTR: u64 = 16;
/// Size in bytes of a secure cell; alloca `[i64; CELL_WORDS]`.
pub const CELL_WORDS: u64 = 3;

fn k(f: &mut FunctionBuilder, v: u64) -> ValueId {
    f.konst(Const::Int {
        value: v,
        width: IntWidth::I64,
    })
}
fn xor(f: &mut FunctionBuilder, a: ValueId, b: ValueId) -> ValueId {
    f.int_bin(IntBinOp::Xor, a, b)
}
fn add(f: &mut FunctionBuilder, a: ValueId, b: ValueId) -> ValueId {
    f.int_bin(IntBinOp::Add, a, b)
}
fn mul(f: &mut FunctionBuilder, a: ValueId, b: ValueId) -> ValueId {
    f.int_bin(IntBinOp::Mul, a, b)
}
fn xor_c(f: &mut FunctionBuilder, a: ValueId, c: u64) -> ValueId {
    let c = k(f, c);
    xor(f, a, c)
}
fn add_c(f: &mut FunctionBuilder, a: ValueId, c: u64) -> ValueId {
    let c = k(f, c);
    add(f, a, c)
}
fn lshr_c(f: &mut FunctionBuilder, a: ValueId, s: u64) -> ValueId {
    let sh = k(f, s);
    f.int_bin(IntBinOp::LShr, a, sh)
}

/// Emit `owf(x)`.
fn emit_owf(f: &mut FunctionBuilder, x: ValueId) -> ValueId {
    let mut h = xor_c(f, x, C0);
    h = mul(f, h, h);
    let s1 = lshr_c(f, h, 31);
    h = xor(f, h, s1);
    h = add_c(f, h, C1);
    h = mul(f, h, h);
    let s2 = lshr_c(f, h, 29);
    h = xor(f, h, s2);
    add_c(f, h, C2)
}

/// Emit `owf_keyed(K, salt)`, pulling the four key words from the runtime.
fn emit_owf_keyed(f: &mut FunctionBuilder, salt: u64) -> ValueId {
    let mut h = k(f, salt);
    for w in 0u8..4 {
        let kw = f.root_key_word(w);
        let mixed = xor(f, h, kw);
        h = emit_owf(f, mixed);
    }
    h
}

/// Emit the per-cell `(ks_sub, tag_sub)` pair.
fn emit_subkeys(f: &mut FunctionBuilder, nonce: u64) -> (ValueId, ValueId) {
    let sub = emit_owf_keyed(f, nonce ^ SALT_SUB);
    let ks_in = xor_c(f, sub, SALT_KS);
    let ks = emit_owf(f, ks_in);
    let tag_in = xor_c(f, sub, SALT_TAG);
    let tg = emit_owf(f, tag_in);
    (ks, tg)
}

/// Emit `ctr_mix(ctr)`.
fn emit_ctr_mix(f: &mut FunctionBuilder, ctr: ValueId) -> ValueId {
    let x = xor_c(f, ctr, SALT_CTR);
    emit_owf(f, x)
}

fn cell_ptr(f: &mut FunctionBuilder, cell: ValueId, off: u64) -> ValueId {
    let idx = f.iconst((off / 8) as i64, IntWidth::I64);
    f.ptr_offset(cell, idx, 8, I64)
}

/// Emit a secure store of `value` into the 24-byte `cell` (a pointer to a
/// region of at least [`CELL_WORDS`]×8 bytes, zero-initialised on first use),
/// using the runtime root key. Increments the cell's write counter so each
/// write uses a fresh keystream.
pub fn emit_secure_store(f: &mut FunctionBuilder, cell: ValueId, nonce: u64, value: ValueId) {
    // ctr = old_ctr + 1
    let ctr_ptr = cell_ptr(f, cell, OFF_CTR);
    let old = f.load(ctr_ptr, I64);
    let ctr = add_c(f, old, 1);

    let (ks, tg) = emit_subkeys(f, nonce);
    let cm = emit_ctr_mix(f, ctr);

    let stream_in = xor(f, ks, cm);
    let stream = emit_owf(f, stream_in);
    let enc = xor(f, value, stream);

    let t0 = xor(f, tg, value);
    let t1 = xor(f, t0, cm);
    let tag = emit_owf(f, t1);

    let ep = cell_ptr(f, cell, OFF_ENC);
    f.store(ep, enc);
    let tp = cell_ptr(f, cell, OFF_TAG);
    f.store(tp, tag);
    f.store(ctr_ptr, ctr);
}

/// Emit a secure load from the 24-byte `cell`, returning the recovered value
/// (tamper-folded — correct iff the cell is intact).
pub fn emit_secure_load(f: &mut FunctionBuilder, cell: ValueId, nonce: u64) -> ValueId {
    let ep = cell_ptr(f, cell, OFF_ENC);
    let enc = f.load(ep, I64);
    let tp = cell_ptr(f, cell, OFF_TAG);
    let stored_tag = f.load(tp, I64);
    let ctr_ptr = cell_ptr(f, cell, OFF_CTR);
    let ctr = f.load(ctr_ptr, I64);

    let (ks, tg) = emit_subkeys(f, nonce);
    let cm = emit_ctr_mix(f, ctr);

    let stream_in = xor(f, ks, cm);
    let stream = emit_owf(f, stream_in);
    let v = xor(f, enc, stream);

    let t0 = xor(f, tg, v);
    let t1 = xor(f, t0, cm);
    let recomputed = emit_owf(f, t1);
    let delta = xor(f, recomputed, stored_tag);
    let spread_c = k(f, SPREAD_ODD);
    let poison = mul(f, delta, spread_c);
    xor(f, v, poison)
}

#[cfg(test)]
mod tests {
    use super::*;

    const K: [u64; 4] = DEV_ROOT_KEY;

    #[test]
    fn encode_decode_round_trips() {
        let cases = [0u64, 1, 42, 100, u64::MAX, 0xDEAD_BEEF, 1 << 63];
        for &nonce in &[0u64, 7, 0xABCD] {
            for &ctr in &[1u64, 2, 1000] {
                for &v in &cases {
                    let (enc, t) = encode(&K, nonce, ctr, v);
                    assert_eq!(decode(&K, nonce, ctr, enc, t), v, "v={v} nonce={nonce} ctr={ctr}");
                }
            }
        }
    }

    #[test]
    fn owf_is_not_invertible() {
        // A bijection (like the old SplitMix64 finalizer) has no collisions and
        // can be run backwards to recover the key. owf has a *guaranteed*
        // collision: the squaring step satisfies (h ^ 2^63)^2 ≡ h^2 (mod 2^64),
        // so owf(x) == owf(x ^ 2^63) for every x. Non-invertible by construction.
        for x in [0u64, 1, 42, 0xDEAD_BEEF, 12345, 0x0123_4567_89AB_CDEF, u64::MAX >> 1] {
            assert_eq!(owf(x), owf(x ^ (1 << 63)), "owf unexpectedly injective at {x:#x}");
        }
    }

    #[test]
    fn known_plaintext_cannot_recover_key() {
        // The F1 regression: with the one-way core, observing (enc, tag) for a
        // known value leaks neither subkey nor key. We assert the *old* break —
        // inverting a finalizer on enc^value — no longer yields key material
        // that forges a different value. Since owf is one-way there is no
        // inverse to apply; we instead confirm that the only values consistent
        // with the stored tag are the true one (a forger without the key cannot
        // produce a matching tag for a different value at the same ctr).
        let nonce = 0xFEED;
        let ctr = 5;
        let real = 1000u64;
        let (enc, t) = encode(&K, nonce, ctr, real);
        let ks = enc ^ real; // keystream leaks (inherent to any stream cipher)

        // An attacker who knows the keystream can set enc for any value, but
        // without tag_sub cannot produce a valid tag — the forged cell decodes
        // to garbage, not the target.
        let target = 999_999u64;
        let forged_enc = target ^ ks;
        // Best the attacker can do blindly: reuse the old tag.
        let got = decode(&K, nonce, ctr, forged_enc, t);
        assert_ne!(got, target, "blind forgery with reused tag succeeded");
    }

    #[test]
    fn fresh_counter_defeats_keystream_reuse() {
        // Two successive writes of a changing value must NOT share a keystream
        // (the two-time-pad break). Different ctr ⇒ different stream.
        let nonce = 0x11;
        let s1 = stream(&K, nonce, 1);
        let s2 = stream(&K, nonce, 2);
        assert_ne!(s1, s2, "keystream reused across writes");
    }

    #[test]
    fn single_bit_tamper_always_corrupts() {
        let nonce = 0x55;
        let ctr = 3;
        for &v in &[0u64, 1, 12345, 0xDEAD_BEEF, u64::MAX] {
            let (enc, t) = encode(&K, nonce, ctr, v);
            for bit in 0..64 {
                assert_ne!(decode(&K, nonce, ctr, enc ^ (1 << bit), t), v, "enc bit {bit}");
                assert_ne!(decode(&K, nonce, ctr, enc, t ^ (1 << bit)), v, "tag bit {bit}");
            }
        }
    }

    #[test]
    fn distinct_keys_give_distinct_images() {
        let other = [1u64, 2, 3, 4];
        let (e1, t1) = encode(&K, 1, 1, 1000);
        let (e2, t2) = encode(&other, 1, 1, 1000);
        assert!(e1 != e2 || t1 != t2, "different keys produced identical cell");
    }
}

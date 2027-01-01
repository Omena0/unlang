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
//! little-endian word that a memory scanner (Cheat Engine and friends) finds in
//! seconds and overwrites at will.
//!
//! A *secure cell* stores a 64-bit value as a 16-byte record `[enc][tag]`:
//!
//! - `enc = value ^ keystream(key, cell)` — the value never appears in memory
//!   as itself. A scan for the literal number finds nothing, and because the
//!   keystream is keyed on a per-run root key, the bytes differ every run, so a
//!   capture from one run cannot be replayed into another.
//! - `tag = mix(value, key, cell)` — an integrity tag bound to the value *and*
//!   the key. A blind edit of either word leaves `tag` inconsistent.
//!
//! # Tamper-evidence without a sink to NOP
//!
//! The naive response to a bad tag is to branch to an abort. That is exactly
//! what an attacker looks for: find the one comparison, invert or NOP it, and
//! the check is gone. A secure load has **no such branch**. Instead the tag
//! mismatch is *folded back into the recovered value*:
//!
//! ```text
//! v      = enc ^ keystream
//! delta  = recompute_tag(v) ^ stored_tag      // 0 iff intact
//! result = v ^ spread(delta)                  // v iff intact, else garbage
//! ```
//!
//! When the cell is intact `delta == 0`, `spread(0) == 0`, and `result == v`.
//! When any bit of `enc` or `tag` is disturbed, `delta` is a high-entropy
//! nonzero word and `result` is thoroughly corrupted. There is no control-flow
//! edge to remove: tampering simply makes the program compute with garbage — an
//! auth check fails closed, a forged balance becomes a nonsense number the
//! server rejects, a scanned coordinate reads as noise. This is the
//! entanglement philosophy of the obfuscator applied to *data at rest*.
//!
//! # Honest limits
//!
//! This is a cost-raising client-side layer, not a proof of secrecy. An
//! attacker who fully reverses the (obfuscated) [`mix64`] gadget and recovers
//! the runtime key can forge a consistent `(enc, tag)` pair. That is the same
//! fundamental limit every anti-cheat and DRM faces on attacker-owned hardware
//! (see the `security-model-integrity` design note). The complete answer for a
//! value that must never be forged is server authority: keep the truth
//! off-client and treat the client copy as a cache. What secure cells buy is:
//!
//! - trivial memory-scanner cheats stop working (the 99% case), and
//! - *no* value can be edited blindly — every write must reproduce the full
//!   keyed encoding — which, composed with the obfuscation passes that bury the
//!   [`mix64`] gadget among distractors, is what raises the attacker's cost.
//!
//! # Structure
//!
//! A secure cell is expressed entirely as existing IR operations emitted by
//! [`emit_secure_store`] / [`emit_secure_load`]. It therefore lowers to
//! nano-ops, is mangled by every obfuscation pass, runs identically on the
//! reference oracle, and is covered by differential testing — all for free,
//! with no new runtime opcode for an attacker to recognise. The Rust reference
//! functions ([`mix64`], [`encode`], [`decode`]) are the single source of truth
//! that the emitted gadget must match bit-for-bit.

use crate::builder::FunctionBuilder;
use crate::builder::shorthand::I64;
use crate::{Const, IntBinOp, IntWidth, ValueId};

/// The local/dev per-run root key. **Insecure by design**: a fixed, public
/// constant used only for local runs and differential testing, where the VM and
/// the reference oracle must agree. In production the runtime replaces it with
/// the server-minted session key (`Vm::with_root_key` / `Interpreter::with_root_key`),
/// which never ships inside the artifact. See the `security-model-integrity`
/// design note on authority and key custody.
pub const DEV_ROOT_KEY: u64 = 0xD15E_A5ED_0DDB_A11;

/// Per-cell keystream salt (domain separation for the confidentiality keystream).
pub const SALT_KS: u64 = 0x5EC0_FFEE_D1CE_5A17;
/// Per-cell tag salt (domain separation for the integrity tag).
pub const SALT_TAG: u64 = 0xA5A5_1234_DEAD_BEEF;
/// Odd multiplier used to spread a tag delta across all 64 bits. Odd ⇒ the map
/// is a bijection, so `spread(x) == 0` iff `x == 0` (the intact case stays
/// clean while any disturbance avalanches).
pub const SPREAD_ODD: u64 = 0x9E37_79B9_7F4A_7C15;

const M1: u64 = 0xBF58_476D_1CE4_E5B9;
const M2: u64 = 0x94D0_49BB_1331_11EB;

/// The mixing function: the SplitMix64 finalizer. Strong avalanche, built only
/// from xor / logical-shift / wrapping-multiply, so it lowers to ordinary
/// nano-ops and is indistinguishable from the surrounding arithmetic once
/// obfuscated. This is the reference the emitted gadget must reproduce exactly.
#[inline]
pub fn mix64(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(M1);
    z = (z ^ (z >> 27)).wrapping_mul(M2);
    z ^ (z >> 31)
}

/// Confidentiality keystream for a cell: `mix64(key ^ SALT_KS ^ cell_nonce)`.
///
/// `cell_nonce` is a per-cell compile-time constant so that two cells sharing a
/// key still encode the same value to different bytes.
#[inline]
pub fn keystream(key: u64, cell_nonce: u64) -> u64 {
    mix64(key ^ SALT_KS ^ cell_nonce)
}

/// Integrity tag for a value, bound to key and cell:
/// `mix64(value ^ mix64(key ^ SALT_TAG ^ cell_nonce))`.
#[inline]
pub fn tag(key: u64, cell_nonce: u64, value: u64) -> u64 {
    mix64(value ^ mix64(key ^ SALT_TAG ^ cell_nonce))
}

/// Encode a plaintext value into its `(enc, tag)` cell image.
#[inline]
pub fn encode(key: u64, cell_nonce: u64, value: u64) -> (u64, u64) {
    (value ^ keystream(key, cell_nonce), tag(key, cell_nonce, value))
}

/// Decode a cell image back to a value, folding any tamper into the result.
///
/// Returns the stored value when `(enc, stored_tag)` is an intact image for
/// `key`/`cell_nonce`; returns a corrupted (avalanched) value otherwise. It
/// never errors and never branches on the tag — the corruption *is* the
/// tamper response.
#[inline]
pub fn decode(key: u64, cell_nonce: u64, enc: u64, stored_tag: u64) -> u64 {
    let v = enc ^ keystream(key, cell_nonce);
    let delta = tag(key, cell_nonce, v) ^ stored_tag;
    v ^ delta.wrapping_mul(SPREAD_ODD)
}

// ---- IR emitters ----------------------------------------------------------
//
// These emit the above arithmetic as IR into the builder's current block. They
// must stay bit-for-bit identical to the reference functions; the differential
// and exact-match tests in vmgen enforce that.

fn k(f: &mut FunctionBuilder, v: u64) -> ValueId {
    f.konst(Const::Int {
        value: v,
        width: IntWidth::I64,
    })
}

fn xor(f: &mut FunctionBuilder, a: ValueId, b: ValueId) -> ValueId {
    f.int_bin(IntBinOp::Xor, a, b)
}
fn mul(f: &mut FunctionBuilder, a: ValueId, b: ValueId) -> ValueId {
    f.int_bin(IntBinOp::Mul, a, b)
}
fn lshr(f: &mut FunctionBuilder, a: ValueId, s: u64) -> ValueId {
    let sh = k(f, s);
    f.int_bin(IntBinOp::LShr, a, sh)
}

/// Emit `mix64(x)` as IR, returning the result value.
pub fn emit_mix64(f: &mut FunctionBuilder, x: ValueId) -> ValueId {
    // z = (x ^ (x >> 30)) * M1
    let s30 = lshr(f, x, 30);
    let t0 = xor(f, x, s30);
    let m1 = k(f, M1);
    let z1 = mul(f, t0, m1);
    // z = (z ^ (z >> 27)) * M2
    let s27 = lshr(f, z1, 27);
    let t1 = xor(f, z1, s27);
    let m2 = k(f, M2);
    let z2 = mul(f, t1, m2);
    // z ^ (z >> 31)
    let s31 = lshr(f, z2, 31);
    xor(f, z2, s31)
}

fn emit_keystream(f: &mut FunctionBuilder, key: ValueId, cell_nonce: u64) -> ValueId {
    let salt = k(f, SALT_KS ^ cell_nonce);
    let x = xor(f, key, salt);
    emit_mix64(f, x)
}

fn emit_tag(f: &mut FunctionBuilder, key: ValueId, cell_nonce: u64, value: ValueId) -> ValueId {
    let salt = k(f, SALT_TAG ^ cell_nonce);
    let kx = xor(f, key, salt);
    let inner = emit_mix64(f, kx);
    let vx = xor(f, value, inner);
    emit_mix64(f, vx)
}

/// Return a pointer to the tag word (cell base + 8 bytes).
fn tag_ptr(f: &mut FunctionBuilder, cell: ValueId) -> ValueId {
    let one = f.iconst(1, IntWidth::I64);
    f.ptr_offset(cell, one, 8, I64)
}

/// Return a pointer to the enc word (cell base + 0 bytes), typed as `*i64`.
fn enc_ptr(f: &mut FunctionBuilder, cell: ValueId) -> ValueId {
    let zero = f.iconst(0, IntWidth::I64);
    f.ptr_offset(cell, zero, 8, I64)
}

/// Emit a secure store of `value` into the 16-byte `cell` (a pointer to a
/// region of at least 16 bytes), using the runtime `key`.
pub fn emit_secure_store(
    f: &mut FunctionBuilder,
    key: ValueId,
    cell: ValueId,
    cell_nonce: u64,
    value: ValueId,
) {
    let ks = emit_keystream(f, key, cell_nonce);
    let enc = xor(f, value, ks);
    let tg = emit_tag(f, key, cell_nonce, value);
    let ep = enc_ptr(f, cell);
    f.store(ep, enc);
    let tp = tag_ptr(f, cell);
    f.store(tp, tg);
}

/// Emit a secure load from the 16-byte `cell`, returning the recovered value
/// (the tamper-folded `i64` value — correct iff the cell is intact).
pub fn emit_secure_load(
    f: &mut FunctionBuilder,
    key: ValueId,
    cell: ValueId,
    cell_nonce: u64,
) -> ValueId {
    let ep = enc_ptr(f, cell);
    let enc = f.load(ep, I64);
    let tp = tag_ptr(f, cell);
    let stored_tag = f.load(tp, I64);

    let ks = emit_keystream(f, key, cell_nonce);
    let v = xor(f, enc, ks);
    let recomputed = emit_tag(f, key, cell_nonce, v);
    let delta = xor(f, recomputed, stored_tag);
    let spread_c = k(f, SPREAD_ODD);
    let poison = mul(f, delta, spread_c);
    xor(f, v, poison)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_decode_round_trips() {
        let cases = [0u64, 1, 42, 100, u64::MAX, 0xDEAD_BEEF, 1 << 63];
        for &key in &[0u64, 1, 0x1234_5678_9ABC_DEF0, u64::MAX] {
            for &nonce in &[0u64, 7, 0xABCD] {
                for &v in &cases {
                    let (enc, t) = encode(key, nonce, v);
                    assert_eq!(decode(key, nonce, enc, t), v, "v={v} key={key} nonce={nonce}");
                }
            }
        }
    }

    #[test]
    fn plaintext_is_never_resident() {
        // A memory scan for the literal value must fail: neither word of the
        // cell image equals the plaintext, for any value/key we try. (enc could
        // in principle collide with `value` only if keystream==0, which mix64
        // never produces for these inputs.)
        for key in [1u64, 0x9999, 0xFFFF_0000_FFFF_0000] {
            for v in [1u64, 100, 1000, 0xCAFE, 0x7FFF_FFFF] {
                let (enc, t) = encode(key, 3, v);
                assert_ne!(enc, v, "plaintext resident in enc (v={v})");
                assert_ne!(t, v, "plaintext resident in tag (v={v})");
            }
        }
    }

    #[test]
    fn single_bit_tamper_always_corrupts() {
        // Flipping ANY bit of enc or tag must change the decoded value. With the
        // fold-back design there is no "lucky" edit that slips through.
        let key = 0x0123_4567_89AB_CDEF;
        let nonce = 0x55;
        for &v in &[0u64, 1, 12345, 0xDEAD_BEEF, u64::MAX] {
            let (enc, t) = encode(key, nonce, v);
            for bit in 0..64 {
                let et = enc ^ (1 << bit);
                assert_ne!(decode(key, nonce, et, t), v, "enc bit {bit} (v={v}) slipped through");
                let tt = t ^ (1 << bit);
                assert_ne!(decode(key, nonce, enc, tt), v, "tag bit {bit} (v={v}) slipped through");
            }
        }
    }

    #[test]
    fn tamper_avalanches() {
        // Beyond "different", a disturbance should produce a high-entropy result
        // (many bits changed on average), so a forged value is not near the real
        // one. Average Hamming distance over single-bit enc flips should be well
        // away from 0.
        let key = 0xABCD_1234_5678_9999;
        let v = 1000u64; // a plausible "coin balance"
        let (enc, t) = encode(key, 1, v);
        let mut total = 0u32;
        for bit in 0..64 {
            let got = decode(key, 1, enc ^ (1 << bit), t);
            total += (got ^ v).count_ones();
        }
        let avg = total / 64;
        assert!(avg > 20, "weak avalanche: avg hamming {avg} (<20)");
    }
}

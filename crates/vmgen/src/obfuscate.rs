//! Correctness-preserving diversity passes over a generated program.
//!
//! Each pass rewrites a [`Program`] into a structurally different but
//! behaviourally identical one, driven by a seeded PRNG. Because the artifact
//! model has no basic-block structure and state order carries no meaning, these
//! transforms are simple and their equivalence is easy to see — and the
//! differential verifier checks it regardless.
//!
//! v1 passes:
//! - **distractor injection**: splice reachable junk states that write only to
//!   fresh scratch slots (never read), adding real executed noise;
//! - **slot scrambling**: randomly renumber the state bank;
//! - **state permutation**: randomly reorder the flat state array, so position
//!   conveys nothing.
//!
//! Later passes (constant-splitting, composite-instruction synthesis, memory
//! representation scrambling, VM1/VM2 split) attach here the same way.

use unlang_ir::{CmpOp, IntBinOp, IntWidth};
use unlang_vm::artifact::UnaryKind;
use unlang_rtcore::rng::SplitMix64;
use unlang_vm::artifact::{Control, NanoOp, Operand, Program, SlotId, State, StateId};

/// Apply all v1 diversity passes to a program in place.
pub fn obfuscate_program(p: &mut Program, rng: &mut SplitMix64) {
    // Encode constants first, before the literal immediates can be read;
    // then turn equality gates into branchless arithmetic;
    // then dissolve the clean logical ops into mixed boolean-arithmetic;
    // then add noise and renumber.
    encode_constants(p, rng);
    dissolve_comparisons(p, rng);
    // Entangle junk into live values and add one-sided opaque branches *before*
    // the MBA pass, so their helper ops dissolve too.
    entangle_live(p, rng);
    let branches = (p.states.len() as u32 / 8).max(1);
    insert_opaque_branches(p, rng, branches);
    substitute_ops(p, rng);
    let distractors = (p.states.len() as u32 / 2).max(1);
    insert_distractors(p, rng, distractors);
    scramble_slots(p, rng);
    permute_states(p, rng);
}

// ---- constant encoding ----------------------------------------------------
//
// A `Move { dst, Imm(k) }` publishes the secret `k` in cleartext. Replace it
// with `dst = (r1 ^ r2) + r3` where r1, r3 are random and r2 = (k - r3) ^ r1,
// so the literal `k` never appears; r1/r2/r3 look like ordinary constants. This
// defeats constant scanning and forces an analyst to evaluate the data flow.
// (A constant-folding analyst still recovers k — true secrecy needs the
// key-custody/crypto layer; this is the obfuscation-layer step.)

fn encode_constants(p: &mut Program, rng: &mut SplitMix64) {
    let imm_states: Vec<usize> = p
        .states
        .iter()
        .enumerate()
        .filter_map(|(i, s)| match &s.effect {
            NanoOp::Move {
                src: Operand::Imm(_),
                ..
            } => Some(i),
            _ => None,
        })
        .collect();

    for i in imm_states {
        let (dst, k, target) = match (&p.states[i].effect, &p.states[i].control) {
            (NanoOp::Move { dst, src: Operand::Imm(k) }, Control::Next(t)) => (*dst, *k, *t),
            // Move with a non-Next control is not produced by lowering; skip.
            _ => continue,
        };

        let r1 = rng.next_u64();
        let r3 = rng.next_u64();
        let r2 = k.wrapping_sub(r3) ^ r1; // (r1 ^ r2) + r3 == k

        let s1 = alloc_slot(p);
        let s2 = alloc_slot(p);
        let s3 = alloc_slot(p);

        // Reuse state i as the first step; append the rest, chaining to target.
        let x1 = p.states.len() as StateId; // Move s2 = r2
        let x2 = x1 + 1; // s1 = s1 ^ s2
        let x3 = x1 + 2; // Move s3 = r3
        let x4 = x1 + 3; // dst = s1 + s3

        p.states[i].effect = NanoOp::Move {
            dst: s1,
            src: Operand::Imm(r1),
        };
        p.states[i].control = Control::Next(x1);

        p.states.push(State {
            effect: NanoOp::Move {
                dst: s2,
                src: Operand::Imm(r2),
            },
            control: Control::Next(x2),
        });
        p.states.push(State {
            effect: NanoOp::IntBin {
                dst: s1,
                op: IntBinOp::Xor,
                width: IntWidth::I64,
                a: Operand::Slot(s1),
                b: Operand::Slot(s2),
            },
            control: Control::Next(x3),
        });
        p.states.push(State {
            effect: NanoOp::Move {
                dst: s3,
                src: Operand::Imm(r3),
            },
            control: Control::Next(x4),
        });
        p.states.push(State {
            effect: NanoOp::IntBin {
                dst,
                op: IntBinOp::Add,
                width: IntWidth::I64,
                a: Operand::Slot(s1),
                b: Operand::Slot(s3),
            },
            control: Control::Next(target),
        });
    }
}

fn alloc_slot(p: &mut Program) -> SlotId {
    let s = p.n_slots;
    p.n_slots += 1;
    s
}

// ---- comparison dissolution -----------------------------------------------
//
// A lone `ICmp { op: Eq, .. }` is the accept gate of a check: an analyst
// anchors on it and back-slices both operands. Replace equality/inequality
// with the branchless "is-(non)zero" identity, in width-W arithmetic:
//
//   d  = a - b
//   u  = d | (-d)         // MSB(u) == 1  iff  d != 0
//   nz = u >>u (W-1)      // 0/1: a != b
//   a == b  ->  nz ^ 1
//   a != b  ->  nz
//
// The Eq/Ne opcode is gone; the generated Sub/Or/Xor are themselves dissolved
// by the later MBA pass, so no clean equality survives. Ordering comparisons
// (Lt/Le/Gt/Ge) are left intact for now.

fn dissolve_comparisons(p: &mut Program, _rng: &mut SplitMix64) {
    let original = p.states.len();
    for i in 0..original {
        let (dst, op, w, a, b, target) = match (&p.states[i].effect, &p.states[i].control) {
            (
                NanoOp::ICmp {
                    dst,
                    op: op @ (CmpOp::Eq | CmpOp::Ne),
                    width,
                    a,
                    b,
                },
                Control::Next(t),
            ) => (*dst, *op, *width, *a, *b, *t),
            _ => continue,
        };

        let shift = Operand::Imm((w.bits() - 1) as u64);
        let t_d = alloc_slot(p); // a - b
        let t_n = alloc_slot(p); // -(a - b)
        let t_u = alloc_slot(p); // d | -d
        let t_nz = alloc_slot(p); // 0/1: a != b

        let mut chain = vec![
            ib(t_d, IntBinOp::Sub, w, a, b),
            NanoOp::Unary {
                dst: t_n,
                kind: UnaryKind::INeg(w),
                a: Operand::Slot(t_d),
            },
            ib(t_u, IntBinOp::Or, w, Operand::Slot(t_d), Operand::Slot(t_n)),
            ib(t_nz, IntBinOp::LShr, w, Operand::Slot(t_u), shift),
        ];
        chain.push(match op {
            CmpOp::Eq => ib(dst, IntBinOp::Xor, w, Operand::Slot(t_nz), Operand::Imm(1)),
            // Ne: result is nz itself.
            _ => NanoOp::Move {
                dst,
                src: Operand::Slot(t_nz),
            },
        });

        splice_chain(p, i, target, chain);
    }
}

// ---- mixed boolean-arithmetic (MBA) substitution --------------------------
//
// A self-documenting `IntBin { op: Xor, .. }` tells an analyst exactly what the
// program computes. Replace each boolean/additive op with an equivalent chain
// of *other* ops, using identities that hold in width-W two's-complement
// modular arithmetic (which is exactly what `int_bin` implements):
//
//   a ^ b = (a | b) - (a & b)
//   a | b = (a ^ b) + (a & b)
//   a & b = (a | b) - (a ^ b)
//   a + b = (a ^ b) + ((a & b) << 1)
//   a - b = (a ^ b) - ((~a & b) << 1)
//
// The clean logical operation disappears into an arithmetic tangle; each term
// now flows through fresh derived slots, so a static slice has to chase the
// identity rather than read the opcode. (This raises analysis cost but does not
// provide secrecy: an analyst who recognises the identities, or a simplifier
// with an MBA solver, recovers the original op. That is the obfuscation layer's
// job; secrecy is the key-custody/crypto layer's.)

fn substitute_ops(p: &mut Program, _rng: &mut SplitMix64) {
    // Snapshot the current states; expansions are appended beyond this range,
    // so emitted ops are never themselves re-expanded (single level).
    let original = p.states.len();
    for i in 0..original {
        let (dst, op, w, a, b, target) = match (&p.states[i].effect, &p.states[i].control) {
            (
                NanoOp::IntBin {
                    dst,
                    op,
                    width,
                    a: Operand::Slot(a),
                    b: Operand::Slot(b),
                },
                Control::Next(t),
            ) => (*dst, *op, *width, *a, *b, *t),
            _ => continue,
        };

        let a = Operand::Slot(a);
        let b = Operand::Slot(b);
        let one = Operand::Imm(1);

        // Build the replacement effect chain for the supported ops.
        let chain: Vec<NanoOp> = match op {
            IntBinOp::Xor => {
                let t1 = alloc_slot(p);
                let t2 = alloc_slot(p);
                vec![
                    ib(t1, IntBinOp::Or, w, a, b),
                    ib(t2, IntBinOp::And, w, a, b),
                    ib(dst, IntBinOp::Sub, w, Operand::Slot(t1), Operand::Slot(t2)),
                ]
            }
            IntBinOp::Or => {
                let t1 = alloc_slot(p);
                let t2 = alloc_slot(p);
                vec![
                    ib(t1, IntBinOp::Xor, w, a, b),
                    ib(t2, IntBinOp::And, w, a, b),
                    ib(dst, IntBinOp::Add, w, Operand::Slot(t1), Operand::Slot(t2)),
                ]
            }
            IntBinOp::And => {
                let t1 = alloc_slot(p);
                let t2 = alloc_slot(p);
                vec![
                    ib(t1, IntBinOp::Or, w, a, b),
                    ib(t2, IntBinOp::Xor, w, a, b),
                    ib(dst, IntBinOp::Sub, w, Operand::Slot(t1), Operand::Slot(t2)),
                ]
            }
            IntBinOp::Add => {
                let t1 = alloc_slot(p);
                let t2 = alloc_slot(p);
                let t3 = alloc_slot(p);
                vec![
                    ib(t1, IntBinOp::Xor, w, a, b),
                    ib(t2, IntBinOp::And, w, a, b),
                    ib(t3, IntBinOp::Shl, w, Operand::Slot(t2), one),
                    ib(dst, IntBinOp::Add, w, Operand::Slot(t1), Operand::Slot(t3)),
                ]
            }
            IntBinOp::Sub => {
                let t0 = alloc_slot(p); // ~a
                let t1 = alloc_slot(p); // a ^ b
                let t2 = alloc_slot(p); // ~a & b
                let t3 = alloc_slot(p); // (~a & b) << 1
                vec![
                    NanoOp::Unary {
                        dst: t0,
                        kind: UnaryKind::NotInt(w),
                        a,
                    },
                    ib(t1, IntBinOp::Xor, w, a, b),
                    ib(t2, IntBinOp::And, w, Operand::Slot(t0), b),
                    ib(t3, IntBinOp::Shl, w, Operand::Slot(t2), one),
                    ib(dst, IntBinOp::Sub, w, Operand::Slot(t1), Operand::Slot(t3)),
                ]
            }
            // Mul/div/rem/shifts are left intact for now.
            _ => continue,
        };

        splice_chain(p, i, target, chain);
    }
}

/// Build an `IntBin` effect.
fn ib(dst: SlotId, op: IntBinOp, width: IntWidth, a: Operand, b: Operand) -> NanoOp {
    NanoOp::IntBin { dst, op, width, a, b }
}

/// Replace state `first` with `chain[0]` and append the rest, chaining each to
/// the next via `Control::Next` and the final state to `target`. `chain` must
/// be non-empty; its last effect writes the original destination.
fn splice_chain(p: &mut Program, first: usize, target: StateId, chain: Vec<NanoOp>) {
    debug_assert!(!chain.is_empty());
    let n = chain.len();
    // Indices the appended states will occupy.
    let base = p.states.len() as StateId;
    let mut iter = chain.into_iter();

    // First link reuses `first`.
    let first_effect = iter.next().unwrap();
    let first_next = if n == 1 { target } else { base };
    p.states[first].effect = first_effect;
    p.states[first].control = Control::Next(first_next);

    for (k, effect) in iter.enumerate() {
        // This appended state sits at index base + k; the next link is
        // base + k + 1, except the last which goes to `target`.
        let next = if k + 1 == n - 1 {
            target
        } else {
            base + (k as StateId) + 1
        };
        p.states.push(State {
            effect,
            control: Control::Next(next),
        });
    }
}

// ---- live-value entanglement ----------------------------------------------
//
// Plain distractors write slots nothing reads, so dead-slot def-use analysis
// drops them for free. Instead, fold a provably-zero term into a *live* result:
// for `dst = a op b`, compute it into a temp and then `dst = tmp + z`, where
//
//   z = (s & 1) * ((s & 1) ^ 1)   == 0 for every s
//
// (a bit ANDed with its own complement is always 0). Now `dst` — which real
// code reads — genuinely depends on `z` and on the arbitrary slot `s`, so the
// junk cannot be pruned without first proving the opaque identity `z ≡ 0`.
// Reading any slot is safe (unwritten slots read as 0), and z is 0 regardless,
// so correctness holds unconditionally.

fn entangle_live(p: &mut Program, rng: &mut SplitMix64) {
    let original = p.states.len();
    for i in 0..original {
        let (op, w, a, b, dst, target) = match (&p.states[i].effect, &p.states[i].control) {
            (
                NanoOp::IntBin { dst, op, width, a, b },
                Control::Next(t),
            ) => (*op, *width, *a, *b, *dst, *t),
            _ => continue,
        };
        // Roughly one in three, for structural variety.
        if rng.below(3) != 0 {
            continue;
        }

        let src = Operand::Slot(rng.below(p.n_slots as u64) as SlotId);
        let tmp = alloc_slot(p);
        let b0 = alloc_slot(p);
        let b1 = alloc_slot(p);
        let z = alloc_slot(p);
        let one = Operand::Imm(1);

        let chain = vec![
            ib(tmp, op, w, a, b),
            ib(b0, IntBinOp::And, w, src, one),
            ib(b1, IntBinOp::Xor, w, Operand::Slot(b0), one),
            ib(z, IntBinOp::Mul, w, Operand::Slot(b0), Operand::Slot(b1)),
            ib(dst, IntBinOp::Add, w, Operand::Slot(tmp), Operand::Slot(z)),
        ];
        splice_chain(p, i, target, chain);
    }
}

// ---- opaque branches -------------------------------------------------------
//
// Insert a branch whose predicate is always nonzero: `c = s | 1` (odd for any
// s), so control always takes the `nz` edge back to the real successor. The
// never-taken `z` edge leads to a junk state that writes only a fresh slot and
// also rejoins the successor — harmless even if the opacity analysis were wrong.
// The predicate is computed in its own `Next`-controlled state so the later MBA
// pass dissolves the `| 1`. This forces a simplifier to prove one-sidedness
// rather than read straight-line control flow.

fn insert_opaque_branches(p: &mut Program, rng: &mut SplitMix64, count: u32) {
    for _ in 0..count {
        let candidates: Vec<usize> = p
            .states
            .iter()
            .enumerate()
            .filter(|(_, s)| matches!(s.control, Control::Next(_)))
            .map(|(i, _)| i)
            .collect();
        if candidates.is_empty() {
            break;
        }
        let pick = candidates[rng.below(candidates.len() as u64) as usize];
        let target = match p.states[pick].control {
            Control::Next(t) => t,
            _ => unreachable!(),
        };

        let src = Operand::Slot(rng.below(p.n_slots as u64) as SlotId);
        let c = alloc_slot(p);
        let scratch = alloc_slot(p);
        let junk_a = Operand::Slot(rng.below(p.n_slots as u64) as SlotId);
        let junk_b = Operand::Slot(rng.below(p.n_slots as u64) as SlotId);

        // Junk successor (never executed; writes only `scratch`).
        let junk_index = p.states.len() as StateId;
        p.states.push(State {
            effect: ib(scratch, IntBinOp::Xor, IntWidth::I64, junk_a, junk_b),
            control: Control::Next(target),
        });

        // Predicate `c = s | 1`, then the branch.
        let p_index = p.states.len() as StateId;
        let b_index = p_index + 1;
        p.states.push(State {
            effect: ib(c, IntBinOp::Or, IntWidth::I64, src, Operand::Imm(1)),
            control: Control::Next(b_index),
        });
        p.states.push(State {
            effect: NanoOp::Nop,
            control: Control::Branch {
                cond: Operand::Slot(c),
                nz: target,
                z: junk_index,
            },
        });

        p.states[pick].control = Control::Next(p_index);
    }
}

// ---- distractor injection -------------------------------------------------

fn insert_distractors(p: &mut Program, rng: &mut SplitMix64, count: u32) {
    for _ in 0..count {
        let candidates: Vec<usize> = p
            .states
            .iter()
            .enumerate()
            .filter(|(_, s)| matches!(s.control, Control::Next(_)))
            .map(|(i, _)| i)
            .collect();
        if candidates.is_empty() {
            break;
        }
        let pick = candidates[rng.below(candidates.len() as u64) as usize];
        let target = match p.states[pick].control {
            Control::Next(t) => t,
            _ => unreachable!(),
        };

        // A fresh scratch slot that no real instruction ever reads.
        let scratch = p.n_slots;
        p.n_slots += 1;
        let nslots = p.n_slots as u64;

        let a = Operand::Slot(rng.below(nslots) as SlotId);
        let b = Operand::Slot(rng.below(nslots) as SlotId);
        let op = match rng.below(3) {
            0 => IntBinOp::Add,
            1 => IntBinOp::Xor,
            _ => IntBinOp::Mul,
        };
        let effect = NanoOp::IntBin {
            dst: scratch,
            op,
            width: IntWidth::I64,
            a,
            b,
        };

        let d_index = p.states.len() as StateId;
        p.states.push(State {
            effect,
            control: Control::Next(target),
        });
        p.states[pick].control = Control::Next(d_index);
    }
}

// ---- slot scrambling ------------------------------------------------------

fn scramble_slots(p: &mut Program, rng: &mut SplitMix64) {
    let m = p.n_slots as usize;
    if m <= 1 {
        return;
    }
    let map = random_permutation(m, rng);
    for st in &mut p.states {
        st.effect = remap_effect_slots(&st.effect, &map);
        st.control = remap_control_slots(&st.control, &map);
    }
    for ps in &mut p.param_slots {
        *ps = map[*ps as usize];
    }
}

#[inline]
fn ms(s: SlotId, map: &[u32]) -> SlotId {
    map[s as usize]
}

#[inline]
fn mo(o: Operand, map: &[u32]) -> Operand {
    match o {
        Operand::Slot(s) => Operand::Slot(map[s as usize]),
        other => other,
    }
}

fn remap_effect_slots(effect: &NanoOp, map: &[u32]) -> NanoOp {
    match effect.clone() {
        NanoOp::Nop => NanoOp::Nop,
        NanoOp::Move { dst, src } => NanoOp::Move {
            dst: ms(dst, map),
            src: mo(src, map),
        },
        NanoOp::IntBin {
            dst,
            op,
            width,
            a,
            b,
        } => NanoOp::IntBin {
            dst: ms(dst, map),
            op,
            width,
            a: mo(a, map),
            b: mo(b, map),
        },
        NanoOp::FloatBin {
            dst,
            op,
            width,
            a,
            b,
        } => NanoOp::FloatBin {
            dst: ms(dst, map),
            op,
            width,
            a: mo(a, map),
            b: mo(b, map),
        },
        NanoOp::ICmp {
            dst,
            op,
            width,
            a,
            b,
        } => NanoOp::ICmp {
            dst: ms(dst, map),
            op,
            width,
            a: mo(a, map),
            b: mo(b, map),
        },
        NanoOp::FCmp {
            dst,
            op,
            width,
            a,
            b,
        } => NanoOp::FCmp {
            dst: ms(dst, map),
            op,
            width,
            a: mo(a, map),
            b: mo(b, map),
        },
        NanoOp::Unary { dst, kind, a } => NanoOp::Unary {
            dst: ms(dst, map),
            kind,
            a: mo(a, map),
        },
        NanoOp::Select { dst, cond, a, b } => NanoOp::Select {
            dst: ms(dst, map),
            cond: mo(cond, map),
            a: mo(a, map),
            b: mo(b, map),
        },
        NanoOp::Alloca { dst, size } => NanoOp::Alloca {
            dst: ms(dst, map),
            size,
        },
        NanoOp::Load { dst, addr, kind } => NanoOp::Load {
            dst: ms(dst, map),
            addr: mo(addr, map),
            kind,
        },
        NanoOp::Store { addr, value, kind } => NanoOp::Store {
            addr: mo(addr, map),
            value: mo(value, map),
            kind,
        },
        NanoOp::PtrOffset {
            dst,
            base,
            index,
            stride,
            index_width,
        } => NanoOp::PtrOffset {
            dst: ms(dst, map),
            base: mo(base, map),
            index: mo(index, map),
            stride,
            index_width,
        },
        NanoOp::Call { dst, callee, args } => NanoOp::Call {
            dst: dst.map(|d| ms(d, map)),
            callee,
            args: args.into_iter().map(|o| mo(o, map)).collect(),
        },
        NanoOp::HostCall { dst, host, args } => NanoOp::HostCall {
            dst: dst.map(|d| ms(d, map)),
            host,
            args: args.into_iter().map(|(o, k)| (mo(o, map), k)).collect(),
        },
        // `program` and `expected` are not slots; only `dst` is remapped. The
        // expected digest is patched after all obfuscation (see
        // `fill_integrity_deltas`), so it is irrelevant here and carried as-is.
        NanoOp::IntegrityDelta {
            dst,
            program,
            expected,
        } => NanoOp::IntegrityDelta {
            dst: ms(dst, map),
            program,
            expected,
        },
    }
}

fn remap_control_slots(control: &Control, map: &[u32]) -> Control {
    match control.clone() {
        Control::Next(t) => Control::Next(t),
        Control::Branch { cond, nz, z } => Control::Branch {
            cond: mo(cond, map),
            nz,
            z,
        },
        Control::Ret(v) => Control::Ret(v.map(|o| mo(o, map))),
        Control::Halt => Control::Halt,
    }
}

// ---- state permutation ----------------------------------------------------

fn permute_states(p: &mut Program, rng: &mut SplitMix64) {
    let n = p.states.len();
    if n <= 1 {
        return;
    }
    // new_order[new_pos] = old_index
    let mut new_order: Vec<usize> = (0..n).collect();
    for i in (1..n).rev() {
        let j = rng.below((i + 1) as u64) as usize;
        new_order.swap(i, j);
    }
    let mut old_to_new = vec![0u32; n];
    for (new_pos, &old) in new_order.iter().enumerate() {
        old_to_new[old] = new_pos as StateId;
    }

    let mut new_states: Vec<State> = Vec::with_capacity(n);
    for &old in &new_order {
        let mut st = p.states[old].clone();
        st.control = remap_control_targets(&st.control, &old_to_new);
        new_states.push(st);
    }
    p.entry = old_to_new[p.entry as usize];
    p.states = new_states;
}

fn remap_control_targets(control: &Control, state_map: &[u32]) -> Control {
    match control.clone() {
        Control::Next(t) => Control::Next(state_map[t as usize]),
        Control::Branch { cond, nz, z } => Control::Branch {
            cond,
            nz: state_map[nz as usize],
            z: state_map[z as usize],
        },
        Control::Ret(v) => Control::Ret(v),
        Control::Halt => Control::Halt,
    }
}

/// A random permutation `perm` of `0..n` where `perm[old] = new`.
fn random_permutation(n: usize, rng: &mut SplitMix64) -> Vec<u32> {
    let mut order: Vec<usize> = (0..n).collect();
    for i in (1..n).rev() {
        let j = rng.below((i + 1) as u64) as usize;
        order.swap(i, j);
    }
    let mut map = vec![0u32; n];
    for (new_pos, &old) in order.iter().enumerate() {
        map[old] = new_pos as u32;
    }
    map
}

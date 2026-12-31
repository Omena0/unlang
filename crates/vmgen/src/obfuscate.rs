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

use unlang_ir::{IntBinOp, IntWidth};
use unlang_rtcore::rng::SplitMix64;
use unlang_vm::artifact::{Control, NanoOp, Operand, Program, SlotId, State, StateId};

/// Apply all v1 diversity passes to a program in place.
pub fn obfuscate_program(p: &mut Program, rng: &mut SplitMix64) {
    // Encode constants first, before the literal immediates can be read, then
    // add noise and renumber.
    encode_constants(p, rng);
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

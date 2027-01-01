//! Attacker's-eye static analysis of a generated artifact.
//!
//! This is a *red-team* tool, not part of the compiler: it models the cheapest
//! automated deobfuscation an analyst reaches for — reachability + constant
//! folding via input taint — and reports how much of a program it collapses.
//! It turns "how expensive is this to reverse?" from a guess into a number and
//! guards against passes that inflate the artifact without adding real work.
//!
//! Method: taint the parameter slots as input-dependent and propagate over
//! data edges to a fixpoint; any state whose result is *not* tainted is a pure
//! constant a folder evaluates and removes. What survives ("essential") is the
//! input-dependent skeleton — plus anything entangled with the input that only
//! *looks* essential (e.g. an opaque-zero term), which is exactly the cost a
//! naive folder cannot shed without deeper algebraic reasoning.
//!
//! Known over-approximations (documented, not hidden): memory is not tracked,
//! so a `Load` is treated as tainted iff its address is; a `Call`/`HostCall`
//! result is tainted iff any argument is. These only ever *over*-count what
//! survives, so the "constant noise" figure is a safe lower bound.

use std::collections::VecDeque;
use unlang_vm::{Artifact, Control, NanoOp, Operand, Program, ProgramId, SlotId, StateId};

/// What the cheap automated attack recovers about one program.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FoldReport {
    /// States in the program as shipped.
    pub total_states: usize,
    /// States reachable from the entry over control edges (both sides of every
    /// branch, since the attacker cannot a priori rule one out).
    pub reachable_states: usize,
    /// Reachable states whose result does not depend on the input: a folder
    /// evaluates them to constants and deletes them.
    pub constant_states: usize,
    /// Reachable states that carry the input (or are entangled with it): the
    /// skeleton a folder cannot remove.
    pub essential_states: usize,
    /// Reachable control-flow branches the attacker must still consider (opaque
    /// branches whose predicate is input-tainted survive here).
    pub live_branches: usize,
}

impl FoldReport {
    /// Fraction of reachable states that are pure constant noise, 0.0..=1.0.
    pub fn noise_fraction(&self) -> f64 {
        if self.reachable_states == 0 {
            0.0
        } else {
            self.constant_states as f64 / self.reachable_states as f64
        }
    }
}

/// Slots read by a nano-op.
fn reads(effect: &NanoOp, out: &mut Vec<SlotId>) {
    let mut push = |o: &Operand| {
        if let Operand::Slot(s) = o {
            out.push(*s);
        }
    };
    match effect {
        NanoOp::Nop | NanoOp::Alloca { .. } => {}
        NanoOp::Move { src, .. } => push(src),
        NanoOp::IntBin { a, b, .. }
        | NanoOp::FloatBin { a, b, .. }
        | NanoOp::ICmp { a, b, .. }
        | NanoOp::FCmp { a, b, .. } => {
            push(a);
            push(b);
        }
        NanoOp::Unary { a, .. } => push(a),
        NanoOp::Select { cond, a, b, .. } => {
            push(cond);
            push(a);
            push(b);
        }
        NanoOp::Load { addr, .. } => push(addr),
        NanoOp::Store { addr, value, .. } => {
            push(addr);
            push(value);
        }
        NanoOp::PtrOffset { base, index, .. } => {
            push(base);
            push(index);
        }
        NanoOp::Call { args, .. } => args.iter().for_each(&mut push),
        NanoOp::HostCall { args, .. } => args.iter().for_each(|(o, _)| push(o)),
        // Reads the target program's code (not any slot), so no slot reads.
        NanoOp::IntegrityDelta { .. } => {}
    }
}

/// Slot written by a nano-op, if any.
fn write(effect: &NanoOp) -> Option<SlotId> {
    match effect {
        NanoOp::Nop | NanoOp::Store { .. } => None,
        NanoOp::Move { dst, .. }
        | NanoOp::IntBin { dst, .. }
        | NanoOp::FloatBin { dst, .. }
        | NanoOp::ICmp { dst, .. }
        | NanoOp::FCmp { dst, .. }
        | NanoOp::Unary { dst, .. }
        | NanoOp::Select { dst, .. }
        | NanoOp::Alloca { dst, .. }
        | NanoOp::Load { dst, .. }
        | NanoOp::PtrOffset { dst, .. } => Some(*dst),
        NanoOp::Call { dst, .. } | NanoOp::HostCall { dst, .. } => *dst,
        NanoOp::IntegrityDelta { dst, .. } => Some(*dst),
    }
}

fn control_successors(c: &Control) -> Vec<StateId> {
    match c {
        Control::Next(t) => vec![*t],
        Control::Branch { nz, z, .. } => vec![*nz, *z],
        Control::Ret(_) | Control::Halt => vec![],
    }
}

/// Run the cheap folding attack over one program.
pub fn fold_program(p: &Program) -> FoldReport {
    let n = p.states.len();

    // 1. Reachability from the entry over all control edges.
    let mut reachable = vec![false; n];
    let mut queue = VecDeque::new();
    if (p.entry as usize) < n {
        reachable[p.entry as usize] = true;
        queue.push_back(p.entry);
    }
    while let Some(s) = queue.pop_front() {
        for t in control_successors(&p.states[s as usize].control) {
            if let Some(slot) = reachable.get_mut(t as usize) {
                if !*slot {
                    *slot = true;
                    queue.push_back(t);
                }
            }
        }
    }

    // 2. Input taint: parameter slots are unknown; propagate to a fixpoint over
    //    data edges (reachable states only — unreachable code never runs).
    let mut tainted = vec![false; p.n_slots as usize];
    for &ps in &p.param_slots {
        if (ps as usize) < tainted.len() {
            tainted[ps as usize] = true;
        }
    }
    let mut buf = Vec::new();
    let mut changed = true;
    while changed {
        changed = false;
        for (i, st) in p.states.iter().enumerate() {
            if !reachable[i] {
                continue;
            }
            buf.clear();
            reads(&st.effect, &mut buf);
            let any_in = buf.iter().any(|&s| tainted.get(s as usize).copied().unwrap_or(false));
            if any_in {
                if let Some(d) = write(&st.effect) {
                    if let Some(slot) = tainted.get_mut(d as usize) {
                        if !*slot {
                            *slot = true;
                            changed = true;
                        }
                    }
                }
            }
        }
    }

    // 3. Classify reachable states.
    let mut constant_states = 0;
    let mut essential_states = 0;
    let mut live_branches = 0;
    for (i, st) in p.states.iter().enumerate() {
        if !reachable[i] {
            continue;
        }
        let input_dep = match write(&st.effect) {
            Some(d) => tainted.get(d as usize).copied().unwrap_or(false),
            None => {
                // No result slot (Store / Nop): essential iff it reads input.
                buf.clear();
                reads(&st.effect, &mut buf);
                buf.iter().any(|&s| tainted.get(s as usize).copied().unwrap_or(false))
            }
        };
        // A branch on a tainted predicate is control the attacker must keep.
        let branch_live = matches!(&st.control, Control::Branch { cond: Operand::Slot(s), .. }
            if tainted.get(*s as usize).copied().unwrap_or(false));
        if branch_live {
            live_branches += 1;
        }
        if input_dep || branch_live {
            essential_states += 1;
        } else {
            constant_states += 1;
        }
    }

    FoldReport {
        total_states: n,
        reachable_states: reachable.iter().filter(|&&b| b).count(),
        constant_states,
        essential_states,
        live_branches,
    }
}

/// Analyze an artifact's entry program (or a given one).
pub fn fold_entry(a: &Artifact) -> FoldReport {
    fold(a, a.entry)
}

/// Analyze a specific program of an artifact.
pub fn fold(a: &Artifact, pid: ProgramId) -> FoldReport {
    fold_program(&a.programs[pid.0 as usize])
}

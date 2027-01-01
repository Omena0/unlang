//! Lowering IR into a flattened VM [`Artifact`].
//!
//! v1 performs a *correct, un-obfuscated* lowering: one program per function,
//! one nano-op state per IR instruction, and block edges turned into
//! data-driven state transitions (the flattened state machine). The
//! polymorphism knobs — permuting states, splitting effects, injecting
//! distractors, scrambling slot assignment, synthesizing composite
//! instructions — layer on top of this without changing its meaning, and each
//! is independently verifiable against the oracle.

use unlang_ir::{
    Const, FloatWidth, Function, IntWidth, Module, Op, Terminator, Type, UnaryOp, ValueId,
};
use unlang_rtcore::Scalar;
use unlang_vm::artifact::{
    Artifact, Control, GenMeta, GlobalInit, NanoOp, Operand, Program, ProgramId, State, StateId,
    SlotId, UnaryKind,
};
use unlang_vm::digest_program;

/// Options controlling generation.
#[derive(Clone, Copy)]
pub struct GenOptions {
    /// Generation seed. Debug builds use 0 for reproducibility.
    pub seed: u64,
    /// Debug build: keep names, deterministic, print-friendly.
    pub debug: bool,
    /// Apply the diversity/obfuscation passes. Off by default so debug
    /// artifacts stay close to the IR; production builds turn it on.
    pub obfuscate: bool,
}

impl Default for GenOptions {
    fn default() -> Self {
        GenOptions {
            seed: 0,
            debug: true,
            obfuscate: false,
        }
    }
}

impl GenOptions {
    /// A production profile: fresh seed, no debug names, obfuscation on.
    pub fn production(seed: u64) -> Self {
        GenOptions {
            seed,
            debug: false,
            obfuscate: true,
        }
    }

    /// An attested profile: stripped (no debug names) but **un-obfuscated**, for
    /// a client whose TEE attestation proved hardware isolation + no debugger +
    /// exact code. The enclave is the protection there, so the obfuscation stack
    /// can be dropped for near-native speed. Clients that cannot attest get
    /// [`GenOptions::production`] (the full stack) instead.
    pub fn attested(seed: u64) -> Self {
        GenOptions {
            seed,
            debug: false,
            obfuscate: false,
        }
    }
}

/// Lower a whole module into a verifiable artifact.
pub fn lower_module(module: &Module, opts: GenOptions) -> Artifact {
    let mut programs: Vec<Program> = module
        .funcs
        .iter()
        .map(|f| lower_function(f, opts))
        .collect();

    if opts.obfuscate {
        use unlang_rtcore::rng::SplitMix64;
        for (i, p) in programs.iter_mut().enumerate() {
            // Respect the per-function security level: `unsafe` code is the
            // developer's explicit escape hatch ("this is not security-relevant")
            // and is never obfuscated, so it stays fast. Every other (virtualized)
            // level gets the full stack. The function order matches `programs`,
            // so `module.funcs[i]` is this program's source function.
            if !module.funcs[i].sig.security.obfuscates() {
                continue;
            }
            // Derive a distinct, reproducible sub-seed per program so programs
            // diversify independently yet the whole build stays seed-driven.
            let mut rng = SplitMix64::new(opts.seed ^ (i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15));
            crate::obfuscate::obfuscate_program(p, &mut rng);
        }
    }

    // Execution-integrity self-check: now that every program's code is final
    // (lowered *and* obfuscated), compute each program's code digest and patch
    // it into every `IntegrityDelta.expected` that targets it. At runtime the
    // nano-op recomputes the digest of the target program's in-memory code and
    // XORs it with `expected`, yielding 0 iff the code is byte-for-byte intact
    // and a nonzero corrupting delta the moment it is patched. `digest_program`
    // normalizes every `IntegrityDelta.expected` to 0 before hashing, so these
    // writes cannot perturb the digests of programs that themselves hold
    // integrity checks (breaking the self-reference fixpoint).
    fill_integrity_deltas(&mut programs);

    let globals: Vec<GlobalInit> = module
        .globals
        .iter()
        .map(|g| GlobalInit {
            size: g.ty.size_bytes(),
            init: g.init.clone(),
        })
        .collect();

    let entry = ProgramId(
        module
            .entry
            .expect("module has no entry function")
            .0,
    );

    let total_states = programs.iter().map(|p| p.states.len() as u64).sum();
    let meta = GenMeta {
        seed: opts.seed,
        debug: opts.debug,
        program_count: programs.len() as u32,
        total_states,
    };

    Artifact {
        programs,
        entry,
        globals,
        host_calls: module.host_calls.clone(),
        meta,
    }
}

/// Patch every `IntegrityDelta.expected` with the final code digest of the
/// program it targets. Digests are computed up front (independent of the
/// `expected` fields, which `digest_program` zeroes) and only then written
/// back, so the pass is order-independent and a program may legitimately
/// check its own integrity.
fn fill_integrity_deltas(programs: &mut [Program]) {
    // Whether any integrity check exists at all — skip the digest pass
    // entirely otherwise (the common case), so ordinary builds pay nothing.
    let has_checks = programs.iter().any(|p| {
        p.states
            .iter()
            .any(|s| matches!(s.effect, NanoOp::IntegrityDelta { .. }))
    });
    if !has_checks {
        return;
    }

    let digests: Vec<u64> = programs.iter().map(digest_program).collect();

    for p in programs.iter_mut() {
        for st in p.states.iter_mut() {
            if let NanoOp::IntegrityDelta {
                program, expected, ..
            } = &mut st.effect
            {
                // A target past the program table is a malformed build; fall
                // back to 0 (the self-check then reports "intact"), matching
                // the oracle, rather than panicking a release.
                *expected = digests.get(program.0 as usize).copied().unwrap_or(0);
            }
        }
    }
}

fn lower_function(func: &Function, opts: GenOptions) -> Program {
    let mut lw = FnLowerer::new(func);
    lw.run();
    Program {
        debug_name: opts.debug.then(|| func.name.clone()),
        n_slots: lw.n_slots,
        param_slots: func.params().iter().map(|v| v.0).collect(),
        ret: Scalar::from_type(&func.sig.ty.ret),
        entry: lw.block_entry[func.entry.index()].expect("entry block not lowered"),
        states: lw.finalize(),
    }
}

/// Control target during lowering: a concrete local state, or "the entry of
/// block B" (resolved once all blocks have been placed).
#[derive(Clone, Copy)]
enum Target {
    State(StateId),
    Block(unlang_ir::BlockId),
}

#[derive(Clone)]
enum CtrlDraft {
    Next(Target),
    Branch {
        cond: Operand,
        nz: Target,
        z: Target,
    },
    Ret(Option<Operand>),
    Halt,
}

struct StateDraft {
    effect: NanoOp,
    control: CtrlDraft,
}

struct FnLowerer<'a> {
    func: &'a Function,
    states: Vec<StateDraft>,
    block_entry: Vec<Option<StateId>>,
    n_slots: u32,
}

impl<'a> FnLowerer<'a> {
    fn new(func: &'a Function) -> Self {
        FnLowerer {
            func,
            states: Vec::new(),
            block_entry: vec![None; func.blocks.len()],
            n_slots: func.value_types.len() as u32,
        }
    }

    /// Allocate a fresh scratch slot (used to break parallel-copy cycles).
    fn fresh_slot(&mut self) -> SlotId {
        let s = self.n_slots;
        self.n_slots += 1;
        s
    }

    fn push(&mut self, effect: NanoOp, control: CtrlDraft) -> StateId {
        let id = self.states.len() as StateId;
        self.states.push(StateDraft { effect, control });
        id
    }

    fn run(&mut self) {
        // Blocks are stored in id order; lower each in sequence.
        for bi in 0..self.func.blocks.len() {
            self.block_entry[bi] = Some(self.states.len() as StateId);
            let block = &self.func.blocks[bi];

            for instr in &block.instrs {
                let eff = self.lower_op(&instr.op, instr.result);
                // Fall through to the next state (the next instruction, or the
                // first state of the terminator lowering).
                let next = self.states.len() as StateId + 1;
                self.push(eff, CtrlDraft::Next(Target::State(next)));
            }

            self.lower_terminator(&block.term);
        }
    }

    fn lower_terminator(&mut self, term: &Terminator) {
        match term {
            Terminator::Ret(v) => {
                self.push(NanoOp::Nop, CtrlDraft::Ret(v.map(|vid| Operand::Slot(vid.0))));
            }
            Terminator::Unreachable => {
                // Valid programs never execute this; represented as a dead halt.
                self.push(NanoOp::Nop, CtrlDraft::Halt);
            }
            Terminator::Br { target, args } => {
                self.emit_edge(*target, args);
            }
            Terminator::CondBr {
                cond,
                if_true,
                true_args,
                if_false,
                false_args,
            } => {
                // Reserve a branch state; its targets are the first states of
                // each edge, emitted immediately after.
                let b_idx = self.push(NanoOp::Nop, CtrlDraft::Halt) as usize;

                let true_start = self.states.len() as StateId;
                self.emit_edge(*if_true, true_args);
                let false_start = self.states.len() as StateId;
                self.emit_edge(*if_false, false_args);

                self.states[b_idx].control = CtrlDraft::Branch {
                    cond: Operand::Slot(cond.0),
                    nz: Target::State(true_start),
                    z: Target::State(false_start),
                };
            }
        }
    }

    /// Emit the move chain for a branch edge, ending in a goto to the target
    /// block's entry. Guarantees at least one state is emitted so the edge has
    /// a stable start id.
    fn emit_edge(&mut self, target: unlang_ir::BlockId, args: &[ValueId]) {
        let params: Vec<SlotId> = self.func.block(target).params.iter().map(|v| v.0).collect();
        let srcs: Vec<SlotId> = args.iter().map(|v| v.0).collect();
        debug_assert_eq!(params.len(), srcs.len(), "edge arity mismatch");

        if srcs.is_empty() {
            self.push(NanoOp::Nop, CtrlDraft::Next(Target::Block(target)));
            return;
        }

        // Parallel-copy: if any source slot is also a destination parameter
        // slot, a naive sequential copy could clobber a not-yet-read source
        // (e.g. a loop that swaps its own block params). Route through temps.
        let overlap = srcs.iter().any(|s| params.contains(s));
        let mut moves: Vec<(SlotId, SlotId)> = Vec::new(); // (dst, src)
        if overlap {
            let temps: Vec<SlotId> = (0..srcs.len()).map(|_| self.fresh_slot()).collect();
            for (t, s) in temps.iter().zip(&srcs) {
                moves.push((*t, *s));
            }
            for (p, t) in params.iter().zip(&temps) {
                moves.push((*p, *t));
            }
        } else {
            for (p, s) in params.iter().zip(&srcs) {
                moves.push((*p, *s));
            }
        }

        let last = moves.len() - 1;
        for (k, (dst, src)) in moves.into_iter().enumerate() {
            let control = if k == last {
                CtrlDraft::Next(Target::Block(target))
            } else {
                CtrlDraft::Next(Target::State(self.states.len() as StateId + 1))
            };
            self.push(NanoOp::Move {
                dst,
                src: Operand::Slot(src),
            }, control);
        }
    }

    fn lower_op(&self, op: &Op, result: Option<ValueId>) -> NanoOp {
        let dst = || result.expect("value-producing op without result").0;
        match op {
            Op::Const(c) => NanoOp::Move {
                dst: dst(),
                src: const_operand(c),
            },
            Op::RootKey(w) => NanoOp::Move {
                dst: dst(),
                src: Operand::RootKey(*w),
            },
            Op::Unary(u, a) => NanoOp::Unary {
                dst: dst(),
                kind: self.unary_kind(*u, *a),
                a: Operand::Slot(a.0),
            },
            Op::IntBin(o, a, b) => NanoOp::IntBin {
                dst: dst(),
                op: *o,
                width: iw(self.ty(*a)),
                a: Operand::Slot(a.0),
                b: Operand::Slot(b.0),
            },
            Op::FloatBin(o, a, b) => NanoOp::FloatBin {
                dst: dst(),
                op: *o,
                width: fw(self.ty(*a)),
                a: Operand::Slot(a.0),
                b: Operand::Slot(b.0),
            },
            Op::ICmp(o, a, b) => NanoOp::ICmp {
                dst: dst(),
                op: *o,
                width: iw(self.ty(*a)),
                a: Operand::Slot(a.0),
                b: Operand::Slot(b.0),
            },
            Op::FCmp(o, a, b) => NanoOp::FCmp {
                dst: dst(),
                op: *o,
                width: fw(self.ty(*a)),
                a: Operand::Slot(a.0),
                b: Operand::Slot(b.0),
            },
            Op::Select {
                cond,
                if_true,
                if_false,
            } => NanoOp::Select {
                dst: dst(),
                cond: Operand::Slot(cond.0),
                a: Operand::Slot(if_true.0),
                b: Operand::Slot(if_false.0),
            },
            Op::Alloca(ty) => NanoOp::Alloca {
                dst: dst(),
                size: ty.size_bytes(),
            },
            Op::Load { ptr, ty } => NanoOp::Load {
                dst: dst(),
                addr: Operand::Slot(ptr.0),
                kind: Scalar::from_type(ty).expect("non-scalar load"),
            },
            Op::Store { ptr, value } => NanoOp::Store {
                addr: Operand::Slot(ptr.0),
                value: Operand::Slot(value.0),
                kind: Scalar::from_type(self.ty(*value)).expect("non-scalar store"),
            },
            Op::PtrOffset {
                base,
                index,
                stride_bytes,
                ..
            } => NanoOp::PtrOffset {
                dst: dst(),
                base: Operand::Slot(base.0),
                index: Operand::Slot(index.0),
                stride: *stride_bytes,
                index_width: iw(self.ty(*index)),
            },
            Op::Call { func, args } => NanoOp::Call {
                dst: result.map(|v| v.0),
                callee: ProgramId(func.0),
                args: args.iter().map(|a| Operand::Slot(a.0)).collect(),
            },
            Op::HostCall { host, args } => NanoOp::HostCall {
                dst: result.map(|v| v.0),
                host: *host,
                args: args
                    .iter()
                    .map(|a| {
                        (
                            Operand::Slot(a.0),
                            Scalar::from_type(self.ty(*a)).expect("non-scalar host arg"),
                        )
                    })
                    .collect(),
            },
            Op::IntegrityDelta(target) => NanoOp::IntegrityDelta {
                dst: dst(),
                program: ProgramId(target.0),
                // Filled in by the post-lowering integrity fixup once every
                // program's code has been generated (and obfuscated); see
                // `fill_integrity_deltas`. Until then the self-check would
                // read a stale/zero digest, so we leave the expected digest
                // at 0 and patch it in a final pass.
                expected: 0,
            },
        }
    }

    fn ty(&self, v: ValueId) -> &Type {
        self.func.value_type(v)
    }

    fn unary_kind(&self, u: UnaryOp, a: ValueId) -> UnaryKind {
        let aty = self.ty(a);
        match u {
            UnaryOp::INeg => UnaryKind::INeg(iw(aty)),
            UnaryOp::FNeg => UnaryKind::FNeg(fw(aty)),
            UnaryOp::Not => {
                if matches!(aty, Type::Bool) {
                    UnaryKind::NotBool
                } else {
                    UnaryKind::NotInt(iw(aty))
                }
            }
            UnaryOp::Trunc(to) => UnaryKind::Trunc { to },
            UnaryOp::ZExt(_) => UnaryKind::ZExt { from: iw(aty) },
            UnaryOp::SExt(to) => UnaryKind::SExt { from: iw(aty), to },
            UnaryOp::IntToFloat { to, signed } => UnaryKind::IntToFloat {
                from: iw(aty),
                to,
                signed,
            },
            UnaryOp::FloatToInt { to, signed } => UnaryKind::FloatToInt {
                from: fw(aty),
                to,
                signed,
            },
        }
    }

    fn finalize(self) -> Vec<State> {
        let resolve = |t: Target| -> StateId {
            match t {
                Target::State(s) => s,
                Target::Block(b) => self.block_entry[b.index()].expect("unlowered block target"),
            }
        };
        self.states
            .iter()
            .map(|d| State {
                effect: d.effect.clone(),
                control: match &d.control {
                    CtrlDraft::Next(t) => Control::Next(resolve(*t)),
                    CtrlDraft::Branch { cond, nz, z } => Control::Branch {
                        cond: *cond,
                        nz: resolve(*nz),
                        z: resolve(*z),
                    },
                    CtrlDraft::Ret(v) => Control::Ret(*v),
                    CtrlDraft::Halt => Control::Halt,
                },
            })
            .collect()
    }
}

fn const_operand(c: &Const) -> Operand {
    match c {
        Const::Bool(b) => Operand::Imm(*b as u64),
        Const::Int { value, width } => Operand::Imm(*value & width.mask()),
        Const::Float { bits, .. } => Operand::Imm(*bits),
        Const::NullPtr(_) => Operand::Imm(0),
        Const::GlobalAddr(g) => Operand::GlobalAddr(g.0),
    }
}

fn iw(t: &Type) -> IntWidth {
    match t {
        Type::Int(w) => *w,
        Type::Bool => IntWidth::I8,
        Type::Ptr(_) | Type::Func(_) => IntWidth::I64,
        _ => IntWidth::I64,
    }
}

fn fw(t: &Type) -> FloatWidth {
    match t {
        Type::Float(w) => *w,
        _ => FloatWidth::F64,
    }
}

//! The fixed nano-op meta-interpreter.
//!
//! This loop is identical in every artifact; only the data it walks differs.
//! It is the single hot path, so it stays small and branch-predictable. All
//! arithmetic is delegated to `unlang_rtcore` so results are bit-identical to
//! the reference oracle.

use crate::artifact::{Artifact, Control, NanoOp, Operand, ProgramId, UnaryKind};
use unlang_rtcore::{self as rt, Host, MemError, Memory, Value};

/// A runtime fault. Per the error policy these terminate a shipped program;
/// the core returns them as values so the differential-test harness can
/// compare faulting runs against the oracle.
#[derive(Debug, Clone, PartialEq)]
pub enum Fault {
    /// Reached a `Halt`/unreachable state through a path that should not exist.
    Unreachable,
    StepLimit,
    Memory(MemError),
    /// Malformed artifact (generator bug): e.g. a call with a missing result.
    Internal(&'static str),
}

impl From<MemError> for Fault {
    fn from(e: MemError) -> Self {
        Fault::Memory(e)
    }
}

pub struct Vm<'a, H: Host> {
    artifact: &'a Artifact,
    mem: Memory,
    host: &'a mut H,
    global_addrs: Vec<u64>,
    /// Per-run 256-bit root secret, supplied by the runtime. Read word-wise by
    /// `Operand::RootKey`; kept here (registers), never in `mem`. Defaults to
    /// the insecure dev key; production supplies the session key via
    /// [`Vm::with_root_key`].
    root_key: [u64; 4],
    steps: u64,
    step_limit: u64,
}

impl<'a, H: Host> Vm<'a, H> {
    pub fn new(artifact: &'a Artifact, host: &'a mut H) -> Self {
        let mut mem = Memory::new();
        let mut global_addrs = Vec::with_capacity(artifact.globals.len());
        for g in &artifact.globals {
            let addr = mem.alloc(g.size);
            if let Some(init) = &g.init {
                let n = init.len().min(g.size as usize);
                let _ = mem.write_bytes(addr, &init[..n]);
            }
            global_addrs.push(addr);
        }
        Vm {
            artifact,
            mem,
            host,
            global_addrs,
            root_key: unlang_ir::secure::DEV_ROOT_KEY,
            steps: 0,
            step_limit: 50_000_000,
        }
    }

    pub fn with_step_limit(mut self, limit: u64) -> Self {
        self.step_limit = limit;
        self
    }

    /// Set the per-run 256-bit root secret (e.g. the server-minted session key)
    /// from 32 little-endian bytes. When unset, the insecure
    /// [`unlang_ir::secure::DEV_ROOT_KEY`] is used.
    pub fn with_root_key(mut self, key: [u8; 32]) -> Self {
        self.root_key = unlang_ir::secure::key_words(key);
        self
    }

    /// Run the artifact's entry program with typed `args`, returning a typed
    /// result built from the program's declared return kind.
    pub fn run_entry(&mut self, args: &[Value]) -> Result<Option<Value>, Fault> {
        self.run_typed(self.artifact.entry, args)
    }

    /// Run program `pid` with typed args and build a typed result.
    pub fn run_typed(&mut self, pid: ProgramId, args: &[Value]) -> Result<Option<Value>, Fault> {
        let arg_bits: Vec<u64> = args.iter().map(|v| v.bits()).collect();
        let bits = self.run_bits(pid, &arg_bits)?;
        let ret_kind = self.artifact.program(pid).ret;
        Ok(match (bits, ret_kind) {
            (Some(b), Some(kind)) => Some(kind.value_from_bits(b)),
            _ => None,
        })
    }

    /// Core executor: run program `pid` with raw argument bits, returning the
    /// raw return bits. Inter-program calls use this directly.
    fn run_bits(&mut self, pid: ProgramId, args: &[u64]) -> Result<Option<u64>, Fault> {
        let prog = self.artifact.program(pid);
        if prog.param_slots.len() != args.len() {
            return Err(Fault::Internal("argument count mismatch"));
        }
        let mut slots = vec![0u64; prog.n_slots as usize];
        for (slot, bits) in prog.param_slots.iter().zip(args) {
            slots[*slot as usize] = *bits;
        }

        let rk = self.root_key;
        let mut state = prog.entry;
        loop {
            self.steps += 1;
            if self.steps > self.step_limit {
                return Err(Fault::StepLimit);
            }
            let st = &prog.states[state as usize];
            self.run_effect(&st.effect, &mut slots)?;
            match &st.control {
                Control::Next(n) => state = *n,
                Control::Branch { cond, nz, z } => {
                    state = if read(&slots, &self.global_addrs, rk, *cond) != 0 {
                        *nz
                    } else {
                        *z
                    };
                }
                Control::Ret(v) => {
                    return Ok(v.map(|op| read(&slots, &self.global_addrs, rk, op)));
                }
                Control::Halt => return Ok(None),
            }
        }
    }

    fn run_effect(&mut self, op: &NanoOp, slots: &mut [u64]) -> Result<(), Fault> {
        let g = &self.global_addrs;
        let rk = self.root_key;
        match op {
            NanoOp::Nop => {}
            NanoOp::Move { dst, src } => slots[*dst as usize] = read(slots, g, rk, *src),
            NanoOp::IntBin {
                dst,
                op,
                width,
                a,
                b,
            } => {
                let r = rt::int_bin(*op, read(slots, g, rk, *a), read(slots, g, rk, *b), *width);
                slots[*dst as usize] = r;
            }
            NanoOp::FloatBin {
                dst,
                op,
                width,
                a,
                b,
            } => {
                let r = rt::float_bin(*op, read(slots, g, rk, *a), read(slots, g, rk, *b), *width);
                slots[*dst as usize] = r;
            }
            NanoOp::ICmp {
                dst,
                op,
                width,
                a,
                b,
            } => {
                let r = rt::int_cmp(*op, read(slots, g, rk, *a), read(slots, g, rk, *b), *width);
                slots[*dst as usize] = r as u64;
            }
            NanoOp::FCmp {
                dst,
                op,
                width,
                a,
                b,
            } => {
                let r = rt::float_cmp(*op, read(slots, g, rk, *a), read(slots, g, rk, *b), *width);
                slots[*dst as usize] = r as u64;
            }
            NanoOp::Unary { dst, kind, a } => {
                let x = read(slots, g, rk, *a);
                slots[*dst as usize] = eval_unary(*kind, x);
            }
            NanoOp::Select { dst, cond, a, b } => {
                slots[*dst as usize] = if read(slots, g, rk, *cond) != 0 {
                    read(slots, g, rk, *a)
                } else {
                    read(slots, g, rk, *b)
                };
            }
            NanoOp::Alloca { dst, size } => {
                slots[*dst as usize] = self.mem.alloc(*size);
            }
            NanoOp::Load { dst, addr, kind } => {
                let a = read(slots, g, rk, *addr);
                slots[*dst as usize] = self.mem.load_scalar(a, *kind)?.bits();
            }
            NanoOp::Store { addr, value, kind } => {
                let a = read(slots, g, rk, *addr);
                let v = read(slots, g, rk, *value);
                self.mem.store_scalar(a, v, *kind)?;
            }
            NanoOp::PtrOffset {
                dst,
                base,
                index,
                stride,
                index_width,
            } => {
                let base = read(slots, g, rk, *base) as i64;
                let idx = rt::sext(read(slots, g, rk, *index), *index_width);
                let addr = base.wrapping_add(idx.wrapping_mul(*stride as i64));
                slots[*dst as usize] = addr as u64;
            }
            NanoOp::Call { dst, callee, args } => {
                let argv: Vec<u64> = args.iter().map(|o| read(slots, g, rk, *o)).collect();
                let r = self.run_bits(*callee, &argv)?;
                if let Some(d) = dst {
                    slots[*d as usize] = r.unwrap_or(0);
                }
            }
            NanoOp::HostCall { dst, host, args } => {
                let vals: Vec<Value> = args
                    .iter()
                    .map(|(o, kind)| kind.value_from_bits(read(slots, g, rk, *o)))
                    .collect();
                let decl = &self.artifact.host_calls[host.0 as usize];
                let r = self.host.call(*host, decl, &vals, &mut self.mem);
                if let Some(d) = dst {
                    slots[*d as usize] = r.map(|v| v.bits()).unwrap_or(0);
                }
            }
            NanoOp::IntegrityDelta {
                dst,
                program,
                expected,
            } => {
                // Recompute the digest over our own live image and compare to
                // the baked-in expected. Zero iff that program's code is intact.
                let actual = crate::artifact::digest_program(self.artifact.program(*program));
                slots[*dst as usize] = actual ^ *expected;
            }
        }
        Ok(())
    }
}

#[inline]
fn read(slots: &[u64], globals: &[u64], rk: [u64; 4], op: Operand) -> u64 {
    match op {
        Operand::Slot(s) => slots[s as usize],
        Operand::Imm(v) => v,
        Operand::GlobalAddr(gi) => globals[gi as usize],
        Operand::RootKey(w) => rk[w as usize],
    }
}

fn eval_unary(kind: UnaryKind, x: u64) -> u64 {
    use unlang_ir::{FloatBinOp, IntBinOp};
    match kind {
        UnaryKind::INeg(w) => rt::int_bin(IntBinOp::Sub, 0, x, w),
        UnaryKind::FNeg(w) => rt::float_bin(FloatBinOp::Sub, neg_zero(w), x, w),
        UnaryKind::NotInt(w) => !x & w.mask(),
        UnaryKind::NotBool => (x & 1) ^ 1,
        UnaryKind::Trunc { to } => x & to.mask(),
        UnaryKind::ZExt { from } => x & from.mask(),
        UnaryKind::SExt { from, to } => (rt::sext(x, from) as u64) & to.mask(),
        UnaryKind::IntToFloat { from, to, signed } => rt::int_to_float(x, from, to, signed),
        UnaryKind::FloatToInt { from, to, signed } => rt::float_to_int(x, from, to, signed),
    }
}

fn neg_zero(w: unlang_ir::FloatWidth) -> u64 {
    match w {
        unlang_ir::FloatWidth::F64 => (-0.0f64).to_bits(),
        unlang_ir::FloatWidth::F32 => (-0.0f32).to_bits() as u64,
    }
}

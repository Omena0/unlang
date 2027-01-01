//! The tree-walking reference interpreter over IR.
//!
//! This is the oracle: its result for a given program and inputs *defines*
//! correct behaviour. It is written for clarity and determinism, not speed.

use unlang_rtcore::{self as value, Host, MemError, Memory, Value};
use unlang_ir::{
    BlockId, Const, FuncRef, Function, IntWidth, Module, Op, Terminator, UnaryOp, ValueId,
};

/// A runtime fault. These are deterministic and part of the observable
/// contract: the generated VM must fault on the same inputs.
#[derive(Debug, Clone, PartialEq)]
pub enum Trap {
    Unreachable,
    /// Exceeded the configured step budget (loop/ recursion guard).
    StepLimit,
    Memory(MemError),
    /// An SSA value was read before it was defined (malformed IR).
    MissingValue(ValueId),
    /// Operand shape did not match the op (malformed IR).
    TypeError(&'static str),
}

impl From<MemError> for Trap {
    fn from(e: MemError) -> Self {
        Trap::Memory(e)
    }
}

pub struct Interpreter<'a, H: Host> {
    module: &'a Module,
    mem: Memory,
    host: &'a mut H,
    /// GlobalRef index -> base address.
    globals: Vec<u64>,
    /// Per-run 256-bit root secret (see `Op::RootKey`); defaults to the dev key.
    root_key: [u64; 4],
    steps: u64,
    step_limit: u64,
}

impl<'a, H: Host> Interpreter<'a, H> {
    pub fn new(module: &'a Module, host: &'a mut H) -> Self {
        let mut mem = Memory::new();
        let mut globals = Vec::with_capacity(module.globals.len());
        for g in &module.globals {
            let size = g.ty.size_bytes();
            let addr = mem.alloc(size);
            if let Some(init) = &g.init {
                // Best-effort: write as many init bytes as fit.
                let _ = mem.write_bytes(addr, &init[..init.len().min(size as usize)]);
            }
            globals.push(addr);
        }
        Interpreter {
            module,
            mem,
            host,
            globals,
            root_key: unlang_ir::secure::DEV_ROOT_KEY,
            steps: 0,
            step_limit: 50_000_000,
        }
    }

    pub fn with_step_limit(mut self, limit: u64) -> Self {
        self.step_limit = limit;
        self
    }

    /// Set the per-run 256-bit root secret (32 LE bytes), to match a VM run
    /// under `with_root_key`.
    pub fn with_root_key(mut self, key: [u8; 32]) -> Self {
        self.root_key = unlang_ir::secure::key_words(key);
        self
    }

    /// Run function `f` with `args`, returning its result value (if any).
    pub fn run(&mut self, f: FuncRef, args: &[Value]) -> Result<Option<Value>, Trap> {
        let func = self.module.func(f);
        let mut env: Vec<Option<Value>> = vec![None; func.value_types.len()];

        // Bind parameters.
        let params = func.params().to_vec();
        if params.len() != args.len() {
            return Err(Trap::TypeError("argument count mismatch"));
        }
        for (p, a) in params.iter().zip(args) {
            env[p.index()] = Some(*a);
        }

        let mut block = func.entry;
        loop {
            self.steps += 1;
            if self.steps > self.step_limit {
                return Err(Trap::StepLimit);
            }
            let b = func.block(block);
            for instr in &b.instrs {
                let v = self.eval_op(func, &instr.op, &env)?;
                if let Some(res) = instr.result {
                    env[res.index()] = v;
                }
            }
            match &b.term {
                Terminator::Ret(v) => {
                    return match v {
                        Some(v) => Ok(Some(self.get(&env, *v)?)),
                        None => Ok(None),
                    }
                }
                Terminator::Unreachable => return Err(Trap::Unreachable),
                Terminator::Br { target, args } => {
                    block = self.take_branch(func, &mut env, *target, args)?;
                }
                Terminator::CondBr {
                    cond,
                    if_true,
                    true_args,
                    if_false,
                    false_args,
                } => {
                    let taken = self.get(&env, *cond)?.as_bool();
                    block = if taken {
                        self.take_branch(func, &mut env, *if_true, true_args)?
                    } else {
                        self.take_branch(func, &mut env, *if_false, false_args)?
                    };
                }
            }
        }
    }

    /// Evaluate the branch arguments and bind them into the target block's
    /// parameters, returning the target block id. Argument values are read
    /// before any parameter is written; in SSA their ids are disjoint, so no
    /// snapshot is required.
    fn take_branch(
        &self,
        func: &Function,
        env: &mut Vec<Option<Value>>,
        target: BlockId,
        args: &[ValueId],
    ) -> Result<BlockId, Trap> {
        let params = &func.block(target).params;
        if params.len() != args.len() {
            return Err(Trap::TypeError("block argument count mismatch"));
        }
        let vals: Vec<Value> = args.iter().map(|a| self.get(env, *a)).collect::<Result<_, _>>()?;
        for (p, v) in params.iter().zip(vals) {
            env[p.index()] = Some(v);
        }
        Ok(target)
    }

    fn get(&self, env: &[Option<Value>], v: ValueId) -> Result<Value, Trap> {
        env.get(v.index())
            .copied()
            .flatten()
            .ok_or(Trap::MissingValue(v))
    }

    fn eval_op(
        &mut self,
        func: &Function,
        op: &Op,
        env: &[Option<Value>],
    ) -> Result<Option<Value>, Trap> {
        let v = match op {
            Op::Const(c) => Some(self.eval_const(c)),
            Op::Unary(u, a) => Some(self.eval_unary(*u, self.get(env, *a)?)?),
            Op::IntBin(o, a, b) => {
                let (av, bv) = (self.get(env, *a)?, self.get(env, *b)?);
                let (ab, w) = int_operand(av);
                let (bb, _) = int_operand(bv);
                Some(Value::Int(value::int_bin(*o, ab, bb, w), w))
            }
            Op::FloatBin(o, a, b) => {
                let (av, bv) = (self.get(env, *a)?, self.get(env, *b)?);
                let (ab, w) = float_operand(av)?;
                let (bb, _) = float_operand(bv)?;
                Some(Value::Float(value::float_bin(*o, ab, bb, w), w))
            }
            Op::ICmp(o, a, b) => {
                let (av, bv) = (self.get(env, *a)?, self.get(env, *b)?);
                let (ab, w) = int_operand(av);
                let (bb, _) = int_operand(bv);
                Some(Value::Bool(value::int_cmp(*o, ab, bb, w)))
            }
            Op::FCmp(o, a, b) => {
                let (av, bv) = (self.get(env, *a)?, self.get(env, *b)?);
                let (ab, w) = float_operand(av)?;
                let (bb, _) = float_operand(bv)?;
                Some(Value::Bool(value::float_cmp(*o, ab, bb, w)))
            }
            Op::Select {
                cond,
                if_true,
                if_false,
            } => {
                let c = self.get(env, *cond)?.as_bool();
                Some(if c {
                    self.get(env, *if_true)?
                } else {
                    self.get(env, *if_false)?
                })
            }
            Op::Alloca(ty) => Some(Value::Ptr(self.mem.alloc(ty.size_bytes()))),
            Op::Load { ptr, ty } => Some(self.mem.load(self.get(env, *ptr)?.as_ptr(), ty)?),
            Op::Store { ptr, value } => {
                let addr = self.get(env, *ptr)?.as_ptr();
                let val = self.get(env, *value)?;
                self.mem.store(addr, val, &val.runtime_type())?;
                None
            }
            Op::PtrOffset {
                base,
                index,
                stride_bytes,
                ..
            } => {
                let base = self.get(env, *base)?.as_ptr();
                let (ib, w) = int_operand(self.get(env, *index)?);
                let idx = value::sext(ib, w);
                let addr = (base as i64).wrapping_add(idx.wrapping_mul(*stride_bytes as i64));
                Some(Value::Ptr(addr as u64))
            }
            Op::Call { func: callee, args } => {
                let argv: Vec<Value> =
                    args.iter().map(|a| self.get(env, *a)).collect::<Result<_, _>>()?;
                self.run(*callee, &argv)?
            }
            Op::HostCall { host, args } => {
                let argv: Vec<Value> =
                    args.iter().map(|a| self.get(env, *a)).collect::<Result<_, _>>()?;
                let decl = &self.module.host_calls[host.0 as usize];
                self.host.call(*host, decl, &argv, &mut self.mem)
            }
            Op::RootKey(w) => Some(Value::Int(self.root_key[*w as usize], IntWidth::I64)),
            // An un-patched artifact is the spec: the oracle always sees zero
            // delta, so integrity-checked programs verify against it unchanged.
            Op::IntegrityDelta(_) => Some(Value::Int(0, IntWidth::I64)),
        };
        let _ = func;
        Ok(v)
    }

    fn eval_const(&self, c: &Const) -> Value {
        match c {
            Const::Bool(b) => Value::Bool(*b),
            Const::Int { value, width } => Value::Int(*value, *width),
            Const::Float { bits, width } => Value::Float(*bits, *width),
            Const::NullPtr(_) => Value::Ptr(0),
            Const::GlobalAddr(g) => Value::Ptr(self.globals[g.0 as usize]),
        }
    }

    fn eval_unary(&self, op: UnaryOp, a: Value) -> Result<Value, Trap> {
        Ok(match op {
            UnaryOp::INeg => {
                let (b, w) = int_operand(a);
                Value::Int(value::int_bin(unlang_ir::IntBinOp::Sub, 0, b, w), w)
            }
            UnaryOp::FNeg => {
                let (b, w) = float_operand(a)?;
                Value::Float(value::float_bin(unlang_ir::FloatBinOp::Sub, neg_zero(w), b, w), w)
            }
            UnaryOp::Not => match a {
                Value::Bool(b) => Value::Bool(!b),
                Value::Int(b, w) => Value::Int(!b & w.mask(), w),
                _ => return Err(Trap::TypeError("not on non-integer")),
            },
            UnaryOp::Trunc(w) => {
                let (b, _) = int_operand(a);
                Value::Int(b & w.mask(), w)
            }
            UnaryOp::ZExt(w) => {
                let (b, sw) = int_operand(a);
                Value::Int(b & sw.mask(), w)
            }
            UnaryOp::SExt(w) => {
                let (b, sw) = int_operand(a);
                Value::Int((value::sext(b, sw) as u64) & w.mask(), w)
            }
            UnaryOp::IntToFloat { to, signed } => {
                let (b, from) = int_operand(a);
                Value::Float(value::int_to_float(b, from, to, signed), to)
            }
            UnaryOp::FloatToInt { to, signed } => {
                let (b, from) = float_operand(a)?;
                Value::Int(value::float_to_int(b, from, to, signed), to)
            }
        })
    }
}

fn neg_zero(w: unlang_ir::FloatWidth) -> u64 {
    match w {
        unlang_ir::FloatWidth::F64 => (-0.0f64).to_bits(),
        unlang_ir::FloatWidth::F32 => (-0.0f32).to_bits() as u64,
    }
}

fn int_operand(v: Value) -> (u64, IntWidth) {
    match v {
        Value::Int(b, w) => (b, w),
        Value::Bool(b) => (b as u64, IntWidth::I8),
        Value::Ptr(a) => (a, IntWidth::I64),
        Value::Float(b, _) => (b, IntWidth::I64),
    }
}

fn float_operand(v: Value) -> Result<(u64, unlang_ir::FloatWidth), Trap> {
    match v {
        Value::Float(b, w) => Ok((b, w)),
        _ => Err(Trap::TypeError("expected float operand")),
    }
}

//! Modules, functions, blocks and globals.

use crate::instr::{Instr, Op, Terminator};
use crate::ty::{FuncType, Type};
use crate::{BlockId, FuncRef, GlobalRef, SecurityLevel, ValueId};
use core::fmt;

/// A whole compilation unit.
#[derive(Clone)]
pub struct Module {
    pub name: String,
    pub funcs: Vec<Function>,
    pub globals: Vec<Global>,
    /// Declarations of the host calls this module references, indexed by
    /// `HostCallId`. Shared by the interpreter and runtime registries.
    pub host_calls: Vec<HostCallDecl>,
    /// Entry function, if this module is directly runnable.
    pub entry: Option<FuncRef>,
}

impl Module {
    pub fn new(name: impl Into<String>) -> Module {
        Module {
            name: name.into(),
            funcs: Vec::new(),
            globals: Vec::new(),
            host_calls: Vec::new(),
            entry: None,
        }
    }

    pub fn func(&self, r: FuncRef) -> &Function {
        &self.funcs[r.0 as usize]
    }
    pub fn global(&self, r: GlobalRef) -> &Global {
        &self.globals[r.0 as usize]
    }
}

/// Declaration of a host call: its name and signature. The ordered external
/// effect is implied; `ty.ret` may be `Void` for pure-effect calls.
#[derive(Clone, Debug)]
pub struct HostCallDecl {
    pub name: String,
    pub ty: FuncType,
}

/// A module-level global: a named, typed, optionally-initialised datum.
#[derive(Clone)]
pub struct Global {
    pub name: String,
    pub ty: Type,
    /// Initial bytes in the reference layout, or `None` for zero-initialised.
    pub init: Option<Vec<u8>>,
    pub security: SecurityLevel,
}

/// A function signature: its type plus the resolved security level of the
/// function as a whole. Per-value security refinements live in `Function`.
#[derive(Clone)]
pub struct Signature {
    pub ty: FuncType,
    pub security: SecurityLevel,
}

/// A function in SSA form with block parameters.
#[derive(Clone)]
pub struct Function {
    pub name: String,
    pub sig: Signature,
    /// Block ids of the parameter-carrying entry block's args double as the
    /// function parameters. `entry` names that block.
    pub entry: BlockId,
    pub blocks: Vec<Block>,
    /// Type of every SSA value, indexed by `ValueId`.
    pub value_types: Vec<Type>,
    /// Optional per-value security refinement, indexed by `ValueId`. `None`
    /// means "inherits the function level"; the downgrade checker fills gaps.
    pub value_security: Vec<Option<SecurityLevel>>,
}

impl Function {
    pub fn block(&self, id: BlockId) -> &Block {
        &self.blocks[id.index()]
    }
    pub fn block_mut(&mut self, id: BlockId) -> &mut Block {
        &mut self.blocks[id.index()]
    }
    pub fn value_type(&self, v: ValueId) -> &Type {
        &self.value_types[v.index()]
    }
    /// Resolved security level of a value: its refinement if any, else the
    /// function level.
    pub fn value_security(&self, v: ValueId) -> SecurityLevel {
        self.value_security
            .get(v.index())
            .copied()
            .flatten()
            .unwrap_or(self.sig.security)
    }
    pub fn params(&self) -> &[ValueId] {
        &self.block(self.entry).params
    }
}

/// A basic block: parameters (SSA phis), a straight-line body, and a
/// terminator.
#[derive(Clone)]
pub struct Block {
    pub id: BlockId,
    pub params: Vec<ValueId>,
    pub instrs: Vec<Instr>,
    pub term: Terminator,
}

// ---- Debug / textual dump -------------------------------------------------

impl fmt::Debug for Module {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "module {:?} {{", self.name)?;
        for (i, hc) in self.host_calls.iter().enumerate() {
            writeln!(f, "  host #{i} = {:?}: {:?}", hc.name, hc.ty)?;
        }
        for (i, g) in self.globals.iter().enumerate() {
            writeln!(
                f,
                "  @g{i} {:?}: {:?} [{}]{}",
                g.name,
                g.ty,
                g.security.name(),
                match &g.init {
                    Some(b) => format!(" = {b:?}"),
                    None => " = zero".into(),
                }
            )?;
        }
        for (i, func) in self.funcs.iter().enumerate() {
            write!(f, "\n  @fn{i} ")?;
            func.fmt(f)?;
        }
        write!(f, "}}")
    }
}

impl fmt::Debug for Function {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "fn {:?} [{}] (", self.name, self.sig.security.name())?;
        for (i, p) in self.params().iter().enumerate() {
            if i > 0 {
                write!(f, ", ")?;
            }
            write!(f, "{p:?}: {:?}", self.value_type(*p))?;
        }
        writeln!(f, ") -> {:?} {{", self.sig.ty.ret)?;
        for block in &self.blocks {
            write!(f, "  {:?}", block.id)?;
            if !block.params.is_empty() {
                write!(f, "(")?;
                for (i, p) in block.params.iter().enumerate() {
                    if i > 0 {
                        write!(f, ", ")?;
                    }
                    write!(f, "{p:?}: {:?}", self.value_type(*p))?;
                }
                write!(f, ")")?;
            }
            writeln!(f, ":")?;
            for instr in &block.instrs {
                match instr.result {
                    Some(v) => writeln!(f, "    {v:?} = {:?}", instr.op)?,
                    None => writeln!(f, "    {:?}", instr.op)?,
                }
            }
            writeln!(f, "    {:?}", &block.term)?;
        }
        writeln!(f, "  }}")
    }
}

impl fmt::Debug for Op {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Op::Const(c) => write!(f, "const {c:?}"),
            Op::Unary(u, a) => write!(f, "{u:?} {a:?}"),
            Op::IntBin(o, a, b) => write!(f, "{o:?} {a:?}, {b:?}"),
            Op::FloatBin(o, a, b) => write!(f, "f.{o:?} {a:?}, {b:?}"),
            Op::ICmp(o, a, b) => write!(f, "icmp {o:?} {a:?}, {b:?}"),
            Op::FCmp(o, a, b) => write!(f, "fcmp {o:?} {a:?}, {b:?}"),
            Op::Select {
                cond,
                if_true,
                if_false,
            } => write!(f, "select {cond:?} ? {if_true:?} : {if_false:?}"),
            Op::Alloca(t) => write!(f, "alloca {t:?}"),
            Op::Load { ptr, ty } => write!(f, "load {ty:?}, {ptr:?}"),
            Op::Store { ptr, value } => write!(f, "store {value:?} -> {ptr:?}"),
            Op::PtrOffset {
                base,
                index,
                stride_bytes,
                elem_ty,
            } => write!(
                f,
                "ptroffset {base:?} + {index:?}*{stride_bytes} : {elem_ty:?}"
            ),
            Op::Call { func, args } => write!(f, "call {func:?}{args:?}"),
            Op::HostCall { host, args } => write!(f, "hostcall {host:?}{args:?}"),
            Op::RootKey(w) => write!(f, "rootkey.{w}"),
            Op::IntegrityDelta(t) => write!(f, "integrity_delta {t:?}"),
        }
    }
}

impl fmt::Debug for Terminator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Terminator::Br { target, args } => write!(f, "br {target:?}{args:?}"),
            Terminator::CondBr {
                cond,
                if_true,
                true_args,
                if_false,
                false_args,
            } => write!(
                f,
                "condbr {cond:?} ? {if_true:?}{true_args:?} : {if_false:?}{false_args:?}"
            ),
            Terminator::Ret(Some(v)) => write!(f, "ret {v:?}"),
            Terminator::Ret(None) => write!(f, "ret"),
            Terminator::Unreachable => write!(f, "unreachable"),
        }
    }
}

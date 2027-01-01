//! Instructions, operations, constants and terminators.

use crate::{BlockId, FuncRef, GlobalRef, Type, ValueId};
use crate::ty::{FloatWidth, IntWidth};
use core::fmt;

/// A compile-time constant value.
#[derive(Clone, PartialEq)]
pub enum Const {
    Bool(bool),
    /// Integer constant. Stored in a 64-bit container; `width` says how many
    /// of the low bits are significant. The value is kept already masked.
    Int { value: u64, width: IntWidth },
    Float { bits: u64, width: FloatWidth },
    /// Null pointer of the given pointee type.
    NullPtr(Type),
    /// Address of a module global.
    GlobalAddr(GlobalRef),
}

impl Const {
    pub fn i32(v: i32) -> Const {
        Const::Int {
            value: (v as u32) as u64,
            width: IntWidth::I32,
        }
    }
    pub fn i64(v: i64) -> Const {
        Const::Int {
            value: v as u64,
            width: IntWidth::I64,
        }
    }
    pub fn f64(v: f64) -> Const {
        Const::Float {
            bits: v.to_bits(),
            width: FloatWidth::F64,
        }
    }
    pub fn ty(&self) -> Type {
        match self {
            Const::Bool(_) => Type::Bool,
            Const::Int { width, .. } => Type::Int(*width),
            Const::Float { width, .. } => Type::Float(*width),
            Const::NullPtr(t) => Type::ptr(t.clone()),
            Const::GlobalAddr(_) => Type::ptr(Type::Int(IntWidth::I8)),
        }
    }
}

impl fmt::Debug for Const {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Const::Bool(b) => write!(f, "{b}"),
            Const::Int { value, width } => write!(f, "{}_{width:?}", *value as i64),
            Const::Float { bits, width } => write!(f, "{}_{width:?}", f64::from_bits(*bits)),
            Const::NullPtr(t) => write!(f, "null:*{t:?}"),
            Const::GlobalAddr(g) => write!(f, "&{g:?}"),
        }
    }
}

/// Integer binary operations. Wrapping/defined semantics; division by zero and
/// shift overflow are documented at the interpreter.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum IntBinOp {
    Add,
    Sub,
    Mul,
    /// Unsigned division.
    UDiv,
    /// Signed division.
    SDiv,
    URem,
    SRem,
    And,
    Or,
    Xor,
    Shl,
    /// Logical (unsigned) shift right.
    LShr,
    /// Arithmetic (signed) shift right.
    AShr,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FloatBinOp {
    Add,
    Sub,
    Mul,
    Div,
    Rem,
}

/// Comparison predicates. Integer comparisons use the `signed` flag where it
/// matters; equality ignores it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CmpOp {
    Eq,
    Ne,
    /// Less-than.
    Lt { signed: bool },
    /// Less-than-or-equal.
    Le { signed: bool },
    Gt { signed: bool },
    Ge { signed: bool },
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum UnaryOp {
    /// Two's-complement negate (int) — represented via `Sub` normally, but kept
    /// for float negate and bitwise not.
    INeg,
    FNeg,
    /// Bitwise complement.
    Not,
    /// Truncate an integer to a narrower width.
    Trunc(IntWidth),
    /// Zero-extend an integer to a wider width.
    ZExt(IntWidth),
    /// Sign-extend an integer to a wider width.
    SExt(IntWidth),
    /// Reinterpret / convert between int and float of matching intent.
    IntToFloat { to: FloatWidth, signed: bool },
    FloatToInt { to: IntWidth, signed: bool },
}

/// Identifier of an external host call (the ordered-effect boundary).
///
/// For v1 these are a small fixed set resolved by name; the interpreter and
/// the eventual runtime share the registry. The id is stable within a module.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct HostCallId(pub u32);

impl fmt::Debug for HostCallId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "host#{}", self.0)
    }
}

/// A single SSA instruction: an operation plus an optional result value.
///
/// If `result` is `Some`, the op produces a value of the type recorded in the
/// function's `value_types` table for that id.
#[derive(Clone, PartialEq)]
pub struct Instr {
    pub result: Option<ValueId>,
    pub op: Op,
}

/// The operation performed by an [`Instr`].
///
/// This is the whole non-terminator instruction vocabulary. It is deliberately
/// orthogonal: the VM generator lowers each of these into synthesized nano-op
/// gadgets, so keeping the set small and regular keeps the generator tractable.
#[derive(Clone, PartialEq)]
pub enum Op {
    Const(Const),
    Unary(UnaryOp, ValueId),
    IntBin(IntBinOp, ValueId, ValueId),
    FloatBin(FloatBinOp, ValueId, ValueId),
    /// Produces a `bool`.
    ICmp(CmpOp, ValueId, ValueId),
    FCmp(CmpOp, ValueId, ValueId),
    /// `cond ? a : b`, branchless select.
    Select {
        cond: ValueId,
        if_true: ValueId,
        if_false: ValueId,
    },
    /// Reserve VM-internal stack memory for a value of `ty`, yielding a pointer.
    Alloca(Type),
    /// Load a value of `ty` from a pointer.
    Load { ptr: ValueId, ty: Type },
    /// Store `value` to `ptr`.
    Store { ptr: ValueId, value: ValueId },
    /// Pointer offset: `base + index * stride_bytes`, yielding a pointer of
    /// `elem_ty`. A flattened, explicit form of getelementptr sufficient for
    /// arrays/structs in v1.
    PtrOffset {
        base: ValueId,
        index: ValueId,
        stride_bytes: u64,
        elem_ty: Type,
    },
    /// Direct call to another function in the module.
    Call { func: FuncRef, args: Vec<ValueId> },
    /// Ordered external effect. The generator must preserve the relative order
    /// of host calls (and of host calls w.r.t. memory they observe), but is
    /// free to reorder everything else around them.
    HostCall { host: HostCallId, args: Vec<ValueId> },
    /// Word `w` (0..4) of the per-run 256-bit root secret, as an `i64`.
    /// Supplied by the runtime (the server-minted session key online; a fixed
    /// dev key locally), never a compile-time constant. It is the key material
    /// that [`crate::secure`] cells are bound to. It lives in VM registers, not
    /// in scannable memory, and is opaque to static analysis (a reverser
    /// without the running process cannot know it). Pure and reorderable.
    RootKey(u8),
    /// Runtime self-check: `0` if function `target`'s *generated code* is intact
    /// in memory, a high-entropy nonzero `i64` if it was patched (a debugger/
    /// cheat tool editing the flattened state machine after it was unsealed).
    /// The generator bakes in the expected digest of the final (obfuscated)
    /// code; the VM recomputes it over its own live image and returns the delta.
    /// Fold it into a value or key so a patch corrupts results with no branch to
    /// NOP. The oracle always sees `0` (an un-patched artifact is the spec), so
    /// this lowers without breaking differential testing. Pure; reorderable.
    IntegrityDelta(FuncRef),
}

impl Op {
    /// Whether this op has an externally observable effect that constrains
    /// ordering. Pure/mem-only ops return `false`; only host calls are
    /// externally ordered in v1.
    pub fn has_external_effect(&self) -> bool {
        matches!(self, Op::HostCall { .. })
    }

    /// Whether this op reads or writes VM memory (constrains reordering
    /// relative to other memory ops and to host calls that may alias).
    pub fn touches_memory(&self) -> bool {
        matches!(
            self,
            Op::Load { .. } | Op::Store { .. } | Op::Call { .. } | Op::HostCall { .. }
        )
    }
}

/// Block terminator. Every block ends in exactly one of these.
#[derive(Clone, PartialEq)]
pub enum Terminator {
    /// Unconditional branch, passing block arguments.
    Br { target: BlockId, args: Vec<ValueId> },
    /// Conditional branch on a `bool`.
    CondBr {
        cond: ValueId,
        if_true: BlockId,
        true_args: Vec<ValueId>,
        if_false: BlockId,
        false_args: Vec<ValueId>,
    },
    /// Return from the function.
    Ret(Option<ValueId>),
    /// Statically unreachable; reaching it is a generator/verifier bug.
    Unreachable,
}

impl Terminator {
    /// Successor blocks, for CFG traversal.
    pub fn successors(&self) -> Vec<BlockId> {
        match self {
            Terminator::Br { target, .. } => vec![*target],
            Terminator::CondBr {
                if_true, if_false, ..
            } => vec![*if_true, *if_false],
            Terminator::Ret(_) | Terminator::Unreachable => vec![],
        }
    }
}

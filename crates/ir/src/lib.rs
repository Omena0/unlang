//! `unlang-ir`: the typed SSA intermediate representation shared across the
//! unlang toolchain.
//!
//! This IR is the stable contract between the (future) language frontend, the
//! compiler, the reference interpreter (the correctness oracle), and the VM
//! generator. Everything downstream is verified against the reference
//! execution of *this* representation, so changes here are deliberately
//! conservative and additive.
//!
//! Design notes:
//! - SSA with **block parameters** instead of phi nodes (as in MLIR/Cranelift).
//!   This keeps control-flow edges self-describing and is easier to flatten
//!   into a structureless state machine later.
//! - Every value carries a [`Type`]. Every function carries a resolved
//!   [`SecurityLevel`]. These are needed by the downgrade checker and by the
//!   VM generator and must never be inferred after the fact.
//! - External, order-sensitive effects go through [`Op::HostCall`]. Everything
//!   else is either pure or touches only VM-internal memory, which the
//!   generator is free to reorder.

mod ty;
mod security;
mod instr;
mod module;
pub mod builder;
pub mod secure;
pub mod secflow;

pub use ty::{FloatWidth, FuncType, IntWidth, Type};
pub use security::{DowngradeVerdict, SecurityLevel, TaintVerdict};
pub use instr::{
    CmpOp, Const, FloatBinOp, HostCallId, Instr, IntBinOp, Op, Terminator, UnaryOp,
};
pub use module::{Block, Function, Global, HostCallDecl, Module, Signature};

/// Index of an SSA value within a single [`Function`].
///
/// Value ids are dense and scoped to their function; the function's
/// `value_types` vector is indexed by the raw id.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ValueId(pub u32);

/// Index of a basic block within a single [`Function`].
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct BlockId(pub u32);

/// Reference to a function within a [`Module`], by dense index.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FuncRef(pub u32);

/// Reference to a module global, by dense index.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct GlobalRef(pub u32);

macro_rules! id_debug {
    ($($t:ident => $p:literal),* $(,)?) => {
        $(impl core::fmt::Debug for $t {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                write!(f, concat!($p, "{}"), self.0)
            }
        })*
    };
}
id_debug!(ValueId => "v", BlockId => "bb", FuncRef => "@fn", GlobalRef => "@g");

impl ValueId {
    #[inline]
    pub fn index(self) -> usize {
        self.0 as usize
    }
}
impl BlockId {
    #[inline]
    pub fn index(self) -> usize {
        self.0 as usize
    }
}

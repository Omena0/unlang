//! Ergonomic construction of IR modules and functions.
//!
//! The builder is used by tests today and will back the eventual frontend. It
//! keeps per-function value/block numbering dense, records value types as it
//! goes (inferring result types from operands so callers rarely specify them),
//! and validates the few invariants that are cheap to check at build time.

use crate::instr::{
    CmpOp, Const, FloatBinOp, HostCallId, Instr, IntBinOp, Op, Terminator, UnaryOp,
};
use crate::module::{Function, Global, HostCallDecl, Module, Signature};
use crate::ty::{FuncType, FloatWidth, IntWidth, Type};
use crate::{Block, BlockId, FuncRef, GlobalRef, SecurityLevel, ValueId};

/// Builds a whole [`Module`].
pub struct ModuleBuilder {
    module: Module,
}

impl ModuleBuilder {
    pub fn new(name: impl Into<String>) -> Self {
        ModuleBuilder {
            module: Module::new(name),
        }
    }

    /// Declare (or look up) a host call by name and signature, returning its id.
    pub fn host_call(&mut self, name: impl Into<String>, ty: FuncType) -> HostCallId {
        let name = name.into();
        if let Some(i) = self.module.host_calls.iter().position(|h| h.name == name) {
            return HostCallId(i as u32);
        }
        let id = HostCallId(self.module.host_calls.len() as u32);
        self.module.host_calls.push(HostCallDecl { name, ty });
        id
    }

    pub fn global(
        &mut self,
        name: impl Into<String>,
        ty: Type,
        init: Option<Vec<u8>>,
        security: SecurityLevel,
    ) -> GlobalRef {
        let r = GlobalRef(self.module.globals.len() as u32);
        self.module.globals.push(Global {
            name: name.into(),
            ty,
            init,
            security,
        });
        r
    }

    /// Reserve the next function reference without defining it yet, so that
    /// mutually-recursive functions can refer to one another.
    pub fn declare_func(&mut self) -> FuncRef {
        FuncRef(self.module.funcs.len() as u32)
    }

    /// Begin defining a function. The parameter value ids become the entry
    /// block's parameters and are returned for use in the body.
    pub fn begin_func(
        &mut self,
        name: impl Into<String>,
        params: &[Type],
        ret: Type,
        security: SecurityLevel,
    ) -> FunctionBuilder {
        FunctionBuilder::new(name.into(), params, ret, security)
    }

    /// Install a finished function and return its reference.
    pub fn finish_func(&mut self, fb: FunctionBuilder) -> FuncRef {
        let r = FuncRef(self.module.funcs.len() as u32);
        self.module.funcs.push(fb.finish());
        r
    }

    pub fn set_entry(&mut self, f: FuncRef) {
        self.module.entry = Some(f);
    }

    pub fn finish(self) -> Module {
        self.module
    }
}

/// Builds a single [`Function`]. Instructions are appended to the "current"
/// block; switch blocks with [`FunctionBuilder::switch_to`].
pub struct FunctionBuilder {
    name: String,
    sig: Signature,
    entry: BlockId,
    blocks: Vec<Block>,
    value_types: Vec<Type>,
    value_security: Vec<Option<SecurityLevel>>,
    current: BlockId,
}

impl FunctionBuilder {
    fn new(name: String, params: &[Type], ret: Type, security: SecurityLevel) -> Self {
        let sig = Signature {
            ty: FuncType {
                params: params.to_vec(),
                ret,
            },
            security,
        };
        let mut fb = FunctionBuilder {
            name,
            sig,
            entry: BlockId(0),
            blocks: Vec::new(),
            value_types: Vec::new(),
            value_security: Vec::new(),
            current: BlockId(0),
        };
        // Entry block carries the function parameters as block params.
        let entry = fb.new_block();
        fb.entry = entry;
        fb.current = entry;
        let param_tys: Vec<Type> = params.to_vec();
        for ty in param_tys {
            let v = fb.fresh_value(ty);
            fb.blocks[entry.index()].params.push(v);
        }
        fb
    }

    fn fresh_value(&mut self, ty: Type) -> ValueId {
        let id = ValueId(self.value_types.len() as u32);
        self.value_types.push(ty);
        self.value_security.push(None);
        id
    }

    /// The function's parameter values (entry block params).
    pub fn params(&self) -> Vec<ValueId> {
        self.blocks[self.entry.index()].params.clone()
    }

    /// Create a new empty block and return its id (does not switch to it).
    pub fn new_block(&mut self) -> BlockId {
        let id = BlockId(self.blocks.len() as u32);
        self.blocks.push(Block {
            id,
            params: Vec::new(),
            instrs: Vec::new(),
            term: Terminator::Unreachable,
        });
        id
    }

    /// Add a typed parameter to a block, returning its value id.
    pub fn add_block_param(&mut self, block: BlockId, ty: Type) -> ValueId {
        let v = self.fresh_value(ty);
        self.blocks[block.index()].params.push(v);
        v
    }

    /// Make `block` the target of subsequent instruction/terminator calls.
    pub fn switch_to(&mut self, block: BlockId) {
        self.current = block;
    }

    /// Attach an explicit security refinement to a value.
    pub fn set_value_security(&mut self, v: ValueId, level: SecurityLevel) {
        self.value_security[v.index()] = Some(level);
    }

    fn push(&mut self, result_ty: Option<Type>, op: Op) -> Option<ValueId> {
        let result = result_ty.map(|t| self.fresh_value(t));
        self.blocks[self.current.index()]
            .instrs
            .push(Instr { result, op });
        result
    }

    fn require(&self, v: ValueId) -> &Type {
        &self.value_types[v.index()]
    }

    // ---- value-producing ops ------------------------------------------------

    pub fn konst(&mut self, c: Const) -> ValueId {
        let ty = c.ty();
        self.push(Some(ty), Op::Const(c)).unwrap()
    }

    /// Word `w` (0..4) of the per-run 256-bit root secret (`i64`), supplied by
    /// the runtime. See [`crate::Op::RootKey`]. The [`crate::secure`] cell
    /// emitters pull all four words themselves; callers rarely need this.
    pub fn root_key_word(&mut self, w: u8) -> ValueId {
        debug_assert!(w < 4, "root key has 4 words");
        self.push(Some(Type::Int(IntWidth::I64)), Op::RootKey(w)).unwrap()
    }

    /// Runtime self-check of function `target`'s generated code (see
    /// [`crate::Op::IntegrityDelta`]): `0` if intact, nonzero `i64` if patched.
    pub fn integrity_delta(&mut self, target: FuncRef) -> ValueId {
        self.push(Some(Type::Int(IntWidth::I64)), Op::IntegrityDelta(target)).unwrap()
    }

    pub fn iconst(&mut self, value: i64, width: IntWidth) -> ValueId {
        self.konst(Const::Int {
            value: (value as u64) & width.mask(),
            width,
        })
    }

    pub fn int_bin(&mut self, op: IntBinOp, a: ValueId, b: ValueId) -> ValueId {
        let ty = self.require(a).clone();
        self.push(Some(ty), Op::IntBin(op, a, b)).unwrap()
    }

    pub fn float_bin(&mut self, op: FloatBinOp, a: ValueId, b: ValueId) -> ValueId {
        let ty = self.require(a).clone();
        self.push(Some(ty), Op::FloatBin(op, a, b)).unwrap()
    }

    pub fn icmp(&mut self, op: CmpOp, a: ValueId, b: ValueId) -> ValueId {
        self.push(Some(Type::Bool), Op::ICmp(op, a, b)).unwrap()
    }

    pub fn fcmp(&mut self, op: CmpOp, a: ValueId, b: ValueId) -> ValueId {
        self.push(Some(Type::Bool), Op::FCmp(op, a, b)).unwrap()
    }

    pub fn unary(&mut self, op: UnaryOp, a: ValueId) -> ValueId {
        let ty = match op {
            UnaryOp::Trunc(w) | UnaryOp::ZExt(w) | UnaryOp::SExt(w) => Type::Int(w),
            UnaryOp::IntToFloat { to, .. } => Type::Float(to),
            UnaryOp::FloatToInt { to, .. } => Type::Int(to),
            UnaryOp::INeg | UnaryOp::FNeg | UnaryOp::Not => self.require(a).clone(),
        };
        self.push(Some(ty), Op::Unary(op, a)).unwrap()
    }

    pub fn select(&mut self, cond: ValueId, if_true: ValueId, if_false: ValueId) -> ValueId {
        let ty = self.require(if_true).clone();
        self.push(
            Some(ty),
            Op::Select {
                cond,
                if_true,
                if_false,
            },
        )
        .unwrap()
    }

    pub fn alloca(&mut self, ty: Type) -> ValueId {
        let ptr = Type::ptr(ty.clone());
        self.push(Some(ptr), Op::Alloca(ty)).unwrap()
    }

    pub fn load(&mut self, ptr: ValueId, ty: Type) -> ValueId {
        self.push(Some(ty.clone()), Op::Load { ptr, ty }).unwrap()
    }

    pub fn store(&mut self, ptr: ValueId, value: ValueId) {
        self.push(None, Op::Store { ptr, value });
    }

    pub fn ptr_offset(
        &mut self,
        base: ValueId,
        index: ValueId,
        stride_bytes: u64,
        elem_ty: Type,
    ) -> ValueId {
        let ptr = Type::ptr(elem_ty.clone());
        self.push(
            Some(ptr),
            Op::PtrOffset {
                base,
                index,
                stride_bytes,
                elem_ty,
            },
        )
        .unwrap()
    }

    /// Call a function. `ret` is the callee's return type (looked up by the
    /// caller, since the callee may be forward-declared).
    pub fn call(&mut self, func: FuncRef, ret: Type, args: Vec<ValueId>) -> Option<ValueId> {
        let result_ty = if ret == Type::Void { None } else { Some(ret) };
        self.push(result_ty, Op::Call { func, args })
    }

    /// A host call. `ret` is the host call's declared return type.
    pub fn host_call(
        &mut self,
        host: HostCallId,
        ret: Type,
        args: Vec<ValueId>,
    ) -> Option<ValueId> {
        let result_ty = if ret == Type::Void { None } else { Some(ret) };
        self.push(result_ty, Op::HostCall { host, args })
    }

    // ---- terminators --------------------------------------------------------

    pub fn br(&mut self, target: BlockId, args: Vec<ValueId>) {
        self.blocks[self.current.index()].term = Terminator::Br { target, args };
    }

    pub fn cond_br(
        &mut self,
        cond: ValueId,
        if_true: BlockId,
        true_args: Vec<ValueId>,
        if_false: BlockId,
        false_args: Vec<ValueId>,
    ) {
        self.blocks[self.current.index()].term = Terminator::CondBr {
            cond,
            if_true,
            true_args,
            if_false,
            false_args,
        };
    }

    pub fn ret(&mut self, v: Option<ValueId>) {
        self.blocks[self.current.index()].term = Terminator::Ret(v);
    }

    fn finish(self) -> Function {
        Function {
            name: self.name,
            sig: self.sig,
            entry: self.entry,
            blocks: self.blocks,
            value_types: self.value_types,
            value_security: self.value_security,
        }
    }
}

/// Convenience constants for the common widths.
pub mod shorthand {
    use super::*;
    pub const I8: Type = Type::Int(IntWidth::I8);
    pub const I32: Type = Type::Int(IntWidth::I32);
    pub const I64: Type = Type::Int(IntWidth::I64);
    pub const F64: Type = Type::Float(FloatWidth::F64);
    pub const BOOL: Type = Type::Bool;
    pub const VOID: Type = Type::Void;
}

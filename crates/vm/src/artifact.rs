//! The generated-artifact model: the "bunch of instructions" the compiler
//! emits and the fixed meta-interpreter consumes.
//!
//! The whole design goal is that a finished artifact has *no* recognizable
//! structure: a [`Program`] is a flat array of [`State`]s, each doing one
//! [`NanoOp`] and then transferring control to another state id by data. There
//! are no basic blocks and the order of states in the array carries no meaning
//! — a later obfuscation pass is free to permute them, split them, and inject
//! distractor states.
//!
//! What *is* fixed is the nano-op vocabulary that the meta-interpreter
//! understands. Per-artifact diversity comes from how IR is lowered into these
//! nano-ops (wiring, constants, extra states), not from changing the
//! interpreter. This keeps generation fast: it only ever builds and verifies
//! data, never compiles native code.

use unlang_ir::{CmpOp, FloatBinOp, FloatWidth, HostCallId, IntBinOp, IntWidth};
use unlang_rtcore::Scalar;

/// Index of a value cell in a program's flat state bank.
pub type SlotId = u32;
/// Index of a state within a program's `states` array.
pub type StateId = u32;

/// Index of a [`Program`] within an [`Artifact`].
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct ProgramId(pub u32);

/// An input to a nano-op: a slot, an inline immediate, or the runtime base
/// address of a global (resolved at VM init, since addresses are not known at
/// generation time).
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Operand {
    Slot(SlotId),
    Imm(u64),
    GlobalAddr(u32),
    /// Word `w` (0..4) of the per-run 256-bit root secret, read from a VM
    /// register (never from memory). Lowered from `unlang_ir::Op::RootKey`; it
    /// is the key material secure cells bind to.
    RootKey(u8),
}

/// A widened integer conversion / unary, carrying all widths explicitly so the
/// meta-interpreter needs no type context.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum UnaryKind {
    INeg(IntWidth),
    FNeg(FloatWidth),
    NotInt(IntWidth),
    NotBool,
    Trunc { to: IntWidth },
    ZExt { from: IntWidth },
    SExt { from: IntWidth, to: IntWidth },
    IntToFloat { from: IntWidth, to: FloatWidth, signed: bool },
    FloatToInt { from: FloatWidth, to: IntWidth, signed: bool },
}

/// The data-effect part of a state. Exactly one of these runs when a state is
/// visited; control transfer is described separately by [`Control`].
#[derive(Clone, PartialEq, Debug)]
pub enum NanoOp {
    /// Does nothing (pure control-flow state, or a distractor placeholder).
    Nop,
    Move {
        dst: SlotId,
        src: Operand,
    },
    IntBin {
        dst: SlotId,
        op: IntBinOp,
        width: IntWidth,
        a: Operand,
        b: Operand,
    },
    FloatBin {
        dst: SlotId,
        op: FloatBinOp,
        width: FloatWidth,
        a: Operand,
        b: Operand,
    },
    ICmp {
        dst: SlotId,
        op: CmpOp,
        width: IntWidth,
        a: Operand,
        b: Operand,
    },
    FCmp {
        dst: SlotId,
        op: CmpOp,
        width: FloatWidth,
        a: Operand,
        b: Operand,
    },
    Unary {
        dst: SlotId,
        kind: UnaryKind,
        a: Operand,
    },
    /// `dst = cond != 0 ? a : b` (branchless).
    Select {
        dst: SlotId,
        cond: Operand,
        a: Operand,
        b: Operand,
    },
    /// Bump-allocate `size` bytes, writing the base address to `dst`.
    Alloca {
        dst: SlotId,
        size: u64,
    },
    Load {
        dst: SlotId,
        addr: Operand,
        kind: Scalar,
    },
    Store {
        addr: Operand,
        value: Operand,
        kind: Scalar,
    },
    /// `dst = base + sext(index, index_width) * stride`.
    PtrOffset {
        dst: SlotId,
        base: Operand,
        index: Operand,
        stride: u64,
        index_width: IntWidth,
    },
    /// Call another program. Result (if any) is written to `dst`.
    Call {
        dst: Option<SlotId>,
        callee: ProgramId,
        args: Vec<Operand>,
    },
    /// Invoke a host call (the ordered external-effect boundary). Each argument
    /// carries its scalar kind so the runtime can present typed values.
    HostCall {
        dst: Option<SlotId>,
        host: HostCallId,
        args: Vec<(Operand, Scalar)>,
    },
}

/// How a state transfers control after its effect runs.
#[derive(Clone, PartialEq, Debug)]
pub enum Control {
    /// Unconditional transfer.
    Next(StateId),
    /// `cond != 0 ? nz : z`.
    Branch { cond: Operand, nz: StateId, z: StateId },
    /// Return from the current program with an optional value.
    Ret(Option<Operand>),
    /// Stop the program with no value.
    Halt,
}

/// One state of the flattened machine: a single effect plus a control transfer.
#[derive(Clone, PartialEq, Debug)]
pub struct State {
    pub effect: NanoOp,
    pub control: Control,
}

/// A flattened program (one per source function in v1; later passes may merge
/// several into one structureless blob).
#[derive(Clone, Debug)]
pub struct Program {
    /// Present only in debug artifacts; stripped from production artifacts.
    pub debug_name: Option<String>,
    pub n_slots: u32,
    /// Slots that incoming arguments are written into, in order.
    pub param_slots: Vec<SlotId>,
    /// Scalar kind of the return value, or `None` for a void program.
    pub ret: Option<Scalar>,
    pub entry: StateId,
    pub states: Vec<State>,
}

/// Initialisation record for a module global, laid out at VM start.
#[derive(Clone, Debug)]
pub struct GlobalInit {
    pub size: u64,
    pub init: Option<Vec<u8>>,
}

/// Generation metadata (seed, debug flag, basic structural stats).
#[derive(Clone, Debug, Default)]
pub struct GenMeta {
    pub seed: u64,
    pub debug: bool,
    pub program_count: u32,
    pub total_states: u64,
}

/// A complete generated artifact.
#[derive(Clone, Debug)]
pub struct Artifact {
    pub programs: Vec<Program>,
    pub entry: ProgramId,
    pub globals: Vec<GlobalInit>,
    /// Host-call registry: the legitimate OS/syscall boundary, referenced by
    /// name at runtime. (These are not secret; the protected material is the
    /// generated computation, not the syscall names.)
    pub host_calls: Vec<unlang_ir::HostCallDecl>,
    pub meta: GenMeta,
}

impl Artifact {
    pub fn program(&self, id: ProgramId) -> &Program {
        &self.programs[id.0 as usize]
    }
}

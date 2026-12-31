//! The host-call boundary: the only externally observable side-effect channel
//! in v1.
//!
//! The same [`Host`] implementation drives both the oracle interpreter and the
//! generated VM, so that differential testing compares like with like. v1 ships
//! a deterministic [`BuiltinHost`] with a few `print_*` calls; richer and
//! nondeterministic host calls (input, time, randomness) attach here later
//! without changing the interpreter.

use crate::memory::Memory;
use crate::value::Value;
use unlang_ir::{HostCallDecl, HostCallId, Type};

/// One recorded external effect: which host call, with which argument values.
#[derive(Clone, Debug, PartialEq)]
pub struct HostEvent {
    pub host: HostCallId,
    pub name: String,
    pub args: Vec<Value>,
}

/// The effect boundary. Implementations must be deterministic for v1 so that
/// the oracle and the VM agree; nondeterministic calls will be modelled with
/// an explicit replayable entropy source later.
pub trait Host {
    /// Invoke host call `id` (declared by `decl`) with `args`. May read/write
    /// VM `mem` (e.g. to dereference string pointers). Returns the call's
    /// result, or `None` for a `Void` call.
    fn call(
        &mut self,
        id: HostCallId,
        decl: &HostCallDecl,
        args: &[Value],
        mem: &mut Memory,
    ) -> Option<Value>;

    /// The ordered trace of effects so far.
    fn trace(&self) -> &[HostEvent];

    /// Bytes written to the output channel so far.
    fn output(&self) -> &[u8];
}

/// Deterministic built-in host used as the correctness baseline.
#[derive(Default)]
pub struct BuiltinHost {
    trace: Vec<HostEvent>,
    output: Vec<u8>,
}

impl BuiltinHost {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn output_string(&self) -> String {
        String::from_utf8_lossy(&self.output).into_owned()
    }
}

fn zero_for(ty: &Type) -> Option<Value> {
    match ty {
        Type::Void => None,
        Type::Bool => Some(Value::Bool(false)),
        Type::Int(w) => Some(Value::Int(0, *w)),
        Type::Float(w) => Some(Value::Float(0, *w)),
        Type::Ptr(_) | Type::Func(_) => Some(Value::Ptr(0)),
        Type::Array(..) | Type::Struct(..) => None,
    }
}

impl Host for BuiltinHost {
    fn call(
        &mut self,
        id: HostCallId,
        decl: &HostCallDecl,
        args: &[Value],
        mem: &mut Memory,
    ) -> Option<Value> {
        self.trace.push(HostEvent {
            host: id,
            name: decl.name.clone(),
            args: args.to_vec(),
        });

        match decl.name.as_str() {
            "print_i64" => {
                if let Some(v) = args.first() {
                    self.output
                        .extend_from_slice(format!("{}\n", crate::value::sext(v.bits(), unlang_ir::IntWidth::I64)).as_bytes());
                }
                None
            }
            "print_char" => {
                if let Some(v) = args.first() {
                    self.output.push(v.bits() as u8);
                }
                None
            }
            "print_str" => {
                if let (Some(ptr), Some(len)) = (args.first(), args.get(1)) {
                    if let Ok(bytes) = mem.read_bytes(ptr.as_ptr(), len.bits()) {
                        self.output.extend_from_slice(&bytes);
                    }
                }
                None
            }
            // Unknown host calls are recorded; a declared return yields zero.
            _ => zero_for(&decl.ty.ret),
        }
    }

    fn trace(&self) -> &[HostEvent] {
        &self.trace
    }

    fn output(&self) -> &[u8] {
        &self.output
    }
}

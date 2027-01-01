//! `unlang-vm`: the generated-artifact model and the fixed meta-interpreter
//! that runs it.
//!
//! See [`artifact`] for the data model (the "structureless bag of
//! instructions") and [`exec`] for the single interpreter loop that executes
//! any artifact. [`fault`] implements the shipped-program fault policy.

pub mod artifact;
pub mod exec;
pub mod fault;
pub mod seal;
pub mod serialize;

pub use artifact::{
    digest_program, Artifact, Control, GenMeta, GlobalInit, NanoOp, Operand, Program, ProgramId,
    State, StateId, SlotId, UnaryKind,
};
pub use exec::{Fault, Vm};
pub use fault::FaultReporter;
pub use seal::{seal, unseal, DevKey, KeyProvider, SealError};
pub use serialize::{decode, encode, DecodeError};

use unlang_rtcore::{BuiltinHost, Host, HostEvent, Value};

/// The observable result of running an artifact, in the same shape as the
/// reference crate's `Observation`, for differential comparison.
#[derive(Clone, Debug, PartialEq)]
pub struct VmObservation {
    pub ret: Option<Value>,
    pub trace: Vec<HostEvent>,
    pub output: Vec<u8>,
    pub fault: Option<Fault>,
}

/// Run an artifact's entry program under a fresh [`BuiltinHost`], capturing a
/// full observation (never terminates the process — for testing/verification).
pub fn observe_entry(artifact: &Artifact, args: &[Value]) -> VmObservation {
    observe(artifact, artifact.entry, args)
}

/// Run a specific program and capture its observation.
pub fn observe(artifact: &Artifact, pid: ProgramId, args: &[Value]) -> VmObservation {
    let mut host = BuiltinHost::new();
    let result = {
        let mut vm = Vm::new(artifact, &mut host);
        vm.run_typed(pid, args)
    };
    match result {
        Ok(ret) => VmObservation {
            ret,
            trace: host.trace().to_vec(),
            output: host.output().to_vec(),
            fault: None,
        },
        Err(fault) => VmObservation {
            ret: None,
            trace: host.trace().to_vec(),
            output: host.output().to_vec(),
            fault: Some(fault),
        },
    }
}

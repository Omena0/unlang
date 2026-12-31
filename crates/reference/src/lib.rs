//! `unlang-reference`: the reference interpreter over [`unlang_ir`].
//!
//! It defines correct observable behaviour for an IR module: the pair of
//! (return value, ordered host-effect trace + output). The VM generator proves
//! its generated programs correct by matching an [`Observation`] produced here.

mod host;
mod interp;
mod memory;
mod value;

pub use host::{BuiltinHost, Host, HostEvent};
pub use interp::{Interpreter, Trap};
pub use memory::{MemError, Memory};
pub use value::Value;

use unlang_ir::{FuncRef, Module};

/// The externally observable result of running a program: everything the
/// generated VM is required to reproduce, and nothing it is free to vary.
#[derive(Clone, Debug, PartialEq)]
pub struct Observation {
    pub ret: Option<Value>,
    pub trace: Vec<HostEvent>,
    pub output: Vec<u8>,
    /// `Some` if the run faulted; a faulting run must fault identically.
    pub trap: Option<Trap>,
}

impl Observation {
    pub fn output_string(&self) -> String {
        String::from_utf8_lossy(&self.output).into_owned()
    }
}

/// Run a module's entry function with `args` under the deterministic
/// [`BuiltinHost`], capturing a full [`Observation`].
pub fn run_entry(module: &Module, args: &[Value]) -> Observation {
    let entry = module.entry.expect("module has no entry function");
    run_func(module, entry, args)
}

/// Run a specific function and capture its [`Observation`].
pub fn run_func(module: &Module, func: FuncRef, args: &[Value]) -> Observation {
    let mut host = BuiltinHost::new();
    let result = {
        let mut interp = Interpreter::new(module, &mut host);
        interp.run(func, args)
    };
    match result {
        Ok(ret) => Observation {
            ret,
            trace: host.trace().to_vec(),
            output: host.output().to_vec(),
            trap: None,
        },
        Err(trap) => Observation {
            ret: None,
            trace: host.trace().to_vec(),
            output: host.output().to_vec(),
            trap: Some(trap),
        },
    }
}

#[cfg(test)]
mod tests;

//! Differential verification: prove a generated artifact matches the oracle.
//!
//! Correctness of a generated program is defined as producing the same
//! [`Observation`](unlang_reference::Observation) as the reference interpreter
//! — same return value, same ordered host-effect trace, same output, and the
//! same fault behaviour — across many sampled inputs. This is the gate every
//! generated artifact (and later, every obfuscation pass) must pass.

use unlang_ir::{FuncRef, Module, Type};
use unlang_reference::{self as reference, Trap, Value};
use unlang_rtcore::rng::SplitMix64;
use unlang_vm::{self as vm, Artifact, Fault, ProgramId};

/// What diverged between oracle and VM for a particular input.
#[derive(Clone, Debug, PartialEq)]
pub enum Divergence {
    Return { reference: String, vm: String },
    Trace { reference: String, vm: String },
    Output { reference: String, vm: String },
    Fault { reference: String, vm: String },
}

#[derive(Clone, Debug)]
pub struct Mismatch {
    pub args: Vec<Value>,
    pub divergence: Divergence,
}

#[derive(Clone, Debug, Default)]
pub struct VerifyReport {
    pub cases_run: usize,
    pub mismatches: Vec<Mismatch>,
}

impl VerifyReport {
    pub fn ok(&self) -> bool {
        self.mismatches.is_empty()
    }
}

/// Verify a function's generated program against the oracle on explicit cases.
pub fn verify_cases(
    module: &Module,
    artifact: &Artifact,
    func: FuncRef,
    cases: &[Vec<Value>],
) -> VerifyReport {
    let mut report = VerifyReport::default();
    let pid = ProgramId(func.0);
    for args in cases {
        report.cases_run += 1;
        let r = reference::run_func(module, func, args);
        let v = vm::observe(artifact, pid, args);

        if let Some(d) = compare(&r, &v) {
            report.mismatches.push(Mismatch {
                args: args.clone(),
                divergence: d,
            });
        }
    }
    report
}

/// Verify against `n` pseudo-random cases generated from the function's scalar
/// parameter types, plus a handful of edge values. Non-scalar parameter types
/// are filled with zero/null.
pub fn verify_random(
    module: &Module,
    artifact: &Artifact,
    func: FuncRef,
    n: usize,
    seed: u64,
) -> VerifyReport {
    let f = &module.funcs[func.0 as usize];
    let param_tys: Vec<Type> = f.sig.ty.params.clone();
    let mut rng = SplitMix64::new(seed);

    let mut cases: Vec<Vec<Value>> = Vec::with_capacity(n);
    for _ in 0..n {
        cases.push(param_tys.iter().map(|t| sample_value(t, &mut rng)).collect());
    }
    verify_cases(module, artifact, func, &cases)
}

fn sample_value(ty: &Type, rng: &mut SplitMix64) -> Value {
    use unlang_ir::{FloatWidth, IntWidth};
    match ty {
        Type::Bool => Value::Bool(rng.bool()),
        Type::Int(w) => {
            // Bias toward small magnitudes and edges, which exercise more paths.
            let raw = match rng.below(4) {
                0 => rng.below(8),
                1 => rng.next_u64(),
                2 => (rng.below(32) as i64 - 16) as u64,
                _ => w.mask(), // all-ones / -1
            };
            Value::Int(raw & w.mask(), *w)
        }
        Type::Float(w) => {
            let f = (rng.next_u64() as i64 as f64) / 1024.0;
            match w {
                FloatWidth::F64 => Value::Float(f.to_bits(), *w),
                FloatWidth::F32 => Value::Float((f as f32).to_bits() as u64, *w),
            }
        }
        // Pointers/aggregates as parameters are not sampled in v1.
        Type::Ptr(_) | Type::Func(_) => Value::Ptr(0),
        Type::Void => Value::Int(0, IntWidth::I64),
        Type::Array(..) | Type::Struct(..) => Value::Int(0, IntWidth::I64),
    }
}

fn compare(r: &reference::Observation, v: &vm::VmObservation) -> Option<Divergence> {
    if !same_fault(&r.trap, &v.fault) {
        return Some(Divergence::Fault {
            reference: format!("{:?}", r.trap),
            vm: format!("{:?}", v.fault),
        });
    }
    // On a matching fault, the partial outputs before the fault must still
    // agree; on no fault, everything must agree.
    if r.ret != v.ret {
        return Some(Divergence::Return {
            reference: format!("{:?}", r.ret),
            vm: format!("{:?}", v.ret),
        });
    }
    if r.trace != v.trace {
        return Some(Divergence::Trace {
            reference: format!("{:?}", r.trace),
            vm: format!("{:?}", v.trace),
        });
    }
    if r.output != v.output {
        return Some(Divergence::Output {
            reference: format!("{:?}", r.output_string()),
            vm: format!("{:?}", String::from_utf8_lossy(&v.output)),
        });
    }
    None
}

/// Whether an oracle trap and a VM fault denote the same faulting class.
fn same_fault(trap: &Option<Trap>, fault: &Option<Fault>) -> bool {
    match (trap, fault) {
        (None, None) => true,
        (Some(Trap::StepLimit), Some(Fault::StepLimit)) => true,
        (Some(Trap::Unreachable), Some(Fault::Unreachable)) => true,
        (Some(Trap::Memory(a)), Some(Fault::Memory(b))) => a == b,
        _ => false,
    }
}

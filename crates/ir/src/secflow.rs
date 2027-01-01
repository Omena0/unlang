//! Security-flow checker.
//!
//! The IR carries a resolved [`SecurityLevel`] on every function and an optional
//! per-value refinement, but nothing acted on them until this pass. `check_module`
//! walks every data-flow edge in a module and reports the two kinds of boundary
//! violation:
//!
//! - **Leak** (confidentiality): a value produced at a *higher* protection level
//!   flows into a *lower* context — e.g. a `secure` secret used in `unsafe` code.
//!   Classified by the §4.4 downgrade rules ([`SecurityLevel::transition_to`]).
//! - **Taint** (integrity): attacker-controlled `unsafe` data flows *into* a
//!   protected decision — the cheat vector (edit a coin value, flip a premium
//!   flag, forge an auth result). Classified by [`SecurityLevel::trust_into`].
//!
//! This is the compiler half of the `unsafe` escape hatch: `unsafe` is allowed to
//! be fast and unprotected precisely because the checker forces every value that
//! leaves it to be re-validated before it can drive anything that matters. The
//! pass is pure analysis — it returns diagnostics and never mutates the IR; the
//! compile driver decides whether an [`Severity::Error`] aborts the build. The
//! default policy it reports is deliberately conservative and is the single place
//! to retune once the frontend's `unsafe { }` lowering lands.

use crate::security::{DowngradeVerdict, TaintVerdict};
use crate::{Function, Module, Op, SecurityLevel, Terminator, ValueId};

/// Which boundary a diagnostic is about.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FlowKind {
    /// Protected data escaping to a less-protected context.
    Leak,
    /// Untrusted (`unsafe`) data driving a protected decision.
    Taint,
}

/// Severity of a reported edge. `Allowed`/`Ok` transitions are not reported.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Severity {
    Warn,
    Error,
}

/// A single reported security-flow violation.
#[derive(Clone, Debug)]
pub struct SecurityDiagnostic {
    pub func: String,
    pub kind: FlowKind,
    pub severity: Severity,
    /// Producer level (the `from` end of the edge).
    pub from: SecurityLevel,
    /// Consumer level (the `to` end of the edge).
    pub to: SecurityLevel,
    /// Human-readable location/description of the edge.
    pub detail: String,
}

impl SecurityDiagnostic {
    pub fn is_error(&self) -> bool {
        self.severity == Severity::Error
    }
}

/// Check a whole module. Returns every leak/taint diagnostic, most severe first.
pub fn check_module(m: &Module) -> Vec<SecurityDiagnostic> {
    let mut out = Vec::new();
    for f in &m.funcs {
        check_function(m, f, &mut out);
    }
    // Errors before warnings, otherwise stable in discovery order.
    out.sort_by_key(|d| match d.severity {
        Severity::Error => 0,
        Severity::Warn => 1,
    });
    out
}

/// Whether any diagnostic in the list is an error.
pub fn has_errors(diags: &[SecurityDiagnostic]) -> bool {
    diags.iter().any(SecurityDiagnostic::is_error)
}

/// Classify one directed edge producer(`from`) -> consumer(`to`). Leak and taint
/// are mutually exclusive (one needs `from > to`, the other `from < to`), so at
/// most one diagnostic kind applies.
fn classify(from: SecurityLevel, to: SecurityLevel) -> Option<(FlowKind, Severity)> {
    match from.transition_to(to) {
        DowngradeVerdict::Warn => return Some((FlowKind::Leak, Severity::Warn)),
        DowngradeVerdict::Error => return Some((FlowKind::Leak, Severity::Error)),
        DowngradeVerdict::Allowed | DowngradeVerdict::Ok => {}
    }
    match from.trust_into(to) {
        TaintVerdict::Warn => Some((FlowKind::Taint, Severity::Warn)),
        TaintVerdict::Error => Some((FlowKind::Taint, Severity::Error)),
        TaintVerdict::Ok => None,
    }
}

fn check_function(m: &Module, f: &Function, out: &mut Vec<SecurityDiagnostic>) {
    let mut edge = |from: SecurityLevel, to: SecurityLevel, detail: String| {
        if let Some((kind, severity)) = classify(from, to) {
            out.push(SecurityDiagnostic {
                func: f.name.clone(),
                kind,
                severity,
                from,
                to,
                detail,
            });
        }
    };
    let fn_level = f.sig.security;

    for block in &f.blocks {
        for instr in &block.instrs {
            match &instr.op {
                // Cross-function: caller args -> callee params, callee return ->
                // call result. Uses the callee's own level tables.
                Op::Call { func, args } => {
                    let callee = m.func(*func);
                    let params = entry_params(callee);
                    for (i, a) in args.iter().enumerate() {
                        if let Some(p) = params.get(i) {
                            edge(
                                f.value_security(*a),
                                callee.value_security(*p),
                                format!(
                                    "argument {i} ({a:?}) to call of {:?}",
                                    callee.name
                                ),
                            );
                        }
                    }
                    if let Some(r) = instr.result {
                        edge(
                            callee.sig.security,
                            f.value_security(r),
                            format!("result {r:?} of call to {:?}", callee.name),
                        );
                    }
                }
                // A store writes `value` into memory addressed by `ptr`; model the
                // memory as carrying the pointer's level.
                Op::Store { ptr, value } => {
                    edge(
                        f.value_security(*value),
                        f.value_security(*ptr),
                        format!("store of {value:?} through {ptr:?}"),
                    );
                }
                // Every other value-producing op: each operand -> its result.
                other => {
                    if let Some(r) = instr.result {
                        let rlevel = f.value_security(r);
                        for u in op_reads(other) {
                            edge(
                                f.value_security(u),
                                rlevel,
                                format!("{u:?} used to compute {r:?}"),
                            );
                        }
                    }
                }
            }
        }

        // Terminator edges: branch conditions gate control flow (consumer is the
        // function level); returns flow to the function's return level; block
        // arguments flow into the destination block's parameters.
        match &block.term {
            Terminator::Br { target, args } => {
                block_arg_edges(f, *target, args, &mut edge);
            }
            Terminator::CondBr {
                cond,
                if_true,
                true_args,
                if_false,
                false_args,
            } => {
                edge(
                    f.value_security(*cond),
                    fn_level,
                    format!("branch condition {cond:?}"),
                );
                block_arg_edges(f, *if_true, true_args, &mut edge);
                block_arg_edges(f, *if_false, false_args, &mut edge);
            }
            Terminator::Ret(Some(v)) => {
                edge(
                    f.value_security(*v),
                    fn_level,
                    format!("return value {v:?}"),
                );
            }
            Terminator::Ret(None) | Terminator::Unreachable => {}
        }
    }
}

/// Block arguments passed on an edge flow into the destination block's params.
fn block_arg_edges(
    f: &Function,
    target: crate::BlockId,
    args: &[ValueId],
    edge: &mut impl FnMut(SecurityLevel, SecurityLevel, String),
) {
    let params = &f.block(target).params;
    for (i, a) in args.iter().enumerate() {
        if let Some(p) = params.get(i) {
            edge(
                f.value_security(*a),
                f.value_security(*p),
                format!("block arg {i} ({a:?}) into {target:?} param {p:?}"),
            );
        }
    }
}

/// Entry-block parameters of a (possibly declared-but-undefined) function. An
/// undefined function has no entry block; return an empty slice rather than
/// panicking, so checking an incomplete module is safe.
fn entry_params(f: &Function) -> &[ValueId] {
    match f.blocks.get(f.entry.index()) {
        Some(b) => &b.params,
        None => &[],
    }
}

/// The value operands an op *reads* (not its result). Store/Call/HostCall are
/// handled by the caller; this covers the pure/memory ops.
fn op_reads(op: &Op) -> Vec<ValueId> {
    match op {
        Op::Const(_) | Op::Alloca(_) | Op::RootKey(_) | Op::IntegrityDelta(_) => vec![],
        Op::Unary(_, a) => vec![*a],
        Op::IntBin(_, a, b) | Op::FloatBin(_, a, b) | Op::ICmp(_, a, b) | Op::FCmp(_, a, b) => {
            vec![*a, *b]
        }
        Op::Select {
            cond,
            if_true,
            if_false,
        } => vec![*cond, *if_true, *if_false],
        Op::Load { ptr, .. } => vec![*ptr],
        Op::PtrOffset { base, index, .. } => vec![*base, *index],
        // Handled specially in check_function.
        Op::Store { .. } | Op::Call { .. } | Op::HostCall { .. } => vec![],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::builder::shorthand::I64;
    use crate::builder::ModuleBuilder;
    use crate::{CmpOp, IntBinOp, SecurityLevel};

    #[test]
    fn clean_module_has_no_diagnostics() {
        let mut m = ModuleBuilder::new("clean");
        let mut f = m.begin_func("add", &[I64, I64], I64, SecurityLevel::Normal);
        let p = f.params();
        let s = f.int_bin(IntBinOp::Add, p[0], p[1]);
        f.ret(Some(s));
        let r = m.finish_func(f);
        m.set_entry(r);
        let diags = check_module(&m.finish());
        assert!(diags.is_empty(), "unexpected diagnostics: {diags:#?}");
    }

    #[test]
    fn unsafe_result_into_secure_is_a_taint_error() {
        let mut m = ModuleBuilder::new("taint");
        // An `unsafe` helper with no arguments (so no leak on the call-in edge).
        let mut u = m.begin_func("prefs", &[], I64, SecurityLevel::Unsafe);
        let k = u.iconst(7, crate::IntWidth::I64);
        u.ret(Some(k));
        let prefs = m.finish_func(u);

        // A `secure` function that binds the unsafe result and returns it.
        let mut g = m.begin_func("gate", &[], I64, SecurityLevel::Secure);
        let x = g.call(prefs, I64, vec![]).unwrap();
        g.ret(Some(x));
        let gate = m.finish_func(g);
        m.set_entry(gate);

        let diags = check_module(&m.finish());
        assert!(has_errors(&diags), "expected an error: {diags:#?}");
        let taint = diags
            .iter()
            .find(|d| d.kind == FlowKind::Taint)
            .expect("expected a taint diagnostic");
        assert_eq!(taint.severity, Severity::Error);
        assert_eq!(taint.from, SecurityLevel::Unsafe);
        assert_eq!(taint.to, SecurityLevel::Secure);
        // No-arg call => no secure value leaked into the unsafe helper.
        assert!(
            diags.iter().all(|d| d.kind == FlowKind::Taint),
            "unexpected leak: {diags:#?}"
        );
    }

    #[test]
    fn secure_value_into_unsafe_param_is_a_leak() {
        let mut m = ModuleBuilder::new("leak");
        let mut u = m.begin_func("prefs", &[I64], I64, SecurityLevel::Unsafe);
        let up = u.params()[0];
        u.ret(Some(up));
        let prefs = m.finish_func(u);

        // `secure` caller hands its (secure) parameter to the unsafe helper.
        let mut g = m.begin_func("gate", &[I64], I64, SecurityLevel::Secure);
        let gp = g.params()[0];
        let x = g.call(prefs, I64, vec![gp]).unwrap();
        g.ret(Some(x));
        let gate = m.finish_func(g);
        m.set_entry(gate);

        let diags = check_module(&m.finish());
        let leak = diags
            .iter()
            .find(|d| d.kind == FlowKind::Leak)
            .expect("expected a leak diagnostic");
        assert_eq!(leak.severity, Severity::Error);
        assert_eq!(leak.from, SecurityLevel::Secure);
        assert_eq!(leak.to, SecurityLevel::Unsafe);
    }

    #[test]
    fn refined_unsafe_branch_condition_taints() {
        let mut m = ModuleBuilder::new("branch");
        let mut f = m.begin_func("check", &[I64], I64, SecurityLevel::Secure);
        let p = f.params()[0];
        let zero = f.iconst(0, crate::IntWidth::I64);
        let cond = f.icmp(CmpOp::Eq, p, zero);
        // The developer marked this predicate as coming from `unsafe` input.
        f.set_value_security(cond, SecurityLevel::Unsafe);
        let then_b = f.new_block();
        let else_b = f.new_block();
        f.cond_br(cond, then_b, vec![], else_b, vec![]);
        f.switch_to(then_b);
        let a = f.iconst(1, crate::IntWidth::I64);
        f.ret(Some(a));
        f.switch_to(else_b);
        let b = f.iconst(2, crate::IntWidth::I64);
        f.ret(Some(b));
        let r = m.finish_func(f);
        m.set_entry(r);

        let diags = check_module(&m.finish());
        let cond_taint = diags
            .iter()
            .find(|d| d.kind == FlowKind::Taint && d.detail.contains("branch condition"))
            .expect("expected a taint on the branch condition");
        assert_eq!(cond_taint.severity, Severity::Error);
    }
}

//! Compilation seam: turn a request into a freshly diversified artifact.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use unlang_ir::secflow::{self, SecurityDiagnostic};
use unlang_ir::Module;
use unlang_vm::Artifact;
use unlang_vmgen::{lower_module, GenOptions};

/// What a client is asking the server to compile.
#[derive(Clone, Debug)]
pub struct CompileTarget {
    /// Name of the program to build. Later this can carry submitted source /
    /// IR, feature flags, a security level, etc.
    pub program: String,
}

impl CompileTarget {
    pub fn named(program: impl Into<String>) -> Self {
        CompileTarget {
            program: program.into(),
        }
    }
}

#[derive(Debug)]
pub enum CompileError {
    UnknownProgram(String),
    /// The module's security-flow check found error-level violations (a leak of
    /// protected data, or `unsafe`/attacker-controlled data driving a protected
    /// decision). The build is refused; the diagnostics say where.
    SecurityViolations(Vec<SecurityDiagnostic>),
}

/// How hard to obfuscate a build. Chosen by the server from attestation
/// strength, never by the client.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompileProfile {
    /// Full obfuscation stack — for clients with no hardware trust (the
    /// fallback). Slower to start, maximally resistant to static/dynamic RE.
    Hardened,
    /// Stripped but un-obfuscated (near-native) — earned by a genuine TEE
    /// attestation, where the enclave provides the isolation instead.
    Attested,
}

impl CompileProfile {
    fn gen_options(self, seed: u64) -> GenOptions {
        match self {
            CompileProfile::Hardened => GenOptions::production(seed),
            CompileProfile::Attested => GenOptions::attested(seed),
        }
    }
}

/// Produces an [`Artifact`] for a request. The whole anti-RE value depends on
/// this returning a *different* build each time (seed-driven diversity).
pub trait Compiler: Send + Sync {
    fn compile(&self, target: &CompileTarget, profile: CompileProfile)
        -> Result<Artifact, CompileError>;
}

/// Compiles from a fixed registry of named IR modules, lowering each request
/// with a fresh production seed so every client gets a structurally distinct,
/// obfuscated artifact. Later this grows into compiling submitted source.
pub struct ModuleCompiler {
    modules: HashMap<String, Module>,
    seed: AtomicU64,
}

impl ModuleCompiler {
    pub fn new() -> Self {
        ModuleCompiler {
            modules: HashMap::new(),
            // A real server seeds from a CSPRNG per request; this counter is a
            // deterministic dev stand-in that still yields a distinct build each
            // call.
            seed: AtomicU64::new(0x1234_5678_9ABC_DEF0),
        }
    }

    /// Register a named module. Chainable.
    pub fn with(mut self, name: impl Into<String>, module: Module) -> Self {
        self.modules.insert(name.into(), module);
        self
    }
}

impl Default for ModuleCompiler {
    fn default() -> Self {
        Self::new()
    }
}

impl Compiler for ModuleCompiler {
    fn compile(
        &self,
        target: &CompileTarget,
        profile: CompileProfile,
    ) -> Result<Artifact, CompileError> {
        let module = self
            .modules
            .get(&target.program)
            .ok_or_else(|| CompileError::UnknownProgram(target.program.clone()))?;
        // Enforce the security boundary before emitting anything: a module that
        // lets protected data leak, or lets `unsafe` data drive a protected
        // decision, never becomes a client build. Warnings are kept but do not
        // block. This is the gate that makes the `unsafe` escape hatch safe.
        let diags = secflow::check_module(module);
        if secflow::has_errors(&diags) {
            return Err(CompileError::SecurityViolations(
                diags.into_iter().filter(|d| d.is_error()).collect(),
            ));
        }
        let seed = self
            .seed
            .fetch_add(0x9E37_79B9_7F4A_7C15, Ordering::Relaxed);
        Ok(lower_module(module, profile.gen_options(seed)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use unlang_ir::builder::shorthand::I64;
    use unlang_ir::builder::ModuleBuilder;
    use unlang_ir::SecurityLevel;

    /// A module where a `secure` function returns a value it bound from an
    /// `unsafe` helper — attacker-controlled data driving a protected result.
    /// The compiler must refuse it rather than ship a forgeable build.
    #[test]
    fn compile_refuses_a_tainting_module() {
        let mut m = ModuleBuilder::new("bad");
        let mut u = m.begin_func("prefs", &[], I64, SecurityLevel::Unsafe);
        let k = u.iconst(7, unlang_ir::IntWidth::I64);
        u.ret(Some(k));
        let prefs = m.finish_func(u);
        let mut g = m.begin_func("gate", &[], I64, SecurityLevel::Secure);
        let x = g.call(prefs, I64, vec![]).unwrap();
        g.ret(Some(x));
        let gate = m.finish_func(g);
        m.set_entry(gate);

        let compiler = ModuleCompiler::new().with("bad", m.finish());
        let err = compiler
            .compile(&CompileTarget::named("bad"), CompileProfile::Hardened)
            .expect_err("tainting module must be refused");
        match err {
            CompileError::SecurityViolations(ds) => {
                assert!(!ds.is_empty() && ds.iter().all(|d| d.is_error()));
            }
            other => panic!("expected SecurityViolations, got {other:?}"),
        }
    }

    /// A clean, single-level module compiles.
    #[test]
    fn compile_accepts_a_clean_module() {
        let mut m = ModuleBuilder::new("ok");
        let mut f = m.begin_func("add", &[I64, I64], I64, SecurityLevel::Secure);
        let p = f.params();
        let s = f.int_bin(unlang_ir::IntBinOp::Add, p[0], p[1]);
        f.ret(Some(s));
        let r = m.finish_func(f);
        m.set_entry(r);

        let compiler = ModuleCompiler::new().with("ok", m.finish());
        assert!(compiler
            .compile(&CompileTarget::named("ok"), CompileProfile::Hardened)
            .is_ok());
    }
}

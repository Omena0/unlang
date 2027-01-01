//! Compilation seam: turn a request into a freshly diversified artifact.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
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
        let seed = self
            .seed
            .fetch_add(0x9E37_79B9_7F4A_7C15, Ordering::Relaxed);
        Ok(lower_module(module, profile.gen_options(seed)))
    }
}

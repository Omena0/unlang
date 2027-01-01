//! Structural metrics and fingerprints for generated artifacts.
//!
//! These quantify *diversity*: two artifacts built from the same source with
//! different seeds should have different fingerprints and differing structure,
//! which is the measurable form of the anti-reverse-engineering goal. The
//! verifier separately guarantees they remain behaviour-identical.

use std::collections::hash_map::DefaultHasher;
use std::collections::BTreeMap;
use std::hash::{Hash, Hasher};

use unlang_vm::artifact::{Artifact, NanoOp};

/// Coarse structural measurements of one artifact.
#[derive(Clone, Debug, PartialEq)]
pub struct ArtifactMetrics {
    pub programs: u32,
    pub total_states: u64,
    pub total_slots: u64,
    /// Count of each nano-op kind across all programs.
    pub opcode_histogram: BTreeMap<&'static str, u64>,
}

/// The stable name of a nano-op kind, for histograms.
pub fn nanoop_name(op: &NanoOp) -> &'static str {
    match op {
        NanoOp::Nop => "nop",
        NanoOp::Move { .. } => "move",
        NanoOp::IntBin { .. } => "int_bin",
        NanoOp::FloatBin { .. } => "float_bin",
        NanoOp::ICmp { .. } => "icmp",
        NanoOp::FCmp { .. } => "fcmp",
        NanoOp::Unary { .. } => "unary",
        NanoOp::Select { .. } => "select",
        NanoOp::Alloca { .. } => "alloca",
        NanoOp::Load { .. } => "load",
        NanoOp::Store { .. } => "store",
        NanoOp::PtrOffset { .. } => "ptr_offset",
        NanoOp::Call { .. } => "call",
        NanoOp::HostCall { .. } => "host_call",
        NanoOp::IntegrityDelta { .. } => "integrity_delta",
    }
}

pub fn measure(artifact: &Artifact) -> ArtifactMetrics {
    let mut hist: BTreeMap<&'static str, u64> = BTreeMap::new();
    let mut total_states = 0u64;
    let mut total_slots = 0u64;
    for p in &artifact.programs {
        total_states += p.states.len() as u64;
        total_slots += p.n_slots as u64;
        for s in &p.states {
            *hist.entry(nanoop_name(&s.effect)).or_insert(0) += 1;
        }
    }
    ArtifactMetrics {
        programs: artifact.programs.len() as u32,
        total_states,
        total_slots,
        opcode_histogram: hist,
    }
}

/// An order-sensitive structural fingerprint of the artifact. Two artifacts
/// that are byte-for-byte identical in structure hash equal; any difference in
/// state wiring, ordering, slot numbering or constants changes the value.
///
/// Uses the `Debug` form of each state, which fully distinguishes the model's
/// variants and fields — sufficient for a diversity signal (it is not a
/// cryptographic hash).
pub fn fingerprint(artifact: &Artifact) -> u64 {
    let mut h = DefaultHasher::new();
    for (pi, p) in artifact.programs.iter().enumerate() {
        pi.hash(&mut h);
        p.entry.hash(&mut h);
        p.n_slots.hash(&mut h);
        p.param_slots.hash(&mut h);
        for s in &p.states {
            // Debug strings capture every field of the effect and control.
            format!("{:?}|{:?}", s.effect, s.control).hash(&mut h);
        }
    }
    h.finish()
}

/// A side-by-side diversity comparison of two artifacts built from the same
/// source.
#[derive(Clone, Debug)]
pub struct DiversityReport {
    pub fingerprint_a: u64,
    pub fingerprint_b: u64,
    pub metrics_a: ArtifactMetrics,
    pub metrics_b: ArtifactMetrics,
}

impl DiversityReport {
    /// Whether the two artifacts are structurally distinct (the desired
    /// outcome for two production builds).
    pub fn distinct(&self) -> bool {
        self.fingerprint_a != self.fingerprint_b
    }
}

pub fn compare(a: &Artifact, b: &Artifact) -> DiversityReport {
    DiversityReport {
        fingerprint_a: fingerprint(a),
        fingerprint_b: fingerprint(b),
        metrics_a: measure(a),
        metrics_b: measure(b),
    }
}

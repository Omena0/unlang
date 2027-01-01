//! `unlang-guard`: anti-analysis environment detection for the client runtime.
//!
//! The only remaining way into a [secure cell](unlang_ir::secure) after the
//! one-way/256-bit fix is *dynamic* reverse engineering: attach a debugger to
//! the running VM process and lift the root key out of its registers, or run the
//! client inside an instrumented VM/emulator to trace it. This crate raises the
//! cost of that path by detecting the analysis environment.
//!
//! # Design: signal, not a branch
//!
//! The naive anti-debug check — `if debugger_present() { exit() }` — is a single
//! comparison an attacker finds and NOPs in minutes (the same lesson as the
//! secure-cell tamper response). So this crate deliberately produces a
//! *structured report* and a *policy-derived health word*, meant to be **folded
//! into** the key/poison machinery (so detection silently corrupts secure values
//! with no branch to remove) and/or **reported to the server** (which decides on
//! a ban). It never itself decides to terminate; the runtime/server owns the
//! response.
//!
//! # Honest limits
//!
//! Every heuristic here is evadable by a determined attacker on hardware they
//! control (patch `/proc`, mask CPUID, spoof DMI, use a hardware/hypervisor-based
//! debugger that leaves no in-guest trace). This is cost-raising, not a barrier —
//! the same client-authority ceiling as everything else. And several signals have
//! **false positives**: plenty of legitimate users run inside VMs. That is why
//! VM detection defaults to *report-only* while debugger detection defaults
//! harsher — the policy is tunable per deployment, and the authoritative decision
//! belongs server-side.
//!
//! v1 targets Linux/x86-64 (the current client target). On other targets the
//! detectors degrade gracefully to "nothing detected" rather than failing.

/// A snapshot of analysis-environment signals. Absence of a signal is never
/// proof of a clean environment — only that this heuristic did not fire.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EnvReport {
    /// `/proc/self/status` TracerPid. `Some(0)` = not traced; `Some(pid)` =
    /// traced by `pid`; `None` = could not read (non-Linux, or blocked).
    pub tracer_pid: Option<u32>,
    /// CPUID.1:ECX[31], the architectural "hypervisor present" hint.
    pub hypervisor_flag: bool,
    /// Hypervisor vendor string from CPUID leaf 0x4000_0000 (e.g. "KVMKVMKVM",
    /// "VMwareVMware", "TCGTCGTCGTCG"), when the hypervisor flag is set.
    pub hypervisor_vendor: Option<String>,
    /// A VM-like DMI string (product/vendor), when one matched a known token.
    pub dmi_vm_hint: Option<String>,
}

impl EnvReport {
    /// A debugger/tracer is attached (TracerPid present and nonzero).
    pub fn debugger_detected(&self) -> bool {
        matches!(self.tracer_pid, Some(p) if p != 0)
    }

    /// The process appears to run under a hypervisor / in a VM. Note: commonly
    /// true for legitimate users — treat as a weak signal.
    pub fn vm_detected(&self) -> bool {
        self.hypervisor_flag || self.dmi_vm_hint.is_some()
    }

    /// Any analysis signal fired at all.
    pub fn anything_detected(&self) -> bool {
        self.debugger_detected() || self.vm_detected()
    }
}

/// How a deployment should respond to a class of signal. Ordered by strength so
/// the strongest applicable response wins.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Response {
    /// Do nothing (the signal is informational).
    Ignore,
    /// Record it and let the server decide (e.g. flag for later ban review).
    Report,
    /// Fold it into the value/key machinery so secure values silently corrupt.
    Poison,
    /// Terminate the program (per the runtime fault policy).
    Terminate,
}

/// Maps signal classes to responses. Defaults: a debugger is a strong RE signal
/// (`Poison`); a VM is weak and often legitimate (`Report`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GuardPolicy {
    pub on_debugger: Response,
    pub on_vm: Response,
}

impl Default for GuardPolicy {
    fn default() -> Self {
        GuardPolicy {
            on_debugger: Response::Poison,
            on_vm: Response::Report,
        }
    }
}

impl GuardPolicy {
    /// Server-side admission gate: may this environment posture be issued a
    /// session key? Denied when any signal rises to at least [`Response::Poison`]
    /// under the policy (debugger by default; VM only if the deployment
    /// escalates it). This is the check the attestation handshake runs against
    /// the *signed* [`EnvReport`] carried in the quote — never a bare client
    /// self-report. Returns `Err(reason)` on denial for the ban path.
    pub fn admits(&self, report: &EnvReport) -> Result<(), &'static str> {
        if report.debugger_detected() && self.on_debugger >= Response::Poison {
            return Err("debugger/tracer attached");
        }
        if report.vm_detected() && self.on_vm >= Response::Poison {
            return Err("disallowed VM/hypervisor posture");
        }
        Ok(())
    }

    /// The strongest response the policy calls for given a report.
    pub fn response(&self, report: &EnvReport) -> Response {
        let mut r = Response::Ignore;
        if report.debugger_detected() {
            r = r.max(self.on_debugger);
        }
        if report.vm_detected() {
            r = r.max(self.on_vm);
        }
        r
    }

    /// Fold the health word into a 256-bit session key. When the policy calls
    /// for poisoning and a signal fired, the returned key differs from `base`,
    /// so any secure value *persisted or validated across this key boundary*
    /// (a save file written in a clean session then loaded under a debugger, or
    /// a value the server re-checks) silently decodes to garbage — with no
    /// branch for an attacker to NOP. A clean environment returns `base`
    /// unchanged. (Ephemeral in-session values are unaffected: store and load
    /// share the same folded key, so they still round-trip.)
    pub fn apply_to_key(&self, base: [u8; 32], report: &EnvReport) -> [u8; 32] {
        let h = self.health_word(report);
        if h == 0 {
            return base;
        }
        let mut key = base;
        for (w, chunk) in key.chunks_exact_mut(8).enumerate() {
            let mut word = u64::from_le_bytes(chunk.try_into().unwrap());
            word ^= mix(h ^ (w as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15));
            chunk.copy_from_slice(&word.to_le_bytes());
        }
        key
    }

    /// A 64-bit *health word* for folding into the poison/key machinery: `0`
    /// when no signal rises to at least [`Response::Poison`], else a
    /// high-entropy nonzero word derived from the firing signals. Folding this
    /// into a secure cell's key (XOR) means a detected environment silently
    /// corrupts every protected value, with no branch for an attacker to NOP.
    pub fn health_word(&self, report: &EnvReport) -> u64 {
        let mut acc: u64 = 0;
        if report.debugger_detected() && self.on_debugger >= Response::Poison {
            acc ^= mix(0xD1A6_B10C_0DE1_2345 ^ report.tracer_pid.unwrap_or(0) as u64);
        }
        if report.vm_detected() && self.on_vm >= Response::Poison {
            acc ^= mix(0x7B10_C0DE_5A5A_0F0F);
        }
        acc
    }
}

/// Run all detectors and return a fresh report. Never panics.
pub fn scan() -> EnvReport {
    let (hypervisor_flag, hypervisor_vendor) = cpuid_hypervisor();
    EnvReport {
        tracer_pid: read_tracer_pid(),
        hypervisor_flag,
        hypervisor_vendor,
        dmi_vm_hint: dmi_vm_hint(),
    }
}

// ---- detectors ------------------------------------------------------------

/// Read TracerPid from `/proc/self/status` (Linux). A nonzero value means a
/// debugger/tracer (gdb, lldb, strace, a ptrace-based tool) is attached.
fn read_tracer_pid() -> Option<u32> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("TracerPid:") {
            return rest.trim().parse().ok();
        }
    }
    None
}

#[cfg(target_arch = "x86_64")]
fn cpuid_hypervisor() -> (bool, Option<String>) {
    // CPUID is always available on x86-64; the intrinsic is safe here.
    let leaf1 = std::arch::x86_64::__cpuid(1);
    let flag = (leaf1.ecx >> 31) & 1 == 1;
    if !flag {
        return (false, None);
    }
    let hv = std::arch::x86_64::__cpuid(0x4000_0000);
    let mut bytes = Vec::with_capacity(12);
    bytes.extend_from_slice(&hv.ebx.to_le_bytes());
    bytes.extend_from_slice(&hv.ecx.to_le_bytes());
    bytes.extend_from_slice(&hv.edx.to_le_bytes());
    let vendor = String::from_utf8_lossy(&bytes)
        .trim_end_matches(['\0', ' '])
        .to_string();
    let vendor = if vendor.is_empty() { None } else { Some(vendor) };
    (true, vendor)
}

#[cfg(not(target_arch = "x86_64"))]
fn cpuid_hypervisor() -> (bool, Option<String>) {
    (false, None)
}

/// Check SMBIOS/DMI identity strings for known VM vendors (Linux sysfs).
fn dmi_vm_hint() -> Option<String> {
    const FIELDS: [&str; 4] = [
        "/sys/class/dmi/id/product_name",
        "/sys/class/dmi/id/sys_vendor",
        "/sys/class/dmi/id/board_vendor",
        "/sys/class/dmi/id/bios_vendor",
    ];
    const TOKENS: [&str; 10] = [
        "virtualbox",
        "vmware",
        "qemu",
        "kvm",
        "bochs",
        "xen",
        "parallels",
        "innotek",
        "microsoft corporation", // Hyper-V guest sys_vendor
        "google compute engine",
    ];
    for field in FIELDS {
        if let Ok(s) = std::fs::read_to_string(field) {
            let low = s.to_lowercase();
            if TOKENS.iter().any(|t| low.contains(t)) {
                return Some(s.trim().to_string());
            }
        }
    }
    None
}

/// A small non-invertible mix for the health word (same spirit as
/// `unlang_ir::secure::owf`, kept local so this crate has no dependencies).
#[inline]
fn mix(x: u64) -> u64 {
    let mut h = x ^ 0x9E37_79B9_7F4A_7C15;
    h = h.wrapping_mul(h);
    h ^= h >> 31;
    h = h.wrapping_add(0xBF58_476D_1CE4_E5B9);
    h = h.wrapping_mul(h);
    h ^= h >> 29;
    h.wrapping_add(0x94D0_49BB_1331_11EB)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_is_consistent_and_never_panics() {
        let r = scan();
        // If we reported a hypervisor vendor, the flag must be set.
        if r.hypervisor_vendor.is_some() {
            assert!(r.hypervisor_flag, "vendor string without hypervisor flag");
        }
        // vm_detected must agree with its inputs.
        assert_eq!(r.vm_detected(), r.hypervisor_flag || r.dmi_vm_hint.is_some());
    }

    #[test]
    fn not_traced_under_normal_run() {
        // `cargo test` is not a ptrace tracer, so TracerPid should be 0 (or
        // unreadable on non-Linux). If you run the suite under a debugger this
        // will legitimately flip — that is the detector working.
        let r = scan();
        if let Some(pid) = r.tracer_pid {
            assert_eq!(pid, 0, "a tracer is attached to the test process");
        }
    }

    #[test]
    fn policy_picks_strongest_response() {
        let pol = GuardPolicy::default();
        let clean = EnvReport::default();
        assert_eq!(pol.response(&clean), Response::Ignore);

        let dbg = EnvReport { tracer_pid: Some(4242), ..Default::default() };
        assert_eq!(pol.response(&dbg), Response::Poison);

        let vm = EnvReport { hypervisor_flag: true, ..Default::default() };
        assert_eq!(pol.response(&vm), Response::Report);

        // Debugger + VM: the stronger (Poison) wins.
        let both = EnvReport { tracer_pid: Some(9), hypervisor_flag: true, ..Default::default() };
        assert_eq!(pol.response(&both), Response::Poison);
    }

    #[test]
    fn admits_gates_on_poison_signals() {
        let pol = GuardPolicy::default();
        assert!(pol.admits(&EnvReport::default()).is_ok(), "clean must be admitted");
        // VM alone is Report-only by default -> admitted.
        let vm = EnvReport { hypervisor_flag: true, ..Default::default() };
        assert!(pol.admits(&vm).is_ok(), "default policy admits VMs");
        // Debugger is Poison -> denied.
        let dbg = EnvReport { tracer_pid: Some(77), ..Default::default() };
        assert!(pol.admits(&dbg).is_err(), "debugger must be denied a key");
        // Strict deployment denies VMs too.
        let strict = GuardPolicy { on_vm: Response::Terminate, ..Default::default() };
        assert!(strict.admits(&vm).is_err(), "strict policy denies VMs");
    }

    #[test]
    fn health_word_zero_iff_no_poison_signal() {
        let pol = GuardPolicy::default();
        assert_eq!(pol.health_word(&EnvReport::default()), 0, "clean must be 0");
        // VM alone is only Report under the default policy -> no poison.
        let vm = EnvReport { hypervisor_flag: true, ..Default::default() };
        assert_eq!(pol.health_word(&vm), 0, "report-only signal must not poison");
        // A debugger is Poison -> nonzero health word.
        let dbg = EnvReport { tracer_pid: Some(1234), ..Default::default() };
        assert_ne!(pol.health_word(&dbg), 0, "debugger must poison");
        // If a deployment escalates VM to Poison, it then contributes.
        let strict = GuardPolicy { on_vm: Response::Poison, ..Default::default() };
        assert_ne!(strict.health_word(&vm), 0);
    }
}

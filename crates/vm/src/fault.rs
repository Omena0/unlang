//! Fault reporting for *shipped* programs.
//!
//! Policy (see project notes): a runtime fault terminates the program. In debug
//! builds we print the fault with helpful detail; in release builds we write a
//! deliberately minimal, encrypted record to a file and exit. The running
//! program knows very little about itself by design, so the record is tiny.
//!
//! NOTE: the "encryption" here is a placeholder XOR and is **not** real
//! cryptography. Real key handling belongs in the (future) `unlang-platform`
//! crate, bound to TPM/online key material. This seam exists so the control
//! flow and file format are settled now; swapping in authenticated encryption
//! later touches only [`seal`].

use crate::exec::Fault;

/// Stable one-byte code for a fault class. Intentionally coarse: a shipped
/// program must not reveal which operation or input triggered the fault.
fn fault_code(f: &Fault) -> u8 {
    match f {
        Fault::Unreachable => 0x01,
        Fault::StepLimit => 0x02,
        Fault::Memory(_) => 0x03,
        Fault::Internal(_) => 0x04,
    }
}

/// Placeholder sealing. Replace with authenticated encryption keyed by
/// platform/online material. Returns the bytes to persist.
fn seal(plaintext: &[u8]) -> Vec<u8> {
    const KEY: u8 = 0x5A; // placeholder; NOT a secret, NOT real crypto.
    plaintext.iter().map(|b| b ^ KEY).collect()
}

/// How a fault should be surfaced. `debug` prints; otherwise a minimal sealed
/// record is written to `report_path`.
pub struct FaultReporter {
    pub debug: bool,
    pub report_path: std::path::PathBuf,
}

impl FaultReporter {
    pub fn new(debug: bool) -> Self {
        FaultReporter {
            debug,
            report_path: std::path::PathBuf::from("unlang_fault.bin"),
        }
    }

    /// Report a fault and terminate the process. Never returns.
    pub fn report_and_exit(&self, fault: &Fault) -> ! {
        if self.debug {
            eprintln!("unlang: runtime fault: {fault:?}");
        } else {
            // Minimal record: one code byte. No inputs, no locations, no names.
            let record = [fault_code(fault)];
            let sealed = seal(&record);
            let _ = std::fs::write(&self.report_path, sealed);
        }
        std::process::exit(70); // EX_SOFTWARE
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_roundtrips() {
        let pt = [0x03u8];
        let sealed = seal(&pt);
        assert_ne!(sealed, pt);
        assert_eq!(seal(&sealed), pt); // XOR is its own inverse.
    }

    #[test]
    fn codes_are_distinct() {
        let codes = [
            fault_code(&Fault::Unreachable),
            fault_code(&Fault::StepLimit),
            fault_code(&Fault::Memory(unlang_rtcore::MemError::NullDeref)),
            fault_code(&Fault::Internal("x")),
        ];
        let mut sorted = codes.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), codes.len());
    }
}

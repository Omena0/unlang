//! Security levels.
//!
//! These are the resolved, post-inheritance levels that the IR carries. The
//! frontend-visible `default` reset annotation and the scope/override
//! hierarchy are resolved *before* IR is produced, so the IR only ever holds
//! concrete levels. The `Tee` isolation requirement is modelled separately
//! (it layers on top of `Max`) and will be added as it is needed by the
//! placement pass.

use core::fmt;

/// The standard protection ordering, least to most protected.
///
/// `unsafe < none < instant < fast < quick < normal < safe < secure < max`
///
/// The discriminants are the canonical ordinal used by the downgrade checker:
/// a downward transition of one level warns, two or more is an error (with the
/// one-level warning suppressed when the *source* level is `Fast` or lower).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum SecurityLevel {
    /// The escape hatch (frontend: `unsafe { ... }`, cf. Rust). The developer
    /// asserts this code is *not security-relevant*: it does not matter if the
    /// user reads, modifies, or intercepts it — plaintext config, keybinds, UI
    /// preferences. It compiles to plain, unprotected code (no obfuscation, no
    /// integrity self-check, no secure cells; a future backend emits it as real
    /// native code), so it is fast. Precisely because it is unprotected it is
    /// **attacker-controlled**: any value that leaves an `unsafe` region must be
    /// treated by higher-security code as untrusted input, exactly like data off
    /// the network. Real secure state lives on the server.
    Unsafe = 0,
    /// In VM 1, no optional obfuscation or network protection.
    None = 1,
    Instant = 2,
    Fast = 3,
    Quick = 4,
    Normal = 5,
    Safe = 6,
    Secure = 7,
    Max = 8,
}

impl SecurityLevel {
    pub const ALL: [SecurityLevel; 9] = [
        SecurityLevel::Unsafe,
        SecurityLevel::None,
        SecurityLevel::Instant,
        SecurityLevel::Fast,
        SecurityLevel::Quick,
        SecurityLevel::Normal,
        SecurityLevel::Safe,
        SecurityLevel::Secure,
        SecurityLevel::Max,
    ];

    #[inline]
    pub fn ordinal(self) -> u8 {
        self as u8
    }

    #[inline]
    pub fn name(self) -> &'static str {
        match self {
            SecurityLevel::Unsafe => "unsafe",
            SecurityLevel::None => "none",
            SecurityLevel::Instant => "instant",
            SecurityLevel::Fast => "fast",
            SecurityLevel::Quick => "quick",
            SecurityLevel::Normal => "normal",
            SecurityLevel::Safe => "safe",
            SecurityLevel::Secure => "secure",
            SecurityLevel::Max => "max",
        }
    }

    /// Does this level run inside the protected VM? `unsafe` code is the sole
    /// exception — it runs as plain, unprotected (eventually native) code.
    #[inline]
    pub fn is_virtualized(self) -> bool {
        self != SecurityLevel::Unsafe
    }

    /// Whether the generator applies its obfuscation / diversity stack to this
    /// level. `unsafe` code is explicitly out of the threat model, so it is
    /// never obfuscated. (Per-level *intensity* scaling above this floor is a
    /// future refinement; for now every virtualized level obfuscates alike.)
    #[inline]
    pub fn obfuscates(self) -> bool {
        self.is_virtualized()
    }
}

impl fmt::Debug for SecurityLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Classification of a downward security transition, per the fixed compiler
/// rules in the architecture spec (§4.4).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DowngradeVerdict {
    /// Same or higher destination: no downgrade.
    Ok,
    /// One level down: emit a warning.
    Warn,
    /// One level down but the source is `Fast` or lower: warning suppressed.
    Allowed,
    /// Two or more levels down: compilation error.
    Error,
}

impl SecurityLevel {
    /// Classify a transition from `self` (source) to `dest`.
    pub fn transition_to(self, dest: SecurityLevel) -> DowngradeVerdict {
        let src = self.ordinal() as i16;
        let dst = dest.ordinal() as i16;
        let drop = src - dst;
        if drop <= 0 {
            DowngradeVerdict::Ok
        } else if drop == 1 {
            if self <= SecurityLevel::Fast {
                DowngradeVerdict::Allowed
            } else {
                DowngradeVerdict::Warn
            }
        } else {
            DowngradeVerdict::Error
        }
    }
}

/// Classification of an *upward* trust edge — a value produced at a lower
/// security level feeding a consumer that runs at a higher one. This is the
/// integrity direction (the mirror of [`DowngradeVerdict`]'s confidentiality
/// direction): the danger is attacker-controlled `unsafe` data reaching a
/// protected decision (an auth check, a secure store, a branch that gates a
/// paid feature — the classic cheat vector).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TaintVerdict {
    /// Not a tainting edge: the producer is itself virtualized (trusted within
    /// the client-authority ceiling), or the consumer is no more protected.
    Ok,
    /// `unsafe` data reaches `normal`/`safe` logic — review it; validate or
    /// authenticate the value, or move the decision server-side.
    Warn,
    /// `unsafe` (attacker-controlled) data reaches a `secure`/`max` decision.
    /// Treated as an error by default: the client can forge this value freely,
    /// so the protected decision is not actually protected.
    Error,
}

impl SecurityLevel {
    /// Classify an upward trust edge from `self` (producer) into a consumer that
    /// runs at `consumer`. Only `unsafe` producers taint — every virtualized
    /// level is trusted relative to the others (you may always treat already
    /// protected data as more protected). See [`TaintVerdict`].
    pub fn trust_into(self, consumer: SecurityLevel) -> TaintVerdict {
        if self != SecurityLevel::Unsafe || consumer <= self {
            return TaintVerdict::Ok;
        }
        if consumer >= SecurityLevel::Secure {
            TaintVerdict::Error
        } else if consumer >= SecurityLevel::Normal {
            TaintVerdict::Warn
        } else {
            // unsafe data into instant/fast/quick logic: still unprotected in
            // practice, not worth a diagnostic on its own.
            TaintVerdict::Ok
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use DowngradeVerdict::*;

    #[test]
    fn ordering_is_monotonic() {
        let mut prev = None;
        for l in SecurityLevel::ALL {
            if let Some(p) = prev {
                assert!(p < l);
            }
            prev = Some(l);
        }
    }

    #[test]
    fn downgrade_rules() {
        use SecurityLevel::*;
        // No drop.
        assert_eq!(Normal.transition_to(Normal), Ok);
        assert_eq!(Normal.transition_to(Max), Ok);
        // One level from a high source warns.
        assert_eq!(Secure.transition_to(Safe), Warn);
        // One level is suppressed at fast-or-lower source.
        assert_eq!(Fast.transition_to(Instant), Allowed);
        assert_eq!(Instant.transition_to(None), Allowed);
        // Two or more is always an error, even from a low source.
        assert_eq!(Fast.transition_to(Unsafe), Error);
        assert_eq!(Max.transition_to(Secure), Warn);
        assert_eq!(Max.transition_to(Normal), Error);
    }

    #[test]
    fn taint_rules() {
        use SecurityLevel::*;
        use TaintVerdict as T;
        // Only unsafe producers taint.
        assert_eq!(Normal.trust_into(Max), T::Ok);
        assert_eq!(Secure.trust_into(Max), T::Ok);
        // unsafe into a secure/max decision is an error (the cheat vector).
        assert_eq!(Unsafe.trust_into(Secure), T::Error);
        assert_eq!(Unsafe.trust_into(Max), T::Error);
        // unsafe into normal/safe logic warns.
        assert_eq!(Unsafe.trust_into(Normal), T::Warn);
        assert_eq!(Unsafe.trust_into(Safe), T::Warn);
        // unsafe staying low is fine.
        assert_eq!(Unsafe.trust_into(Unsafe), T::Ok);
        assert_eq!(Unsafe.trust_into(Fast), T::Ok);
    }
}

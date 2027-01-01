//! `unlang-server`: the online-mode server core.
//!
//! The server's job is to hand each client a freshly diversified, sealed
//! artifact — and, over time, to own key custody, hardware binding,
//! attestation, downloads, and banning of clients caught reverse-engineering.
//! Not all of that is implemented yet; what *is* here is the shape, so each
//! concern can grow into a real implementation without reworking the rest.
//!
//! # Design: seams, not features
//!
//! Every responsibility is a trait ([`Compiler`], [`KeyStore`], [`HwidPolicy`],
//! [`Attestor`], [`BanList`]) with a minimal (often dev-only, insecure) default.
//! [`Server`] holds one boxed impl of each and orchestrates them in
//! [`Server::handle_fetch`]. Swapping a dev default for a production
//! implementation is a one-line change at assembly; the orchestration and the
//! transport above it never change.
//!
//! # Transport-agnostic on purpose
//!
//! This crate is pure logic: requests and responses are plain values, no
//! HTTP/network. A web front-end (axum/hyper/…) is a thin layer that decodes a
//! request, calls [`Server::handle_fetch`], and writes the bytes back. Keeping
//! the core transport-free means the network choice can change — or be tested
//! in-process — without touching the security logic.

pub mod attest;
pub mod ban;
pub mod compile;
pub mod hwid;
pub mod keys;

pub use attest::{
    sign_quote, AttestError, Attestation, AttestationStrength, Attestor, Attested, Measurement,
    MockVendorAttestor, QuotePayload,
};
pub use ban::{BanList, MemBanList};
pub use compile::{CompileError, CompileProfile, CompileTarget, Compiler, ModuleCompiler};
pub use hwid::{BindOnFirstUse, Hwid, HwidError, HwidPolicy, OpenHwid};
pub use keys::{DevKeyStore, KeyStore, SessionKey};
pub use unlang_guard::{EnvReport, GuardPolicy};

use std::collections::HashSet;
use std::sync::Mutex;
use unlang_rtcore::rng::SplitMix64;

/// Identifies a client/account/session. Opaque to the server core.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ClientId(pub String);

impl ClientId {
    pub fn new(s: impl Into<String>) -> Self {
        ClientId(s.into())
    }
}

/// A client's request for an artifact.
#[derive(Clone, Debug)]
pub struct FetchRequest {
    pub client: ClientId,
    pub hwid: Hwid,
    pub attestation: Attestation,
    pub target: CompileTarget,
}

/// A fresh attestation challenge. The client must embed `nonce` in the quote it
/// signs, proving the quote is live (anti-replay).
#[derive(Clone, Debug)]
pub struct Challenge {
    pub nonce: [u8; 32],
}

/// The server's response: the sealed artifact bytes to ship, and the profile it
/// was built at (attested clients get the fast, un-obfuscated build).
#[derive(Clone, Debug)]
pub struct FetchResponse {
    /// ChaCha20-Poly1305-sealed artifact (see `unlang_vm::seal`).
    pub sealed: Vec<u8>,
    /// Which obfuscation profile the artifact was built at.
    pub profile: CompileProfile,
}

/// Why a fetch was refused. Order of checks is cheapest/most-decisive first.
#[derive(Debug)]
pub enum ServeError {
    /// The client is banned (e.g. caught reverse-engineering).
    Banned(Option<String>),
    /// Client attestation did not verify.
    Attestation(AttestError),
    /// The attestation nonce was unknown, already used, or replayed.
    StaleNonce,
    /// The signed environment report was rejected by policy (e.g. a debugger).
    EnvRejected(&'static str),
    /// Hardware id was rejected (not bound / mismatch).
    Hwid(HwidError),
    /// Compilation failed.
    Compile(CompileError),
}

impl core::fmt::Display for ServeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ServeError::Banned(Some(r)) => write!(f, "client is banned: {r}"),
            ServeError::Banned(None) => write!(f, "client is banned"),
            ServeError::Attestation(e) => write!(f, "attestation failed: {e:?}"),
            ServeError::StaleNonce => write!(f, "attestation nonce stale or replayed"),
            ServeError::EnvRejected(r) => write!(f, "environment rejected: {r}"),
            ServeError::Hwid(e) => write!(f, "hwid rejected: {e:?}"),
            ServeError::Compile(e) => write!(f, "compile failed: {e:?}"),
        }
    }
}

impl std::error::Error for ServeError {}

/// The online-mode server: one boxed implementation per concern, assembled once.
pub struct Server {
    compiler: Box<dyn Compiler>,
    keys: Box<dyn KeyStore>,
    hwid: Box<dyn HwidPolicy>,
    attestor: Box<dyn Attestor>,
    bans: Box<dyn BanList>,
    guard_policy: GuardPolicy,
    /// Outstanding attestation nonces (issued, not yet consumed). A real server
    /// gives these a TTL and persists across instances; this is in-memory.
    issued: Mutex<HashSet<[u8; 32]>>,
    /// Nonce source. Dev stand-in for a CSPRNG — the sequence is still unique.
    nonce_rng: Mutex<SplitMix64>,
}

impl Server {
    /// Assemble a server from one implementation of each seam. The guard policy
    /// defaults (debugger → deny key; VM → allowed); override with
    /// [`Server::with_guard_policy`].
    pub fn new(
        compiler: Box<dyn Compiler>,
        keys: Box<dyn KeyStore>,
        hwid: Box<dyn HwidPolicy>,
        attestor: Box<dyn Attestor>,
        bans: Box<dyn BanList>,
    ) -> Self {
        Server {
            compiler,
            keys,
            hwid,
            attestor,
            bans,
            guard_policy: GuardPolicy::default(),
            issued: Mutex::new(HashSet::new()),
            nonce_rng: Mutex::new(SplitMix64::new(0x9E37_79B9_7F4A_7C15)),
        }
    }

    /// Set the environment-admission policy applied to the signed `EnvReport`.
    pub fn with_guard_policy(mut self, policy: GuardPolicy) -> Self {
        self.guard_policy = policy;
        self
    }

    /// Issue a fresh attestation challenge. The client embeds the nonce in the
    /// quote it signs; [`Server::handle_fetch`] consumes it exactly once.
    pub fn challenge(&self, _client: &ClientId) -> Challenge {
        let mut rng = self.nonce_rng.lock().unwrap();
        let mut nonce = [0u8; 32];
        for chunk in nonce.chunks_mut(8) {
            chunk.copy_from_slice(&rng.next_u64().to_le_bytes());
        }
        drop(rng);
        self.issued.lock().unwrap().insert(nonce);
        Challenge { nonce }
    }

    /// Consume an issued nonce, returning whether it was outstanding (and thus
    /// not a replay).
    fn consume_nonce(&self, nonce: &[u8; 32]) -> bool {
        self.issued.lock().unwrap().remove(nonce)
    }

    /// Handle a client's fetch. Sequence: ban → attest (quote signature +
    /// measurement) → nonce freshness → env/guard policy (on the *signed*
    /// report) → hwid → compile → seal → issue. A client that presents a quote
    /// which fails any hardware-trust check is refused *and* fed to the ban
    /// path — the env/HWID are verified from the signed payload, never a bare
    /// self-report. A client that presents no quote at all is served the
    /// full-obfuscation fallback (no hardware trust to lean on), still subject
    /// to ban and HWID checks.
    pub fn handle_fetch(&self, req: &FetchRequest) -> Result<FetchResponse, ServeError> {
        if self.bans.is_banned(&req.client) {
            return Err(ServeError::Banned(self.bans.reason(&req.client)));
        }

        let (profile, hwid_to_check) = if req.attestation.is_present() {
            // Enclave path: strict, gated, and ban-on-failure.
            let attested = match self.attestor.verify(&req.client, &req.attestation) {
                Ok(a) => a,
                Err(e) => {
                    self.report_reverse_engineering(
                        req.client.clone(),
                        format!("attestation failed: {e:?}"),
                    );
                    return Err(ServeError::Attestation(e));
                }
            };
            if !self.consume_nonce(&attested.payload.nonce) {
                self.report_reverse_engineering(
                    req.client.clone(),
                    "stale or replayed attestation nonce",
                );
                return Err(ServeError::StaleNonce);
            }
            if let Err(reason) = self.guard_policy.admits(&attested.payload.env) {
                self.report_reverse_engineering(
                    req.client.clone(),
                    format!("environment rejected: {reason}"),
                );
                return Err(ServeError::EnvRejected(reason));
            }
            // The HWID inside the signed quote is authoritative.
            (CompileProfile::Attested, attested.payload.hwid.clone())
        } else {
            // Fallback: no hardware trust; protect with the full stack and trust
            // only the (unsigned) client-reported HWID for binding.
            (CompileProfile::Hardened, req.hwid.clone())
        };

        self.hwid
            .authorize(&req.client, &hwid_to_check)
            .map_err(ServeError::Hwid)?;

        let artifact = self
            .compiler
            .compile(&req.target, profile)
            .map_err(ServeError::Compile)?;
        let key = self.keys.key_for(&req.client);
        let sealed = unlang_vm::seal(&artifact, &key);
        Ok(FetchResponse { sealed, profile })
    }

    /// Record that a client was caught reverse-engineering; future fetches are
    /// refused. (Detection itself lives client-side / in analytics; this is the
    /// enforcement seam.)
    pub fn report_reverse_engineering(&self, client: ClientId, reason: impl Into<String>) {
        self.bans.ban(client, reason.into());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use unlang_ir::builder::shorthand::{BOOL, I64 as TI64};
    use unlang_ir::builder::ModuleBuilder;
    use unlang_ir::{CmpOp, IntBinOp, IntWidth, Module, SecurityLevel};
    use unlang_rtcore::Value;
    use unlang_vm::KeyProvider;

    fn demo_module() -> Module {
        // check(x) = (x ^ 0x9E3779B1) + 1337 == 1083886743  (accepts 0xDEADBEEF)
        let mut m = ModuleBuilder::new("keycheck");
        let mut f = m.begin_func("check", &[TI64], BOOL, SecurityLevel::Max);
        let x = f.params()[0];
        let k = f.iconst(0x9E37_79B1, IntWidth::I64);
        let a = f.int_bin(IntBinOp::Xor, x, k);
        let add = f.iconst(1337, IntWidth::I64);
        let b = f.int_bin(IntBinOp::Add, a, add);
        let t = f.iconst(1_083_886_743, IntWidth::I64);
        let r = f.icmp(CmpOp::Eq, b, t);
        f.ret(Some(r));
        let rf = m.finish_func(f);
        m.set_entry(rf);
        m.finish()
    }

    const VKEY: [u8; 32] = [0x11; 32];
    const MEAS: Measurement = [0xAB; 32];

    fn dev_server() -> Server {
        let compiler = ModuleCompiler::new().with("keycheck", demo_module());
        Server::new(
            Box::new(compiler),
            Box::new(DevKeyStore::new(0xBADC_0FFEE)),
            Box::new(BindOnFirstUse::new()),
            Box::new(MockVendorAttestor::new(VKEY, vec![MEAS])),
            Box::new(MemBanList::new()),
        )
    }

    /// Build a genuine, signed attestation request (the enclave path). `env` is
    /// the report embedded *inside* the signed quote.
    fn attested_req(server: &Server, client: &str, hwid: &str, env: EnvReport) -> FetchRequest {
        let c = ClientId::new(client);
        let nonce = server.challenge(&c).nonce;
        let payload = QuotePayload {
            nonce,
            measurement: MEAS,
            env,
            hwid: Hwid(hwid.into()),
            platform: "linux-x86_64".into(),
        };
        FetchRequest {
            client: c,
            hwid: Hwid(hwid.into()),
            attestation: sign_quote(&VKEY, &payload),
            target: CompileTarget::named("keycheck"),
        }
    }

    /// A non-enclave client: no quote, served the hardened fallback.
    fn fallback_req(client: &str, hwid: &str) -> FetchRequest {
        FetchRequest {
            client: ClientId::new(client),
            hwid: Hwid(hwid.into()),
            attestation: Attestation::none(),
            target: CompileTarget::named("keycheck"),
        }
    }

    fn unseal_and_run(resp: &FetchResponse, client: &ClientId) -> Option<Value> {
        let key = DevKeyStore::new(0xBADC_0FFEE).key_for(client);
        let artifact = unlang_vm::unseal(&resp.sealed, &key).expect("unseal");
        unlang_vm::observe_entry(&artifact, &[Value::Int(3_735_928_559, IntWidth::I64)]).ret
    }

    fn total_states(resp: &FetchResponse, client: &ClientId) -> usize {
        let key = DevKeyStore::new(0xBADC_0FFEE).key_for(client);
        let art = unlang_vm::unseal(&resp.sealed, &key).expect("unseal");
        art.programs.iter().map(|p| p.states.len()).sum()
    }

    #[test]
    fn attested_fetch_issues_fast_build_the_client_can_run() {
        let server = dev_server();
        let req = attested_req(&server, "alice", "HW-1", EnvReport::default());
        let resp = server.handle_fetch(&req).expect("fetch");
        assert_eq!(resp.profile, CompileProfile::Attested);
        assert_eq!(unseal_and_run(&resp, &req.client), Some(Value::Bool(true)));
    }

    #[test]
    fn fallback_fetch_is_served_hardened() {
        let server = dev_server();
        let req = fallback_req("bob", "HW-2");
        let resp = server.handle_fetch(&req).expect("fetch");
        assert_eq!(resp.profile, CompileProfile::Hardened);
        assert_eq!(unseal_and_run(&resp, &req.client), Some(Value::Bool(true)));
    }

    #[test]
    fn attestation_buys_a_smaller_faster_build() {
        // The payoff: a genuinely attested client gets the un-obfuscated build,
        // which is dramatically smaller (fewer states) than the hardened one.
        let server = dev_server();
        let att = server
            .handle_fetch(&attested_req(&server, "alice", "HW-1", EnvReport::default()))
            .unwrap();
        let hard = server.handle_fetch(&fallback_req("bob", "HW-2")).unwrap();
        let att_states = total_states(&att, &ClientId::new("alice"));
        let hard_states = total_states(&hard, &ClientId::new("bob"));
        assert!(
            hard_states > att_states * 2,
            "hardened build not substantially larger: {hard_states} vs {att_states}"
        );
    }

    #[test]
    fn each_fetch_is_diversified() {
        let server = dev_server();
        let a = server.handle_fetch(&fallback_req("alice", "HW-1")).unwrap();
        let b = server.handle_fetch(&fallback_req("alice", "HW-1")).unwrap();
        assert_ne!(a.sealed, b.sealed);
    }

    #[test]
    fn different_clients_get_different_keys() {
        let ks = DevKeyStore::new(1);
        assert_ne!(
            ks.key_for(&ClientId::new("alice")).key(),
            ks.key_for(&ClientId::new("bob")).key()
        );
    }

    #[test]
    fn banned_client_is_refused() {
        let server = dev_server();
        server.report_reverse_engineering(ClientId::new("mallory"), "memory dump detected");
        let err = server.handle_fetch(&fallback_req("mallory", "HW-9")).unwrap_err();
        assert!(matches!(err, ServeError::Banned(_)));
    }

    #[test]
    fn debugger_in_signed_quote_is_denied_and_bans() {
        let server = dev_server();
        let env = EnvReport { tracer_pid: Some(1234), ..Default::default() };
        let req = attested_req(&server, "mallory", "HW-1", env);
        assert!(matches!(
            server.handle_fetch(&req).unwrap_err(),
            ServeError::EnvRejected(_)
        ));
        // And the attempt put the client on the ban list.
        assert!(server.handle_fetch(&fallback_req("mallory", "HW-1")).is_err());
    }

    #[test]
    fn tampered_quote_is_denied_and_bans() {
        let server = dev_server();
        let mut req = attested_req(&server, "mallory", "HW-1", EnvReport::default());
        let n = req.attestation.quote.len();
        req.attestation.quote[n / 2] ^= 1;
        assert!(matches!(
            server.handle_fetch(&req).unwrap_err(),
            ServeError::Attestation(AttestError::BadSignature)
        ));
        assert!(matches!(
            server.handle_fetch(&fallback_req("mallory", "HW-1")).unwrap_err(),
            ServeError::Banned(_)
        ));
    }

    #[test]
    fn replayed_nonce_is_denied_and_bans() {
        let server = dev_server();
        let req = attested_req(&server, "carol", "HW-1", EnvReport::default());
        // First use consumes the nonce and succeeds.
        assert!(server.handle_fetch(&req).is_ok());
        // Replaying the exact same quote (same nonce) is refused.
        assert!(matches!(server.handle_fetch(&req).unwrap_err(), ServeError::StaleNonce));
        assert!(server.bans.is_banned(&ClientId::new("carol")));
    }

    #[test]
    fn attested_hwid_binds_on_first_use_from_the_signed_payload() {
        let server = dev_server();
        assert!(server
            .handle_fetch(&attested_req(&server, "dave", "HW-A", EnvReport::default()))
            .is_ok());
        assert!(server
            .handle_fetch(&attested_req(&server, "dave", "HW-A", EnvReport::default()))
            .is_ok());
        assert!(matches!(
            server
                .handle_fetch(&attested_req(&server, "dave", "HW-B", EnvReport::default()))
                .unwrap_err(),
            ServeError::Hwid(_)
        ));
    }
}

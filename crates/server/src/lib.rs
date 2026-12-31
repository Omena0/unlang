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

pub use attest::{AttestError, Attestation, Attestor, NonEmptyAttestor, TrustingAttestor};
pub use ban::{BanList, MemBanList};
pub use compile::{CompileError, CompileTarget, Compiler, ModuleCompiler};
pub use hwid::{BindOnFirstUse, Hwid, HwidError, HwidPolicy, OpenHwid};
pub use keys::{DevKeyStore, KeyStore, SessionKey};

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

/// The server's response: the sealed artifact bytes to ship.
#[derive(Clone, Debug)]
pub struct FetchResponse {
    /// ChaCha20-Poly1305-sealed artifact (see `unlang_vm::seal`).
    pub sealed: Vec<u8>,
}

/// Why a fetch was refused. Order of checks is cheapest/most-decisive first.
#[derive(Debug)]
pub enum ServeError {
    /// The client is banned (e.g. caught reverse-engineering).
    Banned(Option<String>),
    /// Client attestation did not verify.
    Attestation(AttestError),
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
}

impl Server {
    /// Assemble a server from one implementation of each seam.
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
        }
    }

    /// Handle a client's fetch: ban check → attestation → hwid → compile →
    /// seal. Each step is a swappable seam; the order is fixed here so the
    /// cheapest, most-decisive refusals happen first and no work (or key) is
    /// spent on a client that will be rejected.
    pub fn handle_fetch(&self, req: &FetchRequest) -> Result<FetchResponse, ServeError> {
        if self.bans.is_banned(&req.client) {
            return Err(ServeError::Banned(self.bans.reason(&req.client)));
        }
        self.attestor
            .verify(&req.client, &req.attestation)
            .map_err(ServeError::Attestation)?;
        self.hwid
            .authorize(&req.client, &req.hwid)
            .map_err(ServeError::Hwid)?;

        let artifact = self
            .compiler
            .compile(&req.target)
            .map_err(ServeError::Compile)?;
        let key = self.keys.key_for(&req.client);
        let sealed = unlang_vm::seal(&artifact, &key);
        Ok(FetchResponse { sealed })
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

    fn dev_server() -> Server {
        let compiler = ModuleCompiler::new().with("keycheck", demo_module());
        Server::new(
            Box::new(compiler),
            Box::new(DevKeyStore::new(0xBADC_0FFEE)),
            Box::new(BindOnFirstUse::new()),
            Box::new(NonEmptyAttestor),
            Box::new(MemBanList::new()),
        )
    }

    fn request(client: &str, hwid: &str) -> FetchRequest {
        FetchRequest {
            client: ClientId::new(client),
            hwid: Hwid(hwid.into()),
            attestation: Attestation { quote: vec![1] },
            target: CompileTarget::named("keycheck"),
        }
    }

    #[test]
    fn fetch_seals_an_artifact_the_client_can_unseal_and_run() {
        let server = dev_server();
        let req = request("alice", "HW-1");
        let resp = server.handle_fetch(&req).expect("fetch");

        // The client obtains its key from custody (here: the same keystore) and
        // unseals the shipped bytes, then runs the artifact.
        let key = DevKeyStore::new(0xBADC_0FFEE).key_for(&req.client);
        let artifact = unlang_vm::unseal(&resp.sealed, &key).expect("unseal");
        let obs = unlang_vm::observe_entry(&artifact, &[Value::Int(3_735_928_559, IntWidth::I64)]);
        assert_eq!(obs.ret, Some(Value::Bool(true)));
    }

    #[test]
    fn each_fetch_is_diversified() {
        let server = dev_server();
        let a = server.handle_fetch(&request("alice", "HW-1")).unwrap();
        let b = server.handle_fetch(&request("alice", "HW-1")).unwrap();
        // Fresh seed per compile => different sealed bytes (also different nonce).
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
        let err = server.handle_fetch(&request("mallory", "HW-9")).unwrap_err();
        assert!(matches!(err, ServeError::Banned(_)));
    }

    #[test]
    fn empty_attestation_is_refused() {
        let server = dev_server();
        let mut req = request("alice", "HW-1");
        req.attestation = Attestation { quote: vec![] };
        assert!(matches!(
            server.handle_fetch(&req).unwrap_err(),
            ServeError::Attestation(_)
        ));
    }

    #[test]
    fn hwid_binds_on_first_use_and_rejects_mismatch() {
        let server = dev_server();
        assert!(server.handle_fetch(&request("carol", "HW-A")).is_ok());
        assert!(server.handle_fetch(&request("carol", "HW-A")).is_ok()); // same hwid ok
        assert!(matches!(
            server.handle_fetch(&request("carol", "HW-B")).unwrap_err(),
            ServeError::Hwid(_)
        )); // different hwid rejected
    }
}

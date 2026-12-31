//! Key-custody seam: the symmetric key used to seal a client's artifact.
//!
//! This is the crux of real secrecy (see `unlang_vm::seal`): if the key ever
//! reaches the client in the clear, sealing only protects bytes in transit. A
//! production [`KeyStore`] keeps keys in an HSM/TEE or releases them only to an
//! attested enclave; the [`DevKeyStore`] here derives them locally and is
//! insecure by construction.

use crate::ClientId;
use unlang_rtcore::rng::SplitMix64;
use unlang_vm::KeyProvider;

/// A 256-bit session key that can seal/unseal (`unlang_vm::KeyProvider`).
pub struct SessionKey([u8; 32]);

impl SessionKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        SessionKey(bytes)
    }
}

impl KeyProvider for SessionKey {
    fn key(&self) -> [u8; 32] {
        self.0
    }
}

/// Supplies the sealing key for a client. The security of the whole system
/// reduces to this implementation.
pub trait KeyStore: Send + Sync {
    fn key_for(&self, client: &ClientId) -> SessionKey;
}

fn fnv1a(s: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in s.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01B3);
    }
    h
}

/// **Insecure dev key store.** Derives a per-client key from a local master
/// seed via SplitMix64. The key exists in the server process and is fully
/// reconstructable here — fine for tests and a local client that is trusted
/// with its own key, useless against an attacker who controls the client.
pub struct DevKeyStore {
    master: u64,
}

impl DevKeyStore {
    pub fn new(master: u64) -> Self {
        DevKeyStore { master }
    }
}

impl KeyStore for DevKeyStore {
    fn key_for(&self, client: &ClientId) -> SessionKey {
        let mut rng = SplitMix64::new(self.master ^ fnv1a(&client.0));
        let mut k = [0u8; 32];
        for chunk in k.chunks_mut(8) {
            chunk.copy_from_slice(&rng.next_u64().to_le_bytes());
        }
        SessionKey(k)
    }
}

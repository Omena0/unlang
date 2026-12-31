//! Banning seam: refuse clients caught reverse-engineering.

use crate::ClientId;
use std::collections::HashMap;
use std::sync::Mutex;

/// Tracks banned clients and why. Detection happens elsewhere (client-side
/// telemetry, analytics); this is the enforcement record the server consults.
pub trait BanList: Send + Sync {
    fn is_banned(&self, client: &ClientId) -> bool;
    fn ban(&self, client: ClientId, reason: String);
    fn reason(&self, client: &ClientId) -> Option<String>;
}

/// In-memory ban list (lost on restart). A real one persists and may expire
/// or support appeals.
pub struct MemBanList {
    banned: Mutex<HashMap<ClientId, String>>,
}

impl MemBanList {
    pub fn new() -> Self {
        MemBanList {
            banned: Mutex::new(HashMap::new()),
        }
    }
}

impl Default for MemBanList {
    fn default() -> Self {
        Self::new()
    }
}

impl BanList for MemBanList {
    fn is_banned(&self, client: &ClientId) -> bool {
        self.banned.lock().unwrap().contains_key(client)
    }
    fn ban(&self, client: ClientId, reason: String) {
        self.banned.lock().unwrap().insert(client, reason);
    }
    fn reason(&self, client: &ClientId) -> Option<String> {
        self.banned.lock().unwrap().get(client).cloned()
    }
}

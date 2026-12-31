//! Hardware-binding seam: tie a client/account to a device.

use crate::ClientId;
use std::collections::HashMap;
use std::sync::Mutex;

/// An opaque hardware fingerprint supplied by the client.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hwid(pub String);

#[derive(Debug)]
pub enum HwidError {
    /// The client presented a different device than the one it is bound to.
    Mismatch,
}

/// Decides whether a client may be served on a given device.
pub trait HwidPolicy: Send + Sync {
    fn authorize(&self, client: &ClientId, hwid: &Hwid) -> Result<(), HwidError>;
}

/// Accept any device (no binding). Dev/default.
pub struct OpenHwid;

impl HwidPolicy for OpenHwid {
    fn authorize(&self, _client: &ClientId, _hwid: &Hwid) -> Result<(), HwidError> {
        Ok(())
    }
}

/// Bind each client to the first device it is seen on; later requests from a
/// different device are rejected. In-memory (lost on restart) — a real policy
/// persists bindings and supports administrated re-binds.
pub struct BindOnFirstUse {
    bound: Mutex<HashMap<ClientId, Hwid>>,
}

impl BindOnFirstUse {
    pub fn new() -> Self {
        BindOnFirstUse {
            bound: Mutex::new(HashMap::new()),
        }
    }
}

impl Default for BindOnFirstUse {
    fn default() -> Self {
        Self::new()
    }
}

impl HwidPolicy for BindOnFirstUse {
    fn authorize(&self, client: &ClientId, hwid: &Hwid) -> Result<(), HwidError> {
        let mut map = self.bound.lock().unwrap();
        match map.get(client) {
            Some(bound) if bound == hwid => Ok(()),
            Some(_) => Err(HwidError::Mismatch),
            None => {
                map.insert(client.clone(), hwid.clone());
                Ok(())
            }
        }
    }
}

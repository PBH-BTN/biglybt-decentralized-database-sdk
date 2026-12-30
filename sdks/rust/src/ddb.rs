use std::net::SocketAddr;
use std::time::Duration;

use crate::azdht::{AzDhtNode, TransportValue, FLAG_SINGLE_VALUE};
use crate::crypto::sha1;

/// High-level BiglyBT Decentralized Distributed Database (DDB) client over AzDHT.
#[derive(Clone)]
pub struct DdbClient {
    pub node: AzDhtNode,
}

impl DdbClient {
    pub fn new(node: AzDhtNode) -> Self {
        Self { node }
    }

    /// Derives the 20-byte DHT key from raw application key bytes via SHA-1 (`encode_keys == 1`).
    pub fn encode_key(raw_key: &[u8]) -> [u8; 20] {
        sha1(raw_key)
    }

    /// Stores `value` under `SHA-1(raw_key)` with the given `flags`.
    pub fn put(
        &self,
        raw_key: &[u8],
        value: &[u8],
        flags: u16,
        bootstrap: &[SocketAddr],
        timeout: Duration,
    ) -> Result<usize, String> {
        let key = Self::encode_key(raw_key);
        self.node.store_value(&key, value, flags, bootstrap, timeout)
    }

    /// Stores `value` under an already-hashed 20-byte DHT key.
    pub fn put_raw(
        &self,
        key: &[u8; 20],
        value: &[u8],
        flags: u16,
        bootstrap: &[SocketAddr],
        timeout: Duration,
    ) -> Result<usize, String> {
        self.node.store_value(key, value, flags, bootstrap, timeout)
    }

    /// Retrieves values stored under `SHA-1(raw_key)`.
    pub fn get(
        &self,
        raw_key: &[u8],
        max_values: u8,
        bootstrap: &[SocketAddr],
        timeout: Duration,
    ) -> Vec<TransportValue> {
        let key = Self::encode_key(raw_key);
        self.node.get_values(&key, max_values, bootstrap, timeout)
    }

    /// Retrieves values stored under an already-hashed 20-byte DHT key.
    pub fn get_raw(
        &self,
        key: &[u8; 20],
        max_values: u8,
        bootstrap: &[SocketAddr],
        timeout: Duration,
    ) -> Vec<TransportValue> {
        self.node.get_values(key, max_values, bootstrap, timeout)
    }

    /// Convenience helper using `FLAG_SINGLE_VALUE`.
    pub fn put_single(
        &self,
        raw_key: &[u8],
        value: &[u8],
        bootstrap: &[SocketAddr],
        timeout: Duration,
    ) -> Result<usize, String> {
        self.put(raw_key, value, FLAG_SINGLE_VALUE, bootstrap, timeout)
    }
}

//! Pure 80-byte PoW block header representation.

use anyhow::ensure;

use crate::merkle::double_sha256;

/// Wire size of a pure Bitcoin/Litecoin/Dogecoin block header in bytes.
pub const PURE_HEADER_LEN: usize = 80;

/// Parsed 80-byte block header (excluding any AuxPoW payload).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PureHeader {
    /// Block version (32-bit little-endian wire bits).
    pub version: u32,
    /// Previous block identity hash in internal byte order.
    pub prev_blockhash: [u8; 32],
    /// Transaction Merkle root in internal byte order.
    pub merkle_root: [u8; 32],
    /// Block timestamp (Unix seconds).
    pub time: u32,
    /// Compact difficulty target (`nBits`).
    pub bits: u32,
    /// Header nonce.
    pub nonce: u32,
    /// Exact 80-byte wire serialization.
    pub raw: [u8; PURE_HEADER_LEN],
}

impl PureHeader {
    /// Parses an exact 80-byte slice into a [`PureHeader`].
    pub fn from_bytes(bytes: &[u8]) -> anyhow::Result<Self> {
        ensure!(
            bytes.len() == PURE_HEADER_LEN,
            "pure header must be {PURE_HEADER_LEN} bytes, got {}",
            bytes.len()
        );
        let raw: [u8; PURE_HEADER_LEN] = bytes.try_into().unwrap();
        Ok(Self::from_array(raw))
    }

    /// Parses an 80-byte array into a [`PureHeader`].
    pub fn from_array(raw: [u8; PURE_HEADER_LEN]) -> Self {
        let version = u32::from_le_bytes(raw[0..4].try_into().unwrap());
        let prev_blockhash: [u8; 32] = raw[4..36].try_into().unwrap();
        let merkle_root: [u8; 32] = raw[36..68].try_into().unwrap();
        let time = u32::from_le_bytes(raw[68..72].try_into().unwrap());
        let bits = u32::from_le_bytes(raw[72..76].try_into().unwrap());
        let nonce = u32::from_le_bytes(raw[76..80].try_into().unwrap());
        Self {
            version,
            prev_blockhash,
            merkle_root,
            time,
            bits,
            nonce,
            raw,
        }
    }

    /// Encodes fields into an 80-byte wire array.
    pub fn from_fields(
        version: u32,
        prev_blockhash: [u8; 32],
        merkle_root: [u8; 32],
        time: u32,
        bits: u32,
        nonce: u32,
    ) -> Self {
        let mut raw = [0u8; PURE_HEADER_LEN];
        raw[0..4].copy_from_slice(&version.to_le_bytes());
        raw[4..36].copy_from_slice(&prev_blockhash);
        raw[36..68].copy_from_slice(&merkle_root);
        raw[68..72].copy_from_slice(&time.to_le_bytes());
        raw[72..76].copy_from_slice(&bits.to_le_bytes());
        raw[76..80].copy_from_slice(&nonce.to_le_bytes());
        Self {
            version,
            prev_blockhash,
            merkle_root,
            time,
            bits,
            nonce,
            raw,
        }
    }

    /// Block identity hash (`SHA-256d` of the 80-byte header) in internal byte order.
    pub fn block_hash(&self) -> [u8; 32] {
        double_sha256(&self.raw)
    }

    /// AuxPoW chain ID encoded in the upper 16 bits of `version` (`nVersion >> 16`).
    pub const fn chain_id(&self) -> u32 {
        self.version >> 16
    }

    /// Returns `true` if the AuxPoW version flag (`0x100`) is set.
    pub const fn is_auxpow(&self) -> bool {
        (self.version & 0x0000_0100) != 0
    }
}

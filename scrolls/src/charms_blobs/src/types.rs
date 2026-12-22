use candid::{CandidType, Deserialize};
use ic_stable_structures::{Storable, storable::Bound};
use serde::Serialize;
use std::borrow::Cow;

/// Default maximum accepted blob size in bytes (2 MiB).
pub const DEFAULT_MAX_BLOB_BYTES: u32 = 2 * 1024 * 1024;

/// Upper bound for `Config::max_blob_bytes` (3 MiB minus 1 KiB for Candid framing).
///
/// ICP query replies are capped at 3 MiB (3,145,728 bytes); keeping blobs at or below this limit
/// guarantees every stored blob fits in a Candid `get(hash)` reply.
pub const MAX_BLOB_BYTES_LIMIT: u32 = 3 * 1024 * 1024 - 1024;

/// Default flat cycles fee charged per `put` call, including duplicate puts.
///
/// Covers update-call execution, BLAKE3 hashing, and B-tree index overhead while deterring
/// duplicate-put spam.
pub const DEFAULT_BASE_FEE_CYCLES: u128 = 50_000_000;

/// Default cycles charged per stored byte for newly added blobs.
///
/// ICP bills canister storage per decimal GB (10^9 bytes) at 127,000 cycles/GB/s on a 13-node
/// application subnet (~4,005 cycles/byte/year), so 50,000 cycles/byte prepays ~12.5 years of
/// raw storage (~4.8 years on a 34-node fiduciary subnet) before B-tree and page overhead.
pub const DEFAULT_CYCLES_PER_BYTE: u128 = 50_000;

const STORED_META_VERSION: u8 = 1;
const STORED_META_BYTES: usize = 53;

/// Runtime configuration for blob size limits and cycle pricing.
#[derive(CandidType, Deserialize, Serialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    /// Maximum accepted blob size in bytes.
    pub max_blob_bytes: u32,
    /// Flat cycles fee charged on every `put`, including duplicates.
    pub base_fee_cycles: u128,
    /// Cycles charged per byte when storing a new blob.
    pub cycles_per_byte: u128,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            max_blob_bytes: DEFAULT_MAX_BLOB_BYTES,
            base_fee_cycles: DEFAULT_BASE_FEE_CYCLES,
            cycles_per_byte: DEFAULT_CYCLES_PER_BYTE,
        }
    }
}

/// Partial configuration update applied on `init`, `post_upgrade`, or `set_config`.
#[derive(CandidType, Deserialize, Serialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ConfigUpdate {
    /// Replacement maximum blob size in bytes.
    pub max_blob_bytes: Option<u32>,
    /// Replacement flat base fee in cycles.
    pub base_fee_cycles: Option<u128>,
    /// Replacement per-byte storage fee in cycles.
    pub cycles_per_byte: Option<u128>,
}

/// Aggregate storage statistics for the canister.
#[derive(CandidType, Deserialize, Serialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// Number of distinct blobs stored.
    pub blob_count: u64,
    /// Total payload bytes across all stored blobs.
    pub total_bytes: u64,
}

/// Error returned by `put`.
#[derive(CandidType, Deserialize, Serialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum PutError {
    /// Submitted blob was empty.
    EmptyBlob,
    /// Submitted blob exceeded the configured maximum size.
    BlobTooLarge {
        /// Submitted blob length in bytes.
        size: u64,
        /// Configured maximum blob size in bytes.
        max_bytes: u64,
    },
    /// Fewer cycles were attached or accepted than required for this `put`.
    InsufficientCycles {
        /// Cycles required to process the `put`.
        required: u128,
        /// Cycles available or accepted from the call.
        available: u128,
    },
    /// Fee calculation overflowed `u128`.
    FeeOverflow,
}

/// Error returned by `set_config` and config initialization.
#[derive(CandidType, Deserialize, Serialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigError {
    /// Caller is not a controller of this canister.
    Unauthorized,
    /// `max_blob_bytes` must be in `1..=MAX_BLOB_BYTES_LIMIT`.
    InvalidMaxBlobBytes,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct StoredMeta {
    pub(crate) config: Config,
    pub(crate) stats: Stats,
}

impl StoredMeta {
    fn encode(&self) -> [u8; STORED_META_BYTES] {
        let mut buf = [0u8; STORED_META_BYTES];
        buf[0] = STORED_META_VERSION;
        buf[1..5].copy_from_slice(&self.config.max_blob_bytes.to_le_bytes());
        buf[5..21].copy_from_slice(&self.config.base_fee_cycles.to_le_bytes());
        buf[21..37].copy_from_slice(&self.config.cycles_per_byte.to_le_bytes());
        buf[37..45].copy_from_slice(&self.stats.blob_count.to_le_bytes());
        buf[45..53].copy_from_slice(&self.stats.total_bytes.to_le_bytes());
        buf
    }
}

impl Storable for StoredMeta {
    fn to_bytes(&self) -> Cow<'_, [u8]> {
        Cow::Owned(self.encode().to_vec())
    }

    fn into_bytes(self) -> Vec<u8> {
        self.encode().to_vec()
    }

    fn from_bytes(bytes: Cow<'_, [u8]>) -> Self {
        assert_eq!(
            bytes.len(),
            STORED_META_BYTES,
            "StoredMeta must be {STORED_META_BYTES} bytes, got {}",
            bytes.len()
        );
        assert_eq!(
            bytes[0], STORED_META_VERSION,
            "unsupported StoredMeta version: {}",
            bytes[0]
        );
        let max_blob_bytes = u32::from_le_bytes(bytes[1..5].try_into().unwrap());
        let base_fee_cycles = u128::from_le_bytes(bytes[5..21].try_into().unwrap());
        let cycles_per_byte = u128::from_le_bytes(bytes[21..37].try_into().unwrap());
        let blob_count = u64::from_le_bytes(bytes[37..45].try_into().unwrap());
        let total_bytes = u64::from_le_bytes(bytes[45..53].try_into().unwrap());
        Self {
            config: Config {
                max_blob_bytes,
                base_fee_cycles,
                cycles_per_byte,
            },
            stats: Stats {
                blob_count,
                total_bytes,
            },
        }
    }

    const BOUND: Bound = Bound::Bounded {
        max_size: STORED_META_BYTES as u32,
        is_fixed_size: true,
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stored_meta_round_trips_with_fixed_53_byte_encoding() {
        let meta = StoredMeta {
            config: Config {
                max_blob_bytes: 123_456,
                base_fee_cycles: 999_000_000_001,
                cycles_per_byte: 42_000,
            },
            stats: Stats {
                blob_count: 77,
                total_bytes: 9_876_543,
            },
        };
        let bytes = meta.to_bytes();
        assert_eq!(bytes.len(), 53);
        assert_eq!(bytes[0], 1);
        assert_eq!(meta.into_bytes(), bytes.as_ref());
        assert_eq!(StoredMeta::from_bytes(bytes), meta);
    }

    #[test]
    #[should_panic(expected = "unsupported StoredMeta version")]
    fn stored_meta_rejects_unknown_version() {
        let mut bytes = StoredMeta::default().into_bytes();
        bytes[0] = 2;
        let _ = StoredMeta::from_bytes(Cow::Owned(bytes));
    }

    #[test]
    #[should_panic(expected = "StoredMeta must be 53 bytes")]
    fn stored_meta_rejects_wrong_length() {
        let _ = StoredMeta::from_bytes(Cow::Owned(vec![1u8; 52]));
    }

    #[test]
    fn max_blob_bytes_limit_fits_in_candid_query_reply_limit() {
        const ICP_MAX_QUERY_RESPONSE_BYTES: usize = 3 * 1024 * 1024;
        let encoded = candid::encode_one(Some(serde_bytes::ByteBuf::from(vec![
            0u8;
            MAX_BLOB_BYTES_LIMIT
                as usize
        ])))
        .expect("encode max-size get reply");
        assert!(
            encoded.len() <= ICP_MAX_QUERY_RESPONSE_BYTES,
            "Candid get reply {} bytes exceeds 3 MiB limit",
            encoded.len()
        );
    }
}

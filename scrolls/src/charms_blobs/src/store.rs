use crate::types::{
    Config, ConfigError, ConfigUpdate, MAX_BLOB_BYTES_LIMIT, PutError, Stats, StoredMeta,
};
use ic_stable_structures::{Memory, StableBTreeMap, StableCell, memory_manager::MemoryId};

pub const META_MEMORY_ID: MemoryId = MemoryId::new(0);

pub const BLOBS_MEMORY_ID: MemoryId = MemoryId::new(1);

pub struct BlobStore<M: Memory> {
    meta: StableCell<StoredMeta, M>,
    blobs: StableBTreeMap<[u8; 32], Vec<u8>, M>,
}

impl<M: Memory> BlobStore<M> {
    pub fn init(meta_mem: M, blobs_mem: M) -> Self {
        Self {
            meta: StableCell::init(meta_mem, StoredMeta::default()),
            blobs: StableBTreeMap::init(blobs_mem),
        }
    }

    pub fn apply_config_update(&mut self, patch: ConfigUpdate) -> Result<Config, ConfigError> {
        let current = *self.meta.get();
        let next = Config {
            max_blob_bytes: patch
                .max_blob_bytes
                .unwrap_or(current.config.max_blob_bytes),
            base_fee_cycles: patch
                .base_fee_cycles
                .unwrap_or(current.config.base_fee_cycles),
            cycles_per_byte: patch
                .cycles_per_byte
                .unwrap_or(current.config.cycles_per_byte),
        };
        if next.max_blob_bytes == 0 || next.max_blob_bytes > MAX_BLOB_BYTES_LIMIT {
            return Err(ConfigError::InvalidMaxBlobBytes);
        }
        self.meta.set(StoredMeta {
            config: next,
            stats: current.stats,
        });
        Ok(next)
    }

    pub fn config(&self) -> Config {
        self.meta.get().config
    }

    pub fn stats(&self) -> Stats {
        self.meta.get().stats
    }

    pub fn get(&self, hash: &[u8; 32]) -> Option<Vec<u8>> {
        self.blobs.get(hash)
    }

    pub fn has(&self, hash: &[u8; 32]) -> bool {
        self.blobs.contains_key(hash)
    }

    pub fn put<F>(
        &mut self,
        blob: Vec<u8>,
        available_cycles: u128,
        accept_cycles: F,
    ) -> Result<[u8; 32], PutError>
    where
        F: FnOnce(u128) -> u128,
    {
        if blob.is_empty() {
            return Err(PutError::EmptyBlob);
        }

        let meta = *self.meta.get();
        let config = meta.config;
        let len = blob.len();
        if len > config.max_blob_bytes as usize {
            return Err(PutError::BlobTooLarge {
                size: len as u64,
                max_bytes: u64::from(config.max_blob_bytes),
            });
        }

        if available_cycles < config.base_fee_cycles {
            return Err(PutError::InsufficientCycles {
                required: config.base_fee_cycles,
                available: available_cycles,
            });
        }

        let hash = *blake3::hash(&blob).as_bytes();
        if self.blobs.contains_key(&hash) {
            charge_cycles(config.base_fee_cycles, available_cycles, accept_cycles)?;
            return Ok(hash);
        }

        let storage_fee = (len as u128)
            .checked_mul(config.cycles_per_byte)
            .ok_or(PutError::FeeOverflow)?;
        let required = config
            .base_fee_cycles
            .checked_add(storage_fee)
            .ok_or(PutError::FeeOverflow)?;
        charge_cycles(required, available_cycles, accept_cycles)?;

        self.blobs.insert(hash, blob);
        let stats = Stats {
            blob_count: meta.stats.blob_count.saturating_add(1),
            total_bytes: meta.stats.total_bytes.saturating_add(len as u64),
        };
        self.meta.set(StoredMeta { config, stats });
        Ok(hash)
    }
}

fn charge_cycles<F>(
    required: u128,
    available_cycles: u128,
    accept_cycles: F,
) -> Result<(), PutError>
where
    F: FnOnce(u128) -> u128,
{
    if available_cycles < required {
        return Err(PutError::InsufficientCycles {
            required,
            available: available_cycles,
        });
    }
    if required > 0 {
        let accepted = accept_cycles(required);
        if accepted < required {
            return Err(PutError::InsufficientCycles {
                required,
                available: accepted,
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{DEFAULT_BASE_FEE_CYCLES, DEFAULT_CYCLES_PER_BYTE, DEFAULT_MAX_BLOB_BYTES};
    use ic_stable_structures::{
        VectorMemory,
        memory_manager::{MemoryManager, VirtualMemory},
    };

    fn new_store() -> (
        MemoryManager<VectorMemory>,
        BlobStore<VirtualMemory<VectorMemory>>,
    ) {
        let mm = MemoryManager::init(VectorMemory::default());
        let store = BlobStore::init(mm.get(META_MEMORY_ID), mm.get(BLOBS_MEMORY_ID));
        (mm, store)
    }

    #[test]
    fn put_new_blob_hashes_charges_exact_fee_and_updates_stats() {
        let (_mm, mut store) = new_store();
        let payload = b"hello charms blobs".to_vec();
        let expected_hash = *blake3::hash(&payload).as_bytes();
        let expected_fee =
            DEFAULT_BASE_FEE_CYCLES + (payload.len() as u128) * DEFAULT_CYCLES_PER_BYTE;
        let attached = expected_fee + 123_456;

        let mut accepted = 0u128;
        let hash = store
            .put(payload.clone(), attached, |amount| {
                accepted = amount;
                amount
            })
            .unwrap();

        assert_eq!(hash, expected_hash);
        assert_eq!(accepted, expected_fee);
        assert!(store.has(&hash));
        assert_eq!(store.get(&hash), Some(payload.clone()));
        assert_eq!(
            store.stats(),
            Stats {
                blob_count: 1,
                total_bytes: payload.len() as u64,
            }
        );
    }

    #[test]
    fn put_rejects_insufficient_cycles_without_accepting() {
        let (_mm, mut store) = new_store();
        let payload = b"abc".to_vec();
        let required = DEFAULT_BASE_FEE_CYCLES + 3 * DEFAULT_CYCLES_PER_BYTE;
        let mut called = false;

        let err = store
            .put(payload.clone(), required - 1, |amount| {
                called = true;
                amount
            })
            .unwrap_err();

        assert_eq!(
            err,
            PutError::InsufficientCycles {
                required,
                available: required - 1,
            }
        );
        assert!(!called);
        assert!(!store.has(blake3::hash(&payload).as_bytes()));
        assert_eq!(store.stats(), Stats::default());
    }

    #[test]
    fn put_rejects_below_base_fee_without_accepting_cycles() {
        let (_mm, mut store) = new_store();
        let payload = b"not enough for base fee".to_vec();
        let mut called = false;

        let err = store
            .put(payload.clone(), 0, |amount| {
                called = true;
                amount
            })
            .unwrap_err();

        assert_eq!(
            err,
            PutError::InsufficientCycles {
                required: DEFAULT_BASE_FEE_CYCLES,
                available: 0,
            }
        );
        assert!(!called);
        assert!(!store.has(blake3::hash(&payload).as_bytes()));
        assert_eq!(store.stats(), Stats::default());
    }

    #[test]
    fn put_rejects_when_accept_callback_returns_less_than_required() {
        let (_mm, mut store) = new_store();
        let payload = b"abc".to_vec();
        let required = DEFAULT_BASE_FEE_CYCLES + 3 * DEFAULT_CYCLES_PER_BYTE;

        let err = store
            .put(payload.clone(), required, |_| required - 1)
            .unwrap_err();
        assert_eq!(
            err,
            PutError::InsufficientCycles {
                required,
                available: required - 1,
            }
        );
        assert!(!store.has(blake3::hash(&payload).as_bytes()));
        assert_eq!(store.stats(), Stats::default());
    }

    #[test]
    fn duplicate_put_is_idempotent_and_charges_only_base_fee() {
        let (_mm, mut store) = new_store();
        let payload = vec![0xAB; 100];
        let full_fee = DEFAULT_BASE_FEE_CYCLES + 100 * DEFAULT_CYCLES_PER_BYTE;
        let hash = store.put(payload.clone(), full_fee, |a| a).unwrap();

        let mut called = false;
        let err = store
            .put(payload.clone(), DEFAULT_BASE_FEE_CYCLES - 1, |a| {
                called = true;
                a
            })
            .unwrap_err();
        assert_eq!(
            err,
            PutError::InsufficientCycles {
                required: DEFAULT_BASE_FEE_CYCLES,
                available: DEFAULT_BASE_FEE_CYCLES - 1,
            }
        );
        assert!(!called);

        let mut accepted = 0u128;
        let hash2 = store
            .put(payload.clone(), full_fee, |a| {
                accepted = a;
                a
            })
            .unwrap();
        assert_eq!(hash2, hash);
        assert_eq!(accepted, DEFAULT_BASE_FEE_CYCLES);
        assert_eq!(store.get(&hash), Some(payload));
        assert_eq!(
            store.stats(),
            Stats {
                blob_count: 1,
                total_bytes: 100,
            }
        );
    }

    #[test]
    fn zero_fee_config_succeeds_without_calling_accept() {
        let (_mm, mut store) = new_store();
        store
            .apply_config_update(ConfigUpdate {
                base_fee_cycles: Some(0),
                cycles_per_byte: Some(0),
                ..Default::default()
            })
            .unwrap();
        let mut called = false;
        let hash = store
            .put(b"free".to_vec(), 0, |a| {
                called = true;
                a
            })
            .unwrap();
        assert!(!called);
        assert!(store.has(&hash));
    }

    #[test]
    fn empty_blob_is_rejected_without_accepting_cycles() {
        let (_mm, mut store) = new_store();
        let mut called = false;
        let err = store
            .put(Vec::new(), u128::MAX, |a| {
                called = true;
                a
            })
            .unwrap_err();
        assert_eq!(err, PutError::EmptyBlob);
        assert!(!called);
        assert_eq!(store.stats(), Stats::default());
    }

    #[test]
    fn oversized_blob_is_rejected_without_accepting_cycles() {
        let (_mm, mut store) = new_store();
        store
            .apply_config_update(ConfigUpdate {
                max_blob_bytes: Some(8),
                ..Default::default()
            })
            .unwrap();

        let mut called = false;
        let err = store
            .put(vec![1u8; 9], u128::MAX, |a| {
                called = true;
                a
            })
            .unwrap_err();
        assert_eq!(
            err,
            PutError::BlobTooLarge {
                size: 9,
                max_bytes: 8,
            }
        );
        assert!(!called);
        assert_eq!(store.stats(), Stats::default());
    }

    #[test]
    fn fee_overflow_is_rejected_without_accepting_cycles() {
        let (_mm, mut store) = new_store();

        store
            .apply_config_update(ConfigUpdate {
                base_fee_cycles: Some(0),
                cycles_per_byte: Some(u128::MAX),
                ..Default::default()
            })
            .unwrap();
        let mut called = false;
        let err = store
            .put(vec![1u8; 2], u128::MAX, |a| {
                called = true;
                a
            })
            .unwrap_err();
        assert_eq!(err, PutError::FeeOverflow);
        assert!(!called);

        store
            .apply_config_update(ConfigUpdate {
                base_fee_cycles: Some(u128::MAX),
                cycles_per_byte: Some(1),
                ..Default::default()
            })
            .unwrap();
        let err = store
            .put(vec![1u8; 1], u128::MAX, |a| {
                called = true;
                a
            })
            .unwrap_err();
        assert_eq!(err, PutError::FeeOverflow);
        assert!(!called);
    }

    #[test]
    fn get_and_has_report_present_and_absent_hashes() {
        let (_mm, mut store) = new_store();
        let missing = [0x11u8; 32];
        assert!(!store.has(&missing));
        assert_eq!(store.get(&missing), None);

        let payload = b"present".to_vec();
        let hash = store.put(payload.clone(), u128::MAX, |a| a).unwrap();
        assert!(store.has(&hash));
        assert_eq!(store.get(&hash), Some(payload));
        assert!(!store.has(&missing));
    }

    #[test]
    fn apply_config_update_merges_validates_and_preserves_stats() {
        let (_mm, mut store) = new_store();
        assert_eq!(
            store.config(),
            Config {
                max_blob_bytes: DEFAULT_MAX_BLOB_BYTES,
                base_fee_cycles: DEFAULT_BASE_FEE_CYCLES,
                cycles_per_byte: DEFAULT_CYCLES_PER_BYTE,
            }
        );

        store.put(b"12345".to_vec(), u128::MAX, |a| a).unwrap();
        let expected_stats = Stats {
            blob_count: 1,
            total_bytes: 5,
        };

        let updated = store
            .apply_config_update(ConfigUpdate {
                max_blob_bytes: Some(1024),
                base_fee_cycles: None,
                cycles_per_byte: None,
            })
            .unwrap();
        assert_eq!(updated.max_blob_bytes, 1024);
        assert_eq!(updated.base_fee_cycles, DEFAULT_BASE_FEE_CYCLES);
        assert_eq!(updated.cycles_per_byte, DEFAULT_CYCLES_PER_BYTE);
        assert_eq!(store.stats(), expected_stats);

        let updated_all = store
            .apply_config_update(ConfigUpdate {
                max_blob_bytes: Some(4096),
                base_fee_cycles: Some(10),
                cycles_per_byte: Some(20),
            })
            .unwrap();
        assert_eq!(
            updated_all,
            Config {
                max_blob_bytes: 4096,
                base_fee_cycles: 10,
                cycles_per_byte: 20,
            }
        );
        assert_eq!(store.stats(), expected_stats);

        let err = store
            .apply_config_update(ConfigUpdate {
                max_blob_bytes: Some(0),
                ..Default::default()
            })
            .unwrap_err();
        assert_eq!(err, ConfigError::InvalidMaxBlobBytes);
        assert_eq!(store.config(), updated_all);
        assert_eq!(store.stats(), expected_stats);

        let err_too_high = store
            .apply_config_update(ConfigUpdate {
                max_blob_bytes: Some(MAX_BLOB_BYTES_LIMIT + 1),
                ..Default::default()
            })
            .unwrap_err();
        assert_eq!(err_too_high, ConfigError::InvalidMaxBlobBytes);
        assert_eq!(store.config(), updated_all);
        assert_eq!(store.stats(), expected_stats);

        let at_cap = store
            .apply_config_update(ConfigUpdate {
                max_blob_bytes: Some(MAX_BLOB_BYTES_LIMIT),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(at_cap.max_blob_bytes, MAX_BLOB_BYTES_LIMIT);
        assert_eq!(store.stats(), expected_stats);
    }

    #[test]
    fn stable_memory_persists_blobs_config_and_stats_across_reinit() {
        let backing = VectorMemory::default();
        let payload = b"survives upgrade".to_vec();
        let hash = {
            let mm = MemoryManager::init(backing.clone());
            let mut store = BlobStore::init(mm.get(META_MEMORY_ID), mm.get(BLOBS_MEMORY_ID));
            store
                .apply_config_update(ConfigUpdate {
                    max_blob_bytes: Some(512),
                    base_fee_cycles: Some(100),
                    cycles_per_byte: Some(5),
                })
                .unwrap();
            store.put(payload.clone(), 1_000, |a| a).unwrap()
        };

        let mm = MemoryManager::init(backing);
        let restored = BlobStore::init(mm.get(META_MEMORY_ID), mm.get(BLOBS_MEMORY_ID));
        assert_eq!(
            restored.config(),
            Config {
                max_blob_bytes: 512,
                base_fee_cycles: 100,
                cycles_per_byte: 5,
            }
        );
        assert_eq!(
            restored.stats(),
            Stats {
                blob_count: 1,
                total_bytes: payload.len() as u64,
            }
        );
        assert!(restored.has(&hash));
        assert_eq!(restored.get(&hash), Some(payload));
    }
}

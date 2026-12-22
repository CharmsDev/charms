//! Stable storage for the write-once hedge secret, vetKD key name, and cached public key.

use std::cell::RefCell;

use candid::CandidType;
use ic_stable_structures::{
    DefaultMemoryImpl, Memory,
    memory_manager::{MemoryId, MemoryManager, VirtualMemory},
};
use serde::Deserialize;
use teevm_hedge::{
    PROVISIONED_TAG, RecordBytes, SECRET_LEN, UNSET_TAG, canister::HedgeSlot,
    falcon::PUBLIC_KEY_LEN,
};
use zeroize::Zeroizing;

use crate::crypto::{DEFAULT_VETKD_KEY_NAME, validate_vetkd_key_name};

const HEDGE_MEMORY_ID: MemoryId = MemoryId::new(0);
const VETKD_KEY_NAME_MEMORY_ID: MemoryId = MemoryId::new(1);
const CACHED_PUBLIC_KEY_MEMORY_ID: MemoryId = MemoryId::new(2);

/// First `MemoryId` available for canister-specific stable structures.
///
/// `MemoryId(0..=2)` are reserved by [`StableHedgeStore`].
pub const FIRST_APP_MEMORY_ID: u8 = 3;

const WASM_PAGE_SIZE: u64 = 65_536;

/// Optional canister init / post-upgrade arguments configuring the vetKD key name.
#[derive(CandidType, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct InitArgs {
    /// Override for the ICP vetKD key name (defaults to [`DEFAULT_VETKD_KEY_NAME`]).
    pub vetkd_key_name: Option<String>,
}

/// Stable cache record binding a derived Falcon-1024 public key to `(check_value(S), vetkd_key_name)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CachedPublicKey {
    /// `teevm_hedge::check_value(S)` for the provisioned hedge secret.
    pub check_value: [u8; 32],
    /// vetKD key name used to derive this public key.
    pub vetkd_key_name: String,
    /// 1,793-byte Falcon-1024 verifying key.
    pub public_key: Vec<u8>,
}

impl CachedPublicKey {
    /// Encodes as `check_value(32) || u32_be(key_name_len) || key_name_utf8 || u32_be(pk_len) || pk`.
    pub fn encode(&self) -> Vec<u8> {
        let name_bytes = self.vetkd_key_name.as_bytes();
        let name_len = u32::try_from(name_bytes.len()).expect("vetkd_key_name fits in u32");
        let pk_len = u32::try_from(self.public_key.len()).expect("public_key fits in u32");
        let mut out = Vec::with_capacity(32 + 4 + name_bytes.len() + 4 + self.public_key.len());
        out.extend_from_slice(&self.check_value);
        out.extend_from_slice(&name_len.to_be_bytes());
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(&pk_len.to_be_bytes());
        out.extend_from_slice(&self.public_key);
        out
    }

    /// Decodes a binary record, rejecting wrong public-key lengths, invalid UTF-8, or trailing bytes.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let (cv_bytes, rest) = bytes.split_at_checked(32)?;
        let check_value: [u8; 32] = cv_bytes.try_into().ok()?;

        let (name_len_bytes, rest) = rest.split_at_checked(4)?;
        let name_len = u32::from_be_bytes(name_len_bytes.try_into().ok()?) as usize;
        let (name_bytes, rest) = rest.split_at_checked(name_len)?;
        let vetkd_key_name = std::str::from_utf8(name_bytes).ok()?.to_string();

        let (pk_len_bytes, rest) = rest.split_at_checked(4)?;
        let pk_len = u32::from_be_bytes(pk_len_bytes.try_into().ok()?) as usize;
        if pk_len != PUBLIC_KEY_LEN {
            return None;
        }
        let (pk_bytes, trailing) = rest.split_at_checked(pk_len)?;
        if !trailing.is_empty() {
            return None;
        }

        Some(Self {
            check_value,
            vetkd_key_name,
            public_key: pk_bytes.to_vec(),
        })
    }

    /// Returns the public key only when `check_value`, `vetkd_key_name`, and key length all match.
    pub fn matches(&self, check_value: &[u8; 32], vetkd_key_name: &str) -> Option<&[u8]> {
        if self.check_value == *check_value
            && self.vetkd_key_name == vetkd_key_name
            && self.public_key.len() == PUBLIC_KEY_LEN
        {
            Some(&self.public_key)
        } else {
            None
        }
    }
}

/// Storage abstraction combining the write-once `HedgeSlot` with a stable public-key cache.
pub trait FinalityHedgeStore: HedgeSlot {
    /// Loads the cached Falcon-1024 public key record, if present and valid.
    fn load_cached_public_key(&self) -> Option<CachedPublicKey>;

    /// Persists a `CachedPublicKey` record.
    fn store_cached_public_key(&self, cached: &CachedPublicKey) -> Result<(), String>;

    /// Clears any persisted `CachedPublicKey` record.
    fn clear_cached_public_key(&self) -> Result<(), String>;
}

thread_local! {
    static MEMORY_MANAGER: RefCell<MemoryManager<DefaultMemoryImpl>> =
        RefCell::new(MemoryManager::init(DefaultMemoryImpl::default()));
}

fn with_memory<R>(id: MemoryId, f: impl FnOnce(VirtualMemory<DefaultMemoryImpl>) -> R) -> R {
    MEMORY_MANAGER.with(|manager| f(manager.borrow().get(id)))
}

/// Returns a `VirtualMemory` region from the shared canister `MemoryManager`.
///
/// Panics if `id < MemoryId::new(FIRST_APP_MEMORY_ID)` so canister state cannot collide with
/// [`StableHedgeStore`]'s reserved slots.
pub fn app_memory(id: MemoryId) -> VirtualMemory<DefaultMemoryImpl> {
    assert!(
        id >= MemoryId::new(FIRST_APP_MEMORY_ID),
        "MemoryId is reserved by StableHedgeStore (must be >= {FIRST_APP_MEMORY_ID})"
    );
    MEMORY_MANAGER.with(|manager| manager.borrow().get(id))
}

fn read_length_prefixed(mem: &VirtualMemory<DefaultMemoryImpl>) -> Option<Vec<u8>> {
    let total_bytes = mem.size().checked_mul(WASM_PAGE_SIZE)?;
    if total_bytes < 4 {
        return None;
    }
    let mut len_bytes = [0u8; 4];
    mem.read(0, &mut len_bytes);
    let len = u32::from_be_bytes(len_bytes) as usize;
    if len == 0 {
        return None;
    }
    let end = 4u64.checked_add(len as u64)?;
    if end > total_bytes {
        return None;
    }
    let mut buf = vec![0u8; len];
    mem.read(4, &mut buf);
    Some(buf)
}

fn write_length_prefixed(
    mem: &VirtualMemory<DefaultMemoryImpl>,
    payload: &[u8],
) -> Result<(), String> {
    let len = u32::try_from(payload.len())
        .map_err(|_| "stable storage payload exceeds u32 length".to_string())?;
    let total_bytes = 4u64
        .checked_add(payload.len() as u64)
        .ok_or_else(|| "stable storage payload length overflow".to_string())?;
    let needed_pages = total_bytes.div_ceil(WASM_PAGE_SIZE).max(1);
    let current_pages = mem.size();
    if current_pages < needed_pages && mem.grow(needed_pages - current_pages) < 0 {
        return Err("failed to grow stable memory".to_string());
    }
    mem.write(0, &len.to_be_bytes());
    if !payload.is_empty() {
        mem.write(4, payload);
    }
    Ok(())
}

fn clear_length_prefixed(mem: &VirtualMemory<DefaultMemoryImpl>) {
    if mem.size() > 0 {
        mem.write(0, &0u32.to_be_bytes());
    }
}

/// Stable-memory-backed hedge secret, vetKD key name, and public-key cache store.
///
/// Uses `MemoryId(0)` for raw `RecordBytes` (write-once `S`, never cached on the heap),
/// `MemoryId(1)` for `vetkd_key_name`, and `MemoryId(2)` for `CachedPublicKey`.
#[derive(Clone, Copy, Debug, Default)]
pub struct StableHedgeStore;

impl HedgeSlot for StableHedgeStore {
    fn read(&self) -> RecordBytes {
        with_memory(HEDGE_MEMORY_ID, |mem| {
            if mem.size() == 0 {
                return RecordBytes::unset();
            }
            let mut tag = [0u8; 1];
            mem.read(0, &mut tag);
            match tag[0] {
                UNSET_TAG => RecordBytes::unset(),
                PROVISIONED_TAG => {
                    let mut secret = Zeroizing::new([0u8; SECRET_LEN]);
                    mem.read(1, secret.as_mut());
                    RecordBytes::provisioned(&secret)
                }
                _ => panic!("stable memory holds a hedge record this canister encoded"),
            }
        })
    }

    fn write(&self, record: &RecordBytes) {
        with_memory(HEDGE_MEMORY_ID, |mem| {
            if mem.size() == 0 {
                assert!(
                    mem.grow(1) >= 0,
                    "failed to grow stable memory for hedge slot"
                );
            }
            mem.write(0, record.as_slice());
        });
    }
}

impl FinalityHedgeStore for StableHedgeStore {
    fn load_cached_public_key(&self) -> Option<CachedPublicKey> {
        with_memory(CACHED_PUBLIC_KEY_MEMORY_ID, |mem| {
            let bytes = read_length_prefixed(&mem)?;
            CachedPublicKey::decode(&bytes)
        })
    }

    fn store_cached_public_key(&self, cached: &CachedPublicKey) -> Result<(), String> {
        if cached.public_key.len() != PUBLIC_KEY_LEN {
            return Err(format!(
                "invalid Falcon-1024 public key length: expected {PUBLIC_KEY_LEN}, got {}",
                cached.public_key.len()
            ));
        }
        let encoded = cached.encode();
        with_memory(CACHED_PUBLIC_KEY_MEMORY_ID, |mem| {
            write_length_prefixed(&mem, &encoded)
        })
    }

    fn clear_cached_public_key(&self) -> Result<(), String> {
        with_memory(CACHED_PUBLIC_KEY_MEMORY_ID, |mem| {
            clear_length_prefixed(&mem);
        });
        Ok(())
    }
}

impl StableHedgeStore {
    /// Returns the configured vetKD key name, defaulting to [`DEFAULT_VETKD_KEY_NAME`].
    pub fn vetkd_key_name(&self) -> String {
        with_memory(VETKD_KEY_NAME_MEMORY_ID, |mem| {
            read_length_prefixed(&mem)
                .and_then(|bytes| String::from_utf8(bytes).ok())
                .filter(|name| validate_vetkd_key_name(name).is_ok())
                .unwrap_or_else(|| DEFAULT_VETKD_KEY_NAME.to_string())
        })
    }

    /// Validates and persists `vetkd_key_name`, clearing `CachedPublicKey` if the name changed.
    pub fn set_vetkd_key_name(&self, name: &str) -> Result<(), String> {
        let validated = validate_vetkd_key_name(name)?;
        let previous = self.vetkd_key_name();
        with_memory(VETKD_KEY_NAME_MEMORY_ID, |mem| {
            write_length_prefixed(&mem, validated.as_bytes())
        })?;
        if previous != validated {
            self.clear_cached_public_key()?;
        }
        Ok(())
    }

    /// Initializes the vetKD key name from optional canister `init` arguments.
    pub fn init(&self, args: Option<InitArgs>) -> Result<(), String> {
        let name = args
            .and_then(|a| a.vetkd_key_name)
            .unwrap_or_else(|| DEFAULT_VETKD_KEY_NAME.to_string());
        self.set_vetkd_key_name(&name)
    }

    /// Applies optional `post_upgrade` arguments, preserving the existing key name when omitted.
    pub fn post_upgrade(&self, args: Option<InitArgs>) -> Result<(), String> {
        if let Some(name) = args.and_then(|a| a.vetkd_key_name) {
            self.set_vetkd_key_name(&name)?;
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn reset_for_tests() {
        MEMORY_MANAGER.with(|manager| {
            *manager.borrow_mut() = MemoryManager::init(DefaultMemoryImpl::default());
        });
    }
}

#[cfg(test)]
mod tests {
    use candid::{Decode, Encode};
    use rand_chacha::{ChaCha20Rng, rand_core::SeedableRng};
    use teevm_hedge::canister::{is_ready, load};
    use teevm_hedge::{
        EphemeralProvisioningKey, PROVISION_CIPHERTEXT_LEN, PROVISION_PUBLIC_KEY_LEN, check_value,
        seal_provision,
    };

    use super::*;

    const SECRET: [u8; 32] = [0x11; 32];

    fn sample_cached(key_name: &str) -> CachedPublicKey {
        CachedPublicKey {
            check_value: check_value(&SECRET),
            vetkd_key_name: key_name.to_string(),
            public_key: vec![0x0a; PUBLIC_KEY_LEN],
        }
    }

    #[test]
    fn cached_public_key_roundtrips_and_enforces_strict_binding() {
        let cached = sample_cached("key_1");
        let encoded = cached.encode();
        let decoded = CachedPublicKey::decode(&encoded).unwrap();
        assert_eq!(decoded, cached);

        assert_eq!(
            decoded.matches(&cached.check_value, "key_1"),
            Some(cached.public_key.as_slice())
        );
        assert_eq!(decoded.matches(&[0xff; 32], "key_1"), None);
        assert_eq!(decoded.matches(&cached.check_value, "test_key_1"), None);

        let mut bad_pk_struct = cached.clone();
        bad_pk_struct.public_key.pop();
        assert_eq!(bad_pk_struct.matches(&cached.check_value, "key_1"), None);
        assert_eq!(CachedPublicKey::decode(&bad_pk_struct.encode()), None);

        let mut with_trailing = encoded.clone();
        with_trailing.push(0x00);
        assert_eq!(CachedPublicKey::decode(&with_trailing), None);

        let truncated = &encoded[..encoded.len() - 1];
        assert_eq!(CachedPublicKey::decode(truncated), None);
        assert_eq!(CachedPublicKey::decode(&encoded[..31]), None);
    }

    #[test]
    fn stable_hedge_store_roundtrips_secret_and_write_once_check() {
        StableHedgeStore::reset_for_tests();
        let store = StableHedgeStore;

        assert!(!is_ready(&store));
        assert!(load(&store).is_none());

        store.write(&RecordBytes::provisioned(&SECRET));
        assert!(is_ready(&store));
        let loaded = load(&store).unwrap();
        assert_eq!(loaded.as_bytes(), &SECRET);
        assert_eq!(loaded.check_value(), check_value(&SECRET));

        assert_eq!(
            teevm_hedge::accept(Some(loaded.as_bytes()), &SECRET),
            Ok(teevm_hedge::Accept::Already(loaded.as_bytes()))
        );
        assert_eq!(
            teevm_hedge::accept(Some(loaded.as_bytes()), &[0x22; 32]),
            Err(teevm_hedge::DifferentSecret)
        );
    }

    #[test]
    fn stable_hedge_store_key_name_lifecycle_and_cache_invalidation() {
        StableHedgeStore::reset_for_tests();
        let store = StableHedgeStore;

        assert_eq!(store.vetkd_key_name(), DEFAULT_VETKD_KEY_NAME);
        assert!(store.load_cached_public_key().is_none());

        store
            .init(Some(InitArgs {
                vetkd_key_name: Some("dfx_test_key".to_string()),
            }))
            .unwrap();
        assert_eq!(store.vetkd_key_name(), "dfx_test_key");

        let cached = sample_cached("dfx_test_key");
        store.store_cached_public_key(&cached).unwrap();
        assert_eq!(store.load_cached_public_key().unwrap(), cached);

        store.post_upgrade(None).unwrap();
        assert_eq!(store.vetkd_key_name(), "dfx_test_key");
        assert_eq!(store.load_cached_public_key().unwrap(), cached);

        store
            .post_upgrade(Some(InitArgs {
                vetkd_key_name: None,
            }))
            .unwrap();
        assert_eq!(store.vetkd_key_name(), "dfx_test_key");
        assert_eq!(store.load_cached_public_key().unwrap(), cached);

        store
            .post_upgrade(Some(InitArgs {
                vetkd_key_name: Some("dfx_test_key".to_string()),
            }))
            .unwrap();
        assert_eq!(store.load_cached_public_key().unwrap(), cached);

        assert!(
            store
                .post_upgrade(Some(InitArgs {
                    vetkd_key_name: Some("bad name".to_string()),
                }))
                .is_err()
        );
        assert_eq!(store.vetkd_key_name(), "dfx_test_key");
        assert_eq!(store.load_cached_public_key().unwrap(), cached);

        store
            .post_upgrade(Some(InitArgs {
                vetkd_key_name: Some("key_1".to_string()),
            }))
            .unwrap();
        assert_eq!(store.vetkd_key_name(), "key_1");
        assert!(store.load_cached_public_key().is_none());
    }

    #[test]
    fn init_args_candid_roundtrip() {
        for args in [
            InitArgs::default(),
            InitArgs {
                vetkd_key_name: Some("test_key_1".to_string()),
            },
        ] {
            let bytes = Encode!(&args).unwrap();
            assert_eq!(Decode!(&bytes, InitArgs).unwrap(), args);
        }
    }

    #[test]
    fn seal_provision_roundtrips_into_stable_hedge_store() {
        StableHedgeStore::reset_for_tests();
        let store = StableHedgeStore;
        let canister_id = [0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x07, 0x01, 0x01];
        let key = EphemeralProvisioningKey::from_seed(&[0x21; 32]);
        assert_eq!(key.public_key().len(), PROVISION_PUBLIC_KEY_LEN);

        let mut rng = ChaCha20Rng::from_seed([0x33; 32]);
        let sealed = seal_provision(key.public_key(), &canister_id, &SECRET, &mut rng).unwrap();
        assert_eq!(sealed.len(), PROVISION_CIPHERTEXT_LEN);

        let opened = key.open(&canister_id, &sealed).unwrap();
        store.write(&RecordBytes::provisioned(opened.as_bytes()));
        assert!(is_ready(&store));
        assert_eq!(load(&store).unwrap().as_bytes(), &SECRET);
    }

    #[test]
    fn app_memory_allocates_above_reserved_slots_without_touching_hedge() {
        StableHedgeStore::reset_for_tests();
        let store = StableHedgeStore;
        store.write(&RecordBytes::provisioned(&SECRET));

        let mem = app_memory(MemoryId::new(FIRST_APP_MEMORY_ID));
        assert!(mem.grow(1) >= 0);
        mem.write(0, b"header-tree-test");

        let mut buf = [0u8; 16];
        mem.read(0, &mut buf);
        assert_eq!(&buf, b"header-tree-test");
        assert_eq!(load(&store).unwrap().as_bytes(), &SECRET);
    }

    #[test]
    #[should_panic(expected = "reserved by StableHedgeStore")]
    fn app_memory_rejects_reserved_slot() {
        let _ = app_memory(MemoryId::new(FIRST_APP_MEMORY_ID - 1));
    }
}

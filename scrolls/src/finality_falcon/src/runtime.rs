//! Single-key zeroizing heap cache, concurrent-fetch guard, and canister signing runtime.

use std::cell::RefCell;
use std::future::Future;
use std::time::Duration;

use serde_bytes::ByteBuf;
use teevm_hedge::canister::{HedgeError, HedgeSlot, HedgeStatus};
use teevm_hedge::falcon::KeyPair;
use teevm_hedge::{CancelOnDrop, VetKdQuery};
use zeroize::Zeroizing;

use crate::crypto::{
    FinalityChain, VETKD_CONTEXT, VETKD_SEED_DOMAIN, derive_transport_seed, keypair_from_parts,
    sign_with_keypair,
};
use crate::storage::{CachedPublicKey, FinalityHedgeStore};

/// Candid result returned by a canister's `provisioning_key` endpoint.
pub type ProvisioningKeyResult = Result<ByteBuf, HedgeError>;

/// Candid result returned by a canister's `provision` endpoint.
pub type ProvisionResult = Result<HedgeStatus, HedgeError>;

/// Candid result returned by a canister's `hedge_status` endpoint.
pub type HedgeStatusResult = Result<HedgeStatus, HedgeError>;

/// Initial backoff delay for post-upgrade warmup retries.
pub const WARMUP_INITIAL_DELAY: Duration = Duration::from_secs(1);

/// Maximum backoff delay for post-upgrade warmup retries (1 hour).
pub const WARMUP_MAX_DELAY: Duration = Duration::from_secs(3600);

struct CachedHeapKey {
    check_value: [u8; 32],
    vetkd_key_name: String,
    keypair: KeyPair,
}

enum KeyState {
    Empty,
    Deriving,
    Ready(CachedHeapKey),
}

/// Manages the single hedged Falcon-1024 signing keypair on the canister heap.
///
/// The secret key is wrapped in `Zeroizing<Vec<u8>>` inside `KeyPair` and wiped on drop.
/// Only one derivation can run at a time; concurrent callers receive a retryable error while
/// `KeyState::Deriving` is active, and `CancelOnDrop` resets the state if a derivation fails or
/// is cancelled across an `await`.
pub struct FinalitySigner {
    key_state: RefCell<KeyState>,
    verification_key: RefCell<Option<(String, Vec<u8>)>>,
}

impl Default for FinalitySigner {
    fn default() -> Self {
        Self::new()
    }
}

impl FinalitySigner {
    /// Creates an empty signer with no cached keypair or vetKD verification key.
    pub const fn new() -> Self {
        Self {
            key_state: RefCell::new(KeyState::Empty),
            verification_key: RefCell::new(None),
        }
    }

    /// Returns `true` when the write-once hedge secret `S` has been provisioned in `store`.
    pub fn is_ready(store: &impl HedgeSlot) -> bool {
        teevm_hedge::canister::is_ready(store)
    }

    /// Returns an error unless the hedge secret `S` has been provisioned in `store`.
    pub fn require_ready(store: &impl HedgeSlot) -> Result<(), String> {
        if Self::is_ready(store) {
            Ok(())
        } else {
            Err("System error: hedge secret is not provisioned".to_string())
        }
    }

    /// Returns an error when `S` is unset or key derivation is currently in progress.
    pub fn require_signing_ready(&self, store: &impl HedgeSlot) -> Result<(), String> {
        Self::require_ready(store)?;
        if matches!(*self.key_state.borrow(), KeyState::Deriving) {
            return Err(
                "System error: finality key derivation already in progress; retry".to_string(),
            );
        }
        Ok(())
    }

    /// Delegates to `teevm_hedge::canister::provisioning_key` and wraps the key in `ByteBuf`.
    pub async fn provisioning_key() -> ProvisioningKeyResult {
        teevm_hedge::canister::provisioning_key()
            .await
            .map(ByteBuf::from)
    }

    /// Delegates to `teevm_hedge::canister::hedge_status`.
    pub fn hedge_status(store: &impl HedgeSlot) -> HedgeStatusResult {
        teevm_hedge::canister::hedge_status(store)
    }

    /// Commits the sealed hedge secret write-once, then immediately derives and caches `(sk, pk)`.
    ///
    /// `S` is persisted synchronously before any `.await`. If key derivation subsequently fails,
    /// `S` stays stored so `hedge_status` reports `Ready` and retrying recovers cleanly.
    pub async fn provision(
        &self,
        store: &impl FinalityHedgeStore,
        key_name: &str,
        chain: FinalityChain,
        sealed: &[u8],
    ) -> ProvisionResult {
        let status = teevm_hedge::canister::provision(store, sealed)?;
        self.ensure_keypair(store, key_name, chain)
            .await
            .map_err(|e| {
                HedgeError::InvalidArgument(format!(
                    "hedge secret stored, key derivation failed: {e}"
                ))
            })?;
        Ok(status)
    }

    /// Serves the Falcon-1024 public key synchronously from heap or stable cache without vetKD.
    pub fn public_key_query(
        &self,
        store: &impl FinalityHedgeStore,
        key_name: &str,
    ) -> Result<Vec<u8>, String> {
        let secret = teevm_hedge::canister::load(store)
            .ok_or_else(|| "System error: hedge secret is not provisioned".to_string())?;
        let cv = secret.check_value();
        drop(secret);

        if let KeyState::Ready(cached) = &*self.key_state.borrow()
            && cached.check_value == cv
            && cached.vetkd_key_name == key_name
        {
            return Ok(cached.keypair.public_key.clone());
        }

        if let Some(cached) = store.load_cached_public_key()
            && let Some(pk) = cached.matches(&cv, key_name)
        {
            return Ok(pk.to_vec());
        }

        Err("System error: finality public key is not initialized".to_string())
    }

    /// Returns `true` when `S` is provisioned and the heap cache matches `(check_value(S), key_name)`.
    pub fn has_cached_keypair(&self, store: &impl HedgeSlot, key_name: &str) -> bool {
        let Some(secret) = teevm_hedge::canister::load(store) else {
            return false;
        };
        let cv = secret.check_value();
        drop(secret);

        matches!(
            &*self.key_state.borrow(),
            KeyState::Ready(cached)
                if cached.check_value == cv && cached.vetkd_key_name == key_name
        )
    }

    /// Drops any heap-cached keypair (zeroizing `secret_key`) and clears the vetKD verification key.
    pub fn clear_heap_cache(&self) {
        let mut state = self.key_state.borrow_mut();
        if !matches!(*state, KeyState::Deriving) {
            *state = KeyState::Empty;
        }
        *self.verification_key.borrow_mut() = None;
    }

    /// Ensures the hedged Falcon-1024 keypair is cached on the heap and its public key is in stable
    /// storage, returning the 1,793-byte public key.
    pub async fn ensure_keypair(
        &self,
        store: &impl FinalityHedgeStore,
        key_name: &str,
        chain: FinalityChain,
    ) -> Result<Vec<u8>, String> {
        self.ensure_keypair_with(store, key_name, || async {
            let vk = self.fetch_or_cached_verification_key(key_name).await?;
            let raw = teevm_hedge::raw_rand_32()
                .await
                .map_err(|e| format!("System error: {e}"))?;
            let transport_seed = derive_transport_seed(&raw);
            drop(raw);
            let vetkey = teevm_hedge::fetch_vetkey(
                VetKdQuery {
                    key_name,
                    context: VETKD_CONTEXT,
                    input: chain.vetkd_input(),
                },
                transport_seed,
                &vk,
            )
            .await
            .map_err(|e| format!("System error: {e}"))?;
            let seed0 = teevm_hedge::symmetric_key(&vetkey, VETKD_SEED_DOMAIN);
            drop(vetkey);
            Ok(seed0)
        })
        .await
    }

    /// Signs a 32-byte finality message digest using the heap-cached keypair and fresh `raw_rand`.
    pub async fn sign(
        &self,
        store: &impl FinalityHedgeStore,
        key_name: &str,
        chain: FinalityChain,
        message: &[u8; 32],
    ) -> Result<Vec<u8>, String> {
        self.ensure_keypair(store, key_name, chain).await?;
        let raw_rand = teevm_hedge::raw_rand_32()
            .await
            .map_err(|e| format!("System error: {e}"))?;
        self.sign_cached(key_name, message, &raw_rand)
    }

    fn cancel_deriving(&self) {
        let mut state = self.key_state.borrow_mut();
        if matches!(*state, KeyState::Deriving) {
            *state = KeyState::Empty;
        }
    }

    async fn fetch_or_cached_verification_key(&self, key_name: &str) -> Result<Vec<u8>, String> {
        if let Some((cached_name, cached_vk)) = &*self.verification_key.borrow()
            && cached_name == key_name
        {
            return Ok(cached_vk.clone());
        }
        let vk = teevm_hedge::verification_key(key_name, VETKD_CONTEXT)
            .await
            .map_err(|e| format!("System error: {e}"))?;
        *self.verification_key.borrow_mut() = Some((key_name.to_string(), vk.clone()));
        Ok(vk)
    }

    async fn ensure_keypair_with<F, Fut>(
        &self,
        store: &impl FinalityHedgeStore,
        key_name: &str,
        fetch_seed0: F,
    ) -> Result<Vec<u8>, String>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<Zeroizing<[u8; 32]>, String>>,
    {
        let secret = teevm_hedge::canister::load(store)
            .ok_or_else(|| "System error: hedge secret is not provisioned".to_string())?;
        let cv = secret.check_value();
        drop(secret);

        let fast_path_pk = {
            let mut state = self.key_state.borrow_mut();
            match &*state {
                KeyState::Ready(cached)
                    if cached.check_value == cv && cached.vetkd_key_name == key_name =>
                {
                    Some(cached.keypair.public_key.clone())
                }
                KeyState::Deriving => {
                    return Err(
                        "System error: finality key derivation already in progress; retry"
                            .to_string(),
                    );
                }
                KeyState::Empty | KeyState::Ready(_) => {
                    *state = KeyState::Deriving;
                    None
                }
            }
        };

        if let Some(pk) = fast_path_pk {
            let stable_matches = store
                .load_cached_public_key()
                .is_some_and(|cached| cached.matches(&cv, key_name).is_some());
            if !stable_matches {
                store
                    .store_cached_public_key(&CachedPublicKey {
                        check_value: cv,
                        vetkd_key_name: key_name.to_string(),
                        public_key: pk.clone(),
                    })
                    .map_err(|e| format!("System error: {e}"))?;
            }
            return Ok(pk);
        }

        let _guard = CancelOnDrop::new(|| self.cancel_deriving());
        let seed0 = fetch_seed0().await?;

        let secret = teevm_hedge::canister::load(store)
            .ok_or_else(|| "System error: hedge secret is not provisioned".to_string())?;
        let cv = secret.check_value();
        let pair = keypair_from_parts(&seed0, secret.as_bytes());
        drop(seed0);
        drop(secret);

        let pk = pair.public_key.clone();
        store
            .store_cached_public_key(&CachedPublicKey {
                check_value: cv,
                vetkd_key_name: key_name.to_string(),
                public_key: pk.clone(),
            })
            .map_err(|e| format!("System error: {e}"))?;

        *self.key_state.borrow_mut() = KeyState::Ready(CachedHeapKey {
            check_value: cv,
            vetkd_key_name: key_name.to_string(),
            keypair: pair,
        });
        Ok(pk)
    }

    fn sign_cached(
        &self,
        key_name: &str,
        message: &[u8; 32],
        raw_rand: &[u8; 32],
    ) -> Result<Vec<u8>, String> {
        let state = self.key_state.borrow();
        let KeyState::Ready(cached) = &*state else {
            return Err("System error: finality signing key is not ready; retry".to_string());
        };
        if cached.vetkd_key_name != key_name {
            return Err("System error: finality signing key is not ready; retry".to_string());
        }
        sign_with_keypair(&cached.keypair, message, raw_rand)
            .map_err(|e| format!("System error: {e}"))
    }
}

/// Computes the next exponential backoff delay for post-upgrade warmup retries.
pub fn next_warmup_delay(current: Duration) -> Duration {
    if current.is_zero() {
        return WARMUP_INITIAL_DELAY;
    }
    current.saturating_mul(2).min(WARMUP_MAX_DELAY)
}

/// Schedules a post-upgrade warmup timer with exponential backoff up to [`WARMUP_MAX_DELAY`].
///
/// `try_warm` runs after `delay`. Return `Ok(())` when warmup succeeds or is unnecessary (for
/// example when `S` is not provisioned or the keypair is already cached) to stop retrying.
/// Return `Err(_)` to reschedule after [`next_warmup_delay`].
pub fn schedule_warmup<F, Fut>(delay: Duration, try_warm: F)
where
    F: Fn() -> Fut + 'static,
    Fut: Future<Output = Result<(), String>> + 'static,
{
    ic_cdk_timers::set_timer(delay, async move {
        if try_warm().await.is_err() {
            schedule_warmup(next_warmup_delay(delay), try_warm);
        }
    });
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::pin::pin;
    use std::rc::Rc;
    use std::task::{Context, Poll, Waker};

    use charms_client::finality::{bitcoin_finality_message, verify_falcon_finality};
    use teevm_hedge::{RecordBytes, check_value};

    use super::*;

    const SEED0: [u8; 32] = [0x11; 32];
    const SECRET: [u8; 32] = [0x22; 32];
    const RAW_RAND: [u8; 32] = [0x33; 32];

    struct MemoryStore {
        slot: RefCell<RecordBytes>,
        cached_pk: RefCell<Option<CachedPublicKey>>,
    }

    impl MemoryStore {
        fn new() -> Self {
            Self {
                slot: RefCell::new(RecordBytes::unset()),
                cached_pk: RefCell::new(None),
            }
        }
    }

    impl HedgeSlot for MemoryStore {
        fn read(&self) -> RecordBytes {
            self.slot.borrow().clone()
        }

        fn write(&self, record: &RecordBytes) {
            *self.slot.borrow_mut() = record.clone();
        }
    }

    impl FinalityHedgeStore for MemoryStore {
        fn load_cached_public_key(&self) -> Option<CachedPublicKey> {
            self.cached_pk.borrow().clone()
        }

        fn store_cached_public_key(&self, cached: &CachedPublicKey) -> Result<(), String> {
            *self.cached_pk.borrow_mut() = Some(cached.clone());
            Ok(())
        }

        fn clear_cached_public_key(&self) -> Result<(), String> {
            *self.cached_pk.borrow_mut() = None;
            Ok(())
        }
    }

    fn poll_once<F: Future>(future: F) -> Poll<F::Output> {
        let mut future = pin!(future);
        let mut cx = Context::from_waker(Waker::noop());
        future.as_mut().poll(&mut cx)
    }

    fn ready<F: Future>(future: F) -> F::Output {
        match poll_once(future) {
            Poll::Ready(out) => out,
            Poll::Pending => panic!("future was unexpectedly pending"),
        }
    }

    #[test]
    fn public_key_query_tracks_provision_stable_cache_and_heap_cache() {
        let store = MemoryStore::new();
        let signer = FinalitySigner::new();

        assert!(!FinalitySigner::is_ready(&store));
        assert!(FinalitySigner::require_ready(&store).is_err());
        assert_eq!(
            signer.public_key_query(&store, "key_1").unwrap_err(),
            "System error: hedge secret is not provisioned"
        );

        store.write(&RecordBytes::provisioned(&SECRET));
        assert!(FinalitySigner::is_ready(&store));
        assert!(FinalitySigner::require_ready(&store).is_ok());
        assert!(!signer.has_cached_keypair(&store, "key_1"));
        assert_eq!(
            signer.public_key_query(&store, "key_1").unwrap_err(),
            "System error: finality public key is not initialized"
        );

        let fetch_count = Cell::new(0usize);
        let pk = ready(signer.ensure_keypair_with(&store, "key_1", || {
            fetch_count.set(fetch_count.get() + 1);
            async { Ok(Zeroizing::new(SEED0)) }
        }))
        .unwrap();
        assert_eq!(fetch_count.get(), 1);
        assert!(signer.has_cached_keypair(&store, "key_1"));
        assert_eq!(signer.public_key_query(&store, "key_1").unwrap(), pk);

        let pk_again = ready(signer.ensure_keypair_with(&store, "key_1", || {
            fetch_count.set(fetch_count.get() + 1);
            async { Ok(Zeroizing::new([0x99; 32])) }
        }))
        .unwrap();
        assert_eq!(pk_again, pk);
        assert_eq!(fetch_count.get(), 1);

        let message = bitcoin_finality_message(&[0x44; 32], 840_000);
        let sig = signer.sign_cached("key_1", &message, &RAW_RAND).unwrap();
        assert!(verify_falcon_finality(Some(&pk), &message, &sig));

        signer.clear_heap_cache();
        assert!(!signer.has_cached_keypair(&store, "key_1"));
        assert_eq!(signer.public_key_query(&store, "key_1").unwrap(), pk);
        assert!(signer.public_key_query(&store, "other_key").is_err());

        store
            .store_cached_public_key(&CachedPublicKey {
                check_value: [0xff; 32],
                vetkd_key_name: "key_1".to_string(),
                public_key: pk.clone(),
            })
            .unwrap();
        assert!(signer.public_key_query(&store, "key_1").is_err());
        assert_ne!(check_value(&SECRET), [0xff; 32]);
    }

    #[test]
    fn concurrent_fetch_guard_and_cancel_on_drop_reset_state() {
        let store = MemoryStore::new();
        store.write(&RecordBytes::provisioned(&SECRET));
        let signer = Rc::new(FinalitySigner::new());

        {
            let pending = signer.ensure_keypair_with(
                &store,
                "key_1",
                std::future::pending::<Result<Zeroizing<[u8; 32]>, String>>,
            );
            let mut pinned = pin!(pending);
            let mut cx = Context::from_waker(Waker::noop());
            assert!(matches!(pinned.as_mut().poll(&mut cx), Poll::Pending));

            assert_eq!(
                signer.require_signing_ready(&store).unwrap_err(),
                "System error: finality key derivation already in progress; retry"
            );
            let err = ready(
                signer.ensure_keypair_with(&store, "key_1", || async { Ok(Zeroizing::new(SEED0)) }),
            )
            .unwrap_err();
            assert_eq!(
                err,
                "System error: finality key derivation already in progress; retry"
            );
        }

        let err = ready(signer.ensure_keypair_with(&store, "key_1", || async {
            Err("System error: transient vetKD failure".to_string())
        }))
        .unwrap_err();
        assert_eq!(err, "System error: transient vetKD failure");
        assert!(!signer.has_cached_keypair(&store, "key_1"));

        let pk = ready(
            signer.ensure_keypair_with(&store, "key_1", || async { Ok(Zeroizing::new(SEED0)) }),
        )
        .unwrap();
        assert!(signer.has_cached_keypair(&store, "key_1"));
        assert_eq!(signer.public_key_query(&store, "key_1").unwrap(), pk);

        let pk2 = ready(signer.ensure_keypair_with(&store, "test_key_1", || async {
            Ok(Zeroizing::new([0x55; 32]))
        }))
        .unwrap();
        assert_ne!(pk2, pk);
        assert!(!signer.has_cached_keypair(&store, "key_1"));
        assert!(signer.has_cached_keypair(&store, "test_key_1"));
        assert_eq!(signer.public_key_query(&store, "test_key_1").unwrap(), pk2);
    }

    #[test]
    fn warmup_backoff_doubles_and_clamps_at_one_hour() {
        assert_eq!(next_warmup_delay(Duration::ZERO), WARMUP_INITIAL_DELAY);
        assert_eq!(
            next_warmup_delay(Duration::from_secs(1)),
            Duration::from_secs(2)
        );
        assert_eq!(
            next_warmup_delay(Duration::from_secs(1800)),
            WARMUP_MAX_DELAY
        );
        assert_eq!(
            next_warmup_delay(Duration::from_secs(3000)),
            WARMUP_MAX_DELAY
        );
        assert_eq!(next_warmup_delay(WARMUP_MAX_DELAY), WARMUP_MAX_DELAY);
    }
}

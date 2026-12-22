//! Shared hedged Falcon-1024 signing library for Charms finality canisters.
//!
//! Wraps `teevm-hedge` with Charms finality domain separation, stable storage for the write-once
//! hedge secret and cached public key, and a single-key zeroizing heap cache so steady-state
//! finality certification signs without calling vetKD or regenerating keypairs per request.

#![warn(missing_docs)]

/// Charms finality domain constants and thin cryptographic wrappers over `teevm_hedge`.
pub mod crypto;
/// Single-key zeroizing heap cache, concurrent-fetch guard, and canister lifecycle helpers.
pub mod runtime;
/// Init arguments, public-key cache records, and `ic-stable-structures` backing storage.
pub mod storage;

pub use crypto::{
    DEFAULT_VETKD_KEY_NAME, FinalityChain, HEDGE_KDF_DOMAIN, SIGNING_AUX_DOMAIN,
    SIGNING_KDF_PREFIX, TRANSPORT_SEED_DOMAIN, VETKD_CONTEXT, VETKD_SEED_DOMAIN,
    derive_signing_aux, derive_transport_seed, hedge_seed, keypair_from_parts, sign_from_parts,
    sign_with_keypair, validate_vetkd_key_name,
};
pub use runtime::{
    FinalitySigner, HedgeStatusResult, ProvisionResult, ProvisioningKeyResult,
    WARMUP_INITIAL_DELAY, WARMUP_MAX_DELAY, next_warmup_delay, schedule_warmup,
};
pub use storage::{
    CachedPublicKey, FIRST_APP_MEMORY_ID, FinalityHedgeStore, InitArgs, StableHedgeStore,
    app_memory,
};
pub use teevm_hedge::canister::{HedgeError, HedgeSlot, HedgeState, HedgeStatus};
pub use teevm_hedge::falcon::{FalconError, IMPL_TAG, KeyPair, PUBLIC_KEY_LEN, SIGNATURE_LEN};
pub use teevm_hedge::{
    CancelOnDrop, PROVISION_CIPHERTEXT_LEN, PROVISION_PUBLIC_KEY_LEN, PROVISIONED_TAG, RecordBytes,
    SECRET_LEN, VetKdQuery, check_value, fetch_vetkey, kdf, raw_rand_32, seal_provision,
    symmetric_key, verification_key,
};

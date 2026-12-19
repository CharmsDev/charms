//! Charms v16 side of the teeVM v0 protocol (`teevm/teevm` at
//! `b86b027cda6114fe59963fe49247d9cebde2b90b`).
//!
//! Default features are pure Rust and build for `wasm32-wasip1` and `wasm32-unknown-unknown`:
//! signature schemes, Falcon-1024 and `public_keys` attestation verification, developer deploy
//! signing, and deployment pins. `candid` adds the canister wire types, `hpke` adds private-input
//! sealing, and `client` adds an authenticated ICP client.

#![warn(missing_docs)]

#[cfg(feature = "client")]
pub mod client;
pub mod crypto;
#[cfg(feature = "hpke")]
pub mod envelope;
mod error;
pub mod pins;
pub mod scheme;
pub mod types;

pub use error::TeeVmError;
pub use scheme::SignatureScheme;

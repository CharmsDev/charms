//! Harness for running the Charms v16 teeVM guests on the teeVM canister in PocketIC.
//!
//! The teeVM and ledger canister binaries come from the `TEEVM_WASM` and `TEEVM_LEDGER_WASM`
//! environment variables at test time, so this crate builds without a teeVM checkout. The guests
//! are compiled from this repository with deployment pins taken from the running canister.

#![warn(missing_docs)]

/// Building the teeVM guests and the Cardano validators from this repository.
pub mod guests;
/// Sealing the teeVM hedge secret to the canister's provisioning key.
pub mod hedge;
/// The teeVM canister and its credit ledger in PocketIC.
pub mod teevm;

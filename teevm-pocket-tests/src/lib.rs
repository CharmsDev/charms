//! Harness for running the Charms v16 teeVM guests on the teeVM canister in PocketIC.
//!
//! The teeVM and ledger canister binaries come from the `TEEVM_WASM` and `TEEVM_LEDGER_WASM`
//! environment variables at test time, so this crate builds without a teeVM checkout. The guests
//! are compiled from this repository with deployment pins taken from the running canister.

pub mod guests;
pub mod hedge;
pub mod teevm;

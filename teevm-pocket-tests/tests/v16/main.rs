//! Runs the six v16 teeVM guests and the Cardano stub on the teeVM canister in PocketIC, deployed
//! the way production deploys them, and measures each guest's instructions against the 40B cap.
//!
//! ```text
//! TEEVM_WASM=<teevm>/target/wasm32-unknown-unknown/release/teevm.wasm \
//! TEEVM_LEDGER_WASM=<teevm>/target/wasm32-unknown-unknown/release/teevm_ledger.wasm \
//!     cargo test --manifest-path teevm-pocket-tests/Cargo.toml -- --nocapture
//! ```
//!
//! Guests build for `wasm32-wasip1` into `$TEEVM_GUESTS_TARGET_DIR`, by default
//! `$TMPDIR/teevm-pocket-tests-guests`. `aiken` must be on `PATH` or in `~/.local/bin`.

mod fixtures;
mod flows;
mod world;

mod bootstrap;
mod budget;
mod cardano;
mod ethereum;
mod lifecycle;
mod metadata;
mod scrolls;
mod spell_checker;

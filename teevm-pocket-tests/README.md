# teevm-pocket-tests

Standalone tests that run the Charms v16 teeVM guests, and the Cardano stub, on the teeVM canister in PocketIC.

The crate builds without a teeVM checkout. Tests need the canister Wasm files:

```sh
TEEVM_WASM=<teevm>/target/wasm32-unknown-unknown/release/teevm.wasm \
TEEVM_LEDGER_WASM=<teevm>/target/wasm32-unknown-unknown/release/teevm_ledger.wasm \
    cargo test --locked --manifest-path teevm-pocket-tests/Cargo.toml
```

The guests compile from this repository. Deployment pins come from the running canister.

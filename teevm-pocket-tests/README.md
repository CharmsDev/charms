# teevm-pocket-tests

Standalone tests that run the Charms v16 teeVM guests, and the Cardano stub, on the teeVM canister in PocketIC.

The crate builds without a teeVM checkout. The suite builds the guests for `wasm32-wasip1` and runs `aiken build` on a copy of `cardano/`. Install the guest target, and put `aiken` on `PATH` or in `~/.local/bin`.

```sh
rustup target add wasm32-wasip1
```

Tests also need the canister Wasm files:

```sh
TEEVM_WASM=<teevm>/target/wasm32-unknown-unknown/release/teevm.wasm \
TEEVM_LEDGER_WASM=<teevm>/target/wasm32-unknown-unknown/release/teevm_ledger.wasm \
    cargo test --locked --manifest-path teevm-pocket-tests/Cargo.toml
```

The guests compile from this repository. Deployment pins come from the running canister.

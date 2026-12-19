# charms-lib

Library that extracts a spell from a chain transaction and verifies it. The crate builds as an `rlib` and as a `cdylib`. The `wasm` feature adds the JavaScript export `extractAndVerifySpell`.

Default features verify released v0 to v15 Groth16 proofs (`pre-v16-groth16`) and compile the Litecoin scrypt header-chain checker (`spv`). Pass `--no-default-features` to leave those checks out.

This crate does not prove spells. Proving is the `charms` CLI calling teeVM.

`build.rs` compiles in `SPELL_VK`, `V16_FALCON_PUBKEY`, and the other v16 deployment pins. Set them with `CHARMS_V16_PINS_FILE` or `CHARMS_V16_<FIELD>`. An unset pin fails closed.

## Rust

```toml
[dependencies]
charms-lib = "16.0.0"
```

Call `extract_and_verify_spell` with a `Tx`. Use `extract_and_verify_spell_with_pins` when you supply the spell VK and verification pins yourself.

## Wasm

From `charms-lib`, build the module and write the Node bindings the test loads:

```sh
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli
cargo build --release --locked --features wasm --target wasm32-unknown-unknown
wasm-bindgen --out-dir target/wasm-bindgen-nodejs --target nodejs ../target/wasm32-unknown-unknown/release/charms_lib.wasm
node test/extractAndVerifySpell.node.test.js
```

`test/extractAndVerifySpell.node.test.js` loads `charms-lib/target/wasm-bindgen-nodejs/charms_lib.js`.

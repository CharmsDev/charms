# charms-lib

Library that extracts a spell from a chain transaction and verifies it. The crate builds as an `rlib` and as a `cdylib`. The `wasm` feature adds the JavaScript export `extractAndVerifySpell`.

This crate does not prove spells. Proving is the `charms` CLI calling teeVM.

`build.rs` compiles in `SPELL_VK`, `V16_FALCON_PUBKEY`, and the other v16 deployment pins. Set them with `CHARMS_V16_PINS_FILE` or `CHARMS_V16_<FIELD>`. An unset pin fails closed.

## Rust

```toml
[dependencies]
charms-lib = "16.0.0"
```

Call `extract_and_verify_spell` with a `Tx`. Use `extract_and_verify_spell_with_pins` when you supply the spell VK and verification pins yourself.

## Wasm

From the repository root:

```sh
cargo check --locked --target wasm32-unknown-unknown -p charms-lib --no-default-features --features wasm
```

The Node test in `test/extractAndVerifySpell.node.test.js` loads the wasm-bindgen output at `charms-lib/target/wasm-bindgen-nodejs/charms_lib.js`.

# charms-app-runner

Runs Charms app contracts compiled to `wasm32-wasip1`. `AppRunner` loads a Wasm binary with wasmi, supplies a small WASI shim, and calls `app_contract`.

`AppRunner::new(count_cycles)` turns fuel metering on when `count_cycles` is true. `vk` returns the SHA-256 of a binary. `run` executes one app. `run_all` executes every app a spell names.

The runner checks immutable apps against `app.vk == SHA256(binary)`. For a versioned app it checks the binary hash against `VersionedApp::wasm_hash` and the BIP-340 `AppSignature`.

```toml
[dependencies]
charms-app-runner = "16.0.0"
```

The default `validate` feature asks wasmi to validate the module. Guest builds can turn it off.

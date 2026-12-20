# charms-cli

The `charms` command line. The crate builds as a `wasm32-wasip3` component whose entry is `wasi:cli/run@0.3.0`. `bin/charms` starts that component under Wasmtime 51.

`spell prove` reads an ICP identity PEM, opens a teeVM session, and calls the `charms` library. PEM parsing stays in this crate. The proving component takes raw Ed25519 or secp256k1 keys.

```sh
cargo build --locked --profile=test --target wasm32-wasip3 -p charms-cli --features component --example charms
./bin/charms --help
```

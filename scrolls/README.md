# scrolls

Internet Computer canisters for Charms. Version 16 uses the five finality canisters (`finality_bitcoin`, `finality_litecoin`, `finality_dogecoin`, `finality_cardano`, and `scrolls_ethereum`), `charms_blobs`, and `charms_metadata`. The pre-v16 signing canisters stay deployed for old outputs. Do not delete or upgrade them.

## Crates

- `finality_falcon` is the shared hedged Falcon-1024 signing library built on `teevm-hedge`.
- `finality_bitcoin`, `finality_litecoin`, and `finality_dogecoin` maintain checkpointed, retarget-validated proof-of-work header chains and sign hedged Falcon-1024 finality certificates (`finality_falcon`).
- `finality_cardano` certifies Cardano finality from a Mithril certificate chain covering both the target transaction (`T1`) and a confirming transaction (`T2`) referencing a regular output of `T1`, and signs hedged Falcon-1024 finality certificates (`finality_falcon`).
- `finality_pow` holds the unified canonical header-chain, retarget, AuxPoW, hybrid finality, and Merkle verification core shared by the proof-of-work canisters.
- `scrolls_ethereum` certifies Ethereum beam finality with a beacon light client and signs hedged Falcon-1024 finality certificates (`finality_falcon`).
- `charms_metadata` signs legacy CHIP-0020 token metadata.
- `charms_blobs` stores immutable BLAKE3 hash-indexed blobs in stable memory and serves them over Candid and the ICP HTTP gateway.
- `scrolls_bitcoin`, `scrolls_litecoin`, and `scrolls_cardano` are the pre-v16 signing canisters.
- `scrolls-api` is a Cloudflare Workers API in its own workspace.

## Test

From the repository root, run the unit tests:

```sh
cargo test --locked --manifest-path scrolls/Cargo.toml -p charms_metadata -p charms_blobs -p finality_pow -p finality_falcon -p scrolls_ethereum -p finality_bitcoin -p finality_litecoin -p finality_dogecoin -p finality_cardano
```

To run the `finality_falcon` PocketIC integration tests, build the five finality canister wasms and pass their paths:

```sh
cargo build --target wasm32-unknown-unknown --release --manifest-path scrolls/Cargo.toml \
	-p finality_bitcoin -p finality_litecoin -p finality_dogecoin -p finality_cardano -p scrolls_ethereum --locked
FINALITY_BITCOIN_WASM=scrolls/target/wasm32-unknown-unknown/release/finality_bitcoin.wasm \
FINALITY_LITECOIN_WASM=scrolls/target/wasm32-unknown-unknown/release/finality_litecoin.wasm \
FINALITY_DOGECOIN_WASM=scrolls/target/wasm32-unknown-unknown/release/finality_dogecoin.wasm \
FINALITY_CARDANO_WASM=scrolls/target/wasm32-unknown-unknown/release/finality_cardano.wasm \
SCROLLS_ETHEREUM_WASM=scrolls/target/wasm32-unknown-unknown/release/scrolls_ethereum.wasm \
	cargo test --locked --manifest-path scrolls/src/finality_falcon/pocket-tests/Cargo.toml
```

Build and workspace reference lives in `BUILD.md`. The release runbook is [`../RELEASE.md`](../RELEASE.md).

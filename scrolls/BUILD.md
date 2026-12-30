# BUILD.md

Build, test, and layout reference for the `scrolls/` Internet Computer (ICP) workspace.

## Project overview

`scrolls/` holds the ICP canisters for Charms. In protocol version 16, active infrastructure consists of five hedged Falcon-1024 finality canisters (`finality_bitcoin`, `finality_litecoin`, `finality_dogecoin`, `finality_cardano`, and `scrolls_ethereum`), the immutable BLAKE3 blob storage canister (`charms_blobs`), and the legacy metadata canister (`charms_metadata`).

The pre-v16 signing canisters (`scrolls_bitcoin_v14`, `scrolls_bitcoin_v15`, `scrolls_litecoin`, and `scrolls_cardano`) hold threshold keys for pre-v16 outputs. Do not delete or upgrade them.

The full release and deployment procedure lives in [`../RELEASE.md`](../RELEASE.md).

## Prerequisites

- Rust 1.100.1 (from the repository root `rust-toolchain.toml`) with the `wasm32-unknown-unknown` target (`rustup target add wasm32-unknown-unknown`).
- [icp-cli](https://github.com/dfinity/icp-cli) (`icp`). All canister definitions live in `icp.yaml` using the `@dfinity/rust@v3.2.0` recipe, and mainnet canister IDs live in `.icp/data/mappings/ic.ids.json`.
- `wrangler` and `worker-build` only when building `src/scrolls-api/`.

## Build and test commands

Run Cargo commands from the repository root (or inside `scrolls/` without `--manifest-path`). Run `icp` commands from `scrolls/`, where `icp.yaml` lives.

```bash
# Run unit tests for all v16 canisters and shared libraries
cargo test --locked --manifest-path scrolls/Cargo.toml \
	-p charms_metadata -p charms_blobs -p finality_pow -p finality_falcon \
	-p scrolls_ethereum -p finality_bitcoin -p finality_litecoin \
	-p finality_dogecoin -p finality_cardano

# Build all five finality canister wasms
cargo build --locked --release --target wasm32-unknown-unknown \
	--manifest-path scrolls/Cargo.toml \
	-p finality_bitcoin -p finality_litecoin -p finality_dogecoin \
	-p finality_cardano -p scrolls_ethereum

# Run finality_falcon PocketIC integration tests
FINALITY_BITCOIN_WASM=scrolls/target/wasm32-unknown-unknown/release/finality_bitcoin.wasm \
FINALITY_LITECOIN_WASM=scrolls/target/wasm32-unknown-unknown/release/finality_litecoin.wasm \
FINALITY_DOGECOIN_WASM=scrolls/target/wasm32-unknown-unknown/release/finality_dogecoin.wasm \
FINALITY_CARDANO_WASM=scrolls/target/wasm32-unknown-unknown/release/finality_cardano.wasm \
SCROLLS_ETHEREUM_WASM=scrolls/target/wasm32-unknown-unknown/release/scrolls_ethereum.wasm \
	cargo test --locked --manifest-path scrolls/src/finality_falcon/pocket-tests/Cargo.toml

# Build charms_blobs wasm and run its PocketIC integration tests
cargo build --locked --release --target wasm32-unknown-unknown \
	--manifest-path scrolls/Cargo.toml -p charms_blobs
CHARMS_BLOBS_WASM=scrolls/target/wasm32-unknown-unknown/release/charms_blobs.wasm \
	cargo test --locked --manifest-path scrolls/src/charms_blobs/pocket-tests/Cargo.toml

# Format and lint
cargo fmt --manifest-path scrolls/Cargo.toml --all
cargo clippy --manifest-path scrolls/Cargo.toml --all-targets
```

Run `icp-cli` commands from `scrolls/`:

```bash
cd scrolls

# Build canisters with icp-cli
icp build finality_bitcoin
icp build finality_litecoin
icp build finality_dogecoin
icp build finality_cardano
icp build scrolls_ethereum
icp build charms_blobs

# Deploy or upgrade a canister on IC mainnet.
# Finality canisters must be created on the AMD SEV-SNP confidential subnet
# (re2t4-faa75-v3vhk-kdmdr-uyrkl-aik2l-ixd6u-p3fyr-zlfkc-6c5af-zae), not a
# standard application subnet (see ../RELEASE.md for subnet verification before provisioning S).
icp canister create <canister> -e ic --subnet <subnet-id> --cycles <amount>
icp deploy <canister> --no-create -e ic
icp canister status <canister> -e ic
```

`src/scrolls-api/` is a separate Cloudflare Workers workspace outside `scrolls/Cargo.toml`. Build and deploy it with `wrangler`, or compile its Wasm with `RUSTFLAGS='--cfg getrandom_backend="wasm_js"' cargo build --locked --release --target wasm32-unknown-unknown`.

## Workspace layout

`scrolls/Cargo.toml` has twelve workspace members.

### Shared libraries

- `src/finality_falcon/` (`finality_falcon`): Shared hedged Falcon-1024 (`fn-dsa` 0.4.0) signing library built on `teevm-hedge`. Derives one signing keypair per canister by combining a chain-scoped ICP vetKD key (`key_1` by default, domain `charms/finality/v1/fn-dsa-1024-v0-4-0/vetkd`) with a 32-byte write-once operator hedge secret `S`. Caches `(sk, pk)` in zeroizing Wasm heap memory and caches `pk` in stable memory (`MemoryId(0..=2)`), leaving `MemoryId(3+)` for canister state via `app_memory`. Exposes controller-only `provisioning_key`, `provision`, and `hedge_status` endpoints, free public-key queries, and background `post_upgrade` keypair warmup. PocketIC integration tests live in `src/finality_falcon/pocket-tests/`.
- `src/finality_pow/` (`finality_pow`): Unified proof-of-work finality core shared by `finality_bitcoin`, `finality_litecoin`, and `finality_dogecoin`. Implements a rooted canonical `HeaderTree` persisted in `ic-stable-structures` (`StableHeaderStore`), permissionless `submit_headers`, chain-specific retargeting and PoW checks (SHA-256d, Scrypt(1024, 1, 1), and Dogecoin DigiShield plus mandatory AuxPoW), cumulative `U256` chainwork tip selection, stale side-branch pruning, hybrid depth-and-chainwork finality (`verify_final`), and Merkle branch verification with the 64-byte leaf guard.

### Active v16 canisters

- `src/finality_bitcoin/` (`finality_bitcoin`): Bitcoin PoW finality canister. Initializes `HeaderTree` at mainnet height `979,776` (`k = 6`, `W = 144`, `MAX_REORG_DEPTH = 2,016`). Exposes `submit_headers`, `certify_final`, `tip`, `vkey`, and the `finality_falcon` hedge endpoints. Signs `SHA-256("charms/bitcoin/finality/v1" || txid || u64_be(block_height))` with hedged Falcon-1024.
- `src/finality_litecoin/` (`finality_litecoin`): Litecoin PoW finality canister. Initializes `HeaderTree` at mainnet height `3,231,648` (`k = 24`, `W = 576`, `MAX_REORG_DEPTH = 8,064`, Scrypt PoW). Signs `SHA-256("charms/litecoin/finality/v1" || txid || u64_be(block_height))` with hedged Falcon-1024.
- `src/finality_dogecoin/` (`finality_dogecoin`): Dogecoin PoW finality canister. Initializes `HeaderTree` at mainnet height `6,507,432` (`k = 60`, `W = 1,440`, `MAX_REORG_DEPTH = 20,160`, per-block DigiShield retargeting, mandatory AuxPoW). Discards AuxPoW payloads after validation and persists only 80-byte pure headers. Signs `SHA-256("charms/dogecoin/finality/v1" || txid || u64_be(block_height))` with hedged Falcon-1024.
- `src/finality_cardano/` (`finality_cardano`): Cardano finality canister. Verifies a Mithril certificate chain back to the pinned mainnet genesis key (`MITHRIL_GENESIS_VK`), checks Merkle inclusion and minimum depth of 180 blocks for both the transaction (`T1`, with at least one regular output) and a confirming transaction (`T2`) referencing `(tx_id(T1), i)` with `i < len(T1.body.outputs)` via `inputs`, `reference_inputs`, or `collateral_inputs`, and signs `SHA-256("charms/cardano/finality/v1" || tx_body_hash)` with hedged Falcon-1024. Caches verified certificates on the heap (`add_certificates`, `is_verified`).
- `src/scrolls_ethereum/` (`scrolls_ethereum`): Ethereum finality canister. Runs a beacon light client (`helios-consensus-core` 0.11.1 vendored at `vendor/helios-consensus-core`), verifies `eth_getProof` inclusion proofs for `beamSourceAt` and the ERC-1967 implementation slot, and signs `SHA-256("charms/ethereum/finality/v1" || chain_id || charms_address || eth_tx_id)` with hedged Falcon-1024 (`finality_public_key`, `finality_status`, `certify_final`).
- `src/charms_blobs/` (`charms_blobs`): Immutable BLAKE3 hash-indexed blob storage canister backed by `ic-stable-structures` for off-chain spell payloads. Exposes cycle-priced `put` (inter-canister when fees are non-zero), Candid `get`, `has`, `stats`, `get_config`, controller-only `set_config`, and `http_request` / `http_request_streaming_callback` serving `/<64-hex-blake3>` with content negotiation and streaming over the ICP HTTP gateway. PocketIC integration tests live in `src/charms_blobs/pocket-tests/`.
- `src/charms_metadata/` (`charms_metadata`): Signs legacy CHIP-0020 token metadata with threshold ECDSA (`key_1`, path `["scrolls", "metadata"]`). Version 16 token metadata uses the `METADATA_VK` teeVM guest instead.

### Pre-v16 signing canisters and worker

- `src/scrolls_bitcoin/` (`scrolls_bitcoin`): Pre-v16 Bitcoin Scrolls signing canister (threshold ECDSA). Do not delete or upgrade.
- `src/scrolls_litecoin/` (`scrolls_litecoin`): Pre-v16 Litecoin Scrolls signing canister (see `LITECOIN.md`). Do not delete or upgrade.
- `src/scrolls_cardano/` (`scrolls_cardano`): Pre-v16 Cardano signing canister (threshold Ed25519). Do not delete or upgrade.
- `src/scrolls-api/`: Separate Cloudflare Workers HTTP API (`axum` + `ic-agent`) wrapping the pre-v16 Bitcoin canister. Compiles `scrolls/canister_ids.json` in via `include_str!`.

## Security model for finality canisters

Every finality canister (`finality_bitcoin`, `finality_litecoin`, `finality_dogecoin`, `finality_cardano`, and `scrolls_ethereum`) caches its Falcon-1024 secret key in canister heap memory and stores its write-once hedge secret `S` in stable memory. Production deployment requires an AMD SEV-SNP confidential ICP subnet (`re2t4-faa75-v3vhk-kdmdr-uyrkl-aik2l-ixd6u-p3fyr-zlfkc-6c5af-zae`) so node operators cannot read canister memory.

Provision `S` offline using `teevm-hedge` / `hedge-provision` after confirming each canister's subnet. See [`../RELEASE.md`](../RELEASE.md) for the full procedure.

## Mainnet canister IDs

Mainnet canister IDs are recorded in `.icp/data/mappings/ic.ids.json` (used by `icp-cli`) and `canister_ids.json` (compiled into `scrolls-api`).

| Canister | Mainnet ID | Status |
| --- | --- | --- |
| `scrolls_ethereum` | `j2w4j-gqaaa-aaaay-aagia-cai` | Upgrade in place for v16 hedged Falcon-1024 finality |
| `charms_metadata` | `z4e4c-oqaaa-aaaak-qzlqq-cai` | Keep on current wasm (legacy metadata) |
| `scrolls_bitcoin_v15` | `rpgc6-oqaaa-aaaak-qy3uq-cai` | Pre-v16, do not delete or upgrade |
| `scrolls_bitcoin_v14` | `lmbwh-3qaaa-aaaak-qunha-cai` | Pre-v16, do not delete or upgrade |
| `scrolls_litecoin` | `ya3wx-vqaaa-aaaak-qzmja-cai` | Pre-v16, do not delete or upgrade |
| `scrolls_cardano` | `tty7k-waaaa-aaaak-qvngq-cai` | Pre-v16, do not delete or upgrade |

`finality_bitcoin`, `finality_litecoin`, `finality_dogecoin`, `finality_cardano`, and `charms_blobs` are recorded in `.icp/data/mappings/ic.ids.json` and `canister_ids.json` and deployed per [`../RELEASE.md`](../RELEASE.md).

## Workspace notes

- All workspace crates use Rust edition 2024; `src/scrolls-api/` uses edition 2021.
- `scrolls/Cargo.toml` patches `getrandom`, `chrono`, `wasm-bindgen`, `wasm-bindgen-macro`, `reqwest`, and `uuid` with JS-free forks or local stubs under `stubs/` for ICP `wasm32-unknown-unknown` builds.
- `rustfmt.toml` sets `max_width = 100`.
- Release builds use `lto = "fat"`, `codegen-units = 1`, `opt-level = 3`, `strip = "debuginfo"`, `overflow-checks = true`, and `panic = "abort"`. Test builds disable LTO with `opt-level = 3`.

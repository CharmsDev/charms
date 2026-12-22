# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

Scrolls is a set of Internet Computer (ICP) canisters that sign Bitcoin and Cardano transactions and certify Ethereum finality. It also includes a Cloudflare Workers API that wraps the Bitcoin canister. The canisters use ICP's threshold cryptography (ECDSA for Bitcoin, Schnorr/Ed25519 for Cardano and Ethereum finality) to derive keys and sign without holding private keys directly.

## Build & Development Commands

**Prerequisites:** Install [DFX](https://internetcomputer.org/docs/current/developer-docs/setup/install) (version 0.30.1).

```bash
# Build canisters
dfx build scrolls_bitcoin_v14
dfx build scrolls_cardano
dfx build scrolls_ethereum
dfx build charms_metadata

# Run all workspace tests
cargo test

# Run tests for a specific canister
cargo test --package scrolls_bitcoin
cargo test --package scrolls_cardano
cargo test --package scrolls_ethereum

# Run Cardano integration tests (requires dfx + network access to IC mainnet)
cargo test --package scrolls_cardano --test canister_integration -- --ignored

# Format and lint
cargo fmt --all
cargo clippy --all

# Local deployment
dfx start --background
dfx deploy

# Deploy to IC mainnet
dfx deploy --network ic
```

**scrolls-api** (Cloudflare Workers) is a separate workspace under `src/scrolls-api/` — build and deploy it with `wrangler`.

## Architecture

### Workspace Structure

The Cargo workspace contains these crates (`scrolls-api` is excluded — it has its own workspace):

- **`src/scrolls_bitcoin/`** — ICP canister for Bitcoin transaction signing (P2WPKH, Secp256k1 ECDSA)
- **`src/scrolls_cardano/`** — ICP canister for Cardano transaction signing (Ed25519 Schnorr)
- **`src/scrolls_ethereum/`** — ICP canister that certifies Ethereum beam finality (Ed25519 Schnorr). Upgradeable, one controller. `helios-consensus-core` 0.11.1 is vendored at `vendor/helios-consensus-core`.
- **`src/charms_metadata/`** — ICP canister. `sign_metadata` signs the CHIP-0020 digest of the app key, the Bitcoin block time, and `metadataHash` for the reference NFT of a tag-`t` app. Threshold ECDSA, key `key_1`, derivation path `["scrolls", "metadata"]`.
- **`src/charms_blobs/`** — ICP canister for immutable BLAKE3 hash-indexed blob storage in stable memory (`ic-stable-structures`), cycle-priced `put`, Candid `get`/`has`/`stats`/`get_config`/`set_config`, and `http_request` serving `/<64-hex-blake3>` with content negotiation.
- **`src/finality_bitcoin/`**, **`src/finality_litecoin/`** — ICP canisters whose `certify_final` checks a transaction's block (Merkle proofs, BIP34 coinbase height) and the proof-of-work on top of it, then signs `bitcoin_finality_message` / `litecoin_finality_message` (Ed25519 Schnorr, key `key_1`, path `["finality", "bitcoin" | "litecoin"]`). Shared checks live in `src/finality_pow/`.
- **`src/finality_cardano/`** — ICP canister whose `certify_final` verifies a Mithril certificate chain back to the pinned mainnet genesis key, the transaction's Merkle inclusion and its depth, then signs `cardano_finality_message` (Ed25519 Schnorr, key `key_1`, path `["finality", "cardano"]`). Verified certificates are cached on the heap; `add_certificates` syncs long chains.
- **`src/scrolls-api/`** — Cloudflare Workers HTTP API wrapping the Bitcoin canister (axum + ic-agent)

### Key Concepts

- **Nonce-based key derivation:** Bitcoin addresses are derived using derivation path `["scrolls", nonce_bytes]`. Cardano uses a fixed path `["scrolls"]`.
- **Fee validation:** Bitcoin canister validates that transactions include a fee output to configured addresses before signing. Cardano validates a fixed cost.
- **Spell verification:** Both canisters use `charms-verifier` to extract and verify "spells" from transactions. Cardano has a special bypass for CIP-68 reference NFT minting.
- **`certify_final`:** Cardano signs a final transaction. Ethereum signs `SHA-256("charms/ethereum/finality/v1" ‖ chain id ‖ Charms address ‖ eth tx id)` after a beacon light-client check and an `eth_getProof` of `beamSourceAt`. Derivation path `["scrolls", "ethereum", "finality"]`, key `key_1`.
- **Config from YAML:** Each canister loads its fee addresses and cost parameters from a `config.yaml` embedded at compile time.

### Canister IDs (IC Mainnet)

- scrolls_bitcoin_v14: `lmbwh-3qaaa-aaaak-qunha-cai`
- scrolls_cardano: `tty7k-waaaa-aaaak-qvngq-cai`

### Crate-specific notes

- Both canister crates use Rust edition 2024; `scrolls-api` uses edition 2021.
- The workspace patches `getrandom` and `chrono` with JS-free forks for ICP/Wasm compatibility.
- `rustfmt.toml` sets `max_width = 100`.
- Test profile uses `opt-level = 3` with LTO off for faster test compilation.

### Networks

- Bitcoin: `main`, `testnet4`
- Cardano: `mainnet`, `preprod`

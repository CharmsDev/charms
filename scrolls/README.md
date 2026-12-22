# scrolls

Internet Computer canisters for Charms. Version 16 uses the finality canisters, `scrolls_ethereum`, and `charms_metadata`. The pre-v16 signing canisters stay deployed for old outputs. Do not delete or upgrade them.

## Crates

- `finality_bitcoin` and `finality_litecoin` certify proof-of-work finality and sign an Ed25519 certificate.
- `finality_cardano` certifies Cardano finality from a Mithril certificate chain.
- `finality_pow` holds the Merkle and header-work checks the proof-of-work canisters share.
- `scrolls_ethereum` certifies Ethereum beam finality with a beacon light client.
- `charms_metadata` signs legacy CHIP-0020 token metadata.
- `charms_blobs` stores immutable BLAKE3 hash-indexed blobs in stable memory and serves them over Candid and the ICP HTTP gateway.
- `scrolls_bitcoin`, `scrolls_litecoin`, and `scrolls_cardano` are the pre-v16 signing canisters.
- `scrolls-api` is a Cloudflare Workers API in its own workspace.

## Test

From the repository root:

```sh
cargo test --locked --manifest-path scrolls/Cargo.toml -p charms_metadata -p charms_blobs -p scrolls_ethereum -p finality_bitcoin -p finality_litecoin -p finality_cardano
```

The deploy runbook is `BITCOIN-V16.md`.

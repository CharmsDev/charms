# finality_cardano

ICP canister that certifies Cardano transaction finality.

`certify_final` verifies a Mithril certificate chain back to the pinned mainnet genesis key, checks Merkle inclusion of the transaction, requires a depth of at least 180 blocks, and signs `SHA-256("charms/cardano/finality/v1" || tx_body_hash)` with Ed25519.

`add_certificates` verifies and caches certificates when a chain is too large for one call. `is_verified` reports whether a certificate hash is cached. `vkey` returns the canister verifying key.

```sh
cargo test --locked --manifest-path scrolls/Cargo.toml -p finality_cardano
```

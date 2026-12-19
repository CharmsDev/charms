# finality_bitcoin

ICP canister that certifies Bitcoin transaction finality.

`certify_final` checks Merkle inclusion of the transaction and the coinbase, reads the BIP34 height, checks accumulated header work, and signs `SHA-256("charms/bitcoin/finality/v1" || txid || u64_be(block_height))` with Ed25519.

`vkey` returns the canister verifying key.

Shared header checks live in `finality_pow`.

```sh
cargo test --locked --manifest-path scrolls/Cargo.toml -p finality_bitcoin
```

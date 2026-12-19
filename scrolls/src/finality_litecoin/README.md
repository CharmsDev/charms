# finality_litecoin

ICP canister that certifies Litecoin transaction finality.

`certify_final` checks Merkle inclusion of the transaction and the coinbase, reads the block height, checks accumulated header work with scrypt, and signs `SHA-256("charms/litecoin/finality/v1" || txid || u64_be(block_height))` with Ed25519.

`vkey` returns the canister verifying key.

Shared header checks live in `finality_pow`.

```sh
cargo test --locked --manifest-path scrolls/Cargo.toml -p finality_litecoin
```

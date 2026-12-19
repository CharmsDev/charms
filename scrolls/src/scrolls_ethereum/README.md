# scrolls_ethereum

ICP canister that certifies Ethereum beam finality with a beacon light client.

`certify_final` signs `SHA-256("charms/ethereum/finality/v1" || chain id || Charms address || eth tx id)` after a light-client check and an `eth_getProof` of `beamSourceAt`. `finality_public_key` and `finality_status` are queries. The controller can call `reset_checkpoint` and `set_ws_period`.

The mainnet canister id is `zvhx6-yyaaa-aaaak-qzlra-cai`.

```sh
cargo test --locked --manifest-path scrolls/Cargo.toml -p scrolls_ethereum
```

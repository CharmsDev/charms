# charms_metadata

ICP canister that signs legacy CHIP-0020 token metadata.

`sign_metadata` verifies a final Bitcoin transaction, reads the token's reference NFT, and signs the metadata digest with threshold ECDSA. The metadata version is the Bitcoin block time. `public_key` returns the signer key and Ethereum address.

The mainnet canister id is `z4e4c-oqaaa-aaaak-qzlqq-cai`. Version 16 metadata uses `METADATA_VK` instead of this canister.

```sh
cargo test --locked --manifest-path scrolls/Cargo.toml -p charms_metadata
```

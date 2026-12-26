# charms-metadata-guest

Developer-signed teeVM guest behind `METADATA_VK`. It verifies a Bitcoin finality certificate and a token reference NFT, then prints the `Charms.setMetadata` digest.

The guest reads CBOR `MetadataGuestInput` on stdin. A v16 metadata version is `(1 << 63) + proven_block_height`.

Build every guest from the repository root:

```sh
guests/build-guests.sh
```

Test this crate:

```sh
cargo test --locked --manifest-path guests/charms-metadata-guest/Cargo.toml
```

When `CHARMS_V16_PINS_FILE` is unset, builds embed the committed v16 mainnet pins from `charms-verifier/v16-mainnet-pins.json`. Override them with `CHARMS_V16_PINS_FILE` or `CHARMS_V16_<FIELD>`. To request an unpinned build where omitted pins fail closed, point `CHARMS_V16_PINS_FILE` at a JSON file containing `{}`.

# charms-metadata-guest

Developer-signed teeVM guest behind `METADATA_VK`. It verifies a Bitcoin finality certificate and a token reference NFT, then prints the `Charms.setMetadata` digest.

The guest reads CBOR `MetadataGuestInput` on stdin. A v16 metadata version is `(1 << 63) + proven_block_height`.

Build every guest from the repository root:

```sh
charms-spell-checker/build-guests.sh
```

Test this crate:

```sh
cargo test --locked --manifest-path charms-metadata-guest/Cargo.toml
```

Pins come from `CHARMS_V16_PINS_FILE` or `CHARMS_V16_<FIELD>`. An unset pin fails closed.

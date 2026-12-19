# charms-scrolls-litecoin-guest

Developer-signed teeVM guest behind `SCROLLS_LITECOIN_VK`. It verifies a Litecoin Scrolls spend and prints the Tapscript sighash teeVM signs with the Scrolls key.

The guest reads CBOR `ScrollsSpendInput` on stdin. `process` calls `charms_scrolls_guest_common::verify_and_sighash` for Litecoin.

Build every guest from the repository root:

```sh
charms-spell-checker/build-guests.sh
```

Test this crate:

```sh
cargo test --locked --manifest-path charms-scrolls-litecoin-guest/Cargo.toml
```

Pins come from `CHARMS_V16_PINS_FILE` or `CHARMS_V16_<FIELD>`. An unset pin fails closed.

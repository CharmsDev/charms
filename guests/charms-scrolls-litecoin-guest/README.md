# charms-scrolls-litecoin-guest

Developer-signed teeVM guest behind `SCROLLS_LITECOIN_VK`. It verifies a Litecoin Scrolls spend and prints the Tapscript sighash teeVM signs with the Scrolls key.

The guest reads CBOR `ScrollsSpendInput` on stdin. `process` calls `charms_scrolls_guest_common::verify_and_sighash` for Litecoin.

Build every guest from the repository root:

```sh
guests/build-guests.sh
```

Test this crate:

```sh
cargo test --locked --manifest-path guests/charms-scrolls-litecoin-guest/Cargo.toml
```

When `CHARMS_V16_PINS_FILE` is unset, builds embed the committed v16 mainnet pins from `charms-verifier/v16-mainnet-pins.json`. Override them with `CHARMS_V16_PINS_FILE` or `CHARMS_V16_<FIELD>`. To request an unpinned build where omitted pins fail closed, point `CHARMS_V16_PINS_FILE` at a JSON file containing `{}`.

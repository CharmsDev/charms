# charms-cardano-guest

Developer-signed teeVM guest behind `CARDANO_VK`. It checks that a Cardano transaction carries a Falcon-proven v16 spell and mints, burns, migrates, and pays exactly what that spell commits to. It then returns the transaction's original body hash for teeVM to sign as `CARDANO_VKEY`.

`charms-cardano-guest-stub` is the trapping version 1 bootstrap binary.

The guest reads CBOR `CardanoSignInput` on stdin.

Build every guest from the repository root:

```sh
guests/build-guests.sh
```

Test this crate:

```sh
cargo test --locked --manifest-path guests/charms-cardano-guest/Cargo.toml
```

When `CHARMS_V16_PINS_FILE` is unset, builds embed the committed v16 mainnet pins from `charms-verifier/v16-mainnet-pins.json`. Override them with `CHARMS_V16_PINS_FILE` or `CHARMS_V16_<FIELD>`. To request an unpinned build where omitted pins fail closed, point `CHARMS_V16_PINS_FILE` at a JSON file containing `{}`.

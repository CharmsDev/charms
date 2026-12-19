# charms-cardano-guest

Developer-signed teeVM guest behind `CARDANO_VK`. It checks that a Cardano transaction carries a Falcon-proven v16 spell and mints, burns, migrates, and pays exactly what that spell commits to. It then returns the transaction's original body hash for teeVM to sign as `CARDANO_VKEY`.

`charms-cardano-guest-stub` is the trapping version 1 bootstrap binary.

The guest reads CBOR `CardanoSignInput` on stdin.

Build every guest from the repository root:

```sh
charms-spell-checker/build-guests.sh
```

Test this crate:

```sh
cargo test --locked --manifest-path charms-cardano-guest/Cargo.toml
```

Pins come from `CHARMS_V16_PINS_FILE` or `CHARMS_V16_<FIELD>`. An unset pin fails closed.

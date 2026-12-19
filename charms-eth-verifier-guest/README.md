# charms-eth-verifier-guest

Developer-signed teeVM guest behind `ETH_VERIFIER_VK`. It verifies a Falcon-1024 v16 spell proof and prints the `CharmsApply` digest.

The guest reads CBOR `EthVerifierInput` on stdin. `process` checks the proof under the pinned `V16_FALCON_PUBKEY` and returns the 32-byte Ethereum verifier digest.

Build every guest from the repository root:

```sh
charms-spell-checker/build-guests.sh
```

Test this crate:

```sh
cargo test --locked --manifest-path charms-eth-verifier-guest/Cargo.toml
```

Pins come from `CHARMS_V16_PINS_FILE` or `CHARMS_V16_<FIELD>`. An unset pin fails closed.

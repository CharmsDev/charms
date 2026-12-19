# charms-data

Core Charms types: `UtxoId`, `TxId`, `App`, `Charms`, `Data`, `Transaction`, `VersionedApp`, and `AppSignature`. Values serialize as CBOR through `charms_data::util`.

Apps depend on this crate through `charms-sdk`, which re-exports it as `charms_sdk::data`.

```toml
[dependencies]
charms-data = "16.0.0"
```

`Data` wraps a CBOR value. `charms_data::util::read` and `write` encode and decode CBOR. The `check!` macro returns `false` from a predicate when a condition fails.

The `test` feature adds property-test helpers. It is off by default.

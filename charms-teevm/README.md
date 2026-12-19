# charms-teevm

Charms v16 types and cryptography for the teeVM v0 protocol.

Default features are pure Rust. They cover signature schemes, Falcon-1024, `public_keys` attestation checks, developer deploy signing, and `V16DeploymentPins`.

```toml
[dependencies]
charms-teevm = "16.0.0"
```

Optional features:

- `candid` adds the canister wire types.
- `hpke` seals private inputs with MLKEM1024-P384.
- `client` adds `TeeVmClient`, an authenticated ICP client. teeVM refuses the anonymous principal.
- `wasm` builds the client for wasm-bindgen hosts.

Load pins from a JSON file or the environment:

```rust
let pins = charms_teevm::pins::V16DeploymentPins::from_env(|name| std::env::var(name).ok())?;
```

`CHARMS_V16_PINS_FILE` names the JSON file. `CHARMS_V16_<FIELD>` overrides one field.

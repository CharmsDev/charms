# charms-client

Spell verification and chain transaction types for Charms. This crate defines `NormalizedSpell`, `NormalizedTransaction`, the v16 Falcon-1024 proof check, and the frozen verification keys for versions 0 through 15.

```toml
[dependencies]
charms-client = "16.0.0"
```

`is_correct_with_pins` checks a `SpellProverInput`. `tx::committed_normalized_spell` extracts and verifies the spell a `Tx` carries.

Default features:

- `pre-v16-groth16` verifies released v0 to v15 Groth16 proofs with `ark-bn254`.
- `spv` checks proof-of-work header chains for the finality canisters and legacy metadata.

Pass `--no-default-features` to leave those checks out.

```sh
cargo test --locked -p charms-client
```

Modules cover Bitcoin, Litecoin, Cardano, and Ethereum transaction encoding, Scrolls outputs, beaming finality messages, and the prove request types.

# charms-ethereum-vectors

Writes and checks the deterministic golden vectors for the CHIP-0020 Solidity `SpellCodec`.

Check the committed file:

```sh
cargo run --locked --manifest-path ethereum/vectors/Cargo.toml -- \
  --check ethereum/test/vectors/spells.json
```

Write a new file:

```sh
cargo run --locked --manifest-path ethereum/vectors/Cargo.toml -- out.json
```

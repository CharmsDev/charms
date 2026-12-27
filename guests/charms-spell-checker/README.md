# charms-spell-checker

Immutable teeVM guest behind `SPELL_VK`. It is a spell validator. It reads a CBOR `SpellProverInput` from stdin, verifies the spell against its previous transactions, and writes deterministic CBOR public values `(self_spell_vk, host_chain, spell)` to stdout. teeVM signs that output with Falcon-1024. The signature is the spell proof.

`SPELL_VK` is `BLAKE3` of this module, so the guest does not compile in `SPELL_VK` or `V16_FALCON_PUBKEY`. The Falcon key comes from a teeVM `public_keys` attestation for `self_spell_vk` in the input.

## Building

Each teeVM guest is its own `wasm32-wasip1` workspace. From the repository root, build every guest module into `target/teevm-guests`:

```sh
guests/build-guests.sh
```

When `CHARMS_V16_PINS_FILE` is unset, builds embed the committed v16 mainnet pins from `charms-verifier/v16-mainnet-pins.json`. Override them with `CHARMS_V16_PINS_FILE` or `CHARMS_V16_<FIELD>`. To request an unpinned build where omitted pins compile to fail-closed sentinels, point `CHARMS_V16_PINS_FILE` at a JSON file containing `{}`.

`guests/check-guests.sh` rebuilds the guests from the committed lockfiles and fails if the rebuild changes the tree.

## Testing

```sh
cargo test --locked --manifest-path guests/charms-spell-checker/Cargo.toml
```

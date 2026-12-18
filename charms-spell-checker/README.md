`charms-spell-checker` is not a spelling checker: it's a validator for spells.

It is the immutable teeVM guest behind `SPELL_VK`. It reads a CBOR `SpellProverInput` from stdin, verifies the spell
against its previous transactions, and writes the deterministic CBOR public values `(self_spell_vk, spell)` to stdout.
teeVM signs that output with Falcon-1024, and the signature is the spell's proof.

### Building

The repository has six teeVM guests, each a separate `wasm32-wasip1` crate with its own workspace and lockfile:
`charms-spell-checker`, `charms-scrolls-bitcoin-guest`, `charms-scrolls-litecoin-guest`, `charms-cardano-guest`
(with its non-signing bootstrap stub `charms-cardano-guest-stub`), `charms-eth-verifier-guest`, and
`charms-metadata-guest`. From the repository root, build them all and copy the modules to `target/teevm-guests`:

```sh
charms-spell-checker/build-guests.sh
```

Each guest compiles in only the deployment pins it uses. Set them with `CHARMS_V16_PINS_FILE` (a JSON file) or
per-field `CHARMS_V16_<FIELD>` variables. An unset pin compiles to a fail-closed sentinel. `SPELL_VK` is
`BLAKE3` of the spell-checker module, so the spell-checker does not compile in `SPELL_VK` or `V16_FALCON_PUBKEY`:
the Falcon key comes from a teeVM `public_keys` attestation for `self_spell_vk` in the input.

`check-guests.sh` rebuilds the guests from the committed lockfiles and fails if the rebuild changes the tree.

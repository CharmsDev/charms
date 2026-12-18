# Prove a spell

`charms spell prove` turns a spell into a chain transaction. Without `--payload`, a spell that needs a proof calls teeVM and requires `--identity` or `CHARMS_ICP_IDENTITY`. `--payload` prints the prove request and stops. An empty Ethereum UTXO prints a local record. A spell the native Ethereum rules accept is also printed locally, with an empty proof, and it takes `--prev-txs`. Any other Ethereum spell is proved through teeVM. This map does not run the teeVM call.

## Sub-features

- `prove-vk` prints the protocol version and the spell verification key.
- `prove-payload` prints the prove request and does not call teeVM.
- `prove-ethereum` prints an Ethereum placeholder whose proof is empty.

## How to get to it (user POV)

- Run `charms spell vk`.
- Run `charms spell prove --spell <file> --change-address <address> [--chain bitcoin|litecoin|cardano] [--payload] [--fee-rate <sats/vB>]`.
- Run `charms spell prove --chain ethereum --spell <file> --caller <address> --salt <32-byte-hex> --chain-id <id> --charms <proxy>`.
- A spell that needs a proof also takes `--identity <pem>` or `CHARMS_ICP_IDENTITY`. This map does not run that command.

## Driving it with control-charms

Preconditions:

- `control-charms doctor` prints `ready: yes`.
- `/tmp/charms-verify-work/$CHARMS_VERIFY_RUN_ID/empty.yaml` is the empty spell from [Check a spell](./spell-check.md).
- `/tmp/charms-verify-work/$CHARMS_VERIFY_RUN_ID/placeholder.yaml` is:

```yaml
version: 16
tx:
  outs:
    - {}
  coins:
    - amount: 0
      dest: "0102030405060708090a0b0c0d0e0f1011121314"
app_public_inputs: {}
```

- **Spell verification key.** Run `control-charms cli --feature spell-prove --evidence prove-vk -- spell vk`. Exit code `0`. Stdout is one JSON object with `version` equal to `16` and a `vk` string. It has no `prover` field.
- **Payload.** Run `control-charms cli --feature spell-prove --evidence prove-payload -- spell prove --spell /tmp/charms-verify-work/$CHARMS_VERIFY_RUN_ID/empty.yaml --change-address bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4 --chain bitcoin --payload`. Exit code `0`. Stdout is one JSON object containing `change_address`, `chain`, and `spell`.
- **Ethereum placeholder.** Run `control-charms cli --feature spell-prove --evidence prove-ethereum -- spell prove --chain ethereum --spell /tmp/charms-verify-work/$CHARMS_VERIFY_RUN_ID/placeholder.yaml --caller 0x1111111111111111111111111111111111111111 --salt 0x0000000000000000000000000000000000000000000000000000000000000007 --chain-id 1 --charms 0x3333333333333333333333333333333333333333`. Exit code `0`. Stdout is a JSON array of one hex string. The hex starts with `43484554`. It is the Charms record. It is not a signable Ethereum transaction. The array is not an object, so it has no `tx`, `tx_id`, `utxo_ids`, `call`, `beamed_outs`, or `nonce` field.
- **Proof of this map.** Keep `prove-vk.txt`, `prove-payload.txt`, and `prove-ethereum.txt`. State in the report which of those ran. Do not call the placeholder or the payload a proof.

## Gotchas

- `spell vk` prefixes the key with `0x`. `app vk` does not.
- `--payload` still requires `--change-address` on Bitcoin, Litecoin, and Cardano. It returns before teeVM is called.
- Ethereum placeholders reject `--payload`, `--change-address`, `--prev-txs`, `--beamed-from`, `--app-bins`, `--private-inputs`, `--app-signatures`, and `--collateral-utxo`. Bitcoin, Litecoin, and Cardano reject `--caller`, `--salt`, `--chain-id`, and `--charms`.
- A short `--salt` fails with `expected 32 bytes`.
- `--fee-rate` must be at least `1.0` for Bitcoin, Litecoin, and Cardano. The default is `2.0`.

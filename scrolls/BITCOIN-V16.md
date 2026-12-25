# Charms v16 deploy runbook

This runbook deploys Charms protocol version 16. It installs the seven teeVM guests (eight modules, including the Cardano bootstrap stub), the five finality canisters, `charms_blobs`, the Cardano validator, and the Ethereum contract upgrade, in that order. Each step records public keys that later steps compile in, so run the steps in order and do not skip one.

Do not run these commands as part of a code change. No pull request deploys, upgrades, or funds anything. This runbook has not been run yet.

The design is `docs/plans/2026-11-27-0145-charms-v16-teevm-spell-verification-design.md`. Its "Implementation units, U4" section lists the same ten steps.

## Read before you start

Three rules apply to every step.

- **Do not delete or upgrade the pre-v16 canisters.** They hold the threshold keys for pre-v16 outputs. A new wasm on any of them can make those outputs unspendable.

  | Canister | ID |
  | --- | --- |
  | `scrolls_bitcoin_v15` | `rpgc6-oqaaa-aaaak-qy3uq-cai` |
  | `scrolls_bitcoin_v14` | `lmbwh-3qaaa-aaaak-qunha-cai` |
  | `scrolls_litecoin` | `ya3wx-vqaaa-aaaak-qzmja-cai` |
  | `scrolls_cardano` | `tty7k-waaaa-aaaak-qvngq-cai` |

  `charms_metadata` (`z4e4c-oqaaa-aaaak-qzlqq-cai`) also stays on its current wasm. `scrolls_ethereum` (`j2w4j-gqaaa-aaaay-aagia-cai`, hosted on the AMD SEV-SNP confidential subnet `re2t4-...`) upgrades to hedged Falcon-1024 finality signing for v16.
- **Commit no secret.** Keep the teeVM hedge secret `S`, the remote signer canister's hedge secret `S`, the deploy / signer ICP identity PEM (and any offline developer key files if using `--key`), and the Ethereum admin key offline. Each finality canister (`finality_bitcoin`, `finality_litecoin`, `finality_dogecoin`, `finality_cardano`, and `scrolls_ethereum`) also has its own write-once hedge secret `S`. Keep two offline backups of every secret and identity, and never commit or log one. The pins file holds public values only.
- **Guess no key.** Every pin comes from a command output in this runbook. An unset pin compiles to a sentinel that fails closed. The immutable spell checker can never be replaced, so a wrong or missing pin in step 6 breaks protocol version 16 for good.

**Accepted risk.** A v16 Scrolls output is locked to a key `P` that only teeVM can sign with. If teeVM can no longer sign for `P`, coins in Scrolls outputs are stuck permanently. Losing the teeVM canister, its hedge secret `S`, or its vetKD key causes this. Similarly, developer keys derived by the remote signer canister (`7rqb7-fqaaa-aaaay-aafsa-cai`) are tied to `(msg_caller, identifier)`, the signer canister's write-once hedge secret `S`, and canister survival; losing the ICP identity, losing `S`, or reinstalling the signer canister without re-provisioning the same `S` permanently loses the ability to replace modules under those VKs.

## Pinned values

| Name | Value |
| --- | --- |
| Production teeVM canister | `tacke-5iaaa-aaaay-aae4q-cai` |
| Production teeVM signer canister | `7rqb7-fqaaa-aaaay-aafsa-cai` |
| teeVM subnet | `re2t4-faa75-v3vhk-kdmdr-uyrkl-aik2l-ixd6u-p3fyr-zlfkc-6c5af-zae` |
| teeVM checkout (`scripts/hedge-provision`) | `teevm/teevm` `v0.3.0` (`3c84df33e086208da36d0ab297b066ed97811834`; `Cargo.toml` pins `teevm-core` and `teevm-wasi-p3` at crates.io `0.3.0`; `scrolls/src/finality_falcon/Cargo.toml` pins `teevm-hedge` at crates.io `0.3.0`) |
| `PRE_V16_BURN_SCRIPT_HASH` | `0c1af4c02d5c61fc1976fec764becf8ffe6fe863dc90c468d4864313` |
| `MITHRIL_NETWORK` | `mainnet` |
| `MITHRIL_GENESIS_VK` | `bf428cb98a0bedcffa901b02bc1e0c519bcc0ab34b178ac4d9050e14394f27b0` |
| PoW finality checkpoints | Bitcoin `979,776`, Litecoin `3,231,648`, Dogecoin `6,507,432` |
| Ethereum `Charms` proxy | `0x7f7ab9224782dE7a20e89E6fc0DE52Ff6b48d8f0` |

`finality_cardano` compiles in `MITHRIL_NETWORK`, `MITHRIL_GENESIS_VK`, and a minimum depth of 180 blocks. `finality_bitcoin`, `finality_litecoin`, and `finality_dogecoin` initialize `HeaderTree` from their compiled mainnet checkpoints in `finality_pow`.

## Scrolls signing nonce

On Bitcoin and Litecoin, a v16 Scrolls output pays a Taproot output with internal key `NUMS_H` and one leaf `<P> OP_CHECKSIG`, where `P` is the `Schnorr_Secp256k1` key from `public_keys(SCROLLS_BITCOIN_VK or SCROLLS_LITECOIN_VK, signing_nonce, {Schnorr_Secp256k1})`. On Dogecoin, a v16 Scrolls output pays a legacy P2PKH output whose compressed public key `P` is the `Ecdsa_Secp256k1` key from `public_keys(SCROLLS_DOGECOIN_VK, signing_nonce, {Ecdsa_Secp256k1})`.

`signing_nonce` is `SHA-256` of a 40-byte preimage, `anchor_32 || prev_vout_le || vout_le`. The values come from the creating transaction's first input:

- **Non-coinbase creator.** `anchor_32` is `prev_txid` in wire byte order. `prev_vout_le` is the input's `vout` as 4 little-endian bytes.
- **Coinbase creator** (the first input is the null outpoint). `anchor_32` is the BIP34 block height as 4 little-endian bytes followed by 28 zero bytes. `prev_vout_le` is `ffffffff`.
- `vout_le` is the Scrolls output index as 4 little-endian bytes.

| Case | Preimage | `signing_nonce` |
| --- | --- | --- |
| Display `prev_txid` `0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20`, `prev_vout = 1`, `vout = 2` | `201f1e1d1c1b1a191817161514131211100f0e0d0c0b0a0908070605040302010100000002000000` | `466f47be73d2a242a9fe0a79612941e3c0e627f0f12de6188447e0287fbfe61a` |
| Coinbase at height 840000, `vout = 2` | `40d10c0000000000000000000000000000000000000000000000000000000000ffffffff02000000` | `8625b23fcd0597a6890e06bf889afe097283636fb46a5c763fa0c67d387aa831` |

`test-vectors/scrolls-nonces.json` holds these vectors.

## Prerequisites

You need these tools:

- Rust 1.100.1 with the `wasm32-wasip1` and `wasm32-wasip3` targets, clang 23, and a WASI sysroot. See `BUILD.md`.
- Build the `charms` CLI as `BUILD.md` describes. Wasmtime 51 runs the component.
- [icp-cli](https://github.com/dfinity/icp-cli), Aiken v1.1.24, Foundry v1.8.5, Wasmtime, `jq`, `xxd`, and GNU `b2sum`.
- A checkout of `teevm/teevm` at the pinned commit.

You need these accounts:

- An ICP deploy identity (unencrypted PKCS#8 secp256k1 or Ed25519 PEM for `CHARMS_ICP_IDENTITY`). It is the sole controller of teeVM and holds a teeVM ledger credit account. teeVM (`deploy`, `prepare`, `public_keys`, `run`) and the remote signer canister (`7rqb7-fqaaa-aaaay-aafsa-cai`, `$0.25` per paid call) charge that account. Run `charms teevm balance` to check the credit balance and `teevm prices --query` for teeVM rates.
- An ICP identity with cycles to create the four new finality canisters (`finality_bitcoin`, `finality_litecoin`, `finality_dogecoin`, `finality_cardano`) and `charms_blobs`.
- The Ethereum admin key of the `Charms` proxy.

Set up the working directory. Run every later command from the root of this repository, in the same shell.

```bash
export V16="$HOME/charms-v16"
export TEEVM_DIR="$HOME/teevm"   # checkout of teevm/teevm at v0.3.0 (3c84df33e086208da36d0ab297b066ed97811834)
export CHARMS_V16_PINS_FILE="$V16/pins.json"
export CHARMS_ICP_IDENTITY="$V16/keys/deploy-identity.pem"
mkdir -p -m 700 "$V16/keys" "$V16/wasm"
echo '{ "pre_v16_burn_script_hash": "0c1af4c02d5c61fc1976fec764becf8ffe6fe863dc90c468d4864313" }' >"$CHARMS_V16_PINS_FILE"

ZERO32=0000000000000000000000000000000000000000000000000000000000000000
# Candid blob literal from hex.
blob() { printf 'blob "%s"' "$(printf '%s' "$1" | sed 's/../\\&/g')"; }
# Call the production teeVM canister as the deploy identity.
teevm() { (cd "$TEEVM_DIR" && icp canister call -e production teevm "$@"); }
# Add or replace one hex pin.
pin() { jq --arg k "$1" --arg v "$2" '.[$k] = $v' "$CHARMS_V16_PINS_FILE" >"$CHARMS_V16_PINS_FILE.tmp" && mv "$CHARMS_V16_PINS_FILE.tmp" "$CHARMS_V16_PINS_FILE"; }
```

`CHARMS_V16_PINS_FILE` is the JSON file that `charms-verifier/build.rs` and every guest's `build.rs` compile in. Keys are the `V16DeploymentPins` field names in `charms-client/src/pins.rs`, and values are hex. The loader rejects module VKs that are not pairwise distinct. Leave `teevm_canister_id` out, which selects the production canister.

Keep every `.wasm` file you deploy in `$V16/wasm`. A replacement deploy signs the BLAKE3 hash of the stored module.

## Deploy

### 1. Install teeVM and provision the hedge secret

An in-place upgrade over a pre-hedge or pre-nonce teeVM is not supported. A reinstall erases every module stored in teeVM.

1. From `$TEEVM_DIR`, stop teeVM and wait until its status is `stopped`.

   ```bash
   icp canister stop -e production teevm
   ```

2. Install teeVM. Use `./scripts/deploy.sh teevm` for a fresh install, or the command below for a reinstall. The script pins the subnet `re2t4-...` and refuses unsafe modes.

   ```bash
   ./scripts/deploy.sh --mode reinstall teevm
   ```

3. Make the deploy identity the sole controller of teeVM.
4. Provision `S` with `scripts/hedge-provision`. Follow "Provisioning S" in `IMPLEMENTATION.md` of the teeVM checkout. Keep `S` out of `icp.yaml`, environment variables, CI, and logs.
5. Confirm that `hedge_status` returns the check value of your `S`.

The same `S` reproduces the same keys after a later reinstall.

### 2. Verify the attestation key

```bash
teevm attestation_key --query
```

Verify the response before deploying modules:

1. Verify the CBOR `certificate` against the IC root public key, including the subnet delegation, `canister_ranges`, and `/time`.
2. Confirm that `/canister/tacke-5iaaa-aaaay-aae4q-cai/certified_data` equals `SHA-256("teevm/v0/certified-attestation-key" || public_key)`. `teevm_core::attestation_key_hash` computes this value.
3. Confirm that the certified `module_hash` is the teeVM build from step 1, and that `controllers` lists only the deploy identity.
4. Confirm that the 1793-byte `public_key` matches `teevm_core::MAINNET_ATTESTATION_KEY` (pinned in `teevm-core`). For a non-mainnet test canister, build with `--features test-overrides` and `TEEVM_ATTESTATION_KEY=<public_key hex>`.

### 3. Derive and pin the six developer VKs via the remote signer

Each updatable chain guest has its own Falcon-1024 developer key derived by the remote signer canister (`7rqb7-fqaaa-aaaay-aafsa-cai`) under stable UTF-8 identifiers `charms/v16/<guest>`. Whoever controls a guest's key can replace that guest's code, so the Scrolls keys control every v16 Scrolls output.

**Custody and cost:**

- **Cost:** Each paid call to `7rqb7-fqaaa-aaaay-aafsa-cai` (`charms teevm signer public-key`, `charms teevm signer sign`, or `charms teevm sign --remote-signer`) costs `$0.25` from the caller's teeVM ledger credit balance (check with `charms teevm balance`).
- **Key binding & survival:** Every remote signer key is tied to `(msg_caller, identifier)`, the signer canister's write-once hedge secret `S`, and canister survival (`7rqb7-fqaaa-aaaay-aafsa-cai` must stay upgrade-only; a reinstall wipes `S` and permanently changes every key unless the same `S` is re-provisioned). Keep two offline backups of both the ICP identity PEM (`$CHARMS_ICP_IDENTITY`) and the signer canister's `S`.
- **Offline alternative:** Operators who prefer air-gapped local Falcon-1024 keyfiles can still generate keys with `charms teevm keygen --out "$V16/keys/$guest.json"` and sign with `--key "$V16/keys/$guest.json"` instead of `--remote-signer`.

Because step 6 compiles the Scrolls VKs into the immutable spell checker before step 8 deploys the Scrolls guests, fetch the six public keys now and pin their VKs (the public key files under `$V16/keys/$guest.pub` contain public hex only, no secret):

```bash
charms teevm balance
for guest in scrolls_bitcoin scrolls_litecoin scrolls_dogecoin cardano eth_verifier metadata; do
	charms teevm signer public-key --identifier "charms/v16/$guest" --out "$V16/keys/$guest.pub"
	pin "${guest}_vk" "$(charms teevm vk --pubkey "$V16/keys/$guest.pub")"
done
jq -r '[.scrolls_bitcoin_vk, .scrolls_litecoin_vk, .scrolls_dogecoin_vk, .cardano_vk, .eth_verifier_vk, .metadata_vk] | length, (unique | length)' "$CHARMS_V16_PINS_FILE"
```

The last command prints `6` twice when the six VKs are pairwise distinct.

### 4. Seal the Cardano runtime key with a stub

The version 1 module at `CARDANO_VK` is `charms-cardano-guest-stub`, which traps on every input. It fixes the Ed25519 key that `V16_CARDANO_SCRIPT` will require, and it cannot produce a signature.

```bash
guests/build-guests.sh
cp target/teevm-guests/charms-cardano-guest-stub.wasm "$V16/wasm/cardano-v1.wasm"
wasmtime run "$V16/wasm/cardano-v1.wasm" </dev/null && echo "stub did not trap" >&2

charms teevm sign --wasm "$V16/wasm/cardano-v1.wasm" \
	--remote-signer "charms/v16/cardano" \
	--version 1 \
	--out "$V16/wasm/cardano-v1.deploy.bin" \
	--pubkey-out "$V16/keys/cardano.pub"
teevm deploy --args-file "$V16/wasm/cardano-v1.deploy.bin" --args-format bin

CARDANO_VK=$(jq -r .cardano_vk "$CHARMS_V16_PINS_FILE")
teevm module_metadata "(record { vk = $(blob "$CARDANO_VK") })" --query
teevm public_keys "(record { vk = $(blob "$CARDANO_VK"); signing_nonce = $(blob "$ZERO32"); schemes = vec { variant { Ed25519 } } })"
```

`charms teevm sign` hashes and signs the decompressed module, refuses a module over 10 MiB, and checks the full encoded Candid deploy size against the 2 MiB ICP ingress limit before calling the paid remote signer (`$0.25`, one `sign_program` call). It verifies the returned public key and signature locally with `teevm_core::verify_deploy`, optionally writes the hex public key to `--pubkey-out`, and compresses the module with gzip when that is smaller. Pass `--allow-oversized` only to write a request for a canister that relays it to teeVM by inter-canister call.

Check these results:

- `deploy` returns `CARDANO_VK`.
- `module_metadata` returns `Updatable` with `version = 1` and a null `previous_hash`.
- The `public_keys` attestation verifies under `teevm_core::PINNED_ATTESTATION_KEY` for `CARDANO_VK`, `ZERO32`, and the teeVM canister ID. `teevm_core::verify_public_keys` performs this check.

Then pin the 32-byte Ed25519 key and its hash.

```bash
CARDANO_VKEY=<Ed25519 key hex>
pin cardano_vkey "$CARDANO_VKEY"
pin cardano_vkey_hash "$(printf '%s' "$CARDANO_VKEY" | xxd -r -p | b2sum -l 224 | cut -d' ' -f1)"
```

### 5. Compile the Cardano validator, deploy the finality canisters, and deploy `charms_blobs`

Compile `V16_CARDANO_SCRIPT` with `CARDANO_VKEY_HASH` hardcoded. Write the blueprint to `plutus-mainnet.json` so local `aiken build` runs keep using the default zero placeholder.

```bash
cd cardano
printf '\n[config.mainnet]\ncardano_vkey_hash = { bytes = "%s", encoding = "hex" }\n' \
	"$(jq -r .cardano_vkey_hash "$CHARMS_V16_PINS_FILE")" >>aiken.toml
aiken build --env mainnet --out plutus-mainnet.json
jq -r '.validators[] | "\(.title) \(.hash)"' plutus-mainnet.json
cd ..
pin v16_cardano_script "$(jq -r '.validators[] | select(.title == "v16_charms.v16_charms.mint") | .compiledCode' cardano/plutus-mainnet.json)"
```

Every `pre_v16_burn` entry must still print `0c1af4c02d5c61fc1976fec764becf8ffe6fe863dc90c468d4864313`. Every `v16_charms` entry must print a hash other than `1aaa6463c127ca8e743d8748262458c2ec07aa915a367639cff490f6`, which is the default zero-hash placeholder build.

The five finality canisters (`finality_bitcoin`, `finality_litecoin`, `finality_dogecoin`, `finality_cardano`, and `scrolls_ethereum`) sign finality certificates with hedged Falcon-1024 (`fn-dsa = "=0.4.0"`, 1,793-byte public keys, 1,280-byte signatures). Each canister derives one keypair from IC vetKD (`key_1` by default, under the Charms finality domain `charms/finality/v1/fn-dsa-1024-v0-4-0/vetkd`) mixed with a write-once 32-byte operator hedge secret `S` (`teevm-hedge`). Each canister caches `(sk, pk)` in zeroizing Wasm heap memory and caches `pk` in stable memory bound to `(check_value(S), vetkd_key_name)`. Steady-state `certify_final` calls sign locally with 32 bytes from `raw_rand`, without calling vetKD or regenerating the keypair.

**AMD SEV-SNP confidential subnet assumption.** Deploy every finality canister onto an AMD SEV-SNP confidential subnet, such as the teeVM confidential subnet `re2t4-faa75-v3vhk-kdmdr-uyrkl-aik2l-ixd6u-p3fyr-zlfkc-6c5af-zae` (`re2t4-...`). On a confidential subnet, node operators cannot read canister Wasm heap or stable memory to extract `S` or the cached Falcon-1024 secret key. Without a confidential subnet, the post-quantum hedge reduces to the classical vetKD trust assumption.

Deploy `finality_bitcoin`, `finality_litecoin`, `finality_dogecoin`, and `finality_cardano` onto the confidential subnet by creating each canister with `--subnet "$CONFIDENTIAL_SUBNET"`, and upgrade `scrolls_ethereum` (`j2w4j-gqaaa-aaaay-aagia-cai`, already hosted on `$CONFIDENTIAL_SUBNET`) in place to its hedged Falcon-1024 wasm. The spell checker compiles all five public keys in permanently, so never delete these canisters.

```bash
export CONFIDENTIAL_SUBNET=re2t4-faa75-v3vhk-kdmdr-uyrkl-aik2l-ixd6u-p3fyr-zlfkc-6c5af-zae
cd scrolls
for canister in finality_bitcoin finality_litecoin finality_dogecoin finality_cardano; do
	icp canister create "$canister" -e ic --subnet "$CONFIDENTIAL_SUBNET" --cycles <creation cycles>
	icp deploy "$canister" --no-create -e ic
done
# scrolls_ethereum (j2w4j-gqaaa-aaaay-aagia-cai) is hosted on $CONFIDENTIAL_SUBNET; upgrade it in place.
icp deploy scrolls_ethereum --mode upgrade --no-create -e ic

# Verify every finality canister is hosted on the confidential subnet before provisioning S.
for canister in finality_bitcoin finality_litecoin finality_dogecoin finality_cardano scrolls_ethereum; do
	icp canister status "$canister" -e ic
	icp canister metadata "$canister" subnet -e ic
done
cd ..
```

Confirm each canister's subnet matches `$CONFIDENTIAL_SUBNET` (`re2t4-...`) before provisioning `S`. Do not provision `S` into a canister on a non-confidential subnet.

All five finality canisters expose teeVM's `provisioning_key`, `provision`, and `hedge_status` Candid interface. Provision each canister's own write-once hedge secret `S` using `$TEEVM_DIR/scripts/hedge-provision` (see "Provisioning S" in `$TEEVM_DIR/IMPLEMENTATION.md`) before querying its public key:

1. Make the deploy identity the sole controller of each finality canister before provisioning.
2. For each canister in `finality_bitcoin`, `finality_litecoin`, `finality_dogecoin`, `finality_cardano`, and `scrolls_ethereum`, generate an independent secret `S` offline (mode `0600`), read the canister's ephemeral provisioning key via a certified update call (never `--query`), seal `S` to that canister principal and provisioning key, submit `provision`, and verify the check value returned by `hedge_status`. Keep each `S` out of `icp.yaml`, environment variables, CI, and logs, and keep two offline backups of each canister's `S`.

   ```bash
   # Repeat for each canister: finality_bitcoin, finality_litecoin, finality_dogecoin,
   # finality_cardano, scrolls_ethereum.
   "$TEEVM_DIR/scripts/hedge-provision" gen "$V16/keys/hedge-<canister>.bin"
   (cd scrolls && icp canister call <canister> provisioning_key -e ic)
   SEALED=$("$TEEVM_DIR/scripts/hedge-provision" seal \
   	--canister <canister-principal> \
   	--pk <provisioning-key-hex> \
   	--secret "$V16/keys/hedge-<canister>.bin" \
   	--candid)
   (cd scrolls && icp canister call <canister> provision "$SEALED" -e ic)
   (cd scrolls && icp canister call <canister> hedge_status -e ic)
   "$TEEVM_DIR/scripts/hedge-provision" verify \
   	--secret "$V16/keys/hedge-<canister>.bin" \
   	--check <check-value-hex>
   ```

3. Query each canister's 1,793-byte Falcon-1024 public key as a free query. `vkey` returns 3,586 hex characters, and `finality_public_key` returns a raw 1,793-byte blob.

   ```bash
   cd scrolls
   for canister in finality_bitcoin finality_litecoin finality_dogecoin finality_cardano; do
   	icp canister call "$canister" vkey --query -e ic
   done
   icp canister call scrolls_ethereum finality_public_key --query -e ic
   cd ..
   ```

Upgrading a finality canister in place preserves `S` and the cached public key. `post_upgrade` warms `(sk, pk)` back into heap memory in the background. Reinstalling clears `S`, and re-provisioning the same `S` on the same canister ID and `vetkd_key_name` reproduces the same Falcon-1024 public key.

The three PoW finality canisters (`finality_bitcoin`, `finality_litecoin`, `finality_dogecoin`) initialize `HeaderTree` from their compiled mainnet checkpoints (`979,776`, `3,231,648`, and `6,507,432`). Sync header batches through `submit_headers` and check `icp canister call <canister> tip --query -e ic` before calling `certify_final` on recent blocks.

Pin the five 1,793-byte Falcon-1024 keys as hex:

```bash
pin bitcoin_finality_vkey <finality_bitcoin vkey>
pin litecoin_finality_vkey <finality_litecoin vkey>
pin dogecoin_finality_vkey <finality_dogecoin vkey>
pin cardano_finality_vkey <finality_cardano vkey>
pin ethereum_finality_vkey <scrolls_ethereum finality_public_key hex>
```

All five finality pins must be valid, pairwise distinct Falcon-1024 verifying keys. `ETHEREUM_FINALITY.vkey` in `charms-client/src/ethereum_tx.rs` is `None`. The `ethereum_finality_vkey` pin supplies the production key alongside `ETHEREUM_FINALITY.chain_id` (`1`) and `ETHEREUM_FINALITY.charms` (`0x7f7ab9224782dE7a20e89E6fc0DE52Ff6b48d8f0`).

Deploy `charms_blobs` for off-chain BLAKE3 spell payloads. Because `charms_blobs` stores public immutable blobs and holds no signing secret, it deploys on a standard application subnet and requires no hedge secret. Omitting `ConfigUpdate` initializes it with the default config (`max_blob_bytes = 2_097_152`, `base_fee_cycles = 50_000_000`, `cycles_per_byte = 50_000`).

```bash
cd scrolls
icp canister create charms_blobs -e ic --cycles <creation cycles>
icp deploy charms_blobs --no-create -e ic
icp canister call charms_blobs get_config --query -e ic
icp canister call charms_blobs stats --query -e ic
cd ..
```

### 6. Deploy the immutable spell checker

The spell checker compiles in `scrolls_bitcoin_vk`, `scrolls_litecoin_vk`, `scrolls_dogecoin_vk`, `cardano_vkey_hash`, `v16_cardano_script`, `pre_v16_burn_script_hash`, and the five finality keys (plus `teevm_core::PINNED_ATTESTATION_KEY`). Confirm that every one of these pins is set before you build. You cannot replace this module.

```bash
jq '{scrolls_bitcoin_vk, scrolls_litecoin_vk, scrolls_dogecoin_vk, cardano_vkey_hash, v16_cardano_script, pre_v16_burn_script_hash, bitcoin_finality_vkey, litecoin_finality_vkey, dogecoin_finality_vkey, cardano_finality_vkey, ethereum_finality_vkey} | map_values(. != null)' "$CHARMS_V16_PINS_FILE"

guests/build-guests.sh
cp target/teevm-guests/charms-spell-checker.wasm "$V16/wasm/spell-checker.wasm"
SPELL_VK=$(charms teevm vk --wasm "$V16/wasm/spell-checker.wasm")
charms teevm sign --wasm "$V16/wasm/spell-checker.wasm" --out "$V16/wasm/spell-checker.deploy.bin"
teevm deploy --args-file "$V16/wasm/spell-checker.deploy.bin" --args-format bin
teevm module_metadata "(record { vk = $(blob "$SPELL_VK") })" --query
teevm public_keys "(record { vk = $(blob "$SPELL_VK"); signing_nonce = $(blob "$ZERO32"); schemes = vec { variant { Fn_Dsa_1024_V0_4_0 } } })"
```

Check these results:

- `deploy` returns `SPELL_VK`.
- `module_metadata` returns `Immutable`.
- The `public_keys` attestation verifies for `SPELL_VK`, `ZERO32`, and the teeVM canister ID.

Then pin both values. The 1793-byte Falcon key is `V16_FALCON_PUBKEY`.

```bash
pin spell_vk "$SPELL_VK"
pin v16_falcon_pubkey <Fn_Dsa_1024_V0_4_0 key hex>
```

### 7. Replace the Cardano stub with the production guest

The production `charms-cardano-guest` embeds `V16_CARDANO_SCRIPT` and pins `(SPELL_VK, V16_FALCON_PUBKEY)`. It deploys as version 2 over the stub using the same ICP identity and remote signer identifier `charms/v16/cardano` (`$0.25`), so `CARDANO_VK` and `CARDANO_VKEY_HASH` do not change.

```bash
guests/build-guests.sh
cp target/teevm-guests/charms-cardano-guest.wasm "$V16/wasm/cardano-v2.wasm"
charms teevm sign --wasm "$V16/wasm/cardano-v2.wasm" \
	--remote-signer "charms/v16/cardano" \
	--version 2 \
	--previous-wasm "$V16/wasm/cardano-v1.wasm" \
	--out "$V16/wasm/cardano-v2.deploy.bin"
teevm deploy --args-file "$V16/wasm/cardano-v2.deploy.bin" --args-format bin
teevm module_metadata "(record { vk = $(blob "$CARDANO_VK") })" --query
teevm public_keys "(record { vk = $(blob "$CARDANO_VK"); signing_nonce = $(blob "$ZERO32"); schemes = vec { variant { Ed25519 } } })"
```

`module_metadata` must return `version = 2` with `previous_hash` set. `public_keys` must return the same `CARDANO_VKEY` as step 4.

### 8. Deploy the Scrolls, Ethereum verifier, and metadata guests

Each of these five guests pins `(SPELL_VK, V16_FALCON_PUBKEY)` and deploys directly at version 1 under its own remote signer identifier `charms/v16/<guest>` (`$0.25` per sign, verified locally before writing the deploy payload).

```bash
guests/build-guests.sh
for pair in \
	scrolls_bitcoin:charms-scrolls-bitcoin-guest \
	scrolls_litecoin:charms-scrolls-litecoin-guest \
	scrolls_dogecoin:charms-scrolls-dogecoin-guest \
	eth_verifier:charms-eth-verifier-guest \
	metadata:charms-metadata-guest
do
	guest=${pair%%:*}
	bin=${pair#*:}
	cp "target/teevm-guests/$bin.wasm" "$V16/wasm/$guest-v1.wasm"
	charms teevm sign --wasm "$V16/wasm/$guest-v1.wasm" \
		--remote-signer "charms/v16/$guest" \
		--version 1 \
		--out "$V16/wasm/$guest-v1.deploy.bin" \
		--pubkey-out "$V16/keys/$guest.pub"
	teevm deploy --args-file "$V16/wasm/$guest-v1.deploy.bin" --args-format bin
done

for guest in eth_verifier metadata; do
	vk=$(jq -r ".${guest}_vk" "$CHARMS_V16_PINS_FILE")
	teevm public_keys "(record { vk = $(blob "$vk"); signing_nonce = $(blob "$ZERO32"); schemes = vec { variant { Schnorr_Secp256k1 } } })"
done
```

Each `deploy` must return the VK pinned in step 3. Verify both attestations, then pin the two 32-byte BIP-340 keys.

```bash
pin eth_verifier_pubkey <ETH_VERIFIER_VK Schnorr_Secp256k1 key hex>
pin metadata_signer_v16_pubkey <METADATA_VK Schnorr_Secp256k1 key hex>
```

The Scrolls guests have no single key to pin. Their keys are per output.

### 9. Publish the keys in `charms` and upgrade Ethereum

The pins file is now final. Open one pull request that commits these files:

- `$CHARMS_V16_PINS_FILE`, as the pins that release builds of `charms` and `charms-verifier` compile in.
- The `[config.mainnet]` section of `cardano/aiken.toml` and `cardano/plutus-mainnet.json`.
- `scrolls/.icp/data/mappings/ic.ids.json` with the newly created canister IDs (`finality_bitcoin`, `finality_litecoin`, `finality_dogecoin`, `finality_cardano`, and `charms_blobs`).

After it merges, build `charms` from that commit and confirm that `charms spell vk` prints `SPELL_VK`. Anyone can rebuild `charms-spell-checker` with the committed pins file and compare its BLAKE3 hash with `SPELL_VK`.

Upgrade the Ethereum proxy. The new `CharmsApply` pins `ETH_VERIFIER_PUBKEY`, and the new `Charms` implementation pins `METADATA_SIGNER_V16_PUBKEY`. The token implementation and the legacy `metadataSigner` stay the same.

```bash
cd ethereum
forge soldeer install
export RPC_URL=<Ethereum mainnet RPC URL>
PROXY=0x7f7ab9224782dE7a20e89E6fc0DE52Ff6b48d8f0
ADMIN=$(cast call "$PROXY" 'admin()(address)' --rpc-url "$RPC_URL")
TOKEN=$(cast call "$PROXY" 'tokenImplementation()(address)' --rpc-url "$RPC_URL")
LEGACY_SIGNER=$(cast call "$PROXY" 'metadataSigner()(address)' --rpc-url "$RPC_URL")
ETH_VERIFIER_PUBKEY=0x$(jq -r .eth_verifier_pubkey "$CHARMS_V16_PINS_FILE")
METADATA_SIGNER_V16=0x$(jq -r .metadata_signer_v16_pubkey "$CHARMS_V16_PINS_FILE")

forge create src/CharmsApply.sol:CharmsApply --rpc-url "$RPC_URL" --account <admin> --broadcast \
	--constructor-args 16 "$ETH_VERIFIER_PUBKEY"
forge create src/Charms.sol:Charms --rpc-url "$RPC_URL" --account <admin> --broadcast \
	--constructor-args <CharmsApply address> "$TOKEN" "$LEGACY_SIGNER" "$METADATA_SIGNER_V16"
cast send "$PROXY" 'upgradeToAndCall(address,bytes)' <Charms implementation address> 0x \
	--rpc-url "$RPC_URL" --account <admin>

forge script script/Deploy.s.sol --rpc-url "$RPC_URL" \
	--sig 'check(address,address,address,bytes32,bytes32)' \
	"$PROXY" "$ADMIN" "$LEGACY_SIGNER" "$ETH_VERIFIER_PUBKEY" "$METADATA_SIGNER_V16"
cd ..
```

`upgradeToAndCall` reverts unless the caller is the admin and the new implementation reports the current token and a non-zero legacy signer. `Deploy.check` reverts unless the proxy reports both new keys and spell version 16.

### 10. Update a chain guest during version 16

Replace a chain guest at its existing VK to ship new code, for example to change spell extraction for a chain. Build the new module with the same `CHARMS_V16_PINS_FILE`, so it pins the same `(SPELL_VK, V16_FALCON_PUBKEY)`. The spell checker never changes during version 16.

Sign with the same ICP identity (`CHARMS_ICP_IDENTITY` or `--identity`) and the exact same remote signer identifier `charms/v16/<guest>` against `7rqb7-fqaaa-aaaay-aafsa-cai` (`$0.25` per sign; confirm the printed VK matches `<guest>_vk` before running `teevm deploy`). If the original deploy used an offline keyfile instead of the remote signer, pass `--key "$V16/keys/<guest>.json"` instead of `--remote-signer`.

```bash
guests/build-guests.sh
cp target/teevm-guests/<binary>.wasm "$V16/wasm/<guest>-v<N>.wasm"
charms teevm sign --wasm "$V16/wasm/<guest>-v<N>.wasm" \
	--remote-signer "charms/v16/<guest>" \
	--version <N> \
	--previous-wasm "$V16/wasm/<guest>-v<N-1>.wasm" \
	--out "$V16/wasm/<guest>-v<N>.deploy.bin"
teevm deploy --args-file "$V16/wasm/<guest>-v<N>.deploy.bin" --args-format bin
```

Use a version that is not lower than the stored version. By convention, add 1. teeVM rejects a replacement without the matching `previous_hash` before it charges. Version `0xffffffff` freezes the module against every later deploy, so use it only to retire a guest for good.

After the deploy, `module_metadata` must report the new version. `public_keys` must return the same keys as before: Scrolls output keys, `CARDANO_VKEY`, `ETH_VERIFIER_PUBKEY`, or `METADATA_SIGNER_V16_PUBKEY`.

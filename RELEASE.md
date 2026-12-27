# Charms release runbook

End-to-end procedure for cutting a Charms release: pre-release checks, deploying or updating Charms ICP canisters and teeVM guests, committing final pins and mappings, upgrading the Ethereum proxy, tagging and publishing release artifacts through [`.github/workflows/release.yml`](.github/workflows/release.yml), post-release verification, and bumping the working version.

Do not run deployment, upgrade, or funding commands as part of a normal code change. No pull request deploys, upgrades, or funds anything.

The v16 design is [`docs/plans/2026-11-27-0145-charms-v16-teevm-spell-verification-design.md`](docs/plans/2026-11-27-0145-charms-v16-teevm-spell-verification-design.md). Build and test targets are documented in [`BUILD.md`](BUILD.md) and [`scrolls/BUILD.md`](scrolls/BUILD.md).

## Release tracks

Charms releases follow two tracks depending on whether the protocol version (`CURRENT_VERSION` in `charms-client/src/lib.rs`) changes:

- **Track A — New protocol version release** (for example `v16.0.0`, major version bump): runs the full flow. Derives fresh developer VKs, seals the Cardano runtime key and compiles the mainnet Aiken blueprint, deploys or upgrades and hedges Charms' five finality canisters and `charms_blobs`, deploys a new immutable spell checker, deploys the production chain guests, commits final pins/blueprint/canister mappings and wires them into release builds, verifies `charms spell vk`, upgrades the Ethereum `Charms` proxy, tags and publishes the release, runs post-release checks, and bumps the workspace version. Run Track A steps in order and do not skip one: earlier steps produce public keys that later steps compile in.
- **Track B — Routine maintenance release within a protocol version** (for example `v16.0.1` or `v16.1.0`, minor or patch bump): keeps the existing protocol version, developer VKs, immutable spell checker, Cardano validator hash, and Ethereum proxy unchanged (unless an Ethereum contract change is explicitly part of the release). Runs pre-release checks, performs only the needed in-place updates (replacing a chain guest at its existing VK, upgrading a Charms canister in place, or shipping a CLI/component-only release), then tags and publishes via `.github/workflows/release.yml`, runs post-release checks, and bumps the workspace version.

## Read before you start

Three rules apply to every release.

- **Do not delete or upgrade the pre-v16 canisters.** They hold the threshold keys for pre-v16 outputs. Installing a new wasm on any of them can make those outputs unspendable.

  | Canister | ID |
  | --- | --- |
  | `scrolls_bitcoin_v15` | `rpgc6-oqaaa-aaaak-qy3uq-cai` |
  | `scrolls_bitcoin_v14` | `lmbwh-3qaaa-aaaak-qunha-cai` |
  | `scrolls_litecoin` | `ya3wx-vqaaa-aaaak-qzmja-cai` |
  | `scrolls_cardano` | `tty7k-waaaa-aaaak-qvngq-cai` |

  `charms_metadata` (`z4e4c-oqaaa-aaaak-qzlqq-cai`) also stays on its current wasm. `scrolls_ethereum` (`j2w4j-gqaaa-aaaay-aagia-cai`, hosted on the AMD SEV-SNP confidential subnet `re2t4-...`) upgrades in place to hedged Falcon-1024 finality signing for v16.
- **Commit no secret.** Keep the `CHARMS_ICP_IDENTITY` PEM (and any offline developer key files if using `--key`), each finality canister's own write-once hedge secret `S` (`finality_bitcoin`, `finality_litecoin`, `finality_dogecoin`, `finality_cardano`, and `scrolls_ethereum`), and the Ethereum proxy admin key offline. Keep two offline backups of every secret and identity, and never commit or log one. The pins file holds public values only.
- **Guess no key.** Every pin comes from a command output in this runbook. An unset pin compiles to a sentinel that fails closed. The immutable spell checker can never be replaced, so a wrong or missing pin breaks that protocol version permanently.

**External dependencies.** Production teeVM (`tacke-5iaaa-aaaay-aae4q-cai`), the teeVM remote signer canister (`7rqb7-fqaaa-aaaay-aafsa-cai`), and the AMD SEV-SNP confidential subnet (`re2t4-faa75-v3vhk-kdmdr-uyrkl-aik2l-ixd6u-p3fyr-zlfkc-6c5af-zae`) are already running and operated separately. Do not stop, reinstall, or re-provision `teevm` or `signer`, and do not treat Charms' deploy identity as a controller of either canister.

**Accepted risk.** A v16 Scrolls output is locked to a key `P` that only teeVM can sign with. If teeVM can no longer sign for `P`, coins in Scrolls outputs are stuck permanently (for example if the teeVM canister, its hedge secret, or its vetKD key is lost). Similarly, developer keys derived by the external remote signer canister (`7rqb7-fqaaa-aaaay-aafsa-cai`) are tied to `(msg_caller, identifier)`, the signer canister's write-once hedge secret, and signer canister survival; losing `CHARMS_ICP_IDENTITY` or losing signer key continuity permanently loses the ability to replace modules under those VKs.

## Identities and accounts

Keep operational identities clearly separated:

- **`CHARMS_ICP_IDENTITY` (Charms deploy / signer identity):** An unencrypted ICP identity PEM file (PKCS#8 `PRIVATE KEY` for secp256k1 or Ed25519, or SEC1 `EC PRIVATE KEY` for secp256k1). It controls Charms' own ICP canisters (the five finality canisters and `charms_blobs`) and holds a teeVM ledger credit account (`thdmq-qqaaa-aaaay-aae4a-cai`) that pays for teeVM calls (`deploy`, `prepare`, `public_keys`, `run`) and remote signer calls (`7rqb7-fqaaa-aaaay-aafsa-cai`, `$0.25` per paid call). It does **not** control `teevm` (`tacke-5iaaa-aaaay-aae4q-cai`) or `signer` (`7rqb7-fqaaa-aaaay-aafsa-cai`). Check its credit balance with `charms teevm balance` (or `teevm --identity "$CHARMS_ICP_IDENTITY" balance`) and current teeVM rates with `teevm --identity "$CHARMS_ICP_IDENTITY" prices`.
- **Charms cycles-bearing ICP identity:** Holds cycles (via `icp-cli`) to create, upgrade, or top up Charms' five finality canisters and `charms_blobs`. This may be the same principal as `CHARMS_ICP_IDENTITY` or a separate funding identity.
- **Ethereum proxy admin key:** Controls `upgradeToAndCall` and `adminSetMetadata` on the `Charms` proxy (`0x7f7ab9224782dE7a20e89E6fc0DE52Ff6b48d8f0`), referenced in Foundry as `--account <admin>`.
- **GitHub repository maintainer access:** Required to merge the pins PR to `main` and push release tags (`v*`) that trigger `.github/workflows/release.yml`.

## Pinned values (v16)

| Name | Value |
| --- | --- |
| Production teeVM canister (external) | `tacke-5iaaa-aaaay-aae4q-cai` |
| Production teeVM remote signer canister (external) | `7rqb7-fqaaa-aaaay-aafsa-cai` |
| Confidential ICP subnet (external) | `re2t4-faa75-v3vhk-kdmdr-uyrkl-aik2l-ixd6u-p3fyr-zlfkc-6c5af-zae` |
| teeVM crates / CLI | `teevm-core`, `teevm-wasi-p3`, `teevm-hedge` at crates.io `0.4.0`; `teevm-cli` `0.4.0` |
| `PRE_V16_BURN_SCRIPT_HASH` | `0c1af4c02d5c61fc1976fec764becf8ffe6fe863dc90c468d4864313` |
| `MITHRIL_NETWORK` | `mainnet` |
| `MITHRIL_GENESIS_VK` | `bf428cb98a0bedcffa901b02bc1e0c519bcc0ab34b178ac4d9050e14394f27b0` |
| PoW finality checkpoints | Bitcoin `979,776`, Litecoin `3,231,648`, Dogecoin `6,507,432` |
| Ethereum `Charms` proxy | `0x7f7ab9224782dE7a20e89E6fc0DE52Ff6b48d8f0` |
| Ethereum `CharmsApply` (v16) | `0x53140eefb510582ebb6Abaccb9E3b7e4311eB708` |

`finality_cardano` compiles in `MITHRIL_NETWORK`, `MITHRIL_GENESIS_VK`, and a minimum depth of 180 blocks. `finality_bitcoin`, `finality_litecoin`, and `finality_dogecoin` initialize `HeaderTree` from their compiled mainnet checkpoints in `finality_pow`. Mainnet canister IDs are recorded in [`scrolls/.icp/data/mappings/ic.ids.json`](scrolls/.icp/data/mappings/ic.ids.json) and [`scrolls/canister_ids.json`](scrolls/canister_ids.json).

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

[`test-vectors/scrolls-nonces.json`](test-vectors/scrolls-nonces.json) holds these vectors.

## Prerequisites and shell setup

Required tools:

- Rust 1.100.1 with the `wasm32-wasip1`, `wasm32-wasip3`, and `wasm32-unknown-unknown` targets, clang 23, and a WASI sysroot. See [`BUILD.md`](BUILD.md).
- The `charms` CLI built from this repository and Wasmtime 51.0.2 (`BUILD.md`).
- `teevm` (`teevm-cli` `0.4.0`) on `PATH` for `prices`, `balance`, `check`, immutable `deploy`, `public-key`, and offline `verify`.
- [icp-cli](https://github.com/dfinity/icp-cli) (`icp`), Aiken v1.1.24, Foundry v1.8.5, `just`, `jq`, `xxd`, and GNU `b2sum`.

No `teevm/teevm` repository checkout is required for calling teeVM or the remote signer. Where `teevm-cli` `0.4.0` and `charms teevm` do not yet expose a subcommand, this runbook uses direct `icp canister call` against `tacke-5iaaa-aaaay-aae4q-cai` (or notes the equivalent `teevm-core` / `teevm-client` Rust API):

- **Updatable deploy submission:** `teevm-cli` `0.4.0`'s `teevm deploy` only deploys immutable modules. Submit developer-signed `.deploy.bin` files from `charms teevm sign` via `icp canister call "$TEEVM_CANISTER" deploy --args-file <file> --args-format bin -n ic` (with the `icp` identity matching `$CHARMS_ICP_IDENTITY`), or programmatically with `teevm_client::TeevmClient::deploy_built`.
- **`module_metadata` queries:** Neither `teevm-cli` `0.4.0` nor `charms teevm` has a `module-metadata` subcommand. Call `icp canister call "$TEEVM_CANISTER" module_metadata ... --query -n ic`, or use `teevm_client::TeevmClient::module_metadata`.
- **Standalone `attestation_key` certificate check:** Neither `teevm-cli` `0.4.0` nor `charms teevm` has an `attestation-key` subcommand (`teevm-cli` and `charms` verify against `teevm_core::MAINNET_ATTESTATION_KEY` automatically on every call). See Track A, Step 1 for the client-side verification check using `teevm_core::verify_attestation_key`.
- **Provisioning write-once hedge secret `S` on Charms' five finality canisters:** Neither `teevm-cli` `0.4.0` nor `charms teevm` provisions canister hedge secrets. The canisters use crates.io `teevm-hedge` `0.4.0` (`seal_provision`, `check_value`), whose reference CLI binary (`hedge-provision`, `publish = false`) lives in `teevm/teevm` `v0.4.0`. See Track A, Step 4.

Set up the working directory. Run every later command from the root of this repository, in the same shell, and ensure the active `icp` identity (`icp identity use <name>`) matches the principal of `$CHARMS_ICP_IDENTITY` so `icp canister call` bills the same teeVM credit account and acts as controller of Charms' canisters:

```bash
export V16="$HOME/charms-v16"
export CHARMS_ICP_IDENTITY="$V16/keys/deploy-identity.pem"
export TEEVM_CANISTER=tacke-5iaaa-aaaay-aae4q-cai
export CONFIDENTIAL_SUBNET=re2t4-faa75-v3vhk-kdmdr-uyrkl-aik2l-ixd6u-p3fyr-zlfkc-6c5af-zae
mkdir -p -m 700 "$V16/keys" "$V16/wasm"

ZERO32=0000000000000000000000000000000000000000000000000000000000000000
# Candid blob literal from hex (for icp-cli calls where teevm-cli has no subcommand).
blob() { printf 'blob "%s"' "$(printf '%s' "$1" | sed 's/../\\&/g')"; }
# Add or replace one hex pin (Track A only).
pin() { jq --arg k "$1" --arg v "$2" '.[$k] = $v' "$CHARMS_V16_PINS_FILE" >"$CHARMS_V16_PINS_FILE.tmp" && mv "$CHARMS_V16_PINS_FILE.tmp" "$CHARMS_V16_PINS_FILE"; }
```

`CHARMS_V16_PINS_FILE` is the JSON file that `charms-verifier/build.rs` and every guest's `build.rs` compile in. Leave it unset during [Pre-release checks](#pre-release-checks-all-release-tracks) (an exported path to a file that does not exist yet makes `V16DeploymentPins::from_env` fail compilation), then set it at the start of Track A (new pins file) or Track B (existing committed production pins file). Keys are the `V16DeploymentPins` field names in `charms-client/src/pins.rs`, and values are hex. The loader rejects module VKs and Falcon-1024 keys that are not pairwise distinct. Leave `teevm_canister_id` out, which selects `tacke-5iaaa-aaaay-aae4q-cai`.

Keep every `.wasm` file you deploy in `$V16/wasm`. A replacement deploy signs the BLAKE3 hash of the stored module.

## Pre-release checks (all release tracks)

Run these checks from a clean checkout of `main` before deploying anything or cutting a tag:

1. **Confirm version alignment.** Check that `[workspace.package].version` in `Cargo.toml` matches the target release semver (`X.Y.Z`) and agrees with internal path-dependency pins across member crates, `guests/*/Cargo.toml`, `scrolls/src/*/Cargo.toml`, `teevm-pocket-tests/Cargo.toml`, and `cardano/aiken.toml`.
2. **Run all test and build checks:**

   ```bash
   just test-all
   guests/check-guests.sh
   (cd ethereum && forge fmt --check && forge build --sizes && scripts/check-storage-layout.py)
   just build-all
   ```

   Also run the canister PocketIC suites when canister code changed (see [`scrolls/BUILD.md`](scrolls/BUILD.md)), and `just test-pocket` when teeVM guest code changed and local teeVM/ledger wasms are available.
3. **Check teeVM credit balance and rates** before making paid teeVM or remote signer calls:

   ```bash
   charms teevm balance
   teevm --identity "$CHARMS_ICP_IDENTITY" prices
   ```

## Track A — New protocol version release (v16 procedure)

Follow steps 1 through 9 in order for a new protocol version. For routine maintenance within an already-deployed protocol version, skip to [Track B](#track-b--routine-maintenance-within-a-protocol-version).

For a fresh Track A release only, point `CHARMS_V16_PINS_FILE` at `$V16/pins.json` and initialize it (refusing to overwrite an existing file):

```bash
export CHARMS_V16_PINS_FILE="$V16/pins.json"
test ! -e "$CHARMS_V16_PINS_FILE" && \
	echo '{ "pre_v16_burn_script_hash": "0c1af4c02d5c61fc1976fec764becf8ffe6fe863dc90c468d4864313" }' >"$CHARMS_V16_PINS_FILE"
```

### 1. Verify the external teeVM attestation key (client-side)

Production teeVM (`tacke-5iaaa-aaaay-aae4q-cai`) is already live and operated externally. Production builds of `teevm-core` `0.4.0`, `teevm-cli` `0.4.0`, and `charms` compile in `teevm_core::MAINNET_ATTESTATION_KEY` (`PINNED_ATTESTATION_KEY`) and automatically reject any `public_keys` or `run` attestation that does not verify against it.

Because neither `teevm-cli` `0.4.0` nor `charms teevm` exposes a standalone `attestation-key` subcommand, run an independent client-side check against `teevm_core::MAINNET_ATTESTATION_KEY` before deploying modules if you want to verify the live IC certificate directly:

```bash
icp canister call "$TEEVM_CANISTER" attestation_key --query -n ic
```

Verify the returned `(public_key, certificate)` pair client-side using `teevm_core::verify_attestation_key` (implemented by `teevm-client`'s `export_attestation_key` example):

1. Verify the CBOR `certificate` against the IC mainnet root public key (`teevm_core::MAINNET_ROOT_KEY`), including the subnet delegation, `canister_ranges`, and `/time`.
2. Confirm that `/canister/tacke-5iaaa-aaaay-aae4q-cai/certified_data` equals `SHA-256("teevm/v0/certified-attestation-key" || public_key)` (`teevm_core::attestation_key_hash`).
3. Confirm that the 1,793-byte `public_key` matches `teevm_core::MAINNET_ATTESTATION_KEY` byte-for-byte. For a non-mainnet test canister, build with `--features test-overrides` and `TEEVM_ATTESTATION_KEY=<public_key hex>`.

### 2. Derive and pin the six developer VKs via the remote signer

Each updatable chain guest has its own Falcon-1024 developer key derived by the external remote signer canister (`7rqb7-fqaaa-aaaay-aafsa-cai`) under stable UTF-8 identifiers `charms/v16/<guest>`. Whoever controls a guest's key can replace that guest's code, so the Scrolls keys control every v16 Scrolls output.

**Custody and cost:**

- **Cost:** Each paid call to `7rqb7-fqaaa-aaaay-aafsa-cai` (`charms teevm signer public-key`, `charms teevm signer sign`, or `charms teevm sign --remote-signer`) costs `$0.25` from the caller's teeVM ledger credit balance (`charms teevm balance`).
- **Key binding & survival:** Every remote signer key is tied to `(msg_caller, identifier)` and to the external signer canister's key continuity (its write-once hedge secret and upgrade-only lifecycle). Keep two offline backups of `$CHARMS_ICP_IDENTITY`.
- **Offline alternative:** Operators who prefer air-gapped local Falcon-1024 keyfiles can generate keys with `charms teevm keygen --out "$V16/keys/$guest.json"` and sign with `--key "$V16/keys/$guest.json"` instead of `--remote-signer`.

Because step 5 compiles the Scrolls VKs into the immutable spell checker before step 7 deploys the Scrolls guests, fetch the six public keys now and pin their VKs (the public key files under `$V16/keys/$guest.pub` contain public hex only, no secret):

```bash
charms teevm balance
for guest in scrolls_bitcoin scrolls_litecoin scrolls_dogecoin cardano eth_verifier metadata; do
	charms teevm signer public-key --identifier "charms/v16/$guest" --out "$V16/keys/$guest.pub"
	pin "${guest}_vk" "$(charms teevm vk --pubkey "$V16/keys/$guest.pub")"
done
jq -r '[.scrolls_bitcoin_vk, .scrolls_litecoin_vk, .scrolls_dogecoin_vk, .cardano_vk, .eth_verifier_vk, .metadata_vk] | length, (unique | length)' "$CHARMS_V16_PINS_FILE"
```

The last command prints `6` twice when the six VKs are pairwise distinct.

### 3. Seal the Cardano runtime key with a stub

The version 1 module at `CARDANO_VK` is `charms-cardano-guest-stub`, which traps on every input. It fixes the Ed25519 key that `V16_CARDANO_SCRIPT` will require, and it cannot produce a signature.

```bash
guests/build-guests.sh
cp target/teevm-guests/charms-cardano-guest-stub.wasm "$V16/wasm/cardano-v1.wasm"
teevm check --wasm "$V16/wasm/cardano-v1.wasm"
wasmtime run "$V16/wasm/cardano-v1.wasm" </dev/null && echo "stub did not trap" >&2

charms teevm sign --wasm "$V16/wasm/cardano-v1.wasm" \
	--remote-signer "charms/v16/cardano" \
	--version 1 \
	--out "$V16/wasm/cardano-v1.deploy.bin" \
	--pubkey-out "$V16/keys/cardano.pub"

# teevm-cli 0.4.0 `deploy` supports immutable modules only; submit signed deploys via icp-cli
# (or teevm-client's `TeevmClient::deploy_built`).
icp canister call "$TEEVM_CANISTER" deploy \
	--args-file "$V16/wasm/cardano-v1.deploy.bin" --args-format bin -n ic

CARDANO_VK=$(jq -r .cardano_vk "$CHARMS_V16_PINS_FILE")
icp canister call "$TEEVM_CANISTER" module_metadata "(record { vk = $(blob "$CARDANO_VK") })" --query -n ic
teevm --identity "$CHARMS_ICP_IDENTITY" public-key --vk "$CARDANO_VK" --scheme ed25519
```

`charms teevm sign` hashes and signs the decompressed module, refuses a module over 10 MiB, and checks the full encoded Candid deploy size against the 2 MiB ICP ingress limit before calling the paid remote signer (`$0.25`, one `sign_program` call). It verifies the returned public key and signature locally with `teevm_core::verify_deploy`, optionally writes the hex public key to `--pubkey-out`, and compresses the module with gzip when that is smaller. Pass `--allow-oversized` only to write a request for a canister that relays it to teeVM by inter-canister call.

Check these results:

- `deploy` returns `CARDANO_VK`.
- `module_metadata` returns `Updatable` with `version = 1` and a null `previous_hash`.
- `teevm public-key` prints `ed25519 <hex>` and `attestation <hex>` only after verifying the attestation against `teevm_core::MAINNET_ATTESTATION_KEY` for `CARDANO_VK`, `ZERO32`, and `tacke-5iaaa-aaaay-aae4q-cai` (you can re-check offline with `teevm verify public-keys` or `teevm_core::verify_public_keys`).

Then pin the 32-byte Ed25519 key and its hash:

```bash
CARDANO_VKEY=<ed25519 key hex from teevm public-key>
pin cardano_vkey "$CARDANO_VKEY"
pin cardano_vkey_hash "$(printf '%s' "$CARDANO_VKEY" | xxd -r -p | b2sum -l 224 | cut -d' ' -f1)"
```

### 4. Compile the Cardano validator, deploy/upgrade the finality canisters, and deploy/upgrade `charms_blobs`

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

**AMD SEV-SNP confidential subnet assumption.** Every finality canister must run on an AMD SEV-SNP confidential subnet (`$CONFIDENTIAL_SUBNET`, `re2t4-...`). On a confidential subnet, node operators cannot read canister Wasm heap or stable memory to extract `S` or the cached Falcon-1024 secret key. Without a confidential subnet, the post-quantum hedge reduces to the classical vetKD trust assumption.

The spell checker compiles all five public keys in permanently, so never delete these canisters. Mainnet IDs for all five finality canisters and `charms_blobs` are already recorded in `scrolls/.icp/data/mappings/ic.ids.json`. For a fresh canister that does not yet have an ID in `ic.ids.json`, create it on `$CONFIDENTIAL_SUBNET` first (`icp canister create "$canister" -e ic --subnet "$CONFIDENTIAL_SUBNET" --cycles <creation cycles>`) and deploy with `--no-create`; for an existing canister (including `scrolls_ethereum` and the mapped v16 canisters), install or upgrade in place with `--no-create`:

```bash
cd scrolls
# Existing installed canisters (including scrolls_ethereum and previously installed canisters in ic.ids.json):
for canister in finality_bitcoin finality_litecoin finality_dogecoin finality_cardano scrolls_ethereum; do
	icp deploy "$canister" --mode upgrade --no-create -e ic
done

# For a brand-new empty canister created via `icp canister create <canister> -e ic --subnet "$CONFIDENTIAL_SUBNET" --cycles <cycles>`,
# install the initial module with `--mode install` instead of `--mode upgrade`:
# icp deploy <canister> --mode install --no-create -e ic

# Verify every finality canister is hosted on the confidential subnet before provisioning S.
for canister in finality_bitcoin finality_litecoin finality_dogecoin finality_cardano scrolls_ethereum; do
	icp canister status "$canister" -e ic
	icp canister metadata "$canister" subnet -e ic
done
cd ..
```

Confirm each canister's subnet matches `$CONFIDENTIAL_SUBNET` (`re2t4-...`) before provisioning `S`. Do not provision `S` into a canister on a non-confidential subnet.

All five Charms finality canisters expose the `teevm-hedge` `provisioning_key`, `provision`, and `hedge_status` Candid interface. Neither `teevm-cli` `0.4.0` nor `charms teevm` has a hedge-provisioning subcommand. To provision a finality canister whose `hedge_status` is not yet `Ready`, use an offline HPKE sealing tool built on crates.io `teevm-hedge` `0.4.0` (`teevm_hedge::seal_provision`, `teevm_hedge::check_value`) — for example the `hedge-provision` binary (`publish = false`) from `teevm/teevm` `v0.4.0`:

1. Ensure the Charms deploy identity is the sole controller of each finality canister before provisioning.
2. For each unprovisioned finality canister (`finality_bitcoin`, `finality_litecoin`, `finality_dogecoin`, `finality_cardano`, `scrolls_ethereum`), generate an independent 32-byte secret `S` offline (mode `0600`), read the canister's ephemeral provisioning key via a certified update call (never `--query`), seal `S` to that canister principal and provisioning key, submit `provision`, and verify the check value returned by `hedge_status`. Keep each `S` out of `icp.yaml`, environment variables, CI, and logs, and keep two offline backups of each canister's `S`.

   ```bash
   # Repeat for each unprovisioned finality canister using `hedge-provision`
   # (from teevm/teevm v0.4.0, or an equivalent tool calling teevm-hedge 0.4.0).
   hedge-provision gen "$V16/keys/hedge-<canister>.bin"
   (cd scrolls && icp canister call <canister> provisioning_key -e ic)
   SEALED=$(hedge-provision seal \
   	--canister <canister-principal> \
   	--pk <provisioning-key-hex> \
   	--secret "$V16/keys/hedge-<canister>.bin" \
   	--candid)
   (cd scrolls && icp canister call <canister> provision "$SEALED" -e ic)
   (cd scrolls && icp canister call <canister> hedge_status -e ic)
   hedge-provision verify \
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

The three PoW finality canisters (`finality_bitcoin`, `finality_litecoin`, `finality_dogecoin`) initialize `HeaderTree` from their compiled mainnet checkpoints (`979,776`, `3,231,648`, and `6,507,432`). Sync header batches through `submit_headers` (or `charms finality submit-headers`) and check `icp canister call <canister> tip --query -e ic` (or `charms finality tip`) before calling `certify_final` on recent blocks.

Pin the five 1,793-byte Falcon-1024 keys as hex:

```bash
pin bitcoin_finality_vkey <finality_bitcoin vkey>
pin litecoin_finality_vkey <finality_litecoin vkey>
pin dogecoin_finality_vkey <finality_dogecoin vkey>
pin cardano_finality_vkey <finality_cardano vkey>
pin ethereum_finality_vkey <scrolls_ethereum finality_public_key hex>
```

All five finality pins must be valid, pairwise distinct Falcon-1024 verifying keys. `ETHEREUM_FINALITY.vkey` in `charms-client/src/ethereum_tx.rs` is `None`. The `ethereum_finality_vkey` pin supplies the production key alongside `ETHEREUM_FINALITY.chain_id` (`1`) and `ETHEREUM_FINALITY.charms` (`0x7f7ab9224782dE7a20e89E6fc0DE52Ff6b48d8f0`).

Deploy or upgrade `charms_blobs` for off-chain BLAKE3 spell payloads. Because `charms_blobs` stores public immutable blobs and holds no signing secret, it runs on a standard application subnet and requires no hedge secret. Omitting `ConfigUpdate` initializes it with the default config (`max_blob_bytes = 2_097_152`, `base_fee_cycles = 50_000_000`, `cycles_per_byte = 50_000`).

```bash
cd scrolls
# Upgrade an existing charms_blobs canister:
icp deploy charms_blobs --mode upgrade --no-create -e ic
# Or, for a brand-new environment without an existing ID in ic.ids.json:
# icp canister create charms_blobs -e ic --cycles <creation cycles>
# icp deploy charms_blobs --mode install --no-create -e ic
icp canister call charms_blobs get_config --query -e ic
icp canister call charms_blobs stats --query -e ic
cd ..
```

### 5. Deploy the immutable spell checker

The spell checker compiles in `scrolls_bitcoin_vk`, `scrolls_litecoin_vk`, `scrolls_dogecoin_vk`, `cardano_vkey_hash`, `v16_cardano_script`, `pre_v16_burn_script_hash`, and the five finality keys (plus `teevm_core::PINNED_ATTESTATION_KEY`). Confirm that every one of these pins is set before you build. You cannot replace this module.

```bash
jq '{scrolls_bitcoin_vk, scrolls_litecoin_vk, scrolls_dogecoin_vk, cardano_vkey_hash, v16_cardano_script, pre_v16_burn_script_hash, bitcoin_finality_vkey, litecoin_finality_vkey, dogecoin_finality_vkey, cardano_finality_vkey, ethereum_finality_vkey} | map_values(. != null)' "$CHARMS_V16_PINS_FILE"

guests/build-guests.sh
cp target/teevm-guests/charms-spell-checker.wasm "$V16/wasm/spell-checker.wasm"
teevm check --wasm "$V16/wasm/spell-checker.wasm"
SPELL_VK=$(charms teevm vk --wasm "$V16/wasm/spell-checker.wasm")

# teevm-cli 0.4.0 deploys immutable modules directly.
teevm --identity "$CHARMS_ICP_IDENTITY" deploy --wasm "$V16/wasm/spell-checker.wasm" --gzip
icp canister call "$TEEVM_CANISTER" module_metadata "(record { vk = $(blob "$SPELL_VK") })" --query -n ic
teevm --identity "$CHARMS_ICP_IDENTITY" public-key --vk "$SPELL_VK" --scheme fn-dsa-1024-v0-4-0
```

Check these results:

- `teevm deploy` prints `vk` matching `$SPELL_VK`.
- `module_metadata` returns `Immutable`.
- `teevm public-key` prints `fn-dsa-1024-v0-4-0 <hex>` and `attestation <hex>` after verifying the attestation against `teevm_core::MAINNET_ATTESTATION_KEY` for `SPELL_VK`, `ZERO32`, and `tacke-5iaaa-aaaay-aae4q-cai`.

Then pin both values. The 1,793-byte Falcon key is `V16_FALCON_PUBKEY`:

```bash
pin spell_vk "$SPELL_VK"
pin v16_falcon_pubkey <fn-dsa-1024-v0-4-0 key hex from teevm public-key>
```

### 6. Replace the Cardano stub with the production guest

The production `charms-cardano-guest` embeds `V16_CARDANO_SCRIPT` and pins `(SPELL_VK, V16_FALCON_PUBKEY)`. It deploys as version 2 over the stub using the same ICP identity and remote signer identifier `charms/v16/cardano` (`$0.25`), so `CARDANO_VK` and `CARDANO_VKEY_HASH` do not change.

```bash
guests/build-guests.sh
cp target/teevm-guests/charms-cardano-guest.wasm "$V16/wasm/cardano-v2.wasm"
teevm check --wasm "$V16/wasm/cardano-v2.wasm"

charms teevm sign --wasm "$V16/wasm/cardano-v2.wasm" \
	--remote-signer "charms/v16/cardano" \
	--version 2 \
	--previous-wasm "$V16/wasm/cardano-v1.wasm" \
	--out "$V16/wasm/cardano-v2.deploy.bin"
icp canister call "$TEEVM_CANISTER" deploy \
	--args-file "$V16/wasm/cardano-v2.deploy.bin" --args-format bin -n ic

icp canister call "$TEEVM_CANISTER" module_metadata "(record { vk = $(blob "$CARDANO_VK") })" --query -n ic
teevm --identity "$CHARMS_ICP_IDENTITY" public-key --vk "$CARDANO_VK" --scheme ed25519
```

`module_metadata` must return `version = 2` with `previous_hash` set. `teevm public-key` must return the same `CARDANO_VKEY` as step 3.

### 7. Deploy the Scrolls, Ethereum verifier, and metadata guests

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
	teevm check --wasm "$V16/wasm/$guest-v1.wasm"
	charms teevm sign --wasm "$V16/wasm/$guest-v1.wasm" \
		--remote-signer "charms/v16/$guest" \
		--version 1 \
		--out "$V16/wasm/$guest-v1.deploy.bin" \
		--pubkey-out "$V16/keys/$guest.pub"
	icp canister call "$TEEVM_CANISTER" deploy \
		--args-file "$V16/wasm/$guest-v1.deploy.bin" --args-format bin -n ic
done

for guest in eth_verifier metadata; do
	vk=$(jq -r ".${guest}_vk" "$CHARMS_V16_PINS_FILE")
	teevm --identity "$CHARMS_ICP_IDENTITY" public-key --vk "$vk" --scheme schnorr-secp256k1
done
```

Each `deploy` must return the VK pinned in step 2. Confirm both `teevm public-key` outputs verify, then pin the two 32-byte BIP-340 keys:

```bash
pin eth_verifier_pubkey <ETH_VERIFIER_VK schnorr-secp256k1 key hex>
pin metadata_signer_v16_pubkey <METADATA_VK schnorr-secp256k1 key hex>
```

The Scrolls guests have no single key to pin. Their keys are derived per output.

### 8. Commit final pins, Cardano blueprint, and canister mappings; verify `charms spell vk`

The pins file is now final. Open one pull request targeting `main` that commits:

- The finalized public pins JSON (`$CHARMS_V16_PINS_FILE`), **and** wires release builds to compile it in. Note: `charms-verifier/build.rs` currently reads `CHARMS_V16_PINS_FILE` only from the environment, and `.github/workflows/release.yml` does not set `CHARMS_V16_PINS_FILE`. Before tagging a production release, wire the committed pins file as the default in `charms-verifier/build.rs` (preferred, so both local builds and `.github/workflows/release.yml` embed the production pins without extra env vars) or pass `CHARMS_V16_PINS_FILE=<committed-pins-path>` in `.github/workflows/release.yml`; otherwise builds compile in the fail-closed `[0; 32]` / `None` sentinels.
- The `[config.mainnet]` section of `cardano/aiken.toml` and `cardano/plutus-mainnet.json`.
- Any updated mainnet canister IDs in `scrolls/.icp/data/mappings/ic.ids.json` and `scrolls/canister_ids.json`.

After that PR merges to `main`, build the `charms` CLI component from that commit without pointing at your local `$V16/pins.json`, and confirm `charms spell vk` prints `"version": 16` and `"vk": "<SPELL_VK>"`:

```bash
# When the committed pins file is wired as the default in charms-verifier/build.rs:
env -u CHARMS_V16_PINS_FILE cargo build --locked --release --target wasm32-wasip3 -p charms-cli --features component
# (If wired only via CHARMS_V16_PINS_FILE in .github/workflows/release.yml, pass that committed repo path here instead of `env -u`.)
CHARMS_COMPONENT=target/wasm32-wasip3/release/charms_cli.wasm ./bin/charms spell vk
```

Anyone can rebuild `charms-spell-checker` with the committed pins file and compare its BLAKE3 hash with `SPELL_VK`.

### 9. Upgrade the Ethereum proxy

The new `CharmsApply` pins `ETH_VERIFIER_PUBKEY`, and the new `Charms` implementation pins `METADATA_SIGNER_V16_PUBKEY`. The token implementation and the legacy `metadataSigner` stay the same.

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

Proceed to [Tagging and publishing the release](#tagging-and-publishing-the-release).

## Track B — Routine maintenance within a protocol version

Use this track for non-breaking releases during an active protocol version (for example `v16.0.1` or `v16.1.0`). The immutable spell checker and its `(SPELL_VK, V16_FALCON_PUBKEY)` never change during a protocol version.

### Update a chain guest at its existing VK

Replace an updatable chain guest at its existing VK to ship new guest code (for example, changing chain-specific transaction handling). Load the existing committed production pins file without overwriting it so the rebuilt module compiles in the same `(SPELL_VK, V16_FALCON_PUBKEY)` (plus `v16_cardano_script` / `pre_v16_burn_script_hash` for Cardano and `bitcoin_finality_vkey` for metadata); unset pins compile to fail-closed sentinels.

Sign with the same ICP identity (`CHARMS_ICP_IDENTITY` or `--identity`) and the exact same remote signer identifier `charms/v16/<guest>` against `7rqb7-fqaaa-aaaay-aafsa-cai` (`$0.25` per sign; confirm the printed VK matches `<guest>_vk` before submitting). If the original deploy used an offline keyfile instead of the remote signer, pass `--key "$V16/keys/<guest>.json"` instead of `--remote-signer`.

```bash
export CHARMS_V16_PINS_FILE=<path-to-committed-production-pins.json>
jq -e '.spell_vk and .v16_falcon_pubkey and .v16_cardano_script and .pre_v16_burn_script_hash and .bitcoin_finality_vkey' "$CHARMS_V16_PINS_FILE" >/dev/null

guests/build-guests.sh
cp target/teevm-guests/<binary>.wasm "$V16/wasm/<guest>-v<N>.wasm"
teevm check --wasm "$V16/wasm/<guest>-v<N>.wasm"

charms teevm sign --wasm "$V16/wasm/<guest>-v<N>.wasm" \
	--remote-signer "charms/v16/<guest>" \
	--version <N> \
	--previous-wasm "$V16/wasm/<guest>-v<N-1>.wasm" \
	--out "$V16/wasm/<guest>-v<N>.deploy.bin"
icp canister call "$TEEVM_CANISTER" deploy \
	--args-file "$V16/wasm/<guest>-v<N>.deploy.bin" --args-format bin -n ic

VK=$(jq -r ".${guest}_vk" "$CHARMS_V16_PINS_FILE")
icp canister call "$TEEVM_CANISTER" module_metadata "(record { vk = $(blob "$VK") })" --query -n ic
# For guests with a fixed signing_nonce=0 key (cardano: ed25519; eth_verifier / metadata: schnorr-secp256k1):
teevm --identity "$CHARMS_ICP_IDENTITY" public-key --vk "$VK" --scheme <scheme>
```

Use a version that is not lower than the stored version (by convention, increment by 1). teeVM rejects a replacement without the matching `previous_hash` before charging. Version `0xffffffff` freezes the module against every later deploy, so use it only to retire a guest permanently.

After the deploy, `module_metadata` must report the new version, and `teevm public-key` must return the exact same key as before (`CARDANO_VKEY`, `ETH_VERIFIER_PUBKEY`, or `METADATA_SIGNER_V16_PUBKEY`; Scrolls keys are derived per output).

### Upgrade Charms ICP canisters in place

To ship updated code to `charms_blobs` or any of the five Charms finality canisters without changing their canister IDs or keys:

```bash
cd scrolls
icp deploy <canister> --mode upgrade --no-create -e ic
icp canister status <canister> -e ic
cd ..
```

In-place upgrade on a finality canister preserves its write-once hedge secret `S` and cached Falcon-1024 public key, and `post_upgrade` warms `(sk, pk)` back into heap memory in the background. Verify `hedge_status` stays `Ready` and the public key query (`vkey` or `finality_public_key`) matches the pinned key. Never touch the four pre-v16 signing canisters or `charms_metadata`.

### Upgrade the Ethereum Charms implementation in place

Use this procedure for a contract-only `Charms` upgrade within v16 that changes neither the spell VK nor `CharmsApply`, such as adding `adminSetMetadata`. Charms keeps one VK per spell version, so this upgrade does not change the spell VK, redeploy `CharmsApply`, or replace `CharmToken`.

Confirm that `forge build --sizes` and `ethereum/scripts/check-storage-layout.py` pass before you deploy. Then read the live parameters from the proxy, verify that `APPLY()` matches `0x53140eefb510582ebb6Abaccb9E3b7e4311eB708`, and deploy the new `Charms` implementation with those constructor arguments. Upgrade the proxy with empty calldata `0x`, then verify the proxy state with `Deploy.check`:

```bash
cd ethereum
forge soldeer install
export RPC_URL=<Ethereum mainnet RPC URL>
PROXY=0x7f7ab9224782dE7a20e89E6fc0DE52Ff6b48d8f0
APPLY=0x53140eefb510582ebb6Abaccb9E3b7e4311eB708
ADMIN=$(cast call "$PROXY" 'admin()(address)' --rpc-url "$RPC_URL")
TOKEN=$(cast call "$PROXY" 'tokenImplementation()(address)' --rpc-url "$RPC_URL")
LEGACY_SIGNER=$(cast call "$PROXY" 'metadataSigner()(address)' --rpc-url "$RPC_URL")
METADATA_SIGNER_V16=$(cast call "$PROXY" 'metadataSignerV16()(bytes32)' --rpc-url "$RPC_URL")
CURRENT_APPLY=$(cast call "$PROXY" 'APPLY()(address)' --rpc-url "$RPC_URL")
test "$(printf '%s' "$CURRENT_APPLY" | tr '[:upper:]' '[:lower:]')" = \
	"$(printf '%s' "$APPLY" | tr '[:upper:]' '[:lower:]')" || exit 1
ETH_VERIFIER_PUBKEY=$(cast call "$APPLY" 'ETH_VERIFIER_PUBKEY()(bytes32)' --rpc-url "$RPC_URL")

forge create src/Charms.sol:Charms --rpc-url "$RPC_URL" --account <admin> --broadcast \
	--constructor-args "$APPLY" "$TOKEN" "$LEGACY_SIGNER" "$METADATA_SIGNER_V16"
cast send "$PROXY" 'upgradeToAndCall(address,bytes)' <Charms implementation address> 0x \
	--rpc-url "$RPC_URL" --account <admin>

forge script script/Deploy.s.sol --rpc-url "$RPC_URL" \
	--sig 'check(address,address,address,bytes32,bytes32)' \
	"$PROXY" "$ADMIN" "$LEGACY_SIGNER" "$ETH_VERIFIER_PUBKEY" "$METADATA_SIGNER_V16"
cd ..
```

`upgradeToAndCall` reverts unless the caller is the proxy admin and the new implementation reports a `tokenImplementation` with code whose `charms()` points to this proxy, a non-zero `metadataSigner`, and a non-zero `metadataSignerV16`. It does not require `tokenImplementation` to equal the current address. `Deploy.check` reverts unless the proxy still reports `ADMIN`, `LEGACY_SIGNER`, `ETH_VERIFIER_PUBKEY`, `METADATA_SIGNER_V16`, and spell version 16.

After the upgrade, the proxy admin can publish or update metadata for a non-vault tag-`t` app without a metadata signature by calling `adminSetMetadata` through `ethereum/script/SetMetadata.s.sol`. Pass a `<version>` greater than `adminMetadataVersion(app)`. Start at `1` when the app has no prior admin publication:

```bash
cd ethereum
forge script script/SetMetadata.s.sol \
	--sig 'runAdmin(string,address,uint64)' <metadata.json> "$PROXY" <version> \
	--rpc-url "$RPC_URL" --account <admin> --broadcast
cd ..
```

### CLI or component-only release

When a release changes only workspace libraries, the `charms` CLI, or `charms-verifier` without touching guests, canisters, or contracts, verify the `Cargo.toml` version matches the planned tag and proceed directly to [Tagging and publishing the release](#tagging-and-publishing-the-release).

## Tagging and publishing the release

GitHub release artifacts are built and published by [`.github/workflows/release.yml`](.github/workflows/release.yml).

### Optional dry run (`workflow_dispatch`)

Before pushing a tag, you can trigger the `Release` workflow manually via `workflow_dispatch` on `main`. It builds all three `wasm32-wasip3` components, packages `charms-cli-v<cargo_version>-<short_sha>.tar.gz`, verifies `SHA256SUMS.txt`, smoke-tests the unpacked CLI under Wasmtime 51.0.2, and uploads the `charms-release-artifacts` workflow artifact (7-day retention) without creating a GitHub Release.

### Cut and push the release tag

Ensure `Cargo.toml`'s `[workspace.package].version` matches `<X.Y.Z>` (for a tag `v<X.Y.Z>` or prerelease `v<X.Y.Z>-<label>`) and that the commit is on `main`:

```bash
git checkout main && git pull --ff-only origin main
git tag -a v<X.Y.Z> -m "Release v<X.Y.Z>"
git push origin v<X.Y.Z>
```

On a `v*` tag push, `.github/workflows/release.yml` performs these steps:

1. **Verifies tag ancestry and version:** confirms the tagged commit is an ancestor of `origin/main` and that `${TAG#v}` matches `charms`'s version from `cargo metadata --locked` (exact match or `<cargo_version>-*` prerelease).
2. **Builds the three `wasm32-wasip3` release components** (with pinned `clang-23` verified against LLVM GPG fingerprint `6084F3CF814B57C1CF12EFD515CF4D18AF4F7421` and `--locked`):
   - `charms_cli.wasm` (`-p charms-cli --features component`)
   - `charms.wasm` (`--features component`)
   - `charms_verifier.wasm` (`-p charms-verifier --features component`)
3. **Packages and checksums artifacts:**
   - `charms-cli-<TAG>.tar.gz` extracting to `charms-cli-<TAG>/` containing `charms`, `charms-app-new`, `charms-app-build`, `charms-package-name`, `charms-app-template/` (from `app-template/`), `charms.wasm` (from `charms_cli.wasm`), and `LICENSE`
   - Standalone `charms.wasm`, `charms_cli.wasm`, and `charms_verifier.wasm`
   - `SHA256SUMS.txt` covering all four artifacts
4. **Smoke-tests** the unpacked CLI (`charms --version` and `charms --help`) under pinned Wasmtime 51.0.2.
5. **Attests build provenance** for `dist/*` via `actions/attest-build-provenance`.
6. **Publishes the GitHub Release** via `gh release create --verify-tag --generate-notes` (adding `--prerelease` automatically when the tag contains `-`), or uploads assets if the release already exists.

**What `.github/workflows/release.yml` does not do:**

- It does **not** set `CHARMS_V16_PINS_FILE` (as noted in Track A, Step 8, production pins must be wired into the build before tagging a production release).
- It does **not** publish Rust crates to crates.io. If publishing root workspace crates (`charms-data`, `charms-sdk`, `charms-app-runner`, `charms-client`, `charms-verifier`, `charms`, `charms-cli`), publish them manually in dependency order from the tagged commit. Guest crates, PocketIC crates, and `ethereum/vectors` are marked `publish = false`.
- It does **not** deploy ICP canisters, teeVM guests, Cardano scripts, or Ethereum contracts.

## Post-release checks

After `.github/workflows/release.yml` finishes green:

1. **Verify the GitHub Release** contains `charms-cli-<TAG>.tar.gz`, `charms.wasm`, `charms_cli.wasm`, `charms_verifier.wasm`, `SHA256SUMS.txt`, and build-provenance attestations.
2. **Download and smoke-test the published tarball:**

   ```bash
   sha256sum --check SHA256SUMS.txt
   tar -xzf "charms-cli-<TAG>.tar.gz"
   "charms-cli-<TAG>/charms" --version
   "charms-cli-<TAG>/charms" spell vk
   ```

   Confirm `--version` reports `<X.Y.Z>` and `spell vk` prints the expected protocol version and `SPELL_VK`.
3. **Verify live infrastructure** for any surface touched by the release:
   - Affected `scrolls/` canisters: `icp canister status <canister> -e ic`, `hedge_status` (`Ready`), `tip --query` (PoW finality), or `stats --query` (`charms_blobs`).
   - Updated teeVM guests: `module_metadata` reports the new version and `teevm public-key` matches the pinned key.
   - Upgraded Ethereum proxy: `forge script script/Deploy.s.sol --sig 'check(address,address,address,bytes32,bytes32)' ...` succeeds.

## Post-release version bump

The workspace version convention tracks the protocol version in the major component (`16.0.0` matches `CURRENT_VERSION = 16`) and uses minor/patch increments (`16.0.1`, `16.1.0`) for releases within the same protocol version.

When opening the next release cycle after cutting a tag, commit a version bump (`chore(workspace): bump Charms components to version <NEXT>`) updating:

- `[workspace.package].version` and internal path-dependency `version = "..."` entries in root `Cargo.toml`.
- Internal `version = "..."` path-dependency pins in member crates (`charms-app-runner`, `charms-cli`, `charms-client`, `charms-sdk`, `charms-verifier`), `guests/*/Cargo.toml`, `scrolls/src/*/Cargo.toml`, and `teevm-pocket-tests/Cargo.toml`.
- `cardano/aiken.toml` (`version`) when bumping the protocol version.
- `app-template/Cargo.toml.liquid` (`charms-sdk` version) once the corresponding `charms-sdk` version is published to crates.io.
- Every affected lockfile (`Cargo.lock`, `ethereum/vectors/Cargo.lock`, `guests/*/Cargo.lock`, `scrolls/Cargo.lock`, `scrolls/src/finality_falcon/pocket-tests/Cargo.lock`, `teevm-pocket-tests/Cargo.lock`).

Confirm no stale internal version pins remain (`rg '<OLD_VERSION>' --glob '*Cargo.toml' --glob '*Cargo.lock'`) and run `just test-all` before merging.

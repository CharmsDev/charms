# BUILD.md

Build, test, and repository layout for Charms. People and coding agents use this file when they compile, test, or change the workspace.

## Build Commands

`just` with no recipe prints the list. `just test` runs the root workspace, charms-client, and doctests. `just test-all` runs every CI suite. `just test-pocket` runs the PocketIC suite. It uses `TEEVM_WASM` and `TEEVM_LEDGER_WASM`, or the wasm files under `$TEEVM_DIR`, which defaults to `$HOME/teevm`. `just install` builds the `wasm32-wasip3` component with the test profile. It installs the `charms` shell wrapper, helper scripts, app template, and `charms.wasm` under `${XDG_DATA_HOME:-$HOME/.local/share}/charms`. It links `~/.local/bin/charms` to that wrapper. `just uninstall` removes that install. `just build-all` builds every release artifact in this repository. The Rust runner is `cargo nextest run` when `cargo-nextest` is on `PATH`, and `cargo test` otherwise. Override it with `just test-runner='cargo test' test` or `CARGO_TEST_RUNNER`.

```bash
# Run the workspace tests. `cargo test` builds the host library and the `charms` binary.
cargo test --locked --workspace

# Run a single test
cargo test <test_name>

# Test charms-client. Default features verify pre-v16 Groth16 proofs.
cargo test --locked -p charms-client

# Build the charms-verifier component. jco transpile is in charms-verifier/README.md.
cargo build --locked --target wasm32-wasip3 -p charms-verifier --features component

# Build the charms CLI component. WASI stays at 0.3.0.
# .cargo/config.toml points secp256k1-sys at clang-23.
# `bin/charms` is the POSIX wrapper that starts Wasmtime.
cargo build --locked --target wasm32-wasip3 -p charms-cli --features component
./bin/charms --version
wasmtime run -S cli,http,p3 --dir . target/wasm32-wasip3/debug/charms_cli.wasm spell prove --identity id.pem ...

# Build the charms component. The WIT exports are `prove` and `extract-and-verify-spell`.
cargo build --locked --target wasm32-wasip3 --features component

# Install the CLI locally. Uses the test profile (`opt-level = 3`, LTO off).
# Writes the wrapper, helper scripts, the app template, and `charms.wasm` to
# `${XDG_DATA_HOME:-~/.local/share}/charms`. `XDG_DATA_HOME` is used only when
# it is set and absolute. Links `~/.local/bin/charms` to that wrapper.
# Removes leftover Charms files from `~/.cargo/bin`.
# Put `~/.local/bin` on `PATH`. Wasmtime 51 must be on `PATH`.
# `WASMTIME` selects another Wasmtime binary.
just install
charms --help
# just uninstall

# Build every release artifact. Needs the Rust wasm targets, clang 23, Aiken, and Foundry.
# Does not deploy canisters or contracts. Does not build teeVM.
# CHIP-0020 bench crates clone Helios and are not part of this recipe.
just build-all

# Host the charms component in JavaScript. jco 1.44.0 and preview3-shim 0.15.1
# speak wasi:http. Node 26 or a JSPI-enabled browser is required.
npx @bytecodealliance/jco@1.44.0 transpile target/wasm32-wasip3/debug/charms.wasm -o dist/charms --name charms

# Host the verifier component in JavaScript. Same jco and Node 26 JSPI requirement.
npx @bytecodealliance/jco@1.44.0 transpile target/wasm32-wasip3/debug/charms_verifier.wasm -o dist/charms-verifier --name charms-verifier

# Build the eight teeVM guest modules into target/teevm-guests/ (fails over the 10 MiB cap)
guests/build-guests.sh

# Test one guest crate (each guest crate is its own Cargo workspace)
cargo test --locked --manifest-path guests/charms-cardano-guest/Cargo.toml

# Test charms_metadata, charms_blobs, scrolls_ethereum, and the finality canisters
cargo test --locked --manifest-path scrolls/Cargo.toml -p charms_metadata -p charms_blobs -p finality_pow -p finality_falcon -p scrolls_ethereum -p finality_bitcoin -p finality_litecoin -p finality_dogecoin -p finality_cardano

# Run the PocketIC guest tests. Needs the teeVM and ledger wasm files.
TEEVM_WASM=<teevm>/target/wasm32-unknown-unknown/release/teevm.wasm \
TEEVM_LEDGER_WASM=<teevm>/target/wasm32-unknown-unknown/release/teevm_ledger.wasm \
    cargo test --locked --manifest-path teevm-pocket-tests/Cargo.toml

# Check and build the Cardano validators
(cd cardano && aiken fmt --check && aiken check && aiken build)

# Test the Ethereum contracts
(cd ethereum && forge test)

# Build an app to WASM
charms app build
```

`secp256k1-sys` compiles C against a WASI sysroot. On Ubuntu, install `wasi-libc` and link `/usr/include/<target>` and `/usr/lib/<target>` to the `wasm32-wasi` directories. Guest builds use `wasm32-wasip1` and Ubuntu's clang. The charms component uses `wasm32-wasip3` and needs clang 23. That target's thread-context ABI uses `__wasm_get_stack_pointer`, and Ubuntu's clang still emits the old `__stack_pointer` global. `apt.llvm.org` packages `clang-23`.

## Project Overview

Charms is a Rust framework for programmable assets on Bitcoin, Litecoin, Cardano, and Ethereum. Users create "spells" (transaction metadata) that define creation and transformation of "charms" (bundles of tokens, NFTs, and app state) attached to UTXOs. The current protocol version is **V16**.

Version 16 certifies spells with teeVM, a canister on the Internet Computer (ICP) that runs WASI (`wasm32-wasip1`) guest modules and signs their stdout with keys derived from each module's verification key (VK). The production teeVM canister is `tacke-5iaaa-aaaay-aae4q-cai` on subnet `re2t4-faa75-v3vhk-kdmdr-uyrkl-aik2l-ixd6u-p3fyr-zlfkc-6c5af-zae`. The pinned teeVM remote signer canister is `7rqb7-fqaaa-aaaay-aafsa-cai`. A v16 spell proof is a 1280-byte Falcon-1024 (`Fn_Dsa_1024_V0_4_0`) signature by the immutable spell-checker module. Version 16 has no SP1 prover, no Groth16 wrapper, no mock proving, and no Charms fee output.

The design is `docs/plans/2026-11-27-0145-charms-v16-teevm-spell-verification-design.md`. The release runbook is `RELEASE.md`.

## Targets

The `charms` crate builds for these targets:

- **`charms` shell wrapper.** `bin/charms` is a POSIX shell script. It finds `charms.wasm` next to itself, from `CHARMS_COMPONENT`, or in the Cargo `wasm32-wasip3` layout, then runs `wasmtime run -S cli,http,p3`. It preopens `.` and the directories of file arguments (creating parent directories for `--out` and `--pubkey-out`), forwards `CHARMS_*` and `RUST_LOG`, and exposes `CHARMS_ICP_IDENTITY` only for IC-calling commands (`spell`, `blob`, `finality`, `teevm sign --remote-signer`, `teevm signer`, `teevm balance`). `app new` and `app build` dispatch to `bin/charms-app-new` and `bin/charms-app-build`. `app keygen` and `teevm keygen` run in the component, print JSON on stdout, and the wrapper writes the file with mode `0600`. `just install` writes the wrapper, helpers, template, and component to `${XDG_DATA_HOME:-$HOME/.local/share}/charms` and links `~/.local/bin/charms` to the wrapper. `just stage-cli` writes the same files to `target/debug`.
- **CLI component** (`charms-cli`, `wasm32-wasip3`, `--features component`). `wasi:cli/run` is the command. `spell prove`, `teevm sign --remote-signer`, `teevm signer`, and `teevm balance` open `teevm-wasi-p3` `Session` or `SignerSession` transports and call the `charms` / `teevm-core` libraries. PEM parsing stays in `charms-cli`. teeVM and signer sessions accept unencrypted PKCS#8 (`PRIVATE KEY`) Ed25519 or secp256k1 and SEC1 (`EC PRIVATE KEY`) secp256k1 PEM files.
- **`charms` component** (`wasm32-wasip3`, `--features component`). The WIT exports are `prove` and `extract-and-verify-spell`. `prove` takes JSON of a `ProveRequest` and an Ed25519 or secp256k1 identity, then returns JSON of the chain transactions. `extract-and-verify-spell` takes JSON of a `Tx` and returns CBOR of the verified spell. `Session::mainnet` is the production session. `Session::open` is only for PocketIC and local tests with `--features test-overrides`. jco 1.44 maps HTTP through `@bytecodealliance/preview3-shim`. Node 26 or a JSPI-enabled browser is required.
- **`charms-verifier` component** (`wasm32-wasip3`) for browsers and Node. The WIT export is `extract-and-verify-spell`. It takes JSON of a `Tx` and returns CBOR of the verified spell. Default features verify released v0 to v15 Groth16 proofs. The crate also compiles in `SPELL_VK` and `V16_FALCON_PUBKEY`. It does not prove. Use this component when you only need to read a spell. It is much smaller than the `charms` component.

Every proving target calls teeVM directly (`public_keys`, `prepare`, `run`) as an authenticated ICP principal and refuses the anonymous principal. Apps and teeVM guests stay `wasm32-wasip1`.

## Workspace Architecture

The root Cargo workspace has these crates:

- **charms** (root): client library (`cdylib` + `rlib`) and the `wasm32-wasip3` component. Builds spells, calls teeVM through `teevm-wasi-p3`, and builds Bitcoin, Litecoin, Cardano, and Ethereum transactions. The WIT exports are `prove` and `extract-and-verify-spell`. The `teevm` feature is the session transport. The `component` feature adds the WIT exports.
- **charms-cli**: the `charms` command line as a library (`cdylib` + `rlib`) and `wasm32-wasip3` component, plus the `bin/charms` wrapper.
- **charms-data**: Core data types: `UtxoId`, `Charms`, `Transaction`, `App`, `Data`, plus `VersionedApp` and `AppSignature` for versioned apps. Uses CBOR serialization via ciborium.
- **charms-client**: Multi-chain transaction handling, deployment pins (`V16DeploymentPins`), and spell verification. Defines `NormalizedSpell` and `NormalizedTransaction`, the v16 Falcon-1024 check (via `teevm-core`), and the frozen verification keys for v0 through v15. Optional features:
  - `pre-v16-groth16` verifies released v0 to v15 SP1 Groth16 proofs with pure-Rust `ark-bn254`. `charms-client` and `charms-verifier` enable it by default. Pass `--no-default-features` to leave it out.
- **charms-verifier**: Library (`cdylib` + `rlib`) and `wasm32-wasip3` component. The WIT export is `extract-and-verify-spell`. Default features verify released v0 to v15 Groth16 proofs. `build.rs` compiles `SPELL_VK`, `V16_FALCON_PUBKEY`, and the deployment pins in. Scrolls canisters keep using the `rlib`.
- **charms-sdk**: Minimal SDK for app developers. Provides the `main!` and `app_version!` macros and re-exports `charms_data` as `charms_sdk::data`.
- **charms-app-runner**: WASM execution environment using wasmi. Runs apps compiled to `wasm32-wasip1` with a minimal WASI shim, meters cycles via fuel, and verifies versioned-app signatures.

The teeVM guest crates live under `guests/`, outside the root workspace. Each one has its own `Cargo.lock` and builds for `wasm32-wasip1`:

| Crate (binary) | Module VK | Lifecycle | Job |
| --- | --- | --- | --- |
| `guests/charms-spell-checker` | `SPELL_VK` | Immutable (`signed: None`), signs with `Fn_Dsa_1024_V0_4_0` | Verifies a spell and its `prev_txs` recursively, then prints CBOR `(spell_vk, spell)` |
| `guests/charms-scrolls-bitcoin-guest` | `SCROLLS_BITCOIN_VK` | Developer-signed, updatable | Verifies a Bitcoin Scrolls spend and prints the Tapscript sighash |
| `guests/charms-scrolls-litecoin-guest` | `SCROLLS_LITECOIN_VK` | Developer-signed, updatable | Same as Bitcoin, for Litecoin |
| `guests/charms-scrolls-dogecoin-guest` | `SCROLLS_DOGECOIN_VK` | Developer-signed, updatable | Verifies a Dogecoin Scrolls spend and prints the legacy P2PKH `SIGHASH_ALL` digest |
| `guests/charms-cardano-guest` (`charms-cardano-guest`, `charms-cardano-guest-stub`) | `CARDANO_VK` | Developer-signed, updatable | Verifies a Cardano transaction body and prints its hash. The stub is the trapping version 1 bootstrap |
| `guests/charms-eth-verifier-guest` | `ETH_VERIFIER_VK` | Developer-signed, updatable | Verifies a v16 proof and prints the `CharmsApply` digest |
| `guests/charms-metadata-guest` | `METADATA_VK` | Developer-signed, updatable | Verifies a Bitcoin finality certificate and a reference NFT and prints the `Charms.setMetadata` digest |

`guests/charms-scrolls-guest-common` holds the Scrolls logic that the Bitcoin, Litecoin, and Dogecoin guests share. Each guest's `build.rs` compiles in only the pins it uses (from `charms-verifier/v16-mainnet-pins.json` when `CHARMS_V16_PINS_FILE` is unset), so a module's VK changes only when one of its own pins changes. Any pin omitted from an explicit `CHARMS_V16_PINS_FILE` (such as `{}`) compiles to a sentinel that the guest rejects.

Other directories:

- **cardano/**: Aiken (Plutus V3) project. `v16_charms` is `V16_CARDANO_SCRIPT`: one validator parameterized by `app_vk`, whose `mint` and `spend` handlers only require `CARDANO_VKEY_HASH` in `extra_signatories`. `pre_v16_burn` is an always-fail script with hash `PRE_V16_BURN_SCRIPT_HASH` (`0c1af4c02d5c61fc1976fec764becf8ffe6fe863dc90c468d4864313`). `aiken.toml` sets a zero `cardano_vkey_hash` for local checks.
- **ethereum/**: Foundry project. `CharmsApply` verifies v16 spells with BIP-340 against `ETH_VERIFIER_PUBKEY`. `Charms.setMetadata` verifies v16 metadata with BIP-340 against `metadataSignerV16` and keeps the legacy ECDSA `metadataSigner` path.
- **scrolls/**: A separate workspace of ICP canisters managed with `icp-cli` (`scrolls/icp.yaml`). See `scrolls/BUILD.md` for canister build, test, and deployment commands.
  - `finality_falcon` is the shared hedged Falcon-1024 (`fn-dsa` 0.4.0) signing library built on `teevm-hedge`. Each finality canister combines a chain-scoped ICP vetKD key with a write-once 32-byte operator hedge secret `S` on an AMD SEV-SNP confidential subnet and signs locally with `raw_rand`.
  - `finality_pow` is the shared PoW finality library. It implements a checkpointed, retarget-validated canonical `HeaderTree` persisted in `ic-stable-structures`, permissionless `submit_headers`, Dogecoin AuxPoW and DigiShield retargeting, hybrid depth-and-chainwork finality, and Merkle inclusion with the 64-byte leaf guard.
  - `finality_bitcoin`, `finality_litecoin`, and `finality_dogecoin` run `HeaderTree` (SHA-256d on Bitcoin, Scrypt on Litecoin, Scrypt AuxPoW on Dogecoin) and sign `SHA-256("charms/<chain>/finality/v1" || txid || u64_be(block_height))` with hedged Falcon-1024.
  - `finality_cardano` verifies a Mithril certificate chain back to the pinned `MITHRIL_GENESIS_VK` and `MITHRIL_NETWORK = "mainnet"`, Merkle inclusion, and a depth of at least 180 blocks for both the target transaction (`T1`, with at least one regular output) and a confirming transaction (`T2`) referencing `(tx_id(T1), i)` with `i < len(T1.body.outputs)` via `inputs`, `reference_inputs`, or `collateral_inputs`. It signs `SHA-256("charms/cardano/finality/v1" || tx_body_hash)` with hedged Falcon-1024.
  - `scrolls_ethereum` (`j2w4j-gqaaa-aaaay-aagia-cai`) certifies Ethereum beam finality with a beacon light client and signs `SHA-256("charms/ethereum/finality/v1" || chain_id || charms_address || eth_tx_id)` with hedged Falcon-1024.
  - `charms_blobs` stores immutable BLAKE3 hash-indexed blobs in stable memory (`ic-stable-structures`) for off-chain spell payloads, charging cycles on `put` and serving blobs over Candid (`get`, `has`, `stats`) and the ICP HTTP gateway (`/<64-hex-blake3>`).
  - `charms_metadata` (`z4e4c-oqaaa-aaaak-qzlqq-cai`) signs legacy token metadata with threshold ECDSA, key `key_1`, derivation path `["scrolls", "metadata"]`. `sign_metadata` signs `CharmsMetadata(appKey, version, metadataHash)`, and `version` is the Bitcoin block time.
  - The pre-v16 canisters `scrolls_bitcoin_v15` (`rpgc6-oqaaa-aaaak-qy3uq-cai`, crate `scrolls_bitcoin`), `scrolls_bitcoin_v14` (`lmbwh-3qaaa-aaaak-qunha-cai`), `scrolls_litecoin` (`ya3wx-vqaaa-aaaak-qzmja-cai`), and `scrolls_cardano` (`tty7k-waaaa-aaaak-qvngq-cai`) hold keys for pre-v16 outputs. Do not delete or upgrade them.
- **test-vectors/**: Deterministic CBOR and public-values vectors shared by Rust, Wasm, the guests, and Solidity.
- **teevm-pocket-tests/**: Standalone crate that runs the v16 guests and the Cardano stub on teeVM in PocketIC. The tests need `TEEVM_WASM` and `TEEVM_LEDGER_WASM`.
- **scripts/**: Helper scripts. `mint-cardano-token.sh` mints a Cardano token.
- **CHIPs/**: Charms Improvement Proposals. CHIP-0020 is Charms on Ethereum. CHIP-0420 is token metadata.
- **docs/**: Design notes, the recorded Bitcoin-to-Ethereum eBTC beam, and solution notes.

## Key Concepts

**Spell**: YAML/JSON structure (deserialized directly into `NormalizedSpell`) defining inputs, outputs, apps, and charm transformations. CLI handling in `charms-cli/src/cli/` and `src/spell/`. Types in `charms-client/src/lib.rs`.

**App**: WebAssembly program implementing `app_contract(app: &App, tx: &Transaction, x: &Data, w: &Data) -> bool`. An `App` is `tag` (char: `'t'` token, `'n'` NFT, `'s'` Scroll, or custom), `identity` (32-byte hash), and `vk` (32-byte verification key). String format: `tag/identity_hex/vk_hex`.

- **Immutable app**: `vk = SHA256(wasm binary)`.
- **Versioned app**: `vk = SHA256(signing public key)`. Each spell carries a BIP-340 `AppSignature` authorizing the binary and version. Managed with `app keygen`, `app sign`, and `app verify`. `app build` auto-signs when `.charms/app-key.json` exists.

**Charms**: `BTreeMap<App, Data>`, a bundle of app states attached to a UTXO.

**Data**: CBOR-based dynamic value wrapping `ciborium::Value`.

**teeVM module VKs**:

- An immutable module's VK is `BLAKE3(decompressed wasm)`.
- A developer-signed module's VK is `BLAKE3(scheme_id || dev_pubkey)`. A replacement signs `BLAKE3(u32be(version) || new_hash || previous_hash)` and keeps the VK and every derived runtime key.
- The six chain guests use six distinct developer keys (stable remote signer identifiers `charms/v16/<guest>` on `7rqb7-fqaaa-aaaay-aafsa-cai`, or offline Falcon-1024 keyfiles), so their VKs differ.
- Remote signer custody and cost: each paid call (`sign` or `public-key`) to `7rqb7-fqaaa-aaaay-aafsa-cai` costs `$0.25` from the caller's teeVM ledger credit balance. Each derived Falcon-1024 key is tied to `(msg_caller, identifier)`, the signer canister's write-once hedge secret `S`, and canister survival. Keep offline backups of both the ICP identity PEM and `S`.
- Every chain guest pins v16's one `(SPELL_VK, V16_FALCON_PUBKEY)` pair for the life of v16.

**Proof pipeline**:

1. `charms` seals a `SpellProverInput` to the key from `prepare(SPELL_VK, nonce)`.
2. `charms` calls `run` on `SPELL_VK` with `schemes = {Fn_Dsa_1024_V0_4_0}`.
3. `charms-spell-checker` runs the app contracts and checks every `prev_tx`. A v16 `prev_tx` verifies under `V16_FALCON_PUBKEY` with a `public_keys` attestation signed by the teeVM `attestation_key`. A v0 to v15 `prev_tx` verifies with Groth16 over BN254.
4. The guest prints deterministic CBOR `(spell_vk, spell)`. That is the public values, and teeVM signs it with Falcon-1024.

**Transaction protocol**:

- **Bitcoin, Litecoin, and Dogecoin**: A single transaction. A 39-byte `OP_RETURN` BLAKE3 commitment (`OP_RETURN PUSH4(0xf09f928e) PUSH32(blake3(cbor))`) commits to the off-chain CBOR `(NormalizedSpell, Proof)` pair (which can be stored in `charms_blobs`) next to the coin outputs and change; inline `OP_RETURN` payloads (including legacy `b"spell"` markers) remain accepted for compatibility. A bad v16 signature makes the spell an empty virtual spell. See `src/tx/bitcoin_tx.rs` and `charms-client/src/utxo_tx.rs`.
- **Cardano**: Charms are plain Cardano native tokens (CNTs), so plain transfers run under ledger rules alone. A mint, burn, or Scrolls spend uses `V16_CARDANO_SCRIPT` applied to the app VK, carries a bytes datum `(spell, falcon_proof, input_permutation)` on one of the last two outputs, and lists `CARDANO_VKEY_HASH` in `required_signers`. `CARDANO_VK` checks the whole body and signs its hash with Ed25519. Pre-v16 tokens migrate by burning them or locking them at `PRE_V16_BURN_SCRIPT_HASH` in the transaction that mints the v16 tokens. The client verifies released v0 to v15 proofs. Pre-v16 Cardano signing stays in `scrolls_cardano`. Cardano NFT charms are rejected. See `src/tx/cardano_tx/` and `charms-client/src/cardano_tx.rs`.
- **Ethereum**: `CharmsApply` takes the spell, its `spellVk`, and a 1280-byte Falcon proof plus a BIP-340 signature from `ETH_VERIFIER_VK`. `Charms.setMetadata` takes a BIP-340 signature from `METADATA_VK` with `version = (1 << 63) + proven_block_height`.

**Scrolls**: On Bitcoin and Litecoin, a v16 Scrolls output is a Taproot output with internal key `NUMS_H` and one leaf `<P> OP_CHECKSIG`, where `P` is the `Schnorr_Secp256k1` key teeVM derives for `SCROLLS_BITCOIN_VK` or `SCROLLS_LITECOIN_VK` and a 32-byte `signing_nonce`. On Dogecoin, a v16 Scrolls output is a legacy P2PKH output whose `Ecdsa_Secp256k1` compressed public key `P` teeVM derives for `SCROLLS_DOGECOIN_VK` and the same `signing_nonce`:

- `signing_nonce = SHA-256(anchor_32 || prev_vout_le || vout_le)`, a 40-byte preimage built from the creating transaction's first input.
- For a non-coinbase creator, `anchor_32` is that input's `prev_txid` in wire byte order.
- For a coinbase creator, `anchor_32` is the BIP34 block height as 4 little-endian bytes followed by 28 zero bytes, and `prev_vout` is `0xffffffff`.

`charms-spell-checker` checks each listed Scrolls output against a `public_keys` attestation. To spend, `charms` seals a `ScrollsSpendInput`, calls `run` on the Scrolls VK, attaches the witness `[sig, tapscript, control_block]`, and broadcasts. If teeVM can no longer sign for `P`, coins in Scrolls outputs are stuck permanently.

**Beaming**: Cross-chain charm movement. The source spell marks an output in `beamed_outs` (hash of the destination UTXO id [+ nonce]). The destination spell claims it via `tx_ins_beamed_source_utxos` (`--beamed-from`). The source transaction must carry a Falcon-1024 finality certificate from its chain's finality canister, passed through `--prev-txs`. `charms-spell-checker` and `METADATA_VK` verify only that signature. They do not check Mithril chains, header chains, or Ethereum light-client proofs.

## CLI Structure

Main commands in `charms-cli/src/cli/`. The `charms` wrapper runs every command. `app new` and `app build` stay in shell scripts. Every other command runs in the component.

- `spell check` - Run app contracts locally in WASM (`--spell`, `--app-bins`, `--private-inputs`, `--app-signatures`, `--prev-txs`, `--beamed-from`, `--chain`)
- `spell prove` - Prove a spell through teeVM and print the chain transactions (adds `--identity` or `CHARMS_ICP_IDENTITY`, `--teevm-canister`, `--change-address`, `--fee-rate`, and `--collateral-utxo` for Cardano)
- `spell vk` - Print the protocol version and `SPELL_VK`
- `tx show-spell` - Extract and display a spell from a transaction (`--tx`, `--chain`, `--json`)
- `tx build` - Encode an Ethereum Charms record as `transact` calldata
- `app new <NAME>` - Create a new app from the vendored `app-template` (shell script)
- `app build` - Build the app to `wasm32-wasip1` (auto-signs versioned apps)
- `app vk [PATH] [--pubkey <FILE>]` - Show the verification key (SHA256 of the WASM binary, or of the public key for versioned apps)
- `app keygen [--out <FILE>]` - Generate a BIP-340 signing key (default `.charms/app-key.json`, mode `0600`)
- `app sign [--key] [--bin] [--out]` - Sign an app binary (default out `<wasm>.sig.yaml`)
- `app verify [--bin] [--sig]` - Verify an app binary's signature(s)
- `teevm keygen --out <FILE>` - Generate an offline Falcon-1024 teeVM developer key (mode `0600`)
- `teevm vk (--pubkey <FILE> | --wasm <FILE>)` - Print a developer-signed module VK (from a key JSON or hex public-key file), or an immutable module VK
- `teevm sign --wasm <FILE> [(--key <FILE> | --remote-signer <TEXT> | --remote-signer-hex <HEX>) --version <N> [--previous-wasm <FILE> | --previous-hash <HEX>]] [--out <FILE>] [--pubkey-out <FILE>] [--allow-oversized] [--identity <FILE>]` (alias `sign-deploy`) - Write a Candid `DeployRequest` for teeVM `deploy`, with the module gzipped when that is smaller. Without a signing flag it writes an immutable deploy. With `--remote-signer` or `--remote-signer-hex`, checks the full encoded deploy size before making one paid `$0.25` `sign_program` call to `7rqb7-fqaaa-aaaay-aafsa-cai`, verifies the returned public key and signature locally via `teevm_core::verify_deploy`, and optionally writes the hex public key to `--pubkey-out`. Refuses a module over 10 MiB, and a request over the 2 MiB ICP ingress limit unless `--allow-oversized`
- `teevm signer public-key (--identifier <TEXT> | --identifier-hex <HEX>) [--out <FILE>] [--identity <FILE>]` - Fetch the 1793-byte Falcon-1024 public key for `(caller, identifier)` from `7rqb7-fqaaa-aaaay-aafsa-cai` (`$0.25`)
- `teevm signer sign (--identifier <TEXT> | --identifier-hex <HEX>) --digest <HEX> [--identity <FILE>]` - Sign a 32-byte hex digest under `(caller, identifier)` via `7rqb7-fqaaa-aaaay-aafsa-cai` (`$0.25`) and print JSON `{public_key, signature, vk}`
- `teevm balance [--identity <FILE>]` - Print the caller's teeVM ledger credit balance in microcents
- `util dest` - Derive a hex `dest` from a Bitcoin, Litecoin, Cardano, or Ethereum address (`--addr`) or a Cardano proxy address (`--apps`)
- `completions <SHELL>` - Generate static shell completion scripts

## Configuration

- `CHARMS_V16_PINS_FILE` - Path to a JSON `V16DeploymentPins` file (hex values) that `build.rs` in `charms-verifier` and in every guest compiles in. When unset, builds embed the committed v16 mainnet pins from `charms-verifier/v16-mainnet-pins.json`. To request an unpinned build, point `CHARMS_V16_PINS_FILE` at a JSON file containing `{}`.
- `CHARMS_V16_<FIELD>` - Overrides one pin, for example `CHARMS_V16_SPELL_VK`.
- The wrapper and the component also read those two variables at run time and override the pins compiled into `charms-verifier`.
- Any pin omitted from an explicit pins file compiles to a fail-closed sentinel. An omitted `teevm_canister_id` means the production canister.
- `CHARMS_ICP_IDENTITY` - Unencrypted ICP identity PEM (PKCS#8 `PRIVATE KEY` for secp256k1 or Ed25519, or SEC1 `EC PRIVATE KEY` for secp256k1) for `spell prove`, `spell check`, `blob`, `finality`, and remote-signer `teevm` commands (`teevm sign --remote-signer`, `teevm signer`, `teevm balance`). teeVM and the remote signer refuse the anonymous principal.
- `CHARMS_COMPONENT` - Path of the `wasm32-wasip3` component that the `charms` wrapper runs.
- `WASMTIME` - Wasmtime binary that the `charms` wrapper starts. The default is `wasmtime` on `PATH`.
- `just install` copies the test-profile component to `${XDG_DATA_HOME:-$HOME/.local/share}/charms/charms.wasm`. The installed wrapper loads that file when `CHARMS_COMPONENT` is unset.

## Testing

Tests use property-based testing with proptest. Shared vectors in `test-vectors/` and `ethereum/test/vectors/` keep Rust, Wasm, the guests, and Solidity in agreement.

## Toolchains

- Rust 1.100.1 (Edition 2024). See `rust-toolchain.toml`. It is the first stable release whose prebuilt `wasm32-wasip3` standard library exists. Apps and teeVM guests target `wasm32-wasip1` with that same compiler.
- Clang 23, Wasmtime 51.0.2, jco 1.44.0, and `@bytecodealliance/preview3-shim` 0.15.1 for the CLI, proving, and verifier components. `wasip3` is 0.12.0, matching `teevm-wasi-p3`. The `charms` wrapper is POSIX shell and does not need Python.
- Foundry v1.8.5 for `ethereum/`.
- Aiken v1.1.24 for `cardano/`.

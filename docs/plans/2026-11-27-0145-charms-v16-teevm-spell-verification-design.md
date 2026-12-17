---
title: "Charms v16 Design: teeVM Spell Verification"
type: feat
date: 2026-11-27
artifact_contract: ce-unified-plan/v1
product_contract_source: ce-plan-bootstrap
execution: code
---

# Charms v16 Design: teeVM Spell Verification

## Goal capsule

- **Objective.** Version 16 certifies spells with six WASI (`wasm32-wasip1`) teeVM guests: an immutable spell-checker (`SPELL_VK`, one immutable module per version) and five developer-signed updatable chain guests (Bitcoin Scrolls `SCROLLS_BITCOIN_VK`, Litecoin Scrolls `SCROLLS_LITECOIN_VK`, Cardano `CARDANO_VK` paired with one immutable repo-hosted Aiken validator `V16_CARDANO_SCRIPT`, Ethereum verifier `ETH_VERIFIER_VK`, and Ethereum metadata `METADATA_VK`). One client library (`charms`) calls teeVM directly as an authenticated ICP principal from Rust, a browser, Node, Bun, or a WASI CLI. Pre-v16 Groth16 proofs remain verifiable in `charms-spell-checker`, pre-v16 Cardano spends stay unchanged, and v16 transactions add no Charms or Scrolls fee outputs.
- **Target runtime.** `teevm/teevm` main `b86b027cda6114fe59963fe49247d9cebde2b90b`.
- **Stop conditions.** Stop if any guest exceeds teeVM's 40B instruction cap (covering pre-v16 Groth16, `public_keys` attestation, and Mithril verification in `charms-spell-checker`, plus Falcon-1024 verification in each chain guest). Do not invent teeVM APIs absent from the pinned runtime. Do not delete or upgrade canisters holding keys for pre-v16 outputs.
- **Execution.** Design document only. Implementation lands in follow-up pull requests, and deployment follows U4.

## Product contract

### Pinned values

Later sections refer to these values by name instead of restating them.

| Name | Value or derivation | Scope |
| --- | --- | --- |
| teeVM runtime | `teevm/teevm` main `b86b027cda6114fe59963fe49247d9cebde2b90b` | All v16 guests and `charms` |
| teeVM canister | `tacke-5iaaa-aaaay-aae4q-cai` on subnet `re2t4-faa75-v3vhk-kdmdr-uyrkl-aik2l-ixd6u-p3fyr-zlfkc-6c5af-zae` (`re2t4-...`) | Production |
| `SignatureScheme::Fn_Dsa_1024_V0_4_0` | `scheme_id = "fn-dsa-1024-v0-4-0"`, `fn-dsa = "=0.4.0"`, `HASH_ID_RAW`, `fn_dsa::DOMAIN_NONE` (`b""`), 1793 B pubkey, 1280 B sig, hedged via `raw_rand` | Sole scheme on `SPELL_VK`, developer deploys, `attestation_key` |
| `SignatureScheme::Schnorr_Secp256k1` | `scheme_id = "schnorr-secp256k1"`, 32 B x-only BIP-340 pubkey, 64 B raw sig (`k256::schnorr::SigningKey::sign_raw`), hedged via `raw_rand`, `committed` enforced | `SCROLLS_BITCOIN_VK`, `SCROLLS_LITECOIN_VK`, `ETH_VERIFIER_VK`, `METADATA_VK` |
| `SignatureScheme::Ed25519` | `scheme_id = "ed25519"`, 32 B pubkey, 64 B RFC 8032 sig over raw stdout, `committed` enforced | `CARDANO_VK` only (never `SPELL_VK`) |
| `SPELL_VK` | 32 B, `BLAKE3(decompressed wasm)` (`signed: None`), one immutable module per spell-checker version. Replaces SP1 key `0x00764be83874ba96706a4134fc8c09ccc40f60a2988a6106f9a9134b1acfa4e9` in place. | `charms-lib/src/lib.rs`, `src/cli/spell.rs`, `charms-client`, current pin in all five chain guests |
| Developer deploy digest | First deploy (`previous_hash: None`) signs `BLAKE3(u32be(version) \|\| new_hash)` where `new_hash = BLAKE3(decompressed wasm)`. Any replacement (including `CARDANO_VK`'s bootstrap-to-production deploy) requires `previous_hash: Some(BLAKE3(stored_wasm))` and signs `BLAKE3(u32be(version) \|\| new_hash \|\| previous_hash)`. Omitting `previous_hash` on a replacement is rejected before charging. Signed under `Fn_Dsa_1024_V0_4_0` (no `signing_nonce`). Replacements permit `version >= stored.version` (an equal version replaces the module, bound to `previous_hash`, and only `< stored.version` is rejected). `version = 0xffffffff` (`u32::MAX`) freezes permanently against every later deploy, including another at `0xffffffff`. | `SCROLLS_BITCOIN_VK`, `SCROLLS_LITECOIN_VK`, `CARDANO_VK`, `ETH_VERIFIER_VK`, `METADATA_VK` |
| `V16_FALCON_PUBKEY` | 1793 B key per spell-checker version from `public_keys(spell_vk, [0u8; 32], {Fn_Dsa_1024_V0_4_0})` (a new immutable `spell_vk` yields a new key) | Current pin in all five chain guests, accepted earlier pairs in later spell-checkers, and `charms` |
| `attestation_key` | 1793 B key from `attestation_key()`, bound by CBOR tag 55799 IC `Certificate` over `/canister/<canister_id>/certified_data = SHA-256("teevm/v0/certified-attestation-key" \|\| public_key)` | Verifies `public_keys` attestations (`DomainContext(b"teevm/v0/public-keys")`) |
| teeVM KDF and HPKE | `SK = BLAKE3-KDF("teevm/v0/signing-nonce", SS' \|\| signing_nonce \|\| scheme_id)` (exact 32 B `signing_nonce`). Sealing uses `MLKEM1024-P384` (1665 B key from `prepare`). | `PublicKeyRequest`, `RunRequest` |
| teeVM caps | Gzipped Wasm up to 10 MiB decompressed (2 MiB ingress), 40B instructions (`exec_guest`), 64 MiB guest memory, 1 MiB stdout | All six guests |
| `SCROLLS_BITCOIN_VK`, `SCROLLS_LITECOIN_VK`, and `signing_nonce` | Two developer-signed updatable `BLAKE3("fn-dsa-1024-v0-4-0" \|\| dev_pubkey)` programs with distinct developer public keys and separate `Schnorr_Secp256k1` keys; each has its chain fixed at build time, so `SCROLLS_BITCOIN_VK != SCROLLS_LITECOIN_VK` and their per-output keys differ. Frozen v0 `signing_nonce = SHA-256(prev_txid \|\| prev_vout \|\| vout)` (40 B preimage, no chain tag). | Bitcoin and Litecoin Scrolls |
| Taproot constants | `NUMS_H = 0x50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0`, sole leaf `<P> OP_CHECKSIG` (`0x20 \|\| P[0..32] \|\| 0xac`, 34 B, `LeafVersion::TapScript` `0xc0`, no recovery leaf), `TapSighashType::Default` (`0x00`), 135 WU witness (`[sig (64 B), tapscript (34 B), control_block (33 B)]`) | `charms-spell-checker`, `SCROLLS_BITCOIN_VK`, `SCROLLS_LITECOIN_VK`, `charms` |
| Cardano constants | `CARDANO_VK` (`BLAKE3("fn-dsa-1024-v0-4-0" \|\| cardano_developer_public_key)`, distinct from the other four chain-guest developer keys), 32 B `CARDANO_VKEY`, 28 B `CARDANO_VKEY_HASH = Blake2b-224(CARDANO_VKEY)`, immutable Plutus V3 `V16_CARDANO_SCRIPT` (`cardano/`), always-fail `PRE_V16_BURN_SCRIPT_HASH`, untouched pre-v16 `CHARMS_APP_PROXY_SCRIPT` (`590244...`), `V15_NFT_TX_HASH:0`, `SCROLLS_WITHDRAW_SCRIPT_HASH` | `CARDANO_VK`, `V16_CARDANO_SCRIPT`, `charms-spell-checker`, `charms` |
| Mithril finality | `MITHRIL_NETWORK = "mainnet"` (certificate metadata network name, aggregator `release-mainnet` at `https://aggregator.release-mainnet.api.mithril.network/aggregator`), 32 B Ed25519 `MITHRIL_GENESIS_VK = bf428cb98a0bedcffa901b02bc1e0c519bcc0ab34b178ac4d9050e14394f27b0` (decoded raw key from `release-mainnet/genesis.vkey`), depth at least 180 Cardano blocks (about 1 hour) | `charms-spell-checker`, `charms` |
| Ethereum constants | `Charms` proxy `0x7f7ab9224782dE7a20e89E6fc0DE52Ff6b48d8f0`, `MAX_PUBLIC_VALUES = 96 KiB`, `falconProof.length == 1280`, updatable `ETH_VERIFIER_VK` (`ETH_VERIFIER_PUBKEY`, `ETH_VERIFIER_DOMAIN`), updatable `METADATA_VK` (`METADATA_SIGNER_V16_PUBKEY`, `METADATA_V16_DOMAIN`), legacy 65 B ECDSA `metadataSigner` (neither `CharmsApply` nor `Charms.setMetadata` pins `PROGRAM_VKEY` or `SPELL_VK`) | Ethereum guests and contracts |
| v16 metadata version | `uint64` `version = (1 << 63) + proven_block_height` (checkpoint-anchored proven block height, never header timestamp), assuming legacy Unix seconds stay below `2^63` | `METADATA_VK`, `charms`, `Charms.setMetadata` v16 path, `abi.encode` digest |
| Production `mock` pin | `mock = false` compiled in. Mock tests use a separate test VK. | Production chain guests and client metadata paths |
| Pre-v16 and finality canisters | Pre-v16 only: `scrolls_bitcoin` (`rpgc6-oqaaa-aaaak-qy3uq-cai`), `scrolls_bitcoin` v14 (`lmbwh-3qaaa-aaaak-qunha-cai`), `scrolls_litecoin` (`ya3wx-vqaaa-aaaak-qzmja-cai`), `scrolls_cardano` (`tty7k-waaaa-aaaak-qvngq-cai`). v16 and pre-v16: `scrolls_ethereum`. | Pre-v16 spends and Ethereum finality |

### Module lifecycles

teeVM deploys immutable and developer-signed updatable modules via `deploy(DeployRequest { wasm_module, vk, signed })`. `module_metadata(ModuleMetadataRequest { vk })` returns `Immutable` or `Updatable { version, signature_scheme, public_key, previous_hash, signature }` as an uncertified query.

- **Immutable spell-checker (`SPELL_VK`, `signed: None`).** Each `charms-spell-checker` version is a single immutable deploy with `signed: None` and `SPELL_VK = BLAKE3(decompressed wasm)` (no stub, no developer key, and no in-place replacement; an immutable VK rejects `signed: Some(...)`, and anyone can verify its Wasm via BLAKE3). It permits only `Fn_Dsa_1024_V0_4_0` for runtime proofs. Deploying a new spell-checker version produces a new `SPELL_VK` and a new Falcon public key because teeVM derives the module seed `SS'` from the VK.
- **Updatable chain guests (`signed: Some(...)`).** `SCROLLS_BITCOIN_VK`, `SCROLLS_LITECOIN_VK`, `CARDANO_VK`, `ETH_VERIFIER_VK`, and `METADATA_VK` deploy developer-signed under `Fn_Dsa_1024_V0_4_0` per Developer deploy digest, each with `vk = BLAKE3("fn-dsa-1024-v0-4-0" || that guest's developer public key)`. The five developer public keys are pairwise distinct so all five VKs differ (`SCROLLS_BITCOIN_VK != SCROLLS_LITECOIN_VK`, each still with its chain fixed at build time). Updates keep `SS'`, HPKE keys, `vk`, and runtime keys unchanged (so Scrolls addresses, `CARDANO_VKEY_HASH`, `ETH_VERIFIER_PUBKEY`, and `METADATA_SIGNER_V16_PUBKEY` stay fixed) while letting later updates rotate the pinned current spell-checker or change chain spell extraction. An updatable VK rejects `signed: None`, and `version = 0xffffffff` freezes permanently (`CARDANO_VK` is never frozen at `0xffffffff`).
  - **Direct first deploy.** `SCROLLS_BITCOIN_VK`, `SCROLLS_LITECOIN_VK`, `ETH_VERIFIER_VK`, and `METADATA_VK` do not embed their own runtime keys, so their `version = 1` first deploy (`previous_hash: None`) can be the production binary.
  - **Cardano two-step bootstrap (`CARDANO_VK`).** Because `CARDANO_VK` embeds compiled `V16_CARDANO_SCRIPT` (which contains `CARDANO_VKEY_HASH`), its `version = 1` first deploy (`previous_hash: None`) seals the runtime key and must not be able to produce a signature (for example, a trapping stub). After `CARDANO_VKEY` is revealed and immutable `V16_CARDANO_SCRIPT` is compiled with `CARDANO_VKEY_HASH` hardcoded, production `charms-cardano-guest` embeds that full unparameterized compiled script and deploys as a replacement (`version >= stored.version` with `previous_hash`), leaving `V16_CARDANO_SCRIPT` unchanged across later updates.
- **Pinned current spell-checker in chain guests.** Each of the five chain guests pins only the current `SPELL_VK` and that version's `V16_FALCON_PUBKEY` (never a list of earlier versions). It requires the spell-checker VK committed in the proof's public values, deterministic CBOR `(spell_vk, spell)`, to equal that pinned current `SPELL_VK`, and verifies the Falcon-1024 proof under that pinned `V16_FALCON_PUBKEY`. Chain guests do not check `spell.version == 16` because `charms-spell-checker` already enforces protocol version, while keeping `mock == false` and all chain-binding checks. After deploying a new immutable spell-checker and reading its Falcon public key via `public_keys`, the chain guests are updated via F6 to pin the new current `(SPELL_VK, V16_FALCON_PUBKEY)`, requiring no Cardano validator or Ethereum contract change.

### Spell-checker guest (`SPELL_VK`)

Protocol version stays 16. Version 16 replaces the SP1 key on `main` (`charms-lib/src/lib.rs`) in place and rejects it.

- **Compiled pins (single normative list).** Each immutable `charms-spell-checker` binary compiles these constants into Wasm and never trusts an unattested key or VK from stdin (it cannot embed its own `SPELL_VK` or Falcon public key, because both depend on the hash of the binary that would contain them):
  - Accepted earlier v16 `(spell_vk, falcon_pubkey)` pairs (empty on the initial v16 deploy; later versions embed the earlier versions they accept and may omit any revoked earlier version)
  - `SCROLLS_BITCOIN_VK`, `SCROLLS_LITECOIN_VK`, and `NUMS_H`
  - `CARDANO_VKEY_HASH`, `V16_CARDANO_SCRIPT`, and `PRE_V16_BURN_SCRIPT_HASH`
  - `MITHRIL_NETWORK` and `MITHRIL_GENESIS_VK`
  - Bitcoin and Litecoin SPV checkpoints
  - teeVM canister ID and authenticated `attestation_key`
- **Verification and stdout.** Keep `input.self_spell_vk` as the passed-through current VK without comparing it against a compiled-in `SPELL_VK`. For v16 `prev_txs`, verify earlier accepted versions against their compiled `(spell_vk, falcon_pubkey)` pairs; when a previous proof's committed spell-checker VK equals `input.self_spell_vk`, `SpellProverInput` supplies that Falcon public key with its teeVM `public_keys(self_spell_vk, [0u8; 32], {Fn_Dsa_1024_V0_4_0})` attestation, and the guest verifies the attestation under the pinned `attestation_key` (binding the key to `self_spell_vk`, `[0u8; 32]`, and the pinned teeVM canister ID). Verify versions 0 through 15 under frozen Groth16 keys. Apply the Cardano virtual-spell rule (Cardano model), Mithril finality for Cardano beams, checkpoint-anchored SPV finality for Bitcoin and Litecoin beams, and creation-time `tx.scrolls` enforcement (Scrolls guest). After copying inputs and coins back, write deterministic CBOR `(input.self_spell_vk, spell)` matching `charms_lib::SPELL_VK`, `charms_client::tx::to_serialized_pv`, and Ethereum `SpellCodec.publicValues(spellVk, spellCbor)`.
- **Signing call.** One `run` on the target spell-checker `SPELL_VK` with `schemes: {Fn_Dsa_1024_V0_4_0}`, `signing_nonce: [0u8; 32]`, and `committed: None` returns the Falcon-1024 proof in `response.signatures[&Fn_Dsa_1024_V0_4_0]`.

### Scrolls guest (Bitcoin)

`SCROLLS_BITCOIN_VK` handles v16 Bitcoin Scrolls outputs via Taproot script-path spending (BIP-341 and BIP-342) with untweaked BIP-340 keys. Bitcoin and Litecoin share one source crate (`charms-scrolls-guest/`) and the same spell rules and format, compiled into two developer-signed updatable programs (`SCROLLS_BITCOIN_VK` and `SCROLLS_LITECOIN_VK`) with distinct developer public keys, each program's chain fixed at build time, and separate `Schnorr_Secp256k1` keys. See Bitcoin and Litecoin differences for Litecoin deltas. All Rust Taproot, sighash, and BIP-340 code uses `rust-bitcoin` (`bitcoin::taproot`, `bitcoin::sighash`, `TaprootBuilder`, `ScriptBuf::new_p2tr`) and `secp256k1` (`secp256k1::XOnlyPublicKey`, `schnorr::Signature`), with no hand-rolled crypto.

- **Frozen v0 key derivation.** v16 Scrolls keys follow the teeVM v0 protocol and never change. Each output key is `P = xonly(sk*G)`, with `sk` from `SK = BLAKE3-KDF("teevm/v0/signing-nonce", SS' || signing_nonce || "schnorr-secp256k1")`, where `SS'` is the module's hedged seed for its VK (teeVM `src/teevm/src/signing.rs`). Its 40 B `signing_nonce` preimage (`prev_txid[0..32] || prev_vout_le[0..4] || vout_le[0..4]`, no chain tag) contains:
  - `prev_txid`: 32 B internal wire bytes from `creating_tx.input[0].previous_output.txid.to_byte_array()` (`charms_data::TxId.0`).
  - `prev_vout`: 4 B little-endian from `creating_tx.input[0].previous_output.vout.to_le_bytes()` (with `prev_txid`, `UtxoId::to_bytes()`).
  - `vout`: 4 B little-endian Scrolls output index (`out_index.to_le_bytes()`).
  - **Coinbase ban.** `creating_tx.input[0]` must not be the null outpoint (`prev_txid == [0u8; 32] && prev_vout == 0xffffffff`), matching `ensure_no_coinbase_scroll_outputs`.
  - **Test vector.** Display `prev_txid` `0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20` (wire `201f...0201`), `prev_vout = 1`, and `vout = 2` give preimage `201f1e1d1c1b1a191817161514131211100f0e0d0c0b0a0908070605040302010100000002000000` and `signing_nonce` `466f47be73d2a242a9fe0a79612941e3c0e627f0f12de6188447e0287fbfe61a`.
- **Taproot tree and accepted risk.** The 34 B P2TR script uses internal key `NUMS_H` and sole leaf `<P> OP_CHECKSIG` with no recovery leaf, where `P` is `keys[&Schnorr_Secp256k1]` from `teevm.public_keys(SCROLLS_BITCOIN_VK, signing_nonce, {Schnorr_Secp256k1})`. Untweaked Tapscript requires no teeVM tap-tweaking API. **Accepted risk.** If teeVM can no longer sign for `P`, coins in Scrolls outputs are stuck permanently.
- **Creation-time enforcement in `charms-spell-checker`.** Matching `check_scroll_outputs_are_listed` (`charms-client/src/lib.rs`), `charms-spell-checker` rejects any `SCROLL`-tagged output omitted from `spell.tx.scrolls` and any index not less than `spell.tx.outs.len()`. For non-empty `spell.tx.scrolls`, `SpellProverInput` supplies `PublicKeyResponse` (`{ keys, attestation }`) per `vout`. The guest selects the pinned Scrolls VK for the spell's chain (`SCROLLS_BITCOIN_VK` for Bitcoin, `SCROLLS_LITECOIN_VK` for Litecoin), rejects a coinbase `spell.tx.ins[0]`, recomputes `signing_nonce`, verifies `attestation` under `attestation_key` over `(scrolls_vk, signing_nonce, canister_id, keys)`, rebuilds the 34 B P2TR script, and requires `spell.tx.coins[vout].dest` to match. Any missing or invalid attestation, wrong `vk` (including an attestation from the other chain's Scrolls program), wrong `canister_id` or `signing_nonce`, unlisted `SCROLL`-tagged output, coinbase creator, or destination mismatch rejects the spell with no proof.
- **Spending stdin (`ScrollsSpendInput`, CBOR, no runtime chain selector).**
  1. `spending_tx: Vec<u8>` (raw consensus-serialized spending transaction).
  2. `input_index: u32` (Scrolls input index in `spending_tx.input`).
  3. `creating_tx: Vec<u8>` (raw consensus-serialized transaction producing `spending_tx.input[input_index].previous_output`).
  4. `prevouts: Vec<(u64, Vec<u8>)>` (`(value_sats, script_pubkey)` for every input, `prevouts.len() == spending_tx.input.len()`, BIP-341 `Prevouts::All`).
  5. `scrolls_pubkey: [u8; 32]` (x-only leaf key `P`).
- **Guest verification and stdout.** `SCROLLS_BITCOIN_VK` pins the current `SPELL_VK` and `V16_FALCON_PUBKEY`, `NUMS_H`, `mock = false`, and its build-time chain (Bitcoin):
  1. Deserialize both transactions. Verify `input_index < spending_tx.input.len()`, `prevouts.len() == spending_tx.input.len()`, non-coinbase `creating_tx.input[0]`, `creating_tx.compute_txid() == spending_tx.input[input_index].previous_output.txid`, and `prevouts[input_index] == creating_tx.output[vout]`.
  2. Parse `scrolls_pubkey`, rebuild the P2TR script, and verify `prevouts[input_index].script_pubkey` matches.
  3. Extract `(spell, proof)` from the unique `OP_RETURN "spell" <cbor>` output. Reject `spell.mock == true` and require `spell.tx.ins.is_none()` and `spell.tx.outs.len() <= spending_tx.output.len()`.
  4. Fill `spell.tx.ins` from `spending_tx.input` and `spell.tx.coins` from `spending_tx.output[..spell.tx.outs.len()]`.
  5. Rebuild deterministic CBOR `(SPELL_VK, spell)` with the pinned current `SPELL_VK` and verify `proof` under the pinned `V16_FALCON_PUBKEY` per Module lifecycles.
  6. Hardcode `TapSighashType::Default` (never read sighash type from stdin), compute the 32 B Tapscript sighash via `SighashCache::taproot_script_spend_signature_hash` over `Prevouts::All(&prevouts)` and `TapLeafHash` of `<P> OP_CHECKSIG`, and write those 32 raw bytes to stdout.
- **Client spend call.** Compute `signing_nonce` and `expected_sighash`, seal `ScrollsSpendInput` via `prepare`, call `run(SCROLLS_BITCOIN_VK, ..., {Schnorr_Secp256k1}, signing_nonce, Some(expected_sighash))`, and read the 64 B raw BIP-340 signature (no DER, no sighash byte). Build the 33 B `ControlBlock`, attach `[sig, tapscript, control_block]` to `spending_tx.input[input_index].witness`, repeat for each of the `k` Scrolls inputs, sign user inputs locally, and broadcast directly.

### Bitcoin and Litecoin differences

Litecoin shares the `OP_RETURN` container, builder, extractor (delegating extraction to the Bitcoin path), and `charms-scrolls-guest/` source crate with Bitcoin, keeping identical spell rules and format. Fee estimation on both chains accounts for 135 WU witness per Scrolls input and the 1280 B `OP_RETURN` proof. Five chain-specific parts stay separate:

- **Deployed Scrolls program and key.** Developer-signed updatable `SCROLLS_BITCOIN_VK` on Bitcoin versus developer-signed updatable `SCROLLS_LITECOIN_VK` on Litecoin (distinct developer public keys), each compiled with its chain fixed at build time and deriving its own `Schnorr_Secp256k1` keys.
- **Address codec.** Bech32m and Bech32 HRPs (`bc` and `tb` versus `ltc`, `tltc`, and `rltc`) and Base58 version bytes.
- **Dust threshold.** `DUST_LIMIT` (300 sats) on Bitcoin versus `litecoin_dust` on Litecoin.
- **Finality PoW hash.** SHA256d on Bitcoin versus scrypt (`scrypt_chain_is_final`) on Litecoin over the same 80 B header and Merkle proof shape from each chain's pinned SPV checkpoint.
- **Broadcast endpoint.** Bitcoin nodes and `mempool.space` versus Litecoin nodes and `litecoinspace.org`.

### Cardano model

Charms on Cardano are plain Cardano native tokens (CNTs). Plain CNT transfers run on pure Cardano ledger rules with no script, spell, inline datum, or teeVM signature. Cardano NFT charms (`app.tag == NFT`) are out of scope for v16 and rejected by `CARDANO_VK`.

- **Single Aiken validator (`V16_CARDANO_SCRIPT`).** Scripts run only for minting or burning CNTs (including beaming and pre-v16 migration) and for spending Scrolls. One immutable Plutus V3 validator in `cardano/` is parameterized by `app_vk` (`ByteArray`) and hardcodes `CARDANO_VKEY_HASH` when compiled after the first `CARDANO_VK` deploy reveals `CARDANO_VKEY`. Applying a different `app_vk` yields a different script hash, so a different `policy_id` and a different `spend_address`. Both `mint` and `spend` check only `list.has(tx.extra_signatories, CARDANO_VKEY_HASH)` and do not inspect the app. Version 16 drops the protocol-version NFT and withdraw script.
- **Cardano guest (`CARDANO_VK`).** `CARDANO_VK` follows the signed updatable lifecycle in Module lifecycles. Because the Falcon proof covers inputs and `outputs[..spell.tx.outs.len()]` but not `tx.body.mint` or trailing outputs, `CARDANO_VK` verifies the whole transaction body before signing:
  - **Pinned constants.** Pins the current `SPELL_VK` and `V16_FALCON_PUBKEY`, `mock = false`, the full unparameterized compiled `V16_CARDANO_SCRIPT` (which contains `CARDANO_VKEY_HASH`), untouched pre-v16 `CHARMS_APP_PROXY_SCRIPT`, and `PRE_V16_BURN_SCRIPT_HASH`. From `V16_CARDANO_SCRIPT`, `CARDANO_VK` applies each `app_vk` to derive the concrete script and script hash for that app's minting `policy_id` and Scrolls `spend_address`.
  - **Original-body hashing.** `CARDANO_VK` and `charms` compute `Blake2b-256(original_tx_body_bytes)` via `pallas` (`KeepRaw`) or `cardano-serialization-lib`, never hashing a re-encoded struct.
  - **Guest input and authenticated `prev_txs`.** `CARDANO_VK` accepts the Cardano transaction CBOR (which may lack the guest's own signature in its witness set, leaving `Blake2b-256(original_tx_body_bytes)` unchanged) plus deduplicated raw CBOR of every spent previous transaction in `tx.body.inputs`, verifying `Blake2b-256(prev_tx_body_raw) == in_tx_hash` and `in_index < prev_tx.body.outputs.len()`.
  - **Datum output rule.** Matching `charms-client/src/cardano_tx.rs` lines 93 through 110, `CARDANO_VK` and `charms` scan the last two outputs from the end (`outputs.iter().rev().take(2)`) for a `ConwayFormatTxOut` with `DatumOption::Datum` carrying `PlutusData::Bytes` on a change-addressed min-ADA output (no fee output). They take the first bytes datum and reject ambiguous cases, including bytes datums on both of the last two outputs. The bytes decode to CBOR `(spell, falcon_proof, input_permutation)` with `spell.tx.outs.len() < outputs.len()`.
  - **Proof check.** Require `spell.mock == false`, `spell.tx.ins.is_none()`, and bijection `input_permutation` on `0..tx.body.inputs.len()`. Fill `spell.tx.ins` in permutation order and `spell.tx.coins` from `outputs[..spell.tx.outs.len()]`, rebuild deterministic CBOR `(SPELL_VK, spell)` with the pinned current `SPELL_VK`, and verify `falcon_proof` under the pinned `V16_FALCON_PUBKEY` per Module lifecycles.
  - **Inputs, outputs, and minting.** Require at least one v16 mint, burn, or Scrolls spend, and verify that each mint and each Scrolls spend uses the script hash derived from `V16_CARDANO_SCRIPT` for that app's `vk`. Verify every spent Scrolls input matches the spell. A Scrolls output is any output holding a non-token charm (`app.tag != TOKEN`, where an app is `(tag, identity, vk)`, including `SCROLL` and any other non-token tag). Allow at most one non-token app per output, while token charms may sit on the same output. Callers split outputs rather than parameterizing the spend script by an app set. That output must pay the `spend_address` for that one non-token app's `vk`, and no other output across `0..tx.body.outputs.len()` may pay any `V16_CARDANO_SCRIPT` spend-script address. Spell outputs must carry exact `TOKEN` CNT amounts, and no output in `0..tx.body.outputs.len()` (including trailing outputs `spell.tx.outs.len()..tx.body.outputs.len()`) may carry extra units of any spell `(policy_id, asset_name)`. Require `tx.body.mint` to match the expected `(policy_id, asset_name)` signed-amount map across all mints and burns, rejecting any unlisted policy, unlisted `asset_name` under shared `app.vk`, or mismatched amount, with no fee check.
  - **Pre-v16 to v16 migration.** Apps keep identical `(tag, identity, vk)`. Using pinned `CHARMS_APP_PROXY_SCRIPT` and `PRE_V16_BURN_SCRIPT_HASH`, verify that each migrated pre-v16 `TOKEN` quantity from authenticated `prev_txs` is retired in the same transaction that mints matching v16 CNTs, either by locking old CNTs to `PRE_V16_BURN_SCRIPT_HASH` in an output across `0..tx.body.outputs.len()` or burning them in `tx.body.mint`. Reject any positive pre-v16 mint and any v16 migration mint without matching retirement in the same transaction.
  - **Signing.** `CARDANO_VK` outputs the 32 B `tx_body_hash` (`Blake2b-256(original_tx_body_bytes)`). teeVM signs with `Ed25519` (`signing_nonce = [0; 32]`, `committed = Some(tx_body_hash)`). The client attaches `Vkeywitness(CARDANO_VKEY, ed25519_sig)` in `tx.witness_set.vkeywitnesses` plus user witnesses without altering `tx.body` or `script_data_hash`, and Cardano L1 verifies the witness natively.
- **Virtual-spell rule (`charms-spell-checker`).** Using its compiled pins plus untouched `CHARMS_APP_PROXY_SCRIPT`, `charms-spell-checker` uses a Cardano `prev_tx`'s spell only if its proof verifies and it is a co-signed mint, burn, or Scrolls spend (for v16, `CARDANO_VKEY_HASH` in `required_signers` with a valid Ed25519 `Vkeywitness` over its original raw body hash. For pre-v16, valid pre-v16 verification). Otherwise it treats any datum as empty and untrusted and builds a virtual spell from ledger output CNTs (`policy_id`, `asset_name`, quantity), matching `CardanoTx::virtual_spell`. Anyone can send ADA or CNTs to a Scrolls address in a plain transfer and spend those CNTs in a later spell, while no non-token state is accepted unless created by a proven co-signed spell.
- **Beam finality via Mithril.** The client fetches a Mithril certificate and Cardano transactions Merkle proof from the `release-mainnet` aggregator for the beam source transaction. `charms-spell-checker` verifies three checks in-guest:
  1. Certificate chain verifies back to pinned `MITHRIL_GENESIS_VK` (Ed25519-genesis) and `MITHRIL_NETWORK` (never client-supplied).
  2. Merkle inclusion proves the beam source transaction (by original-body `Blake2b-256` hash) is in the certified set.
  3. The beam source transaction is at least 180 Cardano blocks behind the certified tip.
  Trust assumes an honest stake quorum among Mithril signers (`https://eprint.iacr.org/2021/916`). `MITHRIL_GENESIS_VK` is the decoded 32 B raw Ed25519 key from `https://raw.githubusercontent.com/IntersectMBO/mithril/main/mithril-infra/configuration/release-mainnet/genesis.vkey` (published as hex of a JSON byte array, referenced from Mithril `networks.json`), matching current Ed25519-genesis mainnet certificates.
- **Future Mithril dual genesis bundle (documented, not pinned).** `https://raw.githubusercontent.com/IntersectMBO/mithril/main/mithril-infra/configuration/release-mainnet/genesis-dual.vkey` (Mithril issue `https://github.com/IntersectMBO/mithril/issues/3388`, published 2026-09-28) publishes a v1 bundle for Mithril's future lagrange era: `01 20` followed by the same 32 B Ed25519 key, then `40`, then the 64 B Schnorr-over-Jubjub key `40d3862f0b46e668a2d6f77bb85336046c0665a56a6c7b5e4fa7fca75eb2a4a8529066891175ea370e6585b65415d9fe82690a4ab3fc8c074471e85082c6591340`. The initial v16 `charms-spell-checker` does not pin this bundle. When mainnet enters the lagrange era, a later immutable `charms-spell-checker` version can switch to the dual key, and the five chain guests are updated via F6 to pin that new current `(SPELL_VK, V16_FALCON_PUBKEY)` with no Cardano validator or Ethereum contract change.

### Ethereum model

Two developer-signed updatable `Schnorr_Secp256k1` guests verify v16 spells and metadata for Ethereum, while `scrolls_ethereum` handles beacon inclusion via ICP HTTP outcalls. On-chain contracts use an audited Solidity BIP-340 verifier (no hand-rolled crypto), reject zero `ecrecover` on every signature path, use `abi.encode` (never `abi.encodePacked`), and pass differential tests against Rust `secp256k1` on all official valid and invalid BIP-340 vectors.

- **Spell certification (`ETH_VERIFIER_VK` and `CharmsApply`).**
  - **Wire.** `CHET`, carried `spell_vk`, CBOR spell (with inputs), and `EthereumTx.proof` carrying `(schnorr_sig_64B || falcon_proof_1280B)` (1344 B) or a dedicated `falcon_proof` field alongside `schnorr_sig` in `transact` calldata. Native and placeholder spells keep an empty proof.
  - **Guest (`ETH_VERIFIER_VK`).** Pins the current `SPELL_VK`, `V16_FALCON_PUBKEY`, and `mock = false`. Takes `(chainId, charmsProxy, spellVk, spellCbor, falconProof)`, rejects `mock == true` or `spellVk != SPELL_VK`, rebuilds `publicValues = SpellCodec.publicValues(SPELL_VK, spellCbor)`, verifies `falconProof` under `V16_FALCON_PUBKEY`, and prints `digest = keccak256(abi.encode(ETH_VERIFIER_DOMAIN, chainId, charmsProxy, publicValues, keccak256(falconProof)))` (`signing_nonce = [0; 32]`, `committed = Some(digest)`).
  - **Contract (`CharmsApply`).** Drops pinned `PROGRAM_VKEY` and pins only `ETH_VERIFIER_PUBKEY` (fixed across `ETH_VERIFIER_VK` updates). Rebuilds `publicValues = SpellCodec.publicValues(spellVk, spellCbor)` from the carried `spellVk` without comparing it to a pinned key, checks `falconProof.length == 1280` and `MAX_PUBLIC_VALUES = 96 KiB` against the rebuilt `publicValues`, recomputes `digest` with `block.chainid` and `address(this)`, and verifies `(r, s)`. `ETH_VERIFIER_VK` accepts a spell only when `spellVk` equals its pinned current `SPELL_VK`, so rotating to a new spell-checker version requires no Ethereum proxy upgrade. Later spells extract and recursively verify the carried `spellVk` and Falcon-1024 proof in `charms-spell-checker`.
- **Metadata certification (`METADATA_VK` and `Charms.setMetadata`).**
  - **Guest (`METADATA_VK`).** Pins the current `SPELL_VK`, `V16_FALCON_PUBKEY`, `mock = false`, and a Bitcoin SPV checkpoint (height and header hash). Takes `(chainId, charmsProxy, txWithBlockProof)`, validates Bitcoin headers from the checkpoint, computes `uint64` `version = (1 << 63) + proven_block_height` (never header timestamp), verifies the creating spell (`mock = false`, under pinned `SPELL_VK` and `V16_FALCON_PUBKEY`, or pre-v16 Groth16) and reference NFT, and prints `digest = keccak256(abi.encode(METADATA_V16_DOMAIN, chainId, charmsProxy, key, version, metadataHash))` (`signing_nonce = [0; 32]`, `committed = Some(digest)`).
  - **Contract (`Charms.setMetadata`) and ordering.** The v16 path verifies BIP-340 signatures against `METADATA_SIGNER_V16_PUBKEY` (fixed across `METADATA_VK` updates, without pinning `SPELL_VK`) over that `abi.encode` digest with the same `uint64` `version = (1 << 63) + proven_block_height` used in `METADATA_VK`, `charms`, `Charms.setMetadata`'s v16 path, and the digest. Legacy ECDSA recovery against `metadataSigner` and `CharmsAuth`'s non-zero `metadataSigner()` check stay unchanged. Because legacy versions are Unix seconds below `2^63`, `(1 << 63) + proven_block_height` increases strictly with height, compares above every legacy publication, and keeps later legacy timestamps below it. The existing `version > rec.version` check orders both paths with no second comparison, no stored domain tag, and no `MetadataRecord` storage change.

### Client library

One crate, `charms`, targets Rust, a Wasm module or component (browser, Node, Bun), and a CLI binary (including WASI for Wasmtime). `charms-lib` is the Wasm entry exporting `SPELL_VK: [u8; 32]`.

- Calls teeVM directly (`public_keys`, `prepare`, `run`) as an authenticated ICP principal (static or Internet Identity) and refuses anonymous callers.
- Seals private inputs with `MLKEM1024-P384` HPKE from `prepare`.
- Links `fn-dsa = "=0.4.0"`, `rust-bitcoin`, and `secp256k1`, uses `uint64` `version = (1 << 63) + proven_block_height` and pins `mock = false` on production metadata paths, links no SP1 crate, and emits no fee outputs.

### Deployed components

| Component | Role | Details |
| --- | --- | --- |
| teeVM (`tacke-5iaaa-aaaay-aae4q-cai`) | v16 runtime | Subnet `re2t4-...`. Hosts `SPELL_VK`, `CARDANO_VK`, `SCROLLS_BITCOIN_VK`, `SCROLLS_LITECOIN_VK`, `ETH_VERIFIER_VK`, `METADATA_VK`. |
| `V16_CARDANO_SCRIPT` and `CHARMS_APP_PROXY_SCRIPT` | Cardano on-chain | Repo validator (`cardano/`) for v16. Untouched `CHARMS_APP_PROXY_SCRIPT` for pre-v16. |
| `CharmsApply` and `Charms` proxy | Ethereum on-chain | BIP-340 spell and metadata verification plus legacy ECDSA `metadataSigner` (Ethereum model). |
| `scrolls_ethereum` | Ethereum finality | Beacon light client via ICP HTTP outcalls (v16 and pre-v16). |
| Pre-v16 Scrolls canisters | Pre-v16 only | Untouched `scrolls_bitcoin` (v15 and v14), `scrolls_litecoin`, `scrolls_cardano` (`sign`, `V15_NFT_TX_HASH:0`, `SCROLLS_WITHDRAW_SCRIPT_HASH`, `vkey`, `finality_vkey`). |

### On-chain verification

| Chain | Wire location | Normative gate | Bad v16 signature |
| --- | --- | --- | --- |
| **Bitcoin** | `OP_RETURN`: push `spell`, push CBOR `(NormalizedSpell, Proof)`. `ins` and `coins` omitted. | `charms-spell-checker` and `SCROLLS_BITCOIN_VK` (Scrolls guest). Non-Scrolls verify Falcon-1024 in `charms` and next guest. | Empty virtual spell. |
| **Litecoin** | Same `OP_RETURN` layout (delegates extraction to Bitcoin). | `charms-spell-checker` and `SCROLLS_LITECOIN_VK` (Bitcoin and Litecoin differences). Non-Scrolls verify Falcon-1024 in `charms` and next guest. | Empty virtual spell. |
| **Cardano** | Plain transfers: none. Scripted transactions: CBOR `(spell, falcon_proof, input_permutation)` in one unambiguous bytes datum among the last two outputs, `CARDANO_VKEY_HASH` in `required_signers`, `Vkeywitness`. | `V16_CARDANO_SCRIPT`, `CARDANO_VK`, Cardano L1 Ed25519, Mithril finality (Cardano model). | Virtual spell from output CNTs. |
| **Ethereum** | `CHET`, carried `spell_vk`, CBOR spell (with inputs), and `(schnorr_sig_64B \|\| falcon_proof_1280B)` or dedicated `falcon_proof` field alongside `schnorr_sig`. Empty proof for native and placeholder spells. | `ETH_VERIFIER_VK`, `CharmsApply`, `METADATA_VK`, `Charms.setMetadata` (Ethereum model). | Extract error. |

### Pre-v16 proofs

- `charms-spell-checker` links `verify_snark_proof` (guest builds only) with frozen Groth16 keys for versions 0 through 15.
- `charms` links no SP1 crates. Local parsing handles display only, while `charms-spell-checker` verifies pre-v16 proofs cryptographically when spent or referenced by v16.
- Pre-v16 Scrolls canisters stay untouched for pre-v16 spends. Pre-v16 Cardano spends stay unchanged (`CHARMS_APP_PROXY_SCRIPT`, `V15_NFT_TX_HASH:0`, `SCROLLS_WITHDRAW_SCRIPT_HASH`, `scrolls_cardano.sign`, permutation in withdraw-0 redeemer).
- Pre-v16 Cardano CNTs migrate in one transaction (Cardano model). `Charms.setMetadata` keeps legacy ECDSA recovery ordered via `version > rec.version` (Ethereum model).

### teeVM interfaces and caps

Confirmed interfaces on the pinned teeVM runtime (caps and schemes are in Pinned values):

- `deploy(DeployRequest { wasm_module, vk, signed: opt Signed })` returns `DeployResult`.
- `module_metadata(ModuleMetadataRequest { vk })` returns `Immutable` or `Updatable { version, signature_scheme, public_key, previous_hash, signature }` (uncertified).
- `attestation_key()` (certified query) returns `attestation_key` and CBOR tag 55799 IC `certificate`. Verifiers authenticate against the IC root key and check certified `module_hash` and `controllers` before pinning.
- `public_keys(PublicKeyRequest { vk, signing_nonce, schemes: BTreeSet<SignatureScheme> })` returns `{ keys: BTreeMap<SignatureScheme, ByteBuf>, attestation: ByteBuf }`. The `attestation` signs `vk (32) || signing_nonce (32) || u8(canister_id.len()) || canister_id || u8(keys.len()) || (u8(scheme_id.len()) || scheme_id || u16be(key.len()) || key)...` in ascending UTF-8 `scheme_id` order.
- `signing_nonce: blob` (exact 32 B) applies to `PublicKeyRequest` and `RunRequest`. `RunResponse { committed, signatures: BTreeMap<SignatureScheme, ByteBuf> }`. Anonymous callers are refused.
- **40B instruction budget risk.** `exec_guest` must fit within 40B instructions, covering pre-v16 Groth16, `public_keys` attestation, and Mithril verification in `charms-spell-checker` plus Falcon-1024 verification in each chain guest. U1 measures all six guests on PocketIC and stops if any misses. No new teeVM API is required beyond the pinned runtime.

### Requirements

- **R1.** Deploy the six WASI teeVM guests per Module lifecycles.
- **R2.** Each immutable `charms-spell-checker` compiles its pins and enforces Spell-checker guest (`SPELL_VK`).
- **R3.** Version 16 verifies Falcon-1024 proofs over deterministic CBOR `(spell_vk, spell)`: each chain guest requires `spell_vk == SPELL_VK` under its pinned current `(SPELL_VK, V16_FALCON_PUBKEY)`, while `charms-spell-checker` verifies accepted earlier versions under compiled pairs and `input.self_spell_vk` under an attested `public_keys` response. Versions 0 through 15 verify in `charms-spell-checker` under frozen Groth16 keys. Shared deterministic-CBOR and `publicValues` vectors pass across Rust, Wasm, all guests, and Solidity.
- **R4.** `SCROLLS_BITCOIN_VK` and `SCROLLS_LITECOIN_VK` deploy developer-signed and updatable with distinct developer keys, each chain fixed at build time, and separate `Schnorr_Secp256k1` keys, enforcing Scrolls guest (Bitcoin) and Bitcoin and Litecoin differences using `rust-bitcoin` and `secp256k1`.
- **R5.** `charms` (Rust, Wasm for browser, Node, and Bun, and WASI CLI under Wasmtime) enforces Client library, including authenticated principals, `SPELL_VK` export, the v16 metadata version and `mock = false` on production metadata paths, zero SP1 crates, and zero fee outputs.
- **R6.** Chain enforcement matches Bitcoin and Litecoin differences, Cardano model (including Mithril beam finality and unchanged pre-v16 spends), and Ethereum model (including `abi.encode` digests, audited BIP-340 with differential tests, and v16 metadata ordering via `version > rec.version` alone).
- **R7.** Version-16 paths emit no fee outputs and never call pre-v16 Scrolls canisters.

### Key flows

- **F1. Prove spell.** Authenticated principal calls `prepare(SPELL_VK, nonce)` and `run` with sealed `SpellProverInput` (carrying `input.self_spell_vk`, `PublicKeyResponse` entries for `tx.scrolls` and for `self_spell_vk` when any `prev_tx` commits that VK, and Mithril proofs for Cardano beams), `{Fn_Dsa_1024_V0_4_0}`, `[0; 32]`, and `committed: None` to get the proof with no fee output.
- **F2. Create Scrolls output.** For each non-coinbase `vout` in `spell.tx.scrolls`, select the chain's Scrolls VK (`SCROLLS_BITCOIN_VK` or `SCROLLS_LITECOIN_VK`), compute `signing_nonce`, call `public_keys(scrolls_vk, signing_nonce, {Schnorr_Secp256k1})`, write the P2TR script to `spell.tx.coins[vout].dest`, and pass `{ keys, attestation }` to F1.
- **F3. Spend Scrolls output.** For each Scrolls `input_index`, select the chain's Scrolls VK (`SCROLLS_BITCOIN_VK` or `SCROLLS_LITECOIN_VK`), compute `signing_nonce` and `expected_sighash`, seal `ScrollsSpendInput` via `prepare`, call `run(scrolls_vk, ..., {Schnorr_Secp256k1}, signing_nonce, Some(expected_sighash))`, attach `[sig, tapscript, control_block]`, sign user inputs, and broadcast directly.
- **F4. Co-sign Cardano or Ethereum.**
  - **Cardano.** Plain CNT transfers skip scripts, spells, datums, and teeVM. Scripted transactions attach `V16_CARDANO_SCRIPT`, list `CARDANO_VKEY_HASH` in `required_signers`, place CBOR `(spell, falcon_proof, input_permutation)` in one unambiguous bytes datum among the last two outputs, hash original raw body bytes, call `run(CARDANO_VK, ..., {Ed25519}, [0; 32], Some(tx_body_hash))` on raw transaction CBOR plus deduplicated raw `prev_txs`, attach `Vkeywitness` plus user witnesses, and submit.
  - **Ethereum.** Call `run(ETH_VERIFIER_VK, ..., {Schnorr_Secp256k1}, [0; 32], Some(digest))` for `schnorr_sig`, then submit the carried `spell_vk` with `(schnorr_sig_64B || falcon_proof_1280B)` or dedicated `falcon_proof` alongside `schnorr_sig` to `CharmsApply`.
- **F5. Verify.** Version 16 rebuilds deterministic CBOR `(spell_vk, spell)` and verifies the proof under the pinned current `(SPELL_VK, V16_FALCON_PUBKEY)` in chain guests, or against compiled earlier accepted pairs and attested `self_spell_vk` inside `charms-spell-checker`. Versions 0 through 15 verify in `charms-spell-checker` only.
- **F6. Update a chain guest.** Sign the replacement Developer deploy digest with that guest's developer key (bumping `version` by convention) and call `deploy` at `SCROLLS_BITCOIN_VK`, `SCROLLS_LITECOIN_VK`, `CARDANO_VK`, `ETH_VERIFIER_VK`, or `METADATA_VK`. Its VK and derived runtime keys stay unchanged while updating its pinned current `(SPELL_VK, V16_FALCON_PUBKEY)` or extraction logic. To roll out a new spell-checker version, deploy the new immutable `charms-spell-checker` (`signed: None`), read its Falcon public key via `public_keys`, and run F6 on the five chain guests to pin the new current pair.

### Acceptance examples

- **AE1.** A v16 Bitcoin `OP_RETURN` proof verifies after inputs and coins are copied back. The same bytes verify on Litecoin. Shared deterministic-CBOR and `publicValues` vectors pass across Rust, Wasm, all guests, and Solidity `SpellCodec`.
- **AE2.** `charms-spell-checker` accepts a v15 `prev_tx` under `V15_SPELL_VK` without checking a v16 Falcon public key, accepts an earlier v16 `prev_tx` under its compiled `(spell_vk, falcon_pubkey)` pair, rejects a revoked earlier v16 pair, and verifies a `prev_tx` committing `input.self_spell_vk` only with a valid `attestation_key`-signed `public_keys` attestation for `(self_spell_vk, [0; 32], canister_id)`. The Wasm build of `charms` links no SP1 crate.
- **AE3.** An Ethereum native spell with an empty proof passes with no signature check.
- **AE4.** A bad v16 Bitcoin Falcon-1024 signature becomes an empty virtual spell. Ethereum returns an extract error.
- **AE5.** Bitcoin Scrolls outputs use `SCROLLS_BITCOIN_VK` and Litecoin Scrolls outputs use `SCROLLS_LITECOIN_VK`, satisfying Scrolls guest (Bitcoin) and Bitcoin and Litecoin differences with no pre-v16 canister call and no fee output. `SCROLLS_BITCOIN_VK != SCROLLS_LITECOIN_VK`, and `public_keys` returns distinct `P` values for the two VKs given the same `signing_nonce`. Sibling inputs (`P:0` and `P:1`) at the same `vout` yield distinct `signing_nonce` values and P2TR addresses. Creation rejects unlisted `SCROLL`-tagged outputs, non-Scrolls destinations, missing or forged attestations, wrong VK or nonce, or coinbase first inputs. Spending produces a witness accepted by `libbitcoinconsensus` on both chains and rejects bad proofs, mismatched `spell_vk`, `mock = true`, coinbase creators, wrong internal keys, or mismatched `scrolls_pubkey`, `prevouts`, or `committed` sighash. Bitcoin rejects any Scrolls attestation or spend signature from `SCROLLS_LITECOIN_VK`, and Litecoin rejects any Scrolls attestation or spend signature from `SCROLLS_BITCOIN_VK`.
- **AE6.** Cardano v16 satisfies Cardano model:
  - Plain CNT transfers pass with no script, spell, datum, or teeVM call. As a `prev_tx`, `charms-spell-checker` ignores any datum and builds a virtual spell from output CNTs, including plain-transferred CNTs spent from a Scrolls address with no non-token state.
  - Scripted transactions carry one unambiguous bytes datum among the last two outputs, `CARDANO_VKEY_HASH` in `required_signers`, and `CARDANO_VK`'s Ed25519 witness over `Blake2b-256(original_tx_body_bytes)` (including non-canonical CBOR), passing `V16_CARDANO_SCRIPT` (`mint` and `spend`), Cardano L1, and `charms`. Pre-v16 migration retires old CNTs (`PRE_V16_BURN_SCRIPT_HASH` lock or burn in `tx.body.mint`) in the same transaction that mints matching v16 CNTs.
  - Negative `CARDANO_VK` tests reject bad proof, mismatched `spell_vk`, `mock = true`, missing or hash-mismatched `prev_txs`, bytes datums on both of the last two outputs, transaction with no v16 mint, burn, or Scrolls spend, mutated body, spent Scrolls input omitted from spell, more than one non-token app on one output, non-token charm at wrong address, non-Scrolls output at Scrolls address, Cardano NFT mint, any mint or Scrolls spend whose script hash does not match that app's `vk`, mismatched `TOKEN` CNT amount, extra spell CNT on any output including trailing outputs, unlisted policy or unlisted `asset_name` under shared `app.vk` in `tx.body.mint`, mismatched signed mint or burn amount, migration without matching retirement across outputs or `tx.body.mint`, and positive pre-v16 mint. Negative `V16_CARDANO_SCRIPT` and `charms-spell-checker` tests reject missing `CARDANO_VKEY_HASH` in `required_signers` and non-token state claimed from a plain transfer to Scrolls.
  - Mithril beam finality passes with a valid chain to pinned `MITHRIL_GENESIS_VK` and `MITHRIL_NETWORK`, valid Merkle inclusion, and depth at least 180 blocks. Wrong genesis key, wrong network, invalid Merkle proof, or depth below 180 blocks fails.
- **AE7.** Pre-v16 Cardano spends stay unchanged. `CHARMS_APP_PROXY_SCRIPT` bytes are untouched, and spends referencing `V15_NFT_TX_HASH:0` and `SCROLLS_WITHDRAW_SCRIPT_HASH` still call `scrolls_cardano.sign` with the permutation in the withdraw-0 redeemer.
- **AE8.** `Charms.setMetadata` accepts `METADATA_VK`'s BIP-340 signature over the `abi.encode` digest with `uint64` `version = (1 << 63) + proven_block_height` (without pinning `SPELL_VK`) and keeps legacy ECDSA `metadataSigner`, rejecting zero `ecrecover` on both paths. Under `version > rec.version` alone (no second comparison or stored domain tag), a legacy publication then a v16 update is accepted, a lower height is rejected, and a later legacy timestamp is rejected. `METADATA_VK` and `charms` pin `mock = false` (negative test in both). `METADATA_VK` starts SPV from a pinned Bitcoin checkpoint, rejects unanchored or non-final Bitcoin transactions, rejects a mismatched v16 `spell_vk`, never reads header timestamps for `version`, and rejects cross-chain or cross-contract replay.
- **AE9.** `CharmsApply` rebuilds `publicValues = SpellCodec.publicValues(spellVk, spellCbor)` from the carried `spellVk` (without pinning `PROGRAM_VKEY`), checks `falconProof.length == 1280`, `MAX_PUBLIC_VALUES = 96 KiB`, the `abi.encode` digest, and the BIP-340 signature against `ETH_VERIFIER_PUBKEY` (rejecting zero `ecrecover`). `ETH_VERIFIER_VK` rejects any `spellVk != SPELL_VK`, and accepts a newly deployed immutable spell-checker (rejecting the old `SPELL_VK`) after an F6 update without upgrading `CharmsApply`. Flipped Schnorr or Falcon bytes, mismatched `publicValues`, or cross-chain or cross-contract replay fail. Differential tests match Solidity BIP-340 against Rust `secp256k1` on every official valid and invalid vector. A later spell recursively verifies the carried `spellVk` and proof in `charms-spell-checker`.
- **AE10.** Immutable `charms-spell-checker` deploys once with `signed: None` (rejecting `signed: Some(...)`), and deploying a second immutable spell-checker yields a distinct `SPELL_VK` and Falcon public key. Bootstrapping `CARDANO_VK` with a non-signing `version = 1` deploy (verifying it cannot produce a signature) and replacing with `previous_hash` and `version >= stored.version` preserves `CARDANO_VKEY_HASH` with `V16_CARDANO_SCRIPT` unchanged. Deploying `SCROLLS_BITCOIN_VK`, `SCROLLS_LITECOIN_VK`, `ETH_VERIFIER_VK`, and `METADATA_VK` directly at `version = 1` (`previous_hash: None`) and replacing at an equal or higher version (each with `previous_hash`) preserves each guest's VK and runtime keys (Scrolls output keys, `ETH_VERIFIER_PUBKEY`, `METADATA_SIGNER_V16_PUBKEY`), switches to a newly deployed immutable spell-checker after F6, and rejects proofs committed to the old `SPELL_VK`. Lower versions (`< current`), missing or mismatched `previous_hash` (rejected before charging), wrong scheme or key, invalid signatures, `signed: None` on any of the five chain guests, and any deploy after `0xffffffff` fail.

### Scope boundaries

In scope:
- Six WASI teeVM guests (`SPELL_VK`, `CARDANO_VK`, `SCROLLS_BITCOIN_VK`, `SCROLLS_LITECOIN_VK`, `ETH_VERIFIER_VK`, `METADATA_VK`) and the developer signing helper.
- `charms` client library (Rust, Wasm, WASI CLI), shared Bitcoin and Litecoin Taproot builder and extractor, and shared deterministic-CBOR and `publicValues` vectors.
- Repo-hosted `V16_CARDANO_SCRIPT` (`mint` and `spend`) plus `PRE_V16_BURN_SCRIPT_HASH`, and upgraded `CharmsApply` and `Charms.setMetadata`.

Out of scope:
- Cardano NFT charms in v16 (rejected by `CARDANO_VK`).
- Deleting pre-v16 Scrolls canisters (`rpgc6`, `lmbwh`, `ya3wx`, `tty7k`), editing `CHARMS_APP_PROXY_SCRIPT`, and modifying `teevm/teevm`.
- Executing canister install or reinstall, hedge provisioning, guest deploys and updates, and the Ethereum proxy upgrade (U4 runbook).

### Assumptions

- In-place teeVM upgrade over a pre-nonce or pre-hedge canister is unsupported. Fresh install or reinstall, provision hedge secret `S` with the deploy identity as sole controller (no second controller), then deploy modules. The same `S` reproduces the same keys. Paid methods require `DK₀` and `S` (except updating an existing updatable module, which keeps its stored seed). `attestation_key()` requires `S` and a stored attestation key.
- Mock mode does not call teeVM. A mock proof never verifies under any v16 Falcon public key or passes any production chain guest or client metadata path.
- Mithril beam finality assumes an honest stake quorum (`https://eprint.iacr.org/2021/916`).
- Bitcoin and Litecoin Scrolls outputs have no recovery leaf and freeze v0 key derivation forever. If teeVM can no longer sign for `P`, BTC and LTC in Scrolls outputs are stuck permanently.
- Legacy metadata versions are Unix seconds below `2^63`, so `(1 << 63) + proven_block_height` orders above every legacy publication and keeps later legacy timestamps below it under `version > rec.version`.
- All production keys in Pinned values are finalized at deployment. `CARDANO_VKEY` is strictly a script required-signatory key and never holds plain `PubKeyHash` UTXOs.

### Sources

- teeVM main `b86b027cda6114fe59963fe49247d9cebde2b90b`: `README.md`, `DESIGN.md`, `IMPLEMENTATION.md`, `src/teevm/teevm.did`, `src/teevm/src/{api,lib,program,signing}.rs`, `src/teevm/src/guest/wasi.rs`.
- Charms main `f7ce28fc40604cf34741ea139179cf728ed4f877`: `charms-data/src/lib.rs`, `charms-lib/src/lib.rs`, `charms-spell-checker/src/lib.rs`, `charms-client/src/{lib,tx,bitcoin_tx,litecoin_tx,cardano_tx,ethereum_tx}.rs`, `src/cli/spell.rs`, `src/script.rs`, `src/tx/{bitcoin_tx,scrolls_bitcoin,cardano_tx/mod}.rs`, `src/spell/{prove_spell_tx,validate}.rs`, `ethereum/src/{Charms,CharmsApply,CharmsAuth,libraries/CharmsMetadata,libraries/SpellCodec}.sol`, `scrolls/src/{scrolls_bitcoin,scrolls_litecoin,scrolls_cardano,scrolls_ethereum,charms_metadata}/src/lib.rs`, `docs/solutions/security-issues/scrolls-script-map-signature-unbound-from-first-input.md`.
- Mithril stake-based threshold multisignatures (`https://eprint.iacr.org/2021/916`), `release-mainnet` genesis files (`genesis.vkey` and `genesis-dual.vkey` in `IntersectMBO/mithril`), and Mithril issue `https://github.com/IntersectMBO/mithril/issues/3388`.

## Implementation units

### U1. teeVM guests

- **Goal.** Build the six WASI guests, the developer signing helper, and shared deterministic-CBOR and `publicValues` test vectors.
- **Requirements.** R1, R2, R3, R4
- **Dependencies.** Pinned teeVM runtime and U3's `V16_CARDANO_SCRIPT` and `PRE_V16_BURN_SCRIPT_HASH` (for production `CARDANO_VK` and `charms-spell-checker`).
- **Files.** `charms-spell-checker/`, `charms-scrolls-guest/` (compiled into separate chain-fixed Wasm binaries for `SCROLLS_BITCOIN_VK` and `SCROLLS_LITECOIN_VK`), `charms-cardano-guest/`, `charms-eth-verifier-guest/`, `charms-metadata-guest/`, `test-vectors/`.
- **Approach.** Port immutable `charms-spell-checker` to WASI (within 1 MiB stdout), and build the five developer-signed updatable chain guests plus the developer signing helper per their normative sections (compiling `charms-scrolls-guest/` with each chain fixed at build time and no runtime chain selector). Measure all six guests on PocketIC against the 40B instruction cap (with a pre-v16 Groth16 `prev_tx`, `self_spell_vk` and `tx.scrolls` attestations, and Mithril verification in `charms-spell-checker`) and stop if any misses.
- **Test scenarios.** AE1, AE2, AE5, AE6, AE8, AE9, AE10, non-canonical CBOR raw-body hashing on Cardano, shared vectors, `libbitcoinconsensus` cross-checks, and a Mithril mainnet genesis test that re-derives the decoded 32 B `MITHRIL_GENESIS_VK` from the official `release-mainnet/genesis.vkey` file (never copying the literal hex into the test) and verifies the current mainnet genesis certificate against the pinned key.
- **Verification.** Guest unit tests and PocketIC tests against the pinned teeVM runtime.

### U2. Client library

- **Goal.** Update `charms` across Rust, Wasm (browser, Node, Bun), and WASI CLI (Wasmtime) with direct teeVM calls, v16 verification, Mithril collection, and zero SP1 crates or fee outputs.
- **Requirements.** R3, R4, R5, R7
- **Dependencies.** U1
- **Files.** `Cargo.toml`, `src/lib.rs`, `src/script.rs`, `src/cli/spell.rs`, `src/spell/prove_spell_tx.rs`, `src/spell/validate.rs`, `src/tx/scrolls_bitcoin.rs`, `charms-client/` (gating pre-v16 SP1 verification to guest builds), `charms-lib/`.
- **Approach.** Implement direct Candid and HPKE calls per Client library and F1 through F5. Export `SPELL_VK: [u8; 32]` from `charms-lib` and `charms`, keep plain Cardano CNT transfers script-free and datum-free, use the v16 metadata version and `mock = false` on production metadata paths, and remove SP1 crates and fee outputs.
- **Test scenarios.** AE1, AE3, AE4, AE5, AE6, AE8, AE9, the 40 B `signing_nonce` vector, sibling-input uniqueness (`P:0` versus `P:1`), `mock = true` rejection on client metadata paths, anonymous principal rejection, and zero SP1 crates in Wasm.
- **Verification.** `cargo test`, Wasm module or component build, and WASI CLI build under Wasmtime.

### U3. Chain checks

- **Goal.** Wire shared Bitcoin and Litecoin Taproot building, add `V16_CARDANO_SCRIPT` and `PRE_V16_BURN_SCRIPT_HASH` under `cardano/` with v16 Cardano transaction building, and upgrade Ethereum `CharmsApply` and `Charms.setMetadata`.
- **Requirements.** R4, R6, R7
- **Dependencies.** U2
- **Files.** `src/tx/bitcoin_tx.rs`, `src/script.rs`, `charms-client/src/litecoin_tx.rs`, `cardano/`, `charms-client/src/cardano_tx.rs`, `src/tx/cardano_tx/mod.rs`, `ethereum/src/CharmsApply.sol`, `ethereum/src/Charms.sol`, `ethereum/src/libraries/CharmsMetadata.sol`, `ethereum/src/libraries/SpellCodec.sol`, `ethereum/test/`.
- **Approach.** Implement Scrolls guest (Bitcoin) and Bitcoin and Litecoin differences (including fee estimation). Add `V16_CARDANO_SCRIPT` (`mint` and `spend`) and `PRE_V16_BURN_SCRIPT_HASH` under `cardano/` and update Cardano transaction building per Cardano model while keeping plain transfers script-free and pre-v16 spends unchanged. Upgrade `CharmsApply` and `Charms.setMetadata` per Ethereum model (including differential BIP-340 tests and shared `publicValues` tests). Do not broadcast.
- **Test scenarios.** AE1, AE5, AE6, AE7, AE8, AE9, differential BIP-340 on every official valid and invalid vector, shared vectors in Rust and Foundry, Aiken tests for `V16_CARDANO_SCRIPT` (`mint` and `spend`) and always-fail migration, metadata transition tests (legacy publication then v16 update accepted, lower height rejected, later legacy timestamp rejected), and v15 Groth16 retention (accepted as v15, rejected as v16).
- **Verification.** Workspace `cargo test`, `aiken check`, and `forge test`. No mainnet submit.

### U4. Docs and runbook

- **Goal.** Update docs and deploy runbook to match this plan.
- **Requirements.** R5, R6, R7
- **Dependencies.** U1, U2, U3
- **Files.** `CLAUDE.md`, `README.md`, `scrolls/BITCOIN-V16.md`.
- **Approach.** Document the six guests, per-chain verification, frozen v0 Scrolls derivation and accepted risk, Cardano CNT model and Mithril finality, `charms` targets, and this deploy sequence:
  1. Fresh install or reinstall teeVM on subnet `re2t4-...` (never upgrade a pre-nonce or pre-hedge canister in place).
  2. Provision hedge secret `S` (`provisioning_key`, `provision`, `hedge_status`).
  3. Call `attestation_key()`, verify its CBOR tag 55799 IC `Certificate` against the IC root key (`certified_data`, `module_hash`, `controllers`), and record `attestation_key`.
  4. Generate or select five pairwise distinct `Fn_Dsa_1024_V0_4_0` developer public keys for `SCROLLS_BITCOIN_VK`, `SCROLLS_LITECOIN_VK`, `CARDANO_VK`, `ETH_VERIFIER_VK`, and `METADATA_VK`, derive all five VKs (`BLAKE3("fn-dsa-1024-v0-4-0" || dev_pubkey)`), and verify they are pairwise distinct.
  5. Deploy a non-signing `version = 1` binary (for example, a trapping stub) at `CARDANO_VK` (`previous_hash: None`, signed under Cardano's developer key) to seal the runtime key, and record `CARDANO_VKEY` and `CARDANO_VKEY_HASH` via `public_keys(CARDANO_VK, [0u8; 32], {Ed25519})`.
  6. Compile immutable `V16_CARDANO_SCRIPT` in `cardano/` with `CARDANO_VKEY_HASH` hardcoded. No Cardano protocol-version NFT or withdraw script publish is needed.
  7. Compile immutable `charms-spell-checker` with its compiled pins (`SCROLLS_BITCOIN_VK`, `SCROLLS_LITECOIN_VK`, `NUMS_H`, `CARDANO_VKEY_HASH`, `V16_CARDANO_SCRIPT`, `PRE_V16_BURN_SCRIPT_HASH`, `MITHRIL_NETWORK`, `MITHRIL_GENESIS_VK`, SPV checkpoints, teeVM canister ID, `attestation_key`), deploy it once with `signed: None` (gzipped if over 2 MiB raw, at most 10 MiB decompressed) to obtain `SPELL_VK = BLAKE3(decompressed wasm)`, and record `V16_FALCON_PUBKEY` via `public_keys(SPELL_VK, [0u8; 32], {Fn_Dsa_1024_V0_4_0})`.
  8. Compile production `charms-cardano-guest` embedding the unparameterized compiled `V16_CARDANO_SCRIPT` and pinning the current `(SPELL_VK, V16_FALCON_PUBKEY)`, and deploy it at `CARDANO_VK` as a replacement (`version = 2`, `previous_hash` of the stored Wasm). `CARDANO_VK` and `CARDANO_VKEY_HASH` stay unchanged.
  9. Compile production `SCROLLS_BITCOIN_VK` and `SCROLLS_LITECOIN_VK` (each with its chain fixed at build time from `charms-scrolls-guest/`), `ETH_VERIFIER_VK`, and `METADATA_VK`, each pinning the current `(SPELL_VK, V16_FALCON_PUBKEY)`. Deploy each directly at `version = 1` (`previous_hash: None`, signed under its own developer key), and record `ETH_VERIFIER_PUBKEY` and `METADATA_SIGNER_V16_PUBKEY` via `public_keys(..., [0u8; 32], {Schnorr_Secp256k1})`.
  10. Paste the finalized production keys into `charms`, `CharmsApply` (`ETH_VERIFIER_PUBKEY`, no `PROGRAM_VKEY`), and `Charms.setMetadata` (`METADATA_SIGNER_V16_PUBKEY`), then call `upgradeToAndCall` on the Ethereum proxy.
  11. Leave pre-v16 Scrolls canisters untouched.
  12. For a later `charms-spell-checker` version, deploy a new immutable module (`signed: None`, embedding accepted earlier `(spell_vk, falcon_pubkey)` pairs and omitting any revoked earlier version), read its Falcon public key via `public_keys`, and update the five chain guests via F6 to pin the new current `(SPELL_VK, V16_FALCON_PUBKEY)`; updates to chain-guest spell extraction also run F6. No Cardano validator or Ethereum contract needs redeployment.
- **Verification.** Search for the replaced SP1 v16 key `0x00764be8...` finds no remaining references.

## Verification contract

Implementation pull requests run `cargo test` for workspace and guests, Wasm and WASI CLI builds of `charms`, PocketIC tests against the pinned teeVM runtime, `libbitcoinconsensus` Taproot checks for `SCROLLS_BITCOIN_VK` and `SCROLLS_LITECOIN_VK`, Aiken tests for `V16_CARDANO_SCRIPT` and the always-fail migration script, differential BIP-340 tests (valid and invalid vectors) and shared deterministic-CBOR and `publicValues` tests across Rust and Foundry, and `forge test`. This pull request contains the design document only.

## Definition of done

- U1 through U4 are landed.
- AE1 through AE10 pass.
- Versions 0 through 15 still verify in `charms-spell-checker`. Version 16 rejects the SP1 key `0x00764be8...` currently on `main`.
- No implementation diff deploys a canister or contract, commits a secret, or guesses an unfinalized production key.
- The runbook is written and unrun unless executed outside these pull requests.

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

- **Objective.** Version 16 certifies spells with six WASI (`wasm32-wasip1`) teeVM guests — an immutable spell-checker (`SPELL_VK`) and five developer-signed updatable chain guests (`SCROLLS_BITCOIN_VK`, `SCROLLS_LITECOIN_VK`, `CARDANO_VK` paired with Aiken validator `V16_CARDANO_SCRIPT`, `ETH_VERIFIER_VK`, and `METADATA_VK`) — accessed directly through one client library (`charms`). Finality for every chain (Cardano, Bitcoin, Litecoin, and Ethereum) is certified by a dedicated ICP canister, and teeVM guests verify only the canister Ed25519 signature.
- **Stop conditions.** Stop if any guest exceeds teeVM's instruction cap (Appendix A1) — covering pre-v16 Groth16 (`ark-bn254`), `public_keys` attestation, nested app execution, and canister finality Ed25519 verification in `charms-spell-checker` plus Falcon-1024 verification in each chain guest. Do not modify `teevm/teevm` or invent teeVM APIs absent from the pinned runtime. Do not delete or upgrade canisters holding keys for pre-v16 outputs.
- **Execution.** Design document amended for dedicated-canister finality and `ark-bn254` pre-v16 Groth16. Implementation lands on `cursor/teevm-v16-impl-5ee1`, and deployment follows U4.

## Product contract

### Pinned values

Charms v16 pins these values and names external protocol dependencies defined in the Appendix. Later sections refer to them by name instead of restating them.

| Name | Value or derivation | Scope |
| --- | --- | --- |
| Production teeVM canister | `tacke-5iaaa-aaaay-aae4q-cai` on subnet `re2t4-faa75-v3vhk-kdmdr-uyrkl-aik2l-ixd6u-p3fyr-zlfkc-6c5af-zae` (`re2t4-...`), running teeVM v0 (Appendix A1) | Production |
| `SPELL_VK` | Single immutable teeVM v0 module VK for protocol version 16 (`signed: None`, `Fn_Dsa_1024_V0_4_0` only; Appendix A1) | `charms-verifier/src/lib.rs`, `src/cli/spell.rs`, `charms-client`, all five chain guests, v17+ `METADATA_VK` |
| `V16_FALCON_PUBKEY` | Final v16 `Fn_Dsa_1024_V0_4_0` key from `public_keys(SPELL_VK, [0u8; 32], {Fn_Dsa_1024_V0_4_0})` | All five chain guests, `charms`, v17+ `METADATA_VK` |
| `attestation_key` | Canister attestation key from `attestation_key()` (verified per Appendix A1) | Verifies `public_keys` attestations |
| `SCROLLS_BITCOIN_VK`, `SCROLLS_LITECOIN_VK`, and `signing_nonce` | Separate updatable `Schnorr_Secp256k1` Scrolls programs (`SCROLLS_BITCOIN_VK != SCROLLS_LITECOIN_VK`) deriving distinct per-output keys via teeVM v0 key derivation (Appendix A1); Charms `signing_nonce = SHA-256(anchor_32 \|\| prev_vout_le \|\| vout_le)` (40 B preimage: `prev_txid` for non-coinbase creators, or 4 B LE BIP34 creating block height right-padded with 28 zero bytes when `creating_tx.input[0]` is the null outpoint) | Bitcoin and Litecoin Scrolls |
| Cardano constants | Updatable `Ed25519` `CARDANO_VK`, `CARDANO_VKEY`, 28 B `CARDANO_VKEY_HASH = Blake2b-224(CARDANO_VKEY)`, immutable Plutus V3 `V16_CARDANO_SCRIPT` (`cardano/`), always-fail `PRE_V16_BURN_SCRIPT_HASH` | `CARDANO_VK`, `V16_CARDANO_SCRIPT`, `charms-spell-checker`, `charms` |
| Finality canisters | Four dedicated ICP finality canisters signing Ed25519 finality certificates: `BITCOIN_FINALITY_VKEY` (`SHA-256("charms/bitcoin/finality/v1" \|\| txid_32 \|\| u64_be(block_height))`), `LITECOIN_FINALITY_VKEY` (`SHA-256("charms/litecoin/finality/v1" \|\| txid_32 \|\| u64_be(block_height))`), `CARDANO_FINALITY_VKEY` (`SHA-256("charms/cardano/finality/v1" \|\| tx_body_hash_32)`), and `ETHEREUM_FINALITY_VKEY` (`scrolls_ethereum`, `SHA-256("charms/ethereum/finality/v1" \|\| u256_be(chain_id) \|\| charms_20 \|\| eth_tx_id_32)`) | `charms-spell-checker`, `METADATA_VK`, `charms`, `scrolls/` |
| Mithril finality (in Cardano finality canister) | Pinned `MITHRIL_NETWORK` and `MITHRIL_GENESIS_VK` (Appendix A2), depth at least 180 Cardano blocks (about 1 hour) | Cardano finality canister, `charms` |
| Ethereum constants | `Charms` proxy `0x7f7ab9224782dE7a20e89E6fc0DE52Ff6b48d8f0`, `MAX_PUBLIC_VALUES = 96 KiB`, `falconProof.length == 1280`, updatable `Schnorr_Secp256k1` `ETH_VERIFIER_VK` (`ETH_VERIFIER_PUBKEY`, `ETH_VERIFIER_DOMAIN`) and `METADATA_VK` (`METADATA_SIGNER_V16_PUBKEY`, `METADATA_V16_DOMAIN`) | Ethereum guests and contracts |
| v16 metadata version | `uint64` `version = (1 << 63) + proven_block_height` (certified by the Bitcoin finality canister) | `METADATA_VK`, `charms`, `Charms.setMetadata` v16 path, `abi.encode` digest |

### Module lifecycles

- **Immutable spell-checker (`SPELL_VK`, `signed: None`).** `charms-spell-checker` is a single immutable teeVM v0 deploy (`signed: None`; Appendix A1) for protocol version 16, so anyone can verify its Wasm via BLAKE3. It permits only `Fn_Dsa_1024_V0_4_0` for runtime proofs and fixes v16's one `(SPELL_VK, V16_FALCON_PUBKEY)` pair (the final v16 keys). It cannot be replaced without a protocol version bump; any later spell-checker is a later protocol version (v17 and later are outside this design except the `METADATA_VK` requirement in Ethereum model).
- **Updatable chain guests (`signed: Some(...)`).** `SCROLLS_BITCOIN_VK`, `SCROLLS_LITECOIN_VK`, `CARDANO_VK`, `ETH_VERIFIER_VK`, and `METADATA_VK` deploy developer-signed under `Fn_Dsa_1024_V0_4_0` per teeVM v0 (Appendix A1) using five pairwise-distinct developer public keys, so all five VKs differ (`SCROLLS_BITCOIN_VK != SCROLLS_LITECOIN_VK`, each with its chain fixed at build time). Preserving each guest's VK across replacements keeps Scrolls addresses, `CARDANO_VKEY_HASH`, `ETH_VERIFIER_PUBKEY`, and `METADATA_SIGNER_V16_PUBKEY` fixed while letting chain-guest updates ship a new guest binary (for example, to update chain spell extraction).
  - **Direct first deploy.** `SCROLLS_BITCOIN_VK`, `SCROLLS_LITECOIN_VK`, `ETH_VERIFIER_VK`, and `METADATA_VK` deploy their production binary directly at `version = 1` (`previous_hash: None`).
  - **Cardano two-step bootstrap (`CARDANO_VK`).** Because `CARDANO_VK` embeds compiled `V16_CARDANO_SCRIPT` (which contains `CARDANO_VKEY_HASH`), its `version = 1` first deploy (`previous_hash: None`) seals the runtime key and must not be able to produce a signature (for example, a trapping stub). After `CARDANO_VKEY` is revealed and immutable `V16_CARDANO_SCRIPT` is compiled with `CARDANO_VKEY_HASH` hardcoded, production `charms-cardano-guest` embeds that full unparameterized compiled script and deploys as a replacement (Appendix A1), keeping `V16_CARDANO_SCRIPT` fixed across later updates.
  - **F6. Update a chain guest.** Sign the replacement teeVM v0 developer deploy digest (Appendix A1) with that guest's developer key (bumping `version` by convention) and call `deploy` at `SCROLLS_BITCOIN_VK`, `SCROLLS_LITECOIN_VK`, `CARDANO_VK`, `ETH_VERIFIER_VK`, or `METADATA_VK`.
- **Pinned v16 spell-checker in chain guests.** Each of the five chain guests pins v16's one `(SPELL_VK, V16_FALCON_PUBKEY)` pair for the life of v16, including across F6 chain-guest updates. It requires the spell-checker VK committed in the proof's public values, deterministic CBOR `(spell_vk, spell)`, to equal `SPELL_VK`, and verifies the Falcon-1024 proof under `V16_FALCON_PUBKEY`.

### Spell-checker guest (`SPELL_VK`)

Protocol version is 16 (`CURRENT_VERSION = 16`), succeeding v15 (the latest release) while recognizing v15 and all earlier released versions (v0 through v15).

- **Compiled pins (single normative list).** `charms-spell-checker` compiles these constants into Wasm (keys supplied via stdin require a valid `attestation_key` signature):
  - `SCROLLS_BITCOIN_VK`, `SCROLLS_LITECOIN_VK`, and `NUMS_H`
  - `CARDANO_VKEY_HASH`, `V16_CARDANO_SCRIPT`, and `PRE_V16_BURN_SCRIPT_HASH`
  - Finality canister Ed25519 verifying keys: `BITCOIN_FINALITY_VKEY`, `LITECOIN_FINALITY_VKEY`, `CARDANO_FINALITY_VKEY`, and `ETHEREUM_FINALITY_VKEY`
  - teeVM canister ID and authenticated `attestation_key`
- **Verification and stdout.** Accept `input.self_spell_vk` as the passed-through v16 VK. For v16 `prev_txs`, require the previous proof's committed spell-checker VK to equal `input.self_spell_vk`; `SpellProverInput` supplies `V16_FALCON_PUBKEY` with its teeVM `public_keys(self_spell_vk, [0u8; 32], {Fn_Dsa_1024_V0_4_0})` attestation, and the guest verifies the attestation under the pinned `attestation_key` (Appendix A1, binding the key to `self_spell_vk`, `[0u8; 32]`, and the pinned teeVM canister ID) before verifying the Falcon-1024 proof. Verify released versions 0 through 15 via pre-v16 Groth16 verification using `ark-bn254` (Appendix A5). Apply the Cardano virtual-spell rule (Cardano model), dedicated-canister Ed25519 finality verification for beams from Bitcoin, Litecoin, Cardano, and Ethereum (no Mithril chains, SPV header chains, or Ethereum light-client proofs run inside `charms-spell-checker`), and creation-time `tx.scrolls` enforcement (Scrolls guest). After copying inputs and coins back, write deterministic CBOR `(input.self_spell_vk, spell)` matching `charms_verifier::SPELL_VK`, `charms_client::tx::to_serialized_pv`, and Ethereum `SpellCodec.publicValues(spellVk, spellCbor)`.
- **Bitcoin and Litecoin spell inputs and `well_formed`.** Every place that fills `spell.tx.ins` for a spell carried by a Bitcoin or Litecoin transaction (including recursive verification of a spell-bearing `prev_tx` and the Scrolls spend guests) maps a coinbase input (whose raw `previous_output` is the null outpoint, `prev_txid == [0u8; 32] && prev_vout == 0xffffffff`) by parsing the BIP34 block height from `input[0].script_sig` via `extract_coinbase_height` and writing `spell.tx.ins[0] = UtxoId(TxId(block_height_le || [0u8; 28]), 0xffffffff)` (little-endian height zero-padded to 32 B), rejecting if the BIP34 height cannot be parsed; non-coinbase inputs stay the previous outpoint. Public values therefore commit to the height parsed from `script_sig`. A coinbase `prev_tx` with no spell instead becomes an empty virtual spell the way `BitcoinTx::spell_ins()` and the Litecoin equivalent work today: copy the null outpoint (`prev_txid == [0u8; 32]`, `prev_vout == 0xffffffff`) without parsing `script_sig` or rejecting, and recursive checks of those funding parents use that copy. On a filled hosted spell, `spell.tx.ins` with exactly one entry whose `vout == 0xffffffff` identifies a coinbase-hosted spell (its `txid` field holds the zero-padded height, so the null-outpoint test applies to raw transaction inputs rather than the filled hosted `spell.tx.ins[0]`). In `well_formed`, that single `vout == 0xffffffff` coinbase input has no previous transaction and does not require a `prev_tx`; every other input and every `ref` still must be created by a `prev_tx`.
- **Signing call.** An authenticated principal calls `prepare(SPELL_VK, nonce)` to seal `SpellProverInput` (carrying `input.self_spell_vk`, `PublicKeyResponse` entries for `tx.scrolls` and for `self_spell_vk` when any `prev_tx` is v16, and canister-signed finality certificates on beam-source `prev_txs`), then calls `run` on `SPELL_VK` with `schemes: {Fn_Dsa_1024_V0_4_0}`, `signing_nonce: [0u8; 32]`, and `committed: None` to get the Falcon-1024 proof in `response.signatures[&Fn_Dsa_1024_V0_4_0]`.

### Scrolls guest (Bitcoin)

`SCROLLS_BITCOIN_VK` handles v16 Bitcoin Scrolls outputs via Taproot script-path spending with untweaked BIP-340 keys (Appendix A3). The guest-program crates that build the Bitcoin and Litecoin binaries stay separate (`guests/charms-scrolls-bitcoin-guest/` and `guests/charms-scrolls-litecoin-guest/`), each with its own deployed program, its own VK, and its chain fixed at build time; they may share a library crate for common logic. See Bitcoin and Litecoin differences for Litecoin deltas.

- **Scrolls `signing_nonce` and key derivation.** Each Scrolls output key `P` is derived by teeVM v0 key derivation (Appendix A1) for the chain's Scrolls VK and Charms's 40 B `signing_nonce` preimage (`anchor_32[0..32] || prev_vout_le[0..4] || vout_le[0..4]`):
  - **Non-coinbase creator** (`!(prev_txid == [0u8; 32] && prev_vout == 0xffffffff)`): `anchor_32` is `prev_txid` (32 B internal wire bytes from `creating_tx.input[0].previous_output.txid.to_byte_array()`, `charms_data::TxId.0`), and `prev_vout` is 4 B little-endian from `creating_tx.input[0].previous_output.vout.to_le_bytes()` (together `UtxoId::to_bytes()`).
  - **Coinbase creator** (`creating_tx.input[0]` is the null outpoint, `prev_txid == [0u8; 32] && prev_vout == 0xffffffff`): `anchor_32` is the creating block's BIP34 height (`u32`, parsed from `creating_tx.input[0].script_sig` via `extract_coinbase_height`) encoded as 4 B little-endian (`block_height.to_le_bytes()`) right-padded with 28 zero bytes (`[0u8; 28]`), while `prev_vout` stays `0xffffffff` (`[0xff; 4]`), keeping the preimage 40 B (`block_height_le[0..4] || [0u8; 28] || 0xffffffff_le[0..4] || vout_le[0..4]`). This replaces `ensure_no_coinbase_scroll_outputs` (`charms-client/src/lib.rs`, `src/tx/scrolls_bitcoin.rs`).
  - `vout`: 4 B little-endian Scrolls output index (`out_index.to_le_bytes()`).
  - **Test vectors.**
    - Non-coinbase: display `prev_txid` `0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20` (wire `201f...0201`), `prev_vout = 1`, and `vout = 2` give preimage `201f1e1d1c1b1a191817161514131211100f0e0d0c0b0a0908070605040302010100000002000000` and `signing_nonce` `466f47be73d2a242a9fe0a79612941e3c0e627f0f12de6188447e0287fbfe61a`.
    - Coinbase: `block_height = 840000` (`0x000cd140`, 4 B LE `40d10c00` followed by 28 zero bytes), `prev_vout = 0xffffffff`, and `vout = 2` give preimage `40d10c0000000000000000000000000000000000000000000000000000000000ffffffff02000000` and `signing_nonce` `8625b23fcd0597a6890e06bf889afe097283636fb46a5c763fa0c67d387aa831`.
- **Taproot tree and accepted risk.** The 34 B P2TR script uses internal key `NUMS_H` and sole leaf `<P> OP_CHECKSIG` (Appendix A3), where `P` is `keys[&Schnorr_Secp256k1]` from `teevm.public_keys(SCROLLS_BITCOIN_VK, signing_nonce, {Schnorr_Secp256k1})`. **Accepted risk.** If teeVM can no longer sign for `P`, coins in Scrolls outputs are stuck permanently.
- **Creation-time enforcement in `charms-spell-checker`.** Matching `check_scroll_outputs_are_listed` (`charms-client/src/lib.rs`), `charms-spell-checker` rejects any `SCROLL`-tagged output omitted from `spell.tx.scrolls` and any index not less than `spell.tx.outs.len()`. For non-empty `spell.tx.scrolls`, `SpellProverInput` supplies `PublicKeyResponse` (`{ keys, attestation }`) per `vout`. The guest selects the pinned Scrolls VK for the spell's chain (`SCROLLS_BITCOIN_VK` for Bitcoin, `SCROLLS_LITECOIN_VK` for Litecoin), recomputes `signing_nonce` from the filled `spell.tx.ins[0]` concatenated with `out_index.to_le_bytes()` (`SHA-256(spell.tx.ins[0].to_bytes() || vout_le)` — which for a coinbase-hosted spell already holds the zero-padded BIP34 height followed by `prev_vout = 0xffffffff`, yielding the same 40 B preimage and coinbase test vector above), verifies `attestation` under `attestation_key` over `(scrolls_vk, signing_nonce, canister_id, keys)` (Appendix A1), rebuilds the 34 B P2TR script, and requires `spell.tx.coins[vout].dest` to match. Any missing or invalid attestation, wrong `vk` (including an attestation from the other chain's Scrolls program), wrong `canister_id` or `signing_nonce`, unlisted `SCROLL`-tagged output, or destination mismatch rejects the spell with no proof.
- **Spending stdin (`ScrollsSpendInput`, CBOR).**
  1. `spending_tx: Vec<u8>` (raw consensus-serialized spending transaction).
  2. `input_index: u32` (Scrolls input index in `spending_tx.input`).
  3. `creating_tx: Vec<u8>` (raw consensus-serialized transaction producing `spending_tx.input[input_index].previous_output`).
  4. `prevouts: Vec<(u64, Vec<u8>)>` (`(value_sats, script_pubkey)` for every input, `prevouts.len() == spending_tx.input.len()`, `Prevouts::All`).
  5. `scrolls_pubkey: [u8; 32]` (x-only leaf key `P`).
- **Guest verification and stdout.** `SCROLLS_BITCOIN_VK` pins `SPELL_VK`, `V16_FALCON_PUBKEY`, `NUMS_H`, and its build-time chain (Bitcoin):
  1. Deserialize both transactions. Verify `input_index < spending_tx.input.len()`, `prevouts.len() == spending_tx.input.len()`, `!creating_tx.input.is_empty()` (and if raw `creating_tx.input[0]` is the null outpoint, verify `creating_tx.is_coinbase()` and parse the BIP34 creating block height from `creating_tx.input[0].script_sig`), `creating_tx.compute_txid() == spending_tx.input[input_index].previous_output.txid`, and `prevouts[input_index] == creating_tx.output[vout]`.
  2. Parse `scrolls_pubkey`, rebuild the P2TR script, and verify `prevouts[input_index].script_pubkey` matches.
  3. Extract `(spell, proof)` from the unique `OP_RETURN "spell" <cbor>` output. Require `spell.tx.ins.is_none()` and `spell.tx.outs.len() <= spending_tx.output.len()`.
  4. Fill `spell.tx.ins` from `spending_tx.input` using the Bitcoin/Litecoin spell-input mapping (Spell-checker guest) and `spell.tx.coins` from `spending_tx.output[..spell.tx.outs.len()]`.
  5. Rebuild deterministic CBOR `(SPELL_VK, spell)` with the pinned `SPELL_VK` and verify `proof` under the pinned `V16_FALCON_PUBKEY` per Module lifecycles.
  6. Hardcode `TapSighashType::Default`, compute the 32 B Tapscript sighash over `Prevouts::All(&prevouts)` and the `<P> OP_CHECKSIG` leaf (Appendix A3), and write those 32 raw bytes to stdout.
- **Client spend call.** Compute `signing_nonce` (using `creating_tx.input[0].previous_output` for non-coinbase creators or the BIP34 creating block height from `creating_tx.input[0].script_sig` for coinbase creators) and `expected_sighash`, seal `ScrollsSpendInput` via `prepare`, call `run(SCROLLS_BITCOIN_VK, ..., {Schnorr_Secp256k1}, signing_nonce, Some(expected_sighash))`, and attach the script-path witness `[sig, tapscript, control_block]` (Appendix A3) to `spending_tx.input[input_index].witness`. Repeat for each of the `k` Scrolls inputs, sign user inputs locally, and broadcast directly.

### Bitcoin and Litecoin differences

Litecoin shares the `OP_RETURN` container, builder, and extractor (delegating extraction to the Bitcoin path) with Bitcoin. Fee estimation on both chains accounts for the Taproot script-path witness per Scrolls input (Appendix A3) and the Falcon `OP_RETURN` proof (Appendix A1). Five chain-specific parts stay separate:

- **Deployed Scrolls program.** `SCROLLS_BITCOIN_VK` on Bitcoin versus `SCROLLS_LITECOIN_VK` on Litecoin.
- **Address codec.** Bitcoin versus Litecoin Bech32m/Bech32 HRPs and Base58 version bytes (Appendix A3).
- **Dust threshold.** `DUST_LIMIT` (300 sats) on Bitcoin versus `litecoin_dust` on Litecoin.
- **Finality certification.** Dedicated Bitcoin and Litecoin finality canisters (`finality_bitcoin` with `BITCOIN_FINALITY_VKEY` and `finality_litecoin` with `LITECOIN_FINALITY_VKEY`) verify `MerkleBlock` inclusion plus chained headers' aggregated block work above the transaction's block over the chain threshold (SHA256d on Bitcoin versus scrypt on Litecoin, Appendix A3) and sign the domain-separated Ed25519 finality certificate over `(txid, block_height)`. `charms-spell-checker` verifies only the canister Ed25519 signature.
- **Broadcast endpoint.** Bitcoin nodes and `mempool.space` versus Litecoin nodes and `litecoinspace.org`.

### Cardano model

Charms on Cardano are plain Cardano native tokens (CNTs). Plain CNT transfers execute under pure Cardano ledger rules alone. Cardano NFT charms (`app.tag == NFT`) are rejected by `CARDANO_VK`.

- **Single Aiken validator (`V16_CARDANO_SCRIPT`).** Scripts run only for minting or burning CNTs (including beaming and pre-v16 migration) and for spending Scrolls. One immutable Plutus V3 validator in `cardano/` (Appendix A4) is parameterized by `app_vk` (`ByteArray`) and hardcodes `CARDANO_VKEY_HASH` when compiled after the first `CARDANO_VK` deploy reveals `CARDANO_VKEY`. Applying a different `app_vk` yields a different script hash, so a different `policy_id` and a different `spend_address`. Both `mint` and `spend` check only `list.has(tx.extra_signatories, CARDANO_VKEY_HASH)`.
- **Cardano guest (`CARDANO_VK`).** `CARDANO_VK` follows the signed updatable lifecycle in Module lifecycles. Because the Falcon proof covers only inputs and `outputs[..spell.tx.outs.len()]`, `CARDANO_VK` verifies the full transaction body (including `tx.body.mint` and trailing outputs) before signing:
  - **Pinned constants.** Pins `SPELL_VK`, `V16_FALCON_PUBKEY`, the full unparameterized compiled `V16_CARDANO_SCRIPT` (which contains `CARDANO_VKEY_HASH`), untouched pre-v16 `CHARMS_APP_PROXY_SCRIPT` (Appendix A5), and `PRE_V16_BURN_SCRIPT_HASH`. From `V16_CARDANO_SCRIPT`, `CARDANO_VK` applies each `app_vk` to derive the concrete script and script hash for that app's minting `policy_id` and Scrolls `spend_address`.
  - **Guest input and authenticated `prev_txs`.** `CARDANO_VK` accepts the Cardano transaction CBOR (which may lack the guest's own signature in its witness set, leaving the original-body hash from Appendix A4 unchanged) plus deduplicated raw CBOR of every spent previous transaction in `tx.body.inputs`, verifying `Blake2b-256(prev_tx_body_raw) == in_tx_hash` and `in_index < prev_tx.body.outputs.len()`.
  - **Datum output rule.** `CARDANO_VK` and `charms` scan the last two outputs from the end (`outputs.iter().rev().take(2)`) for a Conway bytes datum (Appendix A4) on a change-addressed min-ADA output. They take the first bytes datum and reject ambiguous cases, including bytes datums on both of the last two outputs. The bytes decode to CBOR `(spell, falcon_proof, input_permutation)` with `spell.tx.outs.len() < outputs.len()`.
  - **Proof check.** Require `spell.tx.ins.is_none()` and bijection `input_permutation` on `0..tx.body.inputs.len()`. Fill `spell.tx.ins` in permutation order and `spell.tx.coins` from `outputs[..spell.tx.outs.len()]`, rebuild deterministic CBOR `(SPELL_VK, spell)` with the pinned `SPELL_VK`, and verify `falcon_proof` under the pinned `V16_FALCON_PUBKEY` per Module lifecycles.
  - **Inputs, outputs, and minting.** Require at least one v16 mint, burn, or Scrolls spend, and verify that each mint and each Scrolls spend uses the script hash derived from `V16_CARDANO_SCRIPT` for that app's `vk`. Verify every spent Scrolls input matches the spell. A Scrolls output is any output holding a non-token charm (`app.tag != TOKEN`, where an app is `(tag, identity, vk)`, including `SCROLL` and any other non-token tag). Allow at most one non-token app per output, while token charms may sit on the same output; callers split outputs when holding multiple non-token apps. That output must pay the `spend_address` for that one non-token app's `vk`, and no other output across `0..tx.body.outputs.len()` may pay any `V16_CARDANO_SCRIPT` spend-script address. Spell outputs must carry exact `TOKEN` CNT amounts, and no output in `0..tx.body.outputs.len()` (including trailing outputs `spell.tx.outs.len()..tx.body.outputs.len()`) may carry extra units of any spell `(policy_id, asset_name)`. Require `tx.body.mint` to match the expected `(policy_id, asset_name)` signed-amount map across all mints and burns, rejecting any unlisted policy, unlisted `asset_name` under shared `app.vk`, or mismatched amount.
  - **Pre-v16 to v16 migration.** Apps keep identical `(tag, identity, vk)`. Using pinned `CHARMS_APP_PROXY_SCRIPT` (Appendix A5) and `PRE_V16_BURN_SCRIPT_HASH`, verify that each migrated pre-v16 `TOKEN` quantity from authenticated `prev_txs` is retired in the same transaction that mints matching v16 CNTs, either by locking old CNTs to `PRE_V16_BURN_SCRIPT_HASH` in an output across `0..tx.body.outputs.len()` or burning them in `tx.body.mint`. Reject any positive pre-v16 mint and any v16 migration mint without matching retirement in the same transaction.
  - **Signing.** `CARDANO_VK` outputs the 32 B `tx_body_hash` (original-body hash, Appendix A4). teeVM signs with `Ed25519` (`signing_nonce = [0; 32]`, `committed = Some(tx_body_hash)`). The client attaches `Vkeywitness(CARDANO_VKEY, ed25519_sig)` plus user witnesses while preserving `tx.body` and `script_data_hash` (Appendix A4).
- **Virtual-spell rule (`charms-spell-checker`).** Using its compiled pins plus untouched `CHARMS_APP_PROXY_SCRIPT`, `charms-spell-checker` uses a Cardano `prev_tx`'s spell only if its proof verifies and it is a co-signed mint, burn, or Scrolls spend (for v16, `CARDANO_VKEY_HASH` in `required_signers` with a valid Ed25519 `Vkeywitness` over its original raw body hash; for pre-v16, valid pre-v16 verification per Appendix A5). Otherwise it treats any datum as empty and untrusted and builds a virtual spell from ledger output CNTs (`policy_id`, `asset_name`, quantity), matching `CardanoTx::virtual_spell`. Anyone can send ADA or CNTs to a Scrolls address in a plain transfer and spend those CNTs in a later spell, while non-token state is accepted only when created by a proven co-signed spell.
- **Beam finality via dedicated Cardano finality canister.** The client requests a finality certificate from the dedicated Cardano finality canister (`finality_cardano`, `CARDANO_FINALITY_VKEY`, separate from pre-v16 `scrolls_cardano`). That canister accepts the Mithril certificate chain, the target transaction (`T1`, with at least one regular output) and its Cardano transactions Merkle proof, and a confirming transaction (`T2`) referencing `(tx_id(T1), i)` with `i < len(T1.body.outputs)` via `inputs`, `reference_inputs`, or `collateral_inputs` along with `T2`'s Merkle proof (Appendix A2), and verifies four checks natively in ICP Wasm:
  1. Certificate chain verifies back to pinned `MITHRIL_GENESIS_VK` and `MITHRIL_NETWORK` (caching verified epoch AVKs in canister state).
  2. `T1` has at least one regular output, and `T2` references `(tx_id(T1), i)` with `i < len(T1.body.outputs)` (excluding `collateral_return` at index `len(T1.body.outputs)`), proving `T1` passed phase-2 validation.
  3. Merkle inclusion proves both `T1`'s and `T2`'s original-body `Blake2b-256` hashes are in the certified sets.
  4. Both `T1` and `T2` are at least 180 Cardano blocks behind their certified tips.
  On success, the canister signs `SHA-256("charms/cardano/finality/v1" || tx_body_hash)` with hedged Falcon-1024. `charms-spell-checker` verifies only that finality signature against pinned `CARDANO_FINALITY_VKEY` and does not verify Mithril chains in-guest. When mainnet enters Mithril's lagrange era, upgrading `finality_cardano` to the dual genesis bundle (Appendix A2) requires no spell-checker version bump.

### Ethereum model

Two developer-signed updatable `Schnorr_Secp256k1` guests verify v16 spells and metadata for Ethereum, while `scrolls_ethereum` (Appendix A5) handles beacon inclusion. On-chain contracts verify BIP-340 signatures (Appendix A3), reject zero `ecrecover` on every signature path, and use `abi.encode`.

- **Spell certification (`ETH_VERIFIER_VK` and `CharmsApply`).**
  - **Wire.** `CHET`, carried `spell_vk`, CBOR spell (with inputs), and `EthereumTx.proof` carrying `(schnorr_sig_64B || falcon_proof_1280B)` (1344 B) or a dedicated `falcon_proof` field alongside `schnorr_sig` in `transact` calldata. Native and placeholder spells keep an empty proof.
  - **Guest (`ETH_VERIFIER_VK`).** Pins `SPELL_VK` and `V16_FALCON_PUBKEY`. Takes `(chainId, charmsProxy, spellVk, spellCbor, falconProof)`, rejects `spellVk != SPELL_VK`, rebuilds `publicValues = SpellCodec.publicValues(SPELL_VK, spellCbor)`, verifies `falconProof` under `V16_FALCON_PUBKEY`, and prints `digest = keccak256(abi.encode(ETH_VERIFIER_DOMAIN, chainId, charmsProxy, publicValues, keccak256(falconProof)))` (`signing_nonce = [0; 32]`, `committed = Some(digest)`).
  - **Contract (`CharmsApply`).** Pins `ETH_VERIFIER_PUBKEY` (fixed across `ETH_VERIFIER_VK` updates). Rebuilds `publicValues = SpellCodec.publicValues(spellVk, spellCbor)` from the carried `spellVk`, checks `falconProof.length == 1280` and `MAX_PUBLIC_VALUES = 96 KiB` against the rebuilt `publicValues`, recomputes `digest` with `block.chainid` and `address(this)`, and verifies `(r, s)`. Later spells extract and recursively verify the carried `spellVk` and Falcon-1024 proof in `charms-spell-checker`.
- **Metadata certification (`METADATA_VK` and `Charms.setMetadata`).**
  - **Guest (`METADATA_VK`).** Pins `SPELL_VK`, `V16_FALCON_PUBKEY`, and `BITCOIN_FINALITY_VKEY`. Takes `(chainId, charmsProxy, app, txWithFinalityCert)`, verifies the Bitcoin finality canister's Ed25519 signature over `SHA-256("charms/bitcoin/finality/v1" || txid || u64_be(proven_block_height))`, computes `uint64` `version = (1 << 63) + proven_block_height`, verifies the creating spell (under pinned `SPELL_VK` and `V16_FALCON_PUBKEY`, or pre-v16 Groth16 via `ark-bn254` per Appendix A5) and reference NFT, and prints `digest = keccak256(abi.encode(METADATA_V16_DOMAIN, chainId, charmsProxy, key, version, metadataHash))` (`signing_nonce = [0; 32]`, `committed = Some(digest)`). For protocol version 17 and later, `METADATA_VK` must verify every correct v16 transaction against these final v16 `(SPELL_VK, V16_FALCON_PUBKEY)` keys.
  - **Contract (`Charms.setMetadata`) and ordering.** The v16 path verifies BIP-340 signatures against `METADATA_SIGNER_V16_PUBKEY` (fixed across `METADATA_VK` updates) over that `abi.encode` digest with the same `uint64` `version = (1 << 63) + proven_block_height` used in `METADATA_VK`, `charms`, `Charms.setMetadata`'s v16 path, and the digest. Legacy ECDSA recovery against `metadataSigner` (Appendix A5) stays unchanged. Because legacy versions are Unix seconds below `2^63`, `(1 << 63) + proven_block_height` increases strictly with height, compares above every legacy publication, and keeps later legacy timestamps below it. The existing `version > rec.version` check alone orders both paths.

### Client library

One crate, `charms`, targets Rust, a Wasm module or component (browser, Node, Bun), and a CLI binary (including WASI for Wasmtime). `charms-verifier` (the Wasm entry) and `charms` export `SPELL_VK: [u8; 32]`.

- Calls teeVM directly (`public_keys`, `prepare`, `run`; Appendix A1) as an authenticated ICP principal (static or Internet Identity) and refuses anonymous callers.
- Seals private inputs via teeVM v0 HPKE from `prepare` (Appendix A1) and verifies signatures and Taproot structures with the pinned libraries (Appendix A1 and A3).

### On-chain verification

| Chain | Wire location | Normative gate | Bad v16 signature |
| --- | --- | --- | --- |
| **Bitcoin** | `OP_RETURN`: push `spell`, push CBOR `(NormalizedSpell, Proof)`. `ins` and `coins` omitted. | `charms-spell-checker` and `SCROLLS_BITCOIN_VK` (Scrolls guest). Non-Scrolls verify Falcon-1024 in `charms` and next guest. | Empty virtual spell. |
| **Litecoin** | See Bitcoin. | `charms-spell-checker` and `SCROLLS_LITECOIN_VK` (Bitcoin and Litecoin differences). Non-Scrolls verify Falcon-1024 in `charms` and next guest. | Empty virtual spell. |
| **Ethereum** | See Ethereum model. | See Ethereum model. | Extract error. |

### Pre-v16 proofs

- `charms-spell-checker` verifies proofs from v15 (the latest release) and all earlier released versions (v0 through v15) via pre-v16 Groth16 verification (Appendix A5); local parsing in `charms` handles display only.
- Pre-v16 Scrolls canisters stay. The client verifies released v0 to v15 proofs and does not sign pre-v16 Cardano spends (Appendix A5).

### Requirements

- **R1.** Deploy the six WASI teeVM guests per Module lifecycles.
- **R2.** Enforce Spell-checker guest (`SPELL_VK`).
- **R3.** Enforce v16 Falcon-1024 and released v0–v15 Groth16 verification, with shared deterministic-CBOR and `publicValues` vectors passing across Rust, Wasm, all guests, and Solidity.
- **R4.** Enforce Scrolls guest (Bitcoin) and Bitcoin and Litecoin differences.
- **R5.** Enforce Client library.
- **R6.** Enforce Cardano model, Pre-v16 proofs, and Ethereum model.
- **R7.** Version-16 transaction builders emit only coin, spell, datum, collateral, and change outputs, and route all v16 proving and signing directly through teeVM.

### Acceptance examples

- **AE1.** A v16 Bitcoin `OP_RETURN` proof verifies after inputs and coins are copied back. The same bytes verify on Litecoin. Shared deterministic-CBOR and `publicValues` vectors pass across Rust, Wasm, all guests, and Solidity `SpellCodec`.
- **AE2.** `charms-spell-checker` verifies a v15 `prev_tx` under `V15_SPELL_VK`, verifies a v16 `prev_tx` committing `input.self_spell_vk` only with a valid `attestation_key`-signed `public_keys` attestation for `(self_spell_vk, [0; 32], canister_id)`, and fails proof verification for a v16 `prev_tx` committing any other VK or lacking a valid attestation. The Wasm build of `charms` compiles with pre-v16 SP1 verification gated to guest builds.
- **AE3.** An Ethereum native spell with an empty proof passes.
- **AE4.** A bad v16 Bitcoin Falcon-1024 signature becomes an empty virtual spell. Ethereum returns an extract error.
- **AE5.** Bitcoin Scrolls outputs use `SCROLLS_BITCOIN_VK` and Litecoin Scrolls outputs use `SCROLLS_LITECOIN_VK`, satisfying Scrolls guest (Bitcoin), Bitcoin and Litecoin differences, and R7. `SCROLLS_BITCOIN_VK != SCROLLS_LITECOIN_VK`, and `public_keys` returns distinct `P` values for the two VKs given the same `signing_nonce`. Sibling inputs (`P:0` and `P:1`) at the same `vout` yield distinct `signing_nonce` values and P2TR addresses. Coinbase creators (raw null outpoint `prev_txid == [0u8; 32] && prev_vout == 0xffffffff`) derive `signing_nonce` from the 40 B preimage with 4 B LE BIP34 creating block height right-padded with 28 zero bytes in place of `prev_txid` (`prev_vout = 0xffffffff`), producing distinct keys across block heights and `vout`s and passing spend verification on both Bitcoin and Litecoin. A coinbase-hosted spell fills `spell.tx.ins[0]` with the BIP34 height zero-padded to 32 B and `vout == 0xffffffff`, creation recomputes `signing_nonce` from that filled input, `well_formed` accepts that single coinbase input (while still requiring a `prev_tx` for every other input and every `ref`), and an unparseable BIP34 height is rejected when filling inputs for a coinbase-hosted spell; a spell-less coinbase `prev_tx` (including pre-BIP34 coinbases) becomes an empty virtual spell with the copied null outpoint without parsing `script_sig`. Creation rejects unlisted `SCROLL`-tagged outputs, non-Scrolls destinations, missing or forged attestations, or wrong VK or nonce. Spending produces a witness accepted by `libbitcoinconsensus` on both chains and rejects bad proofs, mismatched `spell_vk`, coinbase creators with unparseable BIP34 height, wrong internal keys, or mismatched `scrolls_pubkey`, `prevouts`, or `committed` sighash. Bitcoin rejects any Scrolls attestation or spend signature from `SCROLLS_LITECOIN_VK`, and Litecoin rejects any Scrolls attestation or spend signature from `SCROLLS_BITCOIN_VK`.
- **AE6.** Cardano v16 satisfies Cardano model:
  - Plain CNT transfers pass as standard Cardano ledger transactions. As a `prev_tx`, `charms-spell-checker` ignores any datum and builds a virtual spell from output CNTs, including plain-transferred CNTs spent from a Scrolls address with only token charms.
  - Scripted transactions carry one unambiguous bytes datum among the last two outputs, `CARDANO_VKEY_HASH` in `required_signers`, and `CARDANO_VK`'s Ed25519 witness over `Blake2b-256(original_tx_body_bytes)` (including non-canonical CBOR), passing `V16_CARDANO_SCRIPT` (`mint` and `spend`), Cardano L1, and `charms`. Pre-v16 migration retires old CNTs (`PRE_V16_BURN_SCRIPT_HASH` lock or burn in `tx.body.mint`) in the same transaction that mints matching v16 CNTs.
  - Negative `CARDANO_VK` tests reject bad proof, mismatched `spell_vk`, missing or hash-mismatched `prev_txs`, bytes datums on both of the last two outputs, transaction with no v16 mint, burn, or Scrolls spend, mutated body, spent Scrolls input omitted from spell, more than one non-token app on one output, non-token charm at wrong address, non-Scrolls output at Scrolls address, Cardano NFT mint, any mint or Scrolls spend whose script hash does not match that app's `vk`, mismatched `TOKEN` CNT amount, extra spell CNT on any output including trailing outputs, unlisted policy or unlisted `asset_name` under shared `app.vk` in `tx.body.mint`, mismatched signed mint or burn amount, migration without matching retirement across outputs or `tx.body.mint`, and positive pre-v16 mint. Negative `V16_CARDANO_SCRIPT` and `charms-spell-checker` tests reject missing `CARDANO_VKEY_HASH` in `required_signers` and non-token state claimed from a plain transfer to Scrolls.
  - Dedicated Cardano finality canister Mithril verification passes with a valid chain to pinned `MITHRIL_GENESIS_VK` and `MITHRIL_NETWORK`, valid Merkle inclusion and depth at least 180 blocks for both `T1` (at least one regular output) and a confirming transaction `T2` referencing `(tx_id(T1), i)` with `i < len(T1.body.outputs)` via `inputs`, `reference_inputs`, or `collateral_inputs`, and emits a finality certificate accepted by `charms-spell-checker`. Wrong genesis key, wrong network, invalid Merkle proof, depth below 180 blocks, missing or uncertified `T2`, or a `T2` referencing `collateral_return` fails in the canister; a missing or invalid canister finality signature fails in `charms-spell-checker`.
- **AE7.** The client does not build or sign pre-v16 Cardano spends. `scrolls_cardano` still exposes `sign`. The client verifies released v0 to v15 Groth16 proofs.
- **AE8.** `Charms.setMetadata` accepts `METADATA_VK`'s BIP-340 signature over the `abi.encode` digest with `uint64` `version = (1 << 63) + proven_block_height` and keeps legacy ECDSA `metadataSigner`, rejecting zero `ecrecover` on both paths. Under `version > rec.version` alone, a legacy publication then a v16 update is accepted, a lower height is rejected, and a later legacy timestamp is rejected. `METADATA_VK` verifies the Bitcoin finality canister's Ed25519 signature over `(txid, proven_block_height)`, rejects uncertified or forged finality certificates, rejects a mismatched v16 `spell_vk`, and rejects cross-chain or cross-contract replay.
- **AE9.** `CharmsApply` rebuilds `publicValues = SpellCodec.publicValues(spellVk, spellCbor)` from the carried `spellVk`, checks `falconProof.length == 1280`, `MAX_PUBLIC_VALUES = 96 KiB`, the `abi.encode` digest, and the BIP-340 signature against `ETH_VERIFIER_PUBKEY` (rejecting zero `ecrecover`). `ETH_VERIFIER_VK` rejects any `spellVk != SPELL_VK`. Flipped Schnorr or Falcon bytes, mismatched `publicValues`, or cross-chain or cross-contract replay fail. Differential tests match Solidity BIP-340 against Rust `secp256k1` on every official 32-byte valid and invalid vector. A later spell recursively verifies the carried `spellVk` and proof in `charms-spell-checker`.
- **AE10.** Immutable `charms-spell-checker` deploys once with `signed: None` (rejecting `signed: Some(...)` and any replacement at `SPELL_VK`). Bootstrapping `CARDANO_VK` with a non-signing `version = 1` deploy (verifying it cannot produce a signature) and replacing with `previous_hash` and `version >= stored.version` preserves `CARDANO_VKEY_HASH` with `V16_CARDANO_SCRIPT` unchanged. Deploying `SCROLLS_BITCOIN_VK`, `SCROLLS_LITECOIN_VK`, `ETH_VERIFIER_VK`, and `METADATA_VK` directly at `version = 1` (`previous_hash: None`) and replacing via F6 at an equal or higher version (each with `previous_hash`) preserves each guest's VK and runtime keys (Scrolls output keys, `ETH_VERIFIER_PUBKEY`, `METADATA_SIGNER_V16_PUBKEY`) and keeps verifying v16 proofs under the same pinned `(SPELL_VK, V16_FALCON_PUBKEY)` while rejecting proofs committed to any other VK. Lower versions (`< stored.version`), missing or mismatched `previous_hash` (rejected before charging), wrong scheme or key, invalid signatures, `signed: None` on any of the five chain guests, and any deploy after `0xffffffff` fail.

### Assumptions

- All production keys in Pinned values are finalized at deployment. `CARDANO_VKEY` serves solely as a script required-signatory key.

## Implementation units

### U1. teeVM guests

- **Goal.** Build the six WASI guests, the developer signing helper, and shared deterministic-CBOR and `publicValues` test vectors.
- **Requirements.** R1, R2, R3, R4
- **Dependencies.** Pinned teeVM runtime (Appendix A1) and U3's `V16_CARDANO_SCRIPT` and `PRE_V16_BURN_SCRIPT_HASH` (for production `CARDANO_VK` and `charms-spell-checker`).
- **Files.** `guests/charms-spell-checker/`, `guests/charms-scrolls-bitcoin-guest/`, `guests/charms-scrolls-litecoin-guest/` (with a shared library crate for common logic), `guests/charms-cardano-guest/`, `guests/charms-eth-verifier-guest/`, `guests/charms-metadata-guest/`, `charms-teevm/`, `scrolls/src/finality_{bitcoin,litecoin,cardano}/`, `test-vectors/`.
- **Approach.** Port immutable `charms-spell-checker` to WASI within teeVM's stdout cap (Appendix A1) using `ark-bn254` for pre-v16 Groth16 and dedicated-canister Ed25519 verification for all four chains' beam finality, build the five developer-signed updatable chain guests plus the developer signing helper per their normative sections, and implement the dedicated finality canisters (`finality_bitcoin`, `finality_litecoin`, `finality_cardano`) alongside existing `scrolls_ethereum`. Measure all six guests on PocketIC against teeVM's instruction cap (with a pre-v16 Groth16 `prev_tx`, `self_spell_vk` and `tx.scrolls` attestations, nested app execution, and canister finality Ed25519 verification in `charms-spell-checker`) and stop if any misses.
- **Test scenarios.** AE1, AE2, AE5, AE6, AE8, AE9, AE10, Bitcoin and Litecoin aggregated-work finality canister tests, and a Mithril mainnet genesis test in `finality_cardano` that re-derives the decoded 32 B `MITHRIL_GENESIS_VK` from the official `release-mainnet/genesis.vkey` file and verifies the current mainnet genesis certificate against the pinned key.
- **Verification.** Guest unit tests, finality canister unit tests, and PocketIC tests against the pinned teeVM runtime.

### U2. Client library

- **Goal.** Update `charms` across all client targets with direct teeVM calls, v16 verification, and finality canister certificate collection.
- **Requirements.** R3, R4, R5, R7
- **Dependencies.** U1
- **Files.** `Cargo.toml`, `src/lib.rs`, `src/script.rs`, `src/cli/spell.rs`, `src/spell/prove_spell_tx.rs`, `src/spell/validate.rs`, `src/tx/scrolls_bitcoin.rs`, `charms-client/`, `charms-verifier/`.
- **Approach.** Remove `NormalizedSpell.mock` (along with mock proving and verification) and `ensure_no_coinbase_scroll_outputs`, and implement direct Candid and HPKE calls per Client library, the guest signing calls, and R7.
- **Test scenarios.** AE1, AE3, AE4, AE5, AE6, AE8, AE9, the non-coinbase and coinbase 40 B `signing_nonce` vectors, anonymous principal rejection, and Wasm compilation with SP1 verification gated to guest builds.
- **Verification.** `cargo test`, Wasm module or component build, and WASI CLI build under Wasmtime.

### U3. Chain checks

- **Goal.** Wire shared Bitcoin and Litecoin Taproot building, add `V16_CARDANO_SCRIPT` and `PRE_V16_BURN_SCRIPT_HASH` under `cardano/` with v16 Cardano transaction building, and upgrade Ethereum `CharmsApply` and `Charms.setMetadata`.
- **Requirements.** R4, R6, R7
- **Dependencies.** U2
- **Files.** `src/tx/bitcoin_tx.rs`, `src/script.rs`, `charms-client/src/litecoin_tx.rs`, `cardano/`, `charms-client/src/cardano_tx.rs`, `src/tx/cardano_tx/mod.rs`, `ethereum/src/CharmsApply.sol`, `ethereum/src/Charms.sol`, `ethereum/src/libraries/CharmsMetadata.sol`, `ethereum/src/libraries/SpellCodec.sol`, `ethereum/test/`.
- **Approach.** Implement Scrolls guest (Bitcoin) and Bitcoin and Litecoin differences (including fee estimation), add `V16_CARDANO_SCRIPT` (`mint` and `spend`) and `PRE_V16_BURN_SCRIPT_HASH` under `cardano/` with Cardano transaction building per Cardano model, and upgrade `CharmsApply` and `Charms.setMetadata` per Ethereum model.
- **Test scenarios.** AE1, AE5, AE6, AE7, AE8, AE9, Aiken tests for `V16_CARDANO_SCRIPT` (`mint` and `spend`) and always-fail migration, and v15 Groth16 retention (accepted as v15, rejected as v16).
- **Verification.** Workspace `cargo test`, `aiken check`, and `forge test`.

### U4. Docs and runbook

- **Goal.** Update docs and deploy runbook to match this plan.
- **Requirements.** R5, R6, R7
- **Dependencies.** U1, U2, U3
- **Files.** `BUILD.md`, `README.md`, `scrolls/BITCOIN-V16.md`.
- **Approach.** Document the six guests, per-chain verification, Scrolls `signing_nonce` and accepted risk, Cardano CNT model and Mithril finality, `charms` targets, and this deploy sequence:
  1. Fresh install or reinstall teeVM on subnet `re2t4-...` and provision hedge secret `S` per Appendix A1.
  2. Call `attestation_key()`, verify its IC `Certificate` per Appendix A1, and record `attestation_key`.
  3. Generate or select five pairwise distinct `Fn_Dsa_1024_V0_4_0` developer public keys for `SCROLLS_BITCOIN_VK`, `SCROLLS_LITECOIN_VK`, `CARDANO_VK`, `ETH_VERIFIER_VK`, and `METADATA_VK`, derive all five VKs per Appendix A1, and verify they are pairwise distinct.
  4. Deploy a non-signing `version = 1` binary (for example, a trapping stub) at `CARDANO_VK` (`previous_hash: None`, signed under Cardano's developer key) to seal the runtime key, and record `CARDANO_VKEY` and `CARDANO_VKEY_HASH` via `public_keys(CARDANO_VK, [0u8; 32], {Ed25519})`.
  5. Compile immutable `V16_CARDANO_SCRIPT` in `cardano/` with `CARDANO_VKEY_HASH` hardcoded, and deploy the dedicated finality canisters (`finality_bitcoin`, `finality_litecoin`, `finality_cardano`) to record `BITCOIN_FINALITY_VKEY`, `LITECOIN_FINALITY_VKEY`, and `CARDANO_FINALITY_VKEY` (alongside existing `scrolls_ethereum`'s `ETHEREUM_FINALITY_VKEY`).
  6. Compile immutable `charms-spell-checker` with its compiled pins (Spell-checker guest), deploy it once (`signed: None`) to obtain `SPELL_VK`, and record `V16_FALCON_PUBKEY` via `public_keys`.
  7. Compile production `charms-cardano-guest` embedding the unparameterized compiled `V16_CARDANO_SCRIPT` and pinning `(SPELL_VK, V16_FALCON_PUBKEY)`, and deploy it at `CARDANO_VK` as a replacement (`version = 2`, `previous_hash` of the stored Wasm). `CARDANO_VK` and `CARDANO_VKEY_HASH` stay unchanged.
  8. Compile production `SCROLLS_BITCOIN_VK`, `SCROLLS_LITECOIN_VK`, `ETH_VERIFIER_VK`, and `METADATA_VK`, each pinning `(SPELL_VK, V16_FALCON_PUBKEY)`. Deploy each directly at `version = 1` (`previous_hash: None`, signed under its own developer key), and record `ETH_VERIFIER_PUBKEY` and `METADATA_SIGNER_V16_PUBKEY` via `public_keys`.
  9. Paste the finalized production keys into `charms`, `CharmsApply` (`ETH_VERIFIER_PUBKEY`), and `Charms.setMetadata` (`METADATA_SIGNER_V16_PUBKEY`), then call `upgradeToAndCall` on the Ethereum proxy.
  10. To update a chain guest during v16, deploy the new binary via F6 (Module lifecycles), pinning the same `(SPELL_VK, V16_FALCON_PUBKEY)`.
- **Verification.** Docs and runbook match the six-guest v16 architecture, finalized production keys, and deploy sequence.

## Definition of done

- U1 through U4 are landed.
- AE1 through AE10 pass.
- No implementation diff deploys a canister or contract, commits a secret, or guesses an unfinalized production key.
- The runbook is written and unrun unless executed outside these pull requests.

## Appendix: External protocol dependencies

Protocols and runtimes this design depends on but does not define. The body states Charms v16 rules and names these dependencies without restating their specifications.

### A1. teeVM v0 runtime, cryptography, deploy protocol, and caps

- **Pinned runtime.** `teevm/teevm` main `b86b027cda6114fe59963fe49247d9cebde2b90b` (`README.md`, `DESIGN.md`, `IMPLEMENTATION.md`, `src/teevm/teevm.did`, `src/teevm/src/{api,lib,program,signing}.rs`, `src/teevm/src/guest/wasi.rs`).
- **Signature schemes.**
  - `SignatureScheme::Fn_Dsa_1024_V0_4_0`: `scheme_id = "fn-dsa-1024-v0-4-0"`, `fn-dsa = "=0.4.0"`, `HASH_ID_RAW`, `fn_dsa::DOMAIN_NONE` (`b""`), 1793 B pubkey, 1280 B sig, hedged via `raw_rand`.
  - `SignatureScheme::Schnorr_Secp256k1`: `scheme_id = "schnorr-secp256k1"`, 32 B x-only BIP-340 pubkey, 64 B raw sig (`k256::schnorr::SigningKey::sign_raw`), hedged via `raw_rand`, `committed` enforced.
  - `SignatureScheme::Ed25519`: `scheme_id = "ed25519"`, 32 B pubkey, 64 B RFC 8032 sig over raw stdout, `committed` enforced.
- **Key derivation and HPKE.** `SK = BLAKE3-KDF("teevm/v0/signing-nonce", SS' || signing_nonce || scheme_id)` with exact 32 B `signing_nonce`, where `SS'` is the module's hedged seed derived from its VK (`src/teevm/src/signing.rs`); for `Schnorr_Secp256k1`, the output public key is `P = xonly(sk*G)`. Input sealing uses `MLKEM1024-P384` HPKE (1665 B key returned by `prepare`).
- **Module VKs and developer deploy digest.**
  - Immutable module (`signed: None`): `vk = BLAKE3(decompressed wasm)`.
  - Developer-signed updatable module (`signed: Some(...)`): `vk = BLAKE3(scheme_id || dev_pubkey)` (for `Fn_Dsa_1024_V0_4_0`, `BLAKE3("fn-dsa-1024-v0-4-0" || dev_pubkey)`). Replacements preserve `SS'`, HPKE keys, `vk`, and runtime keys.
  - First deploy (`previous_hash: None`) signs `BLAKE3(u32be(version) || new_hash)` where `new_hash = BLAKE3(decompressed wasm)`. Any replacement requires `previous_hash: Some(BLAKE3(stored_wasm))` and signs `BLAKE3(u32be(version) || new_hash || previous_hash)`; omitting `previous_hash` on a replacement is rejected before charging. Replacements permit `version >= stored.version` (an equal version replaces the module bound to `previous_hash`; `< stored.version` is rejected). `version = 0xffffffff` (`u32::MAX`) freezes permanently against every later deploy, including another at `0xffffffff`.
- **Attestation.**
  - `attestation_key()` (certified query) returns the 1793 B `attestation_key` and a CBOR tag 55799 IC `Certificate` over `/canister/<canister_id>/certified_data = SHA-256("teevm/v0/certified-attestation-key" || public_key)`. Verifiers authenticate against the IC root key and check certified `module_hash` and `controllers` before pinning.
  - `public_keys(PublicKeyRequest { vk, signing_nonce, schemes: BTreeSet<SignatureScheme> })` returns `{ keys: BTreeMap<SignatureScheme, ByteBuf>, attestation: ByteBuf }`. The `attestation` signs under `attestation_key` with `DomainContext(b"teevm/v0/public-keys")` over `vk (32) || signing_nonce (32) || u8(canister_id.len()) || canister_id || u8(keys.len()) || (u8(scheme_id.len()) || scheme_id || u16be(key.len()) || key)...` in ascending UTF-8 `scheme_id` order.
- **Candid interfaces, caps, and provisioning.**
  - `deploy(DeployRequest { wasm_module, vk, signed: opt Signed }) -> DeployResult`, `module_metadata(ModuleMetadataRequest { vk }) -> Immutable | Updatable { version, signature_scheme, public_key, previous_hash, signature }` (uncertified), `prepare`, `run` (`signing_nonce: blob` of exact 32 B on `PublicKeyRequest` and `RunRequest`; `RunResponse { committed, signatures: BTreeMap<SignatureScheme, ByteBuf> }`; anonymous callers refused).
  - Caps: gzipped Wasm up to 10 MiB decompressed (2 MiB ingress), 40B instructions (`exec_guest`), 64 MiB guest memory, 1 MiB stdout.
  - Provisioning and upgrade: in-place upgrade over a pre-nonce or pre-hedge canister is unsupported; fresh install or reinstall, provision hedge secret `S` (`provisioning_key`, `provision`, `hedge_status`) with the deploy identity as sole controller, then deploy modules. The same `S` reproduces the same keys. Paid methods require `DK₀` and `S` (except updating an existing updatable module, which keeps its stored seed). `attestation_key()` requires `S` and a stored attestation key.

### A2. Mithril (Cardano finality)

- **Protocol and trust model.** Stake-based threshold multisignatures (`https://eprint.iacr.org/2021/916`, assuming an honest stake quorum), verifying a certificate chain back to a genesis verification key and network name plus Cardano transactions Merkle inclusion over original-body `Blake2b-256` transaction hashes.
- **Mainnet aggregator and Ed25519 genesis key.** Aggregator `release-mainnet` (`https://aggregator.release-mainnet.api.mithril.network/aggregator`), certificate metadata `MITHRIL_NETWORK = "mainnet"`, and 32 B raw Ed25519 `MITHRIL_GENESIS_VK = bf428cb98a0bedcffa901b02bc1e0c519bcc0ab34b178ac4d9050e14394f27b0` decoded from `https://raw.githubusercontent.com/IntersectMBO/mithril/main/mithril-infra/configuration/release-mainnet/genesis.vkey` (published as hex of a JSON byte array, referenced from `networks.json`).
- **Future lagrange-era dual genesis bundle.** `https://raw.githubusercontent.com/IntersectMBO/mithril/main/mithril-infra/configuration/release-mainnet/genesis-dual.vkey` (`https://github.com/IntersectMBO/mithril/issues/3388`, published 2026-09-28): v1 bundle `01 20` followed by the same 32 B Ed25519 key, then `40`, then the 64 B Schnorr-over-Jubjub key `40d3862f0b46e668a2d6f77bb85336046c0665a56a6c7b5e4fa7fca75eb2a4a8529066891175ea370e6585b65415d9fe82690a4ab3fc8c074471e85082c6591340`.

### A3. BIP-340, Taproot (BIP-341 / BIP-342), and Bitcoin/Litecoin PoW

- **BIP-340 Schnorr.** 32 B x-only public keys and 64 B raw signatures over secp256k1. Rust uses `secp256k1` (`secp256k1::XOnlyPublicKey`, `schnorr::Signature`); Ethereum uses `BlockstreamResearch/ecrecover-schnorr-verifier` (pinned at `b3af33486cb01640cd5abd753b6cd6b52859c6fd`, MIT, Certora-checked against its reference implementation, 32-byte messages, `x < n`, Ethereum-address point comparison) differential-tested against Rust `secp256k1` on all official 32-byte valid and invalid BIP-340 vectors.
- **Taproot script-path spending (BIP-341 / BIP-342).** Unspendable internal key `NUMS_H = 0x50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0`, leaf `<P> OP_CHECKSIG` (`0x20 || P[0..32] || 0xac`, 34 B, `LeafVersion::TapScript` `0xc0`), `TapSighashType::Default` (`0x00`), `SighashCache::taproot_script_spend_signature_hash` over `Prevouts::All` and `TapLeafHash`, 33 B `ControlBlock`, and 135 WU witness (`[sig (64 B), tapscript (34 B), control_block (33 B)]`). Rust uses `rust-bitcoin` (`bitcoin::taproot`, `bitcoin::sighash`, `TaprootBuilder`, `ScriptBuf::new_p2tr`) and cross-checks against `libbitcoinconsensus`.
- **Bitcoin and Litecoin codecs and PoW.** Bech32m/Bech32 HRPs (`bc`/`tb` versus `ltc`/`tltc`/`rltc`), Base58 version bytes, and 80 B header chains plus Merkle inclusion proofs using SHA256d on Bitcoin versus scrypt (`scrypt_chain_is_final`) on Litecoin.

### A4. Cardano Conway ledger and Plutus V3

- **Original-body hashing.** `Blake2b-256(original_tx_body_bytes)` computed via `pallas` (`KeepRaw`) or `cardano-serialization-lib`, preserving non-canonical CBOR and `script_data_hash`.
- **Witnesses, datums, and scripts.** Native L1 `Vkeywitness(vkey, ed25519_sig)` in `tx.witness_set.vkeywitnesses`, `required_signers` / `tx.extra_signatories` (`Blake2b-224` key hashes), `ConwayFormatTxOut` with `DatumOption::Datum(PlutusData::Bytes)`, and Aiken Plutus V3 `mint`/`spend` validators.

### A5. Released pre-v16 Groth16 proofs and legacy paths

- **Groth16 verification (v0 through v15).** Pure-Rust `ark-bn254` / `ark-groth16` verification of SP1 gnark Groth16 SNARK proofs (`verify_snark_proof`, linked in guest builds only, ~3.7B IC instructions in WASI on teeVM versus >40B with `sp1-verifier`'s `substrate-bn`) using frozen verification keys for released versions v0 through v15 (with v15, e.g. `V15_SPELL_VK`, as the latest release).
- **Pre-v16 Scrolls canisters.** Untouched pre-v16 canisters: `scrolls_bitcoin` (`rpgc6-oqaaa-aaaak-qy3uq-cai`), `scrolls_bitcoin` v14 (`lmbwh-3qaaa-aaaak-qunha-cai`), `scrolls_litecoin` (`ya3wx-vqaaa-aaaak-qzmja-cai`), and `scrolls_cardano` (`tty7k-waaaa-aaaak-qvngq-cai`, exposing `sign`, `vkey`, `finality_vkey`). The charms client does not call `sign`. `scrolls_ethereum` provides Ethereum beacon inclusion via ICP HTTP outcalls for pre-v16 and v16.
- **Legacy Ethereum metadata.** 65 B ECDSA recovery against `metadataSigner` (`CharmsAuth`'s non-zero `metadataSigner()` check), with legacy `version` values encoded as Unix seconds below `2^63`.

### A6. Repository reference baseline

- Charms main `f7ce28fc40604cf34741ea139179cf728ed4f877`: `charms-data/src/lib.rs`, `charms-verifier/src/lib.rs`, `charms-spell-checker/src/lib.rs`, `charms-client/src/{lib,tx,bitcoin_tx,litecoin_tx,cardano_tx,ethereum_tx}.rs`, `src/cli/spell.rs`, `src/script.rs`, `src/tx/{bitcoin_tx,scrolls_bitcoin,cardano_tx/mod}.rs`, `src/spell/{prove_spell_tx,validate}.rs`, `ethereum/src/{Charms,CharmsApply,CharmsAuth,libraries/CharmsMetadata,libraries/SpellCodec}.sol`, `scrolls/src/{scrolls_bitcoin,scrolls_litecoin,scrolls_cardano,scrolls_ethereum,charms_metadata}/src/lib.rs`, `docs/solutions/security-issues/scrolls-script-map-signature-unbound-from-first-input.md`.

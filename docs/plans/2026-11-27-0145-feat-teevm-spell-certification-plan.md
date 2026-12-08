---
title: teeVM Spell Certification - Plan
type: feat
date: 2026-11-27
artifact_contract: ce-unified-plan/v1
product_contract_source: ce-plan-bootstrap
execution: code
---

# teeVM Spell Certification - Plan

## Goal Capsule

- **Objective:** Version 16 certifies spells by running a WASI spell-checker guest on teeVM (`Falcon_1024` over raw stdout) and enforcing chain-native checks via thin teeVM verifier guests: a shared Bitcoin/Litecoin **Scrolls guest** (`Ecdsa_Secp256k1` with per-output `signing_nonce`), a **Cardano verifier guest** (`Ed25519` for `extra_signatories`), an **Ethereum verifier guest** (`Ecdsa_Secp256k1` for `ecrecover`), and a **metadata guest** (`Ecdsa_Secp256k1` for `setMetadata`). One client library (`charms`) calls teeVM directly as an authenticated ICP principal from Rust, a browser, Node, Bun, or a WASI CLI. Pre-v16 Groth16 proofs remain verifiable in the spell-checker guest, and v16 transactions add no Charms or Scrolls fee outputs.
- **Target runtime:** `teevm/teevm` main `aa398dd86d22a47e35627146a4d9bbea3d10114e`. Q16 (creation-time `tx.scrolls` enforcement) remains open.
- **Stop conditions:** Stop if any guest (including Falcon-1024 keygen+signing inside `run` or pre-v16 Groth16 verification inside the spell-checker guest) exceeds teeVM's 40B instruction cap. Do not invent teeVM features absent from `aa398dd8`; treat them as explicit teeVM dependencies. Do not delete or upgrade canisters holding keys for pre-v16 outputs.
- **Execution:** This pull request is the design document only. Implementation lands in follow-up pull requests; deployment follows the runbook in U4.

## Product Contract

### Proof (Falcon-1024)

Version 16 spell proofs are Falcon-1024 signatures over the spell-checker guest's raw stdout.

- **Scheme & sizes:** `SignatureScheme::Falcon_1024`, pinned to `fn-dsa = "=0.4.0"` across `charms` and all teeVM verifier guests (`HASH_ID_RAW`, `DOMAIN_NONE`). Public key is **1793 bytes** (`V16_FALCON_PUBKEY`); signature (`Proof`) is **1280 bytes**.
- **Signing call:** One `run` on `SPELL_CHECKER_VK` with `schemes: [Falcon_1024]`, `signing_nonce: [0u8; 32]`, and `committed: None`. The proof is `signatures[0]` (1280 bytes) over raw stdout.
- **Committed stdout (`self_spell_vk`):** The spell-checker guest reads 1793-byte `self_spell_pubkey` (plus `scrolls_vk` under T2) from stdin, verifies v16 `prev_txs` under `self_spell_pubkey`, computes 32-byte `self_spell_vk` as `SHA-256(self_spell_pubkey || scrolls_vk)` under T2 (or `SHA-256(self_spell_pubkey)` without T2), and prints the 2-element CBOR tuple `(self_spell_vk, spell)` matching `SPELL_VK: [u8; 32]` in `charms` / `charms-lib` and `bytes32 PROGRAM_VKEY` / `SpellCodec.publicValues` on Ethereum.
- **Version:** Protocol version stays **16**, replacing SP1 key `0x00764be83874ba96706a4134fc8c09ccc40f60a2988a6106f9a9134b1acfa4e9` currently on `main` (`charms-lib/src/lib.rs`) in place. Version 16 does not accept that SP1 key.

### Bitcoin and Litecoin Scrolls teeVM Program

Handles all new v16 Scrolls outputs on Bitcoin and Litecoin; pre-v16 outputs remain on `scrolls_bitcoin` and `scrolls_litecoin`.

- **Single shared module:** One WASI guest (`SCROLLS_VK`), parameterized by `chain` (`Bitcoin` | `Litecoin`), serves both chains.
- **Per-output `signing_nonce`:**
  - Formula: `signing_nonce = SHA-256(prev_txid || prev_vout || vout)` (32 bytes; no chain tag).
  - `prev_txid`: **32 bytes**, internal/wire byte order of the transaction producing the first input of `creating_tx` (`creating_tx.input[0].previous_output.txid.to_byte_array()`, identical to `charms_data::TxId.0`).
  - `prev_vout`: **4 bytes**, `u32` little-endian output index of that first input (`creating_tx.input[0].previous_output.vout.to_le_bytes()`; `prev_txid || prev_vout` matches `UtxoId::to_bytes()`).
  - `vout`: **4 bytes**, `u32` little-endian index of the Scrolls output within `creating_tx` (`out_index.to_le_bytes()`).
  - Preimage length: **40 bytes** (`prev_txid[0..32] || prev_vout_le[0..4] || vout_le[0..4]`).
  - Coinbase ban: `creating_tx.input[0]` must not be the null outpoint (`prev_txid == [0u8; 32] && prev_vout == 0xffffffff`), matching `ensure_no_coinbase_scroll_outputs`.
  - Test vector: display `prev_txid` = `0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20` (wire bytes `201f...0201`), `prev_vout = 1`, `vout = 2` -> 40-byte preimage `201f1e1d1c1b1a191817161514131211100f0e0d0c0b0a0908070605040302010100000002000000` -> `signing_nonce` = `466f47be73d2a242a9fe0a79612941e3c0e627f0f12de6188447e0287fbfe61a`.
- **Locking (creating a v16 Scrolls output):**
  - For each output index `vout` in `spell.tx.scrolls`, call `teevm.public_keys(vk = SCROLLS_VK, signing_nonce = SHA-256(prev_txid || prev_vout || vout), schemes = [Ecdsa_Secp256k1])` to get the **33-byte compressed SEC1 public key** `Q`.
  - Set `spell.tx.coins[vout].dest` to native SegWit v0 P2WPKH: `OP_0 <HASH160(Q)>` (`0x00 0x14 || RIPEMD160(SHA256(Q))`, 22 bytes).
- **Spending a v16 Scrolls output:**
  - **Guest stdin** (`ScrollsSpendInput`, CBOR):
    1. `chain: Chain` (`Bitcoin` | `Litecoin`).
    2. `spending_tx: Vec<u8>` — raw consensus-serialized spending transaction bytes; the guest extracts `(NormalizedSpell, Proof)` from its unique `OP_RETURN "spell" <cbor>` output.
    3. `input_index: u32` — index of the Scrolls input in `spending_tx.input` to sign.
    4. `creating_tx: Vec<u8>` (recommended: lets the guest verify `creating_tx.compute_txid() == spending_tx.input[input_index].previous_output.txid`, reject coinbase creators, and read `prevout = creating_tx.output[vout]` directly) or `prevouts: Vec<(u64, Vec<u8>)>` indexed by `input_index`.
  - **Guest verification & stdout:**
    1. Deserialize `spending_tx`, check `input_index < spending_tx.input.len()`, and validate `prevout.script_pubkey` is 22-byte P2WPKH (`0x00 0x14 <20B>`).
    2. Extract `(spell, proof)` from `spending_tx`'s `OP_RETURN` output. Hardcode `mock = false` and reject `spell.mock == true` (mock testing uses a separate test module VK). Require `spell.version == 16`, `spell.tx.ins.is_none()`, and `spell.tx.outs.len() <= spending_tx.output.len()`.
    3. Populate `spell.tx.ins` from `spending_tx.input` and `spell.tx.coins` from `spending_tx.output[..spell.tx.outs.len()]`.
    4. Rebuild stdout CBOR `(V16_SPELL_VK, spell)` — where `V16_SPELL_VK = SHA-256(V16_FALCON_PUBKEY || TEEVM_VK)` under T2 or `SHA-256(V16_FALCON_PUBKEY)` without T2 — and verify the 1280-byte `proof` under hardcoded 1793-byte `V16_FALCON_PUBKEY` (`fn-dsa 0.4.0`, `DOMAIN_NONE`, `HASH_ID_RAW`).
    5. Hardcode **`EcdsaSighashType::All` (`0x01`)** (never read sighash type from stdin), compute the 32-byte BIP-143 P2WPKH `SIGHASH_ALL` digest over `(spending_tx, input_index, scriptCode = OP_DUP OP_HASH160 <20B> OP_EQUALVERIFY OP_CHECKSIG, prevout.value, 0x01)`, and write those exact 32 raw bytes to stdout.
  - **Client `run` call & broadcast:**
    - Compute `signing_nonce = SHA-256(prev_txid || prev_vout || vout)` from `creating_tx.input[0].previous_output` and `vout`, and compute `expected_sighash` (32 bytes) locally.
    - Call `teevm.prepare` + `teevm.run(vk = SCROLLS_VK, nonce, encrypted_input, schemes = [Ecdsa_Secp256k1], signing_nonce, committed = Some(expected_sighash))`.
    - DER-encode the returned 64-byte compact low-S `r || s`, append `0x01`, and place `[der_sig || 0x01, Q]` in `spending_tx.input[input_index].witness`.
    - For `k` Scrolls inputs, make `k` `run` calls (one per Scrolls input with its own `signing_nonce` and `committed` sighash), sign user inputs locally, and broadcast `spending_tx` directly.
- **Creation-time `tx.scrolls` enforcement inside the spell checker (open Q16):** Enforcing `tx.coins[i].dest` for `tx.scrolls` inside `charms-spell-checker` requires teeVM dependencies **T1** and **T2** (or IC state-tree cert verification); see *teeVM Verification & Dependencies* and *Open Question*.

### Client library

One library crate, `charms`, targeting Rust, a Wasm module or component (browser, Node, Bun), and a CLI binary (including a WASI build for Wasmtime). `charms-lib` is the Wasm entry of this API.

- Calls teeVM directly (`public_keys`, `prepare`, `run`) as an **authenticated ICP principal**, supplied statically or via Internet Identity. **Anonymous callers are refused** (missing principal fails prove).
- Seals private inputs with `MLKEM1024-P384` using the 1665-byte key from `prepare`.
- Links `fn-dsa = "=0.4.0"` for v16 verification, links no SP1 crate, and emits no Charms or Scrolls fee outputs.

### Deployed components

| Component | Role | Details |
| --- | --- | --- |
| teeVM (`tacke-5iaaa-aaaay-aae4q-cai`) | v16 runtime | Runs on confidential subnet `re2t4-...` and hosts the five v16 WASI guests: spell-checker (`Falcon_1024`, also verifying pre-v16 Groth16 `prev_txs`), shared BTC/LTC Scrolls (`Ecdsa_Secp256k1`), Cardano verifier (`Ed25519`), Ethereum verifier (`Ecdsa_Secp256k1`), and metadata (`Ecdsa_Secp256k1`). |
| `V16_CARDANO_WITHDRAW_SCRIPT` & `CHARMS_APP_PROXY_SCRIPT` | v16 Cardano on-chain | `V16_CARDANO_WITHDRAW_SCRIPT` (published on `"v16"` protocol-version NFT UTXO) checks `Blake2b-224(CARDANO_VERIFIER_VKEY) ∈ tx.extra_signatories`; immutable `CHARMS_APP_PROXY_SCRIPT` stays untouched, preserving all policy IDs and proxy addresses. |
| `CharmsApply` & `Charms` proxy (`0x7f7ab9224782dE7a20e89E6fc0DE52Ff6b48d8f0`) | v16 & pre-v16 Ethereum on-chain | `CharmsApply` checks `ecrecover` against `ETH_VERIFIER_ADDR`; `Charms.setMetadata` checks `ecrecover` against `METADATA_SIGNER_V16` while keeping legacy `metadataSigner` for pre-v16 publications. |
| `scrolls_ethereum` | v16 & pre-v16 finality | Beacon light client for Ethereum finality/inclusion via ICP HTTP outcalls. |
| `scrolls_bitcoin` (`rpgc6-oqaaa-aaaak-qy3uq-cai`) | Pre-v16 only | Kept solely for pre-v16 spends of Bitcoin outputs locked to its keys. |
| `scrolls_bitcoin` v14 (`lmbwh-3qaaa-aaaak-qunha-cai`) | Pre-v16 only | Kept solely for pre-v16 spends of v14 Bitcoin outputs locked to its keys. |
| `scrolls_litecoin` (`ya3wx-vqaaa-aaaak-qzmja-cai`) | Pre-v16 only | Kept solely for pre-v16 spends of Litecoin outputs locked to its keys. |
| `scrolls_cardano` (`tty7k-waaaa-aaaak-qvngq-cai`) | Pre-v16 only | Kept solely for pre-v16 Cardano spends (`sign`, referencing `V15_NFT_TX_HASH:0` / `SCROLLS_WITHDRAW_SCRIPT_HASH`) and pre-v16 `vkey` / `finality_vkey`. |

### On-chain verification

Spell-checker stdout is CBOR `(V16_SPELL_VK, spell)` after inputs and coins are filled back, signed with `Falcon_1024` (1280 B sig, 1793 B pubkey, `fn-dsa 0.4.0`, `HASH_ID_RAW`, `DOMAIN_NONE`).

| Chain | Wire location | On-chain & guest verification | Notes |
| --- | --- | --- | --- |
| **Bitcoin** | `OP_RETURN`: push `spell`, push CBOR `(NormalizedSpell, Proof)` (1280 B sig). `ins`/`coins` omitted on wire. | **Scrolls-locked outputs:** P2WPKH `OP_CHECKSIG` enforces the shared Scrolls teeVM guest's ECDSA `SIGHASH_ALL` witness (~108 WU/input). **Non-Scrolls outputs:** `charms` and the next spell's guest check Falcon-1024. | Bad v16 Bitcoin Falcon-1024 signature becomes an empty virtual spell. |
| **Litecoin** | Same `OP_RETURN` layout (1280 B sig). Extract delegates to Bitcoin path. | Same P2WPKH ECDSA enforcement via the **same** Scrolls teeVM guest; `charms` and next guest check Falcon-1024 for non-Scrolls outputs. | Fee estimation accounts for P2WPKH ~108 WU/input and 1280 B `OP_RETURN` proof. |
| **Cardano** | Inline datum on one of the last two outputs: CBOR `(spell, proof, input permutation)`. Output pays user's change address with min-ADA (no fee output). | **Cardano verifier teeVM guest:** Takes raw Cardano tx bytes, runs `extract_and_verify_spell` (checking 1280 B Falcon-1024 proof against `V16_FALCON_PUBKEY`, `mock = false`, `version == 16`, input permutation from inline datum, and `native_outs_comply` via immutable `CHARMS_APP_PROXY_SCRIPT`, with no fee check), and prints 32-byte Blake2b-256 `tx_body_hash`. teeVM signs with `Ed25519` (`signing_nonce = [0; 32]`); client attaches `(CARDANO_VERIFIER_VKEY, sig)` to `vkey_witnesses`. Scripted v16 txs pass `0x000de140 || b"v16"` as mint/spend redeemer, reference `V16_NFT_TX_HASH:vout`, and perform a 0-ADA withdrawal from `V16_CARDANO_WITHDRAW_SCRIPT`, which checks only `Blake2b-224(CARDANO_VERIFIER_VKEY) ∈ tx.extra_signatories`. | `CHARMS_APP_PROXY_SCRIPT` (`590244...`) is parameterized only by `PROTOCOL_VERSION_NFT_POLICY_ID` (`1775920b...`), so the Cardano verifier guest embeds it directly and deploys *before* `V16_CARDANO_WITHDRAW_SCRIPT` is parameterized with `Blake2b-224(CARDANO_VERIFIER_VKEY)` and published on `V16_NFT_TX_HASH:vout`. Pre-v16 spends keep referencing `V15_NFT_TX_HASH:0`, calling `scrolls_cardano.sign`, and reading permutation from the withdraw-0 redeemer. |
| **Ethereum** | `CHET` + CBOR spell (with inputs) + `EthereumTx.proof` carrying `(ecdsa_sig_65B || falcon_proof_1280B)` = 1345 B (or a dedicated `falcon_proof` field alongside 65 B `ecdsa_sig` in `transact` calldata). Native/placeholder spells keep empty proof. | **Ethereum verifier teeVM guest:** Verifies 1280 B Falcon-1024 proof against pinned `V16_FALCON_PUBKEY` and `V16_SPELL_VK` and prints `keccak256(domain || chainId || charmsProxy || SpellCodec.publicValues(V16_SPELL_VK, spellCbor) || keccak256(falconProof))` (32 B). teeVM signs with `Ecdsa_Secp256k1` (`signing_nonce = [0; 32]`, `committed = Some(digest)`). Client appends recovery ID `v ∈ {27, 28}` derived from `(r, s, digest, Q_eth)`. `CharmsApply` requires `falconProof.length == 1280`, recomputes the digest from calldata, checks `ecrecover == ETH_VERIFIER_ADDR`, and keeps `MAX_PUBLIC_VALUES = 96 KiB`. Subsequent spells extract and verify the carried 1280 B Falcon-1024 proof directly from Ethereum tx history. | **Metadata guest:** prints 32-byte `metadataDigest = CharmsMetadata.digest(key, version, metadataHash)` signed with `Ecdsa_Secp256k1` (`committed = Some(metadataDigest)`); client appends `v ∈ {27, 28}` and `Charms.setMetadata` checks `ecrecover == METADATA_SIGNER_V16` alongside legacy `metadataSigner` (preserving `CharmsAuth`'s non-zero `metadataSigner()` check). Ethereum returns extract error on bad v16 signature. `scrolls_ethereum` handles beacon inclusion. |

### Bitcoin and Litecoin differences

One shared `OP_RETURN` builder, one shared extractor, and one shared Scrolls teeVM guest (`SCROLLS_VK`). Chain-specific parts kept separate:

- **Address codec:** Bech32 HRPs (`bc`/`tb` vs `ltc`/`tltc`/`rltc`) and Base58 version bytes.
- **Dust threshold:** `DUST_LIMIT` (300 sats) on Bitcoin vs `litecoin_dust` on Litecoin.
- **Finality PoW hash:** SHA256d on Bitcoin vs scrypt (`scrypt_chain_is_final`) on Litecoin over the same 80-byte header and Merkle proof shape.
- **Broadcast endpoint:** Bitcoin nodes / `mempool.space` vs Litecoin nodes / `litecoinspace.org`.

### Pre-v16 proofs

- The teeVM spell-checker guest links `verify_snark_proof` (from the existing pre-v16 `charms-client` verification layer, gated to guest builds) with frozen Groth16 keys for versions 0 through 15.
- `charms` drops all SP1 dependencies: display-only parsing handles old spells without running Groth16 verification locally; cryptographic acceptance of pre-v16 proofs happens inside the spell-checker guest when a v16 spell spends or references them.
- Pre-v16 Scrolls canisters remain deployed solely for pre-v16 spends of outputs locked to their keys (a v16 spell cannot move a charm locked to a pre-v16 canister key without a pre-v16 spend first).
- `Charms.setMetadata` keeps `metadataSigner` ECDSA recovery for pre-v16 metadata publications.

### teeVM Verification & Dependencies

Target runtime: `teevm/teevm` main `aa398dd86d22a47e35627146a4d9bbea3d10114e`.

**Confirmed interfaces and caps at `aa398dd8`:**
- `signing_nonce: blob` (exact 32 bytes) on `PublicKeyRequest` and `RunRequest`, deriving `SK = BLAKE3-KDF("teevm/v0/signing-nonce", SS' || signing_nonce || scheme)`.
- `SignatureScheme::Falcon_1024` (`fn-dsa = "=0.4.0"`, 1793 B pubkey, 1280 B sig, raw stdout, `HASH_ID_RAW`, `DOMAIN_NONE`).
- `SignatureScheme::Ecdsa_Secp256k1` (33 B compressed SEC1 pubkey, 64 B compact low-S RFC 6979 `r || s`, raw 32-byte prehash, enforces `committed: Some(32B)` matching stdout before signing).
- `SignatureScheme::Ed25519` (32 B pubkey, 64 B pure Ed25519 sig over raw stdout).
- Gzipped Wasm deploy up to 10 MiB decompressed (2 MiB ingress cap), 40B instruction cap, 64 MiB guest memory, 1 MiB stdout cap, `MLKEM1024-P384` HPKE (1665-byte key from `prepare`). Anonymous callers are refused.

**Explicit teeVM dependencies / risks (absent at `aa398dd8`):**
- **T1 (Attested `public_keys` for creation-time `tx.scrolls` enforcement):** `public_keys` returns unsigned `Vec<ByteBuf>`. For `charms-spell-checker` to prove every `tx.scrolls` output `i` pays to `OP_0 <HASH160(Q_i)>` for `(SCROLLS_VK, SHA-256(prev_txid || prev_vout || i))`, teeVM needs an attested `public_keys` signature over `("teevm/v0/public-key", vk, signing_nonce, scheme, pubkey)` under a pinned key. *Fallback without teeVM changes:* verify the ICP subnet BLS12-381 state-tree certificate for `public_keys` inside the spell-checker guest against the pinned IC root key (2 BLS12-381 pairings per Scrolls output inside the 40B cap).
- **T2 (Host-provided module `VK` to break the `SPELL_CHECKER_VK <-> SCROLLS_VK` hash cycle):** `SCROLLS` hardcodes `V16_FALCON_PUBKEY` (which depends on `SPELL_CHECKER_VK`), so `SPELL_CHECKER` cannot hardcode `SCROLLS_VK`. Exposing the running module's own 32-byte `VK` to the guest (e.g. `argv[1]` or read-only WASI env `TEEVM_VK`) lets `SPELL_CHECKER` commit `V16_SPELL_VK = SHA-256(self_spell_pubkey || scrolls_vk)` and `SCROLLS` reconstruct `V16_SPELL_VK = SHA-256(V16_FALCON_PUBKEY || TEEVM_VK)`. *Fallback without T2:* omit creation-time `tx.coins[i].dest` pinning inside `SPELL_CHECKER` (`V16_SPELL_VK = SHA-256(self_spell_pubkey)`) and check Scrolls destinations off-chain.
- **T3 (40B instruction budget):** Every `Falcon_1024` `run` runs keygen + signing (`>400M` instructions) inside the same 40B instruction cap as guest execution. If U1 measurements exceed the cap, caching the derived `[0u8; 32]` keypair or raising the cap becomes a teeVM dependency.

### Requirements

- R1. Five WASI (`wasm32-wasip1`) teeVM guests handle v16 proving and chain verification: spell-checker (`Falcon_1024`), shared BTC/LTC Scrolls (`Ecdsa_Secp256k1`), Cardano verifier (`Ed25519`), Ethereum verifier (`Ecdsa_Secp256k1`), and metadata (`Ecdsa_Secp256k1`).
- R2. The spell-checker guest reads stdin (`self_spell_pubkey`, plus `scrolls_vk` under T2), verifies v16 and pre-v16 `prev_txs`, and prints CBOR `(V16_SPELL_VK, spell)` (`SHA-256(self_spell_pubkey || scrolls_vk)` under T2 or `SHA-256(self_spell_pubkey)` without T2) signed with `Falcon_1024` at `signing_nonce = [0; 32]`.
- R3. Version 16 verifies the 1280-byte Falcon-1024 proof under pinned 1793-byte `V16_FALCON_PUBKEY` (`fn-dsa 0.4.0`, `HASH_ID_RAW`, `DOMAIN_NONE`). Versions 0–15 verify in the spell-checker guest under frozen Groth16 keys.
- R4. The shared BTC/LTC Scrolls guest derives P2WPKH addresses via `public_keys(SCROLLS_VK, SHA-256(prev_txid || prev_vout || vout), [Ecdsa_Secp256k1])`, verifies the spending tx's v16 Falcon-1024 spell proof (`mock = false`), and prints the 32-byte BIP-143 `SIGHASH_ALL` digest for `Ecdsa_Secp256k1` signing (`committed = Some(sighash)`).
- R5. `charms` (Rust crate, Wasm module/component for browser/Node/Bun, WASI CLI under Wasmtime) calls teeVM as an authenticated ICP principal (refusing anonymous callers), links `fn-dsa 0.4.0`, links no SP1 crate, and adds no Charms or Scrolls fee outputs.
- R6. Bitcoin and Litecoin share one `OP_RETURN` container, one builder/extractor, and one Scrolls guest; Cardano keeps `CHARMS_APP_PROXY_SCRIPT` untouched and enforces `Blake2b-224(CARDANO_VERIFIER_VKEY) ∈ tx.extra_signatories` in `V16_CARDANO_WITHDRAW_SCRIPT` on the `"v16"` protocol-version NFT reference UTXO; Ethereum enforces the Ethereum verifier and metadata guests via `ecrecover` in `CharmsApply` and `Charms.setMetadata` while carrying the 1280-byte Falcon-1024 proof on chain.
- R7. Version-16 paths add no Charms or Scrolls fee outputs and do not call pre-v16 Scrolls canisters.

### Key Flows

- F1. **Prove spell:** Authenticated ICP principal calls `prepare(SPELL_CHECKER_VK, nonce)` and `run` with sealed `SpellProverInput`, `schemes: [Falcon_1024]`, `signing_nonce: [0; 32]`, `committed: None` -> 1280-byte `signatures[0]`. No fee output.
- F2. **Create BTC/LTC Scrolls output:** For each `vout` in `spell.tx.scrolls` (non-coinbase), compute `signing_nonce = SHA-256(prev_txid || prev_vout || vout)`, call `teevm.public_keys(SCROLLS_VK, signing_nonce, [Ecdsa_Secp256k1])` -> 33-byte `Q`, and write `OP_0 <HASH160(Q)>` into `spell.tx.coins[vout].dest` before F1.
- F3. **Spend BTC/LTC Scrolls output:** For each Scrolls input `input_index` of `spending_tx`, compute `signing_nonce = SHA-256(prev_txid || prev_vout || vout)` and `expected_sighash` (BIP-143 `SIGHASH_ALL`), seal `ScrollsSpendInput` via `prepare`, and call `run(SCROLLS_VK, ..., schemes: [Ecdsa_Secp256k1], signing_nonce, committed: Some(expected_sighash))`. DER-encode `r || s`, append `0x01`, attach `[der_sig || 0x01, Q]` to witness, sign user inputs, and broadcast directly.
- F4. **Co-sign Cardano / Ethereum on-chain gate:**
  - **Cardano:** Place `(spell, falcon_proof, input_permutation)` in the inline datum (scripted txs also attach `V16_NFT_TX_HASH:vout` reference input, `0x000de140 || b"v16"` redeemer, 0-ADA withdrawal from `V16_CARDANO_WITHDRAW_SCRIPT_HASH`, and `disclosed_signer(CARDANO_VERIFIER_VKEY_HASH)`), run `CARDANO_VERIFIER_VK` (`schemes: [Ed25519]`, `signing_nonce: [0; 32]`) on the raw Cardano tx, attach `(CARDANO_VERIFIER_VKEY, sig)` as a `vkey_witness`, and submit.
  - **Ethereum:** Run `ETH_VERIFIER_VK` (`schemes: [Ecdsa_Secp256k1]`, `signing_nonce: [0; 32]`, `committed: Some(digest)`), append `v ∈ {27, 28}` to form the 65-byte ECDSA sig, and submit `(ecdsa_sig_65B || falcon_proof_1280B)` (or a dedicated `falcon_proof` field alongside `ecdsa_sig_65B`) to `CharmsApply`.
- F5. **Verify:** Version 16 rebuilds stdout and verifies the 1280-byte Falcon-1024 signature against `V16_FALCON_PUBKEY`. Versions 0–15 verify in the spell-checker guest only.

### Acceptance Examples

- AE1. A version-16 Bitcoin `OP_RETURN` with a 1280-byte Falcon-1024 proof verifies after inputs and coins are copied back. The same bytes verify on Litecoin.
- AE2. The spell-checker guest accepts a version-15 previous transaction under `V15_SPELL_VK` without consulting `V16_FALCON_PUBKEY`. The Wasm build of `charms` links no SP1 crate.
- AE3. An Ethereum native spell with an empty proof is accepted with no signature check.
- AE4. A bad version-16 Bitcoin Falcon-1024 signature becomes an empty virtual spell. Ethereum returns the extract error.
- AE5. A version-16 Bitcoin or Litecoin Scrolls output locks to `OP_0 <HASH160(Q)>` from `teevm.public_keys(SCROLLS_VK, SHA-256(prev_txid || prev_vout || vout), [Ecdsa_Secp256k1])` (40-byte preimage, no chain tag) with no `scrolls_bitcoin`/`scrolls_litecoin` call and no fee output; two creating transactions spending sibling outputs (`P:0` and `P:1`) of the same parent at the same `vout` derive distinct `signing_nonce`s and P2WPKH addresses. Spending via `teevm.run(SCROLLS_VK, ...)` produces a BIP-143 `SIGHASH_ALL` P2WPKH witness accepted by `libbitcoinconsensus` on Bitcoin and Litecoin; a bad Falcon-1024 proof, `mock = true`, coinbase creator, or mismatched `committed` sighash is rejected with no signature.
- AE6. A version-16 Cardano transaction with `(spell, falcon_proof, input_permutation)` in the inline datum on a change-addressed min-ADA output (no fee output), `V16_NFT_TX_HASH:vout` reference input, `0x000de140 || b"v16"` redeemer, 0-ADA withdrawal from `V16_CARDANO_WITHDRAW_SCRIPT_HASH`, and the Cardano verifier guest's `Ed25519` witness passes `CHARMS_APP_PROXY_SCRIPT` + `V16_CARDANO_WITHDRAW_SCRIPT` and `charms`. A bad Falcon-1024 proof or `mock = true` is rejected by the Cardano verifier guest. A script-free transfer restores input order from the datum.
- AE7. `CHARMS_APP_PROXY_SCRIPT` bytes remain untouched (preserving every existing policy ID and proxy address), and a pre-v16 Cardano spend referencing `V15_NFT_TX_HASH:0` / `SCROLLS_WITHDRAW_SCRIPT_HASH` calls `scrolls_cardano.sign` and reads the permutation from the withdraw-0 redeemer.
- AE8. `Charms.setMetadata` accepts the metadata guest's ECDSA signature (`ecrecover == METADATA_SIGNER_V16`) over `metadataDigest` and still accepts legacy `metadataSigner`. The metadata guest refuses non-final Bitcoin transactions and binds `version` to the proven Bitcoin header's `time`.
- AE9. `CharmsApply` checks `falconProof.length == 1280`, verifies the 65-byte ECDSA prefix of `EthereumTx.proof` via `ecrecover == ETH_VERIFIER_ADDR` (keeping `MAX_PUBLIC_VALUES = 96 KiB`), and rejects a flipped ECDSA byte, flipped Falcon byte, or mismatched `publicValues`. A subsequent spell spending that Ethereum output extracts the carried 1280-byte Falcon-1024 proof and passes recursive verification in the spell-checker guest.

### Scope Boundaries

In scope: the five WASI teeVM guests (spell-checker, shared BTC/LTC Scrolls, Cardano verifier, Ethereum verifier, metadata), the version-16 Falcon-1024 gate, the `charms` library (Rust + Wasm + WASI CLI), shared BTC/LTC builder/extractor, `V16_CARDANO_WITHDRAW_SCRIPT`, and upgraded `CharmsApply` / `Charms.setMetadata`.

Out of scope: deleting pre-v16 Scrolls canisters (`rpgc6`, `lmbwh`, `ya3wx`, `tty7k`), editing `CHARMS_APP_PROXY_SCRIPT` bytes, and implementing teeVM changes inside this repo (T1/T2 live in `teevm/teevm`). Canister install/reinstall, hedge provisioning, guest deploys, Cardano script publish, and Ethereum proxy upgrade are the runbook.

### Assumptions

- Deploying teeVM `aa398dd8` over a pre-nonce or pre-hedge canister in place is unsupported; fresh install or reinstall, provision hedge secret S using the deploy identity as sole controller (no second controller), then deploy modules. Same S reproduces the same keys; `deploy`/`prepare`/`public_keys`/`run` return `NotReady` until S is set.
- Mock mode does not call teeVM; a mock proof must never verify under `V16_FALCON_PUBKEY` or be accepted by any production verifier guest.
- Production keys (`V16_FALCON_PUBKEY`, `SCROLLS_VK`, `CARDANO_VERIFIER_VKEY`, `ETH_VERIFIER_ADDR`, `METADATA_SIGNER_V16`) are unknown until `deploy` and `public_keys(..., [0u8; 32], ...)` return them.

### Open Question

- **Q16 (teeVM dependencies T1 & T2 for creation-time `tx.scrolls` checks):** Confirm whether to add T1 (attested `public_keys`) and T2 (host-exposed `TEEVM_VK`) to `teevm/teevm` so `charms-spell-checker` enforces `tx.coins[i].dest` for `tx.scrolls` as strictly as v15, vs using IC state-tree cert verification (heavy BLS12-381 pairings) or checking Scrolls destinations off-chain only.

### Sources

- teeVM main `aa398dd86d22a47e35627146a4d9bbea3d10114e`: `DESIGN.md`, `IMPLEMENTATION.md`, `README.md`, `src/teevm/teevm.did`, `src/teevm/src/api.rs`, `src/teevm/src/signing.rs`, `src/teevm/Cargo.toml`, `src/teevm/tests/canister.rs`, `guests/btc-sighash/src/main.rs`.
- Charms main `f7ce28fc40604cf34741ea139179cf728ed4f877`: `charms-data/src/lib.rs`, `charms-spell-checker/src/lib.rs`, `charms-client/src/{lib,tx,bitcoin_tx,litecoin_tx,cardano_tx,ethereum_tx}.rs`, `src/tx/{bitcoin_tx,scrolls_bitcoin,cardano_tx/mod}.rs`, `src/spell/{prove_spell_tx,validate}.rs`, `ethereum/src/{Charms,CharmsApply,CharmsAuth,libraries/SpellCodec}.sol`, `scrolls/src/{scrolls_bitcoin,scrolls_litecoin,scrolls_cardano,scrolls_ethereum}/src/lib.rs`, `docs/solutions/security-issues/scrolls-script-map-signature-unbound-from-first-input.md`.

## Implementation Units

### U1. teeVM Guests

- **Goal:** Build the five WASI (`wasm32-wasip1`) guests: spell-checker, BTC/LTC Scrolls, Cardano verifier, Ethereum verifier, and metadata.
- **Requirements:** R1, R2, R3, R4
- **Dependencies:** teeVM T1/T2 if creation-time `tx.scrolls` pinning stays inside `charms-spell-checker` (Q16).
- **Files:** `charms-spell-checker/`, new guest crates (`charms-scrolls-guest/`, `charms-cardano-verifier-guest/`, `charms-eth-verifier-guest/`, `charms-metadata-guest/`).
- **Approach:**
  - **Spell-checker guest:** Port `charms-spell-checker` to WASI. Read 1793-byte `self_spell_pubkey` (plus `scrolls_vk` under T2) from stdin, verify v16 `prev_txs` with `fn-dsa = "=0.4.0"` and v0–15 `prev_txs` with frozen Groth16 keys, compute `V16_SPELL_VK` (`SHA-256(self_spell_pubkey || scrolls_vk)` under T2 or `SHA-256(self_spell_pubkey)` without T2), enforce `tx.scrolls` per Q16, and write CBOR `(V16_SPELL_VK, spell)` within 1 MiB stdout.
  - **BTC/LTC Scrolls guest:** Chain-parameterized WASI guest for Bitcoin and Litecoin. Pin 1793-byte `V16_FALCON_PUBKEY` and `mock = false`. Parse `spending_tx`, validate `input_index` and P2WPKH `prevout` (and `creating_tx` txid / non-coinbase), extract `(spell, proof)` from `OP_RETURN`, verify the 1280-byte Falcon-1024 proof, hardcode `EcdsaSighashType::All` (`0x01`), and write the 32-byte BIP-143 sighash to stdout.
  - **Cardano verifier guest:** Pin `V16_FALCON_PUBKEY`, `V16_SPELL_VK`, `mock = false`, and immutable `CHARMS_APP_PROXY_SCRIPT` (parameterized only by `PROTOCOL_VERSION_NFT_POLICY_ID`). Parse raw Cardano tx bytes, run `extract_and_verify_spell` (verifying 1280-byte Falcon-1024 proof in inline datum, input permutation from inline datum, and `native_outs_comply` via `CHARMS_APP_PROXY_SCRIPT`, with no fee check), and write 32-byte Blake2b-256 `tx_body_hash` to stdout (`Ed25519`, `signing_nonce = [0; 32]`).
  - **Ethereum verifier guest:** Pin `V16_FALCON_PUBKEY`, `V16_SPELL_VK`, and `mock = false`. Take `(chainId, charmsProxy, spellCbor, falconProof)`, decode `spellCbor` to reject `mock == true` or `version != 16`, rebuild `SpellCodec.publicValues(V16_SPELL_VK, spellCbor)`, verify the 1280-byte Falcon-1024 proof, and write `keccak256(domain || chainId || charmsProxy || publicValues || keccak256(falconProof))` (32 bytes) to stdout (`Ecdsa_Secp256k1`, `signing_nonce = [0; 32]`, `committed = Some(digest)`).
  - **Metadata guest:** Pin `V16_FALCON_PUBKEY` and `V16_SPELL_VK`. Take Bitcoin `WithBlockProof` tx bytes, require `proven_final`, bind `version` to non-zero header `time`, verify creating spell (v16 Falcon-1024 or pre-v16 Groth16) and reference NFT, and write 32-byte `metadataDigest = CharmsMetadata.digest(key, version, metadataHash)` to stdout (`Ecdsa_Secp256k1`, `signing_nonce = [0; 32]`, `committed = Some(metadataDigest)`).
  - Measure all five guests (including a pre-v16 Groth16 `prev_tx` inside the spell-checker guest, Falcon-1024 derive+sign overhead, and Falcon-1024 verification inside the verifier guests) on PocketIC against teeVM's 40B instruction cap; stop if any misses.
- **Test scenarios:** AE2, AE5, AE6, AE8, AE9. Cross-check Scrolls guest BIP-143 sighash + ECDSA witness against `libbitcoinconsensus`.
- **Verification:** Guest unit tests and PocketIC end-to-end tests against teeVM `aa398dd8`.

### U2. Client library

- **Goal:** `charms` proves, runs chain verifier guests, derives/spends Scrolls outputs, and verifies v16 Falcon-1024 proofs from Rust, Wasm (browser/Node/Bun), and WASI CLI (Wasmtime) with no SP1 dependency and no fee outputs.
- **Requirements:** R3, R4, R5, R7
- **Dependencies:** U1
- **Files:** `Cargo.toml`, `src/lib.rs`, `src/cli/spell.rs`, `src/spell/prove_spell_tx.rs`, `src/spell/validate.rs`, `src/tx/scrolls_bitcoin.rs`, `charms-client/` (gating pre-v16 SP1 verification to guest builds), `charms-lib/`
- **Approach:** Implement direct teeVM Candid + `MLKEM1024-P384` HPKE calls (`public_keys`, `prepare`, `run`) in `charms` requiring an authenticated ICP principal (refusing anonymous callers). Verify v16 proofs with `fn-dsa = "=0.4.0"` against 1793-byte `V16_FALCON_PUBKEY` and pinned `V16_SPELL_VK`. Wire BTC/LTC Scrolls via `teevm.public_keys` (locking) and `teevm.run` (`Ecdsa_Secp256k1` + `committed = Some(sighash)`, spending) + DER/witness assembly + direct broadcast. Wire Cardano verifier (`Ed25519` `vkey_witness`), Ethereum verifier (`Ecdsa_Secp256k1` + local recovery ID `v ∈ {27, 28}` + carrying 1280 B Falcon proof in `EthereumTx.proof` or dedicated `falcon_proof` field), and metadata guest (`Ecdsa_Secp256k1` + `v`). Do not emit fee outputs or link SP1 in `charms`.
- **Test scenarios:** AE1, AE3, AE4, AE5, AE6, AE9. Verify the 40-byte `signing_nonce` test vector and sibling-input uniqueness (`P:0` vs `P:1`). Anonymous/missing principal fails prove. Wasm build links no SP1 crate.
- **Verification:** `cargo test`, Wasm component/module build, and WASI CLI build under Wasmtime.

### U3. Chain checks

- **Goal:** Align Bitcoin/Litecoin tx building, add `V16_CARDANO_WITHDRAW_SCRIPT` and `"v16"` NFT reference input wiring, and upgrade Ethereum `CharmsApply` and `Charms.setMetadata` to `ecrecover`.
- **Requirements:** R4, R6, R7
- **Dependencies:** U2
- **Files:** `src/tx/bitcoin_tx.rs`, `charms-client/src/litecoin_tx.rs`, `charms-client/src/cardano_tx.rs`, `src/tx/cardano_tx/mod.rs`, `ethereum/src/CharmsApply.sol`, `ethereum/src/Charms.sol`, `ethereum/src/libraries/SpellCodec.sol`
- **Approach:** Share the Bitcoin/Litecoin `OP_RETURN` builder (updating witness-weight fee estimation for P2WPKH ~108 WU/input and 1280 B `OP_RETURN` proof); keep Litecoin's address codec, dust, scrypt finality, and broadcast URL. On Cardano, keep `CHARMS_APP_PROXY_SCRIPT` bytes untouched; build `V16_CARDANO_WITHDRAW_SCRIPT` (Plutus V3 withdraw-0 validator checking only `Blake2b-224(CARDANO_VERIFIER_VKEY) ∈ tx.extra_signatories`), wire v16 scripted txs to reference `V16_NFT_TX_HASH:vout` with redeemer `0x000de140 || b"v16"` and a 0-ADA withdrawal from `V16_CARDANO_WITHDRAW_SCRIPT_HASH`, store `(spell, falcon_proof, input_permutation)` in the inline datum on a change-addressed min-ADA output (reading permutation from the inline datum for v16 and from the withdraw-0 redeemer for pre-v16), and leave pre-v16 spends on `V15_NFT_TX_HASH:0` + `scrolls_cardano.sign`. Upgrade `CharmsApply` to check `ecrecover` against `ETH_VERIFIER_ADDR` over `keccak256(domain || chainId || charmsProxy || SpellCodec.publicValues(PROGRAM_VKEY, cbor) || keccak256(falconProof))` using the 65-byte ECDSA prefix and enforcing `falconProof.length == 1280` (keeping `MAX_PUBLIC_VALUES = 96 KiB`), and upgrade `Charms.setMetadata` to accept `METADATA_SIGNER_V16` via `ecrecover` alongside legacy `metadataSigner` (preserving `CharmsAuth`'s non-zero `metadataSigner()` check). Do not broadcast.
- **Test scenarios:** AE1, AE5, AE6, AE7, AE8, AE9. Flipped signature byte fails on every chain. Non-final Bitcoin tx or wrong header time fails `setMetadata`. Spending a version-16 Ethereum output extracts the carried 1280-byte Falcon-1024 proof and passes recursive verification in the spell-checker guest. Version-15 Groth16 vector still passes its existing test and is rejected as v16.
- **Verification:** Workspace `cargo test`, `forge test`. No mainnet submit.

### U4. Docs and runbook

- **Goal:** Docs and deploy runbook match this plan.
- **Requirements:** R5, R6, R7
- **Dependencies:** U1, U2, U3
- **Files:** `CLAUDE.md`, `README.md`, `scrolls/BITCOIN-V16.md`
- **Approach:** Document the deployed components, per-chain verification, nonce encoding, client library shape, and ordered deploy runbook:
  1. Fresh install or reinstall teeVM `tacke-5iaaa-aaaay-aae4q-cai` on confidential subnet `re2t4-faa75-v3vhk-kdmdr-uyrkl-aik2l-ixd6u-p3fyr-zlfkc-6c5af-zae` (do not upgrade pre-nonce/pre-hedge teeVM in place).
  2. Provision hedge secret S (`provisioning_key` -> `provision` -> `hedge_status`).
  3. `deploy` the spell-checker guest (gzipped if >2 MiB raw, <=10 MiB decompressed) -> `SPELL_CHECKER_VK`.
  4. Call `public_keys(SPELL_CHECKER_VK, [0u8; 32], [Falcon_1024])` -> record 1793-byte `V16_FALCON_PUBKEY`.
  5. Compile the shared BTC/LTC Scrolls guest with `V16_FALCON_PUBKEY` pinned -> `deploy` -> record `SCROLLS_VK`, and compute `V16_SPELL_VK` (`SHA-256(V16_FALCON_PUBKEY || SCROLLS_VK)` under T2, or `SHA-256(V16_FALCON_PUBKEY)` without T2).
  6. Compile the Cardano verifier guest (embedding immutable `CHARMS_APP_PROXY_SCRIPT`), Ethereum verifier guest, and metadata guest with `V16_FALCON_PUBKEY` and `V16_SPELL_VK` pinned -> `deploy` each -> record their fixed-nonce (`[0u8; 32]`) public keys via `public_keys`: `CARDANO_VERIFIER_VKEY` (`Ed25519`, giving `CARDANO_VERIFIER_VKEY_HASH = Blake2b-224(CARDANO_VERIFIER_VKEY)`), `ETH_VERIFIER_ADDR` (`Ecdsa_Secp256k1`), and `METADATA_SIGNER_V16` (`Ecdsa_Secp256k1`).
  7. Parameterize `V16_CARDANO_WITHDRAW_SCRIPT` with `CARDANO_VERIFIER_VKEY_HASH` (leaving `CHARMS_APP_PROXY_SCRIPT` untouched), register its stake credential for 0-ADA withdrawals, and publish it as the reference script on a Cardano UTXO (`V16_NFT_TX_HASH:vout`) holding the `"v16"` protocol-version NFT `(PROTOCOL_VERSION_NFT_POLICY_ID, 0x000de140 || b"v16")` (`1775920b...`).
  8. Paste keys and `V16_CARDANO_WITHDRAW_SCRIPT_HASH` / `V16_NFT_TX_HASH:vout` into `charms`, `CharmsApply`, and `Charms.setMetadata`; `upgradeToAndCall` the Ethereum proxy.
  9. Leave pre-v16 Scrolls canisters (`scrolls_bitcoin`, `scrolls_litecoin`, `scrolls_cardano`) untouched for pre-v16 spends.
- **Verification:** Search for the replaced SP1 v16 key `0x00764be8...` finds no remaining references.

## Verification Contract

Implementation pull requests run `cargo test` for the workspace and guests, the Wasm module/component and WASI CLI builds of `charms`, PocketIC tests against teeVM `aa398dd8`, `libbitcoinconsensus` spend checks for the Scrolls guest, and `forge test`. This pull request is the design document only.

## Definition of Done

- U1 through U4 are landed.
- AE1 through AE9 pass.
- Versions 0 through 15 still verify in the spell-checker guest. Version 16 does not accept the SP1 key `0x00764be8...` currently on `main`.
- No implementation diff deploys a canister or contract, commits a secret, or guesses a mainnet key.
- The runbook is written and unrun unless executed outside these pull requests.

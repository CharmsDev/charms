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

- **Objective:** Version 16 proves a spell by asking teeVM to run the WASI spell-checker guest and sign its stdout with **Falcon-1024**. Chain-native on-chain enforcement uses thin teeVM verifier guests on every chain: a shared Bitcoin/Litecoin **Scrolls guest** (`Ecdsa_Secp256k1` with per-output `signing_nonce`), a **Cardano verifier guest** (`Ed25519` for `extra_signatories`), an **Ethereum verifier guest** (`Ecdsa_Secp256k1` for `ecrecover`), and a **metadata guest** (`Ecdsa_Secp256k1` for `setMetadata`). One client library (the `charms` crate) talks to teeVM from Rust, a browser, Node, Bun, or a WASI CLI. Pre-v16 Groth16 proofs remain verifiable. New transactions pay no Charms fee and no Scrolls fee.
- **Means:** One 1280-byte Falcon-1024 (`fn-dsa 0.4.0`) signature over the spell-checker guest's raw stdout, paired with chain-specific teeVM verifier guests that check that Falcon-1024 proof and sign the exact digest each chain verifies natively on chain (BIP-143 `SIGHASH_ALL`, Cardano `tx_body_hash`, EVM `keccak256`).
- **Authority:** Closed design decisions (Falcon-1024 spell proofs replacing BIP-340 Schnorr; ECDSA Scrolls teeVM program with 40-byte `signing_nonce = SHA-256(prev_txid || prev_vout || vout)`, no chain tag; Q14 = C1 Cardano Ed25519 teeVM guest; Q15 = E2 Ethereum ECDSA teeVM guest with 1280-byte Falcon proof carried on chain; Q17 = full first-input outpoint + output index; plus prior closed Q6, Q9, Q12) and teeVM main `aa398dd86d22a47e35627146a4d9bbea3d10114e`. Only Q16 remains open.
- **Stop conditions:** Stop if any guest (including Falcon-1024 keygen+signing inside `run`, or a pre-v16 Groth16 verification inside the spell-checker guest) exceeds teeVM's 40 billion instruction cap. Do not invent teeVM features absent from `aa398dd8`; list them as explicit teeVM dependencies. Do not delete a canister that still holds keys for pre-v16 outputs.
- **Execution:** This pull request is the design document only. Later pull requests change code. Deploys are a runbook.
- **Who ships:** An implementer lands the code (and any agreed teeVM dependencies). The operator installs teeVM, provisions the hedge secret S, deploys the guests in order, registers/publishes `V16_CARDANO_WITHDRAW_SCRIPT` on the `"v16"` protocol-version NFT UTXO, and upgrades Ethereum `CharmsApply` / `Charms`.

## Product Contract

### Summary

teeVM is the zkVM. The version-16 spell proof is one **Falcon-1024** signature (1280 bytes, `fn-dsa 0.4.0`) over the spell-checker guest's raw stdout, verified under a pinned 1793-byte Falcon-1024 public key. The user calls teeVM directly and teeVM charges that user's ICP principal. There is no hosted Charms prover server, no Charms fee, and no Scrolls fee.

Every chain follows the same pattern — a thin teeVM verifier guest verifies the 1280-byte Falcon-1024 spell proof and signs the exact digest that chain verifies cheaply on chain:

- **Bitcoin & Litecoin:** One shared, chain-parameterized **Scrolls teeVM guest** replaces `scrolls_bitcoin` and `scrolls_litecoin` for new v16 outputs. Outputs lock to unique P2WPKH addresses derived from `teevm.public_keys` (`Ecdsa_Secp256k1`) with `signing_nonce = SHA-256(prev_txid || prev_vout || vout)` (40-byte preimage, no chain tag). To spend, the guest verifies the spending tx's embedded v16 Falcon-1024 proof and outputs its 32-byte BIP-143 `SIGHASH_ALL` digest, which teeVM signs under the same `signing_nonce`.
- **Cardano (Q14 closed — C1):** One **Cardano verifier teeVM guest** verifies the 1280-byte Falcon-1024 proof in the inline datum and Cardano native-asset rules (using the existing immutable `CHARMS_APP_PROXY_SCRIPT`), then prints the 32-byte Blake2b-256 `tx_body_hash`, signed by teeVM with `Ed25519`. A new v16 **withdraw-0** Plutus V3 validator (`V16_CARDANO_WITHDRAW_SCRIPT`, published on the `"v16"` protocol-version NFT reference UTXO) checks only that `Blake2b-224(CARDANO_VERIFIER_VKEY)` is in `tx.extra_signatories` — eliminating `scrolls_cardano.sign` for v16 with zero key cycle and unchanged policy IDs.
- **Ethereum (Q15 closed — E2):** One **Ethereum verifier teeVM guest** verifies the 1280-byte Falcon-1024 proof and prints `keccak256(domain || chainId || charmsProxy || publicValues || keccak256(falconProof))`, signed by teeVM with `Ecdsa_Secp256k1`. `CharmsApply` recomputes that digest from calldata and checks `ecrecover` (~3k gas), keeping `MAX_PUBLIC_VALUES = 96 KiB` with no Yul Falcon verifier. Because `keccak256(falconProof)` is bound into the signed digest, the transaction is guaranteed to carry the exact verified 1280-byte Falcon-1024 proof (`EthereumTx.proof` = `ecdsa_sig_65B || falcon_proof_1280B`, or a dedicated `falcon_proof` field) so subsequent spells verify `prev_txs` directly from Ethereum history. Likewise, a **metadata teeVM guest** verifies Bitcoin finality, binds header time as version, verifies the creating spell + reference NFT, and signs `metadataDigest` with `Ecdsa_Secp256k1` for `Charms.setMetadata` (`ecrecover`).

Versions 0 through 15 keep their frozen Groth16 keys and remain verifiable inside the spell-checker guest. The client library links no SP1 crate.

### Proof (Falcon-1024)

Version 16 uses Falcon-1024 in place of the prior BIP-340 Schnorr design (Q1–Q3).

- **Scheme & sizes:** `SignatureScheme::Falcon_1024` (`fn-dsa = "=0.4.0"`, raw message `HASH_ID_RAW`, empty context `DOMAIN_NONE`). Public key is **1793 bytes** (`V16_FALCON_PUBKEY`). Signature (`Proof`) is **1280 bytes**.
- **Signing call:** One `run` on the spell-checker module (`SPELL_CHECKER_VK`) with `schemes: [Falcon_1024]`, fixed canonical `signing_nonce: [0u8; 32]` (teeVM at `aa398dd8` has no nonce-independent public key — every `public_keys` and `run` call requires a 32-byte `signing_nonce`), and `committed: None`. The proof is `signatures[0]` (1280 bytes) over raw stdout.
- **Committed stdout (`self_spell_vk`):** A guest cannot embed its own public key because the key depends on `BLAKE3(wasm)`. For recursive verification of v16 previous transactions, the spell-checker guest reads the 1793-byte `self_spell_pubkey` from stdin, verifies v16 `prev_txs` under `self_spell_pubkey`, computes the 32-byte `self_spell_vk` as `SHA-256(self_spell_pubkey || scrolls_vk)` when teeVM dependency T2 is adopted (or `SHA-256(self_spell_pubkey)` without T2), and prints CBOR of `(self_spell_vk, spell)`. Keeping `self_spell_vk` at 32 bytes preserves the exact 2-element `([u8; 32], NormalizedSpell)` stdout layout, `SPELL_VK: [u8; 32]` in `charms` / `charms-lib`, and `bytes32 PROGRAM_VKEY` / `SpellCodec.publicValues` on Ethereum while collision-resistantly binding the full 1793-byte Falcon-1024 key (and `SCROLLS_VK` under T2).
- **Version & replacement:** Protocol version stays **16**. The Falcon-1024 check replaces unpublished SP1 key `0x00764be83874ba96706a4134fc8c09ccc40f60a2988a6106f9a9134b1acfa4e9` in place. Version 16 does not also accept that SP1 key.
- **Draft-standard pinning:** teeVM pins `fn-dsa = "=0.4.0"` (pre-1.0 draft FN-DSA, not round-3 Falcon and not final FIPS 206). Because all Falcon-1024 verification happens in Rust/Wasm (`charms` and the teeVM verifier guests, never reimplemented in Plutus or Solidity), pinning `fn-dsa = "=0.4.0"` keeps every verifier identical; upgrading `fn-dsa` later still requires a coordinated key/verifier migration.
- **Tx-size impact:** 1280 bytes vs 64 bytes (Schnorr) or ~260 bytes (Groth16). On Bitcoin/Litecoin `OP_RETURN`, the signature is non-witness data (+1216 vbytes over Schnorr, ~+1020 vbytes over Groth16). Bitcoin Core v30's default 100 KB `datacarriersize` admits it; Litecoin nodes relaying Charms spells already require `-datacarriersize` above 83 bytes for v15/v16 Groth16 spells and need ~1 KiB more headroom. Cardano's 16,384-byte `maxTxSize` fits 1280 bytes in an inline datum (~8%). On Ethereum, carrying `(ecdsa_sig_65B || falcon_proof_1280B)` costs ~21.5k calldata gas with ~3k gas for `ecrecover` (zero on-chain verification gas on the Falcon bytes).

### Bitcoin and Litecoin Scrolls teeVM Program

Replaces `scrolls_bitcoin` and `scrolls_litecoin` canisters for all new v16 Scrolls outputs.

- **Single shared module:** One WASI guest (`SCROLLS_VK`), parameterized by `chain` (`Bitcoin` or `Litecoin`), serves both chains. Both chains share identical raw transaction wire encoding, `OP_RETURN "spell" <cbor(NormalizedSpell, Proof)>` parsing, P2WPKH `scriptPubKey` bytes (`OP_0 <HASH160(Q)>`), and BIP-143 `SIGHASH_ALL` computation.
- **Per-output `signing_nonce` specification (Q17 closed):**
  - Formula: `signing_nonce = SHA-256(prev_txid || prev_vout || vout)` (32 bytes; no chain tag — no two Bitcoin and Litecoin transactions will share a txid).
  - `prev_txid`: **32 bytes**, internal/wire byte order of the transaction producing the first input of the transaction creating the Scrolls output (`creating_tx.input[0].previous_output.txid.to_byte_array()`, identical to `charms_data::TxId.0` — reversed from display hex).
  - `prev_vout`: **4 bytes**, `u32` little-endian output index of that first input's previous output (`creating_tx.input[0].previous_output.vout.to_le_bytes()`; together `prev_txid || prev_vout` matches `UtxoId::to_bytes()`).
  - `vout`: **4 bytes**, `u32` little-endian index of the Scrolls output within `creating_tx` (`out_index.to_le_bytes()`).
  - Preimage length: **40 bytes** (`prev_txid[0..32] || prev_vout_le[0..4] || vout_le[0..4]`).
  - Coinbase ban: `creating_tx.input[0]` must not be the null outpoint (`prev_txid == [0u8; 32] && prev_vout == 0xffffffff`), matching existing `ensure_no_coinbase_scroll_outputs`.
  - Test vector: display `prev_txid` = `0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20` (wire bytes `201f...0201`), `prev_vout = 1`, `vout = 2` -> 40-byte preimage `201f1e1d1c1b1a191817161514131211100f0e0d0c0b0a0908070605040302010100000002000000` -> `signing_nonce` = `466f47be73d2a242a9fe0a79612941e3c0e627f0f12de6188447e0287fbfe61a`.
- **Locking (creating a v16 Scrolls output):**
  - For each output index `vout` in `spell.tx.scrolls`, the client calls `teevm.public_keys(vk = SCROLLS_VK, signing_nonce = SHA-256(prev_txid || prev_vout || vout), schemes = [Ecdsa_Secp256k1])` to obtain the **33-byte compressed SEC1 public key** `Q`.
  - The output's `scriptPubKey` (`spell.tx.coins[vout].dest`) is native SegWit v0 P2WPKH: `OP_0 <HASH160(Q)>` (`0x00 0x14 || RIPEMD160(SHA256(Q))`, 22 bytes — identical on Bitcoin and Litecoin).
- **Spending a v16 Scrolls output:**
  - **Guest stdin** (`ScrollsSpendInput`, CBOR):
    1. `chain: Chain` (`Bitcoin` | `Litecoin`).
    2. `spending_tx: Vec<u8>` — raw consensus-serialized spending transaction bytes. The guest extracts `(NormalizedSpell, Proof)` directly from `spending_tx`'s unique `OP_RETURN "spell" <cbor>` output so the verified spell cannot diverge from the transaction being signed.
    3. `input_index: u32` — index of the Scrolls input in `spending_tx.input` to sign.
    4. `prevouts` / `creating_tx`: either the spent input's `creating_tx: Vec<u8>` (recommended: lets the guest verify `creating_tx.compute_txid() == spending_tx.input[input_index].previous_output.txid`, reject coinbase creators, and read `prevout = creating_tx.output[vout]` directly; the caller also reads `creating_tx.input[0].previous_output` `(prev_txid, prev_vout)` and `vout` from `creating_tx` to compute `signing_nonce`) or `prevouts: Vec<(u64, Vec<u8>)>` indexed by `input_index` (BIP-143 P2WPKH commits to `outpoint`, `amount`, and `scriptCode`, so a spoofed prevout still produces a signature consensus rejects; `creating_tx` fails fast before signing).
  - **Guest verification & stdout:**
    1. Deserialize `spending_tx`, check `input_index < spending_tx.input.len()`, validate `prevout.script_pubkey` is 22-byte P2WPKH (`0x00 0x14 <20B>`).
    2. Extract `(spell, proof)` from `spending_tx`'s `OP_RETURN` output. Reject `spell.mock == true` (production Scrolls guest hardcodes `mock = false`; mock testing uses a separate test module VK). Require `spell.version == 16`, `spell.tx.ins.is_none()`, and `spell.tx.outs.len() <= spending_tx.output.len()`.
    3. Reconstruct committed `spell` by populating `spell.tx.ins` from `spending_tx.input` and `spell.tx.coins` from `spending_tx.output[..spell.tx.outs.len()]`.
    4. Rebuild spell-checker stdout CBOR `(V16_SPELL_VK, spell)` — where `V16_SPELL_VK = SHA-256(V16_FALCON_PUBKEY || TEEVM_VK)` under T2, or `SHA-256(V16_FALCON_PUBKEY)` without T2 — and verify the 1280-byte `proof` under hardcoded 1793-byte `V16_FALCON_PUBKEY` (`fn-dsa 0.4.0`, `DOMAIN_NONE`, `HASH_ID_RAW`).
    5. Hardcode **`EcdsaSighashType::All` (`0x01`)** (never read sighash type from stdin). Compute the 32-byte BIP-143 P2WPKH `SIGHASH_ALL` digest over `(spending_tx, input_index, scriptCode = OP_DUP OP_HASH160 <20B> OP_EQUALVERIFY OP_CHECKSIG, prevout.value, 0x01)` and write those exact 32 raw bytes to stdout (no trailing newline).
  - **Client `run` call & broadcast:**
    - Compute `signing_nonce = SHA-256(prev_txid || prev_vout || vout)` (from `creating_tx.input[0].previous_output` and the spent output index `vout`) and compute `expected_sighash` (32 bytes) locally.
    - Call `teevm.prepare` + `teevm.run(vk = SCROLLS_VK, nonce, encrypted_input, schemes = [Ecdsa_Secp256k1], signing_nonce, committed = Some(expected_sighash))`. teeVM requires `committed: Some(32B)` for `Ecdsa_Secp256k1` and asserts `guest_stdout == expected_sighash` before unsealing `SS'` and signing.
    - teeVM returns 64-byte compact low-S RFC 6979 `r || s`. The client DER-encodes `(r, s)`, appends `0x01` (`SIGHASH_ALL`), and puts `[der_sig || 0x01, Q]` into `spending_tx.input[input_index].witness`.
    - For a transaction spending `k` Scrolls inputs, the client makes `k` `run` calls (one per Scrolls input with its own `signing_nonce` and `committed` sighash), signs any user inputs locally, and broadcasts `spending_tx` directly to Bitcoin or Litecoin (teeVM has no HTTP outcalls; witness order does not affect BIP-143 sighashes).
  - **ECDSA & nonce-isolation safety:** teeVM `DESIGN.md` warns that raw-prehash ECDSA is forgeable unless the verifier computes the 32-byte digest independently. Bitcoin and Litecoin consensus nodes recompute the BIP-143 `SIGHASH_ALL` digest from `spending_tx` and the UTXO set before `OP_CHECKSIG`, which satisfies that rule. Although teeVM does not pass `signing_nonce` to the Scrolls guest, calling `run` with another Scrolls output's `signing_nonce` still cannot authorize an invalid spend: the guest only emits `BIP-143 SIGHASH_ALL` for a `spending_tx` whose embedded v16 Falcon-1024 spell already passed, and consensus verifies that the outpoint, `value`, and `HASH160(Q)` match the spent UTXO.
- **Creation-time `tx.scrolls` enforcement inside the spell checker (open Q16 — teeVM dependencies T1 & T2):**
  - Today `is_correct` checks that every output in `spell.tx.scrolls` (mandatory for `SCROLL`-tagged charms) pays to a Scrolls-owned `scriptPubKey`, so a creator cannot lock a `SCROLL` covenant output to their own wallet key.
  - Under teeVM `aa398dd8`, enforcing that inside the spell-checker guest hits two gaps (detailed under *teeVM Verification & Dependencies*):
    1. `public_keys` returns unsigned bytes (`T1`: need attested `public_keys` from teeVM or IC BLS12-381 state-tree cert verification inside the guest).
    2. `SCROLLS_VK` pins `V16_FALCON_PUBKEY` (which depends on `SPELL_CHECKER_VK`), so `SPELL_CHECKER` cannot embed `SCROLLS_VK` without a hash cycle (`T2`: expose the running module's own `VK` to the guest so `SPELL_CHECKER` commits `V16_SPELL_VK = SHA-256(self_spell_pubkey || scrolls_vk)` and `SCROLLS` verifies against host-supplied `TEEVM_VK`).

### Client library

One library crate, `charms`. It is the Rust crate and builds to a Wasm module or component for a browser, Node, and Bun. The CLI is a binary in this crate (not a server), including a WASI build that runs under Wasmtime. `charms-lib` is the Wasm entry of this API, not a second prover.

The library calls teeVM directly (`public_keys`, `prepare`, `run`) using the caller's ICP principal, supplied statically or via Internet Identity. That principal is the immediate caller and seals the HPKE private input (`MLKEM1024-P384`, 1665-byte key from `prepare`). No Charms backend sits in front of `run` (a shared proxy would let users submit each other's ciphertexts). `POST /spells/prove` is not a version-16 path.

The library links `fn-dsa = "=0.4.0"` for v16 verification and does not depend on SP1. It does not read `APP_SP1_PROVER`, `SPELL_SP1_PROVER`, `NETWORK_PRIVATE_KEY`, `CHARMS_PROVE_API_URL`, or `CHARMS_FEE_SETTINGS` for version 16.

### Who pays

teeVM charges the caller's ICP principal on ledger `thdmq-qqaaa-aaaay-aae4a-cai` (USD credits bought with USDC/USDT or granted). Anonymous callers are refused. Prices at teeVM `aa398dd8`:

- `deploy`: $0.70 base + $1.00 per MB (10⁶ bytes) of raw Wasm (gzipped upload supported up to 10 MiB decompressed; operator one-time cost).
- `prepare`: $0.01.
- `public_keys`: reserves $10.00, credits down to `max($0.01, ceil(instructions × 25,000 / 1,000,000))` microcents. Each ECDSA Scrolls output address lookup is <40M instructions and lands at the **$0.01 floor** (one call per Scrolls output). One-time Falcon-1024 `public_keys` at deploy exceeds 400M instructions (`>$0.10`).
- `run`: reserves $10.10, credits down to `$0.10 + ceil(instructions × 25,000 / 1,000,000)` microcents ($0.000250 / 1M instructions), counting decryption, module load, guest execution, key derivation, and signing in one 40B instruction budget. Per teeVM's tests, **Falcon-1024 derive+sign adds >400M instructions (>$0.10)** per spell prove on top of guest execution. Verifier-guest runs (BTC/LTC Scrolls ECDSA, Cardano Ed25519, Ethereum ECDSA, metadata ECDSA) pay the `$0.10` base plus fast guest and signing instructions.

Nothing in the Bitcoin, Litecoin, Cardano, or Ethereum transaction reimburses teeVM charges. There is no Charms fee output and no Scrolls fee output.

### Deployed components

| Component | v16 | Why |
| --- | --- | --- |
| Hosted prover (`charms server`, `https://v16.charms.dev/spells/prove`) | Removed | The client library calls teeVM directly (Q6). |
| `charms-proof-wrapper` on the prove path | Removed | teeVM signs stdout with Falcon-1024; no Groth16 proof wrapping. |
| Charms fee (`CHARMS_FEE_SETTINGS`, `get_charms_fee`, `ensure_hosted_funding`) | Removed from v16 | The caller's ICP principal pays teeVM directly (Q6, Q9). |
| Scrolls fee (`check_fee`, Cardano `fee_address`) | Removed from v16 | New v16 outputs use teeVM programs with no fee outputs; pre-v16 canisters keep old fee checks only for pre-v16 spends (Q9, Q12). |
| `charms-spell-checker` as an SP1 guest | Replaced | WASI spell-checker guest on teeVM (`Falcon_1024`, `signing_nonce = [0; 32]`); still verifies pre-v16 Groth16 `prev_txs`. |
| `scrolls_bitcoin` (`rpgc6-oqaaa-aaaak-qy3uq-cai`) | Replaced for v16 / Kept for pre-v16 only | New v16 Bitcoin Scrolls outputs use the shared Scrolls teeVM guest (`Ecdsa_Secp256k1`); canister stays only so pre-v16 spells can spend outputs already locked to its keys (Q10). |
| `scrolls_bitcoin` v14 (`lmbwh-3qaaa-aaaak-qunha-cai`) | Kept for pre-v16 only | Pre-v16 spends of v14 outputs still delegate witness signing to this canister. |
| `scrolls_litecoin` (`ya3wx-vqaaa-aaaak-qzmja-cai`) | Replaced for v16 / Kept for pre-v16 only | Same shared Scrolls teeVM guest handles new v16 Litecoin Scrolls outputs; canister stays only for pre-v16 locked outputs. |
| `scrolls_cardano.sign` (`tty7k-waaaa-aaaak-qvngq-cai`) | Replaced for v16 / Kept for pre-v16 only | v16 Cardano transactions use the Cardano verifier teeVM guest (`Ed25519`) + `V16_CARDANO_WITHDRAW_SCRIPT` on the `"v16"` protocol-version NFT UTXO (Q14 = C1); canister stays only for pre-v16 spends referencing `V15_NFT_TX_HASH:0` / `SCROLLS_WITHDRAW_SCRIPT_HASH`. |
| `scrolls_cardano.certify_final` | Removed from v16 | Not on the v16 finality path; `vkey` and `finality_vkey` stay for pre-v16 transactions (Q13). |
| `scrolls_ethereum` | Kept | Beacon light client for Ethereum finality/inclusion via ICP HTTP outcalls; teeVM has no HTTP outcalls and spell stdout is not a beacon proof. |
| `charms_metadata` | Replaced for v16 | Metadata teeVM guest verifies `proven_final` on the Bitcoin transaction, binds version to its block header time, verifies the creating spell and reference NFT, and prints `metadataDigest` signed with `Ecdsa_Secp256k1`. `Charms.setMetadata` checks `ecrecover` against `METADATA_SIGNER_V16` while keeping legacy `metadataSigner` for pre-v16 publications. |
| `CharmsApply` & `Charms` proxy (`0x7f7ab9224782dE7a20e89E6fc0DE52Ff6b48d8f0`) | Kept (upgraded) | On-chain Ethereum verifier behind the immutable proxy address; upgraded to `ecrecover` against the Ethereum verifier teeVM guest (Q15 = E2). |
| teeVM (`tacke-5iaaa-aaaay-aae4q-cai`) & ledger (`thdmq-qqaaa-aaaay-aae4a-cai`) | Kept | The zkVM and credit ledger on confidential subnet `re2t4-...`. |
| `teevm.run` | Not used | Main `3f27733fbc20d61b182fe4b139bd2bef463a5988` is still the one-line README. |

### On-chain verification

The spell-checker stdout is CBOR of `(V16_SPELL_VK, spell)` (2-element tuple, where `V16_SPELL_VK = SHA-256(V16_FALCON_PUBKEY || SCROLLS_VK)` under T2 or `SHA-256(V16_FALCON_PUBKEY)` without T2) after the chain's inputs and coins are filled back, signed with `Falcon_1024` (1280 B sig, 1793 B pubkey, `fn-dsa 0.4.0`, `HASH_ID_RAW`, `DOMAIN_NONE`).

| Chain | Proof location & size | On-chain verification & cost | Notes |
| --- | --- | --- | --- |
| **Bitcoin** | `OP_RETURN`: push `spell`, push CBOR `(NormalizedSpell, Proof)` (1280 B sig; +1216 vbytes vs Schnorr). `ins`/`coins` omitted on wire. | **Scrolls-locked outputs:** L1 P2WPKH `OP_CHECKSIG` enforces the shared Scrolls teeVM guest's ECDSA `SIGHASH_ALL` signature (~107 WU witness), issued only after verifying the spending tx's Falcon-1024 proof. **Non-Scrolls outputs:** client and next spell's guest check Falcon-1024. | Effective L1 enforcement for Scrolls outputs with zero deployed canisters and zero fees. |
| **Litecoin** | Same `OP_RETURN` layout (1280 B sig). Extract delegates to Bitcoin path. | Same L1 P2WPKH ECDSA enforcement via the **same** Scrolls teeVM guest for Scrolls outputs; client and next guest check Falcon-1024 for non-Scrolls outputs. | Same mechanism and witness cost as Bitcoin. Relay nodes must permit multi-KB `OP_RETURN` (`-datacarriersize`). |
| **Cardano** | Inline datum on one of the last two outputs: CBOR `(spell, proof, input permutation)` (1280 B sig fits in 16,384 B `maxTxSize`). Output pays user's change address with min-ADA (no `fee_address`). | **Cardano verifier teeVM guest (Q14 = C1):** Takes raw Cardano tx bytes, runs `extract_and_verify_spell` (checking the 1280 B Falcon-1024 proof against `V16_FALCON_PUBKEY`, `mock = false`, `version == 16`, input permutation from the inline datum, and `native_outs_comply` via the existing immutable `CHARMS_APP_PROXY_SCRIPT`, with no fee check), and prints the 32-byte Blake2b-256 `tx_body_hash`. teeVM signs it with `Ed25519` (`signing_nonce = [0; 32]`); client attaches `(CARDANO_VERIFIER_VKEY, sig)` to `vkey_witnesses`. Scripted v16 txs pass `0x000de140 || b"v16"` as mint/spend redeemer, reference the `"v16"` protocol-version NFT UTXO (`V16_NFT_TX_HASH:vout`), and perform a 0-ADA withdrawal from its reference script `V16_CARDANO_WITHDRAW_SCRIPT`, which checks only `Blake2b-224(CARDANO_VERIFIER_VKEY) ∈ tx.extra_signatories` (minimal ExUnits, zero canisters, zero fees). | **Zero key cycle:** `CHARMS_APP_PROXY_SCRIPT` (`590244...`) is parameterized only by `PROTOCOL_VERSION_NFT_POLICY_ID` (`1775920b...`) — never by a signer key — so `policy_id(app)` and `proxy_script_hash(apps)` stay identical across pre-v16 and v16. The Cardano verifier guest embeds `CHARMS_APP_PROXY_SCRIPT` directly and deploys *before* `V16_CARDANO_WITHDRAW_SCRIPT` is parameterized with `Blake2b-224(CARDANO_VERIFIER_VKEY)` and published on `V16_NFT_TX_HASH:vout` (mirroring how `V15_NFT_TX_HASH:0` publishes `SCROLLS_WITHDRAW_SCRIPT_HASH`). Native Plutus V3 Falcon-1024 is infeasible (no SHAKE256/NTT builtins; exceeds 14M mem / 10B CPU). Pre-v16 spends keep referencing `V15_NFT_TX_HASH:0` and calling `scrolls_cardano.sign`. *(Rejected alternative C2: dual-scheme companion signature on Cardano runs.)* |
| **Ethereum** | `CHET` + CBOR spell (with inputs) + `EthereumTx.proof` carrying `(ecdsa_sig_65B || falcon_proof_1280B)` = 1345 B (or a dedicated `falcon_proof` field alongside 65 B `ecdsa_sig` in `transact` calldata; ~21.5k calldata gas). Native/placeholder spells keep empty proof (0 verification gas). | **Ethereum verifier teeVM guest (Q15 = E2):** Verifies the 1280 B Falcon-1024 proof against pinned `V16_FALCON_PUBKEY` and `V16_SPELL_VK` and prints `keccak256(domain || chainId || charmsProxy || SpellCodec.publicValues(V16_SPELL_VK, spellCbor) || keccak256(falconProof))` (32 B). teeVM signs with `Ecdsa_Secp256k1` (`signing_nonce = [0; 32]`, `committed = Some(digest)`). Client appends recovery ID `v ∈ {27, 28}` derived from `(r, s, digest, Q_eth)` to form the 65 B sig. `CharmsApply` requires `falconProof.length == 1280`, recomputes that exact digest from calldata (~240 gas for `keccak256(falconProof)`), and checks **`ecrecover` (~3,000 gas)** against `ETH_VERIFIER_ADDR`, keeping `MAX_PUBLIC_VALUES = 96 KiB`. **Recursive `prev_tx` handoff:** binding `keccak256(falconProof)` into the signed digest prevents calldata corruption or omission; the recursive spell-checker guest and `charms` extract and verify the 1280 B Falcon-1024 proof directly from Ethereum tx history (zero on-chain verification gas on the Falcon bytes, no off-chain archive, no `SPELL_CHECKER <-> ETH_VERIFIER` hash cycle). | Likewise, the metadata guest prints 32-byte `metadataDigest = CharmsMetadata.digest(key, version, metadataHash)` signed with `Ecdsa_Secp256k1` (`committed = Some(metadataDigest)`); client appends `v ∈ {27, 28}` and `Charms.setMetadata` checks `ecrecover` against `METADATA_SIGNER_V16` alongside legacy `metadataSigner`. Both contracts recompute their digests on chain, satisfying teeVM's raw-prehash ECDSA rule. `scrolls_ethereum` stays only for beacon inclusion. *(Rejected alternative E1: direct pure-Yul `fn-dsa 0.4.0` in Solidity, ~1.5M–3.5M gas, tighter `MAX_PUBLIC_VALUES`, and custom lattice Yul audit.)* |

### Bitcoin and Litecoin

One shared `OP_RETURN` builder, one shared extractor, and one shared Scrolls teeVM guest (`SCROLLS_VK`). Version 16 never calls `scrolls_bitcoin` or `scrolls_litecoin` canisters (`addresses` or `sign_and_submit`) and never adds a Charms or Scrolls fee output. Scrolls outputs lock to P2WPKH `OP_0 <HASH160(Q)>` via `teevm.public_keys` and spend via `teevm.run` with `Ecdsa_Secp256k1` (`SIGHASH_ALL`). Ordinary non-Scrolls outputs spend with the user's key, with the 1280-byte Falcon-1024 certificate in `OP_RETURN`.

Unavoidable differences, all outside the spell container and Scrolls signing path:

- **Address codec:** Bitcoin and Litecoin use different Bech32 HRPs (`bc`/`tb` vs `ltc`/`tltc`/`rltc`) and Base58 version bytes, so decoding human-readable recipient/change addresses into `scriptPubKey` differs.
- **Dust threshold:** Litecoin uses `litecoin_dust`; Bitcoin uses `DUST_LIMIT` (300 sats).
- **Finality PoW hash:** Bitcoin proof of work is SHA256d; Litecoin proof of work is scrypt over the same 80-byte header (`scrypt_chain_is_final`). The Merkle proof shape is identical.
- **Broadcast endpoint:** Clients broadcast finished transactions to Bitcoin nodes / `mempool.space` vs Litecoin nodes / `litecoinspace.org`.

### Pre-v16 proofs

The teeVM spell-checker guest still links `verify_snark_proof` (from the existing pre-v16 `charms-client` verification layer, gated to guest builds) with the frozen Groth16 keys for versions 0 through 15. The `charms` crate drops all SP1 dependencies: a display-only client parses old spells but does not run Groth16 verification locally; cryptographic acceptance of pre-v16 Groth16 proofs occurs inside the spell-checker guest whenever a v16 spell spends or references them. Pre-v16 Scrolls canisters remain deployed solely for pre-v16 spends of outputs already locked to their keys, and `Charms.setMetadata` keeps `metadataSigner` ECDSA recovery for pre-v16 metadata publications.

### teeVM Verification & Dependencies

Verified against `teevm/teevm` main commit **`aa398dd86d22a47e35627146a4d9bbea3d10114e`** (`feat(signing): derive nonce-scoped signing keys locally from deploy-sealed seed (#35)`), following `#37` (`e9f12ea2ec5769bfb3f053e3d552d5fc8ecb0706`, gzipped deploy up to 10 MiB decompressed) and `#34` (`540829ecae16a205c2e5fc94df5da8bd396c89df`, hedge secret S).

**Confirmed present at `aa398dd8`:**
- `signing_nonce: blob` (exact 32 bytes) on both `PublicKeyRequest` and `RunRequest`, deriving `SK = BLAKE3-KDF("teevm/v0/signing-nonce", SS' || signing_nonce || scheme)` locally without vetKD.
- `SignatureScheme::Falcon_1024` (`fn-dsa = "=0.4.0"`, 1793 B pubkey, 1280 B sig, raw stdout, `HASH_ID_RAW`, `DOMAIN_NONE`, deterministic across replicas).
- `SignatureScheme::Ecdsa_Secp256k1` (33 B compressed SEC1 pubkey, 64 B compact low-S RFC 6979 `r || s`, raw 32-byte prehash, enforces `committed: Some(32B)` matching stdout before signing).
- `SignatureScheme::Ed25519` (32 B pubkey, 64 B pure Ed25519 sig over raw stdout — used by the Cardano verifier guest).
- Gzipped Wasm deploy up to 10 MiB decompressed (2 MiB ingress cap), 40B instruction cap, 64 MiB guest memory, 1 MiB stdout cap, `MLKEM1024-P384` HPKE (`1665`-byte key from `prepare`).

**Missing at `aa398dd8` — listed as explicit teeVM dependencies (not invented):**
- **T1 (Attested `public_keys` for creation-time `tx.scrolls` enforcement):** `public_keys` returns unsigned `Vec<ByteBuf>`. For `charms-spell-checker` to prove that every `tx.scrolls` output `i` really pays to `OP_0 <HASH160(Q_i)>` for `(SCROLLS_VK, SHA-256(prev_txid || prev_vout || i))`, teeVM needs an attested `public_keys` signature over `("teevm/v0/public-key", vk, signing_nonce, scheme, pubkey)` under a pinned key (e.g., canister key or module's `[0; 32]` key). *Fallback with zero teeVM changes:* verify the ICP subnet BLS12-381 state-tree certificate for the `public_keys` update call inside the spell-checker guest against the pinned IC root key (costs 2 BLS12-381 pairings per Scrolls output inside the 40B cap and couples the guest to IC state-tree encoding).
- **T2 (Host-provided module `VK` to break the `SPELL_CHECKER_VK <-> SCROLLS_VK` hash cycle):** The Scrolls guest must hardcode `V16_FALCON_PUBKEY` (which depends on `SPELL_CHECKER_VK`), so `SPELL_CHECKER` deploys first and `SCROLLS` deploys second. `SPELL_CHECKER` therefore cannot hardcode `SCROLLS_VK`. Passing `scrolls_vk` on stdin to both guests would let an attacker pass a rogue `scrolls_vk` when spending a real Scrolls output into a new `tx.scrolls` output locked to the attacker's key. Exposing the running module's own 32-byte `VK` to the guest (e.g. `argv[1]` or read-only WASI env `TEEVM_VK`, already known to teeVM before launching Wasmi) breaks the cycle cleanly while keeping stdout as a 2-element CBOR tuple: `SPELL_CHECKER` commits `V16_SPELL_VK = SHA-256(self_spell_pubkey || scrolls_vk)` in `(V16_SPELL_VK, spell)` and `SCROLLS` reconstructs `V16_SPELL_VK = SHA-256(V16_FALCON_PUBKEY || TEEVM_VK)`. *Fallback without T2:* drop creation-time `tx.coins[i].dest` pinning inside `SPELL_CHECKER` (`V16_SPELL_VK = SHA-256(self_spell_pubkey)`) and check Scrolls destinations off-chain in wallets/receivers (flagged as weaker than v15 for `SCROLL`-tagged covenants).
- **T3 (Instruction budget observation — risk, not a missing API):** Every `Falcon_1024` `run` runs Falcon-1024 keygen from `(SS', signing_nonce)` + signing inside the same 40B instruction budget (`>400M` instructions). If U1 measurements show `spell_checker` + pre-v16 Groth16 + Falcon-1024 keygen/sign is too tight or too costly per run, caching the derived `[0u8; 32]` keypair or increasing the budget would become a teeVM dependency; otherwise no change is needed.

### Requirements

- R1. Five WASI (`wasm32-wasip1`) teeVM guests replace SP1 proving and v16 Scrolls/metadata canisters: the spell-checker guest (`Falcon_1024`), the shared BTC/LTC Scrolls guest (`Ecdsa_Secp256k1`), the Cardano verifier guest (`Ed25519`), the Ethereum verifier guest (`Ecdsa_Secp256k1`), and the metadata guest (`Ecdsa_Secp256k1`).
- R2. The spell-checker guest reads stdin (including 1793-byte `self_spell_pubkey`, plus `scrolls_vk` under T2), checks the spell, verifies any pre-v16 Groth16 previous proofs, and prints CBOR `(V16_SPELL_VK, spell)` — where `V16_SPELL_VK = SHA-256(self_spell_pubkey || scrolls_vk)` under T2 or `SHA-256(self_spell_pubkey)` without T2 — signed by teeVM with `Falcon_1024` at `signing_nonce = [0; 32]`.
- R3. Version 16 verifies the 1280-byte Falcon-1024 proof under pinned 1793-byte `V16_FALCON_PUBKEY` (`fn-dsa 0.4.0`, `HASH_ID_RAW`, `DOMAIN_NONE`). Versions 0–15 verify in the spell-checker guest under frozen Groth16 keys.
- R4. The shared BTC/LTC Scrolls guest derives per-output P2WPKH addresses via `public_keys(SCROLLS_VK, SHA-256(prev_txid || prev_vout || vout), [Ecdsa_Secp256k1])`, verifies the spending tx's v16 Falcon-1024 spell proof (`mock = false`), and prints the 32-byte BIP-143 `SIGHASH_ALL` digest for teeVM `Ecdsa_Secp256k1` signing (`committed = Some(sighash)`).
- R5. `charms` is the only proving library (Rust crate, Wasm module/component for browser/Node/Bun, WASI CLI under Wasmtime), calls teeVM with the caller's principal, links `fn-dsa 0.4.0`, links no SP1 crate, and adds no Charms or Scrolls fee.
- R6. Bitcoin and Litecoin share one `OP_RETURN` container, one builder/extractor, and one Scrolls guest; Cardano keeps `CHARMS_APP_PROXY_SCRIPT` untouched (preserving all policy IDs and proxy addresses) and enforces `Blake2b-224(CARDANO_VERIFIER_VKEY) ∈ tx.extra_signatories` in a new v16 withdraw-0 Plutus V3 validator (`V16_CARDANO_WITHDRAW_SCRIPT`) published on the `"v16"` protocol-version NFT reference UTXO; Ethereum enforces the Ethereum verifier and metadata guests via `ecrecover` in `CharmsApply` and `Charms.setMetadata` while carrying the 1280-byte Falcon-1024 proof on chain for subsequent spells.
- R7. No version-16 path reads Charms or Scrolls fee settings or calls `scrolls_bitcoin`, `scrolls_litecoin`, `scrolls_cardano.certify_final`, `charms_metadata`, or the hosted prover server.

### Actors

- A1. The user, who supplies an ICP principal (static or Internet Identity) and calls the `charms` library or CLI.
- A2. A verifier: `charms`, the five teeVM guests, `CHARMS_APP_PROXY_SCRIPT` + `V16_CARDANO_WITHDRAW_SCRIPT` on Cardano, or Ethereum `CharmsApply` / `Charms`.
- A3. The operator, who installs/reinstalls teeVM, provisions S, deploys guests in order, registers/publishes `V16_CARDANO_WITHDRAW_SCRIPT` on the `"v16"` protocol-version NFT UTXO, and upgrades the Ethereum proxy.

### Key Flows

- F1. **Prove spell:** Caller supplies ICP principal. `charms` seals `SpellProverInput` to `prepare(SPELL_CHECKER_VK, nonce)`, calls `run` with `schemes: [Falcon_1024]`, `signing_nonce: [0; 32]`, `committed: None`, and obtains the 1280-byte `signatures[0]`. No fee output.
- F2. **Create BTC/LTC Scrolls output:** For each `vout` in `spell.tx.scrolls` (non-coinbase), `charms` computes `signing_nonce = SHA-256(prev_txid || prev_vout || vout)` (40-byte preimage, no chain tag), calls `teevm.public_keys(SCROLLS_VK, signing_nonce, [Ecdsa_Secp256k1])` to get 33-byte `Q`, and writes `OP_0 <HASH160(Q)>` into `spell.tx.coins[vout].dest` before F1.
- F3. **Spend BTC/LTC Scrolls output:** For each Scrolls input `input_index` of `spending_tx` (carrying its v16 Falcon-1024 proof in `OP_RETURN`), `charms` computes `signing_nonce = SHA-256(prev_txid || prev_vout || vout)` and `expected_sighash` (BIP-143 `SIGHASH_ALL`), seals `ScrollsSpendInput` via `prepare`, and calls `run(SCROLLS_VK, ..., schemes: [Ecdsa_Secp256k1], signing_nonce, committed: Some(expected_sighash))`. Client DER-encodes `r || s`, appends `0x01`, attaches `[der_sig || 0x01, Q]` to the witness, signs user inputs, and broadcasts directly.
- F4. **Co-sign Cardano / Ethereum on-chain gate:**
  - **Cardano:** After F1 places `(spell, falcon_proof, input_permutation)` in the inline datum (and scripted txs attach the `V16_NFT_TX_HASH:vout` reference input, `0x000de140 || b"v16"` mint/spend redeemer, 0-ADA withdrawal from `V16_CARDANO_WITHDRAW_SCRIPT_HASH`, and `disclosed_signer(CARDANO_VERIFIER_VKEY_HASH)`), `charms` runs `CARDANO_VERIFIER_VK` (`schemes: [Ed25519]`, `signing_nonce: [0; 32]`) on the raw Cardano tx, attaches `(CARDANO_VERIFIER_VKEY, sig)` as a `vkey_witness`, and submits.
  - **Ethereum:** After F1, `charms` runs `ETH_VERIFIER_VK` (`schemes: [Ecdsa_Secp256k1]`, `signing_nonce: [0; 32]`, `committed: Some(digest)`), appends `v ∈ {27, 28}` to form the 65-byte ECDSA sig, and submits `(ecdsa_sig_65B || falcon_proof_1280B)` (or a dedicated `falcon_proof` field alongside `ecdsa_sig_65B`) to `CharmsApply`.
- F5. **Verify:** Version 16 rebuilds stdout and verifies the 1280-byte Falcon-1024 signature against `V16_FALCON_PUBKEY`. Versions 0–15 verify in the spell-checker guest only.

### Acceptance Examples

- AE1. A version-16 Bitcoin `OP_RETURN` with a 1280-byte Falcon-1024 proof verifies after inputs and coins are copied back. The same bytes verify on Litecoin.
- AE2. The spell-checker guest accepts a version-15 previous transaction under `V15_SPELL_VK` without consulting `V16_FALCON_PUBKEY`. The Wasm build of `charms` links no SP1 crate.
- AE3. An Ethereum native spell with an empty proof is accepted with no signature check.
- AE4. A bad version-16 Bitcoin Falcon-1024 signature becomes an empty virtual spell. Ethereum still returns the extract error.
- AE5. A version-16 Bitcoin or Litecoin Scrolls output locks to `OP_0 <HASH160(Q)>` from `teevm.public_keys(SCROLLS_VK, SHA-256(prev_txid || prev_vout || vout), [Ecdsa_Secp256k1])` (40-byte preimage, no chain tag) with no `scrolls_bitcoin`/`scrolls_litecoin` call and no fee output; two creating transactions spending sibling outputs (`P:0` and `P:1`) of the same parent transaction at the same `vout` derive distinct `signing_nonce`s and distinct P2WPKH addresses. Spending that output via `teevm.run(SCROLLS_VK, ...)` produces a valid BIP-143 `SIGHASH_ALL` P2WPKH witness accepted by `libbitcoinconsensus` on both Bitcoin and Litecoin; a bad Falcon-1024 proof, a `mock = true` spell, a coinbase creator, or a mismatched `committed` sighash is rejected with no signature.
- AE6. A version-16 Cardano transaction with `(spell, falcon_proof, input_permutation)` in the inline datum, no `fee_address` (change output holds datum + min-ADA), `V16_NFT_TX_HASH:vout` reference input, `0x000de140 || b"v16"` redeemer, 0-ADA withdrawal from `V16_CARDANO_WITHDRAW_SCRIPT_HASH`, and the Cardano verifier guest's `Ed25519` witness passes `CHARMS_APP_PROXY_SCRIPT` + `V16_CARDANO_WITHDRAW_SCRIPT` and `charms`. A bad Falcon-1024 proof or `mock = true` spell is rejected by the Cardano verifier guest. A script-free transfer still restores input order from the datum.
- AE7. `CHARMS_APP_PROXY_SCRIPT` bytes remain untouched (preserving every existing token policy ID and proxy address), and a pre-v16 Cardano spend referencing `V15_NFT_TX_HASH:0` / `SCROLLS_WITHDRAW_SCRIPT_HASH` still calls `scrolls_cardano.sign` and reads the permutation from the withdraw-0 redeemer.
- AE8. `Charms.setMetadata` accepts the metadata guest's ECDSA signature (`ecrecover == METADATA_SIGNER_V16`) over `metadataDigest` and still accepts legacy `metadataSigner`. The metadata guest refuses non-final Bitcoin transactions and binds `version` to the proven Bitcoin header's `time`. Version 16 does not call `charms_metadata`.
- AE9. `CharmsApply` checks `falconProof.length == 1280`, verifies the 65-byte ECDSA prefix of `EthereumTx.proof` via `ecrecover == ETH_VERIFIER_ADDR` (~3k gas, keeping `MAX_PUBLIC_VALUES = 96 KiB`), and rejects a flipped ECDSA byte, a flipped Falcon byte, or mismatched `publicValues`. A subsequent spell spending that Ethereum output extracts the carried 1280-byte Falcon-1024 proof from `EthereumTx.proof` (or dedicated `falcon_proof` field) and passes recursive verification in the spell-checker guest.

### Scope Boundaries

In scope: the five WASI teeVM guests (spell-checker, shared BTC/LTC Scrolls, Cardano verifier, Ethereum verifier, metadata), the version-16 Falcon-1024 gate, the `charms` library (Rust + Wasm + WASI CLI), dropping v16 fee logic and hosted prover, shared BTC/LTC builder/extractor, new v16 Cardano withdraw-0 Plutus V3 script (`V16_CARDANO_WITHDRAW_SCRIPT`), and upgraded `CharmsApply` / `Charms.setMetadata`.

Out of scope: deleting pre-v16 Scrolls canisters (`rpgc6`, `lmbwh`, `ya3wx`, `tty7k`), editing legacy `CHARMS_APP_PROXY_SCRIPT` bytes, adding a hosted prover server, any on-chain Plutus or Solidity Falcon-1024 implementation, implementing teeVM changes inside this repo (T1/T2 live in `teevm/teevm`), and anything in `teevm.run`. Canister install/reinstall, hedge provisioning, guest deploys, Cardano script publish, and Ethereum proxy upgrade are the runbook.

### Assumptions

- teeVM main is `aa398dd86d22a47e35627146a4d9bbea3d10114e` (`#35` local nonce-scoped signing keys, `#37` `e9f12ea2ec5769bfb3f053e3d552d5fc8ecb0706` gzipped deploy up to 10 MiB decompressed, `#34` `540829ecae16a205c2e5fc94df5da8bd396c89df` hedge secret S, `#32` `a35dc47ac1982fbc65d3696fc38ea43245200d28` `MLKEM1024-P384` seal, `#30` `ccd0a7545614b401b90ca435fad60b51b278b8b4` raw-stdout signing). Caps: 40B instructions, 64 MiB guest memory, 1 MiB stdout, 2 MiB ingress.
- Deploying teeVM `aa398dd8` over a pre-nonce or pre-hedge canister in place is unsupported; fresh install or reinstall, provision S, then deploy modules. Same S reproduces the same keys; `deploy`/`prepare`/`public_keys`/`run` return `NotReady` until S is set. Ledger `thdmq-...` upgrades in place (never reinstall ledger).
- Mock mode does not call teeVM; a mock proof must never verify under `V16_FALCON_PUBKEY` or be accepted by any production verifier guest.
- Production keys (`V16_FALCON_PUBKEY`, `SCROLLS_VK`, `CARDANO_VERIFIER_VKEY`, `ETH_VERIFIER_ADDR`, `METADATA_SIGNER_V16`) are unknown until `deploy` and `public_keys(..., [0u8; 32], ...)` return them.

### Questions

Closed decisions kept intact: **Q6** (caller principal pays teeVM; no hosted proving server; Rust/Wasm/WASI client library), **Q9** (no Charms or Scrolls fees on v16), **Q12** (no Cardano `fee_address`; datum output pays user change address with min-ADA).

Updated and closed decisions:
- **Q1–Q3 (Replaced):** BIP-340 Schnorr (64 B) is replaced by **Falcon-1024** (1280 B sig, 1793 B pubkey, `fn-dsa 0.4.0`, `HASH_ID_RAW`, `DOMAIN_NONE`, `signing_nonce = [0; 32]`). Version stays 16, replacing unpublished SP1 key `0x00764be8...` in place. Guest commits 32-byte `V16_SPELL_VK` (`SHA-256(self_spell_pubkey || scrolls_vk)` under T2, or `SHA-256(self_spell_pubkey)` without T2) with the spell.
- **Q8 (Updated):** Spell-statement certificate stays Falcon-1024 in `OP_RETURN`, while a separate **Scrolls teeVM guest** (`Ecdsa_Secp256k1`, `signing_nonce = SHA-256(prev_txid || prev_vout || vout)`) signs BIP-143 `SIGHASH_ALL` witnesses after verifying that Falcon-1024 proof — providing on-chain L1 enforcement for Scrolls-locked BTC/LTC outputs without turning the spell certificate itself into a sighash.
- **Q11 & Q14 (Closed — C1):** Plutus V3 cannot verify Falcon-1024 natively, superseding Q11's Schnorr-era "no required signer" premise. Cardano v16 uses a teeVM `Ed25519` verifier guest signing `tx_body_hash` after verifying the Falcon-1024 proof and `native_outs_comply` against the immutable `CHARMS_APP_PROXY_SCRIPT` (which embeds only `PROTOCOL_VERSION_NFT_POLICY_ID`, avoiding any key cycle). `V16_CARDANO_WITHDRAW_SCRIPT` (parameterized with `Blake2b-224(CARDANO_VERIFIER_VKEY)` and published on the `"v16"` protocol-version NFT UTXO) checks `tx.extra_signatories`, eliminating `scrolls_cardano.sign` for v16 while preserving all existing policy IDs and keeping input permutation in the inline datum. C2 (companion signature) is rejected.
- **Q15 (Closed — E2):** Ethereum v16 uses a teeVM `Ecdsa_Secp256k1` verifier guest checking Falcon-1024 and signing the contract-recomputed `keccak256` digest, checked via `ecrecover` (~3k gas) in `CharmsApply` (keeping `MAX_PUBLIC_VALUES = 96 KiB`) and `Charms.setMetadata`. The transaction still carries the 1280-byte Falcon-1024 proof (`EthereumTx.proof` = `ecdsa_sig_65B || falcon_proof_1280B`, or a dedicated `falcon_proof` field) so subsequent spells verify `prev_txs` directly. E1 (pure-Yul Falcon-1024 in Solidity) is rejected.
- **Q17 (Closed):** `signing_nonce = SHA-256(prev_txid || prev_vout || vout)` using the full 36-byte outpoint of the creating transaction's first input (`prev_txid` 32 B wire/internal byte order, `prev_vout` 4 B LE) followed by the Scrolls output index `vout` (4 B LE) — 40-byte preimage, no chain tag (no two Bitcoin and Litecoin transactions will share a txid). Eliminates sibling-input P2WPKH address reuse.

Revisited prior questions:
- **Q4 (Measurement gate):** Every guest must fit teeVM's 40B instruction cap, including Falcon-1024's >400M derive+sign overhead inside `run`. U1 measures all five guests (including a pre-v16 Groth16 `prev_tx` inside the spell-checker guest and Falcon-1024 verification inside the verifier guests) and stops if any misses. `scrolls_ethereum` stays outside the guest.
- **Q5:** Do not use `teevm.run`.
- **Q7:** Deploy identity stays controller and provisions S after fresh install/reinstall. No second controller.
- **Q10:** Pre-v16 Scrolls canisters (`rpgc6`, `lmbwh`, `ya3wx`) stay only so pre-v16 spells can spend outputs already locked to their keys. v16 does not upgrade or call them and pays no `check_fee`; new v16 Scrolls outputs use the Scrolls teeVM guest. (A v16 spell still cannot move a charm locked to a pre-v16 canister key without a pre-v16 spend first.)
- **Q13:** `certify_final` stays removed from v16; `vkey` and `finality_vkey` stay for pre-v16 transactions.

Remaining open question:
- **Q16 (teeVM dependencies T1 & T2 for creation-time `tx.scrolls` checks):** Confirm whether to add T1 (attested `public_keys`) and T2 (host-exposed `TEEVM_VK`) to `teevm/teevm` so `charms-spell-checker` enforces `tx.coins[i].dest` for `tx.scrolls` as strictly as v15, vs using IC state-tree cert verification (heavy BLS12-381 pairings) or checking Scrolls destinations off-chain only.

### Sources

- teeVM main `aa398dd86d22a47e35627146a4d9bbea3d10114e`: `DESIGN.md`, `IMPLEMENTATION.md`, `README.md`, `src/teevm/teevm.did`, `src/teevm/src/api.rs`, `src/teevm/src/signing.rs`, `src/teevm/Cargo.toml`, `src/teevm/tests/canister.rs`, `guests/btc-sighash/src/main.rs`.
- `teevm/teevm.run` main `3f27733fbc20d61b182fe4b139bd2bef463a5988`.
- Charms main `f7ce28fc40604cf34741ea139179cf728ed4f877`: `charms-data/src/lib.rs`, `charms-spell-checker/src/lib.rs`, `charms-client/src/{lib,tx,bitcoin_tx,litecoin_tx,cardano_tx,ethereum_tx}.rs`, `src/tx/{bitcoin_tx,scrolls_bitcoin,cardano_tx/mod}.rs`, `src/spell/{prove_spell_tx,validate}.rs`, `ethereum/src/{Charms,CharmsApply,CharmsAuth,libraries/SpellCodec}.sol`, `scrolls/src/{scrolls_bitcoin,scrolls_litecoin,scrolls_cardano,scrolls_ethereum,charms_metadata}/src/lib.rs`, `docs/solutions/security-issues/scrolls-script-map-signature-unbound-from-first-input.md`.

## Implementation Units

### U1. teeVM Guests

- **Goal:** Build the five WASI (`wasm32-wasip1`) guests for spell certification, Bitcoin/Litecoin Scrolls signing, Cardano tx verification, Ethereum spell verification, and Ethereum metadata signing.
- **Requirements:** R1, R2, R3, R4
- **Dependencies:** teeVM T1/T2 if creation-time `tx.scrolls` pinning stays inside `charms-spell-checker` (Q16).
- **Files:** `charms-spell-checker/`, new guest crates (`charms-scrolls-guest/`, `charms-cardano-verifier-guest/`, `charms-eth-verifier-guest/`, `charms-metadata-guest/`).
- **Approach:**
  - **Spell-checker guest:** Port `charms-spell-checker` (not `charms-proof-wrapper`) to WASI. Read 1793-byte `self_spell_pubkey` (plus `scrolls_vk` under T2) from stdin, verify v16 `prev_txs` with `fn-dsa = "=0.4.0"` and v0–15 `prev_txs` with frozen Groth16 keys, compute `V16_SPELL_VK` (`SHA-256(self_spell_pubkey || scrolls_vk)` under T2 or `SHA-256(self_spell_pubkey)` without T2), enforce `tx.scrolls` per Q16, reject fee checks, and write CBOR `(V16_SPELL_VK, spell)` within 1 MiB stdout.
  - **BTC/LTC Scrolls guest:** One chain-parameterized WASI guest for Bitcoin and Litecoin. Pin 1793-byte `V16_FALCON_PUBKEY` and `mock = false`. Parse `spending_tx`, validate `input_index` and P2WPKH `prevout` (and `creating_tx` txid / non-coinbase), extract `(spell, proof)` from `OP_RETURN`, verify the 1280-byte Falcon-1024 proof, hardcode `EcdsaSighashType::All` (`0x01`), and write the 32-byte BIP-143 sighash to stdout.
  - **Cardano verifier guest:** Pin `V16_FALCON_PUBKEY`, `V16_SPELL_VK`, `mock = false`, and the existing immutable `CHARMS_APP_PROXY_SCRIPT` (parameterized only by `PROTOCOL_VERSION_NFT_POLICY_ID`, independent of `CARDANO_VERIFIER_VKEY`). Parse raw Cardano tx bytes, run `extract_and_verify_spell` (verifying the 1280-byte Falcon-1024 proof in the inline datum, input permutation from the inline datum, and `native_outs_comply` via `CHARMS_APP_PROXY_SCRIPT`, with no `fee_address` check), and write the 32-byte Blake2b-256 `tx_body_hash` to stdout (`Ed25519`, `signing_nonce = [0; 32]`).
  - **Ethereum verifier guest:** Pin `V16_FALCON_PUBKEY`, `V16_SPELL_VK`, and `mock = false`. Take `(chainId, charmsProxy, spellCbor, falconProof)`, decode `spellCbor` to reject `mock == true` or `version != 16`, rebuild `SpellCodec.publicValues(V16_SPELL_VK, spellCbor)`, verify the 1280-byte Falcon-1024 proof, and write `keccak256(domain || chainId || charmsProxy || publicValues || keccak256(falconProof))` (32 bytes) to stdout (`Ecdsa_Secp256k1`, `signing_nonce = [0; 32]`, `committed = Some(digest)`).
  - **Metadata guest:** Pin `V16_FALCON_PUBKEY` and `V16_SPELL_VK`. Take Bitcoin `WithBlockProof` tx bytes, require `proven_final`, bind `version` to non-zero header `time`, verify creating spell (v16 Falcon-1024 or pre-v16 Groth16) and reference NFT, and write 32-byte `metadataDigest = CharmsMetadata.digest(key, version, metadataHash)` to stdout (`Ecdsa_Secp256k1`, `signing_nonce = [0; 32]`, `committed = Some(metadataDigest)`).
  - Measure all five guests (including Falcon-1024 derive+sign overhead) on PocketIC against teeVM's 40B instruction cap; stop if any misses.
- **Test scenarios:** AE2, AE5, AE6, AE8, AE9. Cross-check Scrolls guest BIP-143 sighash + ECDSA witness against `libbitcoinconsensus`.
- **Verification:** Guest unit tests and PocketIC end-to-end tests against teeVM `aa398dd8`.

### U2. Client library

- **Goal:** `charms` proves, runs chain verifier guests, derives/spends Scrolls outputs, and verifies v16 Falcon-1024 proofs from Rust, Wasm (browser/Node/Bun), and WASI CLI (Wasmtime) with no SP1 dependency and no fees.
- **Requirements:** R3, R4, R5, R7
- **Dependencies:** U1
- **Files:** `Cargo.toml`, `src/lib.rs`, `src/cli/spell.rs`, `src/spell/prove_spell_tx.rs`, `src/spell/validate.rs`, `src/tx/scrolls_bitcoin.rs`, `charms-client/` (gating pre-v16 SP1 verification to guest builds), `charms-lib/`
- **Approach:** Implement direct teeVM Candid + `MLKEM1024-P384` HPKE calls (`public_keys`, `prepare`, `run`) in `charms` using the caller's ICP principal. Verify v16 proofs with `fn-dsa = "=0.4.0"` against 1793-byte `V16_FALCON_PUBKEY` and pinned `V16_SPELL_VK`. Replace `scrolls_bitcoin`/`scrolls_litecoin` canister calls on v16 with `teevm.public_keys` (locking) and `teevm.run` (`Ecdsa_Secp256k1` + `committed = Some(sighash)`, spending) + DER/witness assembly + direct broadcast. Wire Cardano verifier (`Ed25519` `vkey_witness`), Ethereum verifier (`Ecdsa_Secp256k1` + local recovery ID `v ∈ {27, 28}` + carrying 1280 B Falcon proof in `EthereumTx.proof` or dedicated `falcon_proof` field), and metadata guest (`Ecdsa_Secp256k1` + `v`). Drop v16 fee helpers and hosted prover server path. Do not link SP1 in `charms`.
- **Test scenarios:** AE1, AE3, AE4, AE5, AE6, AE9. Verify the 40-byte `signing_nonce` test vector and sibling-input uniqueness (`P:0` vs `P:1`). Missing principal fails prove. Wasm build links no SP1 crate.
- **Verification:** `cargo test`, Wasm component/module build, and WASI CLI build under Wasmtime.

### U3. Chain checks

- **Goal:** Align Bitcoin/Litecoin tx building, add the new v16 Cardano withdraw-0 `extra_signatories` script (`V16_CARDANO_WITHDRAW_SCRIPT`) and `"v16"` NFT reference input wiring, and upgrade Ethereum `CharmsApply` and `Charms.setMetadata` to `ecrecover`.
- **Requirements:** R4, R6, R7
- **Dependencies:** U2
- **Files:** `src/tx/bitcoin_tx.rs`, `charms-client/src/litecoin_tx.rs`, `charms-client/src/cardano_tx.rs`, `src/tx/cardano_tx/mod.rs`, `ethereum/src/CharmsApply.sol`, `ethereum/src/Charms.sol`, `ethereum/src/libraries/SpellCodec.sol`
- **Approach:** Share the Bitcoin/Litecoin `OP_RETURN` builder (updating witness-weight fee estimation for P2WPKH ~108 WU/input and 1280 B `OP_RETURN` proof); keep Litecoin's address codec, dust, scrypt finality, and broadcast URL. On Cardano, keep `CHARMS_APP_PROXY_SCRIPT` bytes untouched (preserving every existing `policy_id` and `proxy_script_hash` with zero guest key cycle); build `V16_CARDANO_WITHDRAW_SCRIPT` (Plutus V3 withdraw-0 validator checking only `Blake2b-224(CARDANO_VERIFIER_VKEY) ∈ tx.extra_signatories`), wire v16 scripted txs to reference `V16_NFT_TX_HASH:vout` with redeemer `0x000de140 || b"v16"` and a 0-ADA withdrawal from `V16_CARDANO_WITHDRAW_SCRIPT_HASH`, store `(spell, falcon_proof, input_permutation)` in the inline datum on a change-addressed min-ADA output (reading permutation from the inline datum for v16 and from the withdraw-0 redeemer for pre-v16), and leave pre-v16 spends on `V15_NFT_TX_HASH:0` + `scrolls_cardano.sign`. Upgrade `CharmsApply` to check `ecrecover` against `ETH_VERIFIER_ADDR` over `keccak256(domain || chainId || charmsProxy || SpellCodec.publicValues(PROGRAM_VKEY, cbor) || keccak256(falconProof))` using the 65-byte ECDSA prefix and enforcing `falconProof.length == 1280` (keeping `MAX_PUBLIC_VALUES = 96 KiB`), and upgrade `Charms.setMetadata` to accept `METADATA_SIGNER_V16` via `ecrecover` alongside legacy `metadataSigner` (preserving `CharmsAuth`'s non-zero `metadataSigner()` check). Do not broadcast.
- **Test scenarios:** AE1, AE5, AE6, AE7, AE8, AE9. Flipped signature byte fails on every chain. Non-final Bitcoin tx or wrong header time fails `setMetadata`. Spending an E2 Ethereum output extracts the carried 1280-byte Falcon-1024 proof and passes recursive verification in the spell-checker guest. Version-15 Groth16 vector still passes its existing test and is rejected as v16.
- **Verification:** Workspace `cargo test`, `forge test`. No mainnet submit.

### U4. Docs and runbook

- **Goal:** Docs and deploy runbook match this plan.
- **Requirements:** R5, R6, R7
- **Dependencies:** U1, U2, U3
- **Files:** `CLAUDE.md`, `README.md`, `scrolls/BITCOIN-V16.md`
- **Approach:** Document the component disposition table, per-chain verification, nonce encoding, client library shape, and ordered runbook:
  1. Upgrade ledger `thdmq-qqaaa-aaaay-aae4a-cai` in place if needed (never reinstall ledger).
  2. Fresh install or reinstall teeVM `tacke-5iaaa-aaaay-aae4q-cai` on confidential subnet `re2t4-faa75-v3vhk-kdmdr-uyrkl-aik2l-ixd6u-p3fyr-zlfkc-6c5af-zae` (do not upgrade pre-nonce/pre-hedge teeVM in place).
  3. Provision hedge secret S (`provisioning_key` -> `provision` -> `hedge_status`).
  4. `deploy` the spell-checker guest (gzipped if >2 MiB raw, <=10 MiB decompressed) -> `SPELL_CHECKER_VK`.
  5. Call `public_keys(SPELL_CHECKER_VK, [0u8; 32], [Falcon_1024])` -> record 1793-byte `V16_FALCON_PUBKEY`.
  6. Compile the shared BTC/LTC Scrolls guest with `V16_FALCON_PUBKEY` pinned -> `deploy` -> record `SCROLLS_VK`, and compute `V16_SPELL_VK` (`SHA-256(V16_FALCON_PUBKEY || SCROLLS_VK)` under T2, or `SHA-256(V16_FALCON_PUBKEY)` without T2).
  7. Compile the Cardano verifier guest (embedding existing immutable `CHARMS_APP_PROXY_SCRIPT`), Ethereum verifier guest, and metadata guest with `V16_FALCON_PUBKEY` and `V16_SPELL_VK` pinned -> `deploy` each -> record their fixed-nonce (`[0u8; 32]`) public keys via `public_keys`: `CARDANO_VERIFIER_VKEY` (`Ed25519`, giving `CARDANO_VERIFIER_VKEY_HASH = Blake2b-224(CARDANO_VERIFIER_VKEY)`), `ETH_VERIFIER_ADDR` (`Ecdsa_Secp256k1`), and `METADATA_SIGNER_V16` (`Ecdsa_Secp256k1`).
  8. Parameterize `V16_CARDANO_WITHDRAW_SCRIPT` with `CARDANO_VERIFIER_VKEY_HASH` (leaving `CHARMS_APP_PROXY_SCRIPT` untouched), register its stake credential for 0-ADA withdrawals, and publish it as the reference script on a Cardano UTXO (`V16_NFT_TX_HASH:vout`) holding the `"v16"` protocol-version NFT `(PROTOCOL_VERSION_NFT_POLICY_ID, 0x000de140 || b"v16")` (`1775920b...`).
  9. Paste keys and `V16_CARDANO_WITHDRAW_SCRIPT_HASH` / `V16_NFT_TX_HASH:vout` into `charms`, `CharmsApply`, and `Charms.setMetadata`; `upgradeToAndCall` the Ethereum proxy.
  10. Do not upgrade `scrolls_bitcoin` or `scrolls_litecoin` for v16. Do not describe `teevm.run` as a service.
- **Test scenarios:** None. Prose.
- **Verification:** Search for old SP1 key `0x00764be8...` in docs finds it only as the replaced key.

## Verification Contract

Implementation pull requests run `cargo test` for the workspace and guests, the Wasm module/component and WASI CLI builds of `charms`, PocketIC tests against teeVM `aa398dd8`, `libbitcoinconsensus` spend checks for the Scrolls guest, and `forge test`. This pull request is the design document only.

## Definition of Done

- U1 through U4 are landed.
- AE1 through AE9 pass.
- Versions 0 through 15 still verify in the spell-checker guest. Version 16 does not accept the unpublished SP1 key.
- No implementation diff deploys a canister or contract, commits a secret, or guesses a mainnet key.
- The runbook is written and unrun unless executed by the operator outside these pull requests.

## Conflicts and Trade-offs Recorded (Not Silently Overridden)

- **Q1–Q3 replaced explicitly:** Falcon-1024 (1280 B sig, 1793 B pubkey) replaces BIP-340 Schnorr.
- **Q11 superseded by Q14 = C1 (Cardano):** Q11's "no required signer" assumed Plutus V3's native BIP-340 builtin; Plutus V3 cannot verify Falcon-1024 natively. C1 uses a teeVM `Ed25519` verifier guest + `extra_signatories` (eliminating `scrolls_cardano.sign` for v16 and keeping spell proofs strictly Falcon-1024).
- **Q15 = E2 (Ethereum):** On-chain verification uses `ecrecover` (~3k gas) against the Ethereum verifier teeVM guest rather than pure-Yul Falcon-1024 (E1), trading classical secp256k1 on-chain gating (same curve Ethereum L1 uses) + one fast teeVM `run` for ~500x–1000x lower gas, unchanged `MAX_PUBLIC_VALUES = 96 KiB`, and no custom lattice Solidity audit, while carrying the 1280-byte Falcon-1024 proof on chain for recursive verification.
- **Creation-time `tx.scrolls` enforcement (open Q16):** Requires teeVM dependencies T1 (attested `public_keys`) and T2 (host-supplied `TEEVM_VK` to break the `SPELL_CHECKER_VK <-> SCROLLS_VK` hash cycle), or IC state-tree BLS12-381 verification in the guest.
- **Q10 & Q13:** Pre-v16 Scrolls canister outputs stay on the pre-v16 spend path (a v16 spell cannot spend them); `certify_final` stays off v16.
- **teeVM upgrade:** In-place upgrade from pre-nonce/pre-hedge teeVM is unsupported; fresh install or reinstall + S provisioning is required.

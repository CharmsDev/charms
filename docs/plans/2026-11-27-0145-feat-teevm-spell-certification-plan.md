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

- **Objective:** A version-16 spell is accepted when the pinned teeVM module signed its statement with both ECDSA and Schnorr, and a spell from version 15 or earlier still verifies under the SP1 key it verifies under today. A version-16 Bitcoin or Litecoin spell does not ask Scrolls to derive an address or sign a spend. A version-16 Cardano spell is not certified by a proof check inside `scrolls_cardano`.
- **Means:** One WASI program runs on teeVM. The version-16 proof is the ECDSA signature and the BIP-340 signature over teeVM's domain-separated statement `m`, which commits to that program's stdout. (KTD1, KTD2, KTD3, KTD7)
- **Authority:** The assignment's version gate, then the teeVM canister API as implemented in `teevm/teevm`, then this plan. `teevm/teevm.run` has no API.
- **Stop conditions:** Stop the guest work if a representative spell does not fit teeVM's current instruction, memory, stdout, and ingress caps and Ivan has not accepted a new teeVM build (Q4). Stop the mainnet pin and the Ethereum upgrade until Ivan answers the questions that are still open. Version 16 stays version 16.
- **Execution:** Code follows in later pull requests. This pull request is the plan. Ivan's assistant deploys the guest module, upgrades Scrolls canisters, and upgrades the Ethereum implementation. Those deploys are not part of implementation pull requests.
- **Who ships:** An implementer lands the code against the defaults here. Ivan's assistant runs the runbook and fills in the production key.

## Product Contract

### Summary

Version 16 spell proving moves from SP1 Groth16 to one WASI program that teeVM runs and signs. The version-16 proof is two signatures, ECDSA secp256k1 and Schnorr BIP-340, each over its own 32-byte statement `m`. `m` commits to the program's stdout. Versions 0 through 15 keep today's Groth16 verification, and they keep today's Scrolls paths. A version-16 Bitcoin or Litecoin spell does not ask Scrolls for an address or a spend signature. A version-16 Cardano spell is certified by those teeVM signatures in the inline datum. `scrolls_cardano` does not verify that proof. Bitcoin, Litecoin, Cardano, and Ethereum keep their current containers for the spell and the proof.

### Problem Frame

Charms now proves a spell twice. `charms-spell-checker` checks the spell inside SP1 and commits the public values. `charms-proof-wrapper` verifies that compressed proof and commits the same bytes as a Groth16 proof that Bitcoin, Litecoin, Cardano, Ethereum, and the Scrolls canisters can check. teeVM signs a domain-separated digest of one WASI module's stdout with a key bound to that module. It does not produce a Groth16 proof, and it does not verify an inner proof. The wrapper step has nothing left to wrap.

Version 16 is the current protocol version (`CURRENT_VERSION` in `charms-client/src/lib.rs`). It is the version this guest already commits. The Ethereum proxy `0x7f7ab9224782dE7a20e89E6fc0DE52Ff6b48d8f0` is the mainnet host named by `ETHEREUM_FINALITY` and by `scrolls/BITCOIN-V16.md`. Ivan says version 16 has not been released, so no published verification key for it exists. The teeVM check replaces the unpublished in-tree SP1 key in place.

### Key Decisions

- One `run` returns both version-16 signatures. Governs R4. `schemes` is `Ecdsa_Secp256k1` then `Schnorr_Secp256k1`, and `signatures` follow that order. Each signature is over `signing::statement` for that scheme, not over the raw stdout. `public_keys` returns the stored keys in the order named. An empty scheme list is rejected and is not charged. The guest still reads those keys from stdin. The principal that seals the private input is the principal that calls `run`. teeVM does not meter Wasmi fuel. A run is limited by the 40 billion instruction message, 64 MiB of memory, and 1 MiB of stdout.
- Version 16 is the teeVM spell version. Governs R3. Versions 0 through 15 keep one frozen SP1 key each, as `docs/solutions/architecture-patterns/one-spell-version-one-verification-key.md` requires. Ivan answered the release question: version 16 has not been released, and no published verification key for it exists. The teeVM check replaces `SPELL_VK` `0x00764be83874ba96706a4134fc8c09ccc40f60a2988a6106f9a9134b1acfa4e9` in place. `CURRENT_VERSION` stays 16. This is not a new spell version, and version 16 does not also accept that SP1 key.
- Version 16 drops Bitcoin and Litecoin Scrolls address generation and spend-signing. Governs R8. The teeVM certificate on the spell is the authorization those canisters used to enforce before they would sign. Older versions keep `addresses` and `sign_and_submit`.
- Version 16 does not verify a spell proof inside `scrolls_cardano`. Governs R9. The teeVM certificate in the inline datum is the certification. The canister's Ed25519 co-sign stays, because it also satisfies the withdraw script and carries the input permutation. It is not removed. Mithril finality stays. There is no Cardano address-generation method to remove.

### Requirements

- R1. One program, compiled to a WASI preview 1 command module (`wasm32-wasip1`), is deployed to teeVM and replaces both `charms-spell-checker` and `charms-proof-wrapper` on the prove path.
- R2. That program reads the private spell input on stdin, checks the spell, and prints the version-16 public values on stdout.
- R3. A version-16 spell verifies under the pinned teeVM ECDSA key and the pinned teeVM Schnorr key. Each check uses that scheme's `m`, and both values of `m` commit to the same stdout. A spell of version 0 through 15 verifies under today's SP1 Groth16 check and frozen key.
- R4. Bitcoin, Litecoin, Cardano, and Ethereum keep their current spell containers. For version 16, the proof bytes are the two teeVM signatures.
- R5. Each verifier pins the module's Schnorr public key, its ECDSA public key, and its BLAKE3 hash. Neither key is compiled into the guest. The version-16 statement commits both keys: 32-byte Schnorr, then 33-byte ECDSA.
- R6. The prover, client, CLI, Scrolls canisters, Ethereum contracts, tests, and docs change as the units below say. teeVM canister deploys, Scrolls canister upgrades, and the Ethereum mainnet upgrade are a runbook for Ivan's assistant.
- R7. The design uses only behavior present in `teevm/teevm` and `teevm/teevm.run`. `teevm.run` contributes no API.
- R8. A version-16 Bitcoin or Litecoin spell does not call `addresses` and does not ask `sign_and_submit` to sign a spend of an output that spell created. Versions 0 through 15 keep that Scrolls path.
- R9. For a version-16 Cardano transaction, `scrolls_cardano` does not call `extract_and_verify_spell`. The client and the guest check the teeVM certificate in the inline datum. Versions 0 through 15 still verify the Groth16 proof inside `sign` and `certify_final`.

### Actors

- A1. A prover operator, who calls teeVM `prepare` and `run`.
- A2. A verifier: `charms-client`, a Scrolls canister, or `CharmsApply` on Ethereum.
- A3. Ivan's assistant, who deploys the module, upgrades canisters, and upgrades the Ethereum implementation.

### Key Flows

- F1. Prove a version-16 spell.
  - **Trigger:** `spell prove` or `POST /spells/prove` for a version-16 spell.
  - **Actors:** A1
  - **Steps:** Build `SpellProverInput`. Do not call `addresses` when the spell version is 16 and the chain is Bitcoin or Litecoin. Call teeVM `prepare` once, then `run` once with `schemes` `[Ecdsa_Secp256k1, Schnorr_Secp256k1]`. Embed `signatures` in that order as the proof.
  - **Covered by:** R1, R2, R4, R8
- F2. Verify a spell pulled from a transaction.
  - **Trigger:** `extract_and_verify_spell`, a later spell's `is_correct`, or `CharmsApply.applySpell`.
  - **Actors:** A2
  - **Steps:** Read the spell version. Version 16 rebuilds the public values and checks both signatures. An older version uses `verify_snark_proof` unchanged.
  - **Covered by:** R3, R4
- F3. Spend a version-16 Bitcoin or Litecoin output.
  - **Trigger:** A wallet spends an output a version-16 spell created.
  - **Actors:** A1
  - **Steps:** The wallet signs the input with its own key and broadcasts. It does not call `sign_and_submit`. The next spell accepts the spent output when the creating transaction's teeVM certificate verifies.
  - **Covered by:** R8

### Acceptance Examples

- AE1. A version-16 Bitcoin spell verifies. Covers R3, R4.
  - **Given:** an `OP_RETURN` whose payload is CBOR of a version-16 spell, with `ins` and `coins` absent, and a 128-byte proof (ECDSA signature, then Schnorr signature).
  - **When:** verification copies the transaction's inputs and coin amounts back onto the spell.
  - **Then:** both signatures verify over their scheme's `m`, rebuilt from the pinned module VK, the hex of the stdout, and that stdout. The stdout is CBOR of `(Schnorr key, ECDSA key, module VK, filled spell)`. The spell is returned.
- AE2. A version-15 spell still verifies. Covers R3.
  - **Given:** a transaction carrying a version-15 Groth16 proof under `V15_SPELL_VK`.
  - **When:** a version-16 verifier extracts it.
  - **Then:** `verify_snark_proof` accepts it, and neither version-16 teeVM key is consulted.
- AE3. An Ethereum native spell stays proof-free. Covers R4.
  - **Given:** a version-16 Ethereum spell that `native_spell` accepts, with an empty proof.
  - **When:** the client and `CharmsApply` see it.
  - **Then:** both accept it and neither checks a signature.
- AE4. A failed Bitcoin proof still hides the charms. Covers R3.
  - **Given:** a Bitcoin transaction whose version-16 ECDSA signature or Schnorr signature does not verify.
  - **When:** a later spell takes it as a previous transaction.
  - **Then:** `virtual_spell` yields an empty spell with that transaction's inputs and no outputs. An Ethereum failure still returns the extract error.
- AE5. A version-16 Bitcoin or Litecoin prove does not ask Scrolls for an address. Covers R8.
  - **Given:** a version-16 spell on Bitcoin or Litecoin, including one that lists `tx.scrolls`.
  - **When:** `spell prove` runs.
  - **Then:** it does not call `addresses`. A non-empty `tx.scrolls`, or a SCROLL-tagged output, fails the spell check. A version-15 spell on the same chain still calls `addresses` and still verifies `SignedScrollOutputs` under that chain's Scrolls Schnorr key.
- AE6. A version-16 Cardano spell is certified without a canister proof check. Covers R4, R9.
  - **Given:** a Cardano transaction whose inline datum is CBOR of a version-16 spell and the 128-byte teeVM certificate, and whose body still lists the Scrolls vkey and the withdraw-0 permutation.
  - **When:** the client extracts it, and when `scrolls_cardano.sign` is asked to co-sign it.
  - **Then:** the client accepts both teeVM signatures over their scheme's `m` for that stdout. `sign` adds the Ed25519 witness and does not call `extract_and_verify_spell`. A version-15 transaction on the same canister still fails `sign` when its Groth16 proof is bad.

### Success Criteria

- A reviewer can point at one WASI entry point, the two version-16 signature checks, and one unchanged Groth16 path for older versions.
- `cargo test` covers AE1 through AE6, and `forge test` covers the Ethereum signature checks and the native empty-proof path.
- No implementation pull request deploys a canister or an Ethereum contract.

### Scope Boundaries

In scope: the guest, the version gate, the two-signature certificate, skipping Bitcoin and Litecoin Scrolls address generation and spend-signing for version 16, skipping the Cardano canister's spell-proof check for version 16, the prover and CLI, the Ethereum verifier source, tests, and the doc updates in the units below.

Out of scope: a second teeVM canister, Falcon-1024, a new Plutus proof checker, changing versions 0 through 15, deleting Scrolls canisters, removing Cardano `sign`, `certify_final`, the withdraw-0 permutation, or `fee_address`, changing `scrolls_ethereum` or `charms_metadata`, and anything in `teevm/teevm.run` beyond recording that the repository has no API. Canister upgrades and the Ethereum mainnet upgrade stay in the runbook.

#### Deferred to Follow-Up Work

- Running the runbook: `deploy` of the guest wasm, writing both returned keys into the client and the new `CharmsApply`, upgrading `scrolls_cardano` so a version-16 `sign` does not verify the proof, and `upgradeToAndCall` on the Ethereum proxy.
- A teeVM build that raises the instruction limit, stdout, or ingress, if Q4 says one is allowed and the guest does not fit.

### Assumptions

- The prover calls the teeVM canister `tacke-5iaaa-aaaay-aae4q-cai` on subnet `re2t4-faa75-v3vhk-kdmdr-uyrkl-aik2l-ixd6u-p3fyr-zlfkc-6c5af-zae`. The ledger beside it is `thdmq-qqaaa-aaaay-aae4a-cai`. The methods below are `teevm/teevm` main `8508cd9b58348c54d3090a8daf939dbb32b019a4`. `teevm/teevm.run` main is still the one-line README at `3f27733fbc20d61b182fe4b139bd2bef463a5988`. The runbook stops teeVM, upgrades the ledger, then upgrades teeVM, and keeps stable memory. This plan does not treat that upgrade as already done. A canister already installed keeps the previous charge until that upgrade.
- `run` is always given `public_input` equal to the lowercase hex of the stdout the guest must print, with no `0x` prefix. teeVM hashes that text as given and does not normalize case. It rejects any other stdout with `PublicInputMismatch` and returns no signatures. Verifiers rebuild `m` from that same text.
- This repo has no Plutus script that checks a spell proof. The builder lists the Scrolls vkey as a required signer, and `sign` adds the matching witness only after `verify_tx`. Version 16 stops that proof check. It does not add a Plutus checker.
- Mock mode does not call teeVM. A mock proof must not verify under either pinned key when mock mode is off.
- The production Schnorr and ECDSA keys are unknown until `deploy` returns them. Tests use keys generated the way `teevm` `signing.rs` derives a test key. They do not embed a guessed mainnet key.
- A version-16 proof is 128 bytes: the 64-byte ECDSA signature, then the 64-byte BIP-340 signature. One `run` returns them in the order of `schemes`. They are not over the raw stdout. Each is over `signing::statement` for its scheme.

### Open questions for Ivan

Question 1 is closed. [teevm/teevm#21](https://github.com/teevm/teevm/pull/21) merged, and later main keeps the same shape. `run` takes `schemes` and returns `signatures` in that order, from one guest execution, with `committed` equal to stdout. The version-16 call names `Ecdsa_Secp256k1` then `Schnorr_Secp256k1`, and the proof is those 128 bytes. `public_keys` returns the stored keys in the requested order. The guest still reads both signing keys from stdin. [teevm/teevm#22](https://github.com/teevm/teevm/pull/22) rejects an empty `schemes` list before any work and does not charge it. [teevm/teevm#23](https://github.com/teevm/teevm/pull/23) and [teevm/teevm#24](https://github.com/teevm/teevm/pull/24) removed Wasmi fuel metering. [teevm/teevm#26](https://github.com/teevm/teevm/pull/26) is on main `8508cd9b58348c54d3090a8daf939dbb32b019a4`: the signatures cover `m`, not the raw stdout, and the HPKE info includes the caller principal. [teevm/teevm#25](https://github.com/teevm/teevm/pull/25) bumped crates and did not change the API, the caps, the prices, or the canister ids.

Question 2 is closed. Ivan said version 16 has not been released, so no published verification key for it exists. The teeVM check replaces that unpublished SP1 key in place. It is not a new spell version. The questions below stay open, and they keep their numbers.

3. `ecrecover` does not hash its input. It takes a caller-supplied 32-byte digest. teeVM's ECDSA half signs SHA-256(`m`), where `m` is the 32-byte `signing::statement` for `ecdsa-secp256k1`. That digest is not SHA-256 of the stdout and it is not `m` itself. The address `ecrecover` returns is the last 20 bytes of keccak256 of the recovered uncompressed key. The signature is 64 bytes, `r || s`, low-S, with no recovery id, so the contract tries recovery ids 27 and 28 and compares that address with the address of the pinned 33-byte compressed key. BIP-340 checks the Schnorr `m` as its message and does not hash `m` again. `PROGRAM_VKEY` stays the Schnorr key. Should `CharmsApply` use `ecrecover` this way for the ECDSA half, or custom Solidity for both signatures?
4. teeVM no longer meters Wasmi fuel (`consume_fuel(false)`). One run is bounded by the ICP message, 40 billion instructions counted by `performance_counter(0)` after the charge reply, including compilation. Memory stays 64 MiB and stdout stays 1 MiB, which leaves room for the signatures in the 2 MiB response. A `run` request must fit in a 2 MiB ingress message, and `public_input` is hex, so it is twice the statement. The certificate is that one run. If the WASI guest cannot re-check an older Groth16 proof and run app contracts inside those caps, only a new teeVM build can raise them. Is a new teeVM build available, or must the guest fit the current caps?
5. The `teevm/teevm.run` repository on main contains only the line "teeVM website (teevm.run)". This plan does not use it. Is a deployment or certificate flow planned there that is not in the repository yet?
6. One `run` produces the certificate. Before the guest, teeVM charges the reservation, $10.10: the $0.10 base plus `ceil(instructions × 25,000 / 1,000,000)` microcents at 40 billion instructions. When the guest returns, the unused part is credited back. A trap or the instruction limit keeps the whole reservation. The ledger refuses the reservation when it would leave the balance below zero, and then the module is not loaded. `prepare` and `public_keys` are $0.01 each, and `public_keys` charges that once for the whole list. Anonymous callers are refused. The principal that seals the private input must be the principal that calls `run`. Which principal pays for Charms proving, and where do its credits come from?
7. teeVM controllers can upgrade the canister, and a signature attests that canister's code. Who may control `tacke-5iaaa-aaaay-aae4q-cai` for Charms, and is that trust accepted for version 16?
8. teeVM's certificate commits to the spell statement. It does not sign a Bitcoin or Litecoin sighash, so the certificate is not a P2WPKH witness. This plan has the user's own key spend a version-16 output, and leaves `sign_and_submit` for outputs an older spell locked to a Scrolls key. Is that the split you want?
9. `sign_and_submit` rejects a spend whose fee output is below the canister's `check_fee`. A version-16 transaction never reaches that check. The prove builder can still add a fee output, and a hand-built transaction can leave it out. Where is the version-16 Charms fee enforced?
10. A version-16 spell that spends a pre-v16 Scrolls UTXO still needs the old canister to sign that input, including Bitcoin's `v14_sign_inputs` delegation to `lmbwh-3qaaa-aaaak-qunha-cai`. Does that path stay?
11. `scrolls_cardano` has no `addresses` method. `sign` on `tty7k-waaaa-aaaak-qvngq-cai` still co-signs, because `from_spell` lists `SCROLLS_VKEY_HASH` and a withdraw-0 whose script only checks that key, and because `extract_input_permutation` reads the input order from that redeemer. This plan removes the proof check inside `sign` and leaves the co-sign. Should version 16 also drop the required signer, the withdraw-0, and the call to `sign`? If yes, where does the input permutation go?
12. `verify_tx` also requires a fee output at `spell.tx.outs.len()` paid to `config.fee_address`. That check is not the spell proof. If version 16 still calls `sign`, the fee check stays. If Q11 drops `sign`, where is the Cardano fee enforced?
13. `certify_final` verifies the spell, then checks Mithril, then signs the tx-body hash under the `FINALITY` path. The client checks that signature in `proven_final` and does not call the canister. This plan skips only the spell check for version 16 and keeps the Mithril signature. Is that the finality path you want?

The code defaults stand until Ivan overrides them. The mainnet pin, the canister upgrades, and the Ethereum upgrade wait for the questions that are still open. Question 1 is settled by the merged teeVM API: one `run` returns both signatures in scheme order. Version 16 is settled: the teeVM check replaces the unpublished SP1 key in place. Q3 chooses `ecrecover` or custom Solidity for the ECDSA half. Q4 stops the guest if it does not fit the 40 billion instruction message, 64 MiB, or 1 MiB of stdout, and no new teeVM build is allowed. Q8 and Q10 change which spends still call a Scrolls canister. Q9 and Q12 change fee enforcement. Q11 changes whether a version-16 Cardano transaction still needs `sign`.

### Sources

- teeVM API and trust: `teevm/teevm` `README.md`, `DESIGN.md`, `src/teevm/teevm.did`, `src/teevm/src/lib.rs` (`run` calls `signing::statement`), `src/teevm/src/signing.rs`, `src/teevm/src/guest/mod.rs` (`consume_fuel(false)`, `STDOUT_LIMIT`, `GUEST_MEMORY_LIMIT`). Main `8508cd9b58348c54d3090a8daf939dbb32b019a4`.
- teeVM website repo: `teevm/teevm.run` `README.md` is the single file on main `3f27733fbc20d61b182fe4b139bd2bef463a5988`. It has no deploy or certificate flow.
- Checker and wrapper: `charms-spell-checker/src/lib.rs`, `charms-proof-wrapper/src/lib.rs`.
- Version gate and public values: `charms-client/src/tx.rs` (`spell_vk`, `to_serialized_pv`, `verify_snark_proof`), `charms-client/src/lib.rs` (`CURRENT_VERSION`, `SpellProverInput`, `is_correct`).
- Embedding: `src/tx/bitcoin_tx.rs`, `charms-client/src/bitcoin_tx.rs`, `charms-client/src/litecoin_tx.rs`, `src/tx/cardano_tx/mod.rs`, `charms-client/src/cardano_tx.rs`, `charms-client/src/ethereum_tx.rs` (`ENVELOPE_PREFIX` is `CHET`).
- Scrolls: `src/tx/scrolls_bitcoin.rs`, `src/spell/prove_spell_tx.rs`, `scrolls/src/scrolls_bitcoin/src/lib.rs`, `scrolls/src/scrolls_litecoin/src/lib.rs`, `scrolls/src/scrolls-api/src/lib.rs`, `scrolls/src/scrolls_cardano/src/lib.rs`, `scrolls/src/scrolls_cardano/scrolls_cardano.did`.
- Ethereum check: `ethereum/src/CharmsApply.sol`, `ethereum/src/libraries/SpellCodec.sol`.
- One key per version, and host Ethereum decode stays out of the guest: `docs/solutions/architecture-patterns/one-spell-version-one-verification-key.md`, `docs/solutions/architecture-patterns/ethereum-host-spell-stays-out-of-the-guest.md`.
- Protocol spec for the current Groth16 layout: `CHIPs/CHIP-0020/README.md`.

## Planning Contract

### Key Technical Decisions

- KTD1. The prove path has one guest. `charms-proof-wrapper` verifies the checker's compressed SP1 proof and commits the same bytes (`charms-proof-wrapper/src/lib.rs`). teeVM has no inner-proof API. The WASI program is the checker, and the wrapper leaves the prove path. Governs R1.
- KTD2. Version 16 verification checks both teeVM signatures over their scheme's `m`. The stdout is still the version-16 CBOR statement, and `m` commits to it. Versions 0 through 15 stay on `verify_snark_proof`, including their vk-root and gnark layout. `spell_vk` for `CURRENT_VERSION` already returns the caller-supplied key. That 32-byte key is the Schnorr public key. Governs R3.
- KTD3. The certificate is both algorithms, because that is the constraint for version 16. One `run` names `Ecdsa_Secp256k1` then `Schnorr_Secp256k1`. The proof is 128 bytes in that order: the 64-byte ECDSA signature, then the 64-byte BIP-340 signature. Each scheme signs its own `m` from `signing::statement`. ECDSA's prehash API then signs SHA-256(`m`). BIP-340 signs `m` and does not hash it again. `PROGRAM_VKEY` stays the Schnorr key. The 33-byte compressed ECDSA key and the 32-byte module VK are pinned beside it in each verifier, and all three are inside the stdout. Ethereum may check the ECDSA half with `ecrecover` over SHA-256(`m`), trying both recovery ids, or with custom Solidity. Q3 is that choice. BIP-340 is not an `ecrecover` check. Ed25519 and Falcon-1024 are on the canister and are not part of the certificate. Governs R4, R5.
- KTD4. Versions 0 through 15 keep today's `to_serialized_pv`. Version 15 is CBOR of `([u8; 32], NormalizedSpell)`. Version 16 is CBOR of `([u8; 32], [u8; 33], [u8; 32], NormalizedSpell)`: the Schnorr key, the compressed ECDSA key, the module VK, then the spell, with inputs and coins filled. Bitcoin, Litecoin, and Cardano still clear `ins` and `coins` before embedding (`src/spell/prove.rs` `clear_inputs_and_coins`) and copy them back before the check. Ethereum still stores the full spell, including inputs, in `EthereumTx.spell`. Governs R2, R4, R5.
- KTD5. What is pinned, in the client and in `CharmsApply`, is the Schnorr public key and the ECDSA public key from `deploy`, plus the module VK, which is BLAKE3 of the wasm bytes. Those keys are not bytes of the guest module. `deploy` returns `public_keys` as `{scheme, public_key}` records in `SignatureScheme::ALL` order. `public_keys` returns the stored blobs in the order of `schemes`. `RunResponse` is `signatures` and `committed`. Verifiers recompute `committed` with the pinned signing keys and the pinned module VK, rebuild each `m` with that same module VK, and check the matching signature. The module hash is both a field of the stdout and an input to `m`. Governs R5.
- KTD6. The Ethereum proxy address stays `0x7f7ab9224782dE7a20e89E6fc0DE52Ff6b48d8f0`. `PROGRAM_VKEY` and `VERIFIER` are immutable on `CharmsApply`, so both checks are a new implementation and `upgradeToAndCall` on that proxy. A new proxy would change `ETHEREUM_FINALITY.charms` and force another guest build (`one-spell-version-one-verification-key.md`). Native and placeholder spells keep an empty proof. Governs R4, R6.
- KTD7. Version 16 on Bitcoin and Litecoin does not create or spend a Scrolls address. The teeVM certificate replaces that trust. It is not a P2WPKH witness. Governs R8. The concrete paths are below.
- KTD8. Version 16 on Cardano does not verify the spell proof inside `scrolls_cardano`. The same certificate, in the existing inline datum, is what the client and the guest check. The co-sign stays. Governs R9. The concrete paths are below.

### High-Level Technical Design

```mermaid
sequenceDiagram
    participant Prover
    participant teeVM
    participant Chain
    participant Verifier
    Prover->>teeVM: prepare once
    Prover->>teeVM: run schemes Ecdsa_Secp256k1, Schnorr_Secp256k1
    teeVM-->>Prover: signatures in that order, committed = stdout
    Prover->>Chain: same container as today, proof = both signatures
    Verifier->>Chain: read spell version and proof
    alt version 16
        Verifier->>Verifier: rebuild each m and check ECDSA and BIP-340
    else version 0 through 15
        Verifier->>Verifier: verify_snark_proof, frozen key
    end
```

The guest's `_start` reads CBOR `SpellProverInput` from stdin and calls `is_correct`. On success it writes the version-16 statement to stdout and exits 0. Any failed check is a non-zero exit. teeVM then returns `GuestFailed` and does not sign.

The guest does not contain the Schnorr key or the ECDSA key. teeVM's host gives it stdin, an empty environment, and `argv` of `guest` plus the hex public input (`src/teevm/src/guest/wasi.rs`: "There is no filesystem, network, or environment"). `environ_sizes_get` returns zero. There is no import that returns the module's public keys, and this plan does not add one. `public_keys` returns those keys to the prover. It does not pass them into the guest. `deploy` derives them from the module's BLAKE3 hash, so pasting a returned key into the wasm and deploying again would mint a different key. `SpellProverInput` already carries `self_spell_vk` on stdin. It gains `self_spell_ecdsa_vk`, the 33-byte compressed key, and `self_module_vk`, the 32-byte BLAKE3 module hash from `deploy`. The guest cannot compile that hash into the wasm: the hash is of those same bytes, so embedding it changes it. The host does not pass it in. The guest prints all three in the statement. `public_input` is the hex of that stdout, which is the check teeVM already performs against stdout. The signatures cover `m`, not the stdout bytes. A verifier rebuilds the stdout with the signing keys and the module VK it pins, then rebuilds each `m` with that same module VK. A prover who substitutes the ECDSA key or the module VK changes the stdout, and the pinned check fails. A previous version-16 spell is checked with those input values. The guest does not treat the key or module-hash bytes inside the previous statement as the trust root.

`is_correct` still runs app contracts through `AppRunner` (`charms-client/src/lib.rs`). That runner uses wasmi, so app wasm runs inside the guest, which itself runs inside teeVM's wasmi. The host store allows one instance. The nested runner is ordinary guest code, so that limit does not block it. teeVM does not meter Wasmi fuel. Whether the nested execution fits the 40 billion instruction message is Q4.

Previous transactions of version 16 are checked with both signature functions, rebuilding each `m` from `self_module_vk`. Previous transactions of version 0 through 15 are checked with the existing Groth16 code, compiled into the WASI module. A version-15 checker cannot check a version-16 certificate. Spending a version-16 output requires a version-16 spell.

### Bitcoin and Litecoin Scrolls at v16

What the canisters do today, and what version 16 stops calling. The canisters stay deployed. Versions 0 through 15 keep these calls.

Address generation, used while proving:

- `src/spell/prove_spell_tx.rs` calls `src/tx/scrolls_bitcoin.rs` `fill_scroll_outputs`.
- Bitcoin calls `addresses` on `rpgc6-oqaaa-aaaak-qy3uq-cai`. Litecoin calls `addresses` on `ya3wx-vqaaa-aaaak-qzmja-cai`.
- The result is a scriptPubKey map and a Schnorr signature over it. The prover writes the scripts into `tx.coins[i].dest`.
- The guest checks that signature under `SCROLLS_ADDRS_PUBKEY` or `SCROLLS_LITECOIN_ADDRS_PUBKEY` in `charms-client/src/bitcoin_tx.rs`.
- `spell check` does not call the canister. A version-16 spell with a non-empty `tx.scrolls`, or a SCROLL-tagged output, fails the check instead of waiting for a script map.

Spend-signing, used when a Scrolls-controlled output is spent:

- `scrolls_bitcoin.sign_and_submit` and `scrolls_litecoin.sign_and_submit` verify the spell, check the fee, then `sign_with_ecdsa` on the P2WPKH sighash and broadcast.
- Bitcoin also delegates `v14_sign_inputs` to `lmbwh-3qaaa-aaaak-qunha-cai`.
- The charms CLI has no `sign_and_submit` command. The HTTP path is `scrolls/src/scrolls-api` `sign`, which calls `sign_and_submit` on the Bitcoin canister. That handler also calls a canister method `address`. The current `scrolls_bitcoin.did` exposes `addresses`, not `address`.

Version 16 does not call `addresses` or `sign_and_submit` for an output that spell created. The user's own key spends that output. The next spell accepts it when the creating transaction's teeVM certificate verifies. Those signatures are over the spell statement. They are not a Bitcoin or Litecoin witness. Q8 and Q10 cover spends of outputs an older spell already locked to a canister key. Q9 covers the fee check that `sign_and_submit` performs today.

`scrolls_ethereum` and `charms_metadata` are not this path. They stay.

### Cardano Scrolls at v16

`scrolls_cardano` (`tty7k-waaaa-aaaak-qvngq-cai`) does not generate addresses. Its service is `sign`, `certify_final`, `vkey`, `finality_vkey`, `config`, and the cycle helpers. `config.fee_address` is a configured address. This plan does not remove it.

Proof verification that goes away for version 16:

- `sign` and `certify_final` both call `verify_tx`.
- `verify_tx` calls `extract_and_verify_spell` (`scrolls/src/scrolls_cardano/src/lib.rs`), unless the transaction is the CIP-68 reference-NFT mint bypass. That bypass never checks a spell. It stays.
- For a version-16 transaction the canister parses what it needs and does not verify the proof. A version-15 or earlier transaction still takes the current Groth16 check.

What the transaction uses instead:

- The same Plutus inline datum: CBOR of `(NormalizedSpell, Proof)`.
- `Proof` is the 128-byte teeVM certificate.
- `CardanoTx::extract_and_verify_spell` in `charms-client` checks that certificate after it restores inputs from the withdraw-0 permutation. The guest does the same for a previous Cardano spell. Neither asks the canister whether the proof was valid.
- This repo has no Plutus script that checks a spell proof. No new one is added.

Co-signing that does not go away:

- `src/tx/cardano_tx/mod.rs` `from_spell` adds `SCROLLS_VKEY_HASH` as a required signer and a withdraw-0 from `SCROLLS_WITHDRAW_SCRIPT_HASH`. The comment on that withdrawal says the validator only checks that the vkey is in the required signers. The redeemer bytes are the input permutation.
- `make_transactions` calls `sign`. `sign` signs the tx-body hash with the canister's Ed25519 key and appends the witness.
- That witness is how the current script accepts the transaction. The permutation is how the client recovers input order before it can check the teeVM certificate. Neither exists only as the proof check, so version 16 still calls `sign` and still builds the withdrawal. Q11 is the question of dropping them anyway.
- `verify_tx` also checks the fee output. That check stays while `sign` stays. Q12 applies only if Q11 drops `sign`.

Finality that stays:

- `certify_final` checks Mithril, then signs the tx-body hash on the `FINALITY` derivation path.
- The client stores that as `CardanoTx::WithFinalityProof` and checks it with `FINALITY_VKEY` in `proven_final`. The charms CLI in this repo does not call `certify_final`.
- Version 16 skips the spell check in front of the Mithril check. The finality signature stays. Q13 asks to confirm that split.
- `vkey` and `finality_vkey` stay. Older transactions and the finality verifier read them.

The current canister rejects a teeVM proof inside `extract_and_verify_spell`. A version-16 `sign` or `certify_final` works only after the runbook upgrades `scrolls_cardano` so those methods skip the proof check for version 16. The implementation pull request changes the canister source. It does not upgrade the deployed canister.

teeVM's WASI host provides stdin, stdout, arguments, clocks frozen at 0, and `random_get`. It accepts only `wasi_snapshot_preview1` imports, plus exports `_start` and `memory`. The guest must not import anything else. Ethereum raw-transaction decode stays in `src/ethereum_raw.rs` (`ethereum-host-spell-stays-out-of-the-guest.md`). The app runner keeps its own shim for app contracts and does not forward `clock_time_get` to teeVM.

### Risks and Dependencies

- The guest links `charms-client`, which links Bitcoin, Cardano, the Groth16 verifier, and `charms-app-runner`. teeVM rejects a module with a non-WASI import. `getrandom` and similar crates have to resolve to WASI or to pure Rust. This is the main porting risk for U1.
- The 40 billion instruction message, 64 MiB of memory, 1 MiB of stdout, and the 2 MiB ingress cap are constants of the current teeVM build (`guest/mod.rs`, `DESIGN.md`). A spell whose public values approach Ethereum's 96 KiB `MAX_PUBLIC_VALUES` becomes about 192 KiB of hex before the ciphertext is added. U1 measures a representative spell, including one that verifies an older Groth16 previous transaction, and stops if it does not fit.
- A signature attests the canister code. Controllers who can upgrade teeVM can change what a signature means. Q7 records that trust. It is not a mathematical proof, which `DESIGN.md` states.
- `scrolls_bitcoin`, `scrolls_litecoin`, `scrolls_cardano`, and `charms_metadata` call `extract_and_verify_spell`. Until the runbook upgrades them, a canister still running the old wasm rejects a version-16 certificate. Version 16 Bitcoin and Litecoin proving does not need `addresses` or `sign_and_submit` for a new output. Version 16 Cardano proving still calls `sign` for the witness, so that upgrade has to land before a version-16 Cardano spell can be co-signed. `scrolls_ethereum` certifies beacon finality. It does not verify spell proofs.
- Dropping `sign_and_submit` on Bitcoin and Litecoin also drops that canister's fee check for a version-16 transaction. Q9. The Cardano fee check stays with `sign` unless Q11 says otherwise.
- `CharmsApply` on the named proxy still calls `ISP1Verifier.verifyProof` until the runbook upgrades the implementation. Off-chain verifiers and the contract disagree during that window.

### Alternatives considered

- Keep the wrapper as a second teeVM module that signs the checker's signature. teeVM binds keys per module and signs that module's `m` only. Two modules would be two signatures and two pins, and the outer module would not be verifying an SP1 proof. KTD1 drops the wrapper.
- Put Groth16 and the teeVM certificate both on version 16, or move teeVM to a new spell version. The version-16 key note says one version verifies under one statement key. Ivan confirmed there is no published version-16 key, so KTD2 replaces `0x00764be8…fa4e9` in place and does not also accept it.
- Use only the Schnorr signature as the certificate. That was the earlier recommendation, because the committed statement had one 32-byte identity. Ivan required both signatures. KTD3 follows that. The ECDSA key is pinned beside the Schnorr key and is committed in the stdout. `ecrecover` can check the ECDSA half over SHA-256(`m`). Q3 chooses that or custom Solidity.
- Drop Cardano `sign` and the withdraw-0 because the script only checks the Scrolls vkey. The vkey requirement is the chain's stand-in for the canister proof check, but the same redeemer carries the input permutation the client needs before it can check the teeVM certificate. KTD8 leaves the co-sign in place. Q11 is the override.

Bake-off was skipped. The algorithm, the signed bytes, and the single module are specified by `signing.rs`, `to_serialized_pv`, and the teeVM `run` method. Comparing them needed that evidence, not a prototype.

## Implementation Units

### U1. WASI spell guest

- **Goal:** `charms-spell-checker` becomes the single WASI program teeVM can deploy, and the prove path no longer builds `charms-proof-wrapper`.
- **Requirements:** R1, R2
- **Dependencies:** none
- **Files:** `charms-spell-checker/src/lib.rs`, `charms-spell-checker/Cargo.toml`, `charms-spell-checker/Dockerfile`, `charms-spell-checker/check-guests.sh`, `.github/workflows/guests.yml`, `charms-proof-wrapper/`
- **Approach:**
  - Replace `sp1_zkvm::io::read_vec` and `commit_slice` with stdin and stdout. Stdin stays CBOR `SpellProverInput`, with `self_spell_ecdsa_vk: [u8; 33]` and `self_module_vk: [u8; 32]` beside `self_spell_vk`. Version-16 stdout is CBOR of `([u8; 32], [u8; 33], [u8; 32], NormalizedSpell)`.
  - `self_spell_vk` is the Schnorr public key. `self_spell_ecdsa_vk` is the compressed ECDSA key. `self_module_vk` is BLAKE3 of this wasm, copied from `deploy`. All three are printed. None is a constant in this crate. The guest uses `self_module_vk` when it rebuilds `m` for an earlier version-16 certificate.
  - Target `wasm32-wasip1`. The module must pass teeVM `validate`: WASI preview 1 imports only, `_start` with empty params and results, exported `memory`.
  - Leave `src/ethereum_raw.rs` in the root crate.
  - Stop compiling the wrapper into the prove path. Keep the crate only if an older test still builds the ELF. Prefer deleting it once those tests are gone.
  - Do not call mainnet `deploy` from this unit.
- **Patterns to follow:** `charms-spell-checker/src/lib.rs` `run`, and teeVM `guests/sha256-preimage` for the WASI shape (stdin in, stdout out).
- **Test scenarios:**
  - Happy path: a known-good `SpellProverInput` on stdin exits 0 and stdout equals the version-16 statement, including both signing keys and the module VK from that input.
  - Edge: stdout for a spell at the large end of current fixtures stays under 1 MiB, and hex of that stdout plus the ciphertext is noted against the 2 MiB ingress cap.
  - Error: `is_correct` returning false exits non-zero and writes nothing that a caller could treat as a signature.
  - Integration: the wasm imports are only `wasi_snapshot_preview1`, and a local wasmi run with clocks forced to 0 still accepts a spell whose apps do not read the outer clock.
  - Cap: stdout for those spells stays under 1 MiB. Do not record Wasmi fuel as the acceptance cap. teeVM sets `consume_fuel(false)`. The instruction budget is the ICP message's 40 billion, which a local wasm test cannot read. A `run` that hits that limit is observed in the runbook.
- **Verification:** The wasm builds with the repo toolchain, and `validate` would accept it. Stdout size is in the test output. Instruction fit is not claimed from a local fuel number.

### U2. Version-gated verification

- **Goal:** Every in-repo verifier checks both version-16 teeVM signatures and leaves older versions on Groth16.
- **Requirements:** R3, R4, R5
- **Dependencies:** U1
- **Files:** `charms-client/src/tx.rs`, `charms-client/src/bitcoin_tx.rs`, `charms-client/src/litecoin_tx.rs`, `charms-client/src/cardano_tx.rs`, `charms-client/src/ethereum_tx.rs`, `charms-client/src/lib.rs`, `charms-lib/src/lib.rs`, `scrolls/src/scrolls_bitcoin/src/lib.rs`, `scrolls/src/scrolls_litecoin/src/lib.rs`, `scrolls/src/scrolls_cardano/src/lib.rs`, `scrolls/src/charms_metadata/src/lib.rs`
- **Approach:**
  - In `finish_extract`, the Cardano extract path, and `EthereumTx::verify_proved_spell`, version 16 rebuilds the stdout with the pinned signing keys and the pinned module VK, rebuilds each `m` with that module VK, and checks the matching signature. The stdout is not taken from keys in an untrusted blob. Older versions call `verify_snark_proof` as they do now. The Cardano path still reads the input permutation from the withdraw-0 redeemer before that check.
  - Litecoin already delegates to the Bitcoin extract (`charms-client/src/litecoin_tx.rs`).
  - `SPELL_VK` in `charms-lib` is the Schnorr key the runbook will paste. The client also holds the 33-byte ECDSA key and the 32-byte module VK. The guest crate has none of those constants. Until that paste, tests pass explicit test keys. Do not present `0x00764be8…fa4e9` as a version-16 key after this unit.
  - `scrolls_cardano` `verify_tx` skips `extract_and_verify_spell` when the spell version is 16, on both `sign` and `certify_final`. It still checks the fee output, still adds the Ed25519 witness from `sign`, and still produces the Mithril finality signature. Older versions keep the current proof check. No new canister method. The deployed-canister upgrade is the runbook.
  - Bitcoin and Litecoin canisters are not changed to verify the teeVM certificate. Version 16 does not call them for a new output. Their existing `extract_and_verify_spell` stays for older spells and for Q10.
  - A failed version-16 check on Bitcoin or Litecoin still becomes an empty virtual spell. Ethereum still returns the error.
- **Patterns to follow:** `finish_extract` in `charms-client/src/bitcoin_tx.rs` and `spell_vk` in `charms-client/src/tx.rs`.
- **Test scenarios:**
  - Happy path: AE1 on a Bitcoin transaction, the same CBOR payload on a Litecoin transaction, and a Cardano inline datum of those same bytes.
  - Happy path: AE2 with an existing version-15 fixture.
  - Edge: a version-16 spell whose embedded form has `ins: None` fails the signature check if verification forgets to copy inputs back.
  - Error: a 128-byte certificate with either signature under a different key, a truncated certificate, and a version-16 Groth16 blob all fail when mock is false.
  - Error: AE4 for Bitcoin and for Ethereum.
  - Integration: `scrolls_bitcoin`, `scrolls_litecoin`, `scrolls_cardano`, and `charms_metadata` still call `extract_and_verify_spell` and reject the bad-proof fixture they already have.
- **Verification:** Client tests pass for versions 15 and 16 on each chain enum. Canister crates compile against the new client.

### U3. Prover and CLI

- **Goal:** `spell prove` and the prove server obtain both version-16 signatures from teeVM, and they stop asking Bitcoin and Litecoin Scrolls for a new address.
- **Requirements:** R4, R6, R8, R9
- **Dependencies:** U1, U2
- **Files:** `src/lib.rs`, `src/cli/mod.rs`, `src/cli/spell.rs`, `src/cli/server.rs`, `src/spell/prove.rs`, `src/spell/prove_spell_tx.rs`, `src/tx/scrolls_bitcoin.rs`, `src/tx/cardano_tx/mod.rs`, `charms-client/src/request.rs`
- **Approach:**
  - For a version-16 prove, call teeVM `prepare` once and `run` once, as in F1. `schemes` is `[Ecdsa_Secp256k1, Schnorr_Secp256k1]`, the Candid variants, not positional indexes. The private input is CBOR `SpellProverInput`, sealed with `envelope::seal` for the same principal that calls `run`. `signatures` come back in that order.
  - A version-16 Bitcoin or Litecoin spell does not call `fill_scroll_outputs`. A version-15 or earlier spell on those chains still does.
  - A version-16 Cardano spell still calls `sign` on `tty7k-waaaa-aaaak-qvngq-cai` so the witness and the withdraw-0 permutation are present. It does not call `sign` in order to have the canister verify the proof. The source change that skips the check is U2. This unit does not drop `disclosed_signer` or the withdrawal.
  - Keep `clear_inputs_and_coins` for Bitcoin, Litecoin, and Cardano. Ethereum keeps inputs in `EthereumTx.spell` and puts the signature in `EthereumTx.proof`. The `CHET` prefix stays.
  - `spell vk` prints the protocol version, the module BLAKE3, the Schnorr public key, and the ECDSA public key. The statement commits the Schnorr key first and the ECDSA key second.
  - `spell check` stays a local wasm run and does not call teeVM.
  - Mock prove does not call teeVM.
  - Drop `APP_SP1_PROVER`, `SPELL_SP1_PROVER`, and `NETWORK_PRIVATE_KEY` from the version-16 prove path. The client still verifies old Groth16 proofs, so the SP1 verifier stays in `charms-client`.
  - The canister URL and the caller identity are configuration for the operator. The unit does not hardcode a secret.
- **Patterns to follow:** `src/cli/server.rs` `prove_spell`, and the current `spell prove` flag set.
- **Test scenarios:**
  - Happy path: a mock version-16 prove returns a transaction whose proof verifies only with mock on.
  - Edge: an Ethereum native spell still gets an empty proof and does not call teeVM.
  - Error: a teeVM `PublicInputMismatch` or `GuestFailed` fails the prove command and writes no transaction.
  - Integration: `spell vk` output names version 16, a 32-byte module hash, a 32-byte Schnorr key, and a 33-byte ECDSA key.
  - Integration: AE5, a version-16 Bitcoin or Litecoin prove does not call `addresses`. A version-15 fixture still would.
  - Integration: AE6's builder still calls Cardano `sign` and still writes the withdraw-0 permutation.
- **Verification:** CLI tests cover mock prove, native Ethereum, and `spell vk`. A live teeVM call is the runbook, not this unit.

### U4. Ethereum verifier source

- **Goal:** `CharmsApply` can check both teeVM signatures over `SpellCodec.publicValues`, with no mainnet deploy in the pull request.
- **Requirements:** R4, R5, R6
- **Dependencies:** U2
- **Files:** `ethereum/src/CharmsApply.sol`, `ethereum/src/libraries/SpellCodec.sol`, `ethereum/src/interfaces/ISP1Verifier.sol`, `ethereum/script/Deploy.s.sol`, `ethereum/test/`
- **Approach:**
  - Check BIP-340 in Solidity over the Schnorr `m` (the 32-byte message, not hashed again), matching teeVM `verify` for `Schnorr_Secp256k1`. For the ECDSA half, match teeVM `verify` for `Ecdsa_Secp256k1`: SHA-256 of that scheme's `m`, low-S, 33-byte compressed key. `ecrecover` can do that half. It takes SHA-256(`m`) as its hash argument, tries recovery ids 27 and 28 on the 64-byte `r || s`, and the contract compares the returned address with the address of the pinned compressed key. The address is keccak256 of the uncompressed key; the message hash is not. BIP-340 does not go through `ecrecover`. Q3 can replace the ECDSA half with custom Solidity. Until Ivan answers, the test covers the `ecrecover` path, and a custom checker is the other documented option rather than a ban.
  - `applySpell` rebuilds the version-16 statement: Schnorr key, ECDSA key, module VK, spell CBOR. `PROGRAM_VKEY` is the Schnorr key. The ECDSA key and the module VK are immutables set with the new implementation. `SpellCodec.publicValues` for older versions stays the current encoding.
  - Leave the native and placeholder empty-proof branches. Leave `MAX_PUBLIC_VALUES` at 96 KiB.
  - `Deploy.s.sol` documents `upgradeToAndCall` onto the existing proxy and the new implementation's constructor args. It does not broadcast.
  - The SP1 verifier artifact stays in the repo for the version-15 test vector (`ethereum/test/Sp1Verifier.t.sol`).
- **Patterns to follow:** `CharmsApply.applySpell` and `SpellCodec.publicValues`.
- **Test scenarios:**
  - Happy path: a 128-byte certificate is accepted when each signature matches its `m`. Flipping one byte of the stdout, the module VK, or either signature is rejected. The ECDSA half accepts SHA-256 of the ECDSA `m` through `ecrecover` for one of the two recovery ids and rejects the other key.
  - Edge: AE3, empty proof, native spell, no verifier call.
  - Error: a version other than 16 reverts with `UnsupportedVersion`. A proved spell with an empty proof reverts with `ProofRequired`.
  - Integration: the version-15 Groth16 vector still passes `Sp1Verifier.t.sol` against the stock verifier. The new `CharmsApply` test does not claim that vector is a version-16 proof.
- **Verification:** `forge test` passes. The deploy script contains the upgrade steps and does not send a transaction.

### U5. Docs that still describe version 16 as Groth16

- **Goal:** Operator docs match KTD2 and name the runbook.
- **Requirements:** R6, R7
- **Dependencies:** U2, U3, U4
- **Files:** `CLAUDE.md`, `CHIPs/CHIP-0020/README.md`, `scrolls/BITCOIN-V16.md`, `README.md`
- **Approach:**
  - Update the proof-pipeline paragraphs so version 16 is the two teeVM signatures and older versions remain Groth16.
  - State the version-16 Scrolls cut: Bitcoin and Litecoin do not call `addresses` or `sign_and_submit` for a new output; Cardano `sign` and `certify_final` do not verify the spell proof; the inline datum's teeVM certificate is the Cardano certification; the co-sign, the withdraw-0 permutation, and Mithril finality stay.
  - Add the runbook steps: build the wasm. Stop teeVM and wait until no run is in flight, upgrade ledger `thdmq-qqaaa-aaaay-aae4a-cai`, then upgrade teeVM `tacke-5iaaa-aaaay-aae4q-cai`. Then `deploy` the wasm, record the BLAKE3 and both public keys, and paste the Schnorr key into `SPELL_VK` and the ECDSA key beside it and into the new `CharmsApply`. Do not paste either key into the guest wasm. Upgrade `scrolls_cardano` so version 16 skips the proof check, and `upgradeToAndCall` the Ethereum proxy. State that Ivan's assistant runs those steps. Bitcoin and Litecoin canister upgrades are not required for a new version-16 output. Upgrading teeVM before the ledger leaves the $10.10 reservation charged, because the older ledger cannot credit the unused part back.
  - Quote teeVM only for behavior this plan already cites. Do not describe `teevm.run` as a service.
- **Patterns to follow:** the existing runbook tone in `scrolls/BITCOIN-V16.md`.
- **Test scenarios:**
  - Test expectation: none. These are prose edits. The review check is that every remaining "version 16" Groth16 sentence is either updated or explicitly limited to versions 0 through 15.
- **Verification:** A search for the old `SPELL_VK` hex in docs finds it only as the unpublished version-16 SP1 key this plan replaces in place.

## Verification Contract

Implementation pull requests run:

- `cargo test` from the workspace, including `charms-client`, `charms-lib`, and the CLI spell tests.
- `cargo test` in `charms-spell-checker` for the stdin and stdout guest.
- `forge test` in `ethereum/` for both signature checks, the native empty proof, and the existing v15 SP1 vector.
- The guest stdout size from U1, reported in the pull request, compared with 1 MiB. Instruction fit is a runbook observation against the 40 billion message, not a local Wasmi fuel number.

This plan's pull request adds only this document. Its check is review, not a prover run.

`release:validate` does not apply. No behavioral skill eval applies.

## Definition of Done

- U1 through U5 are landed, and each unit's verification holds.
- AE1 through AE6 pass in CI.
- Versions 0 through 15 still verify with their frozen keys. The version-16 path does not accept `0x00764be83874ba96706a4134fc8c09ccc40f60a2988a6106f9a9134b1acfa4e9` as a live signing key.
- No implementation diff deploys teeVM, a Scrolls canister, or an Ethereum contract, and none commits a secret or a guessed mainnet key.
- Abandoned guest experiments are not left in the diff.
- The runbook exists in the docs U5 names, and the mainnet steps are still unrun unless Ivan's assistant has run them outside these pull requests.

## Appendix

### Chain containers

| Chain | Where `(spell, proof)` lives | Version-16 verification change |
| --- | --- | --- |
| Bitcoin | One zero-value `OP_RETURN`: push `spell`, push CBOR `(NormalizedSpell, Proof)`. `src/tx/bitcoin_tx.rs`, `charms-client/src/bitcoin_tx.rs`. `ins` and `coins` are cleared in the embedded spell. | `Proof` is the 128-byte certificate. `finish_extract` copies inputs and coins back, rebuilds the stdout as CBOR of `(Schnorr key, ECDSA key, module VK, filled spell)`, then checks each signature over its `m`. No Scrolls address and no `sign_and_submit` for a new output. |
| Litecoin | The same `OP_RETURN` layout. Extract delegates to the Bitcoin path (`charms-client/src/litecoin_tx.rs`). | Same check and the same Scrolls cut as Bitcoin. |
| Cardano | CBOR pair as a Plutus inline datum of bounded bytes (`src/tx/cardano_tx/mod.rs`). Extract reads a datum on one of the last two outputs and the input permutation from the withdraw-0 redeemer (`charms-client/src/cardano_tx.rs`). | Same certificate check, in the client and the guest. `scrolls_cardano` does not verify it. `sign` still adds the Ed25519 witness. `certify_final` still produces the Mithril signature. No new Plutus checker. |
| Ethereum | `EthereumTx.spell` is the full spell CBOR, inputs included. `EthereumTx.proof` is separate. The envelope is `CHET` plus CBOR (`charms-client/src/ethereum_tx.rs`). | Client and `CharmsApply` rebuild each `m` from that stdout and check the matching signature. The ECDSA half may use `ecrecover` (Q3). Native and placeholder proofs stay empty. |

### teeVM calls the prover uses

`deploy` is the runbook. It takes the wasm module and returns `vk` (BLAKE3) and `public_keys`, one `{scheme, public_key}` per algorithm, in `SignatureScheme::ALL` order. The algorithms are `Ecdsa_Secp256k1` (33-byte key, 64-byte SHA-256 ECDSA signature), `Schnorr_Secp256k1` (32 and 64, BIP-340), `Ed25519` (32 and 64), and `Falcon_1024` (1793 and 1280). `public_keys(vk, schemes)` returns the stored key blobs in the requested order. The list must name at least one scheme. An empty list is `InvalidArgument("schemes must name at least one")` before any key is read and is not charged. A repeated scheme is `InvalidArgument` the same way. One or more distinct schemes cost $0.01 once.

`prepare(vk, nonce)` returns an HPKE public key (X25519, HKDF-SHA256, ChaCha20-Poly1305) for that module and nonce. A missing module still returns the key inside `PrepareError`, so the client can encrypt before the module is stored. The encryption key does not depend on the caller. The HPKE info is `"teevm/v0/private-input" || VK || nonce || u32be(len) || principal`, where `principal` is `Principal::as_slice()` of the caller that will call `run`. The version-16 prove uses one nonce and seals for that same principal.

`run` takes `schemes`, decrypts stdin for `msg_caller()`, and runs `_start` once with the hex public input as the only argument. When that argument is present, stdout must equal the decoded hex. A ciphertext sealed for another principal is `DecryptionFailed` and is not charged. `RunResponse` is `signatures`, in request order, and `committed` (stdout). Each signature is over that scheme's `m`:

```text
public_input_bytes = 0x01 || UTF-8(hex text as passed)
m = SHA-256(
    u32be(len) || "teevm/v0/sig" ||
    u32be(len) || scheme_id ||
    u32be(len) || module VK ||
    u32be(32)  || SHA-256(public_input_bytes) ||
    u32be(32)  || SHA-256(stdout)
)
```

`scheme_id` is `ecdsa-secp256k1` or `schnorr-secp256k1`. Lengths are 4-byte big-endian. The hex text is not case-normalized. ECDSA verification uses SHA-256(`m`). BIP-340 uses `m` and does not hash it again. An empty `schemes` list is rejected before the guest starts and is not charged. A repeated scheme is rejected the same way. The version-16 certificate is one call with `[Ecdsa_Secp256k1, Schnorr_Secp256k1]`. Prices are fixed in the build. Before compiling, `run` charges $10.10 and credits back what the guest did not use: $0.10 plus `ceil(instructions × 25,000 / 1,000,000)` microcents, where the count is `performance_counter(0)`. The ledger refuses that reservation when the balance would go below zero. `GUEST_MEMORY_LIMIT` is 64 MiB, and `STDOUT_LIMIT` is 1 MiB. There is no `GUEST_FUEL`. The message stops at 40 billion instructions.

### Directive check

The assignment asked for one program in place of both guests. The wrapper cannot be ported: teeVM signs `m` and does not verify an SP1 proof. The single program is the checker. Ivan confirmed version 16 has not been released, so the teeVM check replaces the unpublished version-16 SP1 key in place and the spell version stays 16. Ivan's later constraints are KTD3, KTD7, and KTD8: both signatures, no new Bitcoin or Litecoin Scrolls address or spend signature, and no spell-proof check inside `scrolls_cardano`. The Cardano co-sign stays because the withdraw script and the input permutation are not that proof check. [teevm/teevm#21](https://github.com/teevm/teevm/pull/21) is merged, so those two signatures come from one `run`, and the prover reads the keys with `public_keys`. The guest still receives them on stdin. [teevm/teevm#26](https://github.com/teevm/teevm/pull/26) is on main `8508cd9b58348c54d3090a8daf939dbb32b019a4`, so each signature is checked over its `m`.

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

- **Objective:** A version-16 spell is accepted when the pinned teeVM module signed its statement with BIP-340. The guest still verifies a spell from version 15 or earlier under the SP1 key it verifies under today. The version-16 library does not link that verifier, and it compiles to Wasm. A version-16 Bitcoin or Litecoin spell does not ask Scrolls to derive an address or sign a spend. A version-16 Cardano spell is certified by a new contract checking that signature. The current script bytes stay.
- **Means:** One WASI program runs on teeVM. The version-16 proof is one BIP-340 signature over that program's raw stdout. The client library is a Rust crate, a WASI command, and a Wasm module or component. (KTD1, KTD2, KTD3, KTD7, KTD10)
- **Authority:** The assignment's version gate, then the teeVM canister API as implemented in `teevm/teevm`, then this plan. `teevm/teevm.run` has no API.
- **Stop conditions:** Stop the guest work if a representative spell does not fit teeVM's current instruction, memory, stdout, and ingress caps. The proposed answer to question 4 does not ask for a larger teeVM build. Stop the mainnet pin and the Ethereum upgrade until Ivan accepts or replaces the proposed answers that are still open: questions 4, 5, 7, 8, 10, and 13. Questions 6, 9, 11, and 12 are closed. Version 16 stays version 16.
- **Execution:** Code follows in later pull requests. This pull request is the plan. Ivan's assistant deploys the guest module, upgrades Scrolls canisters, and upgrades the Ethereum implementation. Those deploys are not part of implementation pull requests.
- **Who ships:** An implementer lands the code against the defaults here. Ivan's assistant runs the runbook and fills in the production key.

## Product Contract

### Summary

Version 16 spell proving moves from SP1 Groth16 to one WASI program that teeVM runs and signs. The version-16 proof is one Schnorr BIP-340 signature over that program's raw stdout. The user supplies the ICP principal that calls teeVM, and teeVM charges that principal. There is no Charms fee and no standalone proving API. Versions 0 through 15 keep today's Groth16 verification, and they keep today's Scrolls paths. A version-16 Bitcoin or Litecoin spell does not ask Scrolls for an address or a spend signature. A version-16 Cardano spell is certified by a new contract checking that signature. The current script bytes stay. A transaction that does not spend an output locked to them does not ask `scrolls_cardano` to co-sign, and its datum output does not pay `fee_address`. The library compiles to Wasm because it does not depend on SP1. Bitcoin, Litecoin, Cardano, and Ethereum keep their current containers for the spell and the proof.

### Problem Frame

Charms now proves a spell twice. `charms-spell-checker` checks the spell inside SP1 and commits the public values. `charms-proof-wrapper` verifies that compressed proof and commits the same bytes as a Groth16 proof that Bitcoin, Litecoin, Cardano, Ethereum, and the Scrolls canisters can check. teeVM signs one WASI module's raw stdout with a key bound to that module. It does not produce a Groth16 proof, and it does not verify an inner proof. The wrapper step has nothing left to wrap.

Version 16 is the current protocol version (`CURRENT_VERSION` in `charms-client/src/lib.rs`). It is the version this guest already commits. The Ethereum proxy `0x7f7ab9224782dE7a20e89E6fc0DE52Ff6b48d8f0` is the mainnet host named by `ETHEREUM_FINALITY` and by `scrolls/BITCOIN-V16.md`. Ivan says version 16 has not been released, so no published verification key for it exists. The teeVM check replaces the unpublished in-tree SP1 key in place.

### Key Decisions

- One `run` returns the version-16 signature. Governs R4. `schemes` is `[Schnorr_Secp256k1]`, and `signatures` has that one BIP-340 signature over the raw stdout. `public_keys` returns the stored key for the scheme named. An empty scheme list is rejected and is not charged. The guest still reads the Schnorr key from stdin. The principal that seals the private input is the principal that calls `run`. teeVM does not meter Wasmi fuel. A run is limited by the 40 billion instruction message, 64 MiB of memory, and 1 MiB of stdout. Requesting `Ecdsa_Secp256k1` for this stdout fails the run: ECDSA requires exactly 32 bytes, and the statement is longer.
- Version 16 is the teeVM spell version. Governs R3. Versions 0 through 15 keep one frozen SP1 key each, as `docs/solutions/architecture-patterns/one-spell-version-one-verification-key.md` requires. Ivan answered the release question: version 16 has not been released, and no published verification key for it exists. The teeVM check replaces `SPELL_VK` `0x00764be83874ba96706a4134fc8c09ccc40f60a2988a6106f9a9134b1acfa4e9` in place. `CURRENT_VERSION` stays 16. This is not a new spell version, and version 16 does not also accept that SP1 key.
- Version 16 drops Bitcoin and Litecoin Scrolls address generation and spend-signing. Governs R8. The teeVM certificate on the spell is the authorization those canisters used to enforce before they would sign. Older versions keep `addresses` and `sign_and_submit`.
- Version 16 does not ask `scrolls_cardano` to co-sign a transaction that does not spend an output locked to the current script. Governs R9. Ivan dropped the required signer for that path. A new Cardano script checks the BIP-340 signature. The current script bytes stay, and spending an output locked to them still calls `sign`. The input permutation is in the inline datum. Mithril finality stays a proposed answer under question 13. There is no Cardano address-generation method to remove, and a version-16 datum output does not pay `fee_address`.
- The user pays teeVM. Governs R6. There is no Charms fee and no hosted proving API. The library and the CLI call `run` with the principal the user supplies, statically or through Internet Identity.
- The version-16 library has no SP1 dependency. Governs R3 and R6. It compiles as a Rust crate, as a WASI command the CLI runs under Wasmtime, and as a Wasm module or component for a web page, Node, or Bun. The guest is the program that still verifies a version 0 through 15 Groth16 proof.

### Requirements

- R1. One program, compiled to a WASI preview 1 command module (`wasm32-wasip1`), is deployed to teeVM and replaces both `charms-spell-checker` and `charms-proof-wrapper` on the prove path.
- R2. That program reads the private spell input on stdin, checks the spell, and prints the version-16 public values on stdout.
- R3. A version-16 spell verifies under the pinned teeVM Schnorr key, over the rebuilt stdout. The guest verifies a spell of version 0 through 15 under today's SP1 Groth16 check and frozen key. The version-16 library and CLI do not link that verifier.
- R4. Bitcoin, Litecoin, Cardano, and Ethereum keep their current spell containers. For version 16, the proof is the 64-byte BIP-340 signature.
- R5. Each verifier pins the module's Schnorr public key. That key is not compiled into the guest. The version-16 statement commits it as 32 bytes, then the spell. The module's BLAKE3 is the deploy identity of the wasm. It is not an input to the signature.
- R6. The client library, the CLI, the Cardano contract, Scrolls canisters, Ethereum contracts, tests, and docs change as the units below say. The same library is a Rust crate, a WASI command the CLI runs under Wasmtime, and a Wasm module or component for a web page, Node, or Bun. Those builds do not depend on SP1. It is not a standalone proving API. teeVM canister deploys, Scrolls canister upgrades, the Cardano script, and the Ethereum mainnet upgrade are a runbook for Ivan's assistant.
- R7. The design uses only behavior present in `teevm/teevm` and `teevm/teevm.run`. `teevm.run` contributes no API.
- R8. A version-16 Bitcoin or Litecoin spell does not call `addresses` and does not ask `sign_and_submit` to sign a spend of an output that spell created. Versions 0 through 15 keep that Scrolls path.
- R9. A version-16 Cardano transaction that does not spend an output locked to the current script does not list the Scrolls vkey, does not build the withdraw-0, does not call `sign`, and does not pay `fee_address`. The input permutation is in the inline datum, beside the spell and the proof, so a transfer with no script redeemer still has it. A new script checks the BIP-340 signature. The current `CHARMS_APP_PROXY_SCRIPT` bytes stay, so existing policy IDs and proxy addresses stay. Spending an output locked to those bytes still satisfies that script, including the Scrolls vkey, the withdraw-0, and `sign`. The client and the guest check the same signature. Versions 0 through 15 are unchanged.

### Actors

- A1. The Charms user, who supplies an ICP principal and calls teeVM `prepare` and `run` through the library or the CLI.
- A2. A verifier: `charms-client`, a Scrolls canister, or `CharmsApply` on Ethereum.
- A3. Ivan's assistant, who deploys the module, upgrades canisters, and upgrades the Ethereum implementation.

### Key Flows

- F1. Prove a version-16 spell.
  - **Trigger:** `spell prove`, or the same call from the Rust crate or the Wasm library, for a version-16 spell.
  - **Actors:** A1
  - **Steps:** The caller supplies an ICP principal, set statically or from Internet Identity. Build `SpellProverInput`. Do not add a Charms fee output. Do not call `addresses` when the chain is Bitcoin or Litecoin. Call teeVM `prepare` once, then `run` once with `schemes` `[Schnorr_Secp256k1]`, sealed for that same principal. Embed that one signature as the proof. There is no `POST /spells/prove`.
  - **Covered by:** R1, R2, R4, R8
- F2. Verify a spell pulled from a transaction.
  - **Trigger:** `extract_and_verify_spell`, a later spell's `is_correct`, or `CharmsApply.applySpell`.
  - **Actors:** A2
  - **Steps:** Read the spell version. Version 16 rebuilds the public values and checks the BIP-340 signature in the client and in the guest. An older version is checked with `verify_snark_proof` inside the guest, when a new spell depends on it. The version-16 library does not call that function.
  - **Covered by:** R3, R4
- F3. Spend a version-16 Bitcoin or Litecoin output.
  - **Trigger:** A wallet spends an output a version-16 spell created.
  - **Actors:** A1
  - **Steps:** The wallet signs the input with its own key and broadcasts. It does not call `sign_and_submit`. The next spell accepts the spent output when the creating transaction's teeVM certificate verifies.
  - **Covered by:** R8

### Acceptance Examples

- AE1. A version-16 Bitcoin spell verifies. Covers R3, R4.
  - **Given:** an `OP_RETURN` whose payload is CBOR of a version-16 spell, with `ins` and `coins` absent, and a 64-byte BIP-340 proof.
  - **When:** verification copies the transaction's inputs and coin amounts back onto the spell.
  - **Then:** the signature verifies over the rebuilt stdout, CBOR of `(Schnorr key, filled spell)`. The spell is returned.
- AE2. A version-15 spell still verifies inside the guest. Covers R3.
  - **Given:** a previous transaction carrying a version-15 Groth16 proof under `V15_SPELL_VK`.
  - **When:** the version-16 guest checks that previous transaction.
  - **Then:** `verify_snark_proof` accepts it, and the version-16 teeVM key is not consulted. The Wasm library and the WASI CLI do not link that verifier.
- AE3. An Ethereum native spell stays proof-free. Covers R4.
  - **Given:** a version-16 Ethereum spell that `native_spell` accepts, with an empty proof.
  - **When:** the client and `CharmsApply` see it.
  - **Then:** both accept it and neither checks a signature.
- AE4. A failed Bitcoin proof still hides the charms. Covers R3.
  - **Given:** a Bitcoin transaction whose version-16 BIP-340 signature does not verify.
  - **When:** a later spell takes it as a previous transaction.
  - **Then:** `virtual_spell` yields an empty spell with that transaction's inputs and no outputs. An Ethereum failure still returns the extract error.
- AE5. A version-16 Bitcoin or Litecoin prove does not ask Scrolls for an address. Covers R8.
  - **Given:** a version-16 spell on Bitcoin or Litecoin, including one that lists `tx.scrolls`.
  - **When:** `spell prove` runs.
  - **Then:** it does not call `addresses`. A non-empty `tx.scrolls`, or a SCROLL-tagged output, fails the spell check. A version-15 spell on the same chain still calls `addresses` and still verifies `SignedScrollOutputs` under that chain's Scrolls Schnorr key.
- AE6. A version-16 Cardano spell is certified without a Scrolls co-sign. Covers R4, R9.
  - **Given:** a Cardano transaction whose inline datum is CBOR of a version-16 spell, the 64-byte teeVM certificate, and the input permutation, which mints under the new script or spends only key inputs, and which lists neither the Scrolls vkey nor `fee_address`.
  - **When:** the client extracts it, and when the new script evaluates a mint or a spend it locks.
  - **Then:** both accept the BIP-340 signature over the rebuilt stdout. The builder did not call `sign`. A transfer with no script redeemer still restores input order from the datum. A version-15 transaction still requires the Scrolls vkey, the withdraw-0, and `sign`.
- AE7. An output locked to the current Cardano script still spends under that script. Covers R9.
  - **Given:** a version-16 spell that spends an output whose payment credential is the current `CHARMS_APP_PROXY_SCRIPT` hash.
  - **When:** the builder creates the transaction.
  - **Then:** that input still uses the current script bytes, still lists the Scrolls vkey, still has the withdraw-0, and still calls `sign`. The policy ID of an asset minted under the current bytes does not change. The new script is a different hash.

### Success Criteria

- A reviewer can point at one WASI entry point, the version-16 BIP-340 check, and one unchanged Groth16 path for older versions.
- `cargo test` covers AE1 through AE7, and `forge test` covers the Ethereum signature checks and the native empty-proof path. The version-16 Wasm builds succeed and do not link SP1.
- No implementation pull request deploys a canister or an Ethereum contract.

### Scope Boundaries

In scope: the guest, the version gate, the one Schnorr signature, skipping Bitcoin and Litecoin Scrolls address generation and spend-signing for version 16, a new Cardano script that checks that signature without replacing `CHARMS_APP_PROXY_SCRIPT`, dropping the Scrolls signer, withdraw-0, `sign`, and `fee_address` from a version-16 transaction that does not spend an output locked to the current script, the client library and CLI as a Rust crate, a WASI command, and a Wasm module or component, with no SP1 dependency in those builds, the Ethereum verifier source, tests, and the doc updates in the units below.

Out of scope: a second teeVM canister, ECDSA, Ed25519, and Falcon-1024 as the version-16 certificate, a Bitcoin or Litecoin consensus script that checks the spell, a Charms fee, a hosted proving API, changing versions 0 through 15, replacing the current Cardano script bytes or the policy IDs derived from them, deleting Scrolls canisters, removing `certify_final` (question 13 is still proposed), changing `scrolls_ethereum` or `charms_metadata` beyond the version gate, and anything in `teevm/teevm.run` beyond recording that the repository has no API. Canister upgrades, publishing the new Cardano script, and the Ethereum mainnet upgrade stay in the runbook.

#### Deferred to Follow-Up Work

- Running the runbook: `deploy` of the guest wasm, writing the returned Schnorr key into the client, the new Cardano script, and the new `CharmsApply`, and `upgradeToAndCall` on the Ethereum proxy. A version-16 Cardano transaction that does not spend a current-script output does not call `sign`.
- A teeVM build that raises the instruction limit, stdout, or ingress. The proposed answer to question 4 does not ask for one. U1 stops if the guest does not fit.

### Assumptions

- The user's principal calls the teeVM canister `tacke-5iaaa-aaaay-aae4q-cai` on subnet `re2t4-faa75-v3vhk-kdmdr-uyrkl-aik2l-ixd6u-p3fyr-zlfkc-6c5af-zae`. The ledger beside it is `thdmq-qqaaa-aaaay-aae4a-cai`. The methods below are `teevm/teevm` main `d5ae5df965c8b8f4ac97f7529a889b414b1388fd`. [teevm/teevm#30](https://github.com/teevm/teevm/pull/30) is `ccd0a7545614b401b90ca435fad60b51b278b8b4` and is no longer the tip. [#31](https://github.com/teevm/teevm/pull/31) (`5501f64ac58c57b509b41c51ba1d418f060c03c7`) is ECDSA verification wording. [#32](https://github.com/teevm/teevm/pull/32) (`a35dc47ac1982fbc65d3696fc38ea43245200d28`) switches the input seal to ML-KEM-1024 with P-384. [#33](https://github.com/teevm/teevm/pull/33) is the tip and is a test fix. Open [#34](https://github.com/teevm/teevm/pull/34) is a vetKD hedge and is not on main. Caps, prices, canister ids, and the BIP-340 signature over raw stdout are unchanged. `teevm/teevm.run` main is still the one-line README at `3f27733fbc20d61b182fe4b139bd2bef463a5988`. The runbook stops teeVM, upgrades the ledger, then upgrades teeVM, and keeps stable memory. This plan does not treat that upgrade as already done. A canister already installed keeps the previous charge until that upgrade.
- `run` has no `public_input`. argv is `guest` only. The signature is over the raw stdout. teeVM does not compare stdout with a caller-supplied digest.
- `CHARMS_APP_PROXY_SCRIPT` does not check a spell proof today. `policy_id` and `proxy_script_hash` hash those bytes after `uplc` applies the parameter, so replacing the bytes would change every existing policy ID and proxy address. Version 16 adds a new script and leaves these bytes in place. The spell datum is a dedicated output. Today that output pays `fee_address`. Version 16 keeps the output, because that is where the spell is stored, and addresses it to the user's change address. The minimum ADA on it is the protocol minimum for the datum. It is not a Charms fee and not a Scrolls fee.
- Mock mode does not call teeVM. A mock proof must not verify under the pinned Schnorr key when mock mode is off.
- The production Schnorr key is unknown until `deploy` returns it. Tests use a key generated the way `teevm` `signing.rs` derives a test key. They do not embed a guessed mainnet key.
- A version-16 proof is 64 bytes: one BIP-340 signature over the raw stdout. One `run` with `[Schnorr_Secp256k1]` returns it. ECDSA, Ed25519, and Falcon-1024 are not in that call.

### Open questions for Ivan

Question 1 is closed. `run` takes `schemes` and returns `signatures` in that order, over raw stdout, from one guest execution. The version-16 call names `Schnorr_Secp256k1` only, and the proof is that 64-byte signature. [teevm/teevm#30](https://github.com/teevm/teevm/pull/30) landed as `ccd0a7545614b401b90ca435fad60b51b278b8b4`. It removed `public_input` and the statement wrapper. Main is now `d5ae5df965c8b8f4ac97f7529a889b414b1388fd` and still signs that stdout. [teevm/teevm#22](https://github.com/teevm/teevm/pull/22) still rejects an empty `schemes` list and does not charge it. The guest reads the Schnorr key from stdin.

Question 2 is closed. Ivan said version 16 has not been released, so no published verification key for it exists. The teeVM check replaces that unpublished SP1 key in place. It is not a new spell version.

Question 3 is closed. Ivan chose one BIP-340 signature as the version-16 proof, because that signature can be checked on Bitcoin, Litecoin, Cardano, and Ethereum. Main signs raw stdout with `Schnorr_Secp256k1` (`verify_raw`, any length, and the BIP-340 test vectors match). ECDSA signs only a 32-byte stdout, and a spell statement is longer, so naming `Ecdsa_Secp256k1` fails the run with `InvalidOutput` before any key is unsealed. `ecrecover` checks an ECDSA prehash. It does not check BIP-340. `CharmsApply` checks the 64-byte signature over the rebuilt stdout. teeVM does not ship a Bitcoin script, a Cardano validator, or that Solidity contract. Its Bitcoin notes are for a guest that prints a 32-byte sighash. This certificate's stdout is the spell statement, not a sighash. [teevm/teevm#31](https://github.com/teevm/teevm/pull/31) merged as `5501f64ac58c57b509b41c51ba1d418f060c03c7` and is ECDSA verification wording. It does not change this certificate. The questions below keep their numbers. Questions 6, 9, 11, and 12 are closed by Ivan. Questions 4, 5, 7, 8, 10, and 13 still have proposed answers. Those proposals are pending his review. They are not decisions.

4. teeVM no longer meters Wasmi fuel (`consume_fuel(false)`). One run is bounded by the ICP message, 40 billion instructions counted by `performance_counter(0)` after the charge reply, including compilation. Memory stays 64 MiB and stdout stays 1 MiB. A `run` request is `vk`, `schemes`, `nonce`, and `encrypted_input`, and it must fit in a 2 MiB ingress message. There is no `public_input`. The certificate is that one Schnorr signature. If the WASI guest cannot re-check an older Groth16 proof and run app contracts inside those caps, only a new teeVM build can raise them. Is a new teeVM build available, or must the guest fit the current caps?

Proposed answer, pending Ivan's review. The guest must fit these caps. No new teeVM build is proposed, and none on main or in an open pull request raises them.

Rationale. Main `d5ae5df965c8b8f4ac97f7529a889b414b1388fd` still sets `consume_fuel(false)`, `GUEST_MEMORY_LIMIT` to 64 MiB, and `STDOUT_LIMIT` to 1 MiB in `src/teevm/src/guest/mod.rs`. `DESIGN.md` still bounds a message at 40 billion instructions and ingress at 2 MiB. [#31](https://github.com/teevm/teevm/pull/31), [#32](https://github.com/teevm/teevm/pull/32), and [#33](https://github.com/teevm/teevm/pull/33) do not change those constants. Open [#34](https://github.com/teevm/teevm/pull/34) is a vetKD hedge and leaves the 40 billion cap in place. `teevm.run` is not a runtime. This repo has no instruction count for the WASI checker. U1 measures a representative spell, including one that verifies an older Groth16 previous transaction, and stops if stdout, the encrypted stdin, or the message does not fit. Nested app wasmi is guest code, so teeVM's one-instance host limit does not block it.

What would change it. A merged teeVM change that raises the instruction message, memory, stdout, or ingress, or a measured guest that does not fit. Until one of those happens, implementation does not wait for a larger build.

5. The `teevm/teevm.run` repository on main contains only the line "teeVM website (teevm.run)". This plan does not use it. Is a deployment or certificate flow planned there that is not in the repository yet?

Proposed answer, pending Ivan's review. No. Certification stays the canister `run` signature. This plan does not call `teevm.run`.

Rationale. Main `3f27733fbc20d61b182fe4b139bd2bef463a5988` is still that one line and has no other commit. There is no deploy method, no certificate type, and no client. The user's principal calls `tacke-5iaaa-aaaay-aae4q-cai`.

What would change it. A commit on `teevm/teevm.run` that defines a deploy or certificate API. Until that commit exists, the plan does not reserve a call for it.

6. One `run` produces the certificate. Before the guest, teeVM charges the reservation, $10.10: the $0.10 base plus `ceil(instructions × 25,000 / 1,000,000)` microcents at 40 billion instructions. When the guest returns, the unused part is credited back. A trap or the instruction limit keeps the whole reservation. The ledger refuses the reservation when it would leave the balance below zero, and then the module is not loaded. `prepare` and `public_keys` are $0.01 each, and `public_keys` charges that once for the whole list. Anonymous callers are refused. The principal that seals the private input must be the principal that calls `run`. Which principal pays for Charms proving, and where do its credits come from?

Question 6 is closed. Ivan said there is no Charms fee. teeVM charges whichever principal calls it, and the Charms user supplies that principal, the same way `NETWORK_PRIVATE_KEY` used to be supplied for the SP1 network. Charms does not run a standalone proving API. The product is a client library and the CLI. Ivan then said the version-16 library drops every SP1 dependency except the verification the guest still does for older proofs, so the library compiles to Wasm. It is a Rust crate, a WASI command the CLI runs under Wasmtime, and a Wasm module or component for a web page, Node, or Bun. In each of those the principal is set statically or obtained with Internet Identity.

That principal is the immediate caller of `prepare` and `run`, and it seals the private input. teeVM's `DESIGN.md` says a shared proxy or wallet canister is the caller for every user behind it, and those users can submit each other's ciphertexts, so a Charms backend is not the caller. `src/cli/server.rs` `POST /spells/prove` is not the version-16 path. Credits are that principal's USD balance on ledger `thdmq-qqaaa-aaaay-aae4a-cai`, bought with USDC or USDT or granted by a ledger controller. Anonymous calls are refused. Nothing in the transaction reimburses a Charms operator.

7. teeVM controllers can upgrade the canister, and a signature attests that canister's code. Who may control `tacke-5iaaa-aaaay-aae4q-cai` for Charms, and is that trust accepted for version 16?

Proposed answer, pending Ivan's review. The identity that created the canister with `scripts/deploy.sh` stays the controller. Version 16 accepts that trust. Charms does not add a user, a second operator, or an anonymous controller.

Rationale. `DESIGN.md` says a controller can read inputs and keys by upgrading the code, and that a signature attests that code. Signing keys are vetKD paths `v0/<VK>/<scheme>` and survive an upgrade of the same module. An upgrade of the host can therefore sign arbitrary stdout under a key Charms has already pinned. The pinned Schnorr key does not prevent that. The other accepted trust is the confidential subnet `re2t4-faa75-v3vhk-kdmdr-uyrkl-aik2l-ixd6u-p3fyr-zlfkc-6c5af-zae`. Ledger controllers can grant credits and withdraw deposits. They cannot read inputs. The repo does not name a controller principal, so this answer does not invent one. Open [#34](https://github.com/teevm/teevm/pull/34) would also let only a controller provision the hedge secret. It is not on main, and this answer does not depend on it. Issue [#27](https://github.com/teevm/teevm/issues/27), a guest canister that holds no keys, is not in this build.

What would change it. Ivan naming a different controller, or refusing host-upgrade trust. Version 16 then cannot pin this canister until that is settled. A merged hedge changes who must provision the secret before `deploy` and `run` succeed. It does not by itself change the controller.

8. teeVM can sign a 32-byte sighash for a SegWit or Taproot script-path witness. This plan does not do that. The version-16 certificate is a BIP-340 signature over the spell statement, and the user's own key spends a version-16 output. `sign_and_submit` stays for outputs an older spell locked to a Scrolls key. Is that the split you want?

Proposed answer, pending Ivan's review. Yes. A version-16 output is spent by the user's key. The certificate stays in the `OP_RETURN` spell statement. `sign_and_submit` stays only for an output an older spell locked to a Scrolls key.

Rationale. teeVM's Bitcoin notes are for a guest that prints a 32-byte sighash. This guest prints CBOR of `(Schnorr key, spell)`, which is longer than 32 bytes, so it is not a SegWit or Taproot witness. Bitcoin and Litecoin have no `OP_CHECKSIGFROMSTACK`, and this plan does not add a script that checks the statement. New Scrolls addresses come from `fill_scroll_outputs` calling `addresses`. A version-16 spell does not call that. `spell check` fails a non-empty `tx.scrolls` or a SCROLL-tagged output instead of waiting for a script map. The user's destination is already `tx.coins[i].dest`. The next spell accepts the output when the creating transaction's certificate verifies.

What would change it. A requirement that a version-16 output stay locked to a canister key, or that the certificate be a sighash witness. Either one is a different transaction.

9. `sign_and_submit` rejects a spend whose fee output is below the canister's `check_fee`. A version-16 transaction never reaches that check. The prove builder can still add a fee output, and a hand-built transaction can leave it out. Where is the version-16 Charms fee enforced?

Question 9 is closed. Ivan said there is no Charms fee, and there is no Scrolls fee either, because Scrolls covenants are replaced by teeVM.

A version-16 transaction does not add the output `get_charms_fee` computes from `CHARMS_FEE_SETTINGS`, and it does not add the `check_fee` output (`fixed_cost + fee_per_input * inputs + fee_basis_points / 10000 * input sats`). `ensure_hosted_funding` in `src/spell/validate.rs` is not on this path. Its 128-byte proof pad goes away with it. The guest, the client, and `CharmsApply` do not check a fee. The Cardano builder does not append a fee output. Question 12 records that. A pre-v16 spend that still calls the deployed `sign_and_submit` still hits that canister's `check_fee`. Question 10 is the proposal about that path. Question 9 does not keep the fee by moving it into the guest.

10. A version-16 spell that spends a pre-v16 Scrolls UTXO still needs the old canister to sign that input, including Bitcoin's `v14_sign_inputs` delegation to `lmbwh-3qaaa-aaaak-qunha-cai`. Does that path stay?

Proposed answer, pending Ivan's review. Yes. The path stays, including the v14 delegation. The canisters stay deployed.

Rationale. Those outputs are locked to the canister's key. The user's key cannot spend them. `sign_and_submit` verifies the spending transaction (`tx_to_sign`), then runs `check_fee`, then signs the P2WPKH sighash (`do_sign` in `scrolls_bitcoin` and `scrolls_litecoin`). It does not verify the older creating spell instead. A version-16 spending spell carries a teeVM certificate. The canister wasm deployed today checks that spell with Groth16, so the spend fails until the canister is upgraded. Version 16 is `CURRENT_VERSION`, so the failure is a bad proof, not `UnsupportedSpellVersion`, and `NEXT_SCROLLS_*` delegation does not take it. The implementation rebuilds `scrolls_bitcoin` and `scrolls_litecoin` against the version-gated client: version 16 checks BIP-340 with the pinned Schnorr key, and versions 0 through 15 stay on their frozen Groth16 keys. `check_fee` and the sighash stay. Bitcoin still delegates `v14_sign_inputs` to `lmbwh-3qaaa-aaaak-qunha-cai` for the witness only, because a v14 output was signed by that older canister. The runbook upgrades both canisters after the Schnorr key is pasted into `SPELL_VK`, and before a version-16 spell spends a pre-v16 Scrolls output. A new version-16 output still does not call them. Dropping the path would freeze charms already on those outputs. This repo has no migration that moves them.

What would change it. A migration that spends every pre-v16 Scrolls output into a user-key output before version 16, and a decision to retire the canisters after that. Neither exists here. Until the upgrade lands, this spend stays blocked.

11. `scrolls_cardano` has no `addresses` method. `sign` on `tty7k-waaaa-aaaak-qvngq-cai` still co-signs, because `from_spell` lists `SCROLLS_VKEY_HASH` and a withdraw-0 whose script only checks that key, and because `extract_input_permutation` reads the input order from that redeemer. This plan removes the proof check inside `sign` and leaves the co-sign. Should version 16 also drop the required signer, the withdraw-0, and the call to `sign`? If yes, where does the input permutation go?

Question 11 is closed. Ivan said the required signer is dropped. The Charms Cardano contract checks the BIP-340 signature, so a version-16 transaction that does not spend an output locked to the current script does not ask `scrolls_cardano` to co-sign.

`CHARMS_APP_PROXY_SCRIPT` in `charms-client/src/cardano_tx.rs` is that contract today. It is parameterized with an app verification key and does not check a spell proof. `policy_id` and `proxy_script_hash` hash the applied bytes, so version 16 does not edit that constant. A new script checks the 64-byte signature over the rebuilt stdout. Assets already minted under the current bytes keep their policy IDs. Spending an output locked to the current script still runs that script, so that spend still lists `SCROLLS_VKEY_HASH`, still builds the withdraw-0, and still calls `sign`.

The withdraw redeemer is not where version 16 stores input order. `extract_input_permutation` reads it today, and a transfer that neither mints nor spends a script input has no Charms contract redeemer. `from_spell` already attaches an inline datum on its own output, and extract already reads a datum from one of the last two outputs. Version 16 puts the `Vec<u32>` from `compute_input_permutation` in that datum, beside the spell and the proof. The client and the new script both apply it before the signature check. Versions 0 through 15 still read the withdraw redeemer. The CIP-68 reference-NFT mint bypass stays.

12. `verify_tx` also requires a fee output at `spell.tx.outs.len()` paid to `config.fee_address`. That check is not the spell proof. If version 16 still calls `sign`, the fee check stays. If Q11 drops `sign`, where is the Cardano fee enforced?

Question 12 is closed. Ivan said the Charms fee is dropped, so a version-16 Cardano transaction does not pay `fee_address`.

`verify_tx` requires output `spell.tx.outs.len()` to pay `config.fee_address`, and that check has no amount. A version-16 transaction that does not call `sign` never reaches that check, and the new script does not grow a replacement. The builder still adds the output that carries the inline datum, because that is the spell container extract already reads. Its address is the user's change address, not `fee_addr_bytes`. The lovelace on it is the minimum the datum requires. Versions 0 through 15 keep the fee address on that output and still go through `sign`. A version-16 spend of an output locked to the current script still calls `sign`, and that call still reaches `verify_tx`, so the runbook upgrade in question 13 also has to accept a datum output that does not pay `fee_address`. The CIP-68 mint bypass stays.

13. `certify_final` verifies the spell, then checks Mithril, then signs the tx-body hash under the `FINALITY` path. The client checks that signature in `proven_final` and does not call the canister. This plan skips only the spell check for version 16 and keeps the Mithril signature. Is that the finality path you want?

Proposed answer, pending Ivan's review. Yes. Version 16 skips only the spell check in front of Mithril. The Mithril check and the `FINALITY` signature stay.

Rationale. `certify_final` calls `verify_tx`, then `verify_transaction_finality` against the Mithril aggregator, then `sign_tx_hash` on the `FINALITY` path. The client stores that as `CardanoTx::WithFinalityProof` and checks it with `FINALITY_VKEY` in `proven_final`. It does not call the canister. The CLI in this repo does not call `certify_final`. `vkey` and `finality_vkey` stay, because older transactions and that verifier read them. The teeVM certificate says the guest accepted the spell. It does not say the transaction is on chain. Questions 11 and 12 are closed. A version-16 datum output does not pay `fee_address`, and a transaction that does not spend a current-script output has no Scrolls witness. `verify_tx` still requires that fee address and still checks the spell. This proposal stays only if `certify_final` skips both for version 16. Otherwise that transaction cannot get the Mithril signature. Publishing the new script does not change this canister, so the runbook upgrades it before that signature is used.

What would change it. A version-16 finality that is not Mithril plus that signature. The certificate is not a substitute for the Mithril check.

Questions 6, 9, 11, and 12 are closed. The proposed answers that remain are pending Ivan's review. Until he accepts or replaces one, implementation follows it: the guest must fit the current caps, `teevm.run` is unused, the deploy identity controls the canister and that trust is accepted, a new version-16 output is spent by the user's key, a pre-v16 Scrolls output still calls `sign_and_submit` after those canisters check the version-16 certificate, and Cardano finality stays the Mithril signature. The closed answers are already in force: the user's principal pays teeVM, a version-16 transaction has no Charms fee and no Scrolls fee, the library compiles to Wasm without an SP1 dependency, and a new Cardano script checks BIP-340. The current script bytes stay. The permutation is in the datum. A spend of an output locked to the current script still calls `sign`. The mainnet pin, the canister upgrades, and the Ethereum upgrade still wait for the runbook.

### Sources

- teeVM API and trust: `teevm/teevm` `README.md`, `DESIGN.md`, `src/teevm/teevm.did`, `src/teevm/src/signing.rs` (`sign` and `verify` for raw stdout), `src/teevm/src/guest/mod.rs` (`consume_fuel(false)`, `STDOUT_LIMIT`, `GUEST_MEMORY_LIMIT`). Main `d5ae5df965c8b8f4ac97f7529a889b414b1388fd`.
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
- KTD2. Version 16 verification checks the BIP-340 signature over the rebuilt stdout. Versions 0 through 15 stay on `verify_snark_proof`, including their vk-root and gnark layout. `spell_vk` for `CURRENT_VERSION` already returns the caller-supplied key. That 32-byte key is the Schnorr public key. Governs R3.
- KTD3. The certificate is one BIP-340 signature. Ivan chose that because the signature is standard BIP-340 over the raw stdout, so Bitcoin, Litecoin, Cardano, and Ethereum verifiers can check it. One `run` names `Schnorr_Secp256k1`. The proof is those 64 bytes. `signing::verify` for that scheme is `verify_raw` over the stdout, any length. `PROGRAM_VKEY` stays the Schnorr key. The key is inside the stdout. teeVM does not expose a chain verifier. ECDSA cannot sign this stdout: the canister rejects a non-32-byte output with `InvalidOutput` and signs nothing. Ed25519 and Falcon-1024 are on the canister and are not part of the certificate. Governs R4, R5.
- KTD4. Versions 0 through 15 keep today's `to_serialized_pv`. Version 15 is CBOR of `([u8; 32], NormalizedSpell)`. Version 16 is the same CBOR shape: the Schnorr key, then the spell, with inputs and coins filled. The spell version inside `NormalizedSpell` distinguishes them. Bitcoin, Litecoin, and Cardano still clear `ins` and `coins` before embedding (`src/spell/prove.rs` `clear_inputs_and_coins`) and copy them back before the check. Ethereum still stores the full spell, including inputs, in `EthereumTx.spell`. Governs R2, R4, R5.
- KTD5. What is pinned, in the client and in `CharmsApply`, is the Schnorr public key from `deploy`. That key is not a byte of the guest module. `deploy` also returns the module VK, BLAKE3 of the wasm, and the other schemes' public keys. The runbook records the module VK so operators know which wasm the Schnorr key belongs to. Verifiers do not put it in the signature check. `public_keys` returns the stored blob for `Schnorr_Secp256k1`. `RunResponse` is `signatures` and `committed`. Verifiers recompute `committed` with the pinned Schnorr key and check that one signature. Governs R5.
- KTD6. The Ethereum proxy address stays `0x7f7ab9224782dE7a20e89E6fc0DE52Ff6b48d8f0`. `PROGRAM_VKEY` and `VERIFIER` are immutable on `CharmsApply`, so the BIP-340 check is a new implementation and `upgradeToAndCall` on that proxy. A new proxy would change `ETHEREUM_FINALITY.charms` and force another guest build (`one-spell-version-one-verification-key.md`). Native and placeholder spells keep an empty proof. Governs R4, R6.
- KTD7. Version 16 on Bitcoin and Litecoin does not create or spend a Scrolls address. The teeVM certificate replaces that trust. It is not a P2WPKH witness. Governs R8. The concrete paths are below.
- KTD8. Version 16 adds a Cardano script that checks the BIP-340 signature. It does not replace `CHARMS_APP_PROXY_SCRIPT`, because those bytes are the existing policy IDs. A transaction that does not spend an output locked to the current script does not call `scrolls_cardano.sign`, does not list the Scrolls vkey, does not build the withdraw-0, and does not pay `fee_address`. The input permutation is in the inline datum. A spend of an output locked to the current script still satisfies that script, including `sign`. Versions 0 through 15 keep the current path. Governs R9. The concrete paths are below.
- KTD9. The user's ICP principal pays teeVM. There is no Charms fee and no hosted proving API. The principal is static or from Internet Identity, and it is the immediate caller of `run`. Governs R6.
- KTD10. The version-16 library and CLI do not depend on SP1. They compile as a Rust crate, as a `wasm32-wasip1` command run with Wasmtime, and as a Wasm module or component for a browser, Node, or Bun. The guest keeps the Groth16 check for versions 0 through 15. Governs R3, R6.

### High-Level Technical Design

```mermaid
sequenceDiagram
    participant User
    participant teeVM
    participant Chain
    participant Verifier
    User->>teeVM: prepare once, caller's principal
    User->>teeVM: run scheme Schnorr_Secp256k1
    teeVM-->>User: one signature, committed = stdout
    User->>Chain: same container as today, proof = that signature
    Verifier->>Chain: read spell version and proof
    alt version 16
        Verifier->>Verifier: BIP-340 over rebuilt stdout
    else version 0 through 15
        Verifier->>Verifier: verify_snark_proof, frozen key
    end
```

The guest's `_start` reads CBOR `SpellProverInput` from stdin and calls `is_correct`. On success it writes the version-16 statement to stdout and exits 0. Any failed check is a non-zero exit. teeVM then returns `GuestFailed` and does not sign.

The guest does not contain the Schnorr key. teeVM's host gives it stdin, an empty environment, and argv of `guest` (`src/teevm/src/guest/wasi.rs`: "There is no filesystem, network, or environment"). `environ_sizes_get` returns zero. There is no import that returns the module's public keys, and this plan does not add one. `public_keys` returns the Schnorr key to the prover. It does not pass that key into the guest. `deploy` derives it from the module's BLAKE3 hash, so pasting a returned key into the wasm and deploying again would mint a different key. `SpellProverInput` already carries `self_spell_vk` on stdin. That field is the 32-byte Schnorr key. The guest prints it in the statement. The signature covers that stdout. A verifier rebuilds the stdout with the key it pins and checks BIP-340. A prover who substitutes the key changes the stdout, and the pinned check fails. A previous version-16 spell is checked with that input key. The guest does not treat the key bytes inside the previous statement as the trust root.

`is_correct` still runs app contracts through `AppRunner` (`charms-client/src/lib.rs`). That runner uses wasmi, so app wasm runs inside the guest, which itself runs inside teeVM's wasmi. The host store allows one instance. The nested runner is ordinary guest code, so that limit does not block it. teeVM does not meter Wasmi fuel. The proposed answer to question 4 is that this nested execution must fit the 40 billion instruction message. U1 measures it and stops if it does not.

Previous transactions of version 16 are checked with BIP-340 over their rebuilt stdout, using `self_spell_vk`. Previous transactions of version 0 through 15 are checked with the existing Groth16 code, compiled into the WASI module. A version-15 checker cannot check a version-16 certificate. Spending a version-16 output requires a version-16 spell.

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

Version 16 does not call `addresses` or `sign_and_submit` for an output that spell created. The user's own key spends that output. The next spell accepts it when the creating transaction's teeVM certificate verifies. That signature is over the spell statement. It is not a Bitcoin or Litecoin witness. Question 9 is closed: the transaction has no Charms fee and no Scrolls fee. Questions 8 and 10 are still proposals about spends of outputs an older spell already locked to a canister key. Those spends still call `sign_and_submit` under the proposal, and that call verifies the version-16 spending spell, so the runbook upgrades the two canisters before such a spend. The deployed `check_fee` still runs on that old path.

`scrolls_ethereum` and `charms_metadata` are not this path. They stay.

### Cardano Scrolls at v16

`scrolls_cardano` (`tty7k-waaaa-aaaak-qvngq-cai`) does not generate addresses. Its service is `sign`, `certify_final`, `vkey`, `finality_vkey`, `config`, and the cycle helpers. `config.fee_address` stays for versions 0 through 15. A version-16 transaction does not pay it.

What a version-16 transaction stops doing when it does not spend an output locked to the current script:

- `from_spell` does not add `SCROLLS_VKEY_HASH` and does not add the withdraw-0 from `SCROLLS_WITHDRAW_SCRIPT_HASH`.
- `make_transactions` does not call `sign`. The canister does not add an Ed25519 witness.
- The datum output is not paid to `fee_addr_bytes`. It is paid to the user's change address. The lovelace is the minimum the datum requires.
- Versions 0 through 15 keep the signer, the withdrawal, `sign`, and the fee address. `verify_tx` still checks their Groth16 proof and their fee address. The CIP-68 reference-NFT mint bypass stays.

What stays when the transaction spends an output locked to the current script:

- That input is spent with the current script bytes. `policy_id` and `proxy_script_hash` hash those bytes, so a new script cannot stand in for them.
- The transaction still lists the Scrolls vkey, still builds the withdraw-0, and still calls `sign`, because that is what the deployed script checks.
- `sign` calls `verify_tx`. The deployed canister rejects a teeVM certificate and rejects a datum output that does not pay `fee_address`. The runbook upgrades `scrolls_cardano` before this spend: version 16 checks BIP-340 and does not require `fee_address`. Versions 0 through 15 stay as they are.

What checks the certificate:

- The inline datum for version 16 is CBOR of `(NormalizedSpell, Proof, Vec<u32>)`. `Proof` is the 64-byte teeVM certificate. The `Vec<u32>` is the input permutation. A transfer that has no mint and no script input still has this datum, which extract already finds on one of the last two outputs. Versions 0 through 15 stay `(NormalizedSpell, Proof)` and still read the permutation from the withdraw redeemer.
- A new script, not an edit of `CHARMS_APP_PROXY_SCRIPT`, rebuilds the stdout and checks BIP-340. It reads the permutation from the datum. It does not require `SCROLLS_VKEY_HASH` and does not check a fee. New mints and new script-locked outputs use it. The pinned Schnorr key is a script parameter.
- The client and the guest apply the datum permutation before they check the same signature. Neither asks the canister whether the proof was valid.

Finality that stays:

- `certify_final` checks Mithril, then signs the tx-body hash on the `FINALITY` derivation path.
- The client stores that as `CardanoTx::WithFinalityProof` and checks it with `FINALITY_VKEY` in `proven_final`. The charms CLI in this repo does not call `certify_final`.
- Version 16 skips the spell check in front of the Mithril check. The finality signature stays. Q13 asks to confirm that split.
- `vkey` and `finality_vkey` stay. Older transactions and the finality verifier read them.

A version-16 transaction that does not spend a current-script output does not call `sign`. The one that does needs the `scrolls_cardano` upgrade above. `certify_final` also calls `verify_tx`. The proposed answer to question 13 keeps Mithril only if that method skips the spell check and the fee-address check for version 16. Publishing the new script does not change the canister. The implementation pull request adds the new script source. It does not deploy it.

teeVM's WASI host provides stdin, stdout, arguments, clocks frozen at 0, and `random_get`. It accepts only `wasi_snapshot_preview1` imports, plus exports `_start` and `memory`. The guest must not import anything else. Ethereum raw-transaction decode stays in `src/ethereum_raw.rs` (`ethereum-host-spell-stays-out-of-the-guest.md`). The app runner keeps its own shim for app contracts and does not forward `clock_time_get` to teeVM.

### Risks and Dependencies

- The guest links `charms-client`, which links Bitcoin, Cardano, the Groth16 verifier, and `charms-app-runner`. teeVM rejects a module with a non-WASI import. `getrandom` and similar crates have to resolve to WASI or to pure Rust. This is the main porting risk for U1.
- The 40 billion instruction message, 64 MiB of memory, 1 MiB of stdout, and the 2 MiB ingress cap are constants of the current teeVM build (`guest/mod.rs`, `DESIGN.md`). The statement has to fit in stdout. The encrypted private input has to fit in the ingress message. U1 measures a representative spell, including one that verifies an older Groth16 previous transaction, and stops if it does not fit.
- A signature attests the canister code. Controllers who can upgrade teeVM can change what a signature means. Q7 records that trust. It is not a mathematical proof, which `DESIGN.md` states.
- `scrolls_bitcoin`, `scrolls_litecoin`, and `charms_metadata` call `extract_and_verify_spell`. Until the runbook upgrades them, a canister still running the old wasm rejects a version-16 certificate. Version 16 Bitcoin and Litecoin proving does not need `addresses` or `sign_and_submit` for a new output. A version-16 spell that spends a pre-v16 Scrolls output still calls `sign_and_submit` under the proposed answer to question 10, and that method verifies `tx_to_sign`, so those upgrades have to land before that spend. A version-16 Cardano transaction that spends an output locked to the current script still calls `sign`, so `scrolls_cardano` has to accept the teeVM certificate and a datum output that does not pay `fee_address` before that spend. A transaction that does not spend such an output does not call `sign`. `scrolls_ethereum` certifies beacon finality. It does not verify spell proofs.
- Question 9 removes the Charms fee and the Scrolls fee from a version-16 transaction. The deployed `sign_and_submit` still runs `check_fee` if question 10's path calls it. The Cardano contract does not check a fee. `CHARMS_APP_PROXY_SCRIPT` does not check BIP-340 until the new script bytes land. A version-16 Cardano transaction is not valid on chain before that.
- `CharmsApply` on the named proxy still calls `ISP1Verifier.verifyProof` until the runbook upgrades the implementation. Off-chain verifiers and the contract disagree during that window.

### Alternatives considered

- Keep the wrapper as a second teeVM module that signs the checker's signature. teeVM binds keys per module and signs that module's stdout only. Two modules would be two signatures and two pins, and the outer module would not be verifying an SP1 proof. KTD1 drops the wrapper.
- Put Groth16 and the teeVM certificate both on version 16, or move teeVM to a new spell version. The version-16 key note says one version verifies under one statement key. Ivan confirmed there is no published version-16 key, so KTD2 replaces `0x00764be8…fa4e9` in place and does not also accept it.
- Keep the earlier two-signature certificate. Ivan first required ECDSA and Schnorr. Main now signs raw stdout, and ECDSA refuses any stdout that is not 32 bytes, so that pair cannot sign the spell statement. Ivan then chose BIP-340 alone. KTD3 follows that. `ecrecover` is not the Ethereum check.
- Keep the Cardano co-sign so the withdraw redeemer can carry the input permutation. Ivan closed question 11 the other way. The new script checks BIP-340. The current script bytes stay, because they are the existing policy IDs. A transaction that does not spend one of those outputs drops the signer and the withdraw-0, and the permutation lives in the inline datum, which a transfer with no script redeemer still has. KTD8 follows that.

Bake-off was skipped. The algorithm, the signed bytes, and the single module are specified by `signing.rs`, `to_serialized_pv`, and the teeVM `run` method. Comparing them needed that evidence, not a prototype.

## Implementation Units

### U1. WASI spell guest

- **Goal:** `charms-spell-checker` becomes the single WASI program teeVM can deploy, and the prove path no longer builds `charms-proof-wrapper`.
- **Requirements:** R1, R2
- **Dependencies:** none
- **Files:** `charms-spell-checker/src/lib.rs`, `charms-spell-checker/Cargo.toml`, `charms-spell-checker/Dockerfile`, `charms-spell-checker/check-guests.sh`, `.github/workflows/guests.yml`, `charms-proof-wrapper/`
- **Approach:**
  - Replace `sp1_zkvm::io::read_vec` and `commit_slice` with stdin and stdout. Stdin stays CBOR `SpellProverInput`. `self_spell_vk` stays the 32-byte Schnorr key. Version-16 stdout is CBOR of `([u8; 32], NormalizedSpell)`.
  - `self_spell_vk` is printed. It is not a constant in this crate. The guest uses it when it checks an earlier version-16 certificate.
  - Target `wasm32-wasip1`. The module must pass teeVM `validate`: WASI preview 1 imports only, `_start` with empty params and results, exported `memory`.
  - Leave `src/ethereum_raw.rs` in the root crate.
  - Stop compiling the wrapper into the prove path. Keep the crate only if an older test still builds the ELF. Prefer deleting it once those tests are gone.
  - Do not call mainnet `deploy` from this unit.
- **Patterns to follow:** `charms-spell-checker/src/lib.rs` `run`, and teeVM `guests/sha256-preimage` for the WASI shape (stdin in, stdout out).
- **Test scenarios:**
  - Happy path: a known-good `SpellProverInput` on stdin exits 0 and stdout equals the version-16 statement, including the Schnorr key from that input.
  - Edge: stdout for a spell at the large end of current fixtures stays under 1 MiB, and the encrypted stdin is noted against the 2 MiB ingress cap.
  - Error: `is_correct` returning false exits non-zero and writes nothing that a caller could treat as a signature.
  - Integration: the wasm imports are only `wasi_snapshot_preview1`, and a local wasmi run with clocks forced to 0 still accepts a spell whose apps do not read the outer clock.
  - Cap: stdout for those spells stays under 1 MiB. Do not record Wasmi fuel as the acceptance cap. teeVM sets `consume_fuel(false)`. The instruction budget is the ICP message's 40 billion, which a local wasm test cannot read. A `run` that hits that limit is observed in the runbook.
- **Verification:** The wasm builds with the repo toolchain, and `validate` would accept it. Stdout size is in the test output. Instruction fit is not claimed from a local fuel number.

### U2. Version-gated verification

- **Goal:** Every in-repo verifier checks the version-16 BIP-340 signature and leaves older versions on Groth16.
- **Requirements:** R3, R4, R5
- **Dependencies:** U1
- **Files:** `charms-client/src/tx.rs`, `charms-client/src/bitcoin_tx.rs`, `charms-client/src/litecoin_tx.rs`, `charms-client/src/cardano_tx.rs`, `charms-client/src/ethereum_tx.rs`, `charms-client/src/lib.rs`, `charms-lib/src/lib.rs`, `scrolls/src/scrolls_bitcoin/src/lib.rs`, `scrolls/src/scrolls_litecoin/src/lib.rs`, `scrolls/src/scrolls_cardano/src/lib.rs`, `scrolls/src/charms_metadata/src/lib.rs`
- **Approach:**
  - In `finish_extract`, the Cardano extract path, and `EthereumTx::verify_proved_spell`, version 16 rebuilds the stdout with the pinned Schnorr key and checks the BIP-340 signature. The stdout is not taken from a key in an untrusted blob. Version 16 reads the Cardano input permutation from the inline datum. Versions 0 through 15 still read the withdraw-0 redeemer.
  - `verify_snark_proof` stays in the guest, and in the Scrolls builds that still accept versions 0 through 15. The version-16 library targets do not call it and do not link the SP1 verifier.
  - Litecoin already delegates to the Bitcoin extract (`charms-client/src/litecoin_tx.rs`).
  - `SPELL_VK` in `charms-lib` is the Schnorr key the runbook will paste. The guest crate does not hold that constant. Until that paste, tests pass an explicit test key. Do not present `0x00764be8…fa4e9` as a version-16 key after this unit.
  - A version-16 transaction does not call `scrolls_cardano.sign`. `verify_tx` stays as it is for versions 0 through 15, including the fee-address check and the Groth16 check. If question 13 is accepted, `certify_final` skips both the spell check and the fee-address check for version 16 and still signs the Mithril finality. No new canister method.
  - `scrolls_bitcoin` and `scrolls_litecoin` `verify_spell` checks a version-16 spending spell with BIP-340 and the pinned Schnorr key. Versions 0 through 15 keep Groth16. `sign_and_submit` already calls that check on `tx_to_sign` before `check_fee` and the sighash. A new version-16 output still does not call these canisters. The deployed upgrade is the runbook. `v14_sign_inputs` still delegates only the witness to `lmbwh-3qaaa-aaaak-qunha-cai`.
  - A failed version-16 check on Bitcoin or Litecoin still becomes an empty virtual spell. Ethereum still returns the error.
- **Patterns to follow:** `finish_extract` in `charms-client/src/bitcoin_tx.rs` and `spell_vk` in `charms-client/src/tx.rs`.
- **Test scenarios:**
  - Happy path: AE1 on a Bitcoin transaction, the same CBOR payload on a Litecoin transaction, and a Cardano inline datum of those same bytes.
  - Happy path: AE2 with an existing version-15 fixture.
  - Edge: a version-16 spell whose embedded form has `ins: None` fails the signature check if verification forgets to copy inputs back.
  - Error: a 64-byte certificate under a different key, a truncated certificate, and a version-16 Groth16 blob all fail when mock is false.
  - Error: AE4 for Bitcoin and for Ethereum.
  - Integration: `scrolls_bitcoin`, `scrolls_litecoin`, `scrolls_cardano`, and `charms_metadata` still call `extract_and_verify_spell` and reject the bad-proof fixture they already have. A version-16 spending transaction that includes a pre-v16 Scrolls input passes `verify_spell` on the upgraded Bitcoin and Litecoin canisters, and `v14_sign_inputs` is still forwarded for the witness only.
- **Verification:** Client tests pass for versions 15 and 16 on each chain enum. Canister crates compile against the new client.

### U3. Client library and CLI

- **Goal:** The library and `spell prove` obtain the version-16 Schnorr signature from teeVM with the user's principal, and they stop asking Bitcoin and Litecoin Scrolls for a new address.
- **Requirements:** R4, R6, R8, R9
- **Dependencies:** U1, U2
- **Files:** `src/lib.rs`, `src/cli/mod.rs`, `src/cli/spell.rs`, `src/spell/prove.rs`, `src/spell/prove_spell_tx.rs`, `src/spell/validate.rs`, `src/tx/scrolls_bitcoin.rs`, `src/tx/cardano_tx/mod.rs`, `src/tx/bitcoin_tx.rs`, `charms-client/src/request.rs`, `charms-lib/src/lib.rs`
- **Approach:**
  - For a version-16 prove, call teeVM `prepare` once and `run` once, as in F1. `schemes` is `[Schnorr_Secp256k1]`, the Candid variant, not a positional index. The caller passes an ICP principal, set statically or from Internet Identity. The private input is CBOR `SpellProverInput`, sealed with `envelope::seal` for that same principal. The proof is `signatures[0]`.
  - Do not add a Charms fee output and do not call `ensure_hosted_funding` for version 16. `CHARMS_FEE_SETTINGS` is not a version-16 input. Versions 0 through 15 may still use the current fee helper until those paths leave.
  - `POST /spells/prove` in `src/cli/server.rs` is not the version-16 prove path. The same library call is what the CLI, a Rust crate, and the Wasm module or component use. `charms-lib` already exposes verification to JavaScript. This unit adds the prove call beside it. It does not put a Charms canister or backend between the user and teeVM.
  - A version-16 Bitcoin or Litecoin spell does not call `fill_scroll_outputs`. A version-15 or earlier spell on those chains still does.
  - A version-16 Cardano spell that does not spend an output locked to `CHARMS_APP_PROXY_SCRIPT` does not call `sign`, does not set `disclosed_signer`, and does not build the withdraw-0. It writes the input permutation into the inline datum and addresses that output to the change address. A spell that spends such an output still calls `sign` for that input. Versions 0 through 15 still call `sign`.
  - Keep `clear_inputs_and_coins` for Bitcoin, Litecoin, and Cardano. Ethereum keeps inputs in `EthereumTx.spell` and puts the signature in `EthereumTx.proof`. The `CHET` prefix stays.
  - `spell vk` prints the protocol version, the module BLAKE3, and the Schnorr public key. The statement commits the Schnorr key. The module hash is not part of the signature.
  - `spell check` stays a local wasm run and does not call teeVM.
  - Mock prove does not call teeVM.
  - Drop `APP_SP1_PROVER`, `SPELL_SP1_PROVER`, `NETWORK_PRIVATE_KEY`, and `CHARMS_PROVE_API_URL` from the version-16 prove path. The principal replaces the network key. The version-16 library does not depend on SP1. The guest crate is the one that still enables Groth16 verification of versions 0 through 15.
  - Build the same library three ways: the native crate, `wasm32-wasip1` as the CLI command for Wasmtime, and a Wasm module or component for the browser, Node, and Bun. Those three builds do not link the SP1 verifier.
  - The canister URL is configuration. The unit does not hardcode a secret or a principal.
- **Patterns to follow:** `src/spell/prove_spell_tx.rs` `prove_spell_tx`, and the current `spell prove` flag set.
- **Test scenarios:**
  - Happy path: a mock version-16 prove returns a transaction whose proof verifies only with mock on, and the transaction has no Charms fee output.
  - Edge: an Ethereum native spell still gets an empty proof and does not call teeVM.
  - Error: a missing principal, a teeVM `GuestFailed`, or `InvalidOutput` fails the prove command and writes no transaction.
  - Integration: `spell vk` output names version 16, a 32-byte module hash, and a 32-byte Schnorr key.
  - Integration: AE5, a version-16 Bitcoin or Litecoin prove does not call `addresses`. A version-15 fixture still would.
  - Integration: AE6's builder does not call Cardano `sign` and does not write a withdraw-0. The permutation is in the inline datum. AE7's builder still calls `sign`.
  - Integration: the `wasm32-wasip1` CLI and the browser or Node module build, and neither links an SP1 crate.
- **Verification:** CLI tests cover mock prove, native Ethereum, and `spell vk`. The two Wasm builds succeed. A live teeVM call is the runbook, not this unit.

### U4. Ethereum verifier source

- **Goal:** `CharmsApply` can check the BIP-340 signature over `SpellCodec.publicValues`, with no mainnet deploy in the pull request.
- **Requirements:** R4, R5, R6
- **Dependencies:** U2
- **Files:** `ethereum/src/CharmsApply.sol`, `ethereum/src/libraries/SpellCodec.sol`, `ethereum/src/interfaces/ISP1Verifier.sol`, `ethereum/script/Deploy.s.sol`, `ethereum/test/`
- **Approach:**
  - Check BIP-340 in Solidity over the raw stdout, matching teeVM `verify` for `Schnorr_Secp256k1`. The message is the rebuilt statement, of any length. Do not hash it before the BIP-340 check. `ecrecover` does not check this signature. teeVM does not ship the Solidity.
  - `applySpell` rebuilds the version-16 statement: Schnorr key, then spell CBOR. `PROGRAM_VKEY` is the Schnorr key. `SpellCodec.publicValues` for older versions stays the current encoding.
  - Leave the native and placeholder empty-proof branches. Leave `MAX_PUBLIC_VALUES` at 96 KiB.
  - `Deploy.s.sol` documents `upgradeToAndCall` onto the existing proxy and the new implementation's constructor args. It does not broadcast.
  - The SP1 verifier artifact stays in the repo for the version-15 test vector (`ethereum/test/Sp1Verifier.t.sol`).
- **Patterns to follow:** `CharmsApply.applySpell` and `SpellCodec.publicValues`.
- **Test scenarios:**
  - Happy path: a 64-byte certificate is accepted when the signature matches the rebuilt stdout. Flipping one byte of the stdout or the signature is rejected. A different Schnorr key is rejected.
  - Edge: AE3, empty proof, native spell, no verifier call.
  - Error: a version other than 16 reverts with `UnsupportedVersion`. A proved spell with an empty proof reverts with `ProofRequired`.
  - Integration: the version-15 Groth16 vector still passes `Sp1Verifier.t.sol` against the stock verifier. The new `CharmsApply` test does not claim that vector is a version-16 proof.
- **Verification:** `forge test` passes. The deploy script contains the upgrade steps and does not send a transaction.

### U6. Cardano BIP-340 contract

- **Goal:** A new Cardano script accepts a version-16 mint or spend only when the 64-byte BIP-340 signature matches the rebuilt stdout, and the current script bytes stay so existing policy IDs stay.
- **Requirements:** R4, R9
- **Dependencies:** U2
- **Files:** `charms-client/src/cardano_tx.rs`, `src/tx/cardano_tx/mod.rs`
- **Approach:**
  - Add a new script constant. Leave `CHARMS_APP_PROXY_SCRIPT` byte-for-byte as it is. `policy_id` and `proxy_script_hash` for a version-16 app use the new bytes. The same functions for an existing app keep using the current bytes.
  - The new script reads the inline datum, applies the permutation stored there, rebuilds CBOR of `(Schnorr key, spell)`, and checks BIP-340. The pinned key is a script parameter, the same way an app verification key is a parameter today. Do not check a fee. Do not require `SCROLLS_VKEY_HASH`.
  - `extract_input_permutation` reads the datum field for version 16, including a transaction that has no mint redeemer and no spend redeemer. Versions 0 through 15 still read the withdraw-0 redeemer.
  - The unit adds the new script bytes in the repo. It does not submit them to mainnet and it does not change the current constant.
- **Patterns to follow:** `policy_id` and `proxy_script_hash`, which apply parameters to `CHARMS_APP_PROXY_SCRIPT` with `uplc`.
- **Test scenarios:**
  - Happy path: AE6, a version-16 datum and a matching signature pass the script and the client.
  - Error: a flipped signature byte or a missing permutation fails. A version-16 transaction that does not spend a current-script output fails if it lists the Scrolls vkey.
  - Integration: AE7 spends a current-script output with the unchanged bytes and still calls `sign`. A version-15 fixture still builds the withdraw-0 and still calls `sign`. The policy ID of an app parameterized onto the current bytes does not change.
- **Verification:** The script unit test and the client extract test pass. No mainnet submit.

### U5. Docs that still describe version 16 as Groth16

- **Goal:** Operator docs match KTD2 and name the runbook.
- **Requirements:** R6, R7
- **Dependencies:** U2, U3, U4, U6
- **Files:** `CLAUDE.md`, `CHIPs/CHIP-0020/README.md`, `scrolls/BITCOIN-V16.md`, `README.md`
- **Approach:**
  - Update the proof-pipeline paragraphs so version 16 is the one BIP-340 signature and older versions remain Groth16.
  - State the version-16 cut: the user principal pays teeVM and there is no Charms fee or hosted proving API; the library is a Rust crate, a WASI command for Wasmtime, and a Wasm module or component, and those builds do not depend on SP1; Bitcoin and Litecoin do not call `addresses` or `sign_and_submit` for a new output; a new Cardano script checks BIP-340 and the current script bytes stay; a transaction that does not spend a current-script output has no Scrolls signer, no withdraw-0, no `sign`, and no `fee_address`, and its permutation is in the datum; Mithril finality stays only as the proposed answer to question 13.
  - Add the runbook steps: build the wasm. Stop teeVM and wait until no run is in flight, upgrade ledger `thdmq-qqaaa-aaaay-aae4a-cai`, then upgrade teeVM `tacke-5iaaa-aaaay-aae4q-cai`. Then `deploy` the wasm, record the BLAKE3 and the Schnorr public key, and paste that key into `SPELL_VK`, the Charms Cardano contract, and the new `CharmsApply`. Do not paste the key into the guest wasm. Publish the new Cardano script. Do not replace `CHARMS_APP_PROXY_SCRIPT`. Upgrade `scrolls_bitcoin` and `scrolls_litecoin` so `sign_and_submit` checks a version-16 spending spell with BIP-340 before it signs a pre-v16 Scrolls input. Upgrade `scrolls_cardano` so `sign` and, if question 13 is accepted, `certify_final` accept a version-16 certificate and a datum output that does not pay `fee_address`. That upgrade is what lets a version-16 spell spend an output locked to the current script, and what lets `certify_final` sign the Mithril path. Upgrade `charms_metadata` with the same client check. It is not on the spend path. Then `upgradeToAndCall` the Ethereum proxy. State that Ivan's assistant runs those steps. A new version-16 output does not need the Bitcoin or Litecoin upgrade. A version-16 spell that spends a pre-v16 Scrolls output does. A version-16 Cardano transaction that does not spend a current-script output does not call `sign`. Upgrading teeVM before the ledger leaves the $10.10 reservation charged, because the older ledger cannot credit the unused part back.
  - Quote teeVM only for behavior this plan already cites. Do not describe `teevm.run` as a service.
- **Patterns to follow:** the existing runbook tone in `scrolls/BITCOIN-V16.md`.
- **Test scenarios:**
  - Test expectation: none. These are prose edits. The review check is that every remaining "version 16" Groth16 sentence is either updated or explicitly limited to versions 0 through 15.
- **Verification:** A search for the old `SPELL_VK` hex in docs finds it only as the unpublished version-16 SP1 key this plan replaces in place.

## Verification Contract

Implementation pull requests run:

- `cargo test` from the workspace, including `charms-client`, `charms-lib`, and the CLI spell tests.
- `cargo test` in `charms-spell-checker` for the stdin and stdout guest.
- `forge test` in `ethereum/` for the BIP-340 check, the native empty proof, and the existing v15 SP1 vector.
- The guest stdout size from U1, reported in the pull request, compared with 1 MiB. Instruction fit is a runbook observation against the 40 billion message, not a local Wasmi fuel number.

This plan's pull request adds only this document. Its check is review, not a prover run.

`release:validate` does not apply. No behavioral skill eval applies.

## Definition of Done

- U1 through U6 are landed, and each unit's verification holds.
- AE1 through AE7 pass in CI. The version-16 Wasm library and the WASI CLI build, and neither links SP1.
- Versions 0 through 15 still verify with their frozen keys. The version-16 path does not accept `0x00764be83874ba96706a4134fc8c09ccc40f60a2988a6106f9a9134b1acfa4e9` as a live signing key.
- No implementation diff deploys teeVM, a Scrolls canister, or an Ethereum contract, and none commits a secret or a guessed mainnet key.
- Abandoned guest experiments are not left in the diff.
- The runbook exists in the docs U5 names, and the mainnet steps are still unrun unless Ivan's assistant has run them outside these pull requests.

## Appendix

### Chain containers

| Chain | Where `(spell, proof)` lives | Version-16 verification change |
| --- | --- | --- |
| Bitcoin | One zero-value `OP_RETURN`: push `spell`, push CBOR `(NormalizedSpell, Proof)`. `src/tx/bitcoin_tx.rs`, `charms-client/src/bitcoin_tx.rs`. `ins` and `coins` are cleared in the embedded spell. | `Proof` is the 64-byte BIP-340 signature. `finish_extract` copies inputs and coins back, rebuilds the stdout as CBOR of `(Schnorr key, filled spell)`, and checks the signature over those bytes. No Scrolls address and no `sign_and_submit` for a new output. Bitcoin consensus does not check this stdout. |
| Litecoin | The same `OP_RETURN` layout. Extract delegates to the Bitcoin path (`charms-client/src/litecoin_tx.rs`). | Same check and the same Scrolls cut as Bitcoin. |
| Cardano | Inline datum of bounded bytes on its own output (`src/tx/cardano_tx/mod.rs`). Extract reads a datum on one of the last two outputs. Version 16's datum is `(spell, proof, permutation)` and that output pays the change address. Versions 0 through 15 stay `(spell, proof)`, pay `fee_address`, and still read the permutation from the withdraw-0 redeemer (`charms-client/src/cardano_tx.rs`). | A new script checks the 64-byte BIP-340 signature. `CHARMS_APP_PROXY_SCRIPT` is unchanged, so existing policy IDs stay. A transaction that does not spend a current-script output has no Scrolls vkey, no withdraw-0, and no `sign`. One that does still calls `sign`. `certify_final` is the proposed Mithril path in question 13. |
| Ethereum | `EthereumTx.spell` is the full spell CBOR, inputs included. `EthereumTx.proof` is separate. The envelope is `CHET` plus CBOR (`charms-client/src/ethereum_tx.rs`). | Client and `CharmsApply` rebuild the stdout and check BIP-340. `ecrecover` is not this check. Native and placeholder proofs stay empty. |

### teeVM calls the prover uses

`deploy` is the runbook. It takes the wasm module and returns `vk` (BLAKE3) and `public_keys`, one `{scheme, public_key}` per algorithm, in `SignatureScheme::ALL` order. The algorithms are `Ecdsa_Secp256k1` (33-byte key, 64-byte signature over a raw 32-byte stdout), `Schnorr_Secp256k1` (32 and 64, BIP-340 over raw stdout of any length), `Ed25519` (32 and 64), and `Falcon_1024` (1793 and 1280). The version-16 call asks only for `Schnorr_Secp256k1`. `public_keys(vk, schemes)` returns the stored key blobs in the requested order. The list must name at least one scheme. An empty list is `InvalidArgument("schemes must name at least one")` before any key is read and is not charged. A repeated scheme is `InvalidArgument` the same way. One or more distinct schemes cost $0.01 once.

`prepare(vk, nonce)` returns an HPKE public key for that module and nonce. The KEM is ML-KEM-1024 with P-384 (KEM id `0x0051`), HKDF-SHA256, and ChaCha20-Poly1305. The public key is 1665 bytes: a 1568-byte ML-KEM encapsulation key and a 97-byte uncompressed P-384 point. The wire format is that 1665-byte encapsulated key followed by the ciphertext, `1665 + len(plaintext) + 16` bytes. A missing module still returns the key inside `PrepareError`, so the client can encrypt before the module is stored. The encryption key does not depend on the caller. The HPKE info is `"teevm/v0/private-input" || VK || nonce || u32be(len) || principal`, where `principal` is `Principal::as_slice()` of the caller that will call `run`. The version-16 prove uses one nonce and seals for that same principal. [teevm/teevm#32](https://github.com/teevm/teevm/pull/32) is the change from X25519. It is main `a35dc47ac1982fbc65d3696fc38ea43245200d28`.

`run` takes `schemes`, `nonce`, and `encrypted_input`. It has no `public_input`. It decrypts stdin for the caller and runs `_start` once with argv `guest`. A ciphertext sealed for another principal is `DecryptionFailed`. The reservation is taken before decryption, and the unused part is credited back, so a bad ciphertext is not free. `RunResponse` is `signatures`, in request order, and `committed` (the raw stdout). BIP-340 signs that stdout with `verify_raw`. There is no statement wrapper. An empty `schemes` list is rejected before the guest starts and is not charged. A repeated scheme is rejected the same way. If `Ecdsa_Secp256k1` is named and stdout is not 32 bytes, the run returns `InvalidOutput` and signs nothing. The version-16 certificate is one call with `[Schnorr_Secp256k1]`. Prices are fixed in the build. Before compiling, `run` charges $10.10 and credits back what the guest did not use: $0.10 plus `ceil(instructions × 25,000 / 1,000,000)` microcents, where the count is `performance_counter(0)`. The ledger refuses that reservation when the balance would go below zero. `GUEST_MEMORY_LIMIT` is 64 MiB, and `STDOUT_LIMIT` is 1 MiB. There is no `GUEST_FUEL`. The message stops at 40 billion instructions.

### Directive check

The assignment asked for one program in place of both guests. The wrapper cannot be ported: teeVM signs stdout and does not verify an SP1 proof. The single program is the checker. Ivan confirmed version 16 has not been released, so the teeVM check replaces the unpublished version-16 SP1 key in place and the spell version stays 16. Ivan's later constraints are KTD3, KTD7, and KTD8: one BIP-340 signature, no new Bitcoin or Litecoin Scrolls address or spend signature, and no spell-proof check inside `scrolls_cardano`. Ivan then closed questions 6, 9, 11, and 12. The user's principal pays teeVM, there is no Charms fee and no Scrolls fee, and the version-16 library compiles to a WASI command and to a Wasm module or component because it does not depend on SP1. The guest still verifies older Groth16 proofs. A new Cardano script checks BIP-340. The current script bytes stay. The input permutation is in the inline datum. A transaction that spends an output locked to the current script still calls `sign`. [teevm/teevm#30](https://github.com/teevm/teevm/pull/30) landed as `ccd0a7545614b401b90ca435fad60b51b278b8b4`. Main is `d5ae5df965c8b8f4ac97f7529a889b414b1388fd`, and that signature is still BIP-340 over the raw stdout. The guest still receives the Schnorr key on stdin. teeVM does not ship the chain verifiers. Questions 4, 5, 7, 8, 10, and 13 still have proposed answers, and those answers are pending Ivan's review.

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

- **Objective:** Version 16 proves a spell by asking teeVM to run one guest and sign its stdout. The same client library does that from Rust, a browser, Node, or Bun. Pre-v16 Groth16 proofs still verify. New transactions do not pay a Charms fee or a Scrolls fee.
- **Means:** One BIP-340 signature over the guest's raw stdout. On-chain verification where the chain can check that signature. The client and the next guest where it cannot. (KTD1, KTD3)
- **Authority:** Ivan's decisions already recorded below, then this simplification, then teeVM main `540829ecae16a205c2e5fc94df5da8bd396c89df`.
- **Stop conditions:** Stop if the guest does not fit teeVM's current caps. Do not turn the certificate into a 32-byte sighash. Do not delete a canister that still holds the key for a pre-v16 output.
- **Execution:** This pull request is the plan. Later pull requests change code. Deploys are a runbook.
- **Who ships:** An implementer lands the code. Ivan's assistant installs teeVM, provisions the hedge, deploys the guest, publishes the new Cardano script, and upgrades `CharmsApply`.

## Product Contract

### Summary

teeVM is the zkVM. The version-16 proof is one Schnorr BIP-340 signature over the guest's raw stdout. The user calls teeVM directly and teeVM charges that user's principal. There is no Charms prover server and no Charms or Scrolls fee.

Bitcoin and Litecoin use one transaction shape. Cardano and Ethereum check the signature on chain. Bitcoin and Litecoin consensus cannot check this stdout, so the client and the next spell's guest check it. Versions 0 through 15 keep their frozen Groth16 keys. The guest is what checks those proofs. The client library does not link SP1.

### Proof

Closed with questions 1, 2, and 3.

- One `run` with `schemes: [Schnorr_Secp256k1]`. The proof is `signatures[0]`, 64 bytes. The signed bytes are the raw stdout. There is no `public_input` and no domain-separation wrapper.
- The guest prints CBOR of `(Schnorr key, spell)`. It reads that key from stdin. The module BLAKE3 is the deploy identity. It is not an input to the signature.
- Version stays 16. The teeVM check replaces unpublished SP1 key `0x00764be83874ba96706a4134fc8c09ccc40f60a2988a6106f9a9134b1acfa4e9` in place. Version 16 does not also accept that key.
- ECDSA signs only a 32-byte stdout. This statement is longer, so `Ecdsa_Secp256k1` fails the run with `InvalidOutput`. Ed25519 and Falcon-1024 are not the certificate.
- teeVM main `540829ecae16a205c2e5fc94df5da8bd396c89df` still signs raw stdout that way. [#34](https://github.com/teevm/teevm/pull/34) added the hedge. It did not change the signature.

### Client library

One library crate, `charms-client`. It is the Rust crate. The same crate builds to a Wasm module or component for a browser, Node, and Bun. The CLI is a binary that links this crate. It is not a server. A WASI build of that binary runs under Wasmtime. `charms-lib` is the Wasm entry of this API, not a second prover.

The library calls teeVM `prepare` once and `run` once. The caller passes an ICP principal, set statically or from Internet Identity. That principal is the immediate caller. It seals the private input. A shared proxy would let users submit each other's ciphertexts, so there is no Charms backend in front of `run`. `POST /spells/prove` is not a version-16 path.

The library does not depend on SP1. It does not read `APP_SP1_PROVER`, `SPELL_SP1_PROVER`, `NETWORK_PRIVATE_KEY`, `CHARMS_PROVE_API_URL`, or `CHARMS_FEE_SETTINGS` for version 16.

### Who pays

teeVM charges the caller's principal on ledger `thdmq-qqaaa-aaaay-aae4a-cai`. A `run` reserves $10.10 and credits back what the guest did not use. `prepare` and `public_keys` are $0.01. Anonymous callers are refused. Nothing in the Bitcoin, Litecoin, Cardano, or Ethereum transaction reimburses that charge. There is no Charms fee output and no Scrolls fee output.

### Deployed components

| Component | v16 | Why |
| --- | --- | --- |
| Hosted prover (`charms server`, `https://v16.charms.dev/spells/prove`) | Removed | The client calls teeVM. Question 6 is closed. |
| `charms-proof-wrapper` on the prove path | Removed | teeVM signs stdout. It does not verify an inner SP1 proof. |
| `charms-spell-checker` as an SP1 guest | Replaced | One WASI guest on teeVM. It still verifies pre-v16 Groth16 proofs. |
| Charms fee (`CHARMS_FEE_SETTINGS`, `get_charms_fee`, `ensure_hosted_funding`) | Removed from v16 | teeVM charges the caller. Question 9 is closed. |
| Scrolls fee (`check_fee`, Cardano `fee_address`) | Removed from v16 | Scrolls covenants are replaced for new outputs. A pre-v16 canister that a pre-v16 spell still calls keeps its old fee check. |
| `scrolls_bitcoin` `rpgc6-oqaaa-aaaak-qy3uq-cai` | Kept, not on the v16 path | Pre-v16 outputs are locked to this key. teeVM does not hold it. See the conflict under question 10. |
| `scrolls_bitcoin` v14 `lmbwh-3qaaa-aaaak-qunha-cai` | Kept, not on the v16 path | v14 outputs were signed by this canister. A pre-v16 spend still delegates the witness. |
| `scrolls_litecoin` `ya3wx-vqaaa-aaaak-qzmja-cai` | Kept, not on the v16 path | Same reason as Bitcoin Scrolls. |
| `scrolls_cardano.sign` `tty7k-waaaa-aaaak-qvngq-cai` | Kept, not on a new v16 transaction | The current `CHARMS_APP_PROXY_SCRIPT` bytes still require this vkey. New v16 assets use a new script and do not call `sign`. Question 11 is closed. |
| `scrolls_cardano.certify_final` | Removed from v16 | The new script checks the proof on chain. A Mithril signature from this canister is not the version-16 finality path. Question 13 records the change from the earlier proposal. |
| `scrolls_ethereum` | Kept | It follows the beacon and certifies inclusion. teeVM has no HTTP outcall. The spell stdout is not an inclusion proof. `CharmsApply` checks the spell, not the beacon. |
| `charms_metadata` | Replaced for v16 | `setMetadata` recovers `metadataSigner`, an immutable of the current `Charms` bytecode. `sign_metadata` requires a final Bitcoin transaction, takes the version from that block's header time, verifies the spell, and reads the reference NFT before it signs. The deployed canister checks Groth16, so a version-16 certificate fails closed. One metadata guest does those same checks on the transaction bytes the caller supplies, then prints `metadata_digest`. It does not fetch a chain. The upgraded `Charms` accepts that guest's BIP-340 signature. The current ECDSA check stays so pre-v16 publications still verify. The canister is not on the version-16 path. |
| `CharmsApply` at `0x7f7ab9224782dE7a20e89E6fc0DE52Ff6b48d8f0` | Kept | This is the on-chain BIP-340 check. `ecrecover` cannot do it. The proxy stays so the address does not change. |
| teeVM `tacke-5iaaa-aaaay-aae4q-cai` | Kept | This is the zkVM. |
| `teevm.run` | Not used | Main `3f27733fbc20d61b182fe4b139bd2bef463a5988` is still the one-line README. |

### On-chain verification

The signed message is CBOR of `(Schnorr key, spell)` after the chain's own inputs and amounts are copied back. Every verifier rebuilds those bytes and checks BIP-340. None of them trusts a key carried in an untrusted blob.

| Chain | Where the proof sits | Who checks it | What remains, and why |
| --- | --- | --- | --- |
| Bitcoin | One `OP_RETURN`: push `spell`, push CBOR `(NormalizedSpell, Proof)`. `ins` and `coins` are absent in the embedded spell. | The client and the next spell's guest. | Consensus cannot check BIP-340 over an arbitrary message. `OP_CHECKSIG` and a Taproot script-path witness check a 32-byte sighash. teeVM's own note says the Taproot witness is for that sighash, not for this stdout. Making the stdout a sighash would replace the spell statement. Question 3 closed that. |
| Litecoin | The same `OP_RETURN` layout. Extract already delegates to the Bitcoin path. | The same check. | The same consensus limit. |
| Cardano | Inline datum on its own output, one of the last two outputs. Version 16 encodes `(spell, proof, input permutation)`. The output pays the user's change address. The lovelace is the minimum the datum requires. | A new Plutus script checks BIP-340. The client and the guest check it too. | The current `CHARMS_APP_PROXY_SCRIPT` bytes stay, because `policy_id` and `proxy_script_hash` hash them. A new script is a new policy. Spending an output locked to the old bytes still runs the old script, which still requires `sign`. A transfer with no mint and no script input still has the datum, so it still has the permutation. |
| Ethereum | `CHET` plus CBOR. The spell includes inputs. The proof is separate. Native and placeholder spells keep an empty proof. | `CharmsApply` checks BIP-340 over the rebuilt stdout. The client does too. `setMetadata` checks a second BIP-340 signature, from the metadata guest, over the metadata digest. That guest signs only after the creating Bitcoin transaction is proven final, and the digest binds the version to the header time. | The contracts are the on-chain piece. teeVM does not ship them. `scrolls_ethereum` stays only for beacon inclusion. `metadataSigner` stays in the new bytecode so an old ECDSA signature still verifies. |

### Bitcoin and Litecoin

One builder and one extract. Version 16 does not call `addresses` or `sign_and_submit`. It does not add a fee output. The user's key spends a new output. The certificate stays in the `OP_RETURN`. It is not a witness.

Unavoidable differences, all outside the spell container:

- Address bytes. Bitcoin and Litecoin do not share HRP or base58 versions, so `dest` and the change script differ.
- Dust. Litecoin uses its own dust threshold. Bitcoin uses the Bitcoin dust limit.
- Finality. Bitcoin proof of work is SHA256d. Litecoin proof of work is scrypt of the same 80-byte header. The Merkle proof shape is the same.

### Pre-v16 proofs

The guest verifies versions 0 through 15 with `verify_snark_proof` and the frozen key for that version. The version-16 library does not link that verifier, because the client dropped SP1. A display-only client can parse an old spell. It does not itself accept the Groth16 proof. Acceptance of that proof is the guest's check when a later spell depends on the transaction.

This is the earlier decision that the only SP1 dependency left is guest verification. It is not a silent drop of pre-v16 proofs.

### Requirements

- R1. One WASI guest (`wasm32-wasip1`) replaces both checkers on the prove path.
- R2. The guest reads stdin, checks the spell, verifies any pre-v16 previous proof, and prints CBOR of `(Schnorr key, spell)`.
- R3. Version 16 verifies under the pinned Schnorr key over that stdout. Versions 0 through 15 verify in the guest under their frozen Groth16 keys.
- R4. Bitcoin and Litecoin share the `OP_RETURN` container. Cardano keeps an inline datum. Ethereum keeps the `CHET` envelope. The version-16 proof is 64 bytes.
- R5. `charms-client` is the only proving library. It builds for Rust and for Wasm. It calls teeVM with the user's principal and adds no fee.
- R6. Bitcoin and Litecoin version-16 transactions do not call Scrolls. Cardano version-16 mints and new spends use the new script and do not call `sign`. Ethereum version-16 checks the signature in `CharmsApply`.
- R7. No version-16 path reads Charms or Scrolls fee settings.

### Actors

- A1. The user, who supplies the principal and calls the library.
- A2. A verifier: the library, the guest, the new Cardano script, or `CharmsApply`.
- A3. Ivan's assistant, who runs the teeVM install and the chain publish steps.

### Key Flows

- F1. Prove. The user supplies a principal. The library seals `SpellProverInput` for that principal, calls `prepare` once and `run` once with `[Schnorr_Secp256k1]`, and embeds `signatures[0]`. No fee output. No `addresses` call on Bitcoin or Litecoin. No `sign` call on a new Cardano transaction.
- F2. Verify. Version 16 rebuilds the stdout and checks BIP-340. An older version is checked in the guest only.
- F3. Spend a new Bitcoin or Litecoin output. The user's key signs the input. The next spell accepts it when the creating transaction's certificate verifies.

### Acceptance Examples

- AE1. A version-16 Bitcoin `OP_RETURN` verifies after inputs and coins are copied back. The same bytes verify on Litecoin.
- AE2. The guest accepts a version-15 previous transaction under `V15_SPELL_VK` and does not consult the teeVM key. The Wasm client does not link that verifier.
- AE3. An Ethereum native spell with an empty proof is accepted with no signature check.
- AE4. A bad version-16 Bitcoin signature becomes an empty virtual spell. Ethereum still returns the extract error.
- AE5. A version-16 Bitcoin or Litecoin prove does not call `addresses` and has no fee output. A non-empty `tx.scrolls` fails the spell check. A version-15 spell on that chain still calls `addresses`.
- AE6. A version-16 Cardano transaction with the permutation in the datum, no Scrolls vkey, and no `fee_address` passes the new script and the client. A transfer with no script redeemer still restores input order from the datum.
- AE7. A spend of an output locked to the current Cardano script still uses those bytes and still calls `sign`. The policy ID of an asset minted under those bytes does not change.
- AE8. `setMetadata` accepts a BIP-340 signature from the metadata guest over the metadata digest, and still accepts an ECDSA signature from `metadataSigner`. The guest refuses a transaction that is not proven final, and the signed digest binds the version to that Bitcoin header's time. A version-16 publication does not call `charms_metadata`.

### Scope Boundaries

In scope: the spell guest, the metadata guest, the version gate, the client crate and its Wasm build, dropping version-16 fee logic, the shared Bitcoin and Litecoin builder, the new Cardano script, the `CharmsApply` BIP-340 check, and the `setMetadata` BIP-340 check.

Out of scope: a sighash certificate, a second spell-proof module, deleting pre-v16 Scrolls canisters, editing `CHARMS_APP_PROXY_SCRIPT`, a hosted prover, and anything in `teevm.run`. Canister install, hedge provisioning, the new Cardano script publish, and the Ethereum upgrade are the runbook. The metadata guest is the one extra module. It is not a second way to prove a spell.

### Assumptions

- teeVM main is `540829ecae16a205c2e5fc94df5da8bd396c89df`. [#30](https://github.com/teevm/teevm/pull/30) `ccd0a7545614b401b90ca435fad60b51b278b8b4` signs raw stdout. [#32](https://github.com/teevm/teevm/pull/32) `a35dc47ac1982fbc65d3696fc38ea43245200d28` is the ML-KEM-1024/P-384 seal. [#34](https://github.com/teevm/teevm/pull/34) is the hedge and is main. Caps are unchanged: 40 billion instructions, 64 MiB, 1 MiB stdout, 2 MiB ingress. `prepare` returns 1665 bytes. The HPKE info string is unchanged.
- The hedged build is a fresh install or a reinstall, then `provision` of the operator secret S, then `deploy` of the guest. An in-place upgrade of a pre-hedge canister is unsupported. The same S reproduces the same keys. `deploy`, `prepare`, `public_keys`, and `run` return `NotReady` until S is set. The earlier runbook that upgraded teeVM in place is withdrawn for that reason.
- Mock mode does not call teeVM. A mock proof must not verify under the pinned key when mock mode is off.
- The production Schnorr key is unknown until `deploy` returns it.

### Questions

Questions 1, 2, 3, 6, 9, 11, and 12 stay closed. The text above is those decisions. Questions 4, 5, 7, 8, 10, and 13 are revisited against the simplification. Where that replaces an earlier proposal, the conflict is named. None of these reopen a closed decision.

4. The guest must fit the current caps. No larger teeVM build is in this plan. U1 stops if a measured spell, including one pre-v16 Groth16 previous transaction, does not fit. Moving `scrolls_ethereum`'s beacon client into the guest is rejected on this cap until someone measures it.

5. Do not use `teevm.run`. Certification is canister `run`.

6. Closed. The user's principal pays. There is no proving API.

7. The identity that created the canister stays the controller. The repo does not name that principal. Main now requires that controller to `provision` S before any module runs. This does not add a second controller. It does replace the in-place upgrade in the old runbook, because teeVM documents that upgrade as unsupported.

8. Confirmed. A new Bitcoin or Litecoin output is spent by the user's key. The certificate stays in the spell statement. teeVM can put a BIP-340 signature in a Taproot witness only when stdout is a 32-byte sighash. This plan does not do that. Doing it would override question 3.

9. Closed. No Charms fee and no Scrolls fee on a version-16 transaction.

10. Revised. A version-16 spell does not call `sign_and_submit` and does not spend an output locked to a Scrolls key. The canisters stay so a pre-v16 spell can still spend those outputs, including the v14 witness delegation. v16 does not upgrade them and does not pay `check_fee`. The earlier proposal said to upgrade the canisters so a version-16 spell could spend those outputs. That proposal is withdrawn. It would keep a Scrolls fee on a version-16 transaction and would keep a deployed signer on the new path. The cost is that a version-16 spell cannot move a charm that is still locked to a Scrolls key. A pre-v16 spell can. No migration is in this plan.

11. Closed. The new Cardano script checks BIP-340. The current script bytes stay. The permutation is in the datum.

12. Closed. The datum output pays the change address, not `fee_address`.

13. Revised. Version 16 does not call `certify_final`. The new script is the on-chain proof check. Chain inclusion is not a Charms canister. The earlier proposal kept a Mithril signature from `scrolls_cardano` and skipped that canister's spell and fee checks. That proposal is withdrawn. The teeVM certificate still does not prove the transaction is on chain. `vkey` and `finality_vkey` stay for older transactions.

### Sources

- teeVM main `540829ecae16a205c2e5fc94df5da8bd396c89df`, `DESIGN.md`: the hedge, the caps, and the signature table.
- `teevm/teevm.run` main `3f27733fbc20d61b182fe4b139bd2bef463a5988`.
- Guest and wrapper today: `charms-spell-checker/src/lib.rs`, `charms-proof-wrapper/src/lib.rs`.
- Client: `charms-client/src/tx.rs`, `charms-client/src/bitcoin_tx.rs`, `charms-client/src/litecoin_tx.rs`, `charms-client/src/cardano_tx.rs`, `charms-client/src/ethereum_tx.rs`.
- Builders: `src/tx/bitcoin_tx.rs`, `src/tx/cardano_tx/mod.rs`, `src/spell/prove_spell_tx.rs`, `src/spell/validate.rs`, `src/cli/server.rs`.
- Scrolls: `scrolls/src/scrolls_bitcoin/src/lib.rs`, `scrolls/src/scrolls_litecoin/src/lib.rs`, `scrolls/src/scrolls_cardano/src/lib.rs`, `scrolls/src/scrolls_ethereum/src/lib.rs`, `scrolls/src/charms_metadata/src/lib.rs`.

## Implementation Units

### U1. Guest

- **Goal:** One WASI program checks the spell and prints the stdout teeVM signs.
- **Requirements:** R1, R2, R3
- **Dependencies:** none
- **Files:** `charms-spell-checker/`
- **Approach:** Port the checker, not the wrapper. Verify pre-v16 previous proofs with the frozen keys. The metadata guest takes the same transaction bytes `sign_metadata` takes. It requires `proven_final`, reads the version from the Bitcoin header time, verifies the spell, checks the reference NFT, and prints `metadata_digest`. It does not fetch a chain and it does not check a fee. Fit stdout in 1 MiB. Instruction fit is observed in the runbook against 40 billion. Stop if it does not fit.
- **Test scenarios:** AE2. A spell that does not fit is a stop, not a teeVM patch.
- **Verification:** The guest crate tests pass. The runbook records whether a representative spell fits.

### U2. Client library

- **Goal:** `charms-client` proves and verifies version 16 with no SP1 dependency and no fee.
- **Requirements:** R3, R4, R5, R7
- **Dependencies:** U1
- **Files:** `charms-client/`, `charms-lib/`, `src/cli/spell.rs`, `src/spell/prove_spell_tx.rs`, `src/spell/validate.rs`
- **Approach:** One prove function calls teeVM with the caller's principal. Wasm build for the browser, Node, and Bun. CLI binary links the same crate. Drop the version-16 fee helpers and the prove-server path. Version 16 verification is BIP-340. Do not call `verify_snark_proof` from this crate.
- **Test scenarios:** AE1, AE3, AE4, AE5. A missing principal fails the prove. The Wasm build links no SP1 crate.
- **Verification:** `cargo test` and the Wasm build.

### U3. Chain checks

- **Goal:** Cardano and Ethereum check BIP-340 on chain. Bitcoin and Litecoin share one transaction shape.
- **Requirements:** R4, R6, R7
- **Dependencies:** U2
- **Files:** `src/tx/bitcoin_tx.rs`, `charms-client/src/litecoin_tx.rs`, `charms-client/src/cardano_tx.rs`, `src/tx/cardano_tx/mod.rs`, `ethereum/src/CharmsApply.sol`, `ethereum/src/Charms.sol`
- **Approach:** Bitcoin and Litecoin share the `OP_RETURN` builder. Litecoin keeps its address codec, dust, and scrypt finality. Add a new Cardano script. Do not edit `CHARMS_APP_PROXY_SCRIPT`. Put the permutation in the datum. Point `CharmsApply` at BIP-340 over the rebuilt stdout. Upgrade `setMetadata` so it also accepts BIP-340 over the metadata digest from the metadata guest, and still accepts ECDSA from `metadataSigner`. Do not broadcast.
- **Test scenarios:** AE1, AE6, AE7, AE8. A flipped Ethereum signature byte fails. A non-final Bitcoin transaction does not get a metadata signature. A version other than that header's time fails `setMetadata`. A version-15 Groth16 vector still passes its existing test and is not a version-16 proof.
- **Verification:** Client tests and `forge test`. No mainnet submit.

### U4. Docs and runbook

- **Goal:** Docs match this plan.
- **Requirements:** R5, R6
- **Dependencies:** U1, U2, U3
- **Files:** `CLAUDE.md`, `README.md`, `scrolls/BITCOIN-V16.md`
- **Approach:** State the component table, the four verification rows, and the runbook: fresh install or reinstall teeVM, `provision` S, `deploy` the guest, paste the spell guest's Schnorr key into the client, the new Cardano script, and `CharmsApply`, paste the metadata guest's key into the upgraded `Charms` `setMetadata` check, publish that script, `upgradeToAndCall` the Ethereum proxy. Do not upgrade a pre-hedge teeVM in place. Do not upgrade `scrolls_bitcoin` or `scrolls_litecoin` for version 16. Do not describe `teevm.run` as a service.
- **Test scenarios:** None. Prose.
- **Verification:** A search for the old version-16 SP1 key in docs finds it only as the key this plan replaces.

## Verification Contract

Implementation pull requests run `cargo test` for the workspace and the guest, the Wasm build of `charms-client`, and `forge test`. This pull request is the document only.

## Definition of Done

- U1 through U4 are landed.
- AE1 through AE8 pass.
- Versions 0 through 15 still verify in the guest. Version 16 does not accept the unpublished SP1 key as a live signing key.
- No implementation diff deploys a canister or a contract, and none commits a secret or a guessed mainnet key.
- The runbook is written and unrun unless Ivan's assistant has run it outside these pull requests.

## Conflicts recorded, not overridden

- Question 3 stays a spell-statement signature. Bitcoin and Litecoin therefore do not verify it on chain. teeVM's Taproot note is for a different stdout.
- Question 10's earlier proposal, a canister upgrade so version 16 could spend Scrolls outputs, is withdrawn. Those outputs stay on the pre-v16 path.
- Question 13's earlier proposal, a Mithril signature from `scrolls_cardano`, is withdrawn for version 16.
- The in-place teeVM upgrade in the previous runbook is withdrawn because hedged main does not support it.

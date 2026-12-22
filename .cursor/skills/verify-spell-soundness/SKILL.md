---
name: verify-spell-soundness
description: "Formally verify Charms core ZK spell soundness (`charms_client::is_correct`, `charms-spell-checker`, `charms-app-runner`, `charms-data`, `bitcoin_tx`/`litecoin_tx`) with a bounded TLA+ model checked by pinned TLC. Use whenever changing spell validation, versioned-app continuity, the simple-transfer fast path, beaming checks, Scrolls output key selection, or `prev_txs` extraction."
---

# Verify Spell Soundness

## What this verifies

**Promise:** Every spell accepted by `charms_client::is_correct` (the function asserted inside the SP1 zkVM guest `charms-spell-checker`) authenticates every committed `app_public_inputs` payload and `versioned_apps` pin, preserves every spent charm's authorization and version continuity across direct spends and cross-chain beaming, and resolves `prev_txs` unambiguously without stripping charms or swapping Scrolls keys.

**Harm if broken:** `charms-spell-checker::run` asserts `is_correct` and commits `(self_spell_vk, spell)` directly into a Groth16 proof accepted across Bitcoin, Litecoin, Cardano, and Ethereum. A prover bypassing the CLI and host preflight (`src/spell/validate.rs`) can forge a valid Groth16 proof that burns or moves user charms without executing the app contract, commits unauthenticated public inputs or unsigned `(vk, version, wasm_hash)` pins that poison future co-spends, strips legacy Taproot-witness charms, or binds Scrolls outputs under the wrong chain's canister key.

## Coverage record

- **Sync commit:** `c0674c80e4a152b7d8b9a0734e73afb69bd707e5`
- **Model:** `.cursor/skills/verify-spell-soundness/spec/SpellSoundness.tla`
- **Config:** `.cursor/skills/verify-spell-soundness/spec/SpellSoundness.cfg`
- **Runner:** `.cursor/skills/verify-spell-soundness/scripts/check-spell-soundness`

Covered files and functions:

| File | Functions |
| --- | --- |
| `guests/charms-spell-checker/src/lib.rs` | `run` |
| `charms-client/src/lib.rs` | `is_correct`, `prev_spells`, `well_formed`, `to_tx`, `ensure_no_orphan_versioned_apps`, `check_input_apps_are_referenced`, `check_prev_versioned_apps_consistency`, `check_app_version_continuity`, `collect_version_changed_apps`, `authorize_version_changes`, `beaming_txs_have_finality_proofs`, `host_scrolls`, `hosting_tx`, `scrolls_addrs_pubkey` |
| `charms-app-runner/src/lib.rs` | `AppRunner::run_all`, `AppRunner::verify_app_binary` |
| `charms-data/src/lib.rs` | `is_simple_transfer`, `token_amounts_balanced` |
| `charms-client/src/bitcoin_tx.rs` | `BitcoinTx::extract_and_verify_spell`, `BitcoinTx::virtual_spell`, `BitcoinTx::proven_final`, `LitecoinTx::extract_and_verify_spell`, `LitecoinTx::virtual_spell` |
| `charms-client/src/litecoin_tx.rs` | `LitecoinCarried::virtual_spell`, `LitecoinCarried::proven_final` |

### Does a change touch covered code?

Check both the diff since the sync commit and any uncommitted edits:

```bash
git diff --name-only c0674c80e4a152b7d8b9a0734e73afb69bd707e5 -- \
  guests/charms-spell-checker/src/lib.rs \
  charms-client/src/lib.rs \
  charms-client/src/bitcoin_tx.rs \
  charms-client/src/litecoin_tx.rs \
  charms-app-runner/src/lib.rs \
  charms-data/src/lib.rs
```

If that prints any file, inspect whether the edited hunks touch any function in the coverage table above. If they do, update the model to match the new code behavior before trusting a pass. Advance the **Sync commit** here and in `spec/SpellSoundness.tla` **only after** you confirm the model accurately describes the covered functions at the new commit and you have rerun the check.

## Run the check

One command from anywhere in the repository (requires JDK 11+ on `PATH`; automatically downloads and SHA-256-verifies pinned `tlaplus` `v1.7.4` into `${XDG_CACHE_HOME:-$HOME/.cache}/charms-formal/` on first run; finishes in ~17 seconds):

```bash
.cursor/skills/verify-spell-soundness/scripts/check-spell-soundness
```

Optional flags:

- `--only <InvariantName>` checks one invariant from `spec/SpellSoundness.cfg`.
- `--full-trace` prints the full raw TLC state trace for each violation.

Read every result with the pstack `/statechart` skill so invariant violations are shown as shortest paths in plain words and passing checks are rendered as a state chart.

## Model-to-code map

Use this table to keep `spec/SpellSoundness.tla` faithful to the Rust implementation:

| TLA+ operator / action | Rust code |
| --- | --- |
| `FirstTag` / `HostScrollsOk` | `hosting_tx` (`.find()`, first match), `host_scrolls`, `scrolls_addrs_pubkey` in `charms-client/src/lib.rs` |
| `LastTag` / `VirtualSpell` | `prev_spells` (`BTreeMap::collect()`, last match) in `charms-client/src/lib.rs`; `BitcoinTx::virtual_spell` and `LitecoinTx::virtual_spell` in `charms-client/src/bitcoin_tx.rs` |
| `ProvenFinal` | `beaming_txs_have_finality_proofs` (`by_txid`, last match) in `charms-client/src/lib.rs`; `BitcoinTx::proven_final` (`bitcoin_tx.rs`) and `LitecoinCarried::proven_final` (`litecoin_tx.rs`) |
| `PrevVersionsConsistent` | `check_prev_versioned_apps_consistency` in `charms-client/src/lib.rs` |
| `InputVersionContinuity` | `check_app_version_continuity` in `charms-client/src/lib.rs` |
| `InputVersionChanged` | `collect_version_changed_apps` in `charms-client/src/lib.rs` |
| `CanRunValidBinary` | `AppRunner::verify_app_binary` in `charms-app-runner/src/lib.rs` (verifier acceptance/execution only; kept separate from specification-level `WitnessBinaryValid`) |
| `AppExecutionOutcome` | `authorize_version_changes` and `match app_input` in `charms-client/src/lib.rs`; `AppRunner::run_all` in `charms-app-runner/src/lib.rs`; `is_simple_transfer` in `charms-data/src/lib.rs` |
| `DirectSpendSpell`, `BeamOutSpell`, `ScrollsSpendSpell`, `BeamClaimSpell`, `DualInputSpendSpell` | `charms_spell_checker::run` -> `charms_client::is_correct` (`well_formed`, `ensure_no_orphan_versioned_apps`, `check_input_apps_are_referenced`, `to_tx`, and the guards above) |

## Properties and baseline at sync commit

The checker verifies 8 safety invariants plus `TypeOK` and deadlock freedom across all reachable 1- and 2-transaction histories (`MaxSteps = 2`, 39,286 distinct states, 246,112 generated states):

| Invariant | Plain-language rule | Baseline at `c0674c8` |
| --- | --- | --- |
| `TypeOK` | Ledger and audit state remain well-typed. | PASS |
| `SpentCharmAuthorized` | Every spent charm visible in `prev_spells` is listed in `app_public_inputs`; any balance change executes a binary whose witness is independently valid. | PASS |
| `VersionContinuityPreserved` | Simple apps stay simple, versioned apps stay versioned, version `0` stays frozen with the same hash, `v > 0` stays equal/increases/freezes to `0`, same version keeps the same hash, and every version change runs a validly signed binary. | PASS |
| `NoUncheckedPublicInput` | Every accepted spell committing a non-empty `app_public_inputs[app]` payload must have executed that app's contract. | **FAIL (real finding)** |
| `NoUnauthenticatedVersionPin` | Every `(vk, version, wasm_hash)` committed in `spell.versioned_apps` must be authenticated by executing a verified binary in this spell or inherited unchanged from an authenticated spent charm. | **FAIL (real finding)** |
| `NoWitnessCharmStripping` | Spending a real enchanted UTXO cannot erase its charms by retagging or shadowing `prev_txs`. | **FAIL (real finding)** |
| `ScrollsKeyMatchesHostChain` | `host_scrolls` must check `tx.scrolls` under the hosting UTXO's true chain Scrolls pubkey. | **FAIL (real finding)** |
| `PrevTxResolutionConsistent` | `hosting_tx` (first match) and `prev_spells`/`by_txid` (last match) must resolve the host `TxId` to the same `Tx` variant. | **FAIL (real finding)** |
| `BeamingSoundness` | Beamed-out outputs cannot be spent directly on the source chain, can only be claimed once from a `proven_final` source matching its true chain onto a genuinely unenchanted placeholder UTXO. | **FAIL (real finding)** |

### Known findings at sync commit `c0674c8`

Do **not** weaken any invariant to silence these. Each finding below matches a real acceptance path in `charms_client::is_correct`:

1. **`NoUncheckedPublicInput` (`charms-client/src/lib.rs:515-531`):** When `app_input` is `None`, `is_correct` checks only `is_simple_transfer(app, &charms_tx)` and omits `x.is_empty()` (unlike `AppRunner::run_all` when `app_input` is `Some`). A prover can commit arbitrary non-empty `app_public_inputs[app]` into a valid Groth16 proof without running the contract.
2. **`NoUnauthenticatedVersionPin` (`charms-client/src/lib.rs:495-545`, `charms-data/src/lib.rs:622-641`):** A 0-in/0-out `TOKEN` (or `NFT`) app listed in `app_public_inputs` passes `ensure_no_orphan_versioned_apps` and satisfies `is_simple_transfer` (`0 == 0`) with no spent charms to constrain it. Under both `app_input = None` and `app_input = Some(empty)`, `is_correct` commits an arbitrary unsigned `(vk, version, wasm_hash)` into `spell.versioned_apps`, recreating the `check_prev_versioned_apps_consistency` poisoning vector `ensure_no_orphan_versioned_apps` was built to block.
3. **`NoWitnessCharmStripping` (`charms-client/src/bitcoin_tx.rs:115-134, 174-201`):** `BitcoinTx` and `LitecoinTx` share identical wire format and `TxId`, but `BitcoinTx::virtual_spell` parses v0–v8 Taproot-witness spells whereas `LitecoinTx::virtual_spell` parses `OP_RETURN` only and falls back to an empty spell. Passing a Bitcoin v0–v8 witness `prev_tx` wrapped as `Tx::Litecoin` (or as duplicate `[Tx::Bitcoin, Tx::Litecoin]`) strips all charms from that input, bypassing `check_input_apps_are_referenced` and allowing unauthorized burning.
4. **`ScrollsKeyMatchesHostChain` (`charms-client/src/lib.rs:1031-1068`):** `prev_txs` is a private zkVM witness and `NormalizedSpell` does not commit the host chain. Because `Tx::Bitcoin` and `Tx::Litecoin` produce the same `TxId` for identical raw bytes, retagging `prev_txs` swaps `SCROLLS_ADDRS_PUBKEY` and `SCROLLS_LITECOIN_ADDRS_PUBKEY` for the exact same committed spell.
5. **`PrevTxResolutionConsistent` (`charms-client/src/lib.rs:251-268, 898, 1031-1034`):** `prev_txs` is an un-deduplicated `Vec<Tx>`. `hosting_tx` uses `.find()` (first match wins), while `prev_spells` and `by_txid` collect into a `BTreeMap` (last match wins). Passing `[Tx::Bitcoin(tx), Tx::Litecoin(tx)]` resolves the same `TxId` to Bitcoin for `host_scrolls` and Litecoin for `prev_spells`.
6. **`BeamingSoundness` (`charms-client/src/lib.rs:308-337, 362-375`, `charms-client/src/bitcoin_tx.rs:174-201`):** A finalized beaming source can target a legacy Bitcoin v0–v8 Taproot-witness UTXO that already carries charms. Wrapping the destination transaction as `Tx::Litecoin` (or `[Tx::Bitcoin, Tx::Litecoin]`) in `prev_txs` causes `LitecoinTx::virtual_spell` to return an empty virtual spell (`outs = []`), bypassing `well_formed`'s destination-charm check (`outs.get(vout).is_none_or(...)`), skipping `check_input_apps_are_referenced` on the destination, and overwriting the destination UTXO's real charms with the beamed charms in `to_tx`.

## Triage: real bug vs. modeling error

Whenever an invariant fails after a code change (especially any of the passing baseline invariants `SpentCharmAuthorized`, `VersionContinuityPreserved`, or any finding invariant you intended to fix):

1. Inspect the shortest counterexample using `/statechart` (or `check-spell-soundness --only <Invariant> --full-trace`).
2. Translate the numbered steps directly into Rust inputs (`prev_txs`, `NormalizedSpell`, `tx_ins_beamed_source_utxos`, `app_input`, `scroll_outputs`) and replay them against `charms_client::is_correct`.
3. **If real `charms_client::is_correct` accepts the counterexample:** it is a **real bug**. Report it in the code's terms and do not weaken the invariant or hide the trace.
4. **If real `charms_client::is_correct` rejects the counterexample:** inspect which Rust guard rejected it, verify that the guard is unreachable or missing in `spec/SpellSoundness.tla`, update the model to mirror that guard faithfully, and rerun.

## Updating the verification for intended changes

When a code change intentionally alters covered functions (for example, adding a guard to fix one of the baseline findings or changing version-continuity rules):

1. Locate the corresponding operator(s) in `spec/SpellSoundness.tla` via the model-to-code map above and update them so every step matches the new Rust code.
2. Run `.cursor/skills/verify-spell-soundness/scripts/check-spell-soundness` and inspect the output with `/statechart`.
3. Confirm each newly-passing or modified invariant can still fail by temporarily removing the new guard in the model, confirming TLC catches it, and restoring the model.
4. Only after confirming the model accurately reflects the updated Rust code, update `Sync commit` in this file and in `spec/SpellSoundness.tla`.

## Scope, bounds, and exclusions

**Bounds:**

- Up to `MaxSteps = 2` sequential verified spells starting from 8 genesis UTXOs (plain Bitcoin, plain Litecoin/placeholder, legacy Bitcoin v8 Taproot-witness charm, v16 versioned charm `v1`, v16 frozen charm `v0`, unfinalized beamed-out charm targeting placeholder 2, finalized beamed-out charm targeting placeholder 2, and finalized beamed-out charm targeting enchanted witness UTXO 3). `BeamOutSpell` can target unenchanted placeholder 2 as well as enchanted UTXOs 3 and 4.
- One `TOKEN` app (`vk1`), token amounts `{0, 1, 2}`, versions `{0, 1, 2}` plus forged unsigned hashes (`v1_bad`, `v0_bad`), single-input and dual-input spends, beaming out and claiming, and Scrolls output signing across Bitcoin and Litecoin.

**Assumptions:**

- SHA-256 collision resistance, BIP-340 Schnorr unforgeability, SP1 Groth16 proof soundness, and Bitcoin/Litecoin PoW & on-chain no-double-spend of UTXOs.

**Not covered by this model:**

- Cardano `CardanoTx::virtual_spell`, Plutus policies, and `permutation` indexing (`charms-client/src/cardano_tx.rs`).
- Ethereum `EthereumTx::accept_native`, `ensure_ethereum_prev_txs_admissible`, `CharmsApply.sol`, and CBOR framing (`CborWellFormed.sol`, `SpellCodec.sol`).
- `NFT` multiset semantics beyond `TOKEN` simple-transfer symmetry, multi-`vk` shared-app binaries, `tx.refs` txid resolution, `well_formed` off-by-one `utxo_index <= num_tx_outs` panic bound, and `u64` overflow in `sum_token_amount` if compiled without `overflow-checks = true`.
- Host-side CLI/prover validation (`src/spell/validate.rs`, `src/spell/prove_spell_tx.rs`) and ICP canisters (`scrolls/`).

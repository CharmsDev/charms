# finality_falcon

Shared hedged Falcon-1024 signing library for Charms finality canisters (`finality_bitcoin`, `finality_litecoin`, `finality_dogecoin`, `finality_cardano`, `scrolls_ethereum`).

## Overview

Each finality canister derives a single Falcon-1024 (`fn-dsa` 0.4.0) signing keypair by combining a vetKD secret with a write-once operator hedge secret `S` using `teevm-hedge`:

1. A controller requests an ephemeral hybrid ML-KEM-1024 + P-384 provisioning key via `FinalitySigner::provisioning_key`.
2. The controller seals the 32-byte hedge secret `S` to that key and canister ID, then calls `FinalitySigner::provision`.
3. `provision` commits `S` write-once to stable memory (`MemoryId(0)`), fetches the chain-scoped vetKD key once, derives the hedged Falcon-1024 keypair, caches `(sk, pk)` in a zeroizing heap slot, and writes the public key cache record (`MemoryId(2)`) bound to `(check_value(S), vetkd_key_name)`.
4. Steady-state signing (`FinalitySigner::sign`) reuses the heap-cached keypair and draws 32 bytes from ICP `raw_rand` per signature, with zero vetKD calls and zero per-request keygen.
5. `FinalitySigner::public_key_query` serves the public key as a free query from heap or stable cache immediately after provisioning and across upgrades.
6. After canister upgrades, `schedule_warmup` repopulates the heap keypair cache in the background with exponential backoff up to one hour.

## Stable memory layout

`StableHedgeStore` uses `ic-stable-structures` `MemoryManager`:

- `MemoryId(0)`: `teevm_hedge::RecordBytes` for the write-once hedge secret `S` (never cached on the heap).
- `MemoryId(1)`: length-prefixed UTF-8 `vetkd_key_name` (defaults to `"key_1"`).
- `MemoryId(2)`: length-prefixed `CachedPublicKey` bound to `(check_value(S), vetkd_key_name)`.
- `MemoryId(3+)`: available to canisters via `app_memory(MemoryId)` (`FIRST_APP_MEMORY_ID = 3`).

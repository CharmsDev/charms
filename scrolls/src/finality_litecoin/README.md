# finality_litecoin

ICP canister that certifies Litecoin transaction finality with hedged Falcon-1024 (`fn-dsa` 0.4.0) signatures over a checkpointed, retarget-validated canonical header chain.

## Header-Chain Finality Model

- **Checkpoint**: mainnet height `3,231,648` (`945ceb278e4bf1f99053cd47b44c21ba98dbeb29a1c3d909e200d674b05da002`), initialized with its 11 prior timestamps and `t(3,231,647)`. Header state is persisted in `ic-stable-structures` (`MemoryId(3..=6)` via `finality_falcon::app_memory`) and survives canister upgrades.
- **Parameters**: `k = 24`, `W = 576`, `MAX_REORG_DEPTH = 8,064` (4 retarget epochs at 150s spacing, ~2 weeks, matching Bitcoin's reorg horizon and exceeding Litecoin's 2,017-block retarget lookback), `powLimit = 0x1e0fffff`, 2,016-block retarget using `h - 2017` span clamped to `[1/4, 4]` with Litecoin Core's 1-bit right-shift overflow guard when `bnNew.bits() > bnPowLimit.bits() - 1`.
- **`submit_headers : (vec blob) -> (Result<SubmitHeadersResult, text>)`**: permissionless update validating 80-byte Litecoin wire headers with Scrypt(N=1024, r=1, p=1) PoW, retarget checks, `MTP(11) < time <= verifier_time + 2h`, cumulative `U256` chainwork, strict `>` tip selection, and stale side-branch pruning.
- **`certify_final : (FinalityProof) -> (Result<FinalityCert, text>)`**: checks 2-hour tip freshness, canonical inclusion at height `h`, hybrid finality (`depth >= 24` and `chainwork(tip) - chainwork(B.parent) >= 24 * w_ref`), and transaction Merkle inclusion against the stored canonical `merkle_root` (rejecting 64-byte base transactions), then signs `SHA-256("charms/litecoin/finality/v1" || txid || u64_be(h))` with hedged Falcon-1024.
- **`tip : () -> (TipInfo) query`**: free query returning the canonical tip height, internal block hash, timestamp, and big-endian cumulative chainwork.

## Hedged Falcon-1024 Signing and Provisioning

Install or upgrade with optional `InitArgs`:

```candid
opt record { vetkd_key_name = opt "key_1" }
```

Controller-only hedge endpoints (`provisioning_key`, `provision`, `hedge_status`) and `vkey` query are provided by `finality_falcon` (`input = "litecoin"`).

## Cycle Pricing

- `vkey` and `tip`: free queries.
- `submit_headers`: permissionless inter-canister update (bounded to 128 headers / 1.5 MB per batch) charging `500_000_000 + 500_000_000 * headers.len()` cycles before Scrypt validation; excess cycles are refunded and `inspect_message` rejects direct zero-cycle ingress calls.
- `certify_final`: requires `5_000_000_000` cycles (`VERIFY_CYCLES_FEE`). Bounds, signing-readiness, and sufficient-cycle checks run before accepting cycles; excess cycles are refunded.

```sh
cargo test --locked --manifest-path scrolls/Cargo.toml -p finality_litecoin
```

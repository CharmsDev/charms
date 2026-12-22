# finality_bitcoin

ICP canister that certifies Bitcoin transaction finality with hedged Falcon-1024 (`fn-dsa` 0.4.0) signatures over a checkpointed, retarget-validated canonical header chain.

## Header-Chain Finality Model

- **Checkpoint**: mainnet height `979,776` (`00000000000000000000c067ef208d790c0c7412a13491415298d39117cb8324`), initialized with its 11 prior timestamps and retarget-period reference timestamp. Header state is persisted in `ic-stable-structures` (`MemoryId(3..=6)` via `finality_falcon::app_memory`) and survives canister upgrades.
- **Parameters**: `k = 6`, `W = 144`, `MAX_REORG_DEPTH = 2,016` (~2 weeks), `powLimit = 0x1d00ffff`, 2,016-block retarget using `h - 2016` span clamped to `[1/4, 4]`.
- **`submit_headers : (vec blob) -> (Result<SubmitHeadersResult, text>)`**: permissionless update validating 80-byte Bitcoin wire headers (parent within `MAX_REORG_DEPTH`, canonical `nBits == ExpectedNextTarget`, SHA-256d PoW, `MTP(11) < time <= verifier_time + 2h`, cumulative `U256` chainwork, strict `>` tip selection, and stale side-branch pruning).
- **`certify_final : (FinalityProof) -> (Result<FinalityCert, text>)`**: checks 2-hour tip freshness, canonical inclusion at height `h`, hybrid finality (`depth >= 6` and `chainwork(tip) - chainwork(B.parent) >= 6 * w_ref`), and transaction Merkle inclusion against the stored canonical `merkle_root` (rejecting 64-byte base transactions), then signs `SHA-256("charms/bitcoin/finality/v1" || txid || u64_be(h))` with hedged Falcon-1024.
- **`tip : () -> (TipInfo) query`**: free query returning the canonical tip height, internal block hash, timestamp, and big-endian cumulative chainwork.

## Hedged Falcon-1024 Signing and Provisioning

Install or upgrade with optional `InitArgs`:

```candid
opt record { vetkd_key_name = opt "key_1" }
```

Controller-only hedge endpoints (`provisioning_key`, `provision`, `hedge_status`) and `vkey` query are provided by `finality_falcon` (`input = "bitcoin"`).

## Cycle Pricing

- `vkey` and `tip`: free queries.
- `submit_headers`: permissionless inter-canister update (bounded to 256 headers / 1.5 MB per batch) charging `500_000_000 + 50_000_000 * headers.len()` cycles before validation; excess cycles are refunded and `inspect_message` rejects direct zero-cycle ingress calls.
- `certify_final`: requires `5_000_000_000` cycles (`VERIFY_CYCLES_FEE`). Bounds, signing-readiness, and sufficient-cycle checks run before accepting cycles; excess cycles are refunded.

```sh
cargo test --locked --manifest-path scrolls/Cargo.toml -p finality_bitcoin
```

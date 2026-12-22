# finality_dogecoin

ICP canister that certifies Dogecoin transaction finality with hedged Falcon-1024 (`fn-dsa` 0.4.0) signatures over a checkpointed, DigiShield + AuxPoW validated canonical header chain.

## Header-Chain Finality Model

- **Checkpoint**: mainnet height `6,507,432` (`1a570dad0885bdde02a3c4e6c9458fa95a9452b3230087149cebca492eab62c2`), initialized with its 11 prior timestamps and `t(6,507,431)`. Only the 80-byte pure headers are persisted in `ic-stable-structures` (`MemoryId(3..=6)` via `finality_falcon::app_memory`); AuxPoW payloads are discarded immediately after validation.
- **Parameters**: `k = 60`, `W = 1,440`, `MAX_REORG_DEPTH = 20,160` (~2 weeks at 60s spacing), `powLimit = 0x1e0fffff`, per-block DigiShield retargeting with C++ truncation toward zero (`modulated = clamp(60 + (actual - 60) / 8, 45, 90)`), and mandatory post-371,337 AuxPoW (`0x100` flag, strict chain ID `98`, parent chain ID `!= 98`, parent Scrypt(1024,1,1) PoW, coinbase Merkle branch index `0`, chain Merkle branch `len <= 30`, `0xfabe6d6d` magic rules, and exact Dogecoin Core `GetExpectedIndex` LCG).
- **`submit_headers : (vec blob) -> (Result<SubmitHeadersResult, text>)`**: permissionless update validating wire AuxPoW headers, DigiShield targets, `MTP(11) < time <= verifier_time + 2h`, cumulative `U256` chainwork, strict `>` tip selection, and stale side-branch pruning.
- **`certify_final : (FinalityProof) -> (Result<FinalityCert, text>)`**: checks 2-hour tip freshness, canonical inclusion at height `h`, hybrid finality (`depth >= 60` and `chainwork(tip) - chainwork(B.parent) >= 60 * w_ref`), and transaction Merkle inclusion against the stored canonical `merkle_root` (rejecting 64-byte base transactions), then signs `SHA-256("charms/dogecoin/finality/v1" || txid || u64_be(h))` with hedged Falcon-1024.
- **`tip : () -> (TipInfo) query`**: free query returning the canonical tip height, internal block hash, timestamp, and big-endian cumulative chainwork.

## Hedged Falcon-1024 Signing and Provisioning

Install or upgrade with optional `InitArgs`:

```candid
opt record { vetkd_key_name = opt "key_1" }
```

Controller-only hedge endpoints (`provisioning_key`, `provision`, `hedge_status`) and `vkey` query are provided by `finality_falcon` (`input = "dogecoin"`).

## Cycle Pricing

- `vkey` and `tip`: free queries.
- `submit_headers`: permissionless inter-canister update (bounded to 64 headers / 100 KB per wire header / 1.5 MB per batch) charging `500_000_000 + 500_000_000 * headers.len()` cycles before AuxPoW/Scrypt validation; excess cycles are refunded and `inspect_message` rejects direct zero-cycle ingress calls.
- `certify_final`: requires `5_000_000_000` cycles (`VERIFY_CYCLES_FEE`). Bounds, signing-readiness, and sufficient-cycle checks run before accepting cycles; excess cycles are refunded.

```sh
cargo test --locked --manifest-path scrolls/Cargo.toml -p finality_dogecoin
```

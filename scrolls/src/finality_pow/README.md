# finality_pow

Unified, checkpointed, retarget-validated canonical header-chain library shared by `finality_bitcoin`, `finality_litecoin`, and `finality_dogecoin`.

## Protocol Summary

- **Rooted header tree (`HeaderTree`)**: initialized at each chain's verified mainnet checkpoint `(H_0, h_0, prior_timestamps[11], retarget_ref_time)` and persisted in stable memory (`StableHeaderStore`) across canister upgrades.
- **Permissionless `submit_headers`**: validates parent membership within `MAX_REORG_DEPTH`, canonical `nBits <= powLimit` matching `ExpectedNextTarget`, chain-specific PoW (SHA-256d, Scrypt(1024,1,1), or full Dogecoin AuxPoW with payload discarded after validation), `MTP(11) < B.time <= verifier_time + 2h`, cumulative `U256` chainwork `2^256 / (target + 1)`, strict `>` tip selection (equal-work ties keep the incumbent), and side-branch pruning deeper than `MAX_REORG_DEPTH`.
- **Hybrid finality (`verify_final`)**: requires `tip.time >= verifier_time - 2h`, canonical inclusion at height `h`, `depth = tip.height - h + 1 >= k`, `chainwork(tip) - chainwork(B.parent) >= k * w_ref` (where `w_ref = (chainwork(tip - k) - chainwork(tip - k - W)) / W`, clamped to available history at bootstrap), and Merkle branch inclusion against the stored canonical header `merkle_root` with the 64-byte leaf guard (`tx.base_size() != 64`).

## Chain Parameters

| Chain | `k` | `W` | `MAX_REORG_DEPTH` | Retarget | Checkpoint |
| --- | ---: | ---: | ---: | --- | ---: |
| Bitcoin | 6 | 144 | 2,016 (~2 weeks) | Every 2,016 blocks (`h - 2016`), `[1/4, 4]` clamp | 979,776 |
| Litecoin | 24 | 576 | 8,064 (~2 weeks) | Every 2,016 blocks (`h - 2017`), `[1/4, 4]` clamp, 1-bit shift guard | 3,231,648 |
| Dogecoin | 60 | 1,440 | 20,160 (~2 weeks) | DigiShield every block (C++ truncation toward zero), mandatory AuxPoW | 6,507,432 |

Litecoin uses `MAX_REORG_DEPTH = 8,064` (4 retarget epochs at 150s spacing, ~14 days) to match Bitcoin's ~2-week reorg horizon while staying well above Litecoin's 2,017-block retarget lookback.

This crate is a library, not a canister.

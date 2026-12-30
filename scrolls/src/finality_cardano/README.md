# finality_cardano

ICP canister that certifies Cardano transaction finality with hedged Falcon-1024 (`fn-dsa` 0.4.0) signatures.

`certify_final` verifies a Mithril certificate chain back to the pinned mainnet genesis key, checks Merkle inclusion and a depth of at least 180 blocks for both the target transaction (`T1`, which must have at least one regular output) and a confirming transaction (`T2`) that references `(tx_id(T1), i)` with `i < len(T1.body.outputs)` in `inputs`, `reference_inputs`, or `collateral_inputs`, then signs `SHA-256("charms/cardano/finality/v1" || tx_body_hash)` with a 1,280-byte Falcon-1024 signature.

Requiring `T2` with `i < len(T1.body.outputs)` proves `T1` passed phase-2 validation. Mithril includes phase-2-invalid (`is_valid = false`) transactions in its transaction Merkle tree, and an invalid transaction creates only `collateral_return` at index `len(T1.body.outputs)`. Because phase-1 validation requires every spend, reference, and collateral input to exist in the UTxO set, any Mithril-certified `T2` referencing a regular output index of `T1` proves `T1` succeeded.

`add_certificates` verifies and caches certificates when a chain is too large for one call. `is_verified` reports whether a certificate hash is cached. Shared hedged signing logic lives in `finality_falcon`.

## Hedged Falcon-1024 Signing and Security Model

The canister derives a single Falcon-1024 keypair from the chain-scoped ICP vetKD key (`input = "cardano"`) mixed with a 32-byte write-once operator hedge secret `S` via `teevm-hedge`. The signing keypair stays cached in zeroizing heap memory, so steady-state `certify_final` calls sign locally using 32 bytes from `raw_rand` without calling vetKD or regenerating the keypair.

Because the Falcon-1024 secret key lives in canister memory and `S` lives in stable memory, production deployment assumes an AMD SEV-SNP confidential ICP subnet so node operators cannot read canister memory.

## Initialization and Provisioning

Install or upgrade with optional `InitArgs`:

```candid
opt record { vetkd_key_name = opt "key_1" }
```

`vetkd_key_name` defaults to `"key_1"` on `init` and is preserved across upgrades when omitted. Changing `vetkd_key_name` clears the cached public key.

Before signing, a canister controller provisions `S` using the `hedge-provision` CLI against the controller-only update endpoints:

- `provisioning_key : () -> (Result_3)`: returns a one-time hybrid ML-KEM-1024 + P-384 public key.
- `provision : (blob) -> (Result_2)`: opens the sealed secret, commits `S` write-once in stable memory, derives and caches `(sk, pk)`, and stores the public key in stable memory.
- `hedge_status : () -> (Result_2)`: certified update reporting provisioning state (`WaitingForProvisioningKey`, `AwaitingSecret`, or `Ready`) and `check_value(S)`.

After an upgrade, `pre_upgrade` persists the two-epoch Mithril certificate cache into `MemoryId(3)` (outside `StableHedgeStore`'s reserved `MemoryId(0..=2)`) with a versioned snapshot tagged with the genesis key and network. `post_upgrade` restores the cache and fails closed to an empty chain on missing, corrupt, or mismatched snapshots without trapping, then schedules a background warmup timer with exponential backoff to re-derive `(sk, pk)` into heap memory automatically.

## Querying and Cycle Pricing

- `vkey : () -> (Result_4) query`: free query returning the 3,586-character hex encoding of the 1,793-byte Falcon-1024 verifying key from heap or stable cache immediately after provisioning and across upgrades.
- `certify_final`: requires `5_000_000_000 + 5_000_000_000 * cert_count` cycles (`VERIFY_CYCLES_BASE + VERIFY_CYCLES_PER_CERT * cert_count`, with no threshold-signing surcharge). Bounds checks, hedge readiness checks, and sufficient-cycle checks run before accepting cycles (returning a full refund if rejected); the verification fee is then accepted before Mithril verification, so rejected proofs still pay the verification fee while excess cycles are refunded.

```sh
cargo test --locked --manifest-path scrolls/Cargo.toml -p finality_cardano
```

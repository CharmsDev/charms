# scrolls_ethereum

ICP canister that certifies Ethereum beam finality with a beacon light client and hedged Falcon-1024 signing (`FN-DSA-1024`).

## Signing and Trust Model

`certify_final` signs `SHA-256("charms/ethereum/finality/v1" || chain id || Charms address || eth tx id)` after verifying the beacon light-client finality update and the `eth_getProof` inclusion proof for `beamSourceAt` and the ERC-1967 implementation slot.

The signing keypair is derived from two independent secrets: an ICP vetKD secret (fetched under the configured `vetkd_key_name`, defaulting to `"key_1"`, context `charms/finality/v1/fn-dsa-1024-v0-4-0/vetkd`, input `ethereum`) and a 32-byte operator hedge secret `S` stored write-once in stable memory (`SCE1` v2 slot 10). The derived Falcon-1024 keypair is cached in zeroizing heap memory on an AMD SEV-SNP confidential subnet so steady-state `certify_final` calls sign locally with fresh `raw_rand` instead of calling vetKD or regenerating keypairs per request.

## Provisioning

Before the canister can sign or serve `finality_public_key`, a controller must provision the write-once hedge secret `S` using the `hedge-provision` CLI against the controller-only endpoints:

- `provisioning_key : () -> (Result<blob, HedgeError>)` draws an ephemeral HPKE provisioning key on the canister heap.
- `provision : (blob) -> (Result<HedgeStatus, HedgeError>)` opens the sealed hedge secret, writes `S` write-once to stable memory, derives the Falcon-1024 keypair, and caches the 1,793-byte public key in stable memory bound to `(check_value(S), vetkd_key_name)`.
- `hedge_status : () -> (Result<HedgeStatus, HedgeError>)` reports whether the canister is `WaitingForProvisioningKey`, `AwaitingSecret`, or `Ready` (with `check_value(S)`).

On `post_upgrade`, if `S` is already provisioned, a zero-delay warmup timer re-derives the heap keypair with exponential backoff.

## Configuration and Endpoints

- `DeployConfig.vetkd_key_name : opt text` configures the vetKD key name (`"key_1"` when omitted). Changing `vetkd_key_name` on upgrade clears the cached public key and signature cache while preserving `S`. Changing any verification pin on upgrade (`charms`, `implementation`, `proxy_code_hash` or `beam_source_slot`) also clears the signature cache.
- `finality_public_key` is a free query returning the 1,793-byte Falcon-1024 public key once initialized (traps while `S` is unset or key derivation has not completed).
- `finality_status` is a free query returning the current finalized slot, epoch, sync-committee period, and pinned implementation address.
- `certify_final` refuses to sign while `S` is unset (accepting 0 cycles). Cache hits for the current finalized beacon header return the cached 1,280-byte signature at 0 cycles, before any fetch, verification or weak-subjectivity check. Cache misses accept a flat `5_000_000_000` cycles upfront (plus the HTTP outcall cycle cost when the caller omits `proofs`), after the cheap shape checks on supplied proofs and before verifying the light-client finality and the `eth_getProof` inclusion proof, so a rejected proof still pays the signing fee like the Bitcoin, Litecoin and Cardano finality canisters. An underfunded call is told the full price and keeps none of its cycles; excess cycles are refunded. Only that early cache hit is free: a concurrent call for the same id that misses it pays the fee even if another call issues the signature first.
- Controller-only light-client maintenance: `reset_checkpoint` and `set_ws_period`.

The mainnet canister id is `j2w4j-gqaaa-aaaay-aagia-cai`.

```sh
cargo test --locked --manifest-path scrolls/Cargo.toml -p scrolls_ethereum
```

# charms_blobs

ICP canister providing immutable, BLAKE3 hash-indexed blob storage in stable memory.

## Interface

- `put(blob)` hashes the payload with BLAKE3, charges cycles, stores the bytes in a stable B-tree map, and returns the 32-byte digest. Duplicate puts are idempotent and charge only `base_fee_cycles`. When either fee is non-zero, `inspect_message` rejects direct ingress `put` calls because ingress messages cannot attach cycles; callers invoke `put` via an inter-canister call.
- `get(hash)` returns the stored bytes for a 32-byte BLAKE3 digest, or `null` if absent.
- `has(hash)` checks whether a 32-byte digest is stored.
- `get_config()` and `stats()` return current limits/pricing and aggregate storage counts.
- `set_config(update)` updates limits and pricing (controller-only).
- `http_request(req)` and `http_request_streaming_callback(token)` serve `GET` and `HEAD` requests at `/<64-char-hex-blake3>` with immutable caching headers (`Cache-Control: public, max-age=31536000, immutable`, `ETag`, `Vary: Accept`), `X-Content-Type-Options: nosniff` on all responses, `Content-Security-Policy: default-src 'none'; sandbox` on raw binary responses, and skip-certification headers for ICP HTTP gateways. Responses default to raw binary (`application/octet-stream`, `ETag: "<hash>"`), negotiate lowercase hex (`text/plain; charset=utf-8`, `ETag: "<hash>-hex"`) for `Accept: text/html` or `text/plain`, and honor `?format=hex`, `?format=raw`, or `?format=bin`. Responses larger than 1 MiB stream via `http_request_streaming_callback` in chunks of at most 1 MiB, and `HEAD` responses return `Content-Length` without encoding or streaming the body. Because HTTP responses use skip-certification headers, clients fetching over HTTP should verify `blake3(body) == hash` (after hex-decoding when requesting the hex representation).

## Defaults and Pricing

- `max_blob_bytes`: `2_097_152` (2 MiB; configurable up to `3_144_704` bytes, 3 MiB minus 1 KiB for Candid framing, so every stored blob remains readable via Candid `get`)
- `base_fee_cycles`: `50_000_000`
- `cycles_per_byte`: `50_000`

Each new `put` charges `base_fee_cycles + blob.len() * cycles_per_byte` cycles; duplicate `put`s charge only `base_fee_cycles`.

- `base_fee_cycles` (`50_000_000`, 0.00005 T cycles) covers ICP update-call execution, BLAKE3 hashing, and B-tree index overhead while deterring duplicate-put spam.
- `cycles_per_byte` (`50_000`, 50 T cycles/GB or ~53.7 T cycles/GiB) prepays long-term stable-memory retention. ICP bills canister storage per decimal GB (10^9 bytes) at 127,000 cycles/GB/s (~4.01 T cycles/GB/year, or ~4,005 cycles/byte/year) on a 13-node application subnet, so `50_000` cycles/byte covers ~12.5 years on a 13-node subnet and ~4.8 years on a 34-node fiduciary subnet, before B-tree and page overhead. A 1 MiB blob costs ~0.0525 T cycles. Controllers can adjust limits and fees at runtime with `set_config`.

## Build and Test

From the repository root:

```sh
cargo test --locked --manifest-path scrolls/Cargo.toml -p charms_blobs
cargo build --target wasm32-unknown-unknown --release --manifest-path scrolls/Cargo.toml -p charms_blobs --locked
CHARMS_BLOBS_WASM=scrolls/target/wasm32-unknown-unknown/release/charms_blobs.wasm \
  cargo test --locked --manifest-path scrolls/src/charms_blobs/pocket-tests/Cargo.toml
```

With `icp-cli` from `scrolls/`:

```sh
icp build charms_blobs
icp deploy charms_blobs
```

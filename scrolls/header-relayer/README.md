# header-relayer

Cloudflare Rust Worker that keeps the Scrolls PoW finality canisters' (`finality_bitcoin`, `finality_litecoin`, `finality_dogecoin`) header trees synced within their 2-hour freshness window.

It is its own Cargo workspace isolated from `scrolls/Cargo.toml` so `wasm32-unknown-unknown` Worker builds do not collide with the ICP canister no-JS stubs.

## How It Works

- **Cron Trigger (`*/5 * * * *`)**: On every 5-minute tick, calls `tip()` on each enabled canister via replicated Internet Computer HTTP API calls (`/api/v3/canister/{id}/call` with `/api/v2/canister/{id}/read_state` polling on HTTP `202 Accepted`), fetches missing raw headers from the configured upstream source, and submits them in bounded batches via `submit_headers`.
- **IC certificate verification**: Every `tip()` and `submit_headers()` certificate is parsed with `ic-cbor` and verified in Wasm with `ic-certificate-verification` and `ic-certification` against the hardcoded IC mainnet root public key (`IC_MAINNET_ROOT_KEY_DER`), checking BLS12-381 signatures, single-level subnet delegation, canister ID range authorization (sharded and legacy formats), and response certificate `/time` freshness within ±5 minutes (matching `ic-certificate-verification`, delegation `/time` is not checked).
- **Read-only HTTP endpoints**:
  - `GET /health`: returns JSON tip/lag/freshness status for all chains (`200` when every enabled chain is reachable and fresh within 7,200 seconds; `503` otherwise).
  - `GET /status`: returns the same JSON payload with HTTP `200`.
  - Both endpoints share a short-TTL Cloudflare edge cache (`STATUS_CACHE_TTL_SECS`, default `30`s) keyed by origin only (query strings stripped) so anonymous callers cannot amplify requests against upstream APIs. Consider adding a Cloudflare WAF rate-limit rule on public deployments.
- **Per-chain enablement**: Any chain whose `*_CANISTER_ID` var is empty or unset is skipped so chains can be turned on one by one.
- **Reorg handling**:
  - When the canister tip disagrees with the upstream canonical chain at the same height — or when `can_h > src_h` and branch comparison shows a shorter heavier fork rather than upstream lag — Tier 1 walks `prev_blockhash` via the upstream node using exponentially growing lookback windows (`1, 2, 4, 8, 10`) bounded at `*_CHECKPOINT_HEIGHT` to locate the exact lowest common ancestor (LCA) without probing the canister.
  - If the upstream node no longer knows the orphaned tip, Tier 2 exponentially probes single canonical headers (`1, 2, 4, ..., MAX_REORG_WALKBACK`, clamped at `checkpoint_height + 1`) against `submit_headers` until one attaches to a header in the canister tree.
  - Whenever an unfinished fork spans more headers than one tick allows (including heights above the old tip), binary search over `(anchor, src_tip]` locates the frontier of side-branch headers already accepted on earlier ticks and stops as soon as the exact frontier or tick cap is reached.
- **Batch and Worker bounds**:
  - Each cron tick partitions `MAX_SUBREQUESTS_PER_TICK` (default 40) across enabled chains and sizes every batch from the chain's remaining subrequest budget (reserving room for `submit_headers` and `read_state` polling) while also enforcing `*_MAX_HEADERS_PER_TICK` (clamped to canister caps: 256 for Bitcoin, 128 for Litecoin, 64 for Dogecoin) and the `1_500_000`-byte canister batch limit.

## Configuration

Non-secret defaults live in `wrangler.toml`:

| Variable | Description | Default |
| --- | --- | --- |
| `IC_HOST` | IC HTTP API host | `https://icp-api.io` |
| `MAX_REORG_WALKBACK` | Max blocks walked back on a fork | `64` |
| `MAX_SUBREQUESTS_PER_TICK` | Subrequest ceiling per invocation | `40` |
| `STATUS_CACHE_TTL_SECS` | Edge cache TTL (s) for `/health` & `/status` (`<= 300`, `0` disables) | `30` |
| `BTC_CANISTER_ID` | `finality_bitcoin` principal (empty disables) | `""` |
| `BTC_SOURCE_KIND` | `esplora`, `blockbook`, or `jsonrpc` | `esplora` |
| `BTC_ENDPOINT` | Bitcoin upstream API base URL | `https://mempool.space/api` |
| `BTC_MAX_HEADERS_PER_TICK` | Max Bitcoin headers per tick (clamped `<= 256`) | `40` |
| `LTC_CANISTER_ID` | `finality_litecoin` principal (empty disables) | `""` |
| `LTC_SOURCE_KIND` | `esplora`, `blockbook`, or `jsonrpc` | `esplora` |
| `LTC_ENDPOINT` | Litecoin upstream API base URL | `https://litecoinspace.org/api` |
| `LTC_MAX_HEADERS_PER_TICK` | Max Litecoin headers per tick (clamped `<= 128`) | `40` |
| `DOGE_CANISTER_ID` | `finality_dogecoin` principal (empty disables) | `""` |
| `DOGE_SOURCE_KIND` | Must be `jsonrpc` (for AuxPoW raw blocks) | `jsonrpc` |
| `DOGE_ENDPOINT` | Dogecoin Core-compatible JSON-RPC URL | `""` |
| `DOGE_MAX_HEADERS_PER_TICK` | Max Dogecoin AuxPoW headers per tick (clamped `<= 64`) | `16` |
| `DOGE_RPC_BLOCK_BATCH_SIZE` | Blocks per `getblock <hash> false` JSON-RPC batch | `4` |
| `*_CHECKPOINT_HEIGHT` | Optional override for canister root checkpoint height (defaults to mainnet checkpoints: `979776` / `3231648` / `6507432`) | mainnet |

Pass upstream credentials exclusively via Wrangler `*_AUTH_HEADER` secrets rather than embedding API keys in endpoint URLs (as defense-in-depth, error messages and logs redact all URLs to `scheme://host` and omit raw HTTP error bodies):

```bash
wrangler secret put BTC_AUTH_HEADER   # e.g. "Basic <base64>" or "Bearer <token>"
wrangler secret put LTC_AUTH_HEADER
wrangler secret put DOGE_AUTH_HEADER
```

## Local Development and Testing

Run unit tests and check the `wasm32-unknown-unknown` build from the repository root:

```bash
cargo test --locked --manifest-path scrolls/header-relayer/Cargo.toml
cargo check --locked --target wasm32-unknown-unknown --manifest-path scrolls/header-relayer/Cargo.toml
```

Run locally with Wrangler (put local overrides in `.dev.vars`, which is gitignored):

```bash
cd scrolls/header-relayer
npx wrangler dev --test-scheduled
```

Trigger a local cron run and inspect status while `wrangler dev` is running:

```bash
curl "http://127.0.0.1:8787/__scheduled?cron=*/5+*+*+*+*"
curl "http://127.0.0.1:8787/status"
curl -i "http://127.0.0.1:8787/health"
```

## Deploy

Configure the canister IDs (and `DOGE_ENDPOINT` if enabling Dogecoin) in `wrangler.toml` or via Wrangler secrets, then deploy:

```bash
cd scrolls/header-relayer
npx wrangler deploy
```

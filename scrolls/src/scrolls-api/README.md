# scrolls-api

Cloudflare Workers HTTP API that wraps the pre-v16 Bitcoin canister. It is its own Cargo workspace, separate from `scrolls/Cargo.toml`.

The worker uses axum and `ic-agent`. `wrangler.toml` builds it with `worker-build`.

This crate is not part of the v16 finality path.

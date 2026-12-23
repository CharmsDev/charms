//! Cloudflare Worker that keeps Scrolls PoW finality canisters' header trees synced.

#![warn(missing_docs)]

/// Dogecoin AuxPoW wire header extraction and framing.
pub mod auxpow;
/// Candid wire types matching the PoW finality canisters.
pub mod candid_types;
/// Environment configuration and per-chain limits.
pub mod config;
/// Pure 80-byte PoW block header framing and linkage checks.
pub mod header;
/// Platform-independent HTTP transport and subrequest budget guard.
pub mod http;
/// Pure-Rust Internet Computer HTTP API v2/v3 client.
pub mod ic;
/// Upstream chain sources (Esplora, Blockbook, JSON-RPC).
pub mod source;

use std::time::Duration;

use anyhow::anyhow;
use worker::{Date, Delay, Fetch, Headers, Method, Request, RequestInit};

use crate::http::{BoxFuture, HttpClient, HttpMethod, HttpRequest, HttpResponse};

/// Cloudflare Workers `fetch`-backed [`HttpClient`].
pub struct WorkerHttpClient;

impl HttpClient for WorkerHttpClient {
    fn send(&self, req: HttpRequest) -> BoxFuture<'_, anyhow::Result<HttpResponse>> {
        Box::pin(async move {
            let headers = Headers::new();
            for (name, value) in &req.headers {
                headers
                    .set(name, value)
                    .map_err(|e| anyhow!("invalid header {name}: {e}"))?;
            }
            let mut init = RequestInit::new();
            init.with_method(match req.method {
                HttpMethod::Get => Method::Get,
                HttpMethod::Post => Method::Post,
            });
            init.with_headers(headers);
            if let Some(body) = req.body {
                let array = worker::js_sys::Uint8Array::from(body.as_slice());
                init.with_body(Some(array.into()));
            }
            let worker_req = Request::new_with_init(&req.url, &init)
                .map_err(|e| anyhow!("failed to build request for {}: {e}", req.url))?;
            let mut resp = Fetch::Request(worker_req)
                .send()
                .await
                .map_err(|e| anyhow!("fetch {} failed: {e}", req.url))?;
            let status = resp.status_code();
            let body = resp
                .bytes()
                .await
                .map_err(|e| anyhow!("reading body from {} failed: {e}", req.url))?;
            Ok(HttpResponse { status, body })
        })
    }

    fn sleep_ms(&self, millis: u64) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            Delay::from(Duration::from_millis(millis)).await;
        })
    }

    fn now_secs(&self) -> u64 {
        Date::now().as_millis() / 1_000
    }
}

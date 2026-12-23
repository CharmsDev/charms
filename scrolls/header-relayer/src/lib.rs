//! Cloudflare Worker that keeps Scrolls PoW finality canisters' header trees synced within their
//! 2-hour freshness window.
//!
//! Exposes:
//! - Cron Trigger (`#[event(scheduled)]`): advances enabled Bitcoin, Litecoin, and Dogecoin
//!   finality canisters in bounded batches, resolving forks/reorgs via common-ancestor walkback.
//! - Read-only HTTP endpoints (`#[event(fetch)]`): `GET /health` and `GET /status` returning JSON
//!   tip height, hash, lag, and freshness window status for every configured chain.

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
/// Core header relay loop, batching, reorg walkback, and status reporting.
pub mod relayer;
/// Upstream chain sources (Esplora, Blockbook, JSON-RPC).
pub mod source;

use std::time::Duration;

use anyhow::anyhow;
use worker::{
    console_error, console_log, event, Context, Date, Delay, Env, Fetch, Headers, Method, Request,
    RequestInit, Response, ScheduleContext, ScheduledEvent,
};

use crate::config::RelayerConfig;
use crate::http::{BoxFuture, HttpClient, HttpMethod, HttpRequest, HttpResponse};
use crate::relayer::{collect_status, run_cron_tick};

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

fn load_config(env: &Env) -> anyhow::Result<RelayerConfig> {
    RelayerConfig::from_lookup(|key| {
        env.var(key)
            .ok()
            .map(|v| v.to_string())
            .filter(|v| !v.trim().is_empty())
            .or_else(|| {
                env.secret(key)
                    .ok()
                    .map(|s| s.to_string())
                    .filter(|s| !s.trim().is_empty())
            })
    })
}

fn json_response(status: u16, body: &impl serde::Serialize) -> worker::Result<Response> {
    let payload = serde_json::to_string(body)
        .map_err(|e| worker::Error::RustError(format!("JSON serialization failed: {e}")))?;
    let headers = Headers::new();
    headers.set("Content-Type", "application/json; charset=utf-8")?;
    headers.set("Cache-Control", "no-store")?;
    Ok(Response::ok(payload)?
        .with_status(status)
        .with_headers(headers))
}

#[event(fetch)]
async fn fetch(req: Request, env: Env, _ctx: Context) -> worker::Result<Response> {
    let path = req.path();
    if path != "/health" && path != "/status" {
        return json_response(
            404,
            &serde_json::json!({
                "error": "not_found",
                "endpoints": ["GET /health", "GET /status"]
            }),
        );
    }
    if req.method() != Method::Get {
        return json_response(
            405,
            &serde_json::json!({
                "error": "method_not_allowed",
                "allowed": ["GET"]
            }),
        );
    }

    let config = match load_config(&env) {
        Ok(cfg) => cfg,
        Err(err) => {
            console_error!(
                "{}",
                serde_json::json!({ "event": "config_error", "error": err.to_string() })
            );
            return json_response(
                500,
                &serde_json::json!({ "ok": false, "error": err.to_string() }),
            );
        }
    };

    let report = collect_status(&config, &WorkerHttpClient).await;
    let status_code = if path == "/health" && !report.ok {
        503
    } else {
        200
    };
    json_response(status_code, &report)
}

#[event(scheduled)]
async fn scheduled(event: ScheduledEvent, env: Env, _ctx: ScheduleContext) {
    let config = match load_config(&env) {
        Ok(cfg) => cfg,
        Err(err) => {
            console_error!(
                "{}",
                serde_json::json!({
                    "event": "cron_config_error",
                    "cron": event.cron(),
                    "error": err.to_string()
                })
            );
            return;
        }
    };

    let report = run_cron_tick(&config, &WorkerHttpClient).await;
    let has_errors = report.chains.iter().any(|c| c.status == "error");
    let log_payload = serde_json::json!({
        "event": "cron_tick",
        "cron": event.cron(),
        "report": report,
    });
    if has_errors {
        console_error!("{log_payload}");
    } else {
        console_log!("{log_payload}");
    }
}

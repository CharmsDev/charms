//! Cloudflare Worker that keeps Scrolls PoW finality canisters' header trees synced within their
//! 2-hour freshness window.
//!
//! Exposes:
//! - Cron Trigger (`#[event(scheduled)]`): advances enabled Bitcoin, Litecoin, and Dogecoin
//!   finality canisters in bounded batches, resolving forks/reorgs via common-ancestor walkback.
//! - Read-only HTTP endpoints (`#[event(fetch)]`): `GET /health` and `GET /status` returning
//!   short-TTL edge-cached JSON tip height, hash, lag, and freshness window status for every
//!   configured chain.

#![warn(missing_docs)]

/// Dogecoin AuxPoW wire header extraction and framing.
pub mod auxpow;
/// Candid wire types matching the PoW finality canisters.
pub mod candid_types;
/// Environment configuration and per-chain limits.
pub mod config;
/// Pure 80-byte PoW block header framing and linkage checks.
pub mod header;
/// Platform-independent HTTP transport, URL redaction, and subrequest budget guard.
pub mod http;
/// Pure-Rust Internet Computer HTTP API client with BLS12-381 certificate verification.
pub mod ic;
/// Core header relay loop, batching, reorg walkback, and status reporting.
pub mod relayer;
/// Upstream chain sources (Esplora, Blockbook, JSON-RPC).
pub mod source;

use std::time::Duration;

use anyhow::anyhow;
use worker::{
    console_error, console_log, event, Cache, Context, Date, Delay, Env, Fetch, Headers, Method,
    Request, RequestInit, Response, ScheduleContext, ScheduledEvent,
};

use crate::config::RelayerConfig;
use crate::http::{
    check_content_length_limit, collect_stream_capped, enforce_response_body_limit, redact_url,
    BoxFuture, HttpClient, HttpMethod, HttpRequest, HttpResponse,
};
use crate::relayer::{collect_status, run_cron_tick};

/// Cloudflare Workers `fetch`-backed [`HttpClient`].
pub struct WorkerHttpClient;

impl HttpClient for WorkerHttpClient {
    fn send(&self, req: HttpRequest) -> BoxFuture<'_, anyhow::Result<HttpResponse>> {
        Box::pin(async move {
            let safe_host = redact_url(&req.url);
            let max_bytes = req.max_response_bytes;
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
                .map_err(|e| anyhow!("failed to build request for {safe_host}: {e}"))?;
            let mut resp = Fetch::Request(worker_req)
                .send()
                .await
                .map_err(|e| anyhow!("fetch {safe_host} failed: {e}"))?;
            let status = resp.status_code();
            let declared_len = resp.headers().get("content-length").ok().flatten();
            check_content_length_limit(declared_len.as_deref(), max_bytes, &safe_host)?;
            let body = match resp.stream() {
                Ok(stream) => collect_stream_capped(stream, max_bytes, &safe_host).await?,
                Err(_) => {
                    let bytes = resp
                        .bytes()
                        .await
                        .map_err(|e| anyhow!("reading body from {safe_host} failed: {e}"))?;
                    enforce_response_body_limit(&bytes, max_bytes, &safe_host)?;
                    bytes
                }
            };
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

/// Builds a canonical cache key shared by `GET /health` and `GET /status`, stripping query
/// parameters so callers cannot bypass edge caching with random query strings.
pub fn status_cache_key(request_url: &str) -> Option<String> {
    let origin = redact_url(request_url);
    if origin == "<redacted-url>" {
        None
    } else {
        Some(format!("{origin}/__status_cache"))
    }
}

fn cache_control_header(ttl_secs: u64) -> String {
    if ttl_secs == 0 {
        "no-store".to_string()
    } else {
        format!("public, max-age={ttl_secs}")
    }
}

fn json_payload_response(
    status: u16,
    payload: String,
    cache_control: &str,
    cache_status: Option<&str>,
) -> worker::Result<Response> {
    let headers = Headers::new();
    headers.set("Content-Type", "application/json; charset=utf-8")?;
    headers.set("Cache-Control", cache_control)?;
    if let Some(tag) = cache_status {
        headers.set("X-Cache", tag)?;
    }
    Ok(Response::ok(payload)?
        .with_status(status)
        .with_headers(headers))
}

fn json_response(status: u16, body: &impl serde::Serialize) -> worker::Result<Response> {
    let payload = serde_json::to_string(body)
        .map_err(|e| worker::Error::RustError(format!("JSON serialization failed: {e}")))?;
    json_payload_response(status, payload, "no-store", None)
}

#[event(fetch)]
async fn fetch(req: Request, env: Env, ctx: Context) -> worker::Result<Response> {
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

    let ttl = config.status_cache_ttl_secs;
    let cache_control = cache_control_header(ttl);
    let cache_key = if ttl > 0 {
        req.url().ok().and_then(|u| status_cache_key(u.as_str()))
    } else {
        None
    };

    if let Some(ref key) = cache_key {
        if let Ok(Some(mut cached)) = Cache::default().get(key.clone(), true).await {
            if let Ok(payload) = cached.text().await {
                let ok = serde_json::from_str::<serde_json::Value>(&payload)
                    .ok()
                    .and_then(|v| v.get("ok").and_then(serde_json::Value::as_bool))
                    .unwrap_or(false);
                let status_code = if path == "/health" && !ok { 503 } else { 200 };
                return json_payload_response(status_code, payload, &cache_control, Some("HIT"));
            }
        }
    }

    let report = collect_status(&config, &WorkerHttpClient).await;
    let payload = serde_json::to_string(&report)
        .map_err(|e| worker::Error::RustError(format!("JSON serialization failed: {e}")))?;

    if let Some(key) = cache_key {
        if let Ok(to_cache) = json_payload_response(200, payload.clone(), &cache_control, None) {
            ctx.wait_until(async move {
                let _ = Cache::default().put(key, to_cache).await;
            });
        }
    }

    let status_code = if path == "/health" && !report.ok {
        503
    } else {
        200
    };
    let cache_tag = if ttl > 0 { Some("MISS") } else { None };
    json_payload_response(status_code, payload, &cache_control, cache_tag)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_cache_key_strips_path_and_query_params() {
        assert_eq!(
            status_cache_key("https://relayer.example.com/status?bust=123"),
            Some("https://relayer.example.com/__status_cache".to_string())
        );
        assert_eq!(
            status_cache_key("https://relayer.example.com/health?foo=bar"),
            Some("https://relayer.example.com/__status_cache".to_string())
        );
        assert_eq!(status_cache_key("not-a-url"), None);
    }

    #[test]
    fn cache_control_header_handles_zero_and_positive_ttl() {
        assert_eq!(cache_control_header(0), "no-store");
        assert_eq!(cache_control_header(30), "public, max-age=30");
    }
}

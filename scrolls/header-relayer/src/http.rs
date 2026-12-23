//! Platform-independent HTTP client abstraction and Cloudflare Worker subrequest budget guard.

use std::cell::Cell;
use std::future::Future;
use std::pin::Pin;

use anyhow::anyhow;

/// Boxed future type compatible with single-threaded Wasm executors (`!Send`).
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + 'a>>;

/// HTTP method supported by the relayer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HttpMethod {
    /// HTTP GET.
    Get,
    /// HTTP POST.
    Post,
}

/// Outbound HTTP request descriptor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpRequest {
    /// HTTP method.
    pub method: HttpMethod,
    /// Full request URL.
    pub url: String,
    /// Request headers `(name, value)`.
    pub headers: Vec<(String, String)>,
    /// Optional raw request body.
    pub body: Option<Vec<u8>>,
}

impl HttpRequest {
    /// Builds a `GET` request with no body.
    pub fn get(url: impl Into<String>) -> Self {
        Self {
            method: HttpMethod::Get,
            url: url.into(),
            headers: Vec::new(),
            body: None,
        }
    }

    /// Builds a `POST` request with a raw body and `Content-Type` header.
    pub fn post(url: impl Into<String>, content_type: &str, body: Vec<u8>) -> Self {
        Self {
            method: HttpMethod::Post,
            url: url.into(),
            headers: vec![("Content-Type".to_string(), content_type.to_string())],
            body: Some(body),
        }
    }

    /// Appends a request header.
    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }
}

/// Inbound HTTP response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpResponse {
    /// HTTP status code.
    pub status: u16,
    /// Raw response body bytes.
    pub body: Vec<u8>,
}

/// Strips userinfo, path, query string, and fragment from a URL so error messages and logs never
/// expose embedded credentials or API keys.
pub fn redact_url(raw: &str) -> String {
    let trimmed = raw.trim();
    let Some((scheme, rest)) = trimmed.split_once("://") else {
        return "<redacted-url>".to_string();
    };
    if scheme.is_empty()
        || !scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return "<redacted-url>".to_string();
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = authority.rsplit('@').next().unwrap_or("");
    if host.is_empty() {
        return "<redacted-url>".to_string();
    }
    format!("{scheme}://{host}")
}

/// Minimal async HTTP transport implemented by Cloudflare Workers `fetch` in Wasm and mocks in tests.
pub trait HttpClient {
    /// Executes an outbound HTTP request.
    fn send(&self, req: HttpRequest) -> BoxFuture<'_, anyhow::Result<HttpResponse>>;

    /// Sleeps for `millis` milliseconds (used only when polling an IC `202 Accepted` call).
    fn sleep_ms(&self, millis: u64) -> BoxFuture<'_, ()>;

    /// Current Unix timestamp in seconds.
    fn now_secs(&self) -> u64;
}

/// Wraps an [`HttpClient`] and enforces a strict per-invocation subrequest ceiling.
pub struct BudgetedHttpClient<'a, C: HttpClient> {
    inner: &'a C,
    max_subrequests: usize,
    used: Cell<usize>,
}

impl<'a, C: HttpClient> BudgetedHttpClient<'a, C> {
    /// Creates a new budgeted client capped at `max_subrequests` outbound requests.
    pub fn new(inner: &'a C, max_subrequests: usize) -> Self {
        Self {
            inner,
            max_subrequests,
            used: Cell::new(0),
        }
    }

    /// Number of subrequests consumed so far.
    pub fn used(&self) -> usize {
        self.used.get()
    }

    /// Remaining subrequests before hitting the cap.
    pub fn remaining(&self) -> usize {
        self.max_subrequests.saturating_sub(self.used.get())
    }
}

impl<C: HttpClient> HttpClient for BudgetedHttpClient<'_, C> {
    fn send(&self, req: HttpRequest) -> BoxFuture<'_, anyhow::Result<HttpResponse>> {
        let current = self.used.get();
        if current >= self.max_subrequests {
            let max = self.max_subrequests;
            return Box::pin(async move {
                Err(anyhow!("subrequest budget exhausted ({current}/{max})"))
            });
        }
        self.used.set(current + 1);
        self.inner.send(req)
    }

    fn sleep_ms(&self, millis: u64) -> BoxFuture<'_, ()> {
        self.inner.sleep_ms(millis)
    }

    fn now_secs(&self) -> u64 {
        self.inner.now_secs()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redact_url_strips_userinfo_path_query_and_fragment() {
        assert_eq!(
            redact_url("https://user:secret@rpc.example.com:8332/v2/api-key-123?key=abc#frag"),
            "https://rpc.example.com:8332"
        );
        assert_eq!(
            redact_url("https://mempool.space/api/blocks"),
            "https://mempool.space"
        );
        assert_eq!(
            redact_url("http://127.0.0.1:8332/?token=secret"),
            "http://127.0.0.1:8332"
        );
        assert_eq!(redact_url("not-a-url"), "<redacted-url>");
        assert_eq!(redact_url("https:///only-path"), "<redacted-url>");
    }
}

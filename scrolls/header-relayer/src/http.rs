//! Platform-independent HTTP client abstraction, bounded response streaming, URL redaction, and
//! Cloudflare Worker subrequest budget guard.

use std::cell::Cell;
use std::fmt::Display;
use std::future::{poll_fn, Future};
use std::pin::{pin, Pin};

use anyhow::{anyhow, bail, ensure};
use futures_core::Stream;

/// Maximum bytes accepted for an Internet Computer `/call` or `/read_state` CBOR response
/// (256 KiB; real finality canister replies are ~1.6 KiB).
pub const MAX_IC_RESPONSE_BYTES: usize = 256 * 1024;

/// Maximum bytes accepted for Esplora, Blockbook, and metadata JSON-RPC responses (2 MiB).
pub const MAX_JSON_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

/// Maximum bytes accepted for batched raw-block AuxPoW JSON-RPC responses (16 MiB; accommodates
/// 4 hex-encoded ~1 MiB blocks with JSON framing while staying far below the 128 MiB isolate cap).
pub const MAX_RAW_BLOCK_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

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
    /// Hard cap on the response body length read before decoding.
    pub max_response_bytes: usize,
}

impl HttpRequest {
    /// Builds a `GET` request with no body and default [`MAX_JSON_RESPONSE_BYTES`] response cap.
    pub fn get(url: impl Into<String>) -> Self {
        Self {
            method: HttpMethod::Get,
            url: url.into(),
            headers: Vec::new(),
            body: None,
            max_response_bytes: MAX_JSON_RESPONSE_BYTES,
        }
    }

    /// Builds a `POST` request with a raw body, `Content-Type` header, and default
    /// [`MAX_JSON_RESPONSE_BYTES`] response cap.
    pub fn post(url: impl Into<String>, content_type: &str, body: Vec<u8>) -> Self {
        Self {
            method: HttpMethod::Post,
            url: url.into(),
            headers: vec![("Content-Type".to_string(), content_type.to_string())],
            body: Some(body),
            max_response_bytes: MAX_JSON_RESPONSE_BYTES,
        }
    }

    /// Appends a request header.
    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    /// Sets the hard maximum response body size (bytes) accepted for this request.
    pub const fn with_max_response_bytes(mut self, max_bytes: usize) -> Self {
        self.max_response_bytes = max_bytes;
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

/// Rejects a response upfront if its declared `Content-Length` header exceeds `max_bytes`.
pub fn check_content_length_limit(
    header_value: Option<&str>,
    max_bytes: usize,
    safe_host: &str,
) -> anyhow::Result<()> {
    let Some(raw) = header_value else {
        return Ok(());
    };
    if let Ok(declared) = raw.trim().parse::<u64>() {
        ensure!(
            declared <= max_bytes as u64,
            "response from {safe_host} exceeds {max_bytes}-byte limit (Content-Length: {declared})"
        );
    }
    Ok(())
}

/// Rejects an already-buffered response body if its length exceeds `max_bytes`.
pub fn enforce_response_body_limit(
    body: &[u8],
    max_bytes: usize,
    safe_host: &str,
) -> anyhow::Result<()> {
    ensure!(
        body.len() <= max_bytes,
        "response from {safe_host} exceeds {max_bytes}-byte limit (got {} bytes)",
        body.len()
    );
    Ok(())
}

/// Streams response chunks into a `Vec<u8>` while aborting before allocation if cumulative bytes
/// would exceed `max_bytes`. Dropping the stream on overflow cancels the underlying body read.
pub async fn collect_stream_capped<S, E>(
    stream: S,
    max_bytes: usize,
    safe_host: &str,
) -> anyhow::Result<Vec<u8>>
where
    S: Stream<Item = Result<Vec<u8>, E>>,
    E: Display,
{
    let mut stream = pin!(stream);
    let mut out = Vec::new();
    while let Some(item) = poll_fn(|cx| stream.as_mut().poll_next(cx)).await {
        let chunk = item.map_err(|e| anyhow!("reading body from {safe_host} failed: {e}"))?;
        let new_len = out.len().saturating_add(chunk.len());
        if new_len > max_bytes {
            bail!("response from {safe_host} exceeds {max_bytes}-byte limit");
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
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

/// Wraps an [`HttpClient`] and enforces a strict per-invocation subrequest ceiling and response
/// body-size cap.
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
        let max_bytes = req.max_response_bytes;
        let safe_host = redact_url(&req.url);
        let fut = self.inner.send(req);
        Box::pin(async move {
            let resp = fut.await?;
            enforce_response_body_limit(&resp.body, max_bytes, &safe_host)?;
            Ok(resp)
        })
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
    use std::collections::VecDeque;
    use std::rc::Rc;
    use std::task::{Context, Poll, Waker};

    use super::*;

    fn block_on<F: Future>(future: F) -> F::Output {
        let mut cx = Context::from_waker(Waker::noop());
        match pin!(future).poll(&mut cx) {
            Poll::Ready(out) => out,
            Poll::Pending => panic!("mock future returned Pending"),
        }
    }

    struct ChunkStream {
        chunks: VecDeque<Result<Vec<u8>, &'static str>>,
        polled: Rc<Cell<usize>>,
    }

    impl Stream for ChunkStream {
        type Item = Result<Vec<u8>, &'static str>;

        fn poll_next(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
            self.polled.set(self.polled.get() + 1);
            Poll::Ready(self.chunks.pop_front())
        }
    }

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

    #[test]
    fn content_length_precheck_rejects_oversized_responses() {
        check_content_length_limit(None, 100, "https://example.com").unwrap();
        check_content_length_limit(Some("100"), 100, "https://example.com").unwrap();
        let err = check_content_length_limit(Some("101"), 100, "https://example.com").unwrap_err();
        assert!(err.to_string().contains("exceeds 100-byte limit"), "{err}");
    }

    #[test]
    fn collect_stream_capped_accepts_exact_limit_and_aborts_early_on_overflow() {
        let polled_ok = Rc::new(Cell::new(0));
        let ok_stream = ChunkStream {
            chunks: VecDeque::from([Ok(vec![1u8; 4]), Ok(vec![2u8; 6])]),
            polled: Rc::clone(&polled_ok),
        };
        let got = block_on(collect_stream_capped(ok_stream, 10, "https://example.com")).unwrap();
        assert_eq!(got.len(), 10);

        // Overflow on chunk 2 must abort immediately without polling chunk 3.
        let polled_overflow = Rc::new(Cell::new(0));
        let overflow_stream = ChunkStream {
            chunks: VecDeque::from([Ok(vec![1u8; 6]), Ok(vec![2u8; 5]), Ok(vec![3u8; 1_000])]),
            polled: Rc::clone(&polled_overflow),
        };
        let err = block_on(collect_stream_capped(
            overflow_stream,
            10,
            "https://example.com",
        ))
        .unwrap_err();
        assert!(err.to_string().contains("exceeds 10-byte limit"), "{err}");
        assert_eq!(polled_overflow.get(), 2);
    }

    #[test]
    fn budgeted_client_enforces_response_body_limit() {
        struct FixedHttp(Vec<u8>);
        impl HttpClient for FixedHttp {
            fn send(&self, _req: HttpRequest) -> BoxFuture<'_, anyhow::Result<HttpResponse>> {
                let body = self.0.clone();
                Box::pin(async move { Ok(HttpResponse { status: 200, body }) })
            }
            fn sleep_ms(&self, _millis: u64) -> BoxFuture<'_, ()> {
                Box::pin(async {})
            }
            fn now_secs(&self) -> u64 {
                0
            }
        }

        let inner = FixedHttp(vec![0xaa; 65]);
        let client = BudgetedHttpClient::new(&inner, 5);
        let req = HttpRequest::get("https://example.com/test").with_max_response_bytes(64);
        let err = block_on(client.send(req)).unwrap_err();
        assert!(err.to_string().contains("exceeds 64-byte limit"), "{err}");
    }
}

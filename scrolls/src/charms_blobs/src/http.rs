use candid::{CandidType, Deserialize, Principal};
use ic_http_certification::{HeaderField, HttpRequest, Method, StatusCode};
use serde_bytes::{ByteArray, ByteBuf};

const CONTENT_TYPE_TEXT: &str = "text/plain; charset=utf-8";
const CONTENT_TYPE_RAW: &str = "application/octet-stream";
const CACHE_IMMUTABLE: &str = "public, max-age=31536000, immutable";
const CACHE_NO_STORE: &str = "no-store";
const X_CONTENT_TYPE_OPTIONS_NOSNIFF: &str = "nosniff";
const CSP_SANDBOX: &str = "default-src 'none'; sandbox";

/// Maximum raw blob bytes returned in one HTTP response or streaming callback chunk.
pub const STREAM_CHUNK_RAW_BYTES: usize = 1024 * 1024;

/// Maximum raw blob bytes hex-encoded in one HTTP response or streaming callback chunk (1 MiB hex).
pub const STREAM_CHUNK_HEX_INPUT_BYTES: usize = 512 * 1024;

/// Cursor passed between the ICP HTTP gateway and `http_request_streaming_callback`.
#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamingToken {
    /// 32-byte BLAKE3 digest of the blob being streamed.
    pub hash: ByteArray<32>,
    /// Next unread byte offset in the raw stored blob.
    pub offset: u32,
    /// Whether chunks are encoded as lowercase ASCII hex instead of raw binary.
    pub hex: bool,
}

/// One chunk returned by `http_request_streaming_callback`.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct StreamingCallbackHttpResponse {
    /// Encoded payload bytes for this chunk.
    pub body: ByteBuf,
    /// Cursor for the next chunk, or `None` when the body is complete.
    pub token: Option<StreamingToken>,
}

#[allow(missing_docs)]
mod streaming_callback {
    use super::{StreamingCallbackHttpResponse, StreamingToken};

    candid::define_function!(
        pub StreamingCallback : (StreamingToken) -> (StreamingCallbackHttpResponse) query
    );
}
pub use streaming_callback::StreamingCallback;

/// Streaming strategy returned by `http_request` when a response spans multiple chunks.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum StreamingStrategy {
    /// Callback-based streaming strategy defined by the ICP HTTP Gateway Protocol.
    Callback {
        /// Query method invoked by the gateway to fetch subsequent chunks.
        callback: StreamingCallback,
        /// Cursor for the next chunk to fetch.
        token: StreamingToken,
    },
}

/// Candid HTTP response returned by `http_request`, supporting ICP gateway streaming.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct CanisterHttpResponse {
    /// HTTP response status code.
    pub status_code: u16,
    /// HTTP response headers.
    pub headers: Vec<HeaderField>,
    /// Response body bytes, or the first chunk when `streaming_strategy` is `Some`.
    pub body: ByteBuf,
    /// Whether the gateway should upgrade the request to an update call.
    pub upgrade: Option<bool>,
    /// Optional streaming strategy for responses larger than a single chunk.
    pub streaming_strategy: Option<StreamingStrategy>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ResponseFormat {
    Raw,
    Hex,
}

fn chunk_limit_for(hex: bool) -> usize {
    if hex {
        STREAM_CHUNK_HEX_INPUT_BYTES
    } else {
        STREAM_CHUNK_RAW_BYTES
    }
}

pub fn handle_http_request<F>(
    req: &HttpRequest<'_>,
    canister_id: Principal,
    lookup: F,
) -> CanisterHttpResponse
where
    F: FnOnce(&[u8; 32]) -> Option<Vec<u8>>,
{
    let is_head = match *req.method() {
        Method::GET => false,
        Method::HEAD => true,
        _ => {
            return CanisterHttpResponse {
                status_code: StatusCode::METHOD_NOT_ALLOWED.as_u16(),
                headers: vec![
                    ("Allow".into(), "GET, HEAD".into()),
                    ("Content-Type".into(), CONTENT_TYPE_TEXT.into()),
                    ("Access-Control-Allow-Origin".into(), "*".into()),
                    ("Cache-Control".into(), CACHE_NO_STORE.into()),
                    (
                        "X-Content-Type-Options".into(),
                        X_CONTENT_TYPE_OPTIONS_NOSNIFF.into(),
                    ),
                ],
                body: ByteBuf::from(b"Method Not Allowed".to_vec()),
                upgrade: None,
                streaming_strategy: None,
            };
        }
    };

    let Some((hash, query_format)) = parse_url(req.url()) else {
        return error_response(StatusCode::BAD_REQUEST, b"Bad Request", is_head);
    };

    let format = query_format.unwrap_or_else(|| negotiate_accept(req.headers()));

    let Some(blob) = lookup(&hash) else {
        return error_response(StatusCode::NOT_FOUND, b"Not Found", is_head);
    };

    let hash_hex = hex::encode(hash);
    let is_hex = matches!(format, ResponseFormat::Hex);
    let (content_type, content_length, etag) = match format {
        ResponseFormat::Hex => (
            CONTENT_TYPE_TEXT,
            blob.len() * 2,
            format!("\"{hash_hex}-hex\""),
        ),
        ResponseFormat::Raw => (CONTENT_TYPE_RAW, blob.len(), format!("\"{hash_hex}\"")),
    };

    let (body, streaming_strategy) = if is_head {
        (ByteBuf::new(), None)
    } else {
        let chunk_limit = chunk_limit_for(is_hex);
        if blob.len() <= chunk_limit {
            let encoded = if is_hex {
                hex::encode(&blob).into_bytes()
            } else {
                blob
            };
            (ByteBuf::from(encoded), None)
        } else {
            let first_chunk = if is_hex {
                hex::encode(&blob[..chunk_limit]).into_bytes()
            } else {
                blob[..chunk_limit].to_vec()
            };
            let strategy = StreamingStrategy::Callback {
                callback: StreamingCallback::new(
                    canister_id,
                    "http_request_streaming_callback".to_string(),
                ),
                token: StreamingToken {
                    hash: ByteArray::new(hash),
                    offset: chunk_limit as u32,
                    hex: is_hex,
                },
            };
            (ByteBuf::from(first_chunk), Some(strategy))
        }
    };

    let mut headers = vec![
        ("Content-Type".into(), content_type.into()),
        ("Content-Length".into(), content_length.to_string()),
        ("Cache-Control".into(), CACHE_IMMUTABLE.into()),
        ("Access-Control-Allow-Origin".into(), "*".into()),
        ("Vary".into(), "Accept".into()),
        ("ETag".into(), etag),
        (
            "X-Content-Type-Options".into(),
            X_CONTENT_TYPE_OPTIONS_NOSNIFF.into(),
        ),
    ];
    if matches!(format, ResponseFormat::Raw) {
        headers.push(("Content-Security-Policy".into(), CSP_SANDBOX.into()));
    }

    CanisterHttpResponse {
        status_code: StatusCode::OK.as_u16(),
        headers,
        body,
        upgrade: None,
        streaming_strategy,
    }
}

pub fn handle_streaming_callback<F>(
    token: StreamingToken,
    lookup: F,
) -> StreamingCallbackHttpResponse
where
    F: FnOnce(&[u8; 32]) -> Option<Vec<u8>>,
{
    let hash = token.hash.into_array();
    let Some(blob) = lookup(&hash) else {
        return StreamingCallbackHttpResponse {
            body: ByteBuf::new(),
            token: None,
        };
    };

    let offset = token.offset as usize;
    if offset >= blob.len() {
        return StreamingCallbackHttpResponse {
            body: ByteBuf::new(),
            token: None,
        };
    }

    let chunk_limit = chunk_limit_for(token.hex);
    let end = offset.saturating_add(chunk_limit).min(blob.len());
    let slice = &blob[offset..end];
    let body = if token.hex {
        hex::encode(slice).into_bytes()
    } else {
        slice.to_vec()
    };
    let next_token = (end < blob.len()).then(|| StreamingToken {
        hash: ByteArray::new(hash),
        offset: end as u32,
        hex: token.hex,
    });

    StreamingCallbackHttpResponse {
        body: ByteBuf::from(body),
        token: next_token,
    }
}

fn error_response(status: StatusCode, message: &[u8], is_head: bool) -> CanisterHttpResponse {
    CanisterHttpResponse {
        status_code: status.as_u16(),
        headers: vec![
            ("Content-Type".into(), CONTENT_TYPE_TEXT.into()),
            ("Access-Control-Allow-Origin".into(), "*".into()),
            ("Cache-Control".into(), CACHE_NO_STORE.into()),
            (
                "X-Content-Type-Options".into(),
                X_CONTENT_TYPE_OPTIONS_NOSNIFF.into(),
            ),
        ],
        body: if is_head {
            ByteBuf::new()
        } else {
            ByteBuf::from(message.to_vec())
        },
        upgrade: None,
        streaming_strategy: None,
    }
}

fn parse_url(url: &str) -> Option<([u8; 32], Option<ResponseFormat>)> {
    let without_fragment = url.split_once('#').map_or(url, |(before, _)| before);
    let (raw_path, query) = without_fragment
        .split_once('?')
        .map_or((without_fragment, None), |(p, q)| (p, Some(q)));

    let path = if !raw_path.starts_with('/') {
        if let Some((_, after_scheme)) = raw_path.split_once("://") {
            after_scheme
                .find('/')
                .map_or("", |idx| &after_scheme[idx..])
        } else {
            raw_path
        }
    } else {
        raw_path
    };

    let segment = path.strip_prefix('/').unwrap_or(path);
    if segment.len() != 64 || segment.contains('/') {
        return None;
    }

    let mut hash = [0u8; 32];
    hex::decode_to_slice(segment, &mut hash).ok()?;

    let format = match query {
        Some(q) => parse_query_format(q)?,
        None => None,
    };

    Some((hash, format))
}

fn parse_query_format(query: &str) -> Option<Option<ResponseFormat>> {
    let mut format = None;
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        if key == "format" {
            if value.eq_ignore_ascii_case("hex") {
                format = Some(ResponseFormat::Hex);
            } else if value.eq_ignore_ascii_case("raw") || value.eq_ignore_ascii_case("bin") {
                format = Some(ResponseFormat::Raw);
            } else {
                return None;
            }
        }
    }
    Some(format)
}

fn negotiate_accept(headers: &[HeaderField]) -> ResponseFormat {
    let mut text_q = 0u16;
    let mut bin_q = 0u16;

    for (name, value) in headers {
        if !name.eq_ignore_ascii_case("accept") {
            continue;
        }
        for range in value.split(',') {
            let mut parts = range.split(';');
            let media_type = parts.next().unwrap_or("").trim();
            let is_text = media_type.eq_ignore_ascii_case("text/html")
                || media_type.eq_ignore_ascii_case("text/plain");
            let is_bin = media_type.eq_ignore_ascii_case("application/octet-stream");
            if !is_text && !is_bin {
                continue;
            }

            let mut q = 1000u16;
            let mut valid = true;
            for param in parts {
                if let Some((k, v)) = param.split_once('=')
                    && k.trim().eq_ignore_ascii_case("q")
                {
                    match parse_qvalue(v.trim()) {
                        Some(parsed) => q = parsed,
                        None => {
                            valid = false;
                            break;
                        }
                    }
                }
            }
            if !valid {
                continue;
            }

            if is_text {
                text_q = text_q.max(q);
            } else if is_bin {
                bin_q = bin_q.max(q);
            }
        }
    }

    if text_q > 0 && bin_q <= text_q {
        ResponseFormat::Hex
    } else {
        ResponseFormat::Raw
    }
}

fn parse_qvalue(raw: &str) -> Option<u16> {
    match raw.split_once('.') {
        None => match raw {
            "0" => Some(0),
            "1" => Some(1000),
            _ => None,
        },
        Some(("1", frac)) => {
            if frac.len() <= 3 && frac.bytes().all(|b| b == b'0') {
                Some(1000)
            } else {
                None
            }
        }
        Some(("0", frac)) => {
            if frac.len() > 3 || !frac.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let mut value = 0u16;
            let mut scale = 100u16;
            for b in frac.bytes() {
                value += u16::from(b - b'0') * scale;
                scale /= 10;
            }
            Some(value)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_canister_id() -> Principal {
        Principal::from_slice(&[0x42; 10])
    }

    fn header<'a>(res: &'a CanisterHttpResponse, name: &str) -> Option<&'a str> {
        res.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn sample_blob() -> (Vec<u8>, [u8; 32], String) {
        let blob = vec![0x00, 0xDE, 0xAD, 0xBE, 0xEF, 0xFF];
        let hash = *blake3::hash(&blob).as_bytes();
        let hex_hash = hex::encode(hash);
        (blob, hash, hex_hash)
    }

    fn collect_stream<F>(initial: CanisterHttpResponse, lookup: F) -> (Vec<u8>, usize)
    where
        F: Fn(&[u8; 32]) -> Option<Vec<u8>>,
    {
        let mut out = initial.body.into_vec();
        let mut callbacks = 0usize;
        let mut next_token = match initial.streaming_strategy {
            Some(StreamingStrategy::Callback { callback, token }) => {
                assert_eq!(callback.0.principal, test_canister_id());
                assert_eq!(callback.0.method, "http_request_streaming_callback");
                Some(token)
            }
            None => None,
        };
        while let Some(token) = next_token {
            callbacks += 1;
            let chunk = handle_streaming_callback(token, &lookup);
            assert!(
                chunk.body.len() <= STREAM_CHUNK_RAW_BYTES,
                "chunk exceeded 1 MiB: {}",
                chunk.body.len()
            );
            out.extend_from_slice(chunk.body.as_slice());
            next_token = chunk.token;
        }
        (out, callbacks)
    }

    #[test]
    fn get_lowercase_uppercase_no_slash_and_full_uri_succeed() {
        let (blob, hash, hex_hash) = sample_blob();
        let urls = [
            format!("/{hex_hash}"),
            format!("/{}", hex_hash.to_uppercase()),
            hex_hash.clone(),
            format!("https://example.icp0.io/{hex_hash}#frag"),
        ];

        for url in urls {
            let req = HttpRequest::get(url).build();
            let res = handle_http_request(&req, test_canister_id(), |h| {
                (*h == hash).then(|| blob.clone())
            });
            assert_eq!(res.status_code, StatusCode::OK.as_u16());
            assert_eq!(res.body.as_slice(), blob.as_slice());
            assert_eq!(res.streaming_strategy, None);
            assert_eq!(header(&res, "Content-Type"), Some(CONTENT_TYPE_RAW));
            assert_eq!(
                header(&res, "Content-Length"),
                Some(blob.len().to_string().as_str())
            );
            assert_eq!(header(&res, "Cache-Control"), Some(CACHE_IMMUTABLE));
            assert_eq!(header(&res, "Access-Control-Allow-Origin"), Some("*"));
            assert_eq!(header(&res, "Vary"), Some("Accept"));
            assert_eq!(
                header(&res, "ETag"),
                Some(format!("\"{hex_hash}\"").as_str())
            );
            assert_eq!(
                header(&res, "X-Content-Type-Options"),
                Some(X_CONTENT_TYPE_OPTIONS_NOSNIFF)
            );
            assert_eq!(header(&res, "Content-Security-Policy"), Some(CSP_SANDBOX));
        }
    }

    #[test]
    fn head_returns_empty_body_with_accurate_content_length_and_no_streaming() {
        let (blob, hash, hex_hash) = sample_blob();

        let raw_req = HttpRequest::builder()
            .with_method(Method::HEAD)
            .with_url(format!("/{hex_hash}"))
            .build();
        let raw_res = handle_http_request(&raw_req, test_canister_id(), |h| {
            (*h == hash).then(|| blob.clone())
        });
        assert_eq!(raw_res.status_code, StatusCode::OK.as_u16());
        assert!(raw_res.body.is_empty());
        assert_eq!(raw_res.streaming_strategy, None);
        assert_eq!(header(&raw_res, "Content-Type"), Some(CONTENT_TYPE_RAW));
        assert_eq!(
            header(&raw_res, "Content-Length"),
            Some(blob.len().to_string().as_str())
        );
        assert_eq!(
            header(&raw_res, "ETag"),
            Some(format!("\"{hex_hash}\"").as_str())
        );
        assert_eq!(
            header(&raw_res, "X-Content-Type-Options"),
            Some(X_CONTENT_TYPE_OPTIONS_NOSNIFF)
        );
        assert_eq!(
            header(&raw_res, "Content-Security-Policy"),
            Some(CSP_SANDBOX)
        );

        let hex_req = HttpRequest::builder()
            .with_method(Method::HEAD)
            .with_url(format!("/{hex_hash}"))
            .with_headers(vec![("Accept".into(), "text/plain".into())])
            .build();
        let hex_res = handle_http_request(&hex_req, test_canister_id(), |h| {
            (*h == hash).then(|| blob.clone())
        });
        assert_eq!(hex_res.status_code, StatusCode::OK.as_u16());
        assert!(hex_res.body.is_empty());
        assert_eq!(hex_res.streaming_strategy, None);
        assert_eq!(header(&hex_res, "Content-Type"), Some(CONTENT_TYPE_TEXT));
        assert_eq!(
            header(&hex_res, "Content-Length"),
            Some((blob.len() * 2).to_string().as_str())
        );
        assert_eq!(
            header(&hex_res, "ETag"),
            Some(format!("\"{hex_hash}-hex\"").as_str())
        );
        assert_eq!(
            header(&hex_res, "X-Content-Type-Options"),
            Some(X_CONTENT_TYPE_OPTIONS_NOSNIFF)
        );
        assert_eq!(header(&hex_res, "Content-Security-Policy"), None);
    }

    #[test]
    fn accept_header_negotiates_hex_vs_raw_with_distinct_etags() {
        let (blob, hash, hex_hash) = sample_blob();
        let expected_hex = hex::encode(&blob).into_bytes();

        let cases: &[(&str, Option<&str>, bool)] = &[
            (
                "browser",
                Some("text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"),
                true,
            ),
            ("text/plain", Some("text/plain"), true),
            ("curl wildcard", Some("*/*"), false),
            ("no accept header", None, false),
            (
                "explicit octet-stream",
                Some("application/octet-stream"),
                false,
            ),
            (
                "octet-stream preferred over text/plain",
                Some("application/octet-stream, text/plain;q=0.5"),
                false,
            ),
            (
                "octet-stream higher q than text/html",
                Some("text/html;q=0.5, application/octet-stream;q=0.9"),
                false,
            ),
            ("text/plain q=0", Some("text/plain;q=0, */*"), false),
            ("invalid q ignored", Some("text/plain;q=bogus"), false),
            (
                "invalid q ignored while valid entry applies",
                Some("text/plain;q=2.0, text/html;q=0.5"),
                true,
            ),
        ];

        for &(label, accept, expect_hex) in cases {
            let mut builder = HttpRequest::get(format!("/{hex_hash}"));
            if let Some(value) = accept {
                builder = builder.with_headers(vec![("accept".into(), value.into())]);
            }
            let req = builder.build();
            let res = handle_http_request(&req, test_canister_id(), |h| {
                (*h == hash).then(|| blob.clone())
            });
            assert_eq!(res.status_code, StatusCode::OK.as_u16(), "case: {label}");
            assert_eq!(
                header(&res, "X-Content-Type-Options"),
                Some(X_CONTENT_TYPE_OPTIONS_NOSNIFF),
                "case: {label}"
            );
            if expect_hex {
                assert_eq!(
                    header(&res, "Content-Type"),
                    Some(CONTENT_TYPE_TEXT),
                    "case: {label}"
                );
                assert_eq!(
                    header(&res, "ETag"),
                    Some(format!("\"{hex_hash}-hex\"").as_str()),
                    "case: {label}"
                );
                assert_eq!(
                    header(&res, "Content-Security-Policy"),
                    None,
                    "case: {label}"
                );
                assert_eq!(
                    res.body.as_slice(),
                    expected_hex.as_slice(),
                    "case: {label}"
                );
            } else {
                assert_eq!(
                    header(&res, "Content-Type"),
                    Some(CONTENT_TYPE_RAW),
                    "case: {label}"
                );
                assert_eq!(
                    header(&res, "ETag"),
                    Some(format!("\"{hex_hash}\"").as_str()),
                    "case: {label}"
                );
                assert_eq!(
                    header(&res, "Content-Security-Policy"),
                    Some(CSP_SANDBOX),
                    "case: {label}"
                );
                assert_eq!(res.body.as_slice(), blob.as_slice(), "case: {label}");
            }
        }
    }

    #[test]
    fn query_format_overrides_accept_and_ignores_unknown_params() {
        let (blob, hash, hex_hash) = sample_blob();
        let expected_hex = hex::encode(&blob).into_bytes();

        let req = HttpRequest::get(format!("/{hex_hash}?format=hex"))
            .with_headers(vec![("Accept".into(), "application/octet-stream".into())])
            .build();
        let res = handle_http_request(&req, test_canister_id(), |h| {
            (*h == hash).then(|| blob.clone())
        });
        assert_eq!(res.status_code, StatusCode::OK.as_u16());
        assert_eq!(header(&res, "Content-Type"), Some(CONTENT_TYPE_TEXT));
        assert_eq!(
            header(&res, "ETag"),
            Some(format!("\"{hex_hash}-hex\"").as_str())
        );
        assert_eq!(res.body.as_slice(), expected_hex.as_slice());

        for fmt in ["raw", "bin", "RAW", "BIN"] {
            let req = HttpRequest::get(format!("/{hex_hash}?format={fmt}"))
                .with_headers(vec![("Accept".into(), "text/html".into())])
                .build();
            let res = handle_http_request(&req, test_canister_id(), |h| {
                (*h == hash).then(|| blob.clone())
            });
            assert_eq!(res.status_code, StatusCode::OK.as_u16());
            assert_eq!(header(&res, "Content-Type"), Some(CONTENT_TYPE_RAW));
            assert_eq!(
                header(&res, "ETag"),
                Some(format!("\"{hex_hash}\"").as_str())
            );
            assert_eq!(res.body.as_slice(), blob.as_slice());
        }

        let req = HttpRequest::get(format!("/{hex_hash}?canisterId=abc&format=HEX")).build();
        let res = handle_http_request(&req, test_canister_id(), |h| {
            (*h == hash).then(|| blob.clone())
        });
        assert_eq!(res.status_code, StatusCode::OK.as_u16());
        assert_eq!(header(&res, "Content-Type"), Some(CONTENT_TYPE_TEXT));
        assert_eq!(res.body.as_slice(), expected_hex.as_slice());

        for query in ["format=bogus", "format=", "format"] {
            let req = HttpRequest::get(format!("/{hex_hash}?{query}")).build();
            let res = handle_http_request(&req, test_canister_id(), |_| Some(blob.clone()));
            assert_eq!(
                res.status_code,
                StatusCode::BAD_REQUEST.as_u16(),
                "query: {query}"
            );
            assert_eq!(header(&res, "Cache-Control"), Some(CACHE_NO_STORE));
        }

        let req = HttpRequest::get(format!("/{hex_hash}"))
            .with_headers(vec![
                ("Accept".into(), "text/plain; charset=utf-8; q=0.4".into()),
                ("ACCEPT".into(), "application/octet-stream; q=0.8".into()),
            ])
            .build();
        let res = handle_http_request(&req, test_canister_id(), |h| {
            (*h == hash).then(|| blob.clone())
        });
        assert_eq!(res.status_code, StatusCode::OK.as_u16());
        assert_eq!(header(&res, "Content-Type"), Some(CONTENT_TYPE_RAW));
    }

    #[test]
    fn large_blobs_stream_across_chunk_boundaries_for_raw_and_hex_and_skip_body_on_head() {
        let len = STREAM_CHUNK_RAW_BYTES + 123_457;
        let blob: Vec<u8> = (0..len).map(|i| ((i * 31 + 7) & 0xFF) as u8).collect();
        let hash = *blake3::hash(&blob).as_bytes();
        let hash_hex = hex::encode(hash);
        let lookup = |h: &[u8; 32]| (*h == hash).then(|| blob.clone());

        let raw_req = HttpRequest::get(format!("/{hash_hex}")).build();
        let raw_initial = handle_http_request(&raw_req, test_canister_id(), lookup);
        assert_eq!(raw_initial.status_code, StatusCode::OK.as_u16());
        assert_eq!(raw_initial.body.len(), STREAM_CHUNK_RAW_BYTES);
        assert!(raw_initial.streaming_strategy.is_some());
        assert_eq!(
            header(&raw_initial, "Content-Length"),
            Some(len.to_string().as_str())
        );
        assert_eq!(
            header(&raw_initial, "ETag"),
            Some(format!("\"{hash_hex}\"").as_str())
        );
        let (raw_full, raw_callbacks) = collect_stream(raw_initial, lookup);
        assert_eq!(raw_callbacks, 1);
        assert_eq!(raw_full, blob);

        let hex_req = HttpRequest::get(format!("/{hash_hex}"))
            .with_headers(vec![("Accept".into(), "text/html".into())])
            .build();
        let hex_initial = handle_http_request(&hex_req, test_canister_id(), lookup);
        assert_eq!(hex_initial.status_code, StatusCode::OK.as_u16());
        assert_eq!(hex_initial.body.len(), STREAM_CHUNK_HEX_INPUT_BYTES * 2);
        assert!(hex_initial.streaming_strategy.is_some());
        assert_eq!(
            header(&hex_initial, "Content-Length"),
            Some((len * 2).to_string().as_str())
        );
        assert_eq!(
            header(&hex_initial, "ETag"),
            Some(format!("\"{hash_hex}-hex\"").as_str())
        );
        let (hex_full, hex_callbacks) = collect_stream(hex_initial, lookup);
        assert_eq!(hex_callbacks, 2);
        assert_eq!(hex_full, hex::encode(&blob).into_bytes());

        let exact_hex = vec![0xAB; STREAM_CHUNK_HEX_INPUT_BYTES];
        let exact_hash = *blake3::hash(&exact_hex).as_bytes();
        let exact_req =
            HttpRequest::get(format!("/{}?format=hex", hex::encode(exact_hash))).build();
        let exact_res = handle_http_request(&exact_req, test_canister_id(), |h| {
            (*h == exact_hash).then(|| exact_hex.clone())
        });
        assert_eq!(exact_res.streaming_strategy, None);
        assert_eq!(exact_res.body.len(), STREAM_CHUNK_HEX_INPUT_BYTES * 2);

        let head_req = HttpRequest::builder()
            .with_method(Method::HEAD)
            .with_url(format!("/{hash_hex}?format=hex"))
            .build();
        let head_res = handle_http_request(&head_req, test_canister_id(), lookup);
        assert_eq!(head_res.status_code, StatusCode::OK.as_u16());
        assert!(head_res.body.is_empty());
        assert_eq!(head_res.streaming_strategy, None);
        assert_eq!(
            header(&head_res, "Content-Length"),
            Some((len * 2).to_string().as_str())
        );
        assert_eq!(
            header(&head_res, "ETag"),
            Some(format!("\"{hash_hex}-hex\"").as_str())
        );

        let oob = handle_streaming_callback(
            StreamingToken {
                hash: ByteArray::new(hash),
                offset: len as u32,
                hex: false,
            },
            lookup,
        );
        assert!(oob.body.is_empty());
        assert_eq!(oob.token, None);

        let missing = handle_streaming_callback(
            StreamingToken {
                hash: ByteArray::new([0xFF; 32]),
                offset: 0,
                hex: true,
            },
            lookup,
        );
        assert!(missing.body.is_empty());
        assert_eq!(missing.token, None);
    }

    #[test]
    fn not_found_bad_request_and_method_not_allowed_status_codes() {
        let (_, _, hex_hash) = sample_blob();

        let req = HttpRequest::get(format!("/{hex_hash}")).build();
        let res = handle_http_request(&req, test_canister_id(), |_| None);
        assert_eq!(res.status_code, StatusCode::NOT_FOUND.as_u16());
        assert_eq!(header(&res, "Content-Type"), Some(CONTENT_TYPE_TEXT));
        assert_eq!(header(&res, "Access-Control-Allow-Origin"), Some("*"));
        assert_eq!(header(&res, "Cache-Control"), Some(CACHE_NO_STORE));
        assert_eq!(
            header(&res, "X-Content-Type-Options"),
            Some(X_CONTENT_TYPE_OPTIONS_NOSNIFF)
        );
        assert_eq!(header(&res, "Content-Security-Policy"), None);
        assert!(!res.body.is_empty());

        let head_404 = HttpRequest::builder()
            .with_method(Method::HEAD)
            .with_url(format!("/{hex_hash}"))
            .build();
        let res = handle_http_request(&head_404, test_canister_id(), |_| None);
        assert_eq!(res.status_code, StatusCode::NOT_FOUND.as_u16());
        assert_eq!(
            header(&res, "X-Content-Type-Options"),
            Some(X_CONTENT_TYPE_OPTIONS_NOSNIFF)
        );
        assert!(res.body.is_empty());

        let invalid_urls = [
            "/",
            "",
            "/short",
            &format!("/{hex_hash}00"),
            &format!("/{}g", &hex_hash[..63]),
            &format!("/nested/{hex_hash}"),
            &format!("/{hex_hash}/"),
            &format!("//{hex_hash}"),
        ];
        for url in invalid_urls {
            let req = HttpRequest::get(url).build();
            let res = handle_http_request(&req, test_canister_id(), |_| {
                panic!("lookup must not run on 400")
            });
            assert_eq!(
                res.status_code,
                StatusCode::BAD_REQUEST.as_u16(),
                "url: {url}"
            );
            assert_eq!(header(&res, "Cache-Control"), Some(CACHE_NO_STORE));
            assert_eq!(
                header(&res, "X-Content-Type-Options"),
                Some(X_CONTENT_TYPE_OPTIONS_NOSNIFF)
            );
            assert_eq!(header(&res, "Content-Security-Policy"), None);
        }

        for method in [Method::POST, Method::PUT, Method::DELETE] {
            let req = HttpRequest::builder()
                .with_method(method.clone())
                .with_url(format!("/{hex_hash}"))
                .build();
            let res = handle_http_request(&req, test_canister_id(), |_| {
                panic!("lookup must not run on 405")
            });
            assert_eq!(
                res.status_code,
                StatusCode::METHOD_NOT_ALLOWED.as_u16(),
                "method: {method}"
            );
            assert_eq!(header(&res, "Allow"), Some("GET, HEAD"));
            assert_eq!(header(&res, "Content-Type"), Some(CONTENT_TYPE_TEXT));
            assert_eq!(header(&res, "Access-Control-Allow-Origin"), Some("*"));
            assert_eq!(header(&res, "Cache-Control"), Some(CACHE_NO_STORE));
            assert_eq!(
                header(&res, "X-Content-Type-Options"),
                Some(X_CONTENT_TYPE_OPTIONS_NOSNIFF)
            );
            assert_eq!(header(&res, "Content-Security-Policy"), None);
        }
    }
}

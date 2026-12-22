use ic_http_certification::{HeaderField, HttpRequest, HttpResponse, Method, StatusCode};

const CONTENT_TYPE_TEXT: &str = "text/plain; charset=utf-8";
const CONTENT_TYPE_RAW: &str = "application/octet-stream";
const CACHE_IMMUTABLE: &str = "public, max-age=31536000, immutable";
const CACHE_NO_STORE: &str = "no-store";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ResponseFormat {
    Raw,
    Hex,
}

pub fn handle_http_request<F>(req: &HttpRequest<'_>, lookup: F) -> HttpResponse<'static>
where
    F: FnOnce(&[u8; 32]) -> Option<Vec<u8>>,
{
    let is_head = match *req.method() {
        Method::GET => false,
        Method::HEAD => true,
        _ => {
            return HttpResponse::method_not_allowed(
                b"Method Not Allowed".to_vec(),
                vec![
                    ("Allow".into(), "GET, HEAD".into()),
                    ("Content-Type".into(), CONTENT_TYPE_TEXT.into()),
                    ("Access-Control-Allow-Origin".into(), "*".into()),
                    ("Cache-Control".into(), CACHE_NO_STORE.into()),
                ],
            )
            .build();
        }
    };

    let Some((hash, query_format)) = parse_url(req.url()) else {
        return error_response(StatusCode::BAD_REQUEST, b"Bad Request", is_head);
    };

    let format = query_format.unwrap_or_else(|| negotiate_accept(req.headers()));

    let Some(blob) = lookup(&hash) else {
        return error_response(StatusCode::NOT_FOUND, b"Not Found", is_head);
    };

    let (content_type, body) = match format {
        ResponseFormat::Hex => (CONTENT_TYPE_TEXT, hex::encode(&blob).into_bytes()),
        ResponseFormat::Raw => (CONTENT_TYPE_RAW, blob),
    };
    let content_length = body.len();
    let hash_hex = hex::encode(hash);

    HttpResponse::ok(
        if is_head { Vec::new() } else { body },
        vec![
            ("Content-Type".into(), content_type.into()),
            ("Content-Length".into(), content_length.to_string()),
            ("Cache-Control".into(), CACHE_IMMUTABLE.into()),
            ("Access-Control-Allow-Origin".into(), "*".into()),
            ("Vary".into(), "Accept".into()),
            ("ETag".into(), format!("\"{hash_hex}\"")),
        ],
    )
    .build()
}

fn error_response(status: StatusCode, message: &[u8], is_head: bool) -> HttpResponse<'static> {
    HttpResponse::builder()
        .with_status_code(status)
        .with_headers(vec![
            ("Content-Type".into(), CONTENT_TYPE_TEXT.into()),
            ("Access-Control-Allow-Origin".into(), "*".into()),
            ("Cache-Control".into(), CACHE_NO_STORE.into()),
        ])
        .with_body(if is_head {
            Vec::new()
        } else {
            message.to_vec()
        })
        .build()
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

    fn header<'a>(res: &'a HttpResponse<'_>, name: &str) -> Option<&'a str> {
        res.headers()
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
            let res = handle_http_request(&req, |h| (*h == hash).then(|| blob.clone()));
            assert_eq!(res.status_code(), StatusCode::OK);
            assert_eq!(res.body(), blob.as_slice());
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
        }
    }

    #[test]
    fn head_returns_empty_body_with_accurate_content_length_for_raw_and_hex() {
        let (blob, hash, hex_hash) = sample_blob();

        let raw_req = HttpRequest::builder()
            .with_method(Method::HEAD)
            .with_url(format!("/{hex_hash}"))
            .build();
        let raw_res = handle_http_request(&raw_req, |h| (*h == hash).then(|| blob.clone()));
        assert_eq!(raw_res.status_code(), StatusCode::OK);
        assert!(raw_res.body().is_empty());
        assert_eq!(header(&raw_res, "Content-Type"), Some(CONTENT_TYPE_RAW));
        assert_eq!(
            header(&raw_res, "Content-Length"),
            Some(blob.len().to_string().as_str())
        );

        let hex_req = HttpRequest::builder()
            .with_method(Method::HEAD)
            .with_url(format!("/{hex_hash}"))
            .with_headers(vec![("Accept".into(), "text/plain".into())])
            .build();
        let hex_res = handle_http_request(&hex_req, |h| (*h == hash).then(|| blob.clone()));
        assert_eq!(hex_res.status_code(), StatusCode::OK);
        assert!(hex_res.body().is_empty());
        assert_eq!(header(&hex_res, "Content-Type"), Some(CONTENT_TYPE_TEXT));
        assert_eq!(
            header(&hex_res, "Content-Length"),
            Some((blob.len() * 2).to_string().as_str())
        );
    }

    #[test]
    fn accept_header_negotiates_hex_vs_raw() {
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
            let res = handle_http_request(&req, |h| (*h == hash).then(|| blob.clone()));
            assert_eq!(res.status_code(), StatusCode::OK, "case: {label}");
            if expect_hex {
                assert_eq!(
                    header(&res, "Content-Type"),
                    Some(CONTENT_TYPE_TEXT),
                    "case: {label}"
                );
                assert_eq!(res.body(), expected_hex.as_slice(), "case: {label}");
            } else {
                assert_eq!(
                    header(&res, "Content-Type"),
                    Some(CONTENT_TYPE_RAW),
                    "case: {label}"
                );
                assert_eq!(res.body(), blob.as_slice(), "case: {label}");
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
        let res = handle_http_request(&req, |h| (*h == hash).then(|| blob.clone()));
        assert_eq!(res.status_code(), StatusCode::OK);
        assert_eq!(header(&res, "Content-Type"), Some(CONTENT_TYPE_TEXT));
        assert_eq!(res.body(), expected_hex.as_slice());

        for fmt in ["raw", "bin", "RAW", "BIN"] {
            let req = HttpRequest::get(format!("/{hex_hash}?format={fmt}"))
                .with_headers(vec![("Accept".into(), "text/html".into())])
                .build();
            let res = handle_http_request(&req, |h| (*h == hash).then(|| blob.clone()));
            assert_eq!(res.status_code(), StatusCode::OK);
            assert_eq!(header(&res, "Content-Type"), Some(CONTENT_TYPE_RAW));
            assert_eq!(res.body(), blob.as_slice());
        }

        let req = HttpRequest::get(format!("/{hex_hash}?canisterId=abc&format=HEX")).build();
        let res = handle_http_request(&req, |h| (*h == hash).then(|| blob.clone()));
        assert_eq!(res.status_code(), StatusCode::OK);
        assert_eq!(header(&res, "Content-Type"), Some(CONTENT_TYPE_TEXT));
        assert_eq!(res.body(), expected_hex.as_slice());

        for query in ["format=bogus", "format=", "format"] {
            let req = HttpRequest::get(format!("/{hex_hash}?{query}")).build();
            let res = handle_http_request(&req, |_| Some(blob.clone()));
            assert_eq!(res.status_code(), StatusCode::BAD_REQUEST, "query: {query}");
            assert_eq!(header(&res, "Cache-Control"), Some(CACHE_NO_STORE));
        }

        let req = HttpRequest::get(format!("/{hex_hash}"))
            .with_headers(vec![
                ("Accept".into(), "text/plain; charset=utf-8; q=0.4".into()),
                ("ACCEPT".into(), "application/octet-stream; q=0.8".into()),
            ])
            .build();
        let res = handle_http_request(&req, |h| (*h == hash).then(|| blob.clone()));
        assert_eq!(res.status_code(), StatusCode::OK);
        assert_eq!(header(&res, "Content-Type"), Some(CONTENT_TYPE_RAW));
    }

    #[test]
    fn not_found_bad_request_and_method_not_allowed_status_codes() {
        let (_, _, hex_hash) = sample_blob();

        let req = HttpRequest::get(format!("/{hex_hash}")).build();
        let res = handle_http_request(&req, |_| None);
        assert_eq!(res.status_code(), StatusCode::NOT_FOUND);
        assert_eq!(header(&res, "Content-Type"), Some(CONTENT_TYPE_TEXT));
        assert_eq!(header(&res, "Access-Control-Allow-Origin"), Some("*"));
        assert_eq!(header(&res, "Cache-Control"), Some(CACHE_NO_STORE));
        assert!(!res.body().is_empty());

        let head_404 = HttpRequest::builder()
            .with_method(Method::HEAD)
            .with_url(format!("/{hex_hash}"))
            .build();
        let res = handle_http_request(&head_404, |_| None);
        assert_eq!(res.status_code(), StatusCode::NOT_FOUND);
        assert!(res.body().is_empty());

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
            let res = handle_http_request(&req, |_| panic!("lookup must not run on 400"));
            assert_eq!(res.status_code(), StatusCode::BAD_REQUEST, "url: {url}");
            assert_eq!(header(&res, "Cache-Control"), Some(CACHE_NO_STORE));
        }

        for method in [Method::POST, Method::PUT, Method::DELETE] {
            let req = HttpRequest::builder()
                .with_method(method.clone())
                .with_url(format!("/{hex_hash}"))
                .build();
            let res = handle_http_request(&req, |_| panic!("lookup must not run on 405"));
            assert_eq!(
                res.status_code(),
                StatusCode::METHOD_NOT_ALLOWED,
                "method: {method}"
            );
            assert_eq!(header(&res, "Allow"), Some("GET, HEAD"));
            assert_eq!(header(&res, "Content-Type"), Some(CONTENT_TYPE_TEXT));
            assert_eq!(header(&res, "Access-Control-Allow-Origin"), Some("*"));
            assert_eq!(header(&res, "Cache-Control"), Some(CACHE_NO_STORE));
        }
    }
}

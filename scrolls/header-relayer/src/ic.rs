//! Pure-Rust Internet Computer HTTP API client (v2 query/read_state + v3 sync call).
//!
//! Uses anonymous sender envelopes (`Principal::anonymous()`) because both `tip()` and
//! `submit_headers(...)` on the PoW finality canisters are permissionless.

use std::io::Cursor;

use anyhow::{anyhow, bail, ensure};
use candid::Principal;
use ciborium::Value;
use sha2::{Digest, Sha256};

use crate::candid_types::{
    decode_submit_headers_result, decode_tip_info, encode_empty_args, encode_submit_headers_args,
    SubmitHeadersResult, TipInfo,
};
use crate::http::{HttpClient, HttpRequest};

/// CBOR self-describe tag (RFC 8949 Section 3.4.6).
const CBOR_SELF_DESCRIBE_TAG: u64 = 55_799;

/// Ingress expiry lead time in seconds (IC spec recommends ~4 minutes, strictly under 5 minutes).
const INGRESS_EXPIRY_OFFSET_SECS: u64 = 240;

/// Maximum `read_state` polls when `/api/v3/.../call` returns `202 Accepted`.
const MAX_READ_STATE_POLLS: usize = 5;

/// Delay between `read_state` polls in milliseconds.
const READ_STATE_POLL_DELAY_MS: u64 = 500;

/// Trait abstracting canister calls so the relayer logic can be tested without network I/O.
pub trait FinalityCanister {
    /// Queries `tip() -> (TipInfo) query` on the canister.
    fn tip(&self) -> crate::http::BoxFuture<'_, anyhow::Result<TipInfo>>;

    /// Calls `submit_headers(vec blob) -> (Result<SubmitHeadersResult, text>)` on the canister.
    fn submit_headers<'a>(
        &'a self,
        headers: &'a [Vec<u8>],
    ) -> crate::http::BoxFuture<'a, anyhow::Result<Result<SubmitHeadersResult, String>>>;
}

/// IC HTTP API client targeting a single finality canister over `https://icp-api.io` / `ic0.app`.
pub struct IcCanisterClient<'a, C: HttpClient> {
    http: &'a C,
    ic_host: String,
    canister_id: Principal,
}

impl<'a, C: HttpClient> IcCanisterClient<'a, C> {
    /// Creates a new IC HTTP client for `canister_id` against `ic_host`.
    pub fn new(http: &'a C, ic_host: impl Into<String>, canister_id: Principal) -> Self {
        Self {
            http,
            ic_host: ic_host.into().trim_end_matches('/').to_string(),
            canister_id,
        }
    }

    /// Queries an anonymous canister method via `POST /api/v2/canister/{id}/query`.
    pub async fn query_raw(&self, method_name: &str, arg: &[u8]) -> anyhow::Result<Vec<u8>> {
        let expiry = ingress_expiry_nanos(self.http.now_secs());
        let body = encode_query_envelope(&self.canister_id, method_name, arg, expiry)?;
        let url = format!(
            "{}/api/v2/canister/{}/query",
            self.ic_host,
            self.canister_id.to_text()
        );
        let resp = self
            .http
            .send(HttpRequest::post(url, "application/cbor", body))
            .await?;
        if resp.status != 200 {
            bail!(
                "IC query {method_name} failed with HTTP {}: {}",
                resp.status,
                body_snippet(&resp.body)
            );
        }
        parse_query_response(&resp.body)
    }

    /// Calls an anonymous update method via `POST /api/v3/canister/{id}/call` with `read_state`
    /// fallback if the boundary node returns `202 Accepted`.
    pub async fn call_raw(&self, method_name: &str, arg: &[u8]) -> anyhow::Result<Vec<u8>> {
        let expiry = ingress_expiry_nanos(self.http.now_secs());
        let (body, request_id) = encode_call_envelope(&self.canister_id, method_name, arg, expiry)?;
        let url = format!(
            "{}/api/v3/canister/{}/call",
            self.ic_host,
            self.canister_id.to_text()
        );
        let resp = self
            .http
            .send(HttpRequest::post(url, "application/cbor", body))
            .await?;
        match resp.status {
            200 => parse_v3_call_response(&resp.body, &request_id),
            202 => self.poll_request_status(&request_id).await,
            other => bail!(
                "IC update {method_name} failed with HTTP {other}: {}",
                body_snippet(&resp.body)
            ),
        }
    }

    async fn poll_request_status(&self, request_id: &[u8; 32]) -> anyhow::Result<Vec<u8>> {
        let url = format!(
            "{}/api/v2/canister/{}/read_state",
            self.ic_host,
            self.canister_id.to_text()
        );
        for attempt in 0..MAX_READ_STATE_POLLS {
            if attempt > 0 {
                self.http.sleep_ms(READ_STATE_POLL_DELAY_MS).await;
            }
            let expiry = ingress_expiry_nanos(self.http.now_secs());
            let body = encode_read_state_envelope(request_id, expiry)?;
            let resp = self
                .http
                .send(HttpRequest::post(url.clone(), "application/cbor", body))
                .await?;
            if resp.status != 200 {
                bail!(
                    "IC read_state failed with HTTP {}: {}",
                    resp.status,
                    body_snippet(&resp.body)
                );
            }
            match parse_read_state_response(&resp.body, request_id)? {
                RequestPollStatus::Pending => continue,
                RequestPollStatus::Replied(reply) => return Ok(reply),
                RequestPollStatus::Rejected { code, message } => {
                    bail!("IC update rejected (code {code}): {message}");
                }
                RequestPollStatus::DoneWithoutReply => {
                    bail!("IC update finished (done) without returning a reply");
                }
            }
        }
        bail!(
            "IC update request {} still pending after {MAX_READ_STATE_POLLS} read_state polls",
            hex::encode(request_id)
        )
    }
}

impl<C: HttpClient> FinalityCanister for IcCanisterClient<'_, C> {
    fn tip(&self) -> crate::http::BoxFuture<'_, anyhow::Result<TipInfo>> {
        Box::pin(async move {
            let arg = encode_empty_args()?;
            let reply = self.query_raw("tip", &arg).await?;
            decode_tip_info(&reply)
        })
    }

    fn submit_headers<'a>(
        &'a self,
        headers: &'a [Vec<u8>],
    ) -> crate::http::BoxFuture<'a, anyhow::Result<Result<SubmitHeadersResult, String>>> {
        Box::pin(async move {
            let arg = encode_submit_headers_args(headers)?;
            let reply = self.call_raw("submit_headers", &arg).await?;
            decode_submit_headers_result(&reply)
        })
    }
}

/// Computes `ingress_expiry` in nanoseconds from `now_secs`.
pub fn ingress_expiry_nanos(now_secs: u64) -> u64 {
    now_secs
        .saturating_add(INGRESS_EXPIRY_OFFSET_SECS)
        .saturating_mul(1_000_000_000)
}

/// Encodes an anonymous IC v2 query envelope in CBOR.
pub fn encode_query_envelope(
    canister_id: &Principal,
    method_name: &str,
    arg: &[u8],
    ingress_expiry_nanos: u64,
) -> anyhow::Result<Vec<u8>> {
    let sender = Principal::anonymous();
    let content = Value::Map(vec![
        (text("request_type"), text("query")),
        (text("sender"), bytes(sender.as_slice())),
        (text("canister_id"), bytes(canister_id.as_slice())),
        (text("method_name"), text(method_name)),
        (text("arg"), bytes(arg)),
        (text("ingress_expiry"), nat(ingress_expiry_nanos)),
    ]);
    encode_envelope(content)
}

/// Encodes an anonymous IC v3 update call envelope in CBOR and returns `(cbor, request_id)`.
pub fn encode_call_envelope(
    canister_id: &Principal,
    method_name: &str,
    arg: &[u8],
    ingress_expiry_nanos: u64,
) -> anyhow::Result<(Vec<u8>, [u8; 32])> {
    let sender = Principal::anonymous();
    let fields = vec![
        ("request_type", HashVal::Str("call")),
        ("sender", HashVal::Bytes(sender.as_slice())),
        ("canister_id", HashVal::Bytes(canister_id.as_slice())),
        ("method_name", HashVal::Str(method_name)),
        ("arg", HashVal::Bytes(arg)),
        ("ingress_expiry", HashVal::Nat(ingress_expiry_nanos)),
    ];
    let request_id = representation_independent_hash(&fields);
    let content = Value::Map(vec![
        (text("request_type"), text("call")),
        (text("sender"), bytes(sender.as_slice())),
        (text("canister_id"), bytes(canister_id.as_slice())),
        (text("method_name"), text(method_name)),
        (text("arg"), bytes(arg)),
        (text("ingress_expiry"), nat(ingress_expiry_nanos)),
    ]);
    let cbor = encode_envelope(content)?;
    Ok((cbor, request_id))
}

/// Encodes an anonymous IC v2 `read_state` envelope querying `/request_status/<request_id>`.
pub fn encode_read_state_envelope(
    request_id: &[u8; 32],
    ingress_expiry_nanos: u64,
) -> anyhow::Result<Vec<u8>> {
    let sender = Principal::anonymous();
    let paths = Value::Array(vec![Value::Array(vec![
        bytes(b"request_status"),
        bytes(request_id),
    ])]);
    let content = Value::Map(vec![
        (text("request_type"), text("read_state")),
        (text("sender"), bytes(sender.as_slice())),
        (text("paths"), paths),
        (text("ingress_expiry"), nat(ingress_expiry_nanos)),
    ]);
    encode_envelope(content)
}

fn encode_envelope(content: Value) -> anyhow::Result<Vec<u8>> {
    let envelope = Value::Tag(
        CBOR_SELF_DESCRIBE_TAG,
        Box::new(Value::Map(vec![(text("content"), content)])),
    );
    let mut out = Vec::new();
    ciborium::into_writer(&envelope, &mut out)
        .map_err(|e| anyhow!("failed to CBOR-encode IC envelope: {e}"))?;
    Ok(out)
}

/// Parses an IC `/api/v2/canister/{id}/query` CBOR response.
pub fn parse_query_response(body: &[u8]) -> anyhow::Result<Vec<u8>> {
    let val = decode_cbor(body)?;
    let map = as_map(&val)?;
    let status = map_str(map, "status")?;
    match status {
        "replied" => {
            let reply_val = map_get(map, "reply")
                .ok_or_else(|| anyhow!("IC query replied without reply field"))?;
            let reply_map = as_map(reply_val)?;
            let arg = map_bytes(reply_map, "arg")?;
            Ok(arg.to_vec())
        }
        "rejected" => {
            let code = map_u64(map, "reject_code").unwrap_or(0);
            let message = map_str(map, "reject_message").unwrap_or("unknown rejection");
            bail!("IC query rejected (code {code}): {message}")
        }
        other => bail!("unexpected IC query status '{other}'"),
    }
}

/// Parses an IC `/api/v3/canister/{id}/call` HTTP 200 CBOR response.
pub fn parse_v3_call_response(body: &[u8], request_id: &[u8; 32]) -> anyhow::Result<Vec<u8>> {
    let val = decode_cbor(body)?;
    let map = as_map(&val)?;
    let status = map_str(map, "status")?;
    match status {
        "replied" => {
            let cert_bytes = map_bytes(map, "certificate")?;
            match parse_certificate_request_status(cert_bytes, request_id)? {
                RequestPollStatus::Replied(reply) => Ok(reply),
                RequestPollStatus::Rejected { code, message } => {
                    bail!("IC update rejected (code {code}): {message}")
                }
                RequestPollStatus::DoneWithoutReply => {
                    bail!("IC update certificate reported status=done without reply")
                }
                RequestPollStatus::Pending => {
                    bail!("IC v3 replied certificate missing terminal request_status")
                }
            }
        }
        "non_replicated_rejection" => {
            let code = map_u64(map, "reject_code").unwrap_or(0);
            let message = map_str(map, "reject_message").unwrap_or("unknown rejection");
            bail!("IC non-replicated rejection (code {code}): {message}")
        }
        other => bail!("unexpected IC v3 call status '{other}'"),
    }
}

/// Terminal or in-flight status extracted from an IC `read_state` certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RequestPollStatus {
    /// Request is still `received`, `processing`, or absent (`unknown`).
    Pending,
    /// Request succeeded with Candid reply bytes.
    Replied(Vec<u8>),
    /// Request was rejected by the replica or canister.
    Rejected {
        /// IC reject code.
        code: u64,
        /// Human-readable rejection message.
        message: String,
    },
    /// Request reached `done` without an inline reply.
    DoneWithoutReply,
}

/// Parses an IC `/api/v2/canister/{id}/read_state` HTTP 200 CBOR response.
pub fn parse_read_state_response(
    body: &[u8],
    request_id: &[u8; 32],
) -> anyhow::Result<RequestPollStatus> {
    let val = decode_cbor(body)?;
    let map = as_map(&val)?;
    let cert_bytes = map_bytes(map, "certificate")?;
    parse_certificate_request_status(cert_bytes, request_id)
}

fn parse_certificate_request_status(
    cert_cbor: &[u8],
    request_id: &[u8; 32],
) -> anyhow::Result<RequestPollStatus> {
    let cert_val = decode_cbor(cert_cbor)?;
    let cert_map = as_map(&cert_val)?;
    let tree =
        map_get(cert_map, "tree").ok_or_else(|| anyhow!("IC certificate missing hash tree"))?;

    let status_leaf = lookup_hash_tree(tree, &[b"request_status", request_id, b"status"])?;
    let Some(status_bytes) = status_leaf else {
        return Ok(RequestPollStatus::Pending);
    };
    match status_bytes {
        b"received" | b"processing" => Ok(RequestPollStatus::Pending),
        b"replied" => {
            let reply = lookup_hash_tree(tree, &[b"request_status", request_id, b"reply"])?
                .ok_or_else(|| anyhow!("IC certificate status=replied without reply leaf"))?;
            Ok(RequestPollStatus::Replied(reply.to_vec()))
        }
        b"rejected" => {
            let code = lookup_hash_tree(tree, &[b"request_status", request_id, b"reject_code"])?
                .and_then(|b| decode_uleb128(b).ok())
                .unwrap_or(0);
            let message =
                lookup_hash_tree(tree, &[b"request_status", request_id, b"reject_message"])?
                    .map(|b| String::from_utf8_lossy(b).into_owned())
                    .unwrap_or_else(|| "unknown rejection".to_string());
            Ok(RequestPollStatus::Rejected { code, message })
        }
        b"done" => Ok(RequestPollStatus::DoneWithoutReply),
        other => bail!(
            "unexpected IC request_status '{}'",
            String::from_utf8_lossy(other)
        ),
    }
}

/// Maximum recursion depth when traversing an untrusted CBOR IC `HashTree`.
const MAX_HASH_TREE_DEPTH: usize = 64;

/// Looks up a path in a CBOR-encoded IC `HashTree`.
///
/// Node encodings per IC Interface Specification:
/// - `[0]` Empty
/// - `[1, left, right]` Fork
/// - `[2, label_bytes, subtree]` Labeled
/// - `[3, value_bytes]` Leaf
/// - `[4, hash_bytes]` Pruned
pub fn lookup_hash_tree<'a>(node: &'a Value, path: &[&[u8]]) -> anyhow::Result<Option<&'a [u8]>> {
    lookup_hash_tree_bounded(node, path, 0)
}

fn lookup_hash_tree_bounded<'a>(
    node: &'a Value,
    path: &[&[u8]],
    depth: usize,
) -> anyhow::Result<Option<&'a [u8]>> {
    ensure!(
        depth <= MAX_HASH_TREE_DEPTH,
        "IC HashTree exceeds maximum depth {MAX_HASH_TREE_DEPTH}"
    );
    let items = match unwrap_tag(node) {
        Value::Array(arr) => arr,
        _ => bail!("IC HashTree node must be a CBOR array"),
    };
    ensure!(!items.is_empty(), "IC HashTree node array is empty");
    let tag = value_as_u64(&items[0])?;
    match tag {
        0 => Ok(None),
        1 => {
            ensure!(items.len() == 3, "IC HashTree Fork must have 3 elements");
            if let Some(found) = lookup_hash_tree_bounded(&items[1], path, depth + 1)? {
                return Ok(Some(found));
            }
            lookup_hash_tree_bounded(&items[2], path, depth + 1)
        }
        2 => {
            ensure!(items.len() == 3, "IC HashTree Labeled must have 3 elements");
            let Some((&head, tail)) = path.split_first() else {
                return Ok(None);
            };
            let label = value_as_bytes(&items[1])?;
            if label == head {
                lookup_hash_tree_bounded(&items[2], tail, depth + 1)
            } else {
                Ok(None)
            }
        }
        3 => {
            ensure!(items.len() == 2, "IC HashTree Leaf must have 2 elements");
            if path.is_empty() {
                Ok(Some(value_as_bytes(&items[1])?))
            } else {
                Ok(None)
            }
        }
        4 => {
            ensure!(items.len() == 2, "IC HashTree Pruned must have 2 elements");
            Ok(None)
        }
        other => bail!("unknown IC HashTree node tag {other}"),
    }
}

/// Typed value for IC representation-independent hashing (`request_id`).
#[derive(Clone, Copy, Debug)]
pub enum HashVal<'a> {
    /// UTF-8 string value.
    Str(&'a str),
    /// Raw byte string value.
    Bytes(&'a [u8]),
    /// Unsigned natural number (encoded as unsigned LEB128).
    Nat(u64),
}

/// Computes the IC representation-independent hash of a flat map (`request_id`).
pub fn representation_independent_hash(fields: &[(&str, HashVal<'_>)]) -> [u8; 32] {
    let mut pairs: Vec<[u8; 64]> = Vec::with_capacity(fields.len());
    for &(key, val) in fields {
        let h_key = sha256(key.as_bytes());
        let h_val = match val {
            HashVal::Str(s) => sha256(s.as_bytes()),
            HashVal::Bytes(b) => sha256(b),
            HashVal::Nat(n) => {
                let encoded = encode_uleb128(n);
                sha256(&encoded)
            }
        };
        let mut combined = [0u8; 64];
        combined[..32].copy_from_slice(&h_key);
        combined[32..].copy_from_slice(&h_val);
        pairs.push(combined);
    }
    pairs.sort_unstable();
    let mut hasher = Sha256::new();
    for pair in &pairs {
        hasher.update(pair);
    }
    hasher.finalize().into()
}

fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

fn encode_uleb128(mut n: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(10);
    loop {
        let mut byte = (n & 0x7f) as u8;
        n >>= 7;
        if n != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if n == 0 {
            break;
        }
    }
    out
}

fn decode_uleb128(bytes: &[u8]) -> anyhow::Result<u64> {
    let mut result = 0u64;
    let mut shift = 0u32;
    for &byte in bytes {
        ensure!(shift < 64, "ULEB128 overflow");
        result |= u64::from(byte & 0x7f) << shift;
        if (byte & 0x80) == 0 {
            return Ok(result);
        }
        shift += 7;
    }
    bail!("truncated ULEB128")
}

fn decode_cbor(bytes: &[u8]) -> anyhow::Result<Value> {
    ciborium::from_reader(Cursor::new(bytes))
        .map_err(|e| anyhow!("failed to decode CBOR response: {e}"))
}

fn unwrap_tag(mut val: &Value) -> &Value {
    while let Value::Tag(_, inner) = val {
        val = inner;
    }
    val
}

fn as_map(val: &Value) -> anyhow::Result<&[(Value, Value)]> {
    match unwrap_tag(val) {
        Value::Map(entries) => Ok(entries.as_slice()),
        _ => bail!("expected CBOR map"),
    }
}

fn map_get<'a>(entries: &'a [(Value, Value)], key: &str) -> Option<&'a Value> {
    entries.iter().find_map(|(k, v)| match unwrap_tag(k) {
        Value::Text(s) if s == key => Some(v),
        _ => None,
    })
}

fn map_str<'a>(entries: &'a [(Value, Value)], key: &str) -> anyhow::Result<&'a str> {
    let val = map_get(entries, key).ok_or_else(|| anyhow!("missing CBOR field '{key}'"))?;
    match unwrap_tag(val) {
        Value::Text(s) => Ok(s.as_str()),
        _ => bail!("CBOR field '{key}' is not text"),
    }
}

fn map_bytes<'a>(entries: &'a [(Value, Value)], key: &str) -> anyhow::Result<&'a [u8]> {
    let val = map_get(entries, key).ok_or_else(|| anyhow!("missing CBOR field '{key}'"))?;
    value_as_bytes(val)
}

fn map_u64(entries: &[(Value, Value)], key: &str) -> anyhow::Result<u64> {
    let val = map_get(entries, key).ok_or_else(|| anyhow!("missing CBOR field '{key}'"))?;
    value_as_u64(val)
}

fn value_as_bytes(val: &Value) -> anyhow::Result<&[u8]> {
    match unwrap_tag(val) {
        Value::Bytes(b) => Ok(b.as_slice()),
        _ => bail!("expected CBOR bytes"),
    }
}

fn value_as_u64(val: &Value) -> anyhow::Result<u64> {
    match unwrap_tag(val) {
        Value::Integer(int) => u64::try_from(*int).map_err(|_| anyhow!("CBOR integer out of u64")),
        _ => bail!("expected CBOR unsigned integer"),
    }
}

fn text(s: &str) -> Value {
    Value::Text(s.to_string())
}

fn bytes(b: &[u8]) -> Value {
    Value::Bytes(b.to_vec())
}

fn nat(n: u64) -> Value {
    Value::Integer(n.into())
}

fn body_snippet(body: &[u8]) -> String {
    let text = String::from_utf8_lossy(body);
    let trimmed = text.trim();
    if trimmed.len() > 240 {
        format!("{}...", &trimmed[..240])
    } else {
        trimmed.to_string()
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::future::Future;
    use std::task::{Context, Poll, Waker};

    use candid::Encode;

    use super::*;
    use crate::http::{BoxFuture, HttpResponse};

    fn block_on<F: Future>(future: F) -> F::Output {
        let mut cx = Context::from_waker(Waker::noop());
        match std::pin::pin!(future).poll(&mut cx) {
            Poll::Ready(out) => out,
            Poll::Pending => panic!("mock future returned Pending"),
        }
    }

    struct MockHttp {
        now: u64,
        responses: RefCell<VecDeque<HttpResponse>>,
        requests: RefCell<Vec<HttpRequest>>,
    }

    impl MockHttp {
        fn new(now: u64, responses: Vec<HttpResponse>) -> Self {
            Self {
                now,
                responses: RefCell::new(responses.into()),
                requests: RefCell::new(Vec::new()),
            }
        }
    }

    impl HttpClient for MockHttp {
        fn send(&self, req: HttpRequest) -> BoxFuture<'_, anyhow::Result<HttpResponse>> {
            self.requests.borrow_mut().push(req);
            let resp = self
                .responses
                .borrow_mut()
                .pop_front()
                .expect("unexpected HTTP request in test");
            Box::pin(async move { Ok(resp) })
        }

        fn sleep_ms(&self, _millis: u64) -> BoxFuture<'_, ()> {
            Box::pin(async {})
        }

        fn now_secs(&self) -> u64 {
            self.now
        }
    }

    fn cbor_bytes(val: &Value) -> Vec<u8> {
        let mut out = Vec::new();
        ciborium::into_writer(val, &mut out).unwrap();
        out
    }

    fn make_cert_with_status(
        request_id: &[u8; 32],
        status: &[u8],
        reply: Option<&[u8]>,
    ) -> Vec<u8> {
        let status_node = Value::Array(vec![
            nat(2),
            bytes(b"status"),
            Value::Array(vec![nat(3), bytes(status)]),
        ]);
        let inner = match reply {
            Some(r) => Value::Array(vec![
                nat(1),
                status_node,
                Value::Array(vec![
                    nat(2),
                    bytes(b"reply"),
                    Value::Array(vec![nat(3), bytes(r)]),
                ]),
            ]),
            None => status_node,
        };
        let tree = Value::Array(vec![
            nat(2),
            bytes(b"request_status"),
            Value::Array(vec![nat(2), bytes(request_id), inner]),
        ]);
        cbor_bytes(&Value::Tag(
            CBOR_SELF_DESCRIBE_TAG,
            Box::new(Value::Map(vec![(text("tree"), tree)])),
        ))
    }

    #[test]
    fn uleb128_roundtrips_boundary_values() {
        for v in [
            0u64,
            1,
            127,
            128,
            16_384,
            1_797_840_000_000_000_000,
            u64::MAX,
        ] {
            let enc = encode_uleb128(v);
            assert_eq!(decode_uleb128(&enc).unwrap(), v);
        }
    }

    #[test]
    fn request_id_matches_ic_spec_test_vector() {
        // Official IC Interface Specification representation-independent hash test vector:
        // { request_type: "call", canister_id: 0x00000000000004d2, method_name: "hello",
        //   arg: "DIDL\x00\xfd*" }
        let cid = [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0xd2];
        let hash = representation_independent_hash(&[
            ("request_type", HashVal::Str("call")),
            ("canister_id", HashVal::Bytes(&cid)),
            ("method_name", HashVal::Str("hello")),
            ("arg", HashVal::Bytes(b"DIDL\x00\xfd*")),
        ]);
        assert_eq!(
            hex::encode(hash),
            "8781291c347db32a9d8c10eb62b710fce5a93be676474c42babc74c51858f94b"
        );

        // Field ordering must not change the request ID.
        let reordered = representation_independent_hash(&[
            ("arg", HashVal::Bytes(b"DIDL\x00\xfd*")),
            ("method_name", HashVal::Str("hello")),
            ("canister_id", HashVal::Bytes(&cid)),
            ("request_type", HashVal::Str("call")),
        ]);
        assert_eq!(hash, reordered);
    }

    #[test]
    fn query_and_update_rejections_surface_code_and_message() {
        let canister_id = Principal::from_text("rrkah-fqaaa-aaaaa-aaaaq-cai").unwrap();
        let rejected_query = cbor_bytes(&Value::Map(vec![
            (text("status"), text("rejected")),
            (text("reject_code"), nat(4)),
            (text("reject_message"), text("canister trapped")),
        ]));
        let http = MockHttp::new(
            1_797_060_000,
            vec![HttpResponse {
                status: 200,
                body: rejected_query,
            }],
        );
        let client = IcCanisterClient::new(&http, "https://icp-api.io", canister_id);
        let err = block_on(client.tip()).unwrap_err();
        assert!(err.to_string().contains("code 4"), "{err}");
        assert!(err.to_string().contains("canister trapped"), "{err}");

        let non_rep_rej = cbor_bytes(&Value::Map(vec![
            (text("status"), text("non_replicated_rejection")),
            (text("reject_code"), nat(5)),
            (text("reject_message"), text("ingress expired")),
        ]));
        let http2 = MockHttp::new(
            1_797_060_000,
            vec![HttpResponse {
                status: 200,
                body: non_rep_rej,
            }],
        );
        let client2 = IcCanisterClient::new(&http2, "https://icp-api.io", canister_id);
        let err2 = block_on(client2.submit_headers(&[vec![0u8; 80]])).unwrap_err();
        assert!(err2.to_string().contains("code 5"), "{err2}");
        assert!(err2.to_string().contains("ingress expired"), "{err2}");
    }

    #[test]
    fn query_tip_decodes_cbor_and_candid() {
        let tip = TipInfo {
            height: 979_776,
            hash: vec![0x42; 32],
            time: 1_797_059_800,
            chainwork: vec![0x01; 32],
        };
        let candid_reply = Encode!(&tip).unwrap();
        let cbor_resp = cbor_bytes(&Value::Map(vec![
            (text("status"), text("replied")),
            (
                text("reply"),
                Value::Map(vec![(text("arg"), bytes(&candid_reply))]),
            ),
        ]));
        let http = MockHttp::new(
            1_797_060_000,
            vec![HttpResponse {
                status: 200,
                body: cbor_resp,
            }],
        );
        let canister_id = Principal::from_text("rrkah-fqaaa-aaaaa-aaaaq-cai").unwrap();
        let client = IcCanisterClient::new(&http, "https://icp-api.io", canister_id);
        let got = block_on(client.tip()).unwrap();
        assert_eq!(got, tip);
        assert_eq!(
            http.requests.borrow()[0].url,
            "https://icp-api.io/api/v2/canister/rrkah-fqaaa-aaaaa-aaaaq-cai/query"
        );
    }

    #[test]
    fn submit_headers_v3_sync_replied_decodes_result() {
        let canister_id = Principal::from_text("rrkah-fqaaa-aaaaa-aaaaq-cai").unwrap();
        let headers = vec![vec![0xaa; 80]];
        let arg = encode_submit_headers_args(&headers).unwrap();
        let expiry = ingress_expiry_nanos(1_797_060_000);
        let (_, req_id) =
            encode_call_envelope(&canister_id, "submit_headers", &arg, expiry).unwrap();

        let expected: Result<SubmitHeadersResult, String> = Ok(SubmitHeadersResult {
            accepted: 1,
            tip_height: 979_777,
            tip_hash: vec![0xbb; 32],
        });
        let candid_reply = Encode!(&expected).unwrap();
        let cert = make_cert_with_status(&req_id, b"replied", Some(&candid_reply));
        let v3_body = cbor_bytes(&Value::Map(vec![
            (text("status"), text("replied")),
            (text("certificate"), bytes(&cert)),
        ]));
        let http = MockHttp::new(
            1_797_060_000,
            vec![HttpResponse {
                status: 200,
                body: v3_body,
            }],
        );
        let client = IcCanisterClient::new(&http, "https://icp-api.io", canister_id);
        let res = block_on(client.submit_headers(&headers)).unwrap();
        assert_eq!(res, expected);
    }

    #[test]
    fn submit_headers_202_polls_read_state_until_replied() {
        let canister_id = Principal::from_text("rrkah-fqaaa-aaaaa-aaaaq-cai").unwrap();
        let headers = vec![vec![0x11; 80]];
        let arg = encode_submit_headers_args(&headers).unwrap();
        let expiry = ingress_expiry_nanos(1_797_060_000);
        let (_, req_id) =
            encode_call_envelope(&canister_id, "submit_headers", &arg, expiry).unwrap();

        let expected: Result<SubmitHeadersResult, String> = Ok(SubmitHeadersResult {
            accepted: 1,
            tip_height: 979_777,
            tip_hash: vec![0xcc; 32],
        });
        let candid_reply = Encode!(&expected).unwrap();
        let processing_cert = make_cert_with_status(&req_id, b"processing", None);
        let replied_cert = make_cert_with_status(&req_id, b"replied", Some(&candid_reply));

        let http = MockHttp::new(
            1_797_060_000,
            vec![
                HttpResponse {
                    status: 202,
                    body: Vec::new(),
                },
                HttpResponse {
                    status: 200,
                    body: cbor_bytes(&Value::Map(vec![(
                        text("certificate"),
                        bytes(&processing_cert),
                    )])),
                },
                HttpResponse {
                    status: 200,
                    body: cbor_bytes(&Value::Map(vec![(
                        text("certificate"),
                        bytes(&replied_cert),
                    )])),
                },
            ],
        );
        let client = IcCanisterClient::new(&http, "https://icp-api.io", canister_id);
        let res = block_on(client.submit_headers(&headers)).unwrap();
        assert_eq!(res, expected);
        assert_eq!(http.requests.borrow().len(), 3);
    }
}

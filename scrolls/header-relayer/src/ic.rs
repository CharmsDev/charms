//! Pure-Rust Internet Computer HTTP API client (v3 sync call + v2 `read_state` fallback) with
//! full BLS12-381 threshold certificate verification against the IC mainnet root public key.
//!
//! Both `tip()` and `submit_headers(...)` are invoked via replicated `/api/v3/canister/{id}/call`
//! with an anonymous sender (`Principal::anonymous()`), because IC supports executing `query`
//! methods in replicated mode and certifies every reply under the subnet's BLS12-381 key chained
//! to `IC_MAINNET_ROOT_KEY`. A compromised boundary node or HTTP gateway cannot forge `tip()` or
//! `submit_headers()` replies.

use std::io::Cursor;

use anyhow::{anyhow, bail, ensure};
use candid::Principal;
use ciborium::Value;
use ic_verify_bls_signature::verify_bls_signature;
use sha2::{Digest, Sha256};

use crate::candid_types::{
    decode_submit_headers_result, decode_tip_info, encode_empty_args, encode_submit_headers_args,
    SubmitHeadersResult, TipInfo,
};
use crate::http::{
    enforce_response_body_limit, redact_url, HttpClient, HttpRequest, MAX_IC_RESPONSE_BYTES,
};

/// CBOR self-describe tag (RFC 8949 Section 3.4.6).
const CBOR_SELF_DESCRIBE_TAG: u64 = 55_799;

/// Ingress expiry lead time in seconds (IC spec recommends ~4 minutes, strictly under 5 minutes).
const INGRESS_EXPIRY_OFFSET_SECS: u64 = 240;

/// Maximum clock skew tolerated on a certificate's `/time` leaf (5 minutes, matching `ic-agent`).
const MAX_CERT_TIME_SKEW_SECS: u64 = 300;

/// Maximum `read_state` polls when `/api/v3/.../call` returns `202 Accepted`.
pub const MAX_READ_STATE_POLLS: usize = 5;

/// Delay between `read_state` polls in milliseconds.
const READ_STATE_POLL_DELAY_MS: u64 = 500;

/// Maximum recursion depth when traversing an untrusted CBOR IC `HashTree`.
const MAX_HASH_TREE_DEPTH: usize = 64;

/// DER SubjectPublicKeyInfo prefix (37 bytes) preceding a 96-byte compressed BLS12-381 G2 key.
pub const IC_BLS_DER_PREFIX: [u8; 37] = [
    0x30, 0x81, 0x82, 0x30, 0x1d, 0x06, 0x0d, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0xdc, 0x7c, 0x05,
    0x03, 0x01, 0x02, 0x01, 0x06, 0x0c, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0xdc, 0x7c, 0x05, 0x03,
    0x02, 0x01, 0x03, 0x61, 0x00,
];

/// Official Internet Computer mainnet threshold BLS12-381 root public key (96-byte compressed G2).
pub const IC_MAINNET_ROOT_KEY: [u8; 96] = [
    0x81, 0x4c, 0x0e, 0x6e, 0xc7, 0x1f, 0xab, 0x58, 0x3b, 0x08, 0xbd, 0x81, 0x37, 0x3c, 0x25, 0x5c,
    0x3c, 0x37, 0x1b, 0x2e, 0x84, 0x86, 0x3c, 0x98, 0xa4, 0xf1, 0xe0, 0x8b, 0x74, 0x23, 0x5d, 0x14,
    0xfb, 0x5d, 0x9c, 0x0c, 0xd5, 0x46, 0xd9, 0x68, 0x5f, 0x91, 0x3a, 0x0c, 0x0b, 0x2c, 0xc5, 0x34,
    0x15, 0x83, 0xbf, 0x4b, 0x43, 0x92, 0xe4, 0x67, 0xdb, 0x96, 0xd6, 0x5b, 0x9b, 0xb4, 0xcb, 0x71,
    0x71, 0x12, 0xf8, 0x47, 0x2e, 0x0d, 0x5a, 0x4d, 0x14, 0x50, 0x5f, 0xfd, 0x74, 0x84, 0xb0, 0x12,
    0x91, 0x09, 0x1c, 0x5f, 0x87, 0xb9, 0x88, 0x83, 0x46, 0x3f, 0x98, 0x09, 0x1a, 0x0b, 0xaa, 0xae,
];

/// Trait abstracting canister calls so the relayer logic can be tested without network I/O.
pub trait FinalityCanister {
    /// Fetches a BLS-certified `tip() -> (TipInfo)` from the canister.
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
    root_key: [u8; 96],
}

impl<'a, C: HttpClient> IcCanisterClient<'a, C> {
    /// Creates a new IC HTTP client for `canister_id` anchored to `IC_MAINNET_ROOT_KEY`.
    pub fn new(http: &'a C, ic_host: impl Into<String>, canister_id: Principal) -> Self {
        Self {
            http,
            ic_host: ic_host.into().trim_end_matches('/').to_string(),
            canister_id,
            root_key: IC_MAINNET_ROOT_KEY,
        }
    }

    /// Creates a client pinned to a custom 96-byte BLS12-381 root key (for local replicas / tests).
    #[cfg(test)]
    pub fn with_root_key(
        http: &'a C,
        ic_host: impl Into<String>,
        canister_id: Principal,
        root_key: [u8; 96],
    ) -> Self {
        Self {
            http,
            ic_host: ic_host.into().trim_end_matches('/').to_string(),
            canister_id,
            root_key,
        }
    }

    /// Calls an anonymous canister method via replicated `POST /api/v3/canister/{id}/call`,
    /// falling back to `read_state` polling on HTTP `202 Accepted`, and verifies every certificate
    /// against `self.root_key`.
    pub async fn call_raw(&self, method_name: &str, arg: &[u8]) -> anyhow::Result<Vec<u8>> {
        let now = self.http.now_secs();
        let expiry = ingress_expiry_nanos(now);
        let (body, request_id) = encode_call_envelope(&self.canister_id, method_name, arg, expiry)?;
        let url = format!(
            "{}/api/v3/canister/{}/call",
            self.ic_host,
            self.canister_id.to_text()
        );
        let safe_host = redact_url(&self.ic_host);
        let resp = self
            .http
            .send(
                HttpRequest::post(url, "application/cbor", body)
                    .with_max_response_bytes(MAX_IC_RESPONSE_BYTES),
            )
            .await?;
        match resp.status {
            200 => parse_v3_call_response(
                &resp.body,
                &self.canister_id,
                &request_id,
                &self.root_key,
                self.http.now_secs(),
            ),
            202 => self.poll_request_status(&request_id).await,
            other => bail!("IC call {method_name} on {safe_host} failed with HTTP {other}"),
        }
    }

    async fn poll_request_status(&self, request_id: &[u8; 32]) -> anyhow::Result<Vec<u8>> {
        let url = format!(
            "{}/api/v2/canister/{}/read_state",
            self.ic_host,
            self.canister_id.to_text()
        );
        let safe_host = redact_url(&self.ic_host);
        for attempt in 0..MAX_READ_STATE_POLLS {
            if attempt > 0 {
                self.http.sleep_ms(READ_STATE_POLL_DELAY_MS).await;
            }
            let now = self.http.now_secs();
            let expiry = ingress_expiry_nanos(now);
            let body = encode_read_state_envelope(request_id, expiry)?;
            let resp = self
                .http
                .send(
                    HttpRequest::post(url.clone(), "application/cbor", body)
                        .with_max_response_bytes(MAX_IC_RESPONSE_BYTES),
                )
                .await?;
            if resp.status != 200 {
                bail!(
                    "IC read_state on {safe_host} failed with HTTP {}",
                    resp.status
                );
            }
            match parse_read_state_response(
                &resp.body,
                &self.canister_id,
                request_id,
                &self.root_key,
                self.http.now_secs(),
            )? {
                RequestPollStatus::Pending => continue,
                RequestPollStatus::Replied(reply) => return Ok(reply),
                RequestPollStatus::Rejected { code, message } => {
                    bail!("IC call rejected (code {code}): {message}");
                }
                RequestPollStatus::DoneWithoutReply => {
                    bail!("IC call finished (done) without returning a reply");
                }
            }
        }
        bail!(
            "IC call request {} still pending after {MAX_READ_STATE_POLLS} read_state polls",
            hex::encode(request_id)
        )
    }
}

impl<C: HttpClient> FinalityCanister for IcCanisterClient<'_, C> {
    fn tip(&self) -> crate::http::BoxFuture<'_, anyhow::Result<TipInfo>> {
        Box::pin(async move {
            let arg = encode_empty_args()?;
            // Invoke `tip` through replicated `/call` so the reply carries a subnet-certified
            // BLS12-381 certificate anchored to `IC_MAINNET_ROOT_KEY`.
            let reply = self.call_raw("tip", &arg).await?;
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

/// Parses and cryptographically verifies an IC `/api/v3/canister/{id}/call` HTTP 200 CBOR response.
pub fn parse_v3_call_response(
    body: &[u8],
    canister_id: &Principal,
    request_id: &[u8; 32],
    root_key: &[u8; 96],
    now_secs: u64,
) -> anyhow::Result<Vec<u8>> {
    enforce_response_body_limit(body, MAX_IC_RESPONSE_BYTES, "IC")?;
    let val = decode_cbor(body)?;
    let map = as_map(&val)?;
    let status = map_str(map, "status")?;
    match status {
        "replied" => {
            let cert_bytes = map_bytes(map, "certificate")?;
            match parse_certificate_request_status(
                cert_bytes,
                canister_id,
                request_id,
                root_key,
                now_secs,
            )? {
                RequestPollStatus::Replied(reply) => Ok(reply),
                RequestPollStatus::Rejected { code, message } => {
                    bail!("IC call rejected (code {code}): {message}")
                }
                RequestPollStatus::DoneWithoutReply => {
                    bail!("IC call certificate reported status=done without reply")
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

/// Terminal or in-flight status extracted from a verified IC certificate.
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

/// Parses and cryptographically verifies an IC `/api/v2/canister/{id}/read_state` CBOR response.
pub fn parse_read_state_response(
    body: &[u8],
    canister_id: &Principal,
    request_id: &[u8; 32],
    root_key: &[u8; 96],
    now_secs: u64,
) -> anyhow::Result<RequestPollStatus> {
    enforce_response_body_limit(body, MAX_IC_RESPONSE_BYTES, "IC")?;
    let val = decode_cbor(body)?;
    let map = as_map(&val)?;
    let cert_bytes = map_bytes(map, "certificate")?;
    parse_certificate_request_status(cert_bytes, canister_id, request_id, root_key, now_secs)
}

fn parse_certificate_request_status(
    cert_cbor: &[u8],
    canister_id: &Principal,
    request_id: &[u8; 32],
    root_key: &[u8; 96],
    now_secs: u64,
) -> anyhow::Result<RequestPollStatus> {
    let tree = verify_certificate(cert_cbor, canister_id, root_key, now_secs)?;

    let status_leaf = lookup_hash_tree(&tree, &[b"request_status", request_id, b"status"])?;
    let Some(status_bytes) = status_leaf else {
        return Ok(RequestPollStatus::Pending);
    };
    match status_bytes {
        b"received" | b"processing" => Ok(RequestPollStatus::Pending),
        b"replied" => {
            let reply = lookup_hash_tree(&tree, &[b"request_status", request_id, b"reply"])?
                .ok_or_else(|| anyhow!("IC certificate status=replied without reply leaf"))?;
            Ok(RequestPollStatus::Replied(reply.to_vec()))
        }
        b"rejected" => {
            let code = lookup_hash_tree(&tree, &[b"request_status", request_id, b"reject_code"])?
                .and_then(|b| decode_uleb128(b).ok())
                .unwrap_or(0);
            let message =
                lookup_hash_tree(&tree, &[b"request_status", request_id, b"reject_message"])?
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

/// Verifies an IC CBOR certificate against `root_key`, checking:
/// 1. Optional single-level subnet delegation (BLS signature under `root_key`, `/time` freshness,
///    subnet public key DER prefix, and canister ID range authorization).
/// 2. BLS12-381 signature over `domain_sep("ic-state-root") || hash_tree_digest(tree)`.
/// 3. Certificate `/time` freshness within [`MAX_CERT_TIME_SKEW_SECS`].
pub fn verify_certificate(
    cert_cbor: &[u8],
    canister_id: &Principal,
    root_key: &[u8; 96],
    now_secs: u64,
) -> anyhow::Result<Value> {
    let cert_val = decode_cbor(cert_cbor)?;
    let cert_map = as_map(&cert_val)?;
    let tree =
        map_get(cert_map, "tree").ok_or_else(|| anyhow!("IC certificate missing hash tree"))?;
    let signature = map_bytes(cert_map, "signature")?;

    let signing_key = match map_get(cert_map, "delegation") {
        Some(del_val) if !matches!(unwrap_tag(del_val), Value::Null) => {
            verify_delegation(del_val, canister_id, root_key, now_secs)?
        }
        _ => *root_key,
    };

    verify_cert_time(tree, now_secs)?;
    verify_tree_bls_signature(tree, signature, &signing_key)?;
    Ok(tree.clone())
}

fn verify_delegation(
    del_val: &Value,
    canister_id: &Principal,
    root_key: &[u8; 96],
    now_secs: u64,
) -> anyhow::Result<[u8; 96]> {
    let del_map = as_map(del_val)?;
    let subnet_id = map_bytes(del_map, "subnet_id")?;
    let del_cert_bytes = map_bytes(del_map, "certificate")?;

    let del_cert_val = decode_cbor(del_cert_bytes)?;
    let del_cert_map = as_map(&del_cert_val)?;
    if let Some(nested) = map_get(del_cert_map, "delegation") {
        ensure!(
            matches!(unwrap_tag(nested), Value::Null),
            "IC delegation certificate must not contain a nested delegation"
        );
    }

    let del_tree = map_get(del_cert_map, "tree")
        .ok_or_else(|| anyhow!("IC delegation certificate missing hash tree"))?;
    let del_sig = map_bytes(del_cert_map, "signature")?;

    verify_cert_time(del_tree, now_secs)?;
    verify_tree_bls_signature(del_tree, del_sig, root_key)?;

    verify_canister_ranges(del_tree, subnet_id, canister_id)?;

    let der_pk = lookup_hash_tree(del_tree, &[b"subnet", subnet_id, b"public_key"])?
        .ok_or_else(|| anyhow!("IC delegation certificate missing subnet public_key"))?;
    extract_raw_bls_key_from_der(der_pk)
}

fn verify_canister_ranges(
    del_tree: &Value,
    subnet_id: &[u8],
    canister_id: &Principal,
) -> anyhow::Result<()> {
    let target = canister_id.as_slice();
    let mut range_leaves: Vec<&[u8]> = Vec::new();

    // Current IC mainnet sharded format: `/canister_ranges/<subnet_id>/...`
    if let Some(subtree) = lookup_hash_tree_node(del_tree, &[b"canister_ranges", subnet_id])? {
        collect_subtree_leaves(subtree, &mut range_leaves, 0)?;
    }
    // Legacy IC format: `/subnet/<subnet_id>/canister_ranges`
    if range_leaves.is_empty() {
        if let Some(legacy_leaf) =
            lookup_hash_tree(del_tree, &[b"subnet", subnet_id, b"canister_ranges"])?
        {
            range_leaves.push(legacy_leaf);
        }
    }

    ensure!(
        !range_leaves.is_empty(),
        "IC delegation certificate missing canister_ranges for subnet"
    );

    for leaf_cbor in range_leaves {
        let val = decode_cbor(leaf_cbor)?;
        let ranges = match unwrap_tag(&val) {
            Value::Array(arr) => arr,
            _ => bail!("IC canister_ranges leaf must be a CBOR array"),
        };
        for entry in ranges {
            let pair = match unwrap_tag(entry) {
                Value::Array(arr) if arr.len() == 2 => arr,
                _ => bail!("IC canister_ranges entry must be a [low, high] pair"),
            };
            let low = value_as_bytes(&pair[0])?;
            let high = value_as_bytes(&pair[1])?;
            if low <= target && target <= high {
                return Ok(());
            }
        }
    }

    bail!(
        "canister {} is outside the delegated subnet's canister_ranges",
        canister_id.to_text()
    )
}

fn extract_raw_bls_key_from_der(der: &[u8]) -> anyhow::Result<[u8; 96]> {
    ensure!(
        der.len() == IC_BLS_DER_PREFIX.len() + 96,
        "unexpected IC BLS DER public key length: {} (expected {})",
        der.len(),
        IC_BLS_DER_PREFIX.len() + 96
    );
    ensure!(
        der.starts_with(&IC_BLS_DER_PREFIX),
        "IC subnet public_key has unexpected DER prefix"
    );
    let mut raw = [0u8; 96];
    raw.copy_from_slice(&der[IC_BLS_DER_PREFIX.len()..]);
    Ok(raw)
}

fn verify_cert_time(tree: &Value, now_secs: u64) -> anyhow::Result<()> {
    let time_leaf = lookup_hash_tree(tree, &[b"time"])?
        .ok_or_else(|| anyhow!("IC certificate missing /time leaf"))?;
    let time_nanos = decode_uleb128(time_leaf)?;
    let cert_secs = time_nanos / 1_000_000_000;
    let skew = cert_secs.abs_diff(now_secs);
    ensure!(
        skew <= MAX_CERT_TIME_SKEW_SECS,
        "IC certificate timestamp {cert_secs} differs from local time {now_secs} by {skew}s (max {MAX_CERT_TIME_SKEW_SECS}s)"
    );
    Ok(())
}

fn verify_tree_bls_signature(
    tree: &Value,
    signature: &[u8],
    public_key: &[u8; 96],
) -> anyhow::Result<()> {
    let root_hash = hash_tree_digest(tree)?;
    let mut msg = Vec::with_capacity(1 + 13 + 32);
    msg.push(13);
    msg.extend_from_slice(b"ic-state-root");
    msg.extend_from_slice(&root_hash);
    verify_bls_signature(signature, &msg, public_key)
        .map_err(|()| anyhow!("IC certificate BLS12-381 signature verification failed"))
}

/// Computes the IC HashTree Merkle root digest per the IC Interface Specification.
pub fn hash_tree_digest(node: &Value) -> anyhow::Result<[u8; 32]> {
    hash_tree_digest_bounded(node, 0)
}

fn hash_tree_digest_bounded(node: &Value, depth: usize) -> anyhow::Result<[u8; 32]> {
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
        0 => {
            ensure!(items.len() == 1, "IC HashTree Empty must have 1 element");
            Ok(domain_sep_hash("ic-hashtree-empty", &[]))
        }
        1 => {
            ensure!(items.len() == 3, "IC HashTree Fork must have 3 elements");
            let left = hash_tree_digest_bounded(&items[1], depth + 1)?;
            let right = hash_tree_digest_bounded(&items[2], depth + 1)?;
            Ok(domain_sep_hash("ic-hashtree-fork", &[&left, &right]))
        }
        2 => {
            ensure!(items.len() == 3, "IC HashTree Labeled must have 3 elements");
            let label = value_as_bytes(&items[1])?;
            let sub = hash_tree_digest_bounded(&items[2], depth + 1)?;
            Ok(domain_sep_hash("ic-hashtree-labeled", &[label, &sub]))
        }
        3 => {
            ensure!(items.len() == 2, "IC HashTree Leaf must have 2 elements");
            let leaf = value_as_bytes(&items[1])?;
            Ok(domain_sep_hash("ic-hashtree-leaf", &[leaf]))
        }
        4 => {
            ensure!(items.len() == 2, "IC HashTree Pruned must have 2 elements");
            let hash = value_as_bytes(&items[1])?;
            ensure!(
                hash.len() == 32,
                "IC HashTree Pruned hash must be 32 bytes, got {}",
                hash.len()
            );
            let mut out = [0u8; 32];
            out.copy_from_slice(hash);
            Ok(out)
        }
        other => bail!("unknown IC HashTree node tag {other}"),
    }
}

fn domain_sep_hash(domain: &str, parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([domain.len() as u8]);
    hasher.update(domain.as_bytes());
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

/// Looks up a leaf value at `path` in a CBOR-encoded IC `HashTree`.
pub fn lookup_hash_tree<'a>(node: &'a Value, path: &[&[u8]]) -> anyhow::Result<Option<&'a [u8]>> {
    let Some(target) = lookup_hash_tree_node(node, path)? else {
        return Ok(None);
    };
    let items = match unwrap_tag(target) {
        Value::Array(arr) => arr,
        _ => bail!("IC HashTree node must be a CBOR array"),
    };
    if !items.is_empty() && value_as_u64(&items[0])? == 3 {
        ensure!(items.len() == 2, "IC HashTree Leaf must have 2 elements");
        Ok(Some(value_as_bytes(&items[1])?))
    } else {
        Ok(None)
    }
}

fn lookup_hash_tree_node<'a>(node: &'a Value, path: &[&[u8]]) -> anyhow::Result<Option<&'a Value>> {
    lookup_hash_tree_node_bounded(node, path, 0)
}

fn lookup_hash_tree_node_bounded<'a>(
    node: &'a Value,
    path: &[&[u8]],
    depth: usize,
) -> anyhow::Result<Option<&'a Value>> {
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
    if path.is_empty() {
        return Ok(Some(node));
    }
    match tag {
        0 => Ok(None),
        1 => {
            ensure!(items.len() == 3, "IC HashTree Fork must have 3 elements");
            if let Some(found) = lookup_hash_tree_node_bounded(&items[1], path, depth + 1)? {
                return Ok(Some(found));
            }
            lookup_hash_tree_node_bounded(&items[2], path, depth + 1)
        }
        2 => {
            ensure!(items.len() == 3, "IC HashTree Labeled must have 3 elements");
            let (&head, tail) = path.split_first().unwrap();
            let label = value_as_bytes(&items[1])?;
            if label == head {
                lookup_hash_tree_node_bounded(&items[2], tail, depth + 1)
            } else {
                Ok(None)
            }
        }
        3 => {
            ensure!(items.len() == 2, "IC HashTree Leaf must have 2 elements");
            Ok(None)
        }
        4 => {
            ensure!(items.len() == 2, "IC HashTree Pruned must have 2 elements");
            Ok(None)
        }
        other => bail!("unknown IC HashTree node tag {other}"),
    }
}

fn collect_subtree_leaves<'a>(
    node: &'a Value,
    out: &mut Vec<&'a [u8]>,
    depth: usize,
) -> anyhow::Result<()> {
    ensure!(
        depth <= MAX_HASH_TREE_DEPTH,
        "IC HashTree exceeds maximum depth {MAX_HASH_TREE_DEPTH}"
    );
    let items = match unwrap_tag(node) {
        Value::Array(arr) => arr,
        _ => bail!("IC HashTree node must be a CBOR array"),
    };
    ensure!(!items.is_empty(), "IC HashTree node array is empty");
    match value_as_u64(&items[0])? {
        0 | 4 => Ok(()),
        1 => {
            ensure!(items.len() == 3, "IC HashTree Fork must have 3 elements");
            collect_subtree_leaves(&items[1], out, depth + 1)?;
            collect_subtree_leaves(&items[2], out, depth + 1)
        }
        2 => {
            ensure!(items.len() == 3, "IC HashTree Labeled must have 3 elements");
            collect_subtree_leaves(&items[2], out, depth + 1)
        }
        3 => {
            ensure!(items.len() == 2, "IC HashTree Leaf must have 2 elements");
            out.push(value_as_bytes(&items[1])?);
            Ok(())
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

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::future::Future;
    use std::task::{Context, Poll, Waker};

    use candid::Encode;
    use ic_verify_bls_signature::{PrivateKey, PublicKey};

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

    fn test_bls_key(seed_byte: u8) -> PrivateKey {
        let mut raw = [0u8; 32];
        raw[31] = seed_byte;
        PrivateKey::deserialize(&raw).unwrap()
    }

    fn cbor_bytes(val: &Value) -> Vec<u8> {
        let mut out = Vec::new();
        ciborium::into_writer(val, &mut out).unwrap();
        out
    }

    fn sign_tree(tree: &Value, sk: &PrivateKey) -> [u8; 48] {
        let digest = hash_tree_digest(tree).unwrap();
        let mut msg = Vec::with_capacity(1 + 13 + 32);
        msg.push(13);
        msg.extend_from_slice(b"ic-state-root");
        msg.extend_from_slice(&digest);
        sk.sign(&msg).serialize()
    }

    fn make_request_status_tree(
        request_id: &[u8; 32],
        status: &[u8],
        reply: Option<&[u8]>,
        time_secs: u64,
    ) -> Value {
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
        let req_branch = Value::Array(vec![
            nat(2),
            bytes(b"request_status"),
            Value::Array(vec![nat(2), bytes(request_id), inner]),
        ]);
        let time_leaf = Value::Array(vec![
            nat(2),
            bytes(b"time"),
            Value::Array(vec![
                nat(3),
                bytes(&encode_uleb128(time_secs * 1_000_000_000)),
            ]),
        ]);
        Value::Array(vec![nat(1), req_branch, time_leaf])
    }

    fn make_signed_cert(tree: &Value, sk: &PrivateKey, delegation: Option<Value>) -> Vec<u8> {
        let sig = sign_tree(tree, sk);
        let mut entries = vec![
            (text("tree"), tree.clone()),
            (text("signature"), bytes(&sig)),
        ];
        if let Some(del) = delegation {
            entries.push((text("delegation"), del));
        }
        cbor_bytes(&Value::Tag(
            CBOR_SELF_DESCRIBE_TAG,
            Box::new(Value::Map(entries)),
        ))
    }

    fn make_delegation(
        root_sk: &PrivateKey,
        subnet_sk: &PrivateKey,
        subnet_id: &[u8],
        canister_ranges: &[(&[u8], &[u8])],
        sharded: bool,
        time_secs: u64,
    ) -> Value {
        let mut der_pk = IC_BLS_DER_PREFIX.to_vec();
        der_pk.extend_from_slice(&subnet_sk.public_key().serialize());

        let ranges_cbor = cbor_bytes(&Value::Array(
            canister_ranges
                .iter()
                .map(|(lo, hi)| Value::Array(vec![bytes(lo), bytes(hi)]))
                .collect(),
        ));

        let pk_branch = Value::Array(vec![
            nat(2),
            bytes(b"subnet"),
            Value::Array(vec![
                nat(2),
                bytes(subnet_id),
                if sharded {
                    Value::Array(vec![
                        nat(2),
                        bytes(b"public_key"),
                        Value::Array(vec![nat(3), bytes(&der_pk)]),
                    ])
                } else {
                    Value::Array(vec![
                        nat(1),
                        Value::Array(vec![
                            nat(2),
                            bytes(b"public_key"),
                            Value::Array(vec![nat(3), bytes(&der_pk)]),
                        ]),
                        Value::Array(vec![
                            nat(2),
                            bytes(b"canister_ranges"),
                            Value::Array(vec![nat(3), bytes(&ranges_cbor)]),
                        ]),
                    ])
                },
            ]),
        ]);

        let time_leaf = Value::Array(vec![
            nat(2),
            bytes(b"time"),
            Value::Array(vec![
                nat(3),
                bytes(&encode_uleb128(time_secs * 1_000_000_000)),
            ]),
        ]);

        let tree = if sharded {
            let sharded_ranges = Value::Array(vec![
                nat(2),
                bytes(b"canister_ranges"),
                Value::Array(vec![
                    nat(2),
                    bytes(subnet_id),
                    Value::Array(vec![
                        nat(2),
                        bytes(b"shard0"),
                        Value::Array(vec![nat(3), bytes(&ranges_cbor)]),
                    ]),
                ]),
            ]);
            Value::Array(vec![
                nat(1),
                Value::Array(vec![nat(1), pk_branch, sharded_ranges]),
                time_leaf,
            ])
        } else {
            Value::Array(vec![nat(1), pk_branch, time_leaf])
        };

        let del_cert = make_signed_cert(&tree, root_sk, None);
        Value::Map(vec![
            (text("subnet_id"), bytes(subnet_id)),
            (text("certificate"), bytes(&del_cert)),
        ])
    }

    #[test]
    fn mainnet_root_key_is_valid_bls12_381_g2_point() {
        PublicKey::deserialize(&IC_MAINNET_ROOT_KEY).expect("valid IC mainnet root key");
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

        let reordered = representation_independent_hash(&[
            ("arg", HashVal::Bytes(b"DIDL\x00\xfd*")),
            ("method_name", HashVal::Str("hello")),
            ("canister_id", HashVal::Bytes(&cid)),
            ("request_type", HashVal::Str("call")),
        ]);
        assert_eq!(hash, reordered);
    }

    #[test]
    fn certified_tip_verifies_bls_signature_and_delegation() {
        let now = 1_797_060_000;
        let root_sk = test_bls_key(1);
        let subnet_sk = test_bls_key(2);
        let canister_id = Principal::from_text("rrkah-fqaaa-aaaaa-aaaaq-cai").unwrap();
        let arg = encode_empty_args().unwrap();
        let expiry = ingress_expiry_nanos(now);
        let (_, req_id) = encode_call_envelope(&canister_id, "tip", &arg, expiry).unwrap();

        let tip = TipInfo {
            height: 979_776,
            hash: vec![0x42; 32],
            time: 1_797_059_800,
            chainwork: vec![0x01; 32],
        };
        let candid_reply = Encode!(&tip).unwrap();
        let tree = make_request_status_tree(&req_id, b"replied", Some(&candid_reply), now);
        let delegation = make_delegation(
            &root_sk,
            &subnet_sk,
            b"subnet-1",
            &[(canister_id.as_slice(), canister_id.as_slice())],
            true,
            now,
        );
        let cert = make_signed_cert(&tree, &subnet_sk, Some(delegation));
        let v3_body = cbor_bytes(&Value::Map(vec![
            (text("status"), text("replied")),
            (text("certificate"), bytes(&cert)),
        ]));
        let http = MockHttp::new(
            now,
            vec![HttpResponse {
                status: 200,
                body: v3_body,
            }],
        );
        let client = IcCanisterClient::with_root_key(
            &http,
            "https://icp-api.io",
            canister_id,
            root_sk.public_key().serialize(),
        );
        let got = block_on(client.tip()).unwrap();
        assert_eq!(got, tip);
        assert_eq!(
            http.requests.borrow()[0].url,
            "https://icp-api.io/api/v3/canister/rrkah-fqaaa-aaaaa-aaaaq-cai/call"
        );
    }

    #[test]
    fn forged_signature_stale_cert_and_out_of_range_delegation_are_rejected() {
        let now = 1_797_060_000;
        let root_sk = test_bls_key(3);
        let attacker_sk = test_bls_key(4);
        let subnet_sk = test_bls_key(5);
        let canister_id = Principal::from_text("rrkah-fqaaa-aaaaa-aaaaq-cai").unwrap();
        let other_canister = Principal::from_text("ryjl3-tyaaa-aaaaa-aaaba-cai").unwrap();
        let root_pk = root_sk.public_key().serialize();

        let tree = make_request_status_tree(&[0xaa; 32], b"replied", Some(b"DIDL\x00\x00"), now);
        // 1. Forged signature under attacker key must fail.
        let forged_cert = make_signed_cert(&tree, &attacker_sk, None);
        let err = verify_certificate(&forged_cert, &canister_id, &root_pk, now).unwrap_err();
        assert!(err.to_string().contains("BLS12-381 signature"), "{err}");

        // 2. Stale certificate timestamp (> 300s skew) must fail.
        let stale_tree =
            make_request_status_tree(&[0xaa; 32], b"replied", Some(b"DIDL\x00\x00"), now - 600);
        let stale_cert = make_signed_cert(&stale_tree, &root_sk, None);
        let err = verify_certificate(&stale_cert, &canister_id, &root_pk, now).unwrap_err();
        assert!(err.to_string().contains("timestamp"), "{err}");

        // 3. Delegation whose canister_ranges exclude `canister_id` must fail.
        let wrong_range_del = make_delegation(
            &root_sk,
            &subnet_sk,
            b"subnet-2",
            &[(other_canister.as_slice(), other_canister.as_slice())],
            false,
            now,
        );
        let wrong_range_cert = make_signed_cert(&tree, &subnet_sk, Some(wrong_range_del));
        let err = verify_certificate(&wrong_range_cert, &canister_id, &root_pk, now).unwrap_err();
        assert!(err.to_string().contains("canister_ranges"), "{err}");

        // 4. Legacy canister_ranges format covering `canister_id` must pass.
        let valid_legacy_del = make_delegation(
            &root_sk,
            &subnet_sk,
            b"subnet-2",
            &[(canister_id.as_slice(), canister_id.as_slice())],
            false,
            now,
        );
        let valid_legacy_cert = make_signed_cert(&tree, &subnet_sk, Some(valid_legacy_del));
        verify_certificate(&valid_legacy_cert, &canister_id, &root_pk, now).unwrap();
    }

    #[test]
    fn submit_headers_202_polls_read_state_and_verifies_cert() {
        let now = 1_797_060_000;
        let root_sk = test_bls_key(6);
        let canister_id = Principal::from_text("rrkah-fqaaa-aaaaa-aaaaq-cai").unwrap();
        let headers = vec![vec![0x11; 80]];
        let arg = encode_submit_headers_args(&headers).unwrap();
        let expiry = ingress_expiry_nanos(now);
        let (_, req_id) =
            encode_call_envelope(&canister_id, "submit_headers", &arg, expiry).unwrap();

        let expected: Result<SubmitHeadersResult, String> = Ok(SubmitHeadersResult {
            accepted: 1,
            tip_height: 979_777,
            tip_hash: vec![0xcc; 32],
        });
        let candid_reply = Encode!(&expected).unwrap();
        let processing_tree = make_request_status_tree(&req_id, b"processing", None, now);
        let replied_tree = make_request_status_tree(&req_id, b"replied", Some(&candid_reply), now);
        let processing_cert = make_signed_cert(&processing_tree, &root_sk, None);
        let replied_cert = make_signed_cert(&replied_tree, &root_sk, None);

        let http = MockHttp::new(
            now,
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
        let client = IcCanisterClient::with_root_key(
            &http,
            "https://icp-api.io",
            canister_id,
            root_sk.public_key().serialize(),
        );
        let res = block_on(client.submit_headers(&headers)).unwrap();
        assert_eq!(res, expected);
        assert_eq!(http.requests.borrow().len(), 3);
    }

    #[test]
    fn non_replicated_rejection_surfaces_code_and_message() {
        let now = 1_797_060_000;
        let root_sk = test_bls_key(7);
        let canister_id = Principal::from_text("rrkah-fqaaa-aaaaa-aaaaq-cai").unwrap();
        let non_rep_rej = cbor_bytes(&Value::Map(vec![
            (text("status"), text("non_replicated_rejection")),
            (text("reject_code"), nat(5)),
            (text("reject_message"), text("ingress expired")),
        ]));
        let http = MockHttp::new(
            now,
            vec![HttpResponse {
                status: 200,
                body: non_rep_rej,
            }],
        );
        let client = IcCanisterClient::with_root_key(
            &http,
            "https://icp-api.io",
            canister_id,
            root_sk.public_key().serialize(),
        );
        let err = block_on(client.submit_headers(&[vec![0u8; 80]])).unwrap_err();
        assert!(err.to_string().contains("code 5"), "{err}");
        assert!(err.to_string().contains("ingress expired"), "{err}");
    }

    #[test]
    fn real_ic_mainnet_v3_call_and_delegation_verify_against_mainnet_root_key() {
        // Independently captured live `POST https://icp-api.io/api/v3/canister/lmbwh-3qaaa-aaaak-qunha-cai/call`
        // response for `config()` (read-only query invoked in replicated mode) with real subnet
        // delegation and threshold BLS12-381 signatures chained to `IC_MAINNET_ROOT_KEY`.
        const MAINNET_RESPONSE_HEX: &str = "d9d9f7a266737461747573677265706c6965646b6365727469666963617465590632d9d9f7a36474726565830182045820f26338f61c40ed739366165529eaddece85d29da65072e8a58f29666bfeb51c28301830183024e726571756573745f737461747573830183018301820458202d57f1282d25e65c64dda5cf0cd5f521cdfd2869e28a69793728775f5692b3228301820458200fff295b69fdce6350edf5b2b8efca13bcd81e116d7e366828ff739e51cc24a083018204582035a12335c1c00ce0cc94ffaf6931e4fac23cd952bd2695811152de19d10f13b48301830182045820e21cc54d8e7711fe38bb444039acd8ba3281791dcfea6f811fb201af492b935583018302582073603993ac5f5985f73036d27f87d8619064e1bacdba099313a0d009eaa47c5383018302457265706c79820358a54449444c036c04efe2cf3d78fbfe88b00401b8b8ccd604789d9bef940d786d026c02007101710100400000000000000002046d61696e2a626331717878786a6d30366e35307575677865777865357235773574736b71777134676b77726d30616c08746573746e6574342a74623171726b3664613567303539327378366c6d677063686166357179326c676e38616d3763756633617f030000000000000a000000000000008302467374617475738203477265706c696564820458207e7e7ef83b9bb8f7bc61309899f85e8426a50d31845e760c8df9ce6f00c2e02f82045820f5cda808bc7baef0eec5342b1a3a17f6076d28721a15c8ad5ee270ec49afe940820458203929236fdc40aa71e677f82c0b3798a98e328c289eaf8c1b70ac3d6b9e9403d08204582043e695ee0653477b6b9cff25d9f28abab276f36113b5c17525d9d01d98db560a820458206f4fa05f6be77cfead1495de3677470d8ffe0d99eda2d6cd9031e81167fac268830182045820da27041a77c3f5fff44e7b17a8ce6476e257e893bd2e8abd1686c1cc3dcfbe2983024474696d65820349d48fa8d4d6c3f1f918697369676e61747572655830a272b1a3bae2d8d383a3c49f980862f2d0b0ceb79a3c5a70869117d44c2d0f7d851d6fbe2641815df7715787b613ffef6a64656c65676174696f6ea2697375626e65745f6964581d12790e7661fccd3d4fc83138dcaffd9f188e867b45ae10c8836dd0b8026b63657274696669636174655902f7d9d9f7a26474726565830182045820bdae24c8beeff8b4b13faddb198a6b32f2703d22919d0e042b7269667490f104830182045820321df6dfb11f6ba24846ca27e832057ce2fc25f1585b7e7b303bc98b944c4a8b83018302467375626e657483018301830183018301820458206865c9ca9cba2696ee391122ed7529dbf392bd6d0aa19a73849f9ec67e7a8dfe830182045820cbd02b2392d822743f5e90e87852aaf46efa35d0d3d494f14b80aa3e30017055830183018302581d12790e7661fccd3d4fc83138dcaffd9f188e867b45ae10c8836dd0b8028301830183024f63616e69737465725f72616e67657382035832d9d9f782824a000000000150000001014a000000000150a30f0101824a000000000150a31101014a00000000015fffff010183024a7075626c69635f6b657982035885308182301d060d2b0601040182dc7c0503010201060c2b0601040182dc7c0503020103610086d88ebbd2f1663e65d3a3ff07e8ee9fa420d08b9a6822919f224b8b802d5d9be150dc493f84c23e73a0cc1d2c2ee28709ff140000128fcd5dfbd7b457ef3af344766d7ff0924fe7a7f456ded77ca6de3b1b406b710c4eaed7287ab9a35276698302447479706582034b6170706c69636174696f6e8204582065c231ab703eae936955bb127993f16d4913104ebda648be430c7235226867d982045820127728801197c7af83f24f41f5b2abcb6a35a23bfb8c898aa6b19bc6eadea4668204582092e7ead667535ec21a36882cd01bc7a658e72711a60e9c7ab81e8a76d95a0c5c82045820881316f4f1ba2a670d4b045275d00545627537cc0229590d67e9433c23efcbf382045820b67dd52edcf50c880428a5ab1c692633149d6c2f9f52e1b75f304c29bb31e69d82045820dc70779579e3ebf292a8bd95315bc95552299fcffee8c7dd86ed03e33db9590c83024474696d65820349fcb6da94b1bcf1f918697369676e61747572655830a92a2599239b8b279a7a0ecbe09c05b4acb1b6eb3dda22a13fbacf65f3e299b8f037649f9cbd1b1d3faa6b4d3e10e1ca";
        let canister_id = Principal::from_text("lmbwh-3qaaa-aaaak-qunha-cai").unwrap();
        let now_secs = 1_797_998_505u64;
        let arg = encode_empty_args().unwrap();
        let expiry = ingress_expiry_nanos(now_secs);
        let (_, req_id) = encode_call_envelope(&canister_id, "config", &arg, expiry).unwrap();
        assert_eq!(
            hex::encode(req_id),
            "73603993ac5f5985f73036d27f87d8619064e1bacdba099313a0d009eaa47c53"
        );

        let response_bytes = hex::decode(MAINNET_RESPONSE_HEX).unwrap();
        let reply = parse_v3_call_response(
            &response_bytes,
            &canister_id,
            &req_id,
            &IC_MAINNET_ROOT_KEY,
            now_secs,
        )
        .expect("real IC mainnet response + delegation must verify against IC_MAINNET_ROOT_KEY");
        assert!(reply.starts_with(b"DIDL"));
        assert!(
            String::from_utf8_lossy(&reply).contains("bc1qxxxjm06n50uugxewxe5r5w5tskqwq4gkwrm0al")
        );

        // Wrong canister outside the delegated subnet's canister_ranges must be rejected.
        let wrong_canister = Principal::from_text("ryjl3-tyaaa-aaaaa-aaaba-cai").unwrap();
        let err = parse_v3_call_response(
            &response_bytes,
            &wrong_canister,
            &req_id,
            &IC_MAINNET_ROOT_KEY,
            now_secs,
        )
        .unwrap_err();
        assert!(err.to_string().contains("canister_ranges"), "{err}");

        // Tampering with a single byte of the real mainnet certificate must break BLS verification.
        let mut tampered = response_bytes;
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(parse_v3_call_response(
            &tampered,
            &canister_id,
            &req_id,
            &IC_MAINNET_ROOT_KEY,
            now_secs,
        )
        .is_err());
    }

    #[test]
    fn oversized_ic_responses_are_rejected_before_cbor_decoding() {
        let canister_id = Principal::from_text("rrkah-fqaaa-aaaaa-aaaaq-cai").unwrap();
        let oversized = vec![0xffu8; MAX_IC_RESPONSE_BYTES + 1];

        let err_call = parse_v3_call_response(
            &oversized,
            &canister_id,
            &[0x11; 32],
            &IC_MAINNET_ROOT_KEY,
            1_797_060_000,
        )
        .unwrap_err();
        assert!(
            err_call
                .to_string()
                .contains(&format!("exceeds {MAX_IC_RESPONSE_BYTES}-byte limit")),
            "{err_call}"
        );

        let err_read = parse_read_state_response(
            &oversized,
            &canister_id,
            &[0x11; 32],
            &IC_MAINNET_ROOT_KEY,
            1_797_060_000,
        )
        .unwrap_err();
        assert!(
            err_read
                .to_string()
                .contains(&format!("exceeds {MAX_IC_RESPONSE_BYTES}-byte limit")),
            "{err_read}"
        );

        let http = MockHttp::new(
            1_797_060_000,
            vec![HttpResponse {
                status: 200,
                body: oversized,
            }],
        );
        let client = IcCanisterClient::new(&http, "https://icp-api.io", canister_id);
        let err_client = block_on(client.tip()).unwrap_err();
        assert!(
            err_client
                .to_string()
                .contains(&format!("exceeds {MAX_IC_RESPONSE_BYTES}-byte limit")),
            "{err_client}"
        );
        assert_eq!(
            http.requests.borrow()[0].max_response_bytes,
            MAX_IC_RESPONSE_BYTES
        );
    }
}

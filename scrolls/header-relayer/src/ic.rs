//! Pure-Rust Internet Computer HTTP API client (v3 sync call + v2 `read_state` fallback) built on
//! DFINITY's vetted `ic-transport-types`, `ic-cbor`, `ic-certification`, and
//! `ic-certificate-verification` crates.
//!
//! Both `tip()` and `submit_headers(...)` are invoked via replicated `/api/v3/canister/{id}/call`
//! with an anonymous sender (`Principal::anonymous()`). Every response certificate is parsed with
//! `ic-cbor` and verified with `ic-certificate-verification` against `IC_MAINNET_ROOT_KEY_DER`
//! (checking the response certificate's `±300s` `/time` window, BLS12-381 signatures, single-level
//! subnet delegation without a delegation `/time` check, and canister ID ranges).

use std::borrow::Cow;

use anyhow::{anyhow, bail};
use candid::Principal;
use ic_cbor::CertificateToCbor;
use ic_certificate_verification::VerifyCertificate;
use ic_certification::{Certificate, LookupResult};
use ic_transport_types::{
    Envelope, EnvelopeContent, ReadStateResponse, RequestId, TransportCallResponse,
};

use crate::candid_types::{
    decode_submit_headers_result, decode_tip_info, encode_empty_args, encode_submit_headers_args,
    SubmitHeadersResult, TipInfo,
};
use crate::http::{
    enforce_response_body_limit, redact_url, HttpClient, HttpRequest, MAX_IC_RESPONSE_BYTES,
};

/// Ingress expiry lead time in seconds (IC spec recommends ~4 minutes, strictly under 5 minutes).
const INGRESS_EXPIRY_OFFSET_SECS: u64 = 240;

/// Maximum clock skew tolerated on the response certificate's `/time` leaf (5 minutes).
const MAX_CERT_TIME_OFFSET_NS: u128 = 300 * 1_000_000_000;

/// Maximum `read_state` polls when `/api/v3/.../call` returns `202 Accepted`.
pub const MAX_READ_STATE_POLLS: usize = 5;

/// Delay between `read_state` polls in milliseconds.
const READ_STATE_POLL_DELAY_MS: u64 = 500;

/// Official DER-encoded Internet Computer mainnet threshold BLS12-381 root public key (133 bytes:
/// 37-byte SubjectPublicKeyInfo prefix + 96-byte compressed BLS12-381 G2 point).
pub const IC_MAINNET_ROOT_KEY_DER: [u8; 133] = [
    // 37-byte DER SubjectPublicKeyInfo prefix for IC BLS12-381 G2 public keys.
    0x30, 0x81, 0x82, 0x30, 0x1d, 0x06, 0x0d, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0xdc, 0x7c, 0x05,
    0x03, 0x01, 0x02, 0x01, 0x06, 0x0c, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0xdc, 0x7c, 0x05, 0x03,
    0x02, 0x01, 0x03, 0x61, 0x00,
    // 96-byte compressed BLS12-381 G2 IC mainnet root public key.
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
    root_key_der: Vec<u8>,
}

impl<'a, C: HttpClient> IcCanisterClient<'a, C> {
    /// Creates a new IC HTTP client for `canister_id` anchored to `IC_MAINNET_ROOT_KEY_DER`.
    pub fn new(http: &'a C, ic_host: impl Into<String>, canister_id: Principal) -> Self {
        Self {
            http,
            ic_host: ic_host.into().trim_end_matches('/').to_string(),
            canister_id,
            root_key_der: IC_MAINNET_ROOT_KEY_DER.to_vec(),
        }
    }

    /// Creates a client pinned to a custom DER-encoded BLS12-381 root key (for tests).
    #[cfg(test)]
    pub fn with_root_key_der(
        http: &'a C,
        ic_host: impl Into<String>,
        canister_id: Principal,
        root_key_der: Vec<u8>,
    ) -> Self {
        Self {
            http,
            ic_host: ic_host.into().trim_end_matches('/').to_string(),
            canister_id,
            root_key_der,
        }
    }

    /// Calls an anonymous canister method via replicated `POST /api/v3/canister/{id}/call`,
    /// falling back to `read_state` polling on HTTP `202 Accepted`, and verifies every certificate
    /// with `ic-certificate-verification` against `self.root_key_der`.
    pub async fn call_raw(&self, method_name: &str, arg: &[u8]) -> anyhow::Result<Vec<u8>> {
        let now = self.http.now_secs();
        let expiry = ingress_expiry_nanos(now);
        let (body, request_id) = encode_call_envelope(&self.canister_id, method_name, arg, expiry);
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
                &self.root_key_der,
                self.http.now_secs(),
            ),
            202 => self.poll_request_status(&request_id).await,
            other => bail!("IC call {method_name} on {safe_host} failed with HTTP {other}"),
        }
    }

    async fn poll_request_status(&self, request_id: &RequestId) -> anyhow::Result<Vec<u8>> {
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
            let body = encode_read_state_envelope(request_id, expiry);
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
                &self.root_key_der,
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
            "IC call request {request_id} still pending after {MAX_READ_STATE_POLLS} read_state polls"
        )
    }
}

impl<C: HttpClient> FinalityCanister for IcCanisterClient<'_, C> {
    fn tip(&self) -> crate::http::BoxFuture<'_, anyhow::Result<TipInfo>> {
        Box::pin(async move {
            let arg = encode_empty_args()?;
            // Invoke `tip` through replicated `/call` so the reply carries a subnet-certified
            // BLS12-381 certificate anchored to `IC_MAINNET_ROOT_KEY_DER`.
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

/// Encodes an anonymous IC v3 update call envelope via `ic-transport-types` and returns
/// `(cbor, request_id)`.
pub fn encode_call_envelope(
    canister_id: &Principal,
    method_name: &str,
    arg: &[u8],
    ingress_expiry_nanos: u64,
) -> (Vec<u8>, RequestId) {
    let content = EnvelopeContent::Call {
        nonce: None,
        ingress_expiry: ingress_expiry_nanos,
        sender: Principal::anonymous(),
        canister_id: *canister_id,
        method_name: method_name.to_string(),
        arg: arg.to_vec(),
        sender_info: None,
    };
    let request_id = content.to_request_id();
    let envelope = Envelope {
        content: Cow::Owned(content),
        sender_pubkey: None,
        sender_sig: None,
        sender_delegation: None,
    };
    (envelope.encode_bytes(), request_id)
}

/// Encodes an anonymous IC v2 `read_state` envelope via `ic-transport-types` querying
/// `/request_status/<request_id>`.
pub fn encode_read_state_envelope(request_id: &RequestId, ingress_expiry_nanos: u64) -> Vec<u8> {
    let content = EnvelopeContent::ReadState {
        ingress_expiry: ingress_expiry_nanos,
        sender: Principal::anonymous(),
        paths: vec![vec![
            "request_status".into(),
            request_id.as_slice().to_vec().into(),
        ]],
    };
    let envelope = Envelope {
        content: Cow::Owned(content),
        sender_pubkey: None,
        sender_sig: None,
        sender_delegation: None,
    };
    envelope.encode_bytes()
}

/// Parses and cryptographically verifies an IC `/api/v3/canister/{id}/call` HTTP 200 CBOR response.
pub fn parse_v3_call_response(
    body: &[u8],
    canister_id: &Principal,
    request_id: &RequestId,
    root_key_der: &[u8],
    now_secs: u64,
) -> anyhow::Result<Vec<u8>> {
    enforce_response_body_limit(body, MAX_IC_RESPONSE_BYTES, "IC")?;
    let response: TransportCallResponse = serde_cbor_2::from_slice(body)
        .map_err(|e| anyhow!("failed to decode IC v3 call CBOR response: {e}"))?;
    match response {
        TransportCallResponse::Replied { certificate } => {
            match parse_certificate_request_status(
                &certificate,
                canister_id,
                request_id,
                root_key_der,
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
        TransportCallResponse::NonReplicatedRejection(reject) => {
            bail!(
                "IC non-replicated rejection (code {}): {}",
                reject.reject_code as u8,
                reject.reject_message
            )
        }
        TransportCallResponse::Accepted => {
            bail!("IC v3 call returned status=accepted with HTTP 200")
        }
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
    request_id: &RequestId,
    root_key_der: &[u8],
    now_secs: u64,
) -> anyhow::Result<RequestPollStatus> {
    enforce_response_body_limit(body, MAX_IC_RESPONSE_BYTES, "IC")?;
    let response: ReadStateResponse = serde_cbor_2::from_slice(body)
        .map_err(|e| anyhow!("failed to decode IC read_state CBOR response: {e}"))?;
    parse_certificate_request_status(
        &response.certificate,
        canister_id,
        request_id,
        root_key_der,
        now_secs,
    )
}

/// Parses and verifies an IC CBOR certificate using `ic-cbor` and `ic-certificate-verification`
/// against `root_key_der`. Checks the response certificate's `±300s` `/time` window, BLS12-381
/// signatures, single-level subnet delegation (matching `ic-certificate-verification`, delegation
/// `/time` is not checked), and canister ID range authorization.
pub fn verify_certificate(
    cert_cbor: &[u8],
    canister_id: &Principal,
    root_key_der: &[u8],
    now_secs: u64,
) -> anyhow::Result<Certificate> {
    let cert = Certificate::from_cbor(cert_cbor)
        .map_err(|e| anyhow!("failed to parse IC certificate CBOR: {e}"))?;
    let current_time_ns = u128::from(now_secs) * 1_000_000_000;
    cert.verify(
        canister_id.as_slice(),
        root_key_der,
        &current_time_ns,
        &MAX_CERT_TIME_OFFSET_NS,
    )
    .map_err(|e| anyhow!("IC certificate verification failed: {e}"))?;
    Ok(cert)
}

fn parse_certificate_request_status(
    cert_cbor: &[u8],
    canister_id: &Principal,
    request_id: &RequestId,
    root_key_der: &[u8],
    now_secs: u64,
) -> anyhow::Result<RequestPollStatus> {
    let cert = verify_certificate(cert_cbor, canister_id, root_key_der, now_secs)?;
    let req_id_bytes = request_id.as_slice();

    let status_bytes = match cert.tree.lookup_path([
        b"request_status".as_slice(),
        req_id_bytes,
        b"status".as_slice(),
    ]) {
        LookupResult::Found(bytes) => bytes,
        LookupResult::Absent | LookupResult::Unknown | LookupResult::Error => {
            return Ok(RequestPollStatus::Pending);
        }
    };

    match status_bytes {
        b"received" | b"processing" => Ok(RequestPollStatus::Pending),
        b"replied" => match cert.tree.lookup_path([
            b"request_status".as_slice(),
            req_id_bytes,
            b"reply".as_slice(),
        ]) {
            LookupResult::Found(reply) => Ok(RequestPollStatus::Replied(reply.to_vec())),
            _ => bail!("IC certificate status=replied without reply leaf"),
        },
        b"rejected" => {
            let code = match cert.tree.lookup_path([
                b"request_status".as_slice(),
                req_id_bytes,
                b"reject_code".as_slice(),
            ]) {
                LookupResult::Found(mut bytes) => leb128::read::unsigned(&mut bytes).unwrap_or(0),
                _ => 0,
            };
            let message = match cert.tree.lookup_path([
                b"request_status".as_slice(),
                req_id_bytes,
                b"reject_message".as_slice(),
            ]) {
                LookupResult::Found(bytes) => String::from_utf8_lossy(bytes).into_owned(),
                _ => "unknown rejection".to_string(),
            };
            Ok(RequestPollStatus::Rejected { code, message })
        }
        b"done" => Ok(RequestPollStatus::DoneWithoutReply),
        other => bail!(
            "unexpected IC request_status '{}'",
            String::from_utf8_lossy(other)
        ),
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::future::Future;
    use std::task::{Context, Poll, Waker};

    use candid::Encode;
    use ic_certification::{fork, labeled, leaf, Delegation, HashTree};
    use ic_transport_types::{RejectCode, RejectResponse};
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

    fn der_public_key(sk: &PrivateKey) -> Vec<u8> {
        let mut der = IC_MAINNET_ROOT_KEY_DER[..37].to_vec();
        der.extend_from_slice(&sk.public_key().serialize());
        der
    }

    fn cbor_encode<T: serde::Serialize>(val: &T) -> Vec<u8> {
        serde_cbor_2::to_vec(val).unwrap()
    }

    fn uleb128_bytes(n: u64) -> Vec<u8> {
        let mut out = Vec::new();
        leb128::write::unsigned(&mut out, n).unwrap();
        out
    }

    fn sign_tree(tree: &HashTree, sk: &PrivateKey) -> Vec<u8> {
        let digest = tree.digest();
        let mut msg = Vec::with_capacity(14 + 32);
        msg.extend_from_slice(b"\x0dic-state-root");
        msg.extend_from_slice(&digest);
        sk.sign(&msg).serialize().to_vec()
    }

    fn make_request_status_tree(
        request_id: &RequestId,
        status: &[u8],
        reply: Option<&[u8]>,
        time_secs: u64,
    ) -> HashTree {
        let status_node = labeled(b"status", leaf(status.to_vec()));
        let inner = match reply {
            // Labels in an IC HashTree must be sorted lexicographically (`"reply" < "status"`).
            Some(r) => fork(labeled(b"reply", leaf(r.to_vec())), status_node),
            None => status_node,
        };
        let req_branch = labeled(b"request_status", labeled(request_id.as_slice(), inner));
        let time_leaf = labeled(b"time", leaf(uleb128_bytes(time_secs * 1_000_000_000)));
        fork(req_branch, time_leaf)
    }

    fn make_signed_cert(
        tree: HashTree,
        sk: &PrivateKey,
        delegation: Option<Delegation>,
    ) -> Vec<u8> {
        let signature = sign_tree(&tree, sk);
        let cert = Certificate {
            tree,
            signature,
            delegation,
        };
        cbor_encode(&cert)
    }

    fn make_delegation(
        root_sk: &PrivateKey,
        subnet_sk: &PrivateKey,
        subnet_id: &[u8],
        canister_ranges: &[(&[u8], &[u8])],
        sharded: bool,
        time_secs: u64,
    ) -> Delegation {
        let der_pk = der_public_key(subnet_sk);
        let ranges_pairs: Vec<(serde_bytes::ByteBuf, serde_bytes::ByteBuf)> = canister_ranges
            .iter()
            .map(|(lo, hi)| {
                (
                    serde_bytes::ByteBuf::from(lo.to_vec()),
                    serde_bytes::ByteBuf::from(hi.to_vec()),
                )
            })
            .collect();
        let ranges_cbor = cbor_encode(&ranges_pairs);

        let subnet_branch = labeled(
            b"subnet",
            labeled(
                subnet_id,
                if sharded {
                    labeled(b"public_key", leaf(der_pk))
                } else {
                    // `"canister_ranges" < "public_key"`
                    fork(
                        labeled(b"canister_ranges", leaf(ranges_cbor.clone())),
                        labeled(b"public_key", leaf(der_pk)),
                    )
                },
            ),
        );
        let time_leaf = labeled(b"time", leaf(uleb128_bytes(time_secs * 1_000_000_000)));

        let tree = if sharded {
            let sharded_ranges = labeled(
                b"canister_ranges",
                labeled(subnet_id, labeled(b"shard0", leaf(ranges_cbor))),
            );
            // `"canister_ranges" < "subnet" < "time"`
            fork(fork(sharded_ranges, subnet_branch), time_leaf)
        } else {
            fork(subnet_branch, time_leaf)
        };

        let certificate = make_signed_cert(tree, root_sk, None);
        Delegation {
            subnet_id: subnet_id.to_vec(),
            certificate,
        }
    }

    #[test]
    fn mainnet_root_key_is_valid_bls12_381_g2_point() {
        PublicKey::deserialize(&IC_MAINNET_ROOT_KEY_DER[37..]).expect("valid IC mainnet root key");
    }

    #[test]
    fn request_id_matches_ic_spec_test_vector() {
        // Official IC Interface Specification representation-independent hash example.
        let content = EnvelopeContent::Call {
            nonce: None,
            ingress_expiry: 1_685_570_400_000_000_000,
            sender: Principal::anonymous(),
            canister_id: Principal::from_slice(b"\x00\x00\x00\x00\x00\x00\x04\xD2"),
            method_name: "hello".to_string(),
            arg: b"DIDL\x00\xFD*".to_vec(),
            sender_info: None,
        };
        assert_eq!(
            content.to_request_id().to_string(),
            "1d1091364d6bb8a6c16b203ee75467d59ead468f523eb058880ae8ec80e2b101"
        );
    }

    #[test]
    fn certified_tip_verifies_bls_signature_and_accepts_old_delegation_time() {
        let now = 1_797_060_000;
        let root_sk = test_bls_key(1);
        let subnet_sk = test_bls_key(2);
        let canister_id = Principal::from_text("rrkah-fqaaa-aaaaa-aaaaq-cai").unwrap();
        let arg = encode_empty_args().unwrap();
        let expiry = ingress_expiry_nanos(now);
        let (_, req_id) = encode_call_envelope(&canister_id, "tip", &arg, expiry);

        let tip = TipInfo {
            height: 979_776,
            hash: vec![0x42; 32],
            time: 1_797_059_800,
            chainwork: vec![0x01; 32],
        };
        let candid_reply = Encode!(&tip).unwrap();
        let tree = make_request_status_tree(&req_id, b"replied", Some(&candid_reply), now);
        // Delegation certificates are not reissued every 5 minutes on IC; a 7-day-old delegation
        // timestamp must still verify while the response certificate `/time` stays within ±300s.
        let delegation = make_delegation(
            &root_sk,
            &subnet_sk,
            b"subnet-1",
            &[(canister_id.as_slice(), canister_id.as_slice())],
            true,
            now - 7 * 24 * 3600,
        );
        let cert = make_signed_cert(tree, &subnet_sk, Some(delegation));
        let v3_body = cbor_encode(&TransportCallResponse::Replied { certificate: cert });
        let http = MockHttp::new(
            now,
            vec![HttpResponse {
                status: 200,
                body: v3_body,
            }],
        );
        let client = IcCanisterClient::with_root_key_der(
            &http,
            "https://icp-api.io",
            canister_id,
            der_public_key(&root_sk),
        );
        let got = block_on(client.tip()).unwrap();
        assert_eq!(got, tip);
        assert_eq!(
            http.requests.borrow()[0].url,
            "https://icp-api.io/api/v3/canister/rrkah-fqaaa-aaaaa-aaaaq-cai/call"
        );
    }

    #[test]
    fn forged_signature_stale_response_cert_nested_and_out_of_range_delegation_are_rejected() {
        let now = 1_797_060_000;
        let root_sk = test_bls_key(3);
        let attacker_sk = test_bls_key(4);
        let subnet_sk = test_bls_key(5);
        let nested_sk = test_bls_key(8);
        let canister_id = Principal::from_text("rrkah-fqaaa-aaaaa-aaaaq-cai").unwrap();
        let other_canister = Principal::from_text("ryjl3-tyaaa-aaaaa-aaaba-cai").unwrap();
        let root_der = der_public_key(&root_sk);
        let req_id = RequestId::new(&[0xaa; 32]);

        let tree = make_request_status_tree(&req_id, b"replied", Some(b"DIDL\x00\x00"), now);

        // 1. Forged signature under attacker key must fail.
        let forged_cert = make_signed_cert(tree.clone(), &attacker_sk, None);
        assert!(verify_certificate(&forged_cert, &canister_id, &root_der, now).is_err());

        // 2. Stale response certificate timestamp (> ±300s skew) must fail.
        let stale_tree =
            make_request_status_tree(&req_id, b"replied", Some(b"DIDL\x00\x00"), now - 301);
        let stale_cert = make_signed_cert(stale_tree, &root_sk, None);
        assert!(verify_certificate(&stale_cert, &canister_id, &root_der, now).is_err());

        // 3. Delegation whose canister_ranges exclude `canister_id` must fail.
        let wrong_range_del = make_delegation(
            &root_sk,
            &subnet_sk,
            b"subnet-2",
            &[(other_canister.as_slice(), other_canister.as_slice())],
            false,
            now,
        );
        let wrong_range_cert = make_signed_cert(tree.clone(), &subnet_sk, Some(wrong_range_del));
        assert!(verify_certificate(&wrong_range_cert, &canister_id, &root_der, now).is_err());

        // 4. Nested delegation must fail.
        let outer_del = make_delegation(
            &root_sk,
            &subnet_sk,
            b"subnet-outer",
            &[(canister_id.as_slice(), canister_id.as_slice())],
            true,
            now,
        );
        let inner_del_tree = fork(
            labeled(
                b"subnet",
                labeled(
                    b"subnet-inner",
                    labeled(b"public_key", leaf(der_public_key(&nested_sk))),
                ),
            ),
            labeled(b"time", leaf(uleb128_bytes(now * 1_000_000_000))),
        );
        let nested_del = Delegation {
            subnet_id: b"subnet-inner".to_vec(),
            certificate: make_signed_cert(inner_del_tree, &subnet_sk, Some(outer_del)),
        };
        let nested_cert = make_signed_cert(tree.clone(), &nested_sk, Some(nested_del));
        assert!(verify_certificate(&nested_cert, &canister_id, &root_der, now).is_err());

        // 5. Legacy canister_ranges format covering `canister_id` (even with old delegation time) must pass.
        let valid_legacy_del = make_delegation(
            &root_sk,
            &subnet_sk,
            b"subnet-2",
            &[(canister_id.as_slice(), canister_id.as_slice())],
            false,
            now - 86_400,
        );
        let valid_legacy_cert = make_signed_cert(tree, &subnet_sk, Some(valid_legacy_del));
        verify_certificate(&valid_legacy_cert, &canister_id, &root_der, now).unwrap();
    }

    #[test]
    fn submit_headers_202_polls_read_state_and_verifies_cert() {
        let now = 1_797_060_000;
        let root_sk = test_bls_key(6);
        let canister_id = Principal::from_text("rrkah-fqaaa-aaaaa-aaaaq-cai").unwrap();
        let headers = vec![vec![0x11; 80]];
        let arg = encode_submit_headers_args(&headers).unwrap();
        let expiry = ingress_expiry_nanos(now);
        let (_, req_id) = encode_call_envelope(&canister_id, "submit_headers", &arg, expiry);

        let expected: Result<SubmitHeadersResult, String> = Ok(SubmitHeadersResult {
            accepted: 1,
            tip_height: 979_777,
            tip_hash: vec![0xcc; 32],
        });
        let candid_reply = Encode!(&expected).unwrap();
        let processing_tree = make_request_status_tree(&req_id, b"processing", None, now);
        let replied_tree = make_request_status_tree(&req_id, b"replied", Some(&candid_reply), now);
        let processing_cert = make_signed_cert(processing_tree, &root_sk, None);
        let replied_cert = make_signed_cert(replied_tree, &root_sk, None);

        let http = MockHttp::new(
            now,
            vec![
                HttpResponse {
                    status: 202,
                    body: Vec::new(),
                },
                HttpResponse {
                    status: 200,
                    body: cbor_encode(&ReadStateResponse {
                        certificate: processing_cert,
                    }),
                },
                HttpResponse {
                    status: 200,
                    body: cbor_encode(&ReadStateResponse {
                        certificate: replied_cert,
                    }),
                },
            ],
        );
        let client = IcCanisterClient::with_root_key_der(
            &http,
            "https://icp-api.io",
            canister_id,
            der_public_key(&root_sk),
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
        let non_rep_rej = cbor_encode(&TransportCallResponse::NonReplicatedRejection(
            RejectResponse {
                reject_code: RejectCode::CanisterError,
                reject_message: "ingress expired".to_string(),
                error_code: None,
            },
        ));
        let http = MockHttp::new(
            now,
            vec![HttpResponse {
                status: 200,
                body: non_rep_rej,
            }],
        );
        let client = IcCanisterClient::with_root_key_der(
            &http,
            "https://icp-api.io",
            canister_id,
            der_public_key(&root_sk),
        );
        let err = block_on(client.submit_headers(&[vec![0u8; 80]])).unwrap_err();
        assert!(err.to_string().contains("code 5"), "{err}");
        assert!(err.to_string().contains("ingress expired"), "{err}");
    }

    #[test]
    fn certified_rejected_status_decodes_uleb128_code_and_message() {
        let now = 1_797_060_000;
        let root_sk = test_bls_key(9);
        let canister_id = Principal::from_text("rrkah-fqaaa-aaaaa-aaaaq-cai").unwrap();
        let req_id = RequestId::new(&[0x55; 32]);

        // Lexicographic order: `"reject_code" < "reject_message" < "status"`.
        let inner = fork(
            fork(
                labeled(b"reject_code", leaf(uleb128_bytes(4))),
                labeled(b"reject_message", leaf(b"canister trapped".to_vec())),
            ),
            labeled(b"status", leaf(b"rejected".to_vec())),
        );
        let tree = fork(
            labeled(b"request_status", labeled(req_id.as_slice(), inner)),
            labeled(b"time", leaf(uleb128_bytes(now * 1_000_000_000))),
        );
        let cert = make_signed_cert(tree, &root_sk, None);
        let v3_body = cbor_encode(&TransportCallResponse::Replied { certificate: cert });
        let err = parse_v3_call_response(
            &v3_body,
            &canister_id,
            &req_id,
            &der_public_key(&root_sk),
            now,
        )
        .unwrap_err();
        assert!(err.to_string().contains("code 4"), "{err}");
        assert!(err.to_string().contains("canister trapped"), "{err}");
    }

    #[test]
    fn real_ic_mainnet_v3_call_and_delegation_verify_against_mainnet_root_key() {
        // Independently captured live `POST https://icp-api.io/api/v3/canister/lmbwh-3qaaa-aaaak-qunha-cai/call`
        // response for `config()` (read-only query invoked in replicated mode) with real subnet
        // delegation and threshold BLS12-381 signatures chained to `IC_MAINNET_ROOT_KEY_DER`.
        const MAINNET_RESPONSE_HEX: &str = "d9d9f7a266737461747573677265706c6965646b6365727469666963617465590632d9d9f7a36474726565830182045820f26338f61c40ed739366165529eaddece85d29da65072e8a58f29666bfeb51c28301830183024e726571756573745f737461747573830183018301820458202d57f1282d25e65c64dda5cf0cd5f521cdfd2869e28a69793728775f5692b3228301820458200fff295b69fdce6350edf5b2b8efca13bcd81e116d7e366828ff739e51cc24a083018204582035a12335c1c00ce0cc94ffaf6931e4fac23cd952bd2695811152de19d10f13b48301830182045820e21cc54d8e7711fe38bb444039acd8ba3281791dcfea6f811fb201af492b935583018302582073603993ac5f5985f73036d27f87d8619064e1bacdba099313a0d009eaa47c5383018302457265706c79820358a54449444c036c04efe2cf3d78fbfe88b00401b8b8ccd604789d9bef940d786d026c02007101710100400000000000000002046d61696e2a626331717878786a6d30366e35307575677865777865357235773574736b71777134676b77726d30616c08746573746e6574342a74623171726b3664613567303539327378366c6d677063686166357179326c676e38616d3763756633617f030000000000000a000000000000008302467374617475738203477265706c696564820458207e7e7ef83b9bb8f7bc61309899f85e8426a50d31845e760c8df9ce6f00c2e02f82045820f5cda808bc7baef0eec5342b1a3a17f6076d28721a15c8ad5ee270ec49afe940820458203929236fdc40aa71e677f82c0b3798a98e328c289eaf8c1b70ac3d6b9e9403d08204582043e695ee0653477b6b9cff25d9f28abab276f36113b5c17525d9d01d98db560a820458206f4fa05f6be77cfead1495de3677470d8ffe0d99eda2d6cd9031e81167fac268830182045820da27041a77c3f5fff44e7b17a8ce6476e257e893bd2e8abd1686c1cc3dcfbe2983024474696d65820349d48fa8d4d6c3f1f918697369676e61747572655830a272b1a3bae2d8d383a3c49f980862f2d0b0ceb79a3c5a70869117d44c2d0f7d851d6fbe2641815df7715787b613ffef6a64656c65676174696f6ea2697375626e65745f6964581d12790e7661fccd3d4fc83138dcaffd9f188e867b45ae10c8836dd0b8026b63657274696669636174655902f7d9d9f7a26474726565830182045820bdae24c8beeff8b4b13faddb198a6b32f2703d22919d0e042b7269667490f104830182045820321df6dfb11f6ba24846ca27e832057ce2fc25f1585b7e7b303bc98b944c4a8b83018302467375626e657483018301830183018301820458206865c9ca9cba2696ee391122ed7529dbf392bd6d0aa19a73849f9ec67e7a8dfe830182045820cbd02b2392d822743f5e90e87852aaf46efa35d0d3d494f14b80aa3e30017055830183018302581d12790e7661fccd3d4fc83138dcaffd9f188e867b45ae10c8836dd0b8028301830183024f63616e69737465725f72616e67657382035832d9d9f782824a000000000150000001014a000000000150a30f0101824a000000000150a31101014a00000000015fffff010183024a7075626c69635f6b657982035885308182301d060d2b0601040182dc7c0503010201060c2b0601040182dc7c0503020103610086d88ebbd2f1663e65d3a3ff07e8ee9fa420d08b9a6822919f224b8b802d5d9be150dc493f84c23e73a0cc1d2c2ee28709ff140000128fcd5dfbd7b457ef3af344766d7ff0924fe7a7f456ded77ca6de3b1b406b710c4eaed7287ab9a35276698302447479706582034b6170706c69636174696f6e8204582065c231ab703eae936955bb127993f16d4913104ebda648be430c7235226867d982045820127728801197c7af83f24f41f5b2abcb6a35a23bfb8c898aa6b19bc6eadea4668204582092e7ead667535ec21a36882cd01bc7a658e72711a60e9c7ab81e8a76d95a0c5c82045820881316f4f1ba2a670d4b045275d00545627537cc0229590d67e9433c23efcbf382045820b67dd52edcf50c880428a5ab1c692633149d6c2f9f52e1b75f304c29bb31e69d82045820dc70779579e3ebf292a8bd95315bc95552299fcffee8c7dd86ed03e33db9590c83024474696d65820349fcb6da94b1bcf1f918697369676e61747572655830a92a2599239b8b279a7a0ecbe09c05b4acb1b6eb3dda22a13fbacf65f3e299b8f037649f9cbd1b1d3faa6b4d3e10e1ca";
        let canister_id = Principal::from_text("lmbwh-3qaaa-aaaak-qunha-cai").unwrap();
        let now_secs = 1_797_998_505u64;
        let arg = encode_empty_args().unwrap();
        let expiry = ingress_expiry_nanos(now_secs);
        let (_, req_id) = encode_call_envelope(&canister_id, "config", &arg, expiry);
        assert_eq!(
            req_id.to_string(),
            "73603993ac5f5985f73036d27f87d8619064e1bacdba099313a0d009eaa47c53"
        );

        let response_bytes = hex::decode(MAINNET_RESPONSE_HEX).unwrap();
        let reply = parse_v3_call_response(
            &response_bytes,
            &canister_id,
            &req_id,
            &IC_MAINNET_ROOT_KEY_DER,
            now_secs,
        )
        .expect(
            "real IC mainnet response + delegation must verify against IC_MAINNET_ROOT_KEY_DER",
        );
        assert!(reply.starts_with(b"DIDL"));
        assert!(
            String::from_utf8_lossy(&reply).contains("bc1qxxxjm06n50uugxewxe5r5w5tskqwq4gkwrm0al")
        );

        // Wrong canister outside the delegated subnet's canister_ranges must be rejected.
        let wrong_canister = Principal::from_text("ryjl3-tyaaa-aaaaa-aaaba-cai").unwrap();
        assert!(parse_v3_call_response(
            &response_bytes,
            &wrong_canister,
            &req_id,
            &IC_MAINNET_ROOT_KEY_DER,
            now_secs,
        )
        .is_err());

        // Tampering with a single byte of the real mainnet certificate must break BLS verification.
        let mut tampered = response_bytes;
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(parse_v3_call_response(
            &tampered,
            &canister_id,
            &req_id,
            &IC_MAINNET_ROOT_KEY_DER,
            now_secs,
        )
        .is_err());
    }

    #[test]
    fn oversized_ic_responses_are_rejected_before_cbor_decoding() {
        let canister_id = Principal::from_text("rrkah-fqaaa-aaaaa-aaaaq-cai").unwrap();
        let oversized = vec![0xffu8; MAX_IC_RESPONSE_BYTES + 1];
        let req_id = RequestId::new(&[0x11; 32]);

        let err_call = parse_v3_call_response(
            &oversized,
            &canister_id,
            &req_id,
            &IC_MAINNET_ROOT_KEY_DER,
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
            &req_id,
            &IC_MAINNET_ROOT_KEY_DER,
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

//! Internet Computer canister transport, endpoint configuration, and cycles-wallet forwarding.

use crate::spell::prove::{IC_URL, MaybeSend, MaybeSync};
use anyhow::{Context, anyhow, bail, ensure};
use candid::{CandidType, Principal};
use serde::Deserialize;
use serde_bytes::ByteBuf;
use std::future::Future;

/// Environment variable overriding the IC HTTP API boundary URL.
pub const IC_URL_ENV: &str = "CHARMS_IC_URL";
/// Environment variable setting an optional ICP cycles wallet canister ID for cycle-bearing calls.
pub const IC_CYCLES_WALLET_ENV: &str = "CHARMS_IC_CYCLES_WALLET";
/// Environment variable setting a hex-encoded 133-byte DER IC root key (`test-overrides` only).
pub const IC_ROOT_KEY_ENV: &str = "CHARMS_IC_ROOT_KEY";
/// Expected byte length of a DER-encoded IC BLS12-381 root public key.
pub const IC_ROOT_KEY_LEN: usize = 133;
/// Maximum HTTP body accepted for content-addressed `charms_blobs` reads (`3 MiB - 1 KiB`,
/// matching the canister's `MAX_BLOB_BYTES_LIMIT`).
pub const MAX_BLOB_RESPONSE_BYTES: usize = 3 * 1024 * 1024 - 1024;
/// Maximum HTTP body accepted for IC HTTP API v2/v3 CBOR responses (4 MiB).
pub const MAX_IC_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// Default IC HTTP API boundary endpoint.
pub const DEFAULT_IC_URL: &str = IC_URL;

/// Shared IC client endpoint configuration used by `charms_blobs` and PoW finality clients.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IcClientConfig {
    /// IC HTTP API boundary URL (e.g. `https://icp-api.io` or a local PocketIC gateway).
    pub ic_url: String,
    /// Optional ICP cycles wallet canister used to attach cycles via `wallet_call128`.
    pub cycles_wallet: Option<Principal>,
    /// Optional DER-encoded IC root public key (`test-overrides` builds only).
    pub root_key: Option<Vec<u8>>,
}

impl Default for IcClientConfig {
    fn default() -> Self {
        Self {
            ic_url: DEFAULT_IC_URL.to_string(),
            cycles_wallet: None,
            root_key: None,
        }
    }
}

impl IcClientConfig {
    /// Loads IC endpoint configuration from the process environment.
    pub fn from_env() -> anyhow::Result<Self> {
        Self::from_env_with(|name| std::env::var(name).ok())
    }

    /// Loads IC endpoint configuration from `env`.
    pub fn from_env_with(env: impl Fn(&str) -> Option<String>) -> anyhow::Result<Self> {
        let ic_url = match non_empty_env(&env, IC_URL_ENV) {
            Some(url) => normalize_http_url(&url, IC_URL_ENV)?,
            None => DEFAULT_IC_URL.to_string(),
        };
        let cycles_wallet = parse_optional_principal(&env, IC_CYCLES_WALLET_ENV)?;
        let root_key = parse_root_key(non_empty_env(&env, IC_ROOT_KEY_ENV).as_deref())?;
        Ok(Self {
            ic_url,
            cycles_wallet,
            root_key,
        })
    }

    /// Overrides the IC HTTP API boundary URL.
    pub fn with_ic_url(mut self, url: impl Into<String>) -> anyhow::Result<Self> {
        self.ic_url = normalize_http_url(&url.into(), "ic_url")?;
        Ok(self)
    }

    /// Overrides the cycles wallet canister ID.
    pub fn with_cycles_wallet(mut self, wallet: Option<Principal>) -> Self {
        self.cycles_wallet = wallet;
        self
    }

    /// Overrides the DER-encoded IC root public key (`test-overrides` builds only).
    pub fn with_root_key(mut self, root_key: Option<Vec<u8>>) -> anyhow::Result<Self> {
        if let Some(bytes) = &root_key {
            validate_root_key_bytes(bytes)?;
        }
        self.root_key = root_key;
        Ok(self)
    }
}

/// Returns `Some(trimmed)` when `env(name)` is present and non-empty after trimming.
pub(crate) fn non_empty_env(env: &impl Fn(&str) -> Option<String>, name: &str) -> Option<String> {
    env(name)
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

/// Parses an optional Candid principal from `env(name)`.
pub(crate) fn parse_optional_principal(
    env: &impl Fn(&str) -> Option<String>,
    name: &str,
) -> anyhow::Result<Option<Principal>> {
    non_empty_env(env, name)
        .map(|text| parse_principal(&text, name))
        .transpose()
}

/// Parses a Candid principal text string with a context label.
pub fn parse_principal(text: &str, label: &str) -> anyhow::Result<Principal> {
    let trimmed = text.trim();
    Principal::from_text(trimmed)
        .map_err(|e| anyhow!("{label} '{trimmed}' is not a valid canister principal: {e}"))
}

/// Validates and trims trailing slashes from an endpoint URL.
///
/// Production builds require `https://`. Test and `test-overrides` builds also allow plain
/// `http://` for local replicas and PocketIC gateways.
pub(crate) fn normalize_http_url(url: &str, label: &str) -> anyhow::Result<String> {
    normalize_http_url_with_policy(url, label, cfg!(any(test, feature = "test-overrides")))
}

fn normalize_http_url_with_policy(
    url: &str,
    label: &str,
    allow_http: bool,
) -> anyhow::Result<String> {
    let trimmed = url.trim().trim_end_matches('/');
    let scheme_len = if trimmed.starts_with("https://") {
        "https://".len()
    } else if trimmed.starts_with("http://") {
        ensure!(
            allow_http,
            "{label} must use https:// (plain http:// is only allowed in test builds)"
        );
        "http://".len()
    } else if allow_http {
        bail!("{label} must start with https:// or http://");
    } else {
        bail!("{label} must start with https://");
    };
    ensure!(trimmed.len() > scheme_len, "{label} must include a host");
    Ok(trimmed.to_string())
}

/// Parses an optional `u128` cycle amount from `env(name)`.
pub(crate) fn parse_optional_u128(
    env: &impl Fn(&str) -> Option<String>,
    name: &str,
) -> anyhow::Result<Option<u128>> {
    non_empty_env(env, name)
        .map(|text| {
            text.parse::<u128>()
                .with_context(|| format!("{name} '{text}' must be an unsigned integer"))
        })
        .transpose()
}

fn parse_root_key(raw: Option<&str>) -> anyhow::Result<Option<Vec<u8>>> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let hex_str = raw
        .strip_prefix("0x")
        .or_else(|| raw.strip_prefix("0X"))
        .unwrap_or(raw);
    let bytes = hex::decode(hex_str).with_context(|| format!("{IC_ROOT_KEY_ENV} is not hex"))?;
    validate_root_key_bytes(&bytes)?;
    Ok(Some(bytes))
}

fn validate_root_key_bytes(bytes: &[u8]) -> anyhow::Result<()> {
    #[cfg(not(any(test, feature = "test-overrides")))]
    {
        let _ = bytes;
        bail!("{IC_ROOT_KEY_ENV} requires a test-overrides build");
    }
    #[cfg(any(test, feature = "test-overrides"))]
    {
        ensure!(
            bytes.len() == IC_ROOT_KEY_LEN,
            "{IC_ROOT_KEY_ENV} must be {IC_ROOT_KEY_LEN} DER bytes, got {}",
            bytes.len()
        );
        Ok(())
    }
}

/// Transport for IC canister Candid queries and replicated updates.
pub trait CanisterTransport: MaybeSend + MaybeSync {
    /// Executes an uncertified IC canister query call.
    fn query(
        &self,
        canister: Principal,
        method: &str,
        args: &[u8],
    ) -> impl Future<Output = anyhow::Result<Vec<u8>>> + MaybeSend;

    /// Executes a replicated IC canister update call and verifies its IC state certificate.
    fn update(
        &self,
        canister: Principal,
        method: &str,
        args: &[u8],
    ) -> impl Future<Output = anyhow::Result<Vec<u8>>> + MaybeSend;
}

impl<T: CanisterTransport> CanisterTransport for &T {
    fn query(
        &self,
        canister: Principal,
        method: &str,
        args: &[u8],
    ) -> impl Future<Output = anyhow::Result<Vec<u8>>> + MaybeSend {
        (*self).query(canister, method, args)
    }

    fn update(
        &self,
        canister: Principal,
        method: &str,
        args: &[u8],
    ) -> impl Future<Output = anyhow::Result<Vec<u8>>> + MaybeSend {
        (*self).update(canister, method, args)
    }
}

/// Minimal HTTP GET transport for content-addressed `charms_blobs` HTTP gateway reads.
pub trait BlobHttpTransport: MaybeSend + MaybeSync {
    /// Performs an HTTP `GET` request with `Accept: application/octet-stream` and returns
    /// `(status_code, response_body)`.
    fn get(&self, url: &str) -> impl Future<Output = anyhow::Result<(u16, Vec<u8>)>> + MaybeSend;
}

impl<T: BlobHttpTransport> BlobHttpTransport for &T {
    fn get(&self, url: &str) -> impl Future<Output = anyhow::Result<(u16, Vec<u8>)>> + MaybeSend {
        (*self).get(url)
    }
}

/// Arguments to the standard DFINITY cycles wallet `wallet_call128` method.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
struct WalletCall128Args {
    canister: Principal,
    method_name: String,
    args: ByteBuf,
    cycles: u128,
}

/// Success payload returned by `wallet_call128`.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
struct WalletCallResult {
    #[serde(rename = "return")]
    return_bytes: ByteBuf,
}

/// Executes a canister update call directly when `cycles_wallet` is `None`, or forwards it
/// through `wallet_call128` on `cycles_wallet` with `cycles` attached.
pub async fn update_with_cycles<T: CanisterTransport>(
    transport: &T,
    cycles_wallet: Option<Principal>,
    canister: Principal,
    method: &str,
    args: &[u8],
    cycles: u128,
) -> anyhow::Result<Vec<u8>> {
    let Some(wallet) = cycles_wallet else {
        return transport.update(canister, method, args).await;
    };
    let forward = WalletCall128Args {
        canister,
        method_name: method.to_string(),
        args: ByteBuf::from(args.to_vec()),
        cycles,
    };
    let encoded = candid::encode_one(&forward).context("encoding wallet_call128 arguments")?;
    let reply = transport
        .update(wallet, "wallet_call128", &encoded)
        .await
        .with_context(|| {
            format!(
                "cycles wallet {} failed to forward {method} to {}",
                wallet.to_text(),
                canister.to_text()
            )
        })?;
    let result: Result<WalletCallResult, String> =
        candid::decode_one(&reply).context("decoding wallet_call128 reply")?;
    match result {
        Ok(ok) => Ok(ok.return_bytes.into_vec()),
        Err(err) => bail!(
            "cycles wallet {} rejected {method} on {}: {err}",
            wallet.to_text(),
            canister.to_text()
        ),
    }
}

/// Rejects an HTTP `Content-Length` header value that exceeds `max_bytes` before reading frames.
#[cfg(any(test, all(feature = "teevm", target_os = "wasi", target_env = "p3")))]
pub(crate) fn check_content_length_header(
    value: Option<&str>,
    max_bytes: usize,
) -> anyhow::Result<()> {
    if let Some(raw) = value
        && let Ok(declared) = raw.trim().parse::<u64>()
    {
        ensure!(
            declared <= max_bytes as u64,
            "HTTP response Content-Length {declared} exceeds limit of {max_bytes} bytes"
        );
    }
    Ok(())
}

/// Appends `chunk` into `out` if the combined size stays within `max_bytes`, failing before
/// allocating for an oversized frame.
#[cfg(any(test, all(feature = "teevm", target_os = "wasi", target_env = "p3")))]
pub(crate) fn append_bounded_chunk(
    out: &mut Vec<u8>,
    chunk: &[u8],
    max_bytes: usize,
) -> anyhow::Result<()> {
    let next_len = out
        .len()
        .checked_add(chunk.len())
        .ok_or_else(|| anyhow!("HTTP response size overflow"))?;
    ensure!(
        next_len <= max_bytes,
        "HTTP response body exceeds limit of {max_bytes} bytes"
    );
    out.extend_from_slice(chunk);
    Ok(())
}

/// Classifies the HTTP status and emptiness of an IC `/call` response before polling or decoding.
#[cfg(any(test, all(feature = "teevm", target_os = "wasi", target_env = "p3")))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UpdateHttpAction {
    /// Request was accepted without an inline certificate; poll `read_state`.
    Poll,
    /// HTTP 200 with a CBOR `TransportCallResponse` body to decode.
    DecodeBody,
}

#[cfg(any(test, all(feature = "teevm", target_os = "wasi", target_env = "p3")))]
pub(crate) fn classify_update_http_response(
    method: &str,
    status: u16,
    body_is_empty: bool,
) -> anyhow::Result<UpdateHttpAction> {
    match status {
        202 => Ok(UpdateHttpAction::Poll),
        200 if body_is_empty => Ok(UpdateHttpAction::Poll),
        200 => Ok(UpdateHttpAction::DecodeBody),
        other => bail!("IC call {method} returned HTTP {other}"),
    }
}

/// WASI 0.3 IC HTTP v3/v2 and HTTP gateway transport.
#[cfg(all(feature = "teevm", target_os = "wasi", target_env = "p3"))]
pub mod wasi {
    use super::{
        BlobHttpTransport, CanisterTransport, IcClientConfig, MAX_BLOB_RESPONSE_BYTES,
        MAX_IC_RESPONSE_BYTES, UpdateHttpAction, append_bounded_chunk, check_content_length_header,
        classify_update_http_response, normalize_http_url,
    };
    use anyhow::{Context, anyhow, bail, ensure};
    use candid::Principal;
    use http_body_util::{BodyExt, Full};
    use ic_cbor::CertificateToCbor as _;
    use ic_certification::{Certificate, LookupResult};
    use ic_transport_types::{
        Envelope, EnvelopeContent, ReadStateResponse, RejectResponse, ReplyResponse,
        TransportCallResponse,
    };
    use serde::{Deserialize, Serialize, de::DeserializeOwned};
    use std::borrow::Cow;
    use teevm_core::{CERTIFICATE_MAX_AGE, RootKey, verify_certificate};
    use teevm_wasi_p3::Identity;
    use wasip3::http_compat::{http_from_wasi_response, http_into_wasi_request};

    const SELF_DESCRIBE_CBOR: &[u8] = &[0xd9, 0xd9, 0xf7];
    const INGRESS_WINDOW_NS: u64 = 4 * 60 * 1_000_000_000;
    const POLL_ATTEMPTS: usize = 60;
    const POLL_SLEEP_MS: u64 = 500;

    /// IC HTTP v3/v2 canister and HTTP gateway transport over `wasi:http/client`.
    pub struct WasiIcTransport {
        url: String,
        identity: Identity,
        root_key: RootKey,
    }

    impl WasiIcTransport {
        /// Opens a transport against `config` signed with `identity`.
        pub fn from_config(config: &IcClientConfig, identity: Identity) -> anyhow::Result<Self> {
            let root_key = match &config.root_key {
                Some(bytes) => {
                    #[cfg(feature = "test-overrides")]
                    {
                        RootKey::from_der(bytes.clone())
                            .map_err(|e| anyhow!("invalid IC root key: {e}"))?
                    }
                    #[cfg(not(feature = "test-overrides"))]
                    {
                        let _ = bytes;
                        bail!("CHARMS_IC_ROOT_KEY requires a test-overrides build");
                    }
                }
                None => RootKey::mainnet(),
            };
            let url = normalize_http_url(&config.ic_url, "ic_url")?;
            Ok(Self {
                url,
                identity,
                root_key,
            })
        }

        fn caller(&self) -> Principal {
            self.identity.sender()
        }

        fn envelope(&self, content: &EnvelopeContent) -> anyhow::Result<Vec<u8>> {
            let request_id = content.to_request_id();
            let signature = self
                .identity
                .sign(&request_id.signable())
                .map_err(|e| anyhow!("signing IC request failed: {e}"))?;
            let envelope = Envelope {
                content: Cow::Borrowed(content),
                sender_pubkey: self.identity.public_key_der(),
                sender_sig: signature,
                sender_delegation: None,
            };
            encode_cbor(&envelope)
        }

        async fn post_or_fallback(
            &self,
            primary: &str,
            fallback: &str,
            body: Vec<u8>,
        ) -> anyhow::Result<(u16, Vec<u8>)> {
            let first = post_cbor(&format!("{}{primary}", self.url), body.clone()).await?;
            if first.0 == 404 {
                post_cbor(&format!("{}{fallback}", self.url), body).await
            } else {
                Ok(first)
            }
        }

        async fn poll(&self, canister: Principal, request_id: &[u8]) -> anyhow::Result<Vec<u8>> {
            for _ in 0..POLL_ATTEMPTS {
                let content = EnvelopeContent::ReadState {
                    ingress_expiry: expiry()?,
                    sender: self.caller(),
                    paths: vec![vec![
                        b"request_status".to_vec().into(),
                        request_id.to_vec().into(),
                    ]],
                };
                let body = self.envelope(&content)?;
                let v3 = format!("/api/v3/canister/{}/read_state", canister.to_text());
                let v2 = format!("/api/v2/canister/{}/read_state", canister.to_text());
                let (status, resp_body) = self.post_or_fallback(&v3, &v2, body).await?;
                ensure!(status == 200, "IC read_state returned HTTP {status}");
                let parsed: ReadStateResponse = decode_cbor(&resp_body)?;
                match self.request_status(canister, request_id, &parsed.certificate)? {
                    RequestStatus::Replied(reply) => return Ok(reply),
                    RequestStatus::Rejected(message) => bail!("IC call rejected: {message}"),
                    RequestStatus::Pending => sleep_ms(POLL_SLEEP_MS).await,
                }
            }
            bail!("IC update call timed out waiting for consensus reply")
        }

        fn certified_reply(
            &self,
            canister: Principal,
            request_id: &[u8],
            certificate: &[u8],
        ) -> anyhow::Result<Vec<u8>> {
            match self.request_status(canister, request_id, certificate)? {
                RequestStatus::Replied(reply) => Ok(reply),
                RequestStatus::Rejected(message) => bail!("IC call rejected: {message}"),
                RequestStatus::Pending => bail!("IC call certificate is not terminal"),
            }
        }

        fn request_status(
            &self,
            canister: Principal,
            request_id: &[u8],
            certificate: &[u8],
        ) -> anyhow::Result<RequestStatus> {
            verify_certificate(
                certificate,
                &canister,
                &self.root_key,
                unix_time_ns(),
                CERTIFICATE_MAX_AGE,
            )
            .map_err(|e| anyhow!("IC certificate verification failed: {e}"))?;
            let parsed = Certificate::from_cbor(certificate)
                .map_err(|_| anyhow!("IC certificate CBOR decode failed"))?;
            let status_path = [
                b"request_status".as_slice(),
                request_id,
                b"status".as_slice(),
            ];
            let status = match parsed.tree.lookup_path(status_path) {
                LookupResult::Found(status) => status,
                LookupResult::Absent => return Ok(RequestStatus::Pending),
                LookupResult::Unknown | LookupResult::Error => {
                    bail!("IC certificate missing request_status")
                }
            };
            match status {
                b"replied" => {
                    let reply_path = [
                        b"request_status".as_slice(),
                        request_id,
                        b"reply".as_slice(),
                    ];
                    match parsed.tree.lookup_path(reply_path) {
                        LookupResult::Found(reply) => Ok(RequestStatus::Replied(reply.to_vec())),
                        _ => bail!("IC certificate missing reply payload"),
                    }
                }
                b"rejected" => {
                    let message_path = [
                        b"request_status".as_slice(),
                        request_id,
                        b"reject_message".as_slice(),
                    ];
                    let message = match parsed.tree.lookup_path(message_path) {
                        LookupResult::Found(message) => {
                            String::from_utf8_lossy(message).into_owned()
                        }
                        _ => "update call rejected".to_string(),
                    };
                    Ok(RequestStatus::Rejected(message))
                }
                b"received" | b"processing" | b"done" => Ok(RequestStatus::Pending),
                _ => bail!("IC certificate returned unexpected request status"),
            }
        }
    }

    impl CanisterTransport for WasiIcTransport {
        async fn query(
            &self,
            canister: Principal,
            method: &str,
            args: &[u8],
        ) -> anyhow::Result<Vec<u8>> {
            let content = EnvelopeContent::Query {
                ingress_expiry: expiry()?,
                sender: self.caller(),
                canister_id: canister,
                method_name: method.to_string(),
                arg: args.to_vec(),
                nonce: Some(random_nonce()?),
                sender_info: None,
            };
            let body = self.envelope(&content)?;
            let v3 = format!("/api/v3/canister/{}/query", canister.to_text());
            let v2 = format!("/api/v2/canister/{}/query", canister.to_text());
            let (status, resp_body) = self.post_or_fallback(&v3, &v2, body).await?;
            ensure!(status == 200, "IC query {method} returned HTTP {status}");
            let parsed: QueryBody = decode_cbor(&resp_body)?;
            match parsed {
                QueryBody::Replied { reply } => Ok(reply.arg),
                QueryBody::Rejected { reject } => {
                    bail!("IC query {method} rejected: {}", reject.reject_message)
                }
            }
        }

        async fn update(
            &self,
            canister: Principal,
            method: &str,
            args: &[u8],
        ) -> anyhow::Result<Vec<u8>> {
            let content = EnvelopeContent::Call {
                nonce: Some(random_nonce()?),
                ingress_expiry: expiry()?,
                sender: self.caller(),
                canister_id: canister,
                method_name: method.to_string(),
                arg: args.to_vec(),
                sender_info: None,
            };
            let request_id = content.to_request_id();
            let body = self.envelope(&content)?;
            let v3 = format!("/api/v3/canister/{}/call", canister.to_text());
            let v2 = format!("/api/v2/canister/{}/call", canister.to_text());
            let (status, resp_body) = self.post_or_fallback(&v3, &v2, body).await?;
            match classify_update_http_response(method, status, resp_body.is_empty())? {
                UpdateHttpAction::Poll => return self.poll(canister, request_id.as_slice()).await,
                UpdateHttpAction::DecodeBody => {}
            }
            let parsed: TransportCallResponse = decode_cbor(&resp_body)?;
            match parsed {
                TransportCallResponse::Replied { certificate } => {
                    self.certified_reply(canister, request_id.as_slice(), &certificate)
                }
                TransportCallResponse::Accepted => self.poll(canister, request_id.as_slice()).await,
                TransportCallResponse::NonReplicatedRejection(reject) => {
                    bail!("IC call {method} rejected: {}", reject.reject_message)
                }
            }
        }
    }

    impl BlobHttpTransport for WasiIcTransport {
        async fn get(&self, url: &str) -> anyhow::Result<(u16, Vec<u8>)> {
            let request = http::Request::builder()
                .method("GET")
                .uri(url)
                .header("accept", "application/octet-stream")
                .body(Full::new(bytes::Bytes::new()))
                .context("building HTTP GET request")?;
            send_http(request, MAX_BLOB_RESPONSE_BYTES).await
        }
    }

    enum RequestStatus {
        Replied(Vec<u8>),
        Rejected(String),
        Pending,
    }

    #[derive(Deserialize)]
    #[serde(tag = "status", rename_all = "snake_case")]
    enum QueryBody {
        Replied {
            reply: ReplyResponse,
        },
        Rejected {
            #[serde(flatten)]
            reject: RejectResponse,
        },
    }

    async fn post_cbor(url: &str, body: Vec<u8>) -> anyhow::Result<(u16, Vec<u8>)> {
        let request = http::Request::builder()
            .method("POST")
            .uri(url)
            .header("content-type", "application/cbor")
            .body(Full::new(bytes::Bytes::from(body)))
            .context("building IC HTTP POST request")?;
        send_http(request, MAX_IC_RESPONSE_BYTES).await
    }

    async fn send_http(
        request: http::Request<Full<bytes::Bytes>>,
        max_bytes: usize,
    ) -> anyhow::Result<(u16, Vec<u8>)> {
        let wasi_req = http_into_wasi_request(request)
            .map_err(|e| anyhow!("converting HTTP request to WASI: {e:?}"))?;
        let wasi_resp = wasip3::http::client::send(wasi_req)
            .await
            .map_err(|e| anyhow!("WASI HTTP request failed: {e:?}"))?;
        let resp = http_from_wasi_response(wasi_resp)
            .map_err(|e| anyhow!("converting WASI HTTP response: {e:?}"))?;
        let status = resp.status().as_u16();
        let content_length = resp
            .headers()
            .get(http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok());
        check_content_length_header(content_length, max_bytes)?;

        let mut incoming = resp.into_body();
        let mut body = Vec::new();
        while let Some(frame) = incoming.frame().await {
            let frame = frame.map_err(|e| anyhow!("reading HTTP response body failed: {e}"))?;
            if let Some(data) = frame.data_ref() {
                append_bounded_chunk(&mut body, data, max_bytes)?;
            }
        }
        Ok((status, body))
    }

    fn encode_cbor<T: Serialize>(value: &T) -> anyhow::Result<Vec<u8>> {
        let mut bytes = Vec::from(SELF_DESCRIBE_CBOR);
        ciborium::into_writer(value, &mut bytes).context("encoding IC CBOR envelope")?;
        Ok(bytes)
    }

    fn decode_cbor<T: DeserializeOwned>(bytes: &[u8]) -> anyhow::Result<T> {
        let payload = bytes.strip_prefix(SELF_DESCRIBE_CBOR).unwrap_or(bytes);
        ciborium::from_reader(payload).context("decoding IC CBOR response")
    }

    fn unix_time_ns() -> u128 {
        let now = wasip3::clocks::system_clock::now();
        let seconds = u128::try_from(now.seconds).unwrap_or(0);
        seconds * 1_000_000_000 + u128::from(now.nanoseconds)
    }

    async fn sleep_ms(ms: u64) {
        let target =
            wasip3::clocks::monotonic_clock::now().saturating_add(ms.saturating_mul(1_000_000));
        wasip3::clocks::monotonic_clock::wait_until(target).await;
    }

    fn expiry() -> anyhow::Result<u64> {
        let now = u64::try_from(unix_time_ns()).map_err(|_| anyhow!("system clock overflow"))?;
        now.checked_add(INGRESS_WINDOW_NS)
            .ok_or_else(|| anyhow!("IC ingress expiry overflow"))
    }

    fn random_nonce() -> anyhow::Result<Vec<u8>> {
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce).map_err(|e| anyhow!("no platform randomness: {e}"))?;
        Ok(nonce.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Mutex;

    fn env_map(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        move |name| map.get(name).cloned()
    }

    struct RecordingTransport {
        calls: Mutex<Vec<(String, Principal, String, Vec<u8>)>>,
        reply: Vec<u8>,
    }

    impl CanisterTransport for RecordingTransport {
        async fn query(
            &self,
            canister: Principal,
            method: &str,
            args: &[u8],
        ) -> anyhow::Result<Vec<u8>> {
            self.calls.lock().unwrap().push((
                "query".into(),
                canister,
                method.into(),
                args.to_vec(),
            ));
            Ok(self.reply.clone())
        }

        async fn update(
            &self,
            canister: Principal,
            method: &str,
            args: &[u8],
        ) -> anyhow::Result<Vec<u8>> {
            self.calls.lock().unwrap().push((
                "update".into(),
                canister,
                method.into(),
                args.to_vec(),
            ));
            Ok(self.reply.clone())
        }
    }

    #[test]
    fn ic_client_config_defaults_and_env_overrides() {
        let default_cfg = IcClientConfig::from_env_with(env_map(&[])).unwrap();
        assert_eq!(default_cfg.ic_url, DEFAULT_IC_URL);
        assert_eq!(default_cfg.cycles_wallet, None);
        assert_eq!(default_cfg.root_key, None);

        let root_hex = "ab".repeat(IC_ROOT_KEY_LEN);
        let cfg = IcClientConfig::from_env_with(env_map(&[
            (IC_URL_ENV, "http://127.0.0.1:4943/"),
            (IC_CYCLES_WALLET_ENV, "aaaaa-aa"),
            (IC_ROOT_KEY_ENV, &format!("0x{root_hex}")),
        ]))
        .unwrap();
        assert_eq!(cfg.ic_url, "http://127.0.0.1:4943");
        assert_eq!(cfg.cycles_wallet, Some(Principal::management_canister()));
        assert_eq!(cfg.root_key, Some(vec![0xab; IC_ROOT_KEY_LEN]));

        assert!(IcClientConfig::from_env_with(env_map(&[(IC_URL_ENV, "ftp://bad")])).is_err());
        assert!(
            IcClientConfig::from_env_with(env_map(&[(IC_CYCLES_WALLET_ENV, "not-a-principal")]))
                .is_err()
        );
        assert!(IcClientConfig::from_env_with(env_map(&[(IC_ROOT_KEY_ENV, "abcd")])).is_err());
    }

    #[tokio::test]
    async fn update_with_cycles_calls_directly_without_wallet_and_forwards_with_wallet() {
        let target = Principal::from_slice(&[0x11; 10]);
        let wallet = Principal::from_slice(&[0x22; 10]);

        let direct = RecordingTransport {
            calls: Mutex::new(Vec::new()),
            reply: b"direct-reply".to_vec(),
        };
        let res = update_with_cycles(&direct, None, target, "put", b"arg", 999)
            .await
            .unwrap();
        assert_eq!(res, b"direct-reply");
        let calls = direct.calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].1, target);
        assert_eq!(calls[0].2, "put");
        assert_eq!(calls[0].3, b"arg");

        let ok_wallet_reply: Result<WalletCallResult, String> = Ok(WalletCallResult {
            return_bytes: ByteBuf::from(b"forwarded-reply".to_vec()),
        });
        let forwarded = RecordingTransport {
            calls: Mutex::new(Vec::new()),
            reply: candid::encode_one(&ok_wallet_reply).unwrap(),
        };
        let res = update_with_cycles(&forwarded, Some(wallet), target, "put", b"arg", 5_000_000)
            .await
            .unwrap();
        assert_eq!(res, b"forwarded-reply");
        let calls = forwarded.calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].1, wallet);
        assert_eq!(calls[0].2, "wallet_call128");
        let decoded_args: WalletCall128Args = candid::decode_one(&calls[0].3).unwrap();
        assert_eq!(
            decoded_args,
            WalletCall128Args {
                canister: target,
                method_name: "put".into(),
                args: ByteBuf::from(b"arg".to_vec()),
                cycles: 5_000_000,
            }
        );

        let err_wallet_reply: Result<WalletCallResult, String> = Err("out of cycles".into());
        let rejected = RecordingTransport {
            calls: Mutex::new(Vec::new()),
            reply: candid::encode_one(&err_wallet_reply).unwrap(),
        };
        let err = update_with_cycles(&rejected, Some(wallet), target, "put", b"arg", 5_000_000)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("out of cycles"), "{err}");
    }

    #[test]
    fn bounded_http_response_helpers_reject_oversized_content_length_and_frames() {
        check_content_length_header(None, 16).unwrap();
        check_content_length_header(Some("16"), 16).unwrap();
        check_content_length_header(Some("not-a-number"), 16).unwrap();
        let err = check_content_length_header(Some("17"), 16).unwrap_err();
        assert!(err.to_string().contains("exceeds limit of 16 bytes"), "{err}");

        let mut buf = Vec::new();
        append_bounded_chunk(&mut buf, &[1; 10], 16).unwrap();
        append_bounded_chunk(&mut buf, &[2; 6], 16).unwrap();
        assert_eq!(buf.len(), 16);

        let err = append_bounded_chunk(&mut buf, &[3], 16).unwrap_err();
        assert!(err.to_string().contains("exceeds limit of 16 bytes"), "{err}");
        assert_eq!(buf.len(), 16, "overflowing frame must not be buffered");
    }

    #[test]
    fn update_http_response_checks_status_before_polling_empty_body() {
        assert_eq!(
            classify_update_http_response("put", 202, true).unwrap(),
            UpdateHttpAction::Poll
        );
        assert_eq!(
            classify_update_http_response("put", 202, false).unwrap(),
            UpdateHttpAction::Poll
        );
        assert_eq!(
            classify_update_http_response("put", 200, true).unwrap(),
            UpdateHttpAction::Poll
        );
        assert_eq!(
            classify_update_http_response("put", 200, false).unwrap(),
            UpdateHttpAction::DecodeBody
        );
        for status in [400, 429, 500, 503] {
            let err = classify_update_http_response("certify_final", status, true).unwrap_err();
            assert_eq!(
                err.to_string(),
                format!("IC call certify_final returned HTTP {status}")
            );
            let err = classify_update_http_response("certify_final", status, false).unwrap_err();
            assert_eq!(
                err.to_string(),
                format!("IC call certify_final returned HTTP {status}")
            );
        }
    }

    #[test]
    fn url_scheme_policy_requires_https_outside_test_builds() {
        assert_eq!(
            normalize_http_url_with_policy("https://icp-api.io/", IC_URL_ENV, false).unwrap(),
            "https://icp-api.io"
        );
        let err =
            normalize_http_url_with_policy("http://127.0.0.1:4943", IC_URL_ENV, false).unwrap_err();
        assert!(err.to_string().contains("must use https://"), "{err}");
        assert!(normalize_http_url_with_policy("https://", IC_URL_ENV, false).is_err());
        assert!(normalize_http_url_with_policy("ftp://example.com", IC_URL_ENV, false).is_err());

        assert_eq!(
            normalize_http_url_with_policy("http://127.0.0.1:4943/", IC_URL_ENV, true).unwrap(),
            "http://127.0.0.1:4943"
        );
        assert!(normalize_http_url_with_policy("http://", IC_URL_ENV, true).is_err());
        assert!(normalize_http_url_with_policy("https://", IC_URL_ENV, true).is_err());
        assert!(normalize_http_url_with_policy("ftp://example.com", IC_URL_ENV, true).is_err());
    }
}

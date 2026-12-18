//! teeVM over the IC HTTP interface for `wasm32-wasip2`, where `ic-agent` does not build: PEM
//! identities, signed CBOR envelopes, `call` and `read_state`, and BLS-verified certificates.

use crate::spell::prove::{
    MaybeSend, MaybeSync, SealedRun, TEEVM_CALL_FAILED, TeeVmTransport, seeded_rng,
};
use anyhow::{Context as _, anyhow, bail, ensure};
use candid::{CandidType, Principal, decode_one, encode_one};
use charms_teevm::{
    SignatureScheme,
    envelope::seal_private_input,
    types::{
        PrepareRequest, PrepareResult, PublicKeyAttestation, PublicKeyRequest, PublicKeyResult,
        RunRequest, RunResult,
    },
};
use ic_certification::{Certificate, Label, LookupResult, SubtreeLookupResult};
use ic_transport_types::{
    Envelope, EnvelopeContent, ReadStateResponse, RequestId, TransportCallResponse,
};
use k256::{
    ecdsa::signature::Signer,
    pkcs8::{DecodePrivateKey, EncodePublicKey},
};
use rand_chacha::rand_core::Rng;
use serde::de::DeserializeOwned;
use serde_bytes::ByteBuf;
use std::{
    borrow::Cow,
    collections::BTreeSet,
    pin::pin,
    task::{Context, Poll, Waker},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// The IC mainnet root key, DER-encoded.
pub const IC_ROOT_KEY: &[u8; 133] = b"\x30\x81\x82\x30\x1d\x06\x0d\x2b\x06\x01\x04\x01\x82\xdc\x7c\x05\x03\x01\x02\x01\x06\x0c\x2b\x06\x01\x04\x01\x82\xdc\x7c\x05\x03\x02\x01\x03\x61\x00\x81\x4c\x0e\x6e\xc7\x1f\xab\x58\x3b\x08\xbd\x81\x37\x3c\x25\x5c\x3c\x37\x1b\x2e\x84\x86\x3c\x98\xa4\xf1\xe0\x8b\x74\x23\x5d\x14\xfb\x5d\x9c\x0c\xd5\x46\xd9\x68\x5f\x91\x3a\x0c\x0b\x2c\xc5\x34\x15\x83\xbf\x4b\x43\x92\xe4\x67\xdb\x96\xd6\x5b\x9b\xb4\xcb\x71\x71\x12\xf8\x47\x2e\x0d\x5a\x4d\x14\x50\x5f\xfd\x74\x84\xb0\x12\x91\x09\x1c\x5f\x87\xb9\x88\x83\x46\x3f\x98\x09\x1a\x0b\xaa\xae";

/// DER prefix of an IC BLS12-381 public key.
const BLS_KEY_DER_PREFIX: &[u8; 37] = b"\x30\x81\x82\x30\x1d\x06\x0d\x2b\x06\x01\x04\x01\x82\xdc\x7c\x05\x03\x01\x02\x01\x06\x0c\x2b\x06\x01\x04\x01\x82\xdc\x7c\x05\x03\x02\x01\x03\x61\x00";
const BLS_KEY_LEN: usize = 96;
/// DER prefix of an Ed25519 `SubjectPublicKeyInfo`.
const ED25519_DER_PREFIX: [u8; 12] = [48, 42, 48, 5, 6, 3, 43, 101, 112, 3, 33, 0];
const IC_STATE_ROOT_DOMAIN_SEPARATOR: &[u8] = b"\x0dic-state-root";

/// How long a request stays valid, and how old a certificate may be.
const INGRESS_EXPIRY: Duration = Duration::from_secs(3 * 60);
const POLL_INTERVAL: Duration = Duration::from_secs(1);
const POLL_TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// An ICP identity read from a PEM file: secp256k1 (`dfx` default), Ed25519 or P-256.
pub enum PemIdentity {
    Ed25519(ed25519_dalek::SigningKey),
    Secp256k1(k256::ecdsa::SigningKey),
    P256(p256::ecdsa::SigningKey),
}

impl PemIdentity {
    /// Reads SEC1 `EC PRIVATE KEY` (with or without `dfx`'s `EC PARAMETERS`) or PKCS#8
    /// `PRIVATE KEY` PEM.
    pub fn from_pem(pem: &str) -> anyhow::Result<Self> {
        if let Some(block) = pem_block(pem, "EC PRIVATE KEY") {
            if let Ok(key) = k256::SecretKey::from_sec1_pem(block) {
                return Ok(Self::Secp256k1(key.into()));
            }
            if let Ok(key) = p256::SecretKey::from_sec1_pem(block) {
                return Ok(Self::P256(key.into()));
            }
        }
        if let Some(block) = pem_block(pem, "PRIVATE KEY") {
            if let Ok(key) = ed25519_dalek::SigningKey::from_pkcs8_pem(block) {
                return Ok(Self::Ed25519(key));
            }
            if let Ok(key) = k256::SecretKey::from_pkcs8_pem(block) {
                return Ok(Self::Secp256k1(key.into()));
            }
            if let Ok(key) = p256::SecretKey::from_pkcs8_pem(block) {
                return Ok(Self::P256(key.into()));
            }
        }
        bail!("not a secp256k1, Ed25519 or P-256 PEM identity")
    }

    /// The DER `SubjectPublicKeyInfo` the IC derives the principal from.
    pub fn public_key_der(&self) -> anyhow::Result<Vec<u8>> {
        Ok(match self {
            Self::Ed25519(key) => [
                ED25519_DER_PREFIX.as_slice(),
                key.verifying_key().as_bytes(),
            ]
            .concat(),
            Self::Secp256k1(key) => key.verifying_key().to_public_key_der()?.into_vec(),
            Self::P256(key) => key.verifying_key().to_public_key_der()?.into_vec(),
        })
    }

    /// The self-authenticating principal: `SHA-224(public_key_der) || 0x02`.
    pub fn sender(&self) -> anyhow::Result<Principal> {
        Ok(Principal::self_authenticating(self.public_key_der()?))
    }

    /// Ed25519, or ECDSA over SHA-256 as 64-byte `r || s`.
    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        match self {
            Self::Ed25519(key) => {
                let signature: ed25519_dalek::Signature = key.sign(message);
                signature.to_bytes().to_vec()
            }
            Self::Secp256k1(key) => {
                let signature: k256::ecdsa::Signature = key.sign(message);
                signature.to_bytes().to_vec()
            }
            Self::P256(key) => {
                let signature: p256::ecdsa::Signature = key.sign(message);
                signature.to_bytes().to_vec()
            }
        }
    }
}

/// The `-----BEGIN <label>-----` block of `pem`.
fn pem_block<'a>(pem: &'a str, label: &str) -> Option<&'a str> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let start = pem.find(&begin)?;
    let stop = start + pem[start..].find(&end)? + end.len();
    Some(&pem[start..stop])
}

/// An update `call` of `method_name` on `canister_id`, valid until `ingress_expiry` (ns).
pub fn call_content(
    sender: Principal,
    canister_id: Principal,
    method_name: &str,
    arg: Vec<u8>,
    ingress_expiry: u64,
    nonce: Vec<u8>,
) -> EnvelopeContent {
    EnvelopeContent::Call {
        nonce: Some(nonce),
        ingress_expiry,
        sender,
        canister_id,
        method_name: method_name.to_string(),
        arg,
        sender_info: None,
    }
}

/// A `read_state` of `/request_status/<request_id>`.
pub fn read_state_content(
    sender: Principal,
    request_id: &RequestId,
    ingress_expiry: u64,
) -> EnvelopeContent {
    EnvelopeContent::ReadState {
        ingress_expiry,
        sender,
        paths: vec![vec!["request_status".into(), request_id.to_vec().into()]],
    }
}

/// `content` signed by `identity` over `"\x0aic-request" || request_id`, as the CBOR envelope
/// the IC HTTP interface takes.
pub fn signed_envelope(
    identity: &PemIdentity,
    content: &EnvelopeContent,
) -> anyhow::Result<Vec<u8>> {
    Ok(Envelope {
        content: Cow::Borrowed(content),
        sender_pubkey: Some(identity.public_key_der()?),
        sender_sig: Some(identity.sign(&content.to_request_id().signable())),
        sender_delegation: None,
    }
    .encode_bytes())
}

/// A request's certified status that is not a rejection.
#[derive(Debug, PartialEq, Eq)]
pub enum CallStatus {
    Replied(Vec<u8>),
    Pending,
}

/// `request_id`'s status in `certificate`, once the certificate verifies for `canister_id` under
/// `root_key` and is fresh at `now_ns`. A rejection is an error.
pub fn certified_status(
    certificate: &[u8],
    canister_id: &Principal,
    request_id: &RequestId,
    root_key: &[u8],
    now_ns: u64,
) -> anyhow::Result<CallStatus> {
    let certificate: Certificate =
        serde_cbor::from_slice(certificate).context("decoding the IC certificate")?;
    verify_certificate(&certificate, canister_id, root_key)?;
    let time = read_leb128(found(
        certificate.tree.lookup_path([b"time".as_slice()]),
        "time",
    )?)?;
    ensure!(
        now_ns.saturating_sub(time) <= INGRESS_EXPIRY.as_nanos() as u64,
        "the IC certificate is older than {} seconds",
        INGRESS_EXPIRY.as_secs()
    );
    let lookup = |name: &str| {
        (certificate.tree).lookup_path([
            b"request_status".as_slice(),
            request_id.as_slice(),
            name.as_bytes(),
        ])
    };
    match lookup("status") {
        LookupResult::Absent | LookupResult::Found(b"received" | b"processing") => {
            Ok(CallStatus::Pending)
        }
        LookupResult::Found(b"replied") => Ok(CallStatus::Replied(
            found(lookup("reply"), "reply")?.to_vec(),
        )),
        LookupResult::Found(b"rejected") => bail!(
            "rejected with code {}: {}",
            read_leb128(found(lookup("reject_code"), "reject code")?)?,
            String::from_utf8_lossy(found(lookup("reject_message"), "reject message")?)
        ),
        LookupResult::Found(b"done") => bail!("the IC already dropped the reply"),
        LookupResult::Found(status) => {
            bail!("unknown request status {}", String::from_utf8_lossy(status))
        }
        LookupResult::Unknown | LookupResult::Error => {
            bail!("the IC certificate does not cover the request status")
        }
    }
}

/// Checks the BLS signature of `certificate` under `root_key`, or under the key of the subnet it
/// delegates to when that subnet hosts `canister_id`.
fn verify_certificate(
    certificate: &Certificate,
    canister_id: &Principal,
    root_key: &[u8],
) -> anyhow::Result<()> {
    let key = match &certificate.delegation {
        None => root_key.to_vec(),
        Some(delegation) => {
            let parent: Certificate = serde_cbor::from_slice(&delegation.certificate)
                .context("decoding the delegation certificate")?;
            ensure!(
                parent.delegation.is_none(),
                "the delegation certificate is itself delegated"
            );
            verify_certificate(&parent, canister_id, root_key)?;
            let ranges = canister_ranges(&parent, &delegation.subnet_id, canister_id)?;
            ensure!(
                ranges
                    .iter()
                    .any(|(low, high)| (low..=high).contains(&canister_id)),
                "the IC certificate's subnet does not host canister {canister_id}"
            );
            found(
                parent.tree.lookup_path([
                    b"subnet".as_slice(),
                    &delegation.subnet_id,
                    b"public_key",
                ]),
                "subnet public key",
            )?
            .to_vec()
        }
    };
    let key = (key.strip_prefix(BLS_KEY_DER_PREFIX.as_slice()))
        .filter(|key| key.len() == BLS_KEY_LEN)
        .context("the IC certificate key is not a DER BLS key")?;
    let message = [IC_STATE_ROOT_DOMAIN_SEPARATOR, &certificate.tree.digest()].concat();
    ic_verify_bls_signature::verify_bls_signature(&certificate.signature, &message, key)
        .map_err(|()| anyhow!("the IC certificate signature does not verify"))
}

/// The canister ranges of `subnet_id`: the `/canister_ranges/<subnet_id>` shard that would hold
/// `canister_id`, else `/subnet/<subnet_id>/canister_ranges`.
fn canister_ranges(
    certificate: &Certificate,
    subnet_id: &[u8],
    canister_id: &Principal,
) -> anyhow::Result<Vec<(Principal, Principal)>> {
    let encoded =
        match (certificate.tree).lookup_subtree(&[b"canister_ranges".as_slice(), subnet_id]) {
            SubtreeLookupResult::Found(shards) => {
                let shard = (shards.list_paths().into_iter())
                    .filter_map(|path| <[Label; 1]>::try_from(path).ok())
                    .map(|[shard]| shard)
                    .filter(|shard| shard.as_bytes() <= canister_id.as_slice())
                    .max()
                    .context("no canister range shard can hold the canister")?;
                found(shards.lookup_path([shard.as_bytes()]), "canister ranges")?.to_vec()
            }
            _ => found(
                certificate
                    .tree
                    .lookup_path([b"subnet".as_slice(), subnet_id, b"canister_ranges"]),
                "canister ranges",
            )?
            .to_vec(),
        };
    serde_cbor::from_slice(&encoded).context("decoding canister ranges")
}

fn found<'a>(lookup: LookupResult<'a>, what: &str) -> anyhow::Result<&'a [u8]> {
    match lookup {
        LookupResult::Found(value) => Ok(value),
        _ => bail!("the IC certificate has no {what}"),
    }
}

fn read_leb128(bytes: &[u8]) -> anyhow::Result<u64> {
    let mut value = 0u64;
    for (i, byte) in bytes.iter().take(10).enumerate() {
        value |= u64::from(byte & 0x7f) << (7 * i);
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
    bail!("not a LEB128 u64")
}

fn now_ns() -> u64 {
    (SystemTime::now().duration_since(UNIX_EPOCH)).map_or(0, |since| since.as_nanos() as u64)
}

/// One blocking HTTP POST of a CBOR body: the response status and body.
pub trait HttpPost: MaybeSend + MaybeSync {
    fn post_cbor(&self, url: &str, body: Vec<u8>) -> anyhow::Result<(u16, Vec<u8>)>;
}

/// teeVM calls signed by a PEM identity, with replies taken only from certificates that verify
/// under `root_key`.
pub struct WasiTeeVmClient<H> {
    http: H,
    url: String,
    identity: PemIdentity,
    canister_id: Principal,
    root_key: Vec<u8>,
}

impl<H: HttpPost> WasiTeeVmClient<H> {
    pub fn new(
        http: H,
        url: &str,
        identity: PemIdentity,
        canister_id: Principal,
        root_key: Vec<u8>,
    ) -> Self {
        Self {
            http,
            url: url.trim_end_matches('/').to_string(),
            identity,
            canister_id,
            root_key,
        }
    }

    fn endpoint(&self, version: &str, method: &str) -> String {
        format!(
            "{}/api/{version}/canister/{}/{method}",
            self.url,
            self.canister_id.to_text()
        )
    }

    fn update<T: CandidType + DeserializeOwned>(
        &self,
        method: &str,
        arg: Vec<u8>,
    ) -> anyhow::Result<T> {
        let reply = (self.call_and_wait(method, arg))
            .with_context(|| format!("teeVM `{method}` over the IC HTTP interface"))?;
        decode_one(&reply).with_context(|| format!("decoding the teeVM `{method}` reply"))
    }

    fn call_and_wait(&self, method: &str, arg: Vec<u8>) -> anyhow::Result<Vec<u8>> {
        let sender = self.identity.sender()?;
        let mut nonce = vec![0; 16];
        getrandom::getrandom(&mut nonce).map_err(|e| anyhow!("no platform randomness: {e}"))?;
        let content = call_content(
            sender,
            self.canister_id,
            method,
            arg,
            now_ns() + INGRESS_EXPIRY.as_nanos() as u64,
            nonce,
        );
        let request_id = content.to_request_id();
        let (status, body) = (self.http).post_cbor(
            &self.endpoint("v4", "call"),
            signed_envelope(&self.identity, &content)?,
        )?;
        match status {
            202 => {}
            200 => match serde_cbor::from_slice(&body).context("decoding the call response")? {
                TransportCallResponse::Replied { certificate } => {
                    if let CallStatus::Replied(reply) = self.status(&certificate, &request_id)? {
                        return Ok(reply);
                    }
                }
                TransportCallResponse::NonReplicatedRejection(reject) => bail!(
                    "rejected with code {:?}: {}",
                    reject.reject_code,
                    reject.reject_message
                ),
                TransportCallResponse::Accepted => {}
            },
            _ => bail!("HTTP {status}: {}", String::from_utf8_lossy(&body)),
        }
        self.poll(sender, &request_id)
    }

    fn poll(&self, sender: Principal, request_id: &RequestId) -> anyhow::Result<Vec<u8>> {
        let deadline = now_ns() + POLL_TIMEOUT.as_nanos() as u64;
        loop {
            let content = read_state_content(
                sender,
                request_id,
                now_ns() + INGRESS_EXPIRY.as_nanos() as u64,
            );
            let (status, body) = (self.http).post_cbor(
                &self.endpoint("v3", "read_state"),
                signed_envelope(&self.identity, &content)?,
            )?;
            ensure!(
                status == 200,
                "read_state: HTTP {status}: {}",
                String::from_utf8_lossy(&body)
            );
            let ReadStateResponse { certificate } =
                serde_cbor::from_slice(&body).context("decoding the read_state response")?;
            if let CallStatus::Replied(reply) = self.status(&certificate, request_id)? {
                return Ok(reply);
            }
            ensure!(
                now_ns() < deadline,
                "no reply within {} seconds",
                POLL_TIMEOUT.as_secs()
            );
            std::thread::sleep(POLL_INTERVAL);
        }
    }

    fn status(&self, certificate: &[u8], request_id: &RequestId) -> anyhow::Result<CallStatus> {
        certified_status(
            certificate,
            &self.canister_id,
            request_id,
            &self.root_key,
            now_ns(),
        )
    }

    fn prepare(&self, vk: &[u8; 32], nonce: &[u8; 32]) -> anyhow::Result<Vec<u8>> {
        let request = PrepareRequest {
            vk: bytes(vk),
            nonce: bytes(nonce),
        };
        let response = (self.update::<PrepareResult>("prepare", encode_one(request)?)?)
            .map_err(|e| anyhow!("teeVM `prepare` failed: {:?}", e.error))?;
        Ok(response.encryption_key.into_vec())
    }

    fn run_sealed_blocking(
        &self,
        vk: &[u8; 32],
        private_input: &[u8],
        schemes: BTreeSet<SignatureScheme>,
        signing_nonce: &[u8; 32],
        committed: Option<Vec<u8>>,
    ) -> anyhow::Result<SealedRun> {
        let mut rng = seeded_rng()?;
        let mut nonce = [0; 32];
        rng.fill_bytes(&mut nonce);
        let encryption_key = self.prepare(vk, &nonce)?;
        let caller = self.identity.sender()?;
        let encrypted_input = seal_private_input(
            &encryption_key,
            vk,
            &nonce,
            caller.as_slice(),
            private_input,
            &mut rng,
        )?;
        let request = RunRequest {
            vk: bytes(vk),
            nonce: bytes(&nonce),
            encrypted_input: ByteBuf::from(encrypted_input),
            schemes,
            signing_nonce: bytes(signing_nonce),
            committed: committed.map(ByteBuf::from),
        };
        let response = (self.update::<RunResult>("run", encode_one(request)?)?)
            .map_err(|e| anyhow!("teeVM `run` failed: {e:?}"))?;
        Ok(SealedRun {
            committed: response.committed.into_vec(),
            signatures: (response.signatures.into_iter())
                .map(|(scheme, signature)| (scheme, signature.into_vec()))
                .collect(),
        })
    }
}

fn bytes(value: &[u8; 32]) -> ByteBuf {
    ByteBuf::from(value.to_vec())
}

impl<H: HttpPost> TeeVmTransport for WasiTeeVmClient<H> {
    async fn public_keys(
        &self,
        vk: &[u8; 32],
        signing_nonce: &[u8; 32],
        schemes: BTreeSet<SignatureScheme>,
    ) -> anyhow::Result<PublicKeyAttestation> {
        let request = PublicKeyRequest {
            vk: bytes(vk),
            signing_nonce: bytes(signing_nonce),
            schemes,
        };
        let response = (self.update::<PublicKeyResult>("public_keys", encode_one(request)?))
            .and_then(|result| result.map_err(|e| anyhow!("teeVM `public_keys` failed: {e:?}")))
            .context(TEEVM_CALL_FAILED)?;
        Ok(response.into())
    }

    async fn run_sealed(
        &self,
        vk: &[u8; 32],
        private_input: &[u8],
        schemes: BTreeSet<SignatureScheme>,
        signing_nonce: &[u8; 32],
        committed: Option<Vec<u8>>,
    ) -> anyhow::Result<SealedRun> {
        (self.run_sealed_blocking(vk, private_input, schemes, signing_nonce, committed))
            .context(TEEVM_CALL_FAILED)
    }
}

/// Runs `future` to completion. Over `wasi:http` every teeVM call blocks, so the future never
/// waits on an event.
pub fn block_on<T>(future: impl Future<Output = anyhow::Result<T>>) -> anyhow::Result<T> {
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(output) => output,
        Poll::Pending => bail!("a teeVM call over wasi:http waited on an event"),
    }
}

#[cfg(all(target_os = "wasi", feature = "wasi-http"))]
mod wasi_http {
    use super::HttpPost;
    use anyhow::{Context as _, anyhow};
    use std::io::{Read, Write};
    use wasi::http::{
        outgoing_handler,
        types::{Fields, Method, OutgoingBody, OutgoingRequest, Scheme},
    };

    /// `wasi:http/outgoing-handler`.
    pub struct WasiHttp;

    impl HttpPost for WasiHttp {
        fn post_cbor(&self, url: &str, body: Vec<u8>) -> anyhow::Result<(u16, Vec<u8>)> {
            let (scheme, rest) = (url.split_once("://")).context("the URL has no scheme")?;
            let scheme = match scheme {
                "https" => Scheme::Https,
                "http" => Scheme::Http,
                other => Scheme::Other(other.to_string()),
            };
            let (authority, path) = match rest.find('/') {
                Some(slash) => rest.split_at(slash),
                None => (rest, "/"),
            };
            let headers = Fields::from_list(&[
                ("content-type".to_string(), b"application/cbor".to_vec()),
                (
                    "content-length".to_string(),
                    body.len().to_string().into_bytes(),
                ),
            ])
            .map_err(|e| anyhow!("HTTP headers: {e:?}"))?;
            let request = OutgoingRequest::new(headers);
            let invalid = |part: &str| anyhow!("invalid HTTP request {part} for {url}");
            (request.set_method(&Method::Post)).map_err(|()| invalid("method"))?;
            (request.set_scheme(Some(&scheme))).map_err(|()| invalid("scheme"))?;
            (request.set_authority(Some(authority))).map_err(|()| invalid("authority"))?;
            (request.set_path_with_query(Some(path))).map_err(|()| invalid("path"))?;
            let outgoing = request.body().map_err(|()| invalid("body"))?;
            let response = outgoing_handler::handle(request, None)
                .map_err(|e| anyhow!("POST {url}: {e:?}"))?;
            {
                let mut stream = outgoing.write().map_err(|()| invalid("body stream"))?;
                stream.write_all(&body)?;
                stream.flush()?;
            }
            OutgoingBody::finish(outgoing, None).map_err(|e| anyhow!("POST {url}: {e:?}"))?;
            let response = loop {
                match response.get() {
                    Some(response) => {
                        break response
                            .map_err(|()| anyhow!("POST {url}: response already taken"))?
                            .map_err(|e| anyhow!("POST {url}: {e:?}"))?;
                    }
                    None => response.subscribe().block(),
                }
            };
            let status = response.status();
            let incoming = (response.consume()).map_err(|()| anyhow!("POST {url}: no body"))?;
            let mut bytes = vec![];
            (incoming.stream())
                .map_err(|()| anyhow!("POST {url}: no body stream"))?
                .read_to_end(&mut bytes)?;
            Ok((status, bytes))
        }
    }
}

#[cfg(all(target_os = "wasi", feature = "wasi-http"))]
pub use wasi_http::WasiHttp;

#[cfg(test)]
mod tests {
    use super::*;
    use charms_teevm::types::{
        CanisterError, PrepareError, PrepareResponse, PublicKeyResponse, RunResponse,
    };
    use ed25519_dalek::{Verifier, VerifyingKey};
    use hpke::{
        Deserializable, Kem as _, OpModeR, Serializable, aead::ChaCha20Poly1305, kdf::HkdfSha256,
        kem::MlKem1024P384,
    };
    use ic_agent::{
        Agent, Identity,
        identity::{BasicIdentity, Prime256v1Identity, Secp256k1Identity},
    };
    use ic_certification::{HashTree, empty, fork, labeled, leaf};
    use ic_verify_bls_signature::PrivateKey;
    use k256::pkcs8::{EncodePrivateKey, LineEnding};
    use serde::Serialize;
    use std::{collections::BTreeMap, sync::Mutex};

    const CANISTER: &str = "tacke-5iaaa-aaaay-aae4q-cai";

    fn canister() -> Principal {
        Principal::from_text(CANISTER).unwrap()
    }

    fn ed25519_pem() -> String {
        (ed25519_dalek::SigningKey::from_bytes(&[7; 32]))
            .to_pkcs8_pem(LineEnding::LF)
            .unwrap()
            .to_string()
    }

    /// `dfx identity new` output: the curve in `EC PARAMETERS`, then the SEC1 key.
    fn secp256k1_pem() -> String {
        let key = k256::SecretKey::from_slice(&[7; 32]).unwrap();
        format!(
            "-----BEGIN EC PARAMETERS-----\nBgUrgQQACg==\n-----END EC PARAMETERS-----\n{}",
            key.to_sec1_pem(LineEnding::LF).unwrap().as_str()
        )
    }

    fn p256_pem() -> String {
        let key = p256::SecretKey::from_slice(&[7; 32]).unwrap();
        key.to_sec1_pem(LineEnding::LF).unwrap().to_string()
    }

    fn bls_key(seed: u8) -> PrivateKey {
        let mut scalar = [0; 32];
        scalar[31] = seed;
        PrivateKey::deserialize(&scalar).unwrap()
    }

    fn der(key: &PrivateKey) -> Vec<u8> {
        [BLS_KEY_DER_PREFIX.as_slice(), &key.public_key().serialize()].concat()
    }

    fn leb128(mut value: u64) -> Vec<u8> {
        let mut bytes = vec![];
        loop {
            let byte = (value & 0x7f) as u8;
            value >>= 7;
            if value == 0 {
                bytes.push(byte);
                return bytes;
            }
            bytes.push(byte | 0x80);
        }
    }

    /// A tree of `children`, sorted by label as the IC sorts them.
    fn node(mut children: Vec<(Vec<u8>, HashTree)>) -> HashTree {
        children.sort_by(|a, b| a.0.cmp(&b.0));
        (children.into_iter())
            .map(|(label, tree)| labeled(label, tree))
            .reduce(fork)
            .unwrap_or_else(empty)
    }

    fn status_tree(request_id: &RequestId, fields: &[(&str, &[u8])], time: u64) -> HashTree {
        let fields = (fields.iter())
            .map(|(name, value)| (name.as_bytes().to_vec(), leaf(value.to_vec())))
            .collect();
        node(vec![
            (
                b"request_status".to_vec(),
                node(vec![(request_id.to_vec(), node(fields))]),
            ),
            (b"time".to_vec(), leaf(leb128(time))),
        ])
    }

    #[derive(Serialize)]
    struct CertificateCbor<'a> {
        tree: &'a HashTree,
        #[serde(with = "serde_bytes")]
        signature: Vec<u8>,
        #[serde(skip_serializing_if = "Option::is_none")]
        delegation: Option<DelegationCbor>,
    }

    #[derive(Serialize)]
    struct DelegationCbor {
        #[serde(with = "serde_bytes")]
        subnet_id: Vec<u8>,
        #[serde(with = "serde_bytes")]
        certificate: Vec<u8>,
    }

    fn certificate(
        key: &PrivateKey,
        tree: &HashTree,
        delegation: Option<DelegationCbor>,
    ) -> Vec<u8> {
        let message = [IC_STATE_ROOT_DOMAIN_SEPARATOR, &tree.digest()].concat();
        serde_cbor::to_vec(&CertificateCbor {
            tree,
            signature: key.sign(&message).serialize().to_vec(),
            delegation,
        })
        .unwrap()
    }

    fn request_id() -> RequestId {
        RequestId::new(&[0x42; 32])
    }

    fn reply_certificate(key: &PrivateKey, time: u64) -> Vec<u8> {
        let tree = status_tree(
            &request_id(),
            &[("reply", b"DIDL-reply"), ("status", b"replied")],
            time,
        );
        certificate(key, &tree, None)
    }

    #[test]
    fn the_root_key_is_the_one_ic_agent_trusts() {
        let agent = Agent::builder()
            .with_url(crate::spell::prove::IC_URL)
            .build()
            .unwrap();
        assert_eq!(agent.read_root_key(), IC_ROOT_KEY.to_vec());
    }

    #[test]
    fn pem_identities_sign_the_envelopes_ic_agent_signs() {
        let cases: [(String, Box<dyn Identity>); 3] = [
            (
                ed25519_pem(),
                Box::new(BasicIdentity::from_pem(ed25519_pem().as_bytes()).unwrap()),
            ),
            (
                secp256k1_pem(),
                Box::new(Secp256k1Identity::from_pem(secp256k1_pem()).unwrap()),
            ),
            (
                p256_pem(),
                Box::new(Prime256v1Identity::from_pem(p256_pem()).unwrap()),
            ),
        ];
        for (pem, reference) in cases {
            let identity = PemIdentity::from_pem(&pem).unwrap();
            let sender = identity.sender().unwrap();
            assert_eq!(sender, reference.sender().unwrap());
            assert_eq!(sender.as_slice().last(), Some(&0x02));
            assert_eq!(
                identity.public_key_der().unwrap(),
                reference.public_key().unwrap()
            );

            let agent = Agent::builder()
                .with_url("https://ic.test")
                .with_boxed_identity(reference)
                .build()
                .unwrap();
            let signed = (agent.update(&canister(), "public_keys"))
                .with_arg(vec![1, 2, 3])
                .sign()
                .unwrap();
            let content = call_content(
                sender,
                canister(),
                "public_keys",
                vec![1, 2, 3],
                signed.ingress_expiry,
                signed.nonce.clone().unwrap(),
            );
            assert_eq!(content.to_request_id(), signed.request_id);
            assert_eq!(
                signed_envelope(&identity, &content).unwrap(),
                signed.signed_update
            );
        }
    }

    #[test]
    fn a_pkcs8_p256_key_is_not_read_as_secp256k1() {
        let pem = (p256::SecretKey::from_slice(&[7; 32]).unwrap())
            .to_pkcs8_pem(LineEnding::LF)
            .unwrap();
        let identity = PemIdentity::from_pem(&pem).unwrap();
        assert!(matches!(identity, PemIdentity::P256(_)));
        assert_eq!(
            identity.sender().unwrap(),
            PemIdentity::from_pem(&p256_pem())
                .unwrap()
                .sender()
                .unwrap()
        );
    }

    #[test]
    fn a_pem_without_a_supported_key_is_refused() {
        for pem in [
            "",
            "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
        ] {
            assert_eq!(
                PemIdentity::from_pem(pem).err().unwrap().to_string(),
                "not a secp256k1, Ed25519 or P-256 PEM identity"
            );
        }
    }

    #[test]
    fn a_reply_certified_under_the_root_key_is_returned() {
        let root = bls_key(1);
        let status = certified_status(
            &reply_certificate(&root, 1_000),
            &canister(),
            &request_id(),
            &der(&root),
            1_000,
        )
        .unwrap();
        assert_eq!(status, CallStatus::Replied(b"DIDL-reply".to_vec()));
    }

    #[test]
    fn a_certificate_not_signed_by_the_root_key_is_refused() {
        let err = certified_status(
            &reply_certificate(&bls_key(2), 1_000),
            &canister(),
            &request_id(),
            &der(&bls_key(1)),
            1_000,
        )
        .unwrap_err();
        assert_eq!(
            err.to_string(),
            "the IC certificate signature does not verify"
        );
    }

    #[test]
    fn a_certificate_older_than_the_ingress_expiry_is_refused() {
        let root = bls_key(1);
        let now = 1_000 + INGRESS_EXPIRY.as_nanos() as u64;
        assert!(
            certified_status(
                &reply_certificate(&root, 1_000),
                &canister(),
                &request_id(),
                &der(&root),
                now
            )
            .is_ok()
        );
        let err = certified_status(
            &reply_certificate(&root, 1_000),
            &canister(),
            &request_id(),
            &der(&root),
            now + 1,
        )
        .unwrap_err();
        assert!(err.to_string().contains("older than 180 seconds"), "{err}");
    }

    #[test]
    fn unfinished_requests_are_pending_and_rejections_are_errors() {
        let root = bls_key(1);
        let status = |fields: &[(&str, &[u8])]| {
            let tree = status_tree(&request_id(), fields, 1_000);
            certified_status(
                &certificate(&root, &tree, None),
                &canister(),
                &request_id(),
                &der(&root),
                1_000,
            )
        };
        assert_eq!(status(&[]).unwrap(), CallStatus::Pending);
        assert_eq!(
            status(&[("status", b"processing")]).unwrap(),
            CallStatus::Pending
        );
        let rejected = status(&[
            ("reject_code", &[4]),
            ("reject_message", b"canister trapped"),
            ("status", b"rejected"),
        ])
        .unwrap_err();
        assert_eq!(
            rejected.to_string(),
            "rejected with code 4: canister trapped"
        );
    }

    #[test]
    fn a_subnet_delegation_covers_only_the_canisters_of_its_ranges() {
        let root = bls_key(1);
        let subnet = bls_key(3);
        let subnet_id = Principal::from_slice(&[0x99; 29]);
        let low = Principal::from_text("tacke-5iaaa-aaaay-aae4q-cai").unwrap();
        let ranges = serde_cbor::to_vec(&vec![(low, low)]).unwrap();
        let delegated = |sharded: bool| {
            let subnet_entry = |extra: Vec<(Vec<u8>, HashTree)>| {
                let mut entries = vec![(b"public_key".to_vec(), leaf(der(&subnet)))];
                entries.extend(extra);
                node(vec![(subnet_id.as_slice().to_vec(), node(entries))])
            };
            let tree = if sharded {
                node(vec![
                    (
                        b"canister_ranges".to_vec(),
                        node(vec![(
                            subnet_id.as_slice().to_vec(),
                            node(vec![(low.as_slice().to_vec(), leaf(ranges.clone()))]),
                        )]),
                    ),
                    (b"subnet".to_vec(), subnet_entry(vec![])),
                    (b"time".to_vec(), leaf(leb128(1_000))),
                ])
            } else {
                node(vec![
                    (
                        b"subnet".to_vec(),
                        subnet_entry(vec![(b"canister_ranges".to_vec(), leaf(ranges.clone()))]),
                    ),
                    (b"time".to_vec(), leaf(leb128(1_000))),
                ])
            };
            let reply = status_tree(
                &request_id(),
                &[("reply", b"DIDL-reply"), ("status", b"replied")],
                1_000,
            );
            certificate(
                &subnet,
                &reply,
                Some(DelegationCbor {
                    subnet_id: subnet_id.as_slice().to_vec(),
                    certificate: certificate(&root, &tree, None),
                }),
            )
        };
        for sharded in [true, false] {
            let status = |canister_id: &Principal| {
                certified_status(
                    &delegated(sharded),
                    canister_id,
                    &request_id(),
                    &der(&root),
                    1_000,
                )
            };
            assert_eq!(
                status(&low).unwrap(),
                CallStatus::Replied(b"DIDL-reply".to_vec())
            );
            let above = Principal::from_slice(&[0xff; 10]);
            assert_eq!(
                status(&above).unwrap_err().to_string(),
                format!("the IC certificate's subnet does not host canister {above}")
            );
            let below = Principal::from_text("ryjl3-tyaaa-aaaaa-aaaba-cai").unwrap();
            assert!(status(&below).is_err());
        }
    }

    type HpkeKey = <MlKem1024P384 as hpke::Kem>::PrivateKey;

    /// An IC replica hosting a teeVM that answers each call from its request, opens sealed inputs
    /// with its HPKE key, and certifies every reply under `root`. `run` replies only to
    /// `read_state`.
    struct FakeIc {
        root: PrivateKey,
        hpke_key: HpkeKey,
        prepare_error: bool,
        urls: Mutex<Vec<String>>,
        replies: Mutex<BTreeMap<Vec<u8>, Vec<u8>>>,
    }

    impl FakeIc {
        fn new(prepare_error: bool) -> Self {
            Self {
                root: bls_key(1),
                hpke_key: HpkeKey::from_bytes(&[7; 32]).unwrap(),
                prepare_error,
                urls: Mutex::new(vec![]),
                replies: Mutex::new(BTreeMap::new()),
            }
        }

        fn reply(&self, method: &str, arg: &[u8], sender: &Principal) -> Vec<u8> {
            match method {
                "public_keys" => {
                    let request: PublicKeyRequest = decode_one(arg).unwrap();
                    let response = PublicKeyResponse {
                        keys: (request.schemes.iter())
                            .map(|scheme| (*scheme, request.vk.clone()))
                            .collect(),
                        attestation: request.signing_nonce,
                    };
                    encode_one(PublicKeyResult::Ok(response)).unwrap()
                }
                "prepare" if self.prepare_error => encode_one(PrepareResult::Err(PrepareError {
                    error: CanisterError::NotReady,
                    encryption_key: None,
                }))
                .unwrap(),
                "prepare" => {
                    let encryption_key = MlKem1024P384::sk_to_pk(&self.hpke_key).to_bytes();
                    encode_one(PrepareResult::Ok(PrepareResponse {
                        encryption_key: ByteBuf::from(encryption_key.to_vec()),
                    }))
                    .unwrap()
                }
                "run" => {
                    let request: RunRequest = decode_one(arg).unwrap();
                    let (encapped, ciphertext) = request.encrypted_input.split_at(1665);
                    let info = [
                        b"teevm/v0/private-input".as_slice(),
                        &request.vk,
                        &request.nonce,
                        &(sender.as_slice().len() as u32).to_be_bytes(),
                        sender.as_slice(),
                    ]
                    .concat();
                    let plaintext =
                        hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, MlKem1024P384>(
                            &OpModeR::Base,
                            &self.hpke_key,
                            &Deserializable::from_bytes(encapped).unwrap(),
                            &info,
                            ciphertext,
                            &[],
                        )
                        .unwrap();
                    encode_one(RunResult::Ok(RunResponse {
                        committed: ByteBuf::from(plaintext),
                        signatures: (request.schemes.iter())
                            .map(|scheme| (*scheme, request.signing_nonce.clone()))
                            .collect(),
                    }))
                    .unwrap()
                }
                _ => unreachable!("teeVM has no `{method}`"),
            }
        }

        fn certificate(&self, request_id: &RequestId, reply: &[u8]) -> Vec<u8> {
            let tree = status_tree(
                request_id,
                &[("reply", reply), ("status", b"replied")],
                now_ns(),
            );
            certificate(&self.root, &tree, None)
        }
    }

    impl HttpPost for FakeIc {
        fn post_cbor(&self, url: &str, body: Vec<u8>) -> anyhow::Result<(u16, Vec<u8>)> {
            self.urls.lock().unwrap().push(url.to_string());
            let envelope: Envelope = serde_cbor::from_slice(&body)?;
            let request_id = envelope.content.to_request_id();
            let pubkey = envelope.sender_pubkey.as_deref().unwrap();
            assert_eq!(
                *envelope.content.sender(),
                Principal::self_authenticating(pubkey)
            );
            VerifyingKey::from_bytes(pubkey[12..].try_into()?)?.verify(
                &request_id.signable(),
                &ed25519_dalek::Signature::from_slice(envelope.sender_sig.as_deref().unwrap())?,
            )?;
            match envelope.content.as_ref() {
                EnvelopeContent::Call {
                    method_name,
                    arg,
                    sender,
                    canister_id,
                    ..
                } => {
                    assert_eq!(*canister_id, canister());
                    let reply = self.reply(method_name, arg, sender);
                    if method_name == "run" {
                        self.replies
                            .lock()
                            .unwrap()
                            .insert(request_id.to_vec(), reply);
                        return Ok((202, vec![]));
                    }
                    let certificate = self.certificate(&request_id, &reply);
                    Ok((
                        200,
                        serde_cbor::to_vec(&TransportCallResponse::Replied { certificate })?,
                    ))
                }
                EnvelopeContent::ReadState { paths, .. } => {
                    let id: [u8; 32] = paths[0][1].as_bytes().try_into()?;
                    let reply = self.replies.lock().unwrap()[id.as_slice()].clone();
                    let certificate = self.certificate(&RequestId::new(&id), &reply);
                    Ok((200, serde_cbor::to_vec(&ReadStateResponse { certificate })?))
                }
                EnvelopeContent::Query { .. } => unreachable!("teeVM calls are updates"),
            }
        }
    }

    fn client(fake: FakeIc) -> WasiTeeVmClient<FakeIc> {
        let root_key = der(&fake.root);
        let identity = PemIdentity::from_pem(&ed25519_pem()).unwrap();
        WasiTeeVmClient::new(fake, "https://ic.test/", identity, canister(), root_key)
    }

    #[test]
    fn the_client_seals_the_input_to_its_principal_and_polls_for_the_run() {
        let client = client(FakeIc::new(false));
        let schemes = BTreeSet::from([SignatureScheme::Schnorr_Secp256k1]);
        let attestation =
            block_on(client.public_keys(&[1; 32], &[2; 32], schemes.clone())).unwrap();
        assert_eq!(
            attestation.key(SignatureScheme::Schnorr_Secp256k1),
            Some([1; 32].as_slice())
        );
        assert_eq!(attestation.attestation, vec![2; 32]);

        let run =
            block_on(client.run_sealed(&[1; 32], b"witness", schemes, &[3; 32], None)).unwrap();
        assert_eq!(run.committed, b"witness");
        assert_eq!(
            run.signatures,
            BTreeMap::from([(SignatureScheme::Schnorr_Secp256k1, vec![3; 32])])
        );

        let call = format!("https://ic.test/api/v4/canister/{CANISTER}/call");
        let read_state = format!("https://ic.test/api/v3/canister/{CANISTER}/read_state");
        assert_eq!(
            *client.http.urls.lock().unwrap(),
            vec![call.clone(), call.clone(), call, read_state]
        );
    }

    #[test]
    fn a_canister_error_is_a_teevm_failure() {
        let client = client(FakeIc::new(true));
        let schemes = BTreeSet::from([SignatureScheme::Schnorr_Secp256k1]);
        let err =
            block_on(client.run_sealed(&[1; 32], b"witness", schemes, &[3; 32], None)).unwrap_err();
        assert!(crate::spell::is_teevm_failure(&err), "{err:#}");
        assert!(format!("{err:#}").contains("NotReady"), "{err:#}");
    }
}

//! teeVM developer keys, module VKs, and `deploy` requests (offline and remote signer).

use anyhow::{Context, Result, anyhow, bail, ensure};
use charms_client::attestation::scheme_serde;
use flate2::{Compression, write::GzEncoder};
use fn_dsa::{
    CryptoRng, DOMAIN_NONE, FN_DSA_LOGN_1024, HASH_ID_RAW, KeyPairGenerator as _,
    KeyPairGenerator1024, RngCore, SigningKey as _, SigningKey1024, sign_key_size, signature_size,
    vrfy_key_size,
};
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::{
    fs,
    future::Future,
    io::Write,
    path::{Component, Path, PathBuf},
};
use teevm_core::{
    ATTESTATION_KEY_LEN, BuiltDeploy, DeployRequest, FnDsaSignature, MAX_WASM_BYTES,
    SIGNER_MAX_IDENTIFIER_LEN, SignatureScheme, Signed, SignerClient, Transport,
    encoded_signed_deploy_len, module_hash, prepare_wire_wasm, public_key_decodes, signed_message,
    updatable_vk, verify_deploy,
};
use zeroize::Zeroizing;

const WASM_MAGIC: &[u8] = b"\0asm";

/// The largest decompressed module teeVM deploys.
pub const MAX_DECOMPRESSED_WASM_BYTES: usize = MAX_WASM_BYTES;

/// The ICP ingress message limit a `deploy` call from an agent must fit.
pub const MAX_INGRESS_BYTES: usize = teevm_core::MAX_INGRESS_BYTES;

/// Maximum Candid argument size for an ICP ingress call (reserving 4 KiB for the call envelope).
pub const MAX_INGRESS_ARG_BYTES: usize = teevm_core::MAX_INGRESS_ARG_BYTES;

/// A Falcon-1024 teeVM developer key, as `teevm keygen` writes it (hex fields).
#[derive(Debug, Serialize, Deserialize)]
pub struct DeveloperKey {
    /// Falcon-1024 scheme used by teeVM developer keys.
    #[serde(with = "scheme_serde")]
    pub scheme: SignatureScheme,
    /// Hex-encoded Falcon-1024 public key.
    pub public_key: String,
    /// Hex-encoded Falcon-1024 secret key.
    pub secret_key: String,
    /// VK of every module deployed under this key.
    pub vk: String,
}

/// Key derivation identifier for the teeVM remote signer canister (`7rqb7-fqaaa-aaaay-aafsa-cai`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignerIdentifier {
    /// UTF-8 identifier bytes.
    Text(String),
    /// Hex-encoded identifier bytes (optional `0x` prefix).
    Hex(String),
}

impl SignerIdentifier {
    /// Decodes the identifier and enforces [`SIGNER_MAX_IDENTIFIER_LEN`].
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let bytes = match self {
            Self::Text(text) => text.as_bytes().to_vec(),
            Self::Hex(text) => {
                let stripped = text
                    .strip_prefix("0x")
                    .or_else(|| text.strip_prefix("0X"))
                    .unwrap_or(text);
                hex::decode(stripped).context("signer hex identifier is not valid hex")?
            }
        };
        ensure!(
            bytes.len() <= SIGNER_MAX_IDENTIFIER_LEN,
            "signer identifier must be at most {SIGNER_MAX_IDENTIFIER_LEN} bytes, got {}",
            bytes.len()
        );
        Ok(bytes)
    }
}

/// Output of `charms teevm sign` (offline or remote).
#[derive(Debug, PartialEq, Eq)]
pub struct SignedDeployResult {
    /// Module verification key.
    pub vk: [u8; 32],
    /// Falcon-1024 developer public key when the deploy is signed (`None` for immutable deploys).
    pub public_key: Option<Vec<u8>>,
}

/// Output of `charms teevm signer sign`.
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignerSignOutput {
    /// Hex-encoded 1793-byte Falcon-1024 public key for `(caller, identifier)`.
    pub public_key: String,
    /// Hex-encoded 1280-byte Falcon-1024 signature over the 32-byte digest.
    pub signature: String,
    /// Hex-encoded updatable module VK (`BLAKE3(scheme_id || public_key)`).
    pub vk: String,
}

/// Pre-validated inputs for a paid remote signer deploy call.
#[derive(Debug)]
pub struct PreparedRemoteDeploy {
    /// Decompressed Wasm module bytes.
    pub wasm_module: Vec<u8>,
    /// Validated identifier bytes (at most [`SIGNER_MAX_IDENTIFIER_LEN`]).
    pub identifier: Vec<u8>,
    /// Deploy version (at least 1).
    pub version: u32,
    /// Previous decompressed Wasm hash for a replacement deploy.
    pub previous_hash: Option<[u8; 32]>,
    /// Exact Candid-encoded `DeployRequest` size in bytes, computed before signing.
    pub encoded_len: usize,
}

/// Async interface to the teeVM remote signer canister, implemented by both
/// [`teevm_core::SignerClient`] and `teevm_wasi_p3::SignerSession`.
pub trait RemoteSigner {
    /// Fetches the 1793-byte Falcon-1024 verifying key for `(caller, identifier)`.
    fn fn_dsa_public_key(&self, identifier: &[u8]) -> impl Future<Output = Result<Vec<u8>>>;

    /// Signs a 32-byte `digest` under `(caller, identifier)` with Falcon-1024.
    fn sign_fn_dsa(
        &self,
        identifier: &[u8],
        digest: &[u8; 32],
    ) -> impl Future<Output = Result<FnDsaSignature>>;

    /// Signs an updatable deploy in one paid call and returns a [`BuiltDeploy`].
    fn sign_program(
        &self,
        wasm: &[u8],
        identifier: &[u8],
        version: u32,
        previous_hash: Option<[u8; 32]>,
    ) -> impl Future<Output = Result<BuiltDeploy>>;
}

impl<T: Transport> RemoteSigner for SignerClient<T> {
    async fn fn_dsa_public_key(&self, identifier: &[u8]) -> Result<Vec<u8>> {
        SignerClient::fn_dsa_public_key(self, identifier)
            .await
            .map_err(|e| anyhow!("{e}"))
    }

    async fn sign_fn_dsa(&self, identifier: &[u8], digest: &[u8; 32]) -> Result<FnDsaSignature> {
        SignerClient::sign_fn_dsa(self, identifier, digest)
            .await
            .map_err(|e| anyhow!("{e}"))
    }

    async fn sign_program(
        &self,
        wasm: &[u8],
        identifier: &[u8],
        version: u32,
        previous_hash: Option<[u8; 32]>,
    ) -> Result<BuiltDeploy> {
        SignerClient::sign_program(self, wasm, identifier, version, previous_hash)
            .await
            .map_err(|e| anyhow!("{e}"))
    }
}

#[cfg(all(feature = "component", target_os = "wasi", target_env = "p3"))]
impl RemoteSigner for teevm_wasi_p3::SignerSession {
    async fn fn_dsa_public_key(&self, identifier: &[u8]) -> Result<Vec<u8>> {
        teevm_wasi_p3::SignerSession::fn_dsa_public_key(self, identifier)
            .await
            .map_err(|e| anyhow!("{e}"))
    }

    async fn sign_fn_dsa(&self, identifier: &[u8], digest: &[u8; 32]) -> Result<FnDsaSignature> {
        teevm_wasi_p3::SignerSession::sign_fn_dsa(self, identifier, digest)
            .await
            .map_err(|e| anyhow!("{e}"))
    }

    async fn sign_program(
        &self,
        wasm: &[u8],
        identifier: &[u8],
        version: u32,
        previous_hash: Option<[u8; 32]>,
    ) -> Result<BuiltDeploy> {
        teevm_wasi_p3::SignerSession::sign_program(self, wasm, identifier, version, previous_hash)
            .await
            .map_err(|e| anyhow!("{e}"))
    }
}

/// Prints a new Falcon-1024 developer key as JSON on stdout.
pub fn keygen() -> Result<()> {
    let key = generate_developer_key()?;
    println!("{}", serde_json::to_string_pretty(&key)?);
    Ok(())
}

fn keygen_falcon_1024<R: CryptoRng + RngCore>(rng: &mut R) -> (Zeroizing<Vec<u8>>, Vec<u8>) {
    let mut secret_key = Zeroizing::new(vec![0u8; sign_key_size(FN_DSA_LOGN_1024)]);
    let mut public_key = vec![0u8; vrfy_key_size(FN_DSA_LOGN_1024)];
    KeyPairGenerator1024::default().keygen(FN_DSA_LOGN_1024, rng, &mut secret_key, &mut public_key);
    (secret_key, public_key)
}

fn sign_updatable_deploy<R: CryptoRng + RngCore>(
    secret_key: &[u8],
    public_key: &[u8],
    version: u32,
    wasm_module: &[u8],
    previous_hash: Option<[u8; 32]>,
    rng: &mut R,
) -> Result<([u8; 32], Signed)> {
    ensure!(version >= 1, "deploy version must be at least 1");
    ensure!(
        public_key.len() == ATTESTATION_KEY_LEN,
        "a Falcon-1024 public key is {ATTESTATION_KEY_LEN} bytes, got {}",
        public_key.len()
    );
    let mut signing_key =
        SigningKey1024::decode(secret_key).context("invalid Falcon-1024 secret key")?;
    let new_hash = module_hash(wasm_module);
    let digest = signed_message(version, &new_hash, previous_hash.as_ref());
    let mut signature = vec![0u8; signature_size(FN_DSA_LOGN_1024)];
    signing_key.sign(rng, &DOMAIN_NONE, &HASH_ID_RAW, &digest, &mut signature);
    ensure!(
        verify_deploy(
            SignatureScheme::Fn_Dsa_1024_V0_4_0,
            public_key,
            &digest,
            &signature
        ),
        "secret_key does not match public_key"
    );
    let vk = updatable_vk(SignatureScheme::Fn_Dsa_1024_V0_4_0, public_key);
    Ok((
        vk,
        Signed {
            version,
            signature_scheme: SignatureScheme::Fn_Dsa_1024_V0_4_0,
            public_key: ByteBuf::from(public_key.to_vec()),
            previous_hash: previous_hash.map(|h| ByteBuf::from(h.to_vec())),
            signature: ByteBuf::from(signature),
        },
    ))
}

fn generate_developer_key() -> Result<DeveloperKey> {
    let (secret_key, public_key) = keygen_falcon_1024(&mut charms::utils::os_rng()?);
    Ok(DeveloperKey {
        scheme: SignatureScheme::Fn_Dsa_1024_V0_4_0,
        public_key: hex::encode(&public_key),
        secret_key: hex::encode(&secret_key),
        vk: hex::encode(updatable_vk(
            SignatureScheme::Fn_Dsa_1024_V0_4_0,
            &public_key,
        )),
    })
}

#[cfg(test)]
fn write_test_developer_key(out: &Path) -> Result<()> {
    if let Some(parent) = out.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    let key = generate_developer_key()?;
    fs::write(out, serde_json::to_string_pretty(&key)?)?;
    Ok(())
}

/// The VK of the module deployed under `pubkey`, or of the immutable module `wasm`.
pub fn vk(pubkey: Option<&Path>, wasm: Option<&Path>) -> Result<[u8; 32]> {
    match (pubkey, wasm) {
        (Some(pubkey), None) => Ok(updatable_vk(
            SignatureScheme::Fn_Dsa_1024_V0_4_0,
            &read_public_key(pubkey)?,
        )),
        (None, Some(wasm)) => Ok(module_hash(&read_wasm(wasm)?)),
        _ => bail!("pass exactly one of --pubkey or --wasm"),
    }
}

/// Writes the Candid `DeployRequest` for `wasm` offline and returns its VK. Without `key` the
/// module is immutable. The VK and signature cover the decompressed module; the request carries
/// it gzipped when that is smaller. A request over [`MAX_INGRESS_ARG_BYTES`] needs
/// `allow_oversized`.
#[allow(clippy::too_many_arguments)]
pub fn sign_deploy(
    wasm: &Path,
    key: Option<&Path>,
    version: Option<u32>,
    previous_wasm: Option<&Path>,
    previous_hash: Option<&str>,
    out: &Path,
    pubkey_out: Option<&Path>,
    allow_oversized: bool,
) -> Result<[u8; 32]> {
    let mut protected: Vec<(&str, &Path)> = vec![("--wasm", wasm)];
    if let Some(prev) = previous_wasm {
        protected.push(("--previous-wasm", prev));
    }
    if let Some(key_path) = key {
        protected.push(("--key", key_path));
    }
    check_output_paths(out, pubkey_out, &protected)?;

    let wasm_module = read_wasm(wasm)?;
    ensure!(
        wasm_module.len() <= MAX_DECOMPRESSED_WASM_BYTES,
        "{} is {} bytes: teeVM deploys modules of at most {MAX_DECOMPRESSED_WASM_BYTES} bytes \
         (10 MiB) decompressed",
        wasm.display(),
        wasm_module.len()
    );
    let (vk, signed, public_key) = match key {
        None => {
            ensure!(
                version.is_none()
                    && previous_wasm.is_none()
                    && previous_hash.is_none()
                    && pubkey_out.is_none(),
                "--version, --previous-wasm, --previous-hash and --pubkey-out need --key or \
                 --remote-signer: an immutable deploy is unsigned"
            );
            (module_hash(&wasm_module), None, None)
        }
        Some(key) => {
            let key = read_key(key)?;
            let version = version.context("--version is required with --key")?;
            let previous_hash = resolve_previous_hash(previous_wasm, previous_hash)?;
            let secret_key =
                Zeroizing::new(hex::decode(&key.secret_key).context("secret_key is not hex")?);
            let public_key = hex::decode(&key.public_key).context("public_key is not hex")?;
            let (vk, signed) = sign_updatable_deploy(
                &secret_key,
                &public_key,
                version,
                &wasm_module,
                previous_hash,
                &mut charms::utils::os_rng()?,
            )?;
            (vk, Some(signed), Some(public_key))
        }
    };
    let request = DeployRequest {
        wasm_module: ByteBuf::from(smaller_encoding(wasm_module)?),
        vk: ByteBuf::from(vk.to_vec()),
        signed,
    };
    let encoded = candid::encode_one(&request)?;
    check_ingress_size(encoded.len(), allow_oversized)?;
    fs::write(charms::utils::open_path(out), encoded)
        .with_context(|| format!("failed to write {}", out.display()))?;
    if let (Some(pubkey_path), Some(pk)) = (pubkey_out, public_key.as_deref()) {
        write_public_key_hex(pubkey_path, pk)?;
    }
    Ok(vk)
}

/// Validates Wasm, identifier, version, previous hash, and the full Candid-encoded deploy size
/// using [`encoded_signed_deploy_len`] before calling the paid remote signer canister.
pub fn prepare_remote_sign_deploy(
    wasm: &Path,
    identifier: &SignerIdentifier,
    version: u32,
    previous_wasm: Option<&Path>,
    previous_hash: Option<&str>,
    allow_oversized: bool,
) -> Result<PreparedRemoteDeploy> {
    ensure!(version >= 1, "deploy version must be at least 1");
    let identifier = identifier.to_bytes()?;
    let wasm_module = read_wasm(wasm)?;
    ensure!(
        wasm_module.len() <= MAX_DECOMPRESSED_WASM_BYTES,
        "{} is {} bytes: teeVM deploys modules of at most {MAX_DECOMPRESSED_WASM_BYTES} bytes \
         (10 MiB) decompressed",
        wasm.display(),
        wasm_module.len()
    );
    let previous_hash = resolve_previous_hash(previous_wasm, previous_hash)?;
    let (_decompressed, wire) =
        prepare_wire_wasm(&wasm_module).map_err(|e| anyhow!("{}: {e}", wasm.display()))?;
    let encoded_len = encoded_signed_deploy_len(
        &wire,
        version,
        SignatureScheme::Fn_Dsa_1024_V0_4_0,
        previous_hash,
    )
    .map_err(|e| anyhow!("failed to compute Candid deploy size: {e}"))?;
    check_ingress_size(encoded_len, allow_oversized)?;
    Ok(PreparedRemoteDeploy {
        wasm_module,
        identifier,
        version,
        previous_hash,
        encoded_len,
    })
}

/// Locally verifies a remote signer [`BuiltDeploy`] using [`teevm_core::verify_deploy`] and
/// confirms its `version`, `previous_hash`, `public_key`, and `vk`.
pub fn verify_remote_deploy(
    wasm_module: &[u8],
    version: u32,
    previous_hash: Option<[u8; 32]>,
    built: &BuiltDeploy,
) -> Result<([u8; 32], Vec<u8>)> {
    let signed = built
        .request()
        .signed
        .as_ref()
        .context("remote signer returned an unsigned deploy request")?;
    ensure!(
        signed.signature_scheme == SignatureScheme::Fn_Dsa_1024_V0_4_0,
        "remote signer returned unexpected signature scheme {}",
        signed.signature_scheme.id()
    );
    ensure!(
        signed.version == version,
        "remote signer returned version {}, expected {version}",
        signed.version
    );
    let returned_prev = signed
        .previous_hash
        .as_ref()
        .map(|bytes| {
            <[u8; 32]>::try_from(bytes.as_slice())
                .map_err(|_| anyhow!("remote signer returned malformed previous_hash"))
        })
        .transpose()?;
    ensure!(
        returned_prev == previous_hash,
        "remote signer returned mismatched previous_hash"
    );
    ensure!(
        signed.public_key.len() == ATTESTATION_KEY_LEN
            && public_key_decodes(SignatureScheme::Fn_Dsa_1024_V0_4_0, &signed.public_key),
        "remote signer returned invalid Falcon-1024 public key ({} bytes)",
        signed.public_key.len()
    );
    let new_hash = module_hash(wasm_module);
    let digest = signed_message(version, &new_hash, previous_hash.as_ref());
    ensure!(
        verify_deploy(
            SignatureScheme::Fn_Dsa_1024_V0_4_0,
            &signed.public_key,
            &digest,
            &signed.signature,
        ),
        "remote signer returned an invalid Falcon-1024 deploy signature"
    );
    let vk = updatable_vk(SignatureScheme::Fn_Dsa_1024_V0_4_0, &signed.public_key);
    ensure!(
        vk == *built.vk().as_bytes() && built.request().vk.as_slice() == vk.as_slice(),
        "remote signer deploy VK does not match returned public_key"
    );
    Ok((vk, signed.public_key.to_vec()))
}

/// Signs an updatable deploy via the remote signer canister in a single `sign_program` call,
/// verifies the returned `public_key` and `signature` locally with [`verify_deploy`], writes
/// the Candid `DeployRequest` to `out`, and optionally saves the hex `public_key` to `pubkey_out`.
#[allow(clippy::too_many_arguments)]
pub async fn sign_deploy_remote<S: RemoteSigner>(
    signer: &S,
    wasm: &Path,
    identifier: &SignerIdentifier,
    version: u32,
    previous_wasm: Option<&Path>,
    previous_hash: Option<&str>,
    out: &Path,
    pubkey_out: Option<&Path>,
    allow_oversized: bool,
    protected_inputs: &[(&str, &Path)],
) -> Result<SignedDeployResult> {
    let mut protected: Vec<(&str, &Path)> = vec![("--wasm", wasm)];
    if let Some(prev) = previous_wasm {
        protected.push(("--previous-wasm", prev));
    }
    protected.extend_from_slice(protected_inputs);
    check_output_paths(out, pubkey_out, &protected)?;

    let prepared = prepare_remote_sign_deploy(
        wasm,
        identifier,
        version,
        previous_wasm,
        previous_hash,
        allow_oversized,
    )?;

    let built = signer
        .sign_program(
            &prepared.wasm_module,
            &prepared.identifier,
            prepared.version,
            prepared.previous_hash,
        )
        .await?;

    let (vk, public_key) = verify_remote_deploy(
        &prepared.wasm_module,
        prepared.version,
        prepared.previous_hash,
        &built,
    )?;

    let encoded = built
        .encode_candid()
        .map_err(|e| anyhow!("failed to encode Candid DeployRequest: {e}"))?;
    check_ingress_size(encoded.len(), allow_oversized)?;

    fs::write(charms::utils::open_path(out), encoded)
        .with_context(|| format!("failed to write {}", out.display()))?;
    if let Some(pubkey_path) = pubkey_out {
        write_public_key_hex(pubkey_path, &public_key)?;
    }
    Ok(SignedDeployResult {
        vk,
        public_key: Some(public_key),
    })
}

/// Fetches the Falcon-1024 verifying key for `(caller, identifier)` from the remote signer,
/// validates it, optionally writes it as lowercase hex to `out`, and returns `(public_key, vk)`.
pub async fn signer_public_key<S: RemoteSigner>(
    signer: &S,
    identifier: &SignerIdentifier,
    out: Option<&Path>,
    protected_inputs: &[(&str, &Path)],
) -> Result<(Vec<u8>, [u8; 32])> {
    let id = identifier.to_bytes()?;
    if let Some(out_path) = out {
        check_single_output_path("--out", out_path, protected_inputs)?;
    }
    let public_key = signer.fn_dsa_public_key(&id).await?;
    ensure!(
        public_key.len() == ATTESTATION_KEY_LEN
            && public_key_decodes(SignatureScheme::Fn_Dsa_1024_V0_4_0, &public_key),
        "remote signer returned invalid Falcon-1024 public key ({} bytes)",
        public_key.len()
    );
    let vk = updatable_vk(SignatureScheme::Fn_Dsa_1024_V0_4_0, &public_key);
    if let Some(out_path) = out {
        write_public_key_hex(out_path, &public_key)?;
    }
    Ok((public_key, vk))
}

/// Signs a 32-byte hex digest with Falcon-1024 via the remote signer and verifies the returned
/// `(public_key, signature)` locally with [`verify_deploy`].
pub async fn signer_sign<S: RemoteSigner>(
    signer: &S,
    identifier: &SignerIdentifier,
    digest_hex: &str,
) -> Result<SignerSignOutput> {
    let id = identifier.to_bytes()?;
    let digest = parse_hash(digest_hex, "--digest")?;
    let signed = signer.sign_fn_dsa(&id, &digest).await?;
    ensure!(
        signed.public_key.len() == ATTESTATION_KEY_LEN
            && public_key_decodes(SignatureScheme::Fn_Dsa_1024_V0_4_0, &signed.public_key),
        "remote signer returned invalid Falcon-1024 public key ({} bytes)",
        signed.public_key.len()
    );
    ensure!(
        verify_deploy(
            SignatureScheme::Fn_Dsa_1024_V0_4_0,
            &signed.public_key,
            &digest,
            &signed.signature,
        ),
        "remote signer returned an invalid Falcon-1024 signature"
    );
    let vk = updatable_vk(SignatureScheme::Fn_Dsa_1024_V0_4_0, &signed.public_key);
    Ok(SignerSignOutput {
        public_key: hex::encode(&signed.public_key),
        signature: hex::encode(&signed.signature),
        vk: hex::encode(vk),
    })
}

fn check_ingress_size(len: usize, allow_oversized: bool) -> Result<()> {
    ensure!(
        allow_oversized || len <= MAX_INGRESS_ARG_BYTES,
        "the deploy request is {len} bytes, over the {MAX_INGRESS_ARG_BYTES}-byte ICP ingress \
         argument budget ({MAX_INGRESS_BYTES}-byte (2 MiB) ICP ingress limit with 4 KiB reserved \
         for the call envelope) even with the module gzipped. Pass --allow-oversized to write it \
         for a canister that relays it to teeVM by inter-canister call"
    );
    Ok(())
}

fn write_public_key_hex(path: &Path, public_key: &[u8]) -> Result<()> {
    fs::write(
        charms::utils::open_path(path),
        format!("{}\n", hex::encode(public_key)),
    )
    .with_context(|| format!("failed to write {}", path.display()))
}

fn check_output_paths(
    out: &Path,
    pubkey_out: Option<&Path>,
    protected_inputs: &[(&str, &Path)],
) -> Result<()> {
    check_single_output_path("--out", out, protected_inputs)?;
    if let Some(pk_out) = pubkey_out {
        check_single_output_path("--pubkey-out", pk_out, protected_inputs)?;
        ensure!(
            !paths_match(out, pk_out),
            "--out and --pubkey-out must not refer to the same path ({})",
            out.display()
        );
    }
    Ok(())
}

fn check_single_output_path(
    flag: &str,
    out: &Path,
    protected_inputs: &[(&str, &Path)],
) -> Result<()> {
    let resolved = charms::utils::open_path(out);
    let looks_like_dir = out.file_name().is_none()
        || out
            .to_str()
            .is_some_and(|s| s.ends_with('/') || s.ends_with(std::path::MAIN_SEPARATOR));
    if looks_like_dir || fs::metadata(&resolved).is_ok_and(|meta| meta.is_dir()) {
        bail!(
            "{flag} ({}) is a directory; pass a file path",
            out.display()
        );
    }
    if let Some(parent) = resolved.parent().filter(|p| !p.as_os_str().is_empty()) {
        let meta = fs::metadata(parent).with_context(|| {
            format!(
                "{flag} parent directory {} does not exist",
                parent.display()
            )
        })?;
        ensure!(
            meta.is_dir(),
            "{flag} parent {} is not a directory",
            parent.display()
        );
    }
    for (input_flag, input_path) in protected_inputs {
        ensure!(
            !paths_match(out, input_path),
            "{flag} ({}) would overwrite {input_flag} ({})",
            out.display(),
            input_path.display()
        );
    }
    Ok(())
}

fn normalize_resolved_path(resolved: &Path) -> PathBuf {
    let abs = if resolved.is_absolute() {
        resolved.to_path_buf()
    } else {
        let base = std::env::var_os("CHARMS_CWD")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| std::env::current_dir().ok());
        match base {
            Some(cwd) => cwd.join(resolved),
            None => resolved.to_path_buf(),
        }
    };
    let mut normalized = PathBuf::new();
    for component in abs.components() {
        match component {
            Component::Prefix(prefix) => normalized.push(prefix.as_os_str()),
            Component::RootDir => normalized.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            Component::Normal(part) => {
                let next = normalized.join(part);
                normalized = fs::canonicalize(&next).unwrap_or(next);
            }
        }
    }
    normalized
}

#[cfg(unix)]
fn same_existing_file(a: &Path, b: &Path) -> bool {
    let (Ok(meta_a), Ok(meta_b)) = (fs::metadata(a), fs::metadata(b)) else {
        return false;
    };
    meta_a.dev() == meta_b.dev() && meta_a.ino() == meta_b.ino()
}

#[cfg(not(unix))]
fn same_existing_file(_a: &Path, _b: &Path) -> bool {
    false
}

fn paths_match(a: &Path, b: &Path) -> bool {
    let resolved_a = charms::utils::open_path(a);
    let resolved_b = charms::utils::open_path(b);
    normalize_resolved_path(&resolved_a) == normalize_resolved_path(&resolved_b)
        || same_existing_file(&resolved_a, &resolved_b)
}

fn resolve_previous_hash(
    previous_wasm: Option<&Path>,
    previous_hash: Option<&str>,
) -> Result<Option<[u8; 32]>> {
    match (previous_wasm, previous_hash) {
        (Some(_), Some(_)) => bail!("pass one of --previous-wasm or --previous-hash"),
        (Some(path), None) => Ok(Some(module_hash(&read_wasm(path)?))),
        (None, Some(hash)) => Ok(Some(parse_hash(hash, "--previous-hash")?)),
        (None, None) => Ok(None),
    }
}

/// `wasm_module` gzipped, or as is when gzip does not make it smaller.
fn smaller_encoding(wasm_module: Vec<u8>) -> Result<Vec<u8>> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(&wasm_module)?;
    let gzipped = encoder.finish()?;
    Ok(match gzipped.len() < wasm_module.len() {
        true => gzipped,
        false => wasm_module,
    })
}

fn read_wasm(path: &Path) -> Result<Vec<u8>> {
    let wasm = fs::read(charms::utils::open_path(path))
        .with_context(|| format!("failed to read {}", path.display()))?;
    ensure!(
        wasm.starts_with(WASM_MAGIC),
        "{} is not a decompressed Wasm module",
        path.display()
    );
    Ok(wasm)
}

fn read_key(path: &Path) -> Result<DeveloperKey> {
    let key: DeveloperKey = serde_json::from_slice(
        &fs::read(charms::utils::open_path(path))
            .with_context(|| format!("failed to read {}", path.display()))?,
    )
    .with_context(|| format!("{} is not a teeVM developer key", path.display()))?;
    ensure!(
        key.scheme == SignatureScheme::Fn_Dsa_1024_V0_4_0,
        "teeVM developer keys are {}",
        SignatureScheme::Fn_Dsa_1024_V0_4_0.id()
    );
    Ok(key)
}

/// A developer key file or a hex Falcon-1024 public key.
fn read_public_key(path: &Path) -> Result<Vec<u8>> {
    let text = fs::read_to_string(charms::utils::open_path(path))
        .with_context(|| format!("failed to read {}", path.display()))?;
    let hex_key = match serde_json::from_str::<DeveloperKey>(&text) {
        Ok(key) => key.public_key,
        Err(_) => text.trim().to_string(),
    };
    let public_key = hex::decode(&hex_key)
        .map_err(|_| anyhow!("{} holds no hex Falcon-1024 public key", path.display()))?;
    ensure!(
        public_key.len() == ATTESTATION_KEY_LEN,
        "a Falcon-1024 public key is {ATTESTATION_KEY_LEN} bytes, got {}",
        public_key.len()
    );
    Ok(public_key)
}

fn parse_hash(text: &str, flag: &str) -> Result<[u8; 32]> {
    let text = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .unwrap_or(text);
    hex::decode(text)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .with_context(|| format!("{flag} must be 32 hex bytes"))
}

pub(crate) fn default_out(wasm: &Path) -> PathBuf {
    wasm.with_extension("deploy.bin")
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::secp256k1::rand::{RngCore, SeedableRng, rngs::StdRng};
    use candid::{CandidType, Principal, decode_args, encode_args};
    use std::{
        io::Read,
        sync::{Arc, Mutex},
    };
    use teevm_core::{TransportError, mainnet_signer};

    fn temp_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("charms-cli-teevm-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn module(byte: u8) -> Vec<u8> {
        [WASM_MAGIC, &[1, 0, 0, 0, byte]].concat()
    }

    fn assert_valid_signed_deploy(
        signed: &Signed,
        expected_vk: &[u8; 32],
        new_hash: &[u8; 32],
        expected_previous_hash: Option<&[u8; 32]>,
    ) {
        assert_eq!(
            updatable_vk(signed.signature_scheme, &signed.public_key),
            *expected_vk
        );
        let prev = signed
            .previous_hash
            .as_ref()
            .map(|h| <[u8; 32]>::try_from(h.as_slice()).unwrap());
        assert_eq!(prev.as_ref(), expected_previous_hash);
        let digest = signed_message(signed.version, new_hash, prev.as_ref());
        assert!(verify_deploy(
            signed.signature_scheme,
            &signed.public_key,
            &digest,
            &signed.signature,
        ));
    }

    #[derive(CandidType, Deserialize)]
    enum MockSignerScheme {
        #[serde(rename = "fn-dsa-1024-v0-4-0")]
        FnDsa1024V040,
        #[serde(rename = "schnorr-secp256k1")]
        SchnorrSecp256k1,
    }

    #[derive(CandidType, Deserialize)]
    struct MockSignArgs {
        scheme: MockSignerScheme,
        identifier: ByteBuf,
        digest: ByteBuf,
    }

    #[derive(CandidType, Deserialize)]
    struct MockSignResult {
        public_key: ByteBuf,
        signature: ByteBuf,
    }

    #[derive(Clone, Copy)]
    enum MockFault {
        None,
        CorruptSignature,
        WrongPublicKey,
        InvalidPublicKeyLength,
    }

    struct MockSignerTransport {
        caller: Principal,
        secret_key: Zeroizing<Vec<u8>>,
        public_key: Vec<u8>,
        other_public_key: Vec<u8>,
        fault: MockFault,
        calls: Arc<Mutex<Vec<(Principal, String)>>>,
    }

    impl MockSignerTransport {
        fn new(seed: u64, fault: MockFault) -> Self {
            let mut rng = StdRng::seed_from_u64(seed);
            let (secret_key, public_key) = keygen_falcon_1024(&mut rng);
            let (_, other_public_key) = keygen_falcon_1024(&mut rng);
            Self {
                caller: Principal::from_slice(&[1, 2, 3, 4]),
                secret_key,
                public_key,
                other_public_key,
                fault,
                calls: Arc::new(Mutex::new(Vec::new())),
            }
        }

        fn vk(&self) -> [u8; 32] {
            updatable_vk(SignatureScheme::Fn_Dsa_1024_V0_4_0, &self.public_key)
        }
    }

    impl Transport for MockSignerTransport {
        fn caller(&self) -> Principal {
            self.caller
        }

        async fn query(
            &self,
            _canister: Principal,
            _method: &str,
            _args: &[u8],
        ) -> std::result::Result<Vec<u8>, TransportError> {
            Err(TransportError::new("unexpected query call"))
        }

        async fn update(
            &self,
            canister: Principal,
            method: &str,
            args: &[u8],
        ) -> std::result::Result<Vec<u8>, TransportError> {
            self.calls.lock().unwrap().push((canister, method.into()));
            match method {
                "fn_dsa_public_key" => {
                    let (_id,): (ByteBuf,) = decode_args(args)
                        .map_err(|e| TransportError::new(format!("decode: {e}")))?;
                    let pk = match self.fault {
                        MockFault::InvalidPublicKeyLength => vec![0u8; 32],
                        _ => self.public_key.clone(),
                    };
                    encode_args((ByteBuf::from(pk),))
                        .map_err(|e| TransportError::new(format!("encode: {e}")))
                }
                "sign" => {
                    let (req,): (MockSignArgs,) = decode_args(args)
                        .map_err(|e| TransportError::new(format!("decode: {e}")))?;
                    assert!(matches!(req.scheme, MockSignerScheme::FnDsa1024V040));
                    let mut sk = SigningKey1024::decode(&self.secret_key).unwrap();
                    let mut sig = vec![0u8; signature_size(FN_DSA_LOGN_1024)];
                    let mut rng = StdRng::seed_from_u64(42);
                    sk.sign(&mut rng, &DOMAIN_NONE, &HASH_ID_RAW, &req.digest, &mut sig);
                    let pk = match self.fault {
                        MockFault::None => self.public_key.clone(),
                        MockFault::CorruptSignature => {
                            sig[10] ^= 0xff;
                            self.public_key.clone()
                        }
                        MockFault::WrongPublicKey => self.other_public_key.clone(),
                        MockFault::InvalidPublicKeyLength => vec![0u8; 32],
                    };
                    let res = MockSignResult {
                        public_key: ByteBuf::from(pk),
                        signature: ByteBuf::from(sig),
                    };
                    encode_args((res,)).map_err(|e| TransportError::new(format!("encode: {e}")))
                }
                other => Err(TransportError::new(format!("unexpected method {other}"))),
            }
        }
    }

    #[test]
    fn a_signed_deploy_verifies_at_the_key_vk_and_chains_to_the_previous_module() {
        let dir = temp_dir("signed");
        let key = dir.join("keys/cardano.json");
        write_test_developer_key(&key).unwrap();
        let key_vk = vk(Some(&key), None).unwrap();
        let written: DeveloperKey = serde_json::from_slice(&fs::read(&key).unwrap()).unwrap();
        assert_eq!(written.vk, hex::encode(key_vk));

        let (v1, v2) = (dir.join("v1.wasm"), dir.join("v2.wasm"));
        fs::write(&v1, module(1)).unwrap();
        fs::write(&v2, module(2)).unwrap();
        let out = default_out(&v2);
        let pub_out = dir.join("cardano.pub");
        let deployed_vk = sign_deploy(
            &v2,
            Some(&key),
            Some(2),
            Some(&v1),
            None,
            &out,
            Some(&pub_out),
            false,
        )
        .unwrap();
        assert_eq!(deployed_vk, key_vk);
        assert_eq!(vk(Some(&pub_out), None).unwrap(), key_vk);

        let request: DeployRequest = candid::decode_one(&fs::read(&out).unwrap()).unwrap();
        assert_eq!(request.vk.as_slice(), key_vk.as_slice());
        assert_eq!(request.wasm_module.as_slice(), module(2).as_slice());
        let signed = request.signed.unwrap();
        assert_valid_signed_deploy(
            &signed,
            &key_vk,
            &module_hash(&module(2)),
            Some(&module_hash(&module(1))),
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn an_unsigned_deploy_is_immutable() {
        let dir = temp_dir("immutable");
        let wasm = dir.join("spell-checker.wasm");
        fs::write(&wasm, module(7)).unwrap();
        let out = dir.join("spell-checker.deploy.bin");
        let deployed_vk = sign_deploy(&wasm, None, None, None, None, &out, None, false).unwrap();
        assert_eq!(deployed_vk, module_hash(&module(7)));
        assert_eq!(vk(None, Some(&wasm)).unwrap(), deployed_vk);
        let request: DeployRequest = candid::decode_one(&fs::read(&out).unwrap()).unwrap();
        assert!(request.signed.is_none());
        assert_eq!(
            sign_deploy(&wasm, None, Some(1), None, None, &out, None, false)
                .unwrap_err()
                .to_string(),
            "--version, --previous-wasm, --previous-hash and --pubkey-out need --key or \
             --remote-signer: an immutable deploy is unsigned"
        );
        fs::write(&wasm, b"\x1f\x8bgzip").unwrap();
        assert!(vk(None, Some(&wasm)).is_err());
        let _ = fs::remove_dir_all(dir);
    }

    fn padded_module(len: usize, fill: impl FnOnce(&mut [u8])) -> Vec<u8> {
        let mut wasm = vec![0; len];
        fill(&mut wasm);
        wasm[..WASM_MAGIC.len()].copy_from_slice(WASM_MAGIC);
        wasm
    }

    fn gunzip(bytes: &[u8]) -> Vec<u8> {
        let mut out = vec![];
        flate2::read::GzDecoder::new(bytes)
            .read_to_end(&mut out)
            .unwrap();
        out
    }

    #[test]
    fn a_compressible_module_is_deployed_gzipped_and_signed_decompressed() {
        let dir = temp_dir("gzipped");
        let key = dir.join("key.json");
        write_test_developer_key(&key).unwrap();
        let wasm = dir.join("big.wasm");
        let module = padded_module(3 * MAX_INGRESS_BYTES, |_| {});
        fs::write(&wasm, &module).unwrap();
        let out = dir.join("big.deploy.bin");

        let deployed_vk =
            sign_deploy(&wasm, Some(&key), Some(1), None, None, &out, None, false).unwrap();

        let request: DeployRequest = candid::decode_one(&fs::read(&out).unwrap()).unwrap();
        assert!(request.wasm_module.starts_with(&[0x1f, 0x8b]));
        assert!(request.wasm_module.len() < MAX_INGRESS_BYTES);
        assert_eq!(gunzip(&request.wasm_module), module);
        assert_valid_signed_deploy(
            &request.signed.unwrap(),
            &deployed_vk,
            &module_hash(&module),
            None,
        );

        let immutable_out = dir.join("immutable.deploy.bin");
        let immutable =
            sign_deploy(&wasm, None, None, None, None, &immutable_out, None, false).unwrap();
        assert_eq!(immutable, module_hash(&module));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn an_incompressible_module_over_the_ingress_limit_needs_allow_oversized() {
        let dir = temp_dir("oversized");
        let wasm = dir.join("random.wasm");
        let module = padded_module(MAX_INGRESS_BYTES + 1024, |bytes| {
            StdRng::seed_from_u64(8).fill_bytes(bytes)
        });
        fs::write(&wasm, &module).unwrap();
        let out = dir.join("random.deploy.bin");

        let err = sign_deploy(&wasm, None, None, None, None, &out, None, false).unwrap_err();
        let text = err.to_string();
        assert!(text.contains("2 MiB) ICP ingress limit"), "{text}");
        assert!(text.contains("--allow-oversized"), "{text}");
        assert!(!out.exists());

        sign_deploy(&wasm, None, None, None, None, &out, None, true).unwrap();
        let request: DeployRequest = candid::decode_one(&fs::read(&out).unwrap()).unwrap();
        assert_eq!(request.wasm_module.as_slice(), module.as_slice());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn a_module_over_10_mib_decompressed_is_refused() {
        let dir = temp_dir("too-big");
        let wasm = dir.join("huge.wasm");
        fs::write(
            &wasm,
            padded_module(MAX_DECOMPRESSED_WASM_BYTES + 1, |_| {}),
        )
        .unwrap();
        let err =
            sign_deploy(&wasm, None, None, None, None, &dir.join("out"), None, true).unwrap_err();
        assert!(err.to_string().contains("at most 10485760 bytes"), "{err}");
        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn remote_sign_uses_one_sign_call_verifies_and_writes_pubkey_for_vk() {
        let dir = temp_dir("remote-sign");
        let (v1, v2) = (dir.join("cardano-v1.wasm"), dir.join("cardano-v2.wasm"));
        fs::write(&v1, module(10)).unwrap();
        fs::write(&v2, module(11)).unwrap();
        let out = dir.join("cardano-v2.deploy.bin");
        let pub_out = dir.join("cardano.pub");

        let transport = MockSignerTransport::new(7, MockFault::None);
        let expected_vk = transport.vk();
        let calls = transport.calls.clone();
        let client = SignerClient::new(transport, mainnet_signer());

        let result = sign_deploy_remote(
            &client,
            &v2,
            &SignerIdentifier::Text("charms/v16/cardano".into()),
            2,
            Some(&v1),
            None,
            &out,
            Some(&pub_out),
            false,
            &[],
        )
        .await
        .unwrap();

        assert_eq!(result.vk, expected_vk);
        assert_eq!(
            calls
                .lock()
                .unwrap()
                .iter()
                .map(|(_, m)| m.as_str())
                .collect::<Vec<_>>(),
            vec!["sign"],
            "must make exactly one sign call and no extra fn_dsa_public_key call"
        );

        let request: DeployRequest = candid::decode_one(&fs::read(&out).unwrap()).unwrap();
        assert_eq!(request.vk.as_slice(), expected_vk.as_slice());
        let signed = request.signed.unwrap();
        assert_valid_signed_deploy(
            &signed,
            &expected_vk,
            &module_hash(&module(11)),
            Some(&module_hash(&module(10))),
        );
        assert_eq!(vk(Some(&pub_out), None).unwrap(), expected_vk);
        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn remote_sign_rejects_oversized_deploy_before_calling_paid_signer() {
        let dir = temp_dir("remote-oversized");
        let wasm = dir.join("near-limit.wasm");
        // Raw Wasm under MAX_INGRESS_ARG_BYTES alone, but Candid + Signed (1793-byte pk + 1280-byte sig)
        // pushes the full DeployRequest over MAX_INGRESS_ARG_BYTES.
        let module = padded_module(MAX_INGRESS_ARG_BYTES - 1024, |bytes| {
            StdRng::seed_from_u64(19).fill_bytes(bytes)
        });
        fs::write(&wasm, &module).unwrap();
        let out = dir.join("near-limit.deploy.bin");

        let transport = MockSignerTransport::new(9, MockFault::None);
        let calls = transport.calls.clone();
        let client = SignerClient::new(transport, mainnet_signer());

        let err = sign_deploy_remote(
            &client,
            &wasm,
            &SignerIdentifier::Text("charms/v16/scrolls_bitcoin".into()),
            1,
            None,
            None,
            &out,
            None,
            false,
            &[],
        )
        .await
        .unwrap_err();
        let text = err.to_string();
        assert!(text.contains("ICP ingress"), "{text}");
        assert!(text.contains("--allow-oversized"), "{text}");
        assert!(
            calls.lock().unwrap().is_empty(),
            "paid signer must not be called when encoded_signed_deploy_len exceeds ingress budget"
        );
        assert!(!out.exists());

        sign_deploy_remote(
            &client,
            &wasm,
            &SignerIdentifier::Text("charms/v16/scrolls_bitcoin".into()),
            1,
            None,
            None,
            &out,
            None,
            true,
            &[],
        )
        .await
        .unwrap();
        assert_eq!(calls.lock().unwrap().len(), 1);
        assert!(out.exists());
        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn remote_sign_rejects_corrupt_signature_or_wrong_public_key() {
        let dir = temp_dir("remote-faults");
        let wasm = dir.join("guest.wasm");
        fs::write(&wasm, module(3)).unwrap();

        for (name, fault) in [
            ("corrupt-sig", MockFault::CorruptSignature),
            ("wrong-pk", MockFault::WrongPublicKey),
            ("bad-pk-len", MockFault::InvalidPublicKeyLength),
        ] {
            let out = dir.join(format!("{name}.deploy.bin"));
            let pub_out = dir.join(format!("{name}.pub"));
            let client = SignerClient::new(MockSignerTransport::new(11, fault), mainnet_signer());
            let err = sign_deploy_remote(
                &client,
                &wasm,
                &SignerIdentifier::Hex("deadbeef".into()),
                1,
                None,
                None,
                &out,
                Some(&pub_out),
                false,
                &[],
            )
            .await
            .unwrap_err();
            assert!(!out.exists(), "{name} wrote deploy output on error: {err}");
            assert!(!pub_out.exists(), "{name} wrote pubkey on error: {err}");
        }
        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn signer_public_key_and_signer_sign_verify_responses_and_reject_forgeries() {
        let dir = temp_dir("signer-cmds");
        let pub_out = dir.join("meta.pub");
        let id = SignerIdentifier::Text("charms/v16/metadata".into());

        let transport = MockSignerTransport::new(15, MockFault::None);
        let expected_vk = transport.vk();
        let expected_pk = transport.public_key.clone();
        let client = SignerClient::new(transport, mainnet_signer());

        let (pk, derived_vk) = signer_public_key(&client, &id, Some(&pub_out), &[])
            .await
            .unwrap();
        assert_eq!(pk, expected_pk);
        assert_eq!(derived_vk, expected_vk);
        assert_eq!(vk(Some(&pub_out), None).unwrap(), expected_vk);

        let digest_hex = "ab".repeat(32);
        let signed = signer_sign(&client, &id, &digest_hex).await.unwrap();
        assert_eq!(signed.public_key, hex::encode(&expected_pk));
        assert_eq!(signed.vk, hex::encode(expected_vk));
        assert!(verify_deploy(
            SignatureScheme::Fn_Dsa_1024_V0_4_0,
            &hex::decode(&signed.public_key).unwrap(),
            &[0xab; 32],
            &hex::decode(&signed.signature).unwrap(),
        ));

        let forged_client = SignerClient::new(
            MockSignerTransport::new(15, MockFault::CorruptSignature),
            mainnet_signer(),
        );
        assert!(signer_sign(&forged_client, &id, &digest_hex).await.is_err());

        let bad_pk_client = SignerClient::new(
            MockSignerTransport::new(15, MockFault::InvalidPublicKeyLength),
            mainnet_signer(),
        );
        assert!(
            signer_public_key(&bad_pk_client, &id, None, &[])
                .await
                .is_err()
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn remote_sign_rejects_oversized_identifier_and_output_collisions_before_calling_signer()
    {
        let dir = temp_dir("remote-guards");
        let wasm = dir.join("guest.wasm");
        let id_pem = dir.join("id.pem");
        fs::write(&wasm, module(4)).unwrap();
        fs::write(&id_pem, "pem").unwrap();

        let transport = MockSignerTransport::new(21, MockFault::None);
        let calls = transport.calls.clone();
        let client = SignerClient::new(transport, mainnet_signer());

        let too_long = "a".repeat(SIGNER_MAX_IDENTIFIER_LEN + 1);
        let err = sign_deploy_remote(
            &client,
            &wasm,
            &SignerIdentifier::Text(too_long),
            1,
            None,
            None,
            &dir.join("out.deploy.bin"),
            None,
            false,
            &[],
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("at most 128 bytes"), "{err}");

        let err = sign_deploy_remote(
            &client,
            &wasm,
            &SignerIdentifier::Text("charms/v16/cardano".into()),
            1,
            None,
            None,
            &wasm,
            None,
            false,
            &[("--identity", &id_pem)],
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("would overwrite --wasm"), "{err}");

        let err = sign_deploy_remote(
            &client,
            &wasm,
            &SignerIdentifier::Text("charms/v16/cardano".into()),
            1,
            None,
            None,
            &dir.join("out.deploy.bin"),
            Some(&id_pem),
            false,
            &[("--identity", &id_pem)],
        )
        .await
        .unwrap_err();
        assert!(
            err.to_string().contains("would overwrite --identity"),
            "{err}"
        );
        assert!(calls.lock().unwrap().is_empty());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn verify_remote_deploy_rejects_mismatched_version_or_previous_hash() {
        let mut rng = StdRng::seed_from_u64(33);
        let (sk, pk) = keygen_falcon_1024(&mut rng);
        let wasm = module(5);
        let (_, signed) = sign_updatable_deploy(&sk, &pk, 2, &wasm, None, &mut rng).unwrap();
        let built = teevm_core::updatable_first(
            &wasm,
            2,
            SignatureScheme::Fn_Dsa_1024_V0_4_0,
            &signed.public_key,
            &signed.signature,
            false,
        )
        .unwrap();

        let (vk, returned_pk) = verify_remote_deploy(&wasm, 2, None, &built).unwrap();
        assert_eq!(vk, *built.vk().as_bytes());
        assert_eq!(returned_pk, pk);

        assert!(verify_remote_deploy(&wasm, 3, None, &built).is_err());
        assert!(verify_remote_deploy(&wasm, 2, Some([1u8; 32]), &built).is_err());
        assert!(verify_remote_deploy(&module(6), 2, None, &built).is_err());
    }

    #[tokio::test]
    async fn relative_and_absolute_nonexistent_out_and_pubkey_out_are_rejected_before_paying() {
        let cwd = std::env::current_dir().unwrap();
        let rel_name = format!(
            "target/teevm-path-collision-test-{}.deploy.bin",
            std::process::id()
        );
        let rel_path = PathBuf::from(&rel_name);
        let abs_path = cwd.join(&rel_name);
        let dotdot_path = PathBuf::from(format!(
            "target/nonexistent/../{}",
            rel_name.strip_prefix("target/").unwrap()
        ));
        let _ = fs::remove_file(&abs_path);
        fs::create_dir_all(abs_path.parent().unwrap()).unwrap();

        let dir = temp_dir("rel-abs-collision");
        let wasm = dir.join("guest.wasm");
        let key_path = dir.join("dev.json");
        fs::write(&wasm, module(7)).unwrap();
        write_test_developer_key(&key_path).unwrap();

        assert!(paths_match(&rel_path, &abs_path));
        assert!(paths_match(&dotdot_path, &abs_path));

        let err = sign_deploy(
            &wasm,
            Some(&key_path),
            Some(1),
            None,
            None,
            &rel_path,
            Some(&abs_path),
            false,
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("--out and --pubkey-out must not refer to the same path"),
            "{err}"
        );
        assert!(!abs_path.exists());

        let transport = MockSignerTransport::new(41, MockFault::None);
        let calls = transport.calls.clone();
        let client = SignerClient::new(transport, mainnet_signer());
        let err = sign_deploy_remote(
            &client,
            &wasm,
            &SignerIdentifier::Text("charms/v16/cardano".into()),
            1,
            None,
            None,
            &rel_path,
            Some(&abs_path),
            false,
            &[],
        )
        .await
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("--out and --pubkey-out must not refer to the same path"),
            "{err}"
        );
        assert!(calls.lock().unwrap().is_empty());
        assert!(!abs_path.exists());

        #[cfg(unix)]
        {
            let real_dir = dir.join("real");
            let link_dir = dir.join("link");
            fs::create_dir_all(&real_dir).unwrap();
            std::os::unix::fs::symlink(&real_dir, &link_dir).unwrap();
            assert!(paths_match(
                &real_dir.join("new.deploy.bin"),
                &link_dir.join("new.deploy.bin"),
            ));
        }

        let _ = fs::remove_file(&abs_path);
        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn directory_and_missing_parent_outputs_are_rejected_before_paying() {
        let dir = temp_dir("dir-output-guard");
        let existing_subdir = dir.join("existing-dir");
        fs::create_dir_all(&existing_subdir).unwrap();
        let wasm = dir.join("guest.wasm");
        fs::write(&wasm, module(8)).unwrap();

        let transport = MockSignerTransport::new(42, MockFault::None);
        let calls = transport.calls.clone();
        let client = SignerClient::new(transport, mainnet_signer());

        let err = sign_deploy_remote(
            &client,
            &wasm,
            &SignerIdentifier::Text("charms/v16/cardano".into()),
            1,
            None,
            None,
            &existing_subdir,
            None,
            false,
            &[],
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("is a directory"), "{err}");

        let err = sign_deploy_remote(
            &client,
            &wasm,
            &SignerIdentifier::Text("charms/v16/cardano".into()),
            1,
            None,
            None,
            &dir.join("ok.deploy.bin"),
            Some(&existing_subdir),
            false,
            &[],
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("is a directory"), "{err}");

        let err = signer_public_key(
            &client,
            &SignerIdentifier::Text("charms/v16/cardano".into()),
            Some(&existing_subdir),
            &[],
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("is a directory"), "{err}");

        let err = sign_deploy_remote(
            &client,
            &wasm,
            &SignerIdentifier::Text("charms/v16/cardano".into()),
            1,
            None,
            None,
            &dir.join("missing-parent").join("out.deploy.bin"),
            None,
            false,
            &[],
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("does not exist"), "{err}");

        let err = signer_public_key(
            &client,
            &SignerIdentifier::Text("charms/v16/cardano".into()),
            Some(&dir.join("missing-parent").join("pk.hex")),
            &[],
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("does not exist"), "{err}");

        assert!(calls.lock().unwrap().is_empty());
        let _ = fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn hard_linked_outputs_are_rejected_before_overwriting_or_paying() {
        let dir = temp_dir("hard-link-guard");
        let wasm = dir.join("guest.wasm");
        let id_pem = dir.join("id.pem");
        let key_path = dir.join("dev.json");
        fs::write(&wasm, module(9)).unwrap();
        let id_bytes = b"-----BEGIN PRIVATE KEY-----\nsecret\n-----END PRIVATE KEY-----\n";
        fs::write(&id_pem, id_bytes).unwrap();
        write_test_developer_key(&key_path).unwrap();
        let key_bytes = fs::read(&key_path).unwrap();

        let id_hardlink = dir.join("id-hardlink.bin");
        let key_hardlink = dir.join("key-hardlink.bin");
        fs::hard_link(&id_pem, &id_hardlink).unwrap();
        fs::hard_link(&key_path, &key_hardlink).unwrap();

        let out_a = dir.join("out-a.bin");
        let out_b = dir.join("out-b.bin");
        fs::write(&out_a, b"existing").unwrap();
        fs::hard_link(&out_a, &out_b).unwrap();

        let distinct_out = dir.join("distinct.deploy.bin");
        fs::write(&distinct_out, b"old-deploy").unwrap();

        assert!(paths_match(&id_hardlink, &id_pem));
        assert!(paths_match(&key_hardlink, &key_path));
        assert!(paths_match(&out_a, &out_b));
        assert!(!paths_match(&distinct_out, &id_pem));
        assert!(!paths_match(&distinct_out, &key_path));

        let err = sign_deploy(
            &wasm,
            Some(&key_path),
            Some(1),
            None,
            None,
            &key_hardlink,
            None,
            false,
        )
        .unwrap_err();
        assert!(err.to_string().contains("would overwrite --key"), "{err}");

        let err = sign_deploy(
            &wasm,
            Some(&key_path),
            Some(1),
            None,
            None,
            &distinct_out,
            Some(&key_hardlink),
            false,
        )
        .unwrap_err();
        assert!(err.to_string().contains("would overwrite --key"), "{err}");

        let err = sign_deploy(
            &wasm,
            Some(&key_path),
            Some(1),
            None,
            None,
            &out_a,
            Some(&out_b),
            false,
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("--out and --pubkey-out must not refer to the same path"),
            "{err}"
        );

        let transport = MockSignerTransport::new(43, MockFault::None);
        let calls = transport.calls.clone();
        let client = SignerClient::new(transport, mainnet_signer());

        let err = sign_deploy_remote(
            &client,
            &wasm,
            &SignerIdentifier::Text("charms/v16/cardano".into()),
            1,
            None,
            None,
            &id_hardlink,
            None,
            false,
            &[("--identity", &id_pem)],
        )
        .await
        .unwrap_err();
        assert!(
            err.to_string().contains("would overwrite --identity"),
            "{err}"
        );

        let err = sign_deploy_remote(
            &client,
            &wasm,
            &SignerIdentifier::Text("charms/v16/cardano".into()),
            1,
            None,
            None,
            &distinct_out,
            Some(&id_hardlink),
            false,
            &[("--identity", &id_pem)],
        )
        .await
        .unwrap_err();
        assert!(
            err.to_string().contains("would overwrite --identity"),
            "{err}"
        );

        let err = sign_deploy_remote(
            &client,
            &wasm,
            &SignerIdentifier::Text("charms/v16/cardano".into()),
            1,
            None,
            None,
            &out_a,
            Some(&out_b),
            false,
            &[("--identity", &id_pem)],
        )
        .await
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("--out and --pubkey-out must not refer to the same path"),
            "{err}"
        );

        let err = signer_public_key(
            &client,
            &SignerIdentifier::Text("charms/v16/cardano".into()),
            Some(&id_hardlink),
            &[("--identity", &id_pem)],
        )
        .await
        .unwrap_err();
        assert!(
            err.to_string().contains("would overwrite --identity"),
            "{err}"
        );

        assert!(calls.lock().unwrap().is_empty());
        assert_eq!(fs::read(&id_pem).unwrap(), id_bytes);
        assert_eq!(fs::read(&key_path).unwrap(), key_bytes);

        sign_deploy_remote(
            &client,
            &wasm,
            &SignerIdentifier::Text("charms/v16/cardano".into()),
            1,
            None,
            None,
            &distinct_out,
            None,
            false,
            &[("--identity", &id_pem)],
        )
        .await
        .unwrap();
        assert_eq!(calls.lock().unwrap().len(), 1);
        assert_eq!(fs::read(&id_pem).unwrap(), id_bytes);

        let _ = fs::remove_dir_all(dir);
    }
}

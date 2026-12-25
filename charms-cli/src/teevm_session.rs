//! ICP identity PEM parsing and the teeVM session `spell prove` uses.

#[cfg(all(feature = "component", target_os = "wasi", target_env = "p3"))]
use anyhow::Context;
#[cfg(any(
    test,
    all(feature = "component", target_os = "wasi", target_env = "p3")
))]
use anyhow::anyhow;
use anyhow::bail;
#[cfg(any(
    test,
    all(feature = "component", target_os = "wasi", target_env = "p3")
))]
use candid::Principal;
#[cfg(all(feature = "component", target_os = "wasi", target_env = "p3"))]
use charms::ic::{IcClientConfig, wasi::WasiIcTransport};
#[cfg(all(feature = "component", target_os = "wasi", target_env = "p3"))]
use charms::session::SessionTransport;
#[cfg(all(feature = "component", target_os = "wasi", target_env = "p3"))]
use charms::spell::{ProveSpellTxImpl, TeeVmSpellProver, deployment_pins};
#[cfg(any(
    test,
    all(feature = "test-overrides", target_os = "wasi", target_env = "p3")
))]
use charms_client::pins::V16DeploymentPins;
use ed25519_dalek::pkcs8::DecodePrivateKey as _;
#[cfg(all(feature = "test-overrides", target_os = "wasi", target_env = "p3"))]
use teevm_wasi_p3::{Config, SignerConfig};
#[cfg(all(feature = "component", target_os = "wasi", target_env = "p3"))]
use teevm_wasi_p3::{Identity, Session, SignerSession};

/// An ICP identity read from a PEM file: secp256k1 (`dfx` default) or Ed25519.
#[derive(Debug)]
pub enum PemIdentity {
    /// Ed25519 identity.
    Ed25519([u8; 32]),
    /// secp256k1 identity. This is the `dfx` default.
    Secp256k1([u8; 32]),
}

impl PemIdentity {
    /// Reads SEC1 `EC PRIVATE KEY` (with or without `dfx`'s `EC PARAMETERS`) or PKCS#8
    /// `PRIVATE KEY` PEM.
    ///
    /// teeVM WASI sessions accept Ed25519 and secp256k1. A P-256 PEM is rejected.
    pub fn from_pem(pem: &str) -> anyhow::Result<Self> {
        if pem_block(pem, "ENCRYPTED PRIVATE KEY").is_some() {
            bail!(
                "encrypted PEM identities are not supported; export a plaintext PEM with `icp identity export`"
            );
        }
        if let Some(block) = pem_block(pem, "EC PRIVATE KEY") {
            if let Ok(key) = k256::SecretKey::from_sec1_pem(block) {
                return Ok(Self::Secp256k1(key.to_bytes().into()));
            }
            bail!("not a secp256k1 EC PRIVATE KEY; P-256 identities are not supported");
        }
        if let Some(block) = pem_block(pem, "PRIVATE KEY") {
            if let Ok(key) = ed25519_dalek::SigningKey::from_pkcs8_pem(block) {
                return Ok(Self::Ed25519(key.to_bytes()));
            }
            if let Ok(key) = k256::SecretKey::from_pkcs8_pem(block) {
                return Ok(Self::Secp256k1(key.to_bytes().into()));
            }
            bail!("not a secp256k1 or Ed25519 PRIVATE KEY; P-256 identities are not supported");
        }
        bail!("not a secp256k1 or Ed25519 PEM identity")
    }

    /// The teeVM session identity for this key.
    #[cfg(all(feature = "component", target_os = "wasi", target_env = "p3"))]
    pub fn identity(&self) -> anyhow::Result<Identity> {
        match self {
            Self::Ed25519(seed) => Ok(Identity::ed25519(*seed)),
            Self::Secp256k1(secret) => Identity::secp256k1(*secret).map_err(|e| anyhow!("{e}")),
        }
    }
}

/// A mainnet teeVM session for `identity`.
#[cfg(all(feature = "component", target_os = "wasi", target_env = "p3"))]
pub fn session(identity: Identity) -> anyhow::Result<Session> {
    Session::mainnet(identity).map_err(|e| anyhow!("{e}"))
}

/// A teeVM session for PocketIC or another network.
#[cfg(all(feature = "test-overrides", target_os = "wasi", target_env = "p3"))]
pub fn session_open(config: Config) -> anyhow::Result<Session> {
    Session::open(config).map_err(|e| anyhow!("{e}"))
}

/// A mainnet remote signer session (`7rqb7-fqaaa-aaaay-aafsa-cai`) for `identity`.
#[cfg(all(feature = "component", target_os = "wasi", target_env = "p3"))]
pub fn signer_session(identity: Identity) -> anyhow::Result<SignerSession> {
    SignerSession::mainnet(identity).map_err(|e| anyhow!("{e}"))
}

/// A remote signer session for PocketIC or another network.
#[cfg(all(feature = "test-overrides", target_os = "wasi", target_env = "p3"))]
pub fn signer_session_open(config: SignerConfig) -> anyhow::Result<SignerSession> {
    SignerSession::open(config).map_err(|e| anyhow!("{e}"))
}

/// A prover calling teeVM as `identity`.
#[cfg(all(feature = "component", target_os = "wasi", target_env = "p3"))]
pub fn prover(identity: Identity) -> anyhow::Result<ProveSpellTxImpl<SessionTransport>> {
    let pins = deployment_pins()?;
    let transport = SessionTransport::mainnet(identity)?;
    Ok(ProveSpellTxImpl::new(TeeVmSpellProver::new(
        transport, pins,
    )))
}

/// A prover for PocketIC or another network.
#[cfg(all(feature = "test-overrides", target_os = "wasi", target_env = "p3"))]
pub fn prover_open(config: Config) -> anyhow::Result<ProveSpellTxImpl<SessionTransport>> {
    let pins = pins_for_canister(deployment_pins()?, &config.canister_id)?;
    let transport = SessionTransport::open(config)?;
    Ok(ProveSpellTxImpl::new(TeeVmSpellProver::new(
        transport, pins,
    )))
}

/// Deployment pins whose teeVM canister is `canister_id`.
///
/// Attestation checks bind replies to [`V16DeploymentPins::teevm_canister_id`]. A test
/// session that talks to another canister must verify under that same principal.
#[cfg(any(
    test,
    all(feature = "test-overrides", target_os = "wasi", target_env = "p3")
))]
pub fn pins_for_canister(
    mut pins: V16DeploymentPins,
    canister_id: &str,
) -> anyhow::Result<V16DeploymentPins> {
    let canister = Principal::from_text(canister_id)
        .map_err(|e| anyhow!("teeVM canister {canister_id} is not a principal: {e}"))?;
    pins.teevm_canister_id = Some(canister.as_slice().to_vec());
    Ok(pins)
}

/// Target endpoint for a `teevm-wasi-p3` `Session` or `SignerSession`.
#[cfg(any(
    test,
    all(feature = "component", target_os = "wasi", target_env = "p3")
))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionTarget {
    /// Pinned mainnet canister and boundary endpoint.
    Mainnet,
    /// Explicit canister and IC HTTP URL override (`test-overrides` builds only).
    Override {
        /// Target canister principal text.
        canister_id: String,
        /// Validated IC HTTP API boundary URL.
        ic_url: String,
    },
}

/// Validates `--signer-canister`/`--teevm-canister` and `--ic-url`/`CHARMS_IC_URL` before opening
/// a teeVM or remote signer session.
///
/// Production builds refuse both canister and URL overrides. `test-overrides` builds require the
/// canister flag whenever `--ic-url` or `CHARMS_IC_URL` is set so a test URL cannot silently fall
/// back to mainnet.
#[cfg(any(
    test,
    all(feature = "component", target_os = "wasi", target_env = "p3")
))]
pub fn resolve_session_target(
    canister: Option<&str>,
    canister_flag: &str,
    ic_url: Option<&str>,
    env: impl Fn(&str) -> Option<String>,
    test_overrides_enabled: bool,
) -> anyhow::Result<SessionTarget> {
    let effective_url = ic_url
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            env("CHARMS_IC_URL")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        });

    if let Some(canister_text) = canister {
        if !test_overrides_enabled {
            bail!("{canister_flag} needs a test-overrides build");
        }
        let trimmed = canister_text.trim();
        let principal = Principal::from_text(trimmed)
            .map_err(|e| anyhow!("{canister_flag} {trimmed} is not a principal: {e}"))?;
        let url = match effective_url {
            Some(raw) => validate_test_ic_url(&raw)?,
            None => "https://ic0.app".into(),
        };
        return Ok(SessionTarget::Override {
            canister_id: principal.to_text(),
            ic_url: url,
        });
    }

    if effective_url.is_some() {
        if !test_overrides_enabled {
            bail!("--ic-url / CHARMS_IC_URL needs a test-overrides build");
        }
        bail!(
            "--ic-url / CHARMS_IC_URL requires {canister_flag} so test URLs cannot silently \
             target mainnet"
        );
    }

    Ok(SessionTarget::Mainnet)
}

#[cfg(any(
    test,
    all(feature = "component", target_os = "wasi", target_env = "p3")
))]
fn validate_test_ic_url(url: &str) -> anyhow::Result<String> {
    let trimmed = url.trim().trim_end_matches('/');
    let scheme_len = if trimmed.starts_with("https://") {
        "https://".len()
    } else if trimmed.starts_with("http://") {
        "http://".len()
    } else {
        bail!("--ic-url / CHARMS_IC_URL must start with https:// or http://");
    };
    if trimmed.len() <= scheme_len {
        bail!("--ic-url / CHARMS_IC_URL must include a host");
    }
    Ok(trimmed.to_string())
}

/// Resolves the IC HTTP URL for `Session::open`: explicit `--ic-url`, else `CHARMS_IC_URL`,
/// else `https://ic0.app`.
#[cfg(any(
    test,
    all(feature = "test-overrides", target_os = "wasi", target_env = "p3")
))]
pub fn resolve_test_ic_url(cli_url: Option<&str>, env: impl Fn(&str) -> Option<String>) -> String {
    cli_url
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            env("CHARMS_IC_URL")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| "https://ic0.app".into())
}

#[cfg(all(feature = "test-overrides", target_os = "wasi", target_env = "p3"))]
fn test_root_key() -> anyhow::Result<Vec<u8>> {
    match std::env::var("CHARMS_IC_ROOT_KEY") {
        Ok(hex) if !hex.is_empty() => hex::decode(hex.trim_start_matches("0x"))
            .map_err(|e| anyhow!("CHARMS_IC_ROOT_KEY is not hex: {e}")),
        _ => Ok(Vec::new()),
    }
}

/// Builds a `Session::open` config for `canister_id`.
///
/// `ic_url` takes precedence over `CHARMS_IC_URL` (defaulting to `https://ic0.app`).
/// `CHARMS_TEVM_LEDGER` defaults to the mainnet credit ledger. An empty `CHARMS_IC_ROOT_KEY` uses
/// the mainnet root key.
#[cfg(all(feature = "test-overrides", target_os = "wasi", target_env = "p3"))]
pub fn test_config(
    identity: Identity,
    canister_id: String,
    ic_url: Option<&str>,
) -> anyhow::Result<Config> {
    let url = resolve_test_ic_url(ic_url, |name| std::env::var(name).ok());
    let ledger_id = std::env::var("CHARMS_TEVM_LEDGER")
        .unwrap_or_else(|_| "thdmq-qqaaa-aaaay-aae4a-cai".into());
    let root_key = test_root_key()?;
    Ok(Config {
        url,
        canister_id,
        ledger_id,
        identity,
        root_key,
    })
}

/// Builds a `SignerSession::open` config for `signer_id`.
///
/// `ic_url` takes precedence over `CHARMS_IC_URL` (defaulting to `https://ic0.app`).
/// An empty `CHARMS_IC_ROOT_KEY` uses the mainnet root key.
#[cfg(all(feature = "test-overrides", target_os = "wasi", target_env = "p3"))]
pub fn test_signer_config(
    identity: Identity,
    signer_id: String,
    ic_url: Option<&str>,
) -> anyhow::Result<SignerConfig> {
    let url = resolve_test_ic_url(ic_url, |name| std::env::var(name).ok());
    let root_key = test_root_key()?;
    Ok(SignerConfig {
        url,
        signer_id,
        identity,
        root_key,
    })
}

fn pem_block<'a>(pem: &'a str, label: &str) -> Option<&'a str> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let start = pem.find(&begin)?;
    let rest = &pem[start..];
    let stop = rest.find(&end)? + end.len();
    Some(&rest[..stop])
}

/// Reads `path` and returns the session identity.
#[cfg(all(feature = "component", target_os = "wasi", target_env = "p3"))]
pub fn identity_from_pem_file(path: &std::path::Path) -> anyhow::Result<Identity> {
    let pem = std::fs::read_to_string(charms::utils::open_path(path))
        .with_context(|| format!("reading ICP identity {}", path.display()))?;
    PemIdentity::from_pem(&pem)
        .map_err(|e| anyhow!("{}: {e}", path.display()))?
        .identity()
}

/// Reads `path` when provided, or returns [`Identity::anonymous`] for free queries and
/// permissionless updates.
#[cfg(all(feature = "component", target_os = "wasi", target_env = "p3"))]
pub fn optional_identity_from_pem_file(path: Option<&std::path::Path>) -> anyhow::Result<Identity> {
    match path {
        Some(path) => identity_from_pem_file(path),
        None => Ok(Identity::anonymous()),
    }
}

/// Builds a WASI P3 IC HTTP transport from `config` and `identity`.
#[cfg(all(feature = "component", target_os = "wasi", target_env = "p3"))]
pub fn wasi_ic_transport(
    config: &IcClientConfig,
    identity: Identity,
) -> anyhow::Result<WasiIcTransport> {
    WasiIcTransport::from_config(config, identity)
}

#[cfg(test)]
mod tests {
    use super::*;
    use candid::Principal;
    use ed25519_dalek::pkcs8::EncodePrivateKey as _;
    use k256::pkcs8::LineEnding;

    fn ed25519_pem() -> String {
        ed25519_dalek::SigningKey::from_bytes(&[7; 32])
            .to_pkcs8_pem(LineEnding::LF)
            .unwrap()
            .to_string()
    }

    fn secp256k1_pem() -> String {
        let key = k256::SecretKey::from_slice(&[7; 32]).unwrap();
        format!(
            "-----BEGIN EC PARAMETERS-----\nBgUrgQQACg==\n-----END EC PARAMETERS-----\n{}",
            key.to_sec1_pem(LineEnding::LF).unwrap().as_str()
        )
    }

    fn secp256k1_pkcs8_pem() -> String {
        k256::SecretKey::from_slice(&[7; 32])
            .unwrap()
            .to_pkcs8_pem(LineEnding::LF)
            .unwrap()
            .to_string()
    }

    fn p256_pem() -> String {
        p256::SecretKey::from_slice(&[7; 32])
            .unwrap()
            .to_sec1_pem(LineEnding::LF)
            .unwrap()
            .to_string()
    }

    fn p256_pkcs8_pem() -> String {
        p256::SecretKey::from_slice(&[7; 32])
            .unwrap()
            .to_pkcs8_pem(LineEnding::LF)
            .unwrap()
            .to_string()
    }

    #[test]
    fn pem_parser_accepts_ed25519_and_dfx_secp256k1() {
        assert!(matches!(
            PemIdentity::from_pem(&ed25519_pem()).unwrap(),
            PemIdentity::Ed25519(_)
        ));
        assert!(matches!(
            PemIdentity::from_pem(&secp256k1_pem()).unwrap(),
            PemIdentity::Secp256k1(_)
        ));
        assert!(matches!(
            PemIdentity::from_pem(&secp256k1_pkcs8_pem()).unwrap(),
            PemIdentity::Secp256k1(_)
        ));
    }

    #[test]
    fn pem_parser_rejects_p256_and_unsupported_keys() {
        for pem in [p256_pem(), p256_pkcs8_pem()] {
            let err = PemIdentity::from_pem(&pem).unwrap_err().to_string();
            assert!(err.contains("P-256"), "{err}");
        }
        assert_eq!(
            PemIdentity::from_pem("").err().unwrap().to_string(),
            "not a secp256k1 or Ed25519 PEM identity"
        );
        let err =
            PemIdentity::from_pem("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n")
                .unwrap_err()
                .to_string();
        assert!(err.contains("not a secp256k1 or Ed25519"), "{err}");
        let enc_err = PemIdentity::from_pem(
            "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n",
        )
        .unwrap_err()
        .to_string();
        assert!(enc_err.contains("encrypted PEM"), "{enc_err}");
    }

    #[test]
    fn test_canister_replaces_the_production_pin() {
        let pins = pins_for_canister(V16DeploymentPins::default(), "aaaaa-aa").unwrap();
        assert_eq!(
            pins.teevm_canister_id(),
            Principal::from_text("aaaaa-aa").unwrap().as_slice()
        );
        assert_ne!(
            pins.teevm_canister_id(),
            V16DeploymentPins::default().teevm_canister_id()
        );
    }

    #[test]
    fn resolve_test_ic_url_prefers_cli_flag_over_env_and_default() {
        assert_eq!(
            resolve_test_ic_url(Some("http://127.0.0.1:4943"), |_| {
                Some("https://env.example".into())
            }),
            "http://127.0.0.1:4943"
        );
        assert_eq!(
            resolve_test_ic_url(None, |_| Some("https://env.example".into())),
            "https://env.example"
        );
        assert_eq!(resolve_test_ic_url(None, |_| None), "https://ic0.app");
    }

    #[test]
    fn resolve_session_target_enforces_prod_and_test_override_guards() {
        let no_env = |_: &str| None;
        let url_env =
            |name: &str| (name == "CHARMS_IC_URL").then(|| "http://127.0.0.1:4943/".to_string());

        assert_eq!(
            resolve_session_target(None, "--signer-canister", None, no_env, false).unwrap(),
            SessionTarget::Mainnet
        );
        assert_eq!(
            resolve_session_target(None, "--teevm-canister", None, no_env, true).unwrap(),
            SessionTarget::Mainnet
        );

        let prod_canister =
            resolve_session_target(Some("aaaaa-aa"), "--signer-canister", None, no_env, false)
                .unwrap_err();
        assert!(
            prod_canister
                .to_string()
                .contains("needs a test-overrides build"),
            "{prod_canister}"
        );

        let prod_url = resolve_session_target(
            None,
            "--signer-canister",
            Some("http://127.0.0.1:4943"),
            no_env,
            false,
        )
        .unwrap_err();
        assert!(
            prod_url
                .to_string()
                .contains("needs a test-overrides build"),
            "{prod_url}"
        );

        let prod_env_url =
            resolve_session_target(None, "--teevm-canister", None, url_env, false).unwrap_err();
        assert!(
            prod_env_url
                .to_string()
                .contains("needs a test-overrides build"),
            "{prod_env_url}"
        );

        let test_url_without_signer = resolve_session_target(
            None,
            "--signer-canister",
            Some("http://127.0.0.1:4943"),
            no_env,
            true,
        )
        .unwrap_err();
        assert!(
            test_url_without_signer
                .to_string()
                .contains("requires --signer-canister"),
            "{test_url_without_signer}"
        );

        let test_url_without_teevm =
            resolve_session_target(None, "--teevm-canister", None, url_env, true).unwrap_err();
        assert!(
            test_url_without_teevm
                .to_string()
                .contains("requires --teevm-canister"),
            "{test_url_without_teevm}"
        );

        assert_eq!(
            resolve_session_target(
                Some("aaaaa-aa"),
                "--signer-canister",
                Some("http://127.0.0.1:4943/"),
                no_env,
                true,
            )
            .unwrap(),
            SessionTarget::Override {
                canister_id: "aaaaa-aa".into(),
                ic_url: "http://127.0.0.1:4943".into(),
            }
        );

        assert_eq!(
            resolve_session_target(Some("aaaaa-aa"), "--teevm-canister", None, no_env, true)
                .unwrap(),
            SessionTarget::Override {
                canister_id: "aaaaa-aa".into(),
                ic_url: "https://ic0.app".into(),
            }
        );

        assert!(
            resolve_session_target(
                Some("aaaaa-aa"),
                "--signer-canister",
                Some("ftp://example.com"),
                no_env,
                true,
            )
            .is_err()
        );
        assert!(
            resolve_session_target(
                Some("not-a-principal"),
                "--signer-canister",
                None,
                no_env,
                true
            )
            .is_err()
        );
    }
}

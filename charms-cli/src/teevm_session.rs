//! ICP identity PEM parsing and the teeVM session `spell prove` uses.

use anyhow::{Context, anyhow, bail};
use charms::session::SessionTransport;
use charms::spell::{ProveSpellTxImpl, TeeVmSpellProver, deployment_pins};
use ed25519_dalek::pkcs8::DecodePrivateKey as _;
#[cfg(feature = "test-overrides")]
use teevm_wasi_p3::Config;
use teevm_wasi_p3::Identity;

/// An ICP identity read from a PEM file: secp256k1 (`dfx` default) or Ed25519.
pub enum PemIdentity {
    /// Ed25519 identity.
    Ed25519([u8; 32]),
    /// secp256k1 identity. This is the `dfx` default.
    Secp256k1([u8; 32]),
}

impl PemIdentity {
    /// Reads SEC1 `EC PRIVATE KEY` or PKCS#8 `PRIVATE KEY` PEM.
    ///
    /// teeVM WASI sessions accept Ed25519 and secp256k1. A P-256 PEM is rejected.
    pub fn from_pem(pem: &str) -> anyhow::Result<Self> {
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
    pub fn identity(&self) -> anyhow::Result<Identity> {
        match self {
            Self::Ed25519(seed) => Ok(Identity::ed25519(*seed)),
            Self::Secp256k1(secret) => {
                Identity::secp256k1(*secret).map_err(|e| anyhow!("{e}"))
            }
        }
    }
}

/// A prover calling teeVM as `identity`.
pub fn prover(identity: Identity) -> anyhow::Result<ProveSpellTxImpl<SessionTransport>> {
    let pins = deployment_pins()?;
    let transport = SessionTransport::mainnet(identity)?;
    Ok(ProveSpellTxImpl::new(TeeVmSpellProver::new(
        transport, pins,
    )))
}

/// A prover for PocketIC or another network.
#[cfg(feature = "test-overrides")]
pub fn prover_open(config: Config) -> anyhow::Result<ProveSpellTxImpl<SessionTransport>> {
    let pins = deployment_pins()?;
    let transport = SessionTransport::open(config)?;
    Ok(ProveSpellTxImpl::new(TeeVmSpellProver::new(
        transport, pins,
    )))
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
pub fn identity_from_pem_file(path: &std::path::Path) -> anyhow::Result<Identity> {
    let pem = std::fs::read_to_string(charms::utils::open_path(path))
        .with_context(|| format!("reading ICP identity {}", path.display()))?;
    PemIdentity::from_pem(&pem)
        .map_err(|e| anyhow!("{}: {e}", path.display()))?
        .identity()
}

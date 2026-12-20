//! teeVM [`Session`] transport for spell proving.

use crate::spell::prove::{SealedRun, TeeVmTransport};
use anyhow::{Context, anyhow};
use charms_teevm::{SignatureScheme, types::PublicKeyAttestation};
use std::collections::{BTreeMap, BTreeSet};
use teevm_core::RunOptions;
use teevm_wasi_p3::{Identity, Session};

/// teeVM session that implements [`TeeVmTransport`].
pub struct SessionTransport {
    session: Session,
}

impl SessionTransport {
    /// Opens a mainnet session as `identity`.
    pub fn mainnet(identity: Identity) -> anyhow::Result<Self> {
        Ok(Self {
            session: Session::mainnet(identity).map_err(|e| anyhow!("{e}"))?,
        })
    }

    /// Opens a session for PocketIC or another network.
    #[cfg(feature = "test-overrides")]
    pub fn open(config: teevm_wasi_p3::Config) -> anyhow::Result<Self> {
        Ok(Self {
            session: Session::open(config).map_err(|e| anyhow!("{e}"))?,
        })
    }
}

impl TeeVmTransport for SessionTransport {
    async fn public_keys(
        &self,
        vk: &[u8; 32],
        signing_nonce: &[u8; 32],
        schemes: BTreeSet<SignatureScheme>,
    ) -> anyhow::Result<PublicKeyAttestation> {
        let schemes = schemes.into_iter().map(to_core_scheme).collect::<Vec<_>>();
        let keys = self
            .session
            .public_keys(vk, signing_nonce, &schemes)
            .await
            .map_err(|e| anyhow!("{e}"))
            .context(crate::spell::prove::TEEVM_CALL_FAILED)?;
        Ok(PublicKeyAttestation {
            keys: from_core_keys(keys.keys),
            attestation: keys.attestation,
        })
    }

    async fn run_sealed(
        &self,
        vk: &[u8; 32],
        private_input: &[u8],
        schemes: BTreeSet<SignatureScheme>,
        signing_nonce: &[u8; 32],
        committed: Option<Vec<u8>>,
    ) -> anyhow::Result<SealedRun> {
        let options = RunOptions {
            nonce: None,
            signing_nonce: Some(
                teevm_core::SigningNonce::parse(signing_nonce).map_err(|e| anyhow!("{e}"))?,
            ),
            schemes: Some(schemes.iter().copied().map(to_core_scheme).collect()),
            expected_stdout: committed,
        };
        let output = self
            .session
            .run(vk, private_input, options)
            .await
            .map_err(|e| anyhow!("{e}"))
            .context(crate::spell::prove::TEEVM_CALL_FAILED)?;
        Ok(SealedRun {
            committed: output.committed,
            signatures: from_core_keys(output.signatures),
        })
    }
}

fn to_core_scheme(scheme: SignatureScheme) -> teevm_core::SignatureScheme {
    match scheme {
        SignatureScheme::Ecdsa_Secp256k1 => teevm_core::SignatureScheme::Ecdsa_Secp256k1,
        SignatureScheme::Schnorr_Secp256k1 => teevm_core::SignatureScheme::Schnorr_Secp256k1,
        SignatureScheme::Ed25519 => teevm_core::SignatureScheme::Ed25519,
        SignatureScheme::Fn_Dsa_1024_V0_4_0 => teevm_core::SignatureScheme::Fn_Dsa_1024_V0_4_0,
    }
}

fn from_core_keys(
    keys: BTreeMap<teevm_core::SignatureScheme, Vec<u8>>,
) -> BTreeMap<SignatureScheme, Vec<u8>> {
    keys.into_iter()
        .map(|(scheme, bytes)| {
            let scheme = match scheme {
                teevm_core::SignatureScheme::Ecdsa_Secp256k1 => SignatureScheme::Ecdsa_Secp256k1,
                teevm_core::SignatureScheme::Schnorr_Secp256k1 => {
                    SignatureScheme::Schnorr_Secp256k1
                }
                teevm_core::SignatureScheme::Ed25519 => SignatureScheme::Ed25519,
                teevm_core::SignatureScheme::Fn_Dsa_1024_V0_4_0 => {
                    SignatureScheme::Fn_Dsa_1024_V0_4_0
                }
            };
            (scheme, bytes)
        })
        .collect()
}

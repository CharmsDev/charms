//! teeVM [`Session`] transport for spell proving.

use crate::spell::prove::{SealedRun, TeeVmTransport};
use anyhow::{Context, anyhow};
use charms_client::attestation::PublicKeyAttestation;
use std::collections::BTreeSet;
use teevm_core::{RunOptions, SignatureScheme};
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
        let schemes: Vec<SignatureScheme> = schemes.into_iter().collect();
        let keys = self
            .session
            .public_keys(vk, signing_nonce, &schemes)
            .await
            .map_err(|e| anyhow!("{e}"))
            .context(crate::spell::prove::TEEVM_CALL_FAILED)?;
        Ok(PublicKeyAttestation {
            keys: keys.keys,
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
            schemes: Some(schemes),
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
            signatures: output.signatures,
        })
    }
}

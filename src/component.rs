//! The charms proving and verification component.
//!
//! JavaScript hosts this component through `jco` and `@bytecodealliance/preview3-shim`.
//! Verification-only callers should use `charms-verifier`, which is much smaller.

wit_bindgen::generate!({
    path: "wit",
    world: "charms",
});

use crate::session::SessionTransport;
use crate::spell::{ProveRequest, ProveSpellTxImpl, TeeVmSpellProver, deployment_pins};
use exports::charms::charms::api::Guest;
use teevm_wasi_p3::Identity;

export!(Component);

/// Component guest implementation.
pub struct Component;

impl Guest for Component {
    async fn prove(
        request_json: String,
        identity: charms::charms::types::Identity,
    ) -> Result<String, String> {
        prove_json(&request_json, identity)
            .await
            .map_err(|e| e.to_string())
    }

    fn extract_and_verify_spell(tx_json: String) -> Result<Vec<u8>, String> {
        charms_verifier::extract_and_verify_spell_cbor(&tx_json)
    }
}

async fn prove_json(
    request_json: &str,
    identity: charms::charms::types::Identity,
) -> anyhow::Result<String> {
    let request: ProveRequest = serde_json::from_str(request_json)?;
    let identity = convert_identity(identity)?;
    let pins = deployment_pins()?;
    let transport = SessionTransport::mainnet(identity)?;
    let prover = ProveSpellTxImpl::new(TeeVmSpellProver::new(transport, pins));
    let txs = crate::prove(&prover, request).await?;
    Ok(serde_json::to_string(&txs)?)
}

fn convert_identity(identity: charms::charms::types::Identity) -> anyhow::Result<Identity> {
    match identity {
        charms::charms::types::Identity::Ed25519(seed) => {
            let seed: [u8; 32] = seed
                .try_into()
                .map_err(|_| anyhow::anyhow!("ed25519 key must be 32 bytes"))?;
            Ok(Identity::ed25519(seed))
        }
        charms::charms::types::Identity::Secp256k1(secret) => {
            let secret: [u8; 32] = secret
                .try_into()
                .map_err(|_| anyhow::anyhow!("secp256k1 key must be 32 bytes"))?;
            Identity::secp256k1(secret).map_err(|e| anyhow::anyhow!("{e}"))
        }
    }
}

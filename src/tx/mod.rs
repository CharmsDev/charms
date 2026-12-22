use charms_client::{NormalizedSpell, tx::Tx};

/// Bitcoin, Litecoin, and Dogecoin transaction construction.
pub mod bitcoin_tx;
/// v16 Cardano transaction construction.
pub mod cardano_tx;
/// Bitcoin, Litecoin, and Dogecoin Scrolls outputs and spends.
pub mod scrolls_bitcoin;

/// The spell `tx` carries, once its proof verifies under this build's pins.
#[tracing::instrument(level = "debug", skip_all)]
pub fn spell(tx: &Tx) -> Option<NormalizedSpell> {
    charms_verifier::extract_and_verify_spell(tx)
        .map_err(|e| tracing::debug!("spell verification failed: {e}"))
        .ok()
}

use charms_client::{NormalizedSpell, tx::Tx};

pub mod bitcoin_tx;
pub mod cardano_tx;
pub mod scrolls_bitcoin;

/// The spell `tx` carries, once its proof verifies under this build's pins.
#[tracing::instrument(level = "debug", skip_all)]
pub fn spell(tx: &Tx) -> Option<NormalizedSpell> {
    charms_lib::extract_and_verify_spell(tx)
        .map_err(|e| tracing::debug!("spell verification failed: {e}"))
        .ok()
}

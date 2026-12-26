//! Immutable teeVM guest behind `SPELL_VK`. Verifies a spell against its previous
//! transactions and outputs the public values `(self_spell_vk, host_chain, spell)` that teeVM
//! signs with Falcon-1024.

#![warn(missing_docs)]

use anyhow::{Context, ensure};
use charms_client::{
    CURRENT_VERSION, SpellProverInput, host_chain, is_correct_with_pins,
    pins::V16DeploymentPins,
    tx::{VerificationPins, to_serialized_pv},
};
use charms_data::util;

include!(concat!(env!("OUT_DIR"), "/pins.rs"));

/// teeVM's stdout cap.
const MAX_STDOUT: usize = 1 << 20;

/// Verification pins this guest uses. The Falcon key comes from a `public_keys` attestation.
pub type Pins = VerificationPins;

/// `v16_falcon_pubkey` is always `None` here: only a `public_keys` attestation for
/// `self_spell_vk` supplies it.
pub fn compiled_pins() -> Pins {
    VerificationPins::from_deployment_pins(
        &V16DeploymentPins::from_json(DEPLOYMENT_PINS_JSON).expect("build.rs validated the pins"),
    )
}

/// Decodes [`SpellProverInput`] and returns deterministic CBOR
/// `(self_spell_vk, host_chain, spell)`.
pub fn process(stdin: &[u8], pins: &Pins) -> anyhow::Result<Vec<u8>> {
    let input: SpellProverInput =
        util::read_exact(stdin).context("could not decode SpellProverInput")?;
    ensure!(
        input.v16_pubkey_attestation.is_some(),
        "missing V16_FALCON_PUBKEY attestation"
    );
    ensure!(
        is_correct_with_pins(&input, pins)?,
        "the spell's Scrolls outputs have no key attestations"
    );
    let chain = host_chain(&input.spell, &input.prev_txs, input.scroll_chain)?;
    let public_values =
        to_serialized_pv(CURRENT_VERSION, &input.self_spell_vk, chain, &input.spell);
    ensure!(
        public_values.len() <= MAX_STDOUT,
        "public values exceed the {MAX_STDOUT} B stdout cap"
    );
    Ok(public_values)
}

#[cfg(test)]
mod tests;

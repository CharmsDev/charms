//! teeVM guest behind `ETH_VERIFIER_VK`. Certifies a Falcon-proven v16 spell for `CharmsApply`
//! by signing the Ethereum verifier digest of its public values.

#![warn(missing_docs)]

use anyhow::{Context, ensure};
use charms_client::{
    attestation::FALCON_1024_SIG_LEN, ethereum_tx::eth_verifier_digest, pins::V16DeploymentPins,
    tx::Chain,
};
use charms_data::util;
use serde::{Deserialize, Serialize};
use serde_with::{Bytes, serde_as};
use teevm_core::{SignatureScheme, verify_stdout};

include!(concat!(env!("OUT_DIR"), "/pins.rs"));

/// `CharmsApply.MAX_PUBLIC_VALUES`.
const MAX_PUBLIC_VALUES: usize = 96 * 1024;

/// Guest stdin: the Ethereum spell, its Falcon proof, and the Charms proxy it applies to.
#[serde_as]
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct EthVerifierInput {
    /// Ethereum chain id bound into the verifier digest.
    pub chain_id: u64,
    /// Charms proxy address bound into the verifier digest.
    pub charms_proxy: [u8; 20],
    /// Spell-checker verification key. Must equal the pinned [`Pins::spell_vk`].
    pub spell_vk: [u8; 32],
    /// CBOR encoding of the normalized spell.
    #[serde_as(as = "Bytes")]
    pub spell_cbor: Vec<u8>,
    /// 1280-byte Falcon-1024 signature over the spell public values.
    #[serde_as(as = "Bytes")]
    pub falcon_proof: Vec<u8>,
}

/// Deployment pins compiled into this guest.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Pins {
    /// Verification key of the v16 spell checker. `[0; 32]` until pinned.
    pub spell_vk: [u8; 32],
    /// Falcon-1024 key that v16 spell proofs verify under. `None` until pinned.
    pub v16_falcon_pubkey: Option<Vec<u8>>,
}

impl Pins {
    /// Unset pins become `[0; 32]` and `None`, which [`process`] rejects.
    pub fn from_deployment(pins: &V16DeploymentPins) -> Self {
        Self {
            spell_vk: pins.spell_vk.unwrap_or_default(),
            v16_falcon_pubkey: pins.v16_falcon_pubkey.clone(),
        }
    }
}

/// Pins from the build environment. Unset pins fail closed.
pub fn compiled_pins() -> Pins {
    Pins::from_deployment(
        &V16DeploymentPins::from_json(DEPLOYMENT_PINS_JSON).expect("build.rs validated the pins"),
    )
}

/// Decodes [`EthVerifierInput`] and returns the 32 B Ethereum verifier digest.
pub fn process(stdin: &[u8], pins: &Pins) -> anyhow::Result<Vec<u8>> {
    let input: EthVerifierInput =
        util::read_exact(stdin).context("could not decode EthVerifierInput")?;
    ensure!(pins.spell_vk != [0; 32], "SPELL_VK is not pinned");
    let falcon_pubkey =
        (pins.v16_falcon_pubkey.as_deref()).context("V16_FALCON_PUBKEY is not pinned")?;
    ensure!(
        input.spell_vk == pins.spell_vk,
        "spell_vk is not the pinned SPELL_VK"
    );
    ensure!(
        input.falcon_proof.len() == FALCON_1024_SIG_LEN,
        "the Falcon proof must be {FALCON_1024_SIG_LEN} bytes"
    );
    let public_values = public_values(&pins.spell_vk, &input.spell_cbor);
    ensure!(
        public_values.len() <= MAX_PUBLIC_VALUES,
        "public values exceed {MAX_PUBLIC_VALUES} bytes"
    );
    ensure!(
        verify_stdout(
            SignatureScheme::Fn_Dsa_1024_V0_4_0,
            falcon_pubkey,
            &public_values,
            &input.falcon_proof
        ),
        "the Falcon proof does not verify under V16_FALCON_PUBKEY"
    );
    Ok(eth_verifier_digest(
        input.chain_id,
        &input.charms_proxy,
        &public_values,
        &input.falcon_proof,
    )
    .to_vec())
}

/// `SpellCodec.publicValues(spellVk, spellCbor)`: the CBOR triple
/// `(spell_vk, Chain::Ethereum, spell)` with `spell_cbor` spliced in unchanged.
fn public_values(spell_vk: &[u8; 32], spell_cbor: &[u8]) -> Vec<u8> {
    let mut public_values = vec![0x83];
    public_values.extend(util::write(spell_vk).expect("a byte array encodes"));
    public_values.extend(util::write(&Chain::Ethereum).expect("Chain::Ethereum encodes"));
    public_values.extend_from_slice(spell_cbor);
    public_values
}

#[cfg(test)]
mod tests;

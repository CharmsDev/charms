//! teeVM guest behind `METADATA_VK`. Certifies the metadata a Bitcoin-final spell puts on a
//! token's reference NFT by signing `CharmsMetadata.v16Digest` for `Charms.setMetadata`.

#![warn(missing_docs)]

/// CHIP-0020 reference-NFT metadata parsing and hashing.
pub mod metadata;

use anyhow::{Context, bail, ensure};
use bitcoin::hashes::Hash;
use charms_client::{
    bitcoin_tx::BitcoinTx,
    ethereum_tx::metadata_v16_digest,
    finality::{bitcoin_finality_message, verify_falcon_finality},
    pins::V16DeploymentPins,
    tx::{EnchantedTx, Tx, VerificationPins},
};
use charms_data::{App, util};
use metadata::{app_key, created_reference, metadata_from, metadata_hash, reference_nft};
use serde::{Deserialize, Serialize};

include!(concat!(env!("OUT_DIR"), "/pins.rs"));

/// A v16 metadata version is this plus the proven block height, so it is above every legacy
/// version (Unix seconds).
pub const V16_METADATA_VERSION_BIT: u64 = 1 << 63;

/// Guest stdin: the token, the Bitcoin-final transaction that created its reference NFT, and the Ethereum target.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct MetadataGuestInput {
    /// Ethereum chain id bound into the metadata digest.
    pub chain_id: u64,
    /// Charms proxy address bound into the metadata digest.
    pub charms_proxy: [u8; 20],
    /// The token whose metadata gets certified.
    pub app: App,
    /// The transaction creating the token's reference NFT, carrying a Falcon-1024 finality
    /// certificate via [`BitcoinTx::Extended`].
    pub tx: BitcoinTx,
}

/// Deployment pins compiled into this guest.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Pins {
    /// Verification key of the v16 spell checker. `[0; 32]` until pinned.
    pub spell_vk: [u8; 32],
    /// Falcon-1024 key that v16 spell proofs verify under. `None` until pinned.
    pub v16_falcon_pubkey: Option<Vec<u8>>,
    /// Falcon-1024 key of the Bitcoin finality canister. `None` until pinned.
    pub bitcoin_finality_vkey: Option<Vec<u8>>,
}

impl Pins {
    /// Unset pins become `[0; 32]` and `None`, which [`process`] rejects.
    pub fn from_deployment(pins: &V16DeploymentPins) -> Self {
        Self {
            spell_vk: pins.spell_vk.unwrap_or_default(),
            v16_falcon_pubkey: pins.v16_falcon_pubkey.clone(),
            bitcoin_finality_vkey: pins.bitcoin_finality_vkey.clone(),
        }
    }
}

/// Pins from the build environment. Unset pins fail closed.
pub fn compiled_pins() -> Pins {
    Pins::from_deployment(
        &V16DeploymentPins::from_json(DEPLOYMENT_PINS_JSON).expect("build.rs validated the pins"),
    )
}

/// Decodes [`MetadataGuestInput`] and returns the 32 B `CharmsMetadata.v16Digest`.
pub fn process(stdin: &[u8], pins: &Pins) -> anyhow::Result<Vec<u8>> {
    ensure!(pins.spell_vk != [0; 32], "SPELL_VK is not pinned");
    let falcon_pubkey =
        (pins.v16_falcon_pubkey.clone()).context("V16_FALCON_PUBKEY is not pinned")?;
    ensure!(
        pins.bitcoin_finality_vkey.is_some(),
        "BITCOIN_FINALITY_VKEY is not pinned"
    );
    let input: MetadataGuestInput =
        util::read_exact(stdin).context("could not decode MetadataGuestInput")?;
    let nft = reference_nft(&input.app)?;

    let Some(cert) = input.tx.finality() else {
        bail!("the transaction needs a Bitcoin finality certificate");
    };
    let tx = input.tx.inner();
    let message = bitcoin_finality_message(&tx.compute_txid().to_byte_array(), cert.block_height);
    ensure!(
        verify_falcon_finality(
            pins.bitcoin_finality_vkey.as_deref(),
            &message,
            &cert.signature,
        ),
        "the Bitcoin finality certificate does not verify"
    );
    ensure!(
        cert.block_height < V16_METADATA_VERSION_BIT,
        "block_height must be below 2^63"
    );
    let version = V16_METADATA_VERSION_BIT + cert.block_height;

    let verification = VerificationPins {
        v16_falcon_pubkey: Some(falcon_pubkey),
        ..Default::default()
    };
    let spell = Tx::Bitcoin(input.tx.clone())
        .extract_and_verify_spell_with_pins(&pins.spell_vk, &verification)
        .context("the spell does not verify")?;
    let metadata = metadata_from(created_reference(&spell, &nft)?)?;
    Ok(metadata_v16_digest(
        input.chain_id,
        &input.charms_proxy,
        &app_key(&input.app),
        version,
        &metadata_hash(&metadata),
    )
    .to_vec())
}

#[cfg(test)]
mod tests;

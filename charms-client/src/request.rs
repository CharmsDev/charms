//! Prove-request types used to build a spell proof and the hosting chain transaction.

use crate::{
    BeamSource, NormalizedSpell,
    tx::{Chain, Tx},
};
use charms_data::{App, AppSignature, B32, Data, UtxoId, util};
use serde::{Deserialize, Serialize};
use serde_with::{DisplayFromStr, IfIsHumanReadable, base64::Base64, serde_as};
use std::collections::BTreeMap;

/// Fee address for each network name of one chain.
pub type FeeAddressForNetwork = BTreeMap<String, String>;

/// Charms fee schedule: addresses by chain and network, plus a cycle-based rate.
///
/// Version 16 has no Charms fee output. This type remains for the serialized schedule.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CharmsFee {
    /// Fee addresses for each chain (bitcoin, cardano, etc.) further broken down by network
    /// (mainnet, testnet, etc.).
    pub fee_addresses: BTreeMap<Chain, FeeAddressForNetwork>,
    /// Fee rate in sats per mega cycle.
    pub fee_rate: u64,
    /// Base fee in sats.
    pub fee_base: u64,
}

impl CharmsFee {
    /// Fee address for `chain` on `network`, if the schedule lists one.
    pub fn fee_address(&self, chain: &Chain, network: &str) -> Option<&str> {
        self.fee_addresses.get(chain).and_then(|fee_addresses| {
            fee_addresses
                .get(network)
                .map(|fee_address| fee_address.as_str())
        })
    }
}

serde_with::serde_conv!(
    NormalizedSpellHex,
    NormalizedSpell,
    |data: &NormalizedSpell| hex::encode(util::write(data).expect("failed to write Data")),
    |s: String| util::read(hex::decode(&s)?.as_slice())
);

serde_with::serde_conv!(
    DataHex,
    Data,
    |data: &Data| hex::encode(util::write(data).expect("failed to write Data")),
    |s: String| util::read(hex::decode(&s)?.as_slice())
);

/// Request to prove a spell on teeVM and build the hosting chain transaction.
#[serde_as]
#[derive(Debug, Serialize, Deserialize)]
pub struct ProveRequest {
    /// Spell to prove.
    #[serde_as(as = "IfIsHumanReadable<NormalizedSpellHex>")]
    pub spell: NormalizedSpell,
    /// Private inputs of each app, keyed by app.
    #[serde_as(as = "IfIsHumanReadable<BTreeMap<DisplayFromStr, DataHex>>")]
    #[serde(skip_serializing_if = "BTreeMap::is_empty", default)]
    pub app_private_inputs: BTreeMap<App, Data>,
    /// Beam source of each beamed input, keyed by input index.
    #[serde_as(as = "IfIsHumanReadable<BTreeMap<DisplayFromStr, _>>")]
    #[serde(skip_serializing_if = "BTreeMap::is_empty", default)]
    pub tx_ins_beamed_source_utxos: BTreeMap<usize, BeamSource>,
    /// App Wasm binaries keyed by verification key, or by Wasm hash for versioned apps.
    #[serde_as(as = "IfIsHumanReadable<BTreeMap<DisplayFromStr, Base64>>")]
    #[serde(skip_serializing_if = "BTreeMap::is_empty", default)]
    pub binaries: BTreeMap<B32, Vec<u8>>,
    /// Signatures over Wasm binary hashes, for versioned app modules. Keyed by app `vk`
    /// (which is the SHA256 of the signing public key).
    #[serde_as(as = "IfIsHumanReadable<BTreeMap<DisplayFromStr, _>>")]
    #[serde(skip_serializing_if = "BTreeMap::is_empty", default)]
    pub app_signatures: BTreeMap<B32, AppSignature>,
    /// Previous transactions that create the spell's inputs, references, and beam sources.
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub prev_txs: Vec<Tx>,
    /// Change address of the hosting chain. Unused for Ethereum.
    pub change_address: String,
    /// Fee rate in the hosting chain's units per virtual byte. Unused for Ethereum.
    #[serde(default)]
    pub fee_rate: f64,
    /// Chain that will host the proved spell.
    pub chain: Chain,
    /// Cardano collateral UTXO. Unused on other chains.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub collateral_utxo: Option<UtxoId>,
}

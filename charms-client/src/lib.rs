//! Spell verification and chain transaction types for Charms.
//!
//! The current protocol is version 16. A v16 spell proof is a 1280-byte Falcon-1024
//! (`Fn_Dsa_1024_V0_4_0`) signature from the teeVM spell-checker module.
//! [`is_correct_with_pins`] checks a [`SpellProverInput`]. [`tx::committed_normalized_spell`]
//! extracts and verifies the spell a [`tx::Tx`] carries.
//!
//! Released v0 to v15 proofs are SP1 gnark Groth16 proofs. Default features verify
//! those proofs. Build with `--no-default-features` to leave those checks out.

#![warn(missing_docs)]

use crate::{
    attestation::PublicKeyAttestation,
    ethereum_tx::EthereumTx,
    scrolls::is_coinbase_hosted_spell,
    tx::{Chain, EnchantedTx, Tx, by_txid, extended_normalized_spell},
};
#[cfg(any(feature = "app-runner", test))]
use crate::scrolls::{ScrollsPubkey, scrolls_signing_nonce};
#[cfg(any(feature = "app-runner", test))]
use anyhow::Context;
use anyhow::{anyhow, bail, ensure};
#[cfg(feature = "app-runner")]
use charms_app_runner::AppRunner;
#[cfg(any(feature = "app-runner", test))]
use charms_data::{SCROLL, is_simple_transfer};
use charms_data::{
    App, AppInput, B32, Charms, Data, NativeOutput, TOKEN, Transaction, TxId, UtxoId, VersionedApp,
    check,
};
use hex_literal::hex;
use serde::{Deserialize, Serialize};
use serde_with::{DisplayFromStr, IfIsHumanReadable, serde_as};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use teevm_core::SignatureScheme;

/// teeVM `public_keys` attestation wire types and serde helpers.
pub mod attestation;
/// Cardano transaction encoding, CNT mapping, and Cardano finality certificates.
pub mod cardano_tx;
/// Ethereum Charms records, native transfers, placeholders, and `transact` calldata.
pub mod ethereum_tx;
pub mod finality;
#[cfg(feature = "pre-v16-groth16")]
pub mod groth16_bn254;
/// Charms v16 deployment pins for build-time injection.
pub mod pins;
/// Prove-request types used to build a spell proof and the hosting chain transaction.
pub mod request;
pub mod scrolls;
/// Sorted-map deserialization for [`NormalizedSpell::app_public_inputs`].
pub mod sorted_app_map;
/// Chain-agnostic transaction types, verification pins, and spell-proof checks.
pub mod tx;
/// Unified UTXO-chain transaction encoding, `OP_RETURN` spell parsing, and Falcon-1024 finality
/// certificates for Bitcoin, Litecoin, and Dogecoin.
pub mod utxo_tx;
/// Re-export of [`utxo_tx`] so `charms_client::bitcoin_tx::*` callers continue to work.
pub use utxo_tx as bitcoin_tx;

pub use tx::{VerificationPins, verify_spell_proof};

/// Frozen verification key for released version `0`, implemented by the `charms-spell-checker` binary.
pub const V0_SPELL_VK: [u8; 32] =
    hex!("00e9398ac819e6dd281f81db3ada3fe5159c3cc40222b5ddb0e7584ed2327c5d");
/// Frozen verification key for released version `1`, implemented by the `charms-spell-checker` binary.
pub const V1_SPELL_VK: [u8; 32] =
    hex!("009f38f590ebca4c08c1e97b4064f39e4cd336eea4069669c5f5170a38a1ff97");
/// Frozen verification key for released version `2`, implemented by the `charms-spell-checker` binary.
pub const V2_SPELL_VK: [u8; 32] =
    hex!("00bd312b6026dbe4a2c16da1e8118d4fea31587a4b572b63155252d2daf69280");
/// Frozen verification key for released version `3`, implemented by the `charms-spell-checker` binary.
pub const V3_SPELL_VK: [u8; 32] =
    hex!("0034872b5af38c95fe82fada696b09a448f7ab0928273b7ac8c58ba29db774b9");
/// Frozen verification key for released version `4`, implemented by the `charms-spell-checker` binary.
pub const V4_SPELL_VK: [u8; 32] =
    hex!("00c707a155bf8dc18dc41db2994c214e93e906a3e97b4581db4345b3edd837c5");
/// Frozen verification key for released version `5`, implemented by the `charms-spell-checker` binary.
pub const V5_SPELL_VK: [u8; 32] =
    hex!("00e98665c417bd2e6e81c449af63b26ed5ad5c400ef55811b592450bf62c67cd");
/// Frozen verification key for released version `6`, implemented by the `charms-proof-wrapper` binary.
pub const V6_SPELL_VK: [u8; 32] =
    hex!("005a1df17094445572e4dd474b3e5dd9093936cba62ca3a62bb2ce63d9db8cba");
/// Frozen verification key for released version `7`, implemented by the `charms-proof-wrapper` binary.
pub const V7_SPELL_VK: [u8; 32] =
    hex!("0041d9843ec25ba04797a0ce29af364389f7eda9f7126ef39390c357432ad9aa");
/// Frozen verification key for released version `8`, implemented by the `charms-proof-wrapper` binary.
pub const V8_SPELL_VK: [u8; 32] =
    hex!("00e440d40e331c16bc4c78d2dbc6bb35876e6ea944e943de359a075e07385abc");
/// Frozen verification key for released version `9`, implemented by the `charms-proof-wrapper` binary.
pub const V9_SPELL_VK: [u8; 32] =
    hex!("00713f077ec2bd68157512835dc678053565a889935ecd5789ce2fa097c93ee9");
/// Frozen verification key for released version `10`, implemented by the `charms-proof-wrapper` binary.
pub const V10_SPELL_VK: [u8; 32] =
    hex!("00ccf030317cae019a4cd3c8557b2c5b522050e7e562e3adf287cd5ad596511f");
/// Frozen verification key for released version `11`, implemented by the `charms-proof-wrapper` binary.
pub const V11_SPELL_VK: [u8; 32] =
    hex!("00d41d49f54303acee4e7d064a31e0c9bd2e1bbdb60f39170a1461c71015c308");
/// Frozen verification key for released version `12`, implemented by the `charms-proof-wrapper` binary.
pub const V12_SPELL_VK: [u8; 32] =
    hex!("00cd44537c67da0dc50b88e794deed43c4507a862070ed83c99941789811a6a0");
/// Frozen verification key for released version `13`, implemented by the `charms-proof-wrapper` binary.
pub const V13_SPELL_VK: [u8; 32] =
    hex!("004ef5bd2f6ed0c33b022dcc263bde479421d81a82ca0cb1a99d9ff361f89895");
/// Frozen verification key for released version `14`, implemented by the `charms-proof-wrapper` binary.
pub const V14_SPELL_VK: [u8; 32] =
    hex!("001a2396afb7e376736d9cf82d33c0dec55cb66866bf7f141fdaa92ab70a0506");
/// Frozen verification key for released version `15`, implemented by the `charms-proof-wrapper` binary.
pub const V15_SPELL_VK: [u8; 32] =
    hex!("00425796f4c4fa050043eee14d801b4f935244e44aad6a28de0cd5cb3de0ae52");

/// Version `0` of the protocol.
pub const V0: u32 = 0;
/// Version `1` of the protocol.
pub const V1: u32 = 1;
/// Version `2` of the protocol.
pub const V2: u32 = 2;
/// Version `3` of the protocol.
pub const V3: u32 = 3;
/// Version `4` of the protocol.
pub const V4: u32 = 4;
/// Version `5` of the protocol.
pub const V5: u32 = 5;
/// Version `6` of the protocol.
pub const V6: u32 = 6;
/// Version `7` of the protocol.
pub const V7: u32 = 7;
/// Version `8` of the protocol.
pub const V8: u32 = 8;
/// Version `9` of the protocol.
pub const V9: u32 = 9;
/// Version `10` of the protocol.
pub const V10: u32 = 10;
/// Version `11` of the protocol.
pub const V11: u32 = 11;
/// Version `12` of the protocol.
pub const V12: u32 = 12;
/// Version `13` of the protocol.
pub const V13: u32 = 13;
/// Version `14` of the protocol.
pub const V14: u32 = 14;
/// Version `15` of the protocol.
pub const V15: u32 = 15;
/// Version `16` of the protocol.
pub const V16: u32 = 16;

/// Current version of the protocol.
pub const CURRENT_VERSION: u32 = V16;

/// Source of a beamed input: the UTXO that beamed the charms, with an optional nonce.
///
/// When the nonce is `Some`, its LE bytes are appended to the destination UTXO ID bytes
/// before hashing for comparison with the hash in the beaming transaction's `beamed_outs`.
#[serde_as]
#[cfg_attr(test, derive(test_strategy::Arbitrary))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BeamSource(
    /// UTXO that beamed the charms.
    #[serde_as(as = "IfIsHumanReadable<DisplayFromStr>")]
    pub UtxoId,
    /// Optional nonce appended as little-endian bytes before hashing the destination UTXO id.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub Option<u64>,
);

/// Maps the index of the charm's app in [`NormalizedSpell::app_public_inputs`] to the charm's
/// data.
pub type NormalizedCharms = BTreeMap<u32, Data>;

/// Normalized representation of a Charms transaction.
#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
pub struct NormalizedTransaction {
    /// (Optional) input UTXO list. Is None when serialized in the transaction: the transaction
    /// already lists all inputs. **Must** be in the order of the transaction inputs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ins: Option<Vec<UtxoId>>,

    /// Reference UTXO list. **May** be empty.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refs: Option<Vec<UtxoId>>,

    /// Output charms. **Must** be in the order of the transaction outputs.
    /// When proving spell correctness, we can't know the transaction ID yet.
    /// We only know the index of each output charm.
    /// **Must** be in the order of the hosting transaction's outputs.
    /// **Must not** be larger than the number of outputs in the hosting transaction.
    pub outs: Vec<NormalizedCharms>,

    /// Optional mapping from the beamed output index to the destination UtxoId hash.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub beamed_outs: Option<BTreeMap<u32, B32>>,

    /// Amounts of native coin in transaction outputs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coins: Option<Vec<NativeOutput>>,

    /// Indexes of outputs that MUST pay a Scrolls `scriptPubKey`: Taproot (P2TR / Schnorr) on
    /// Bitcoin or Litecoin, or P2PKH (ECDSA) on Dogecoin.
    ///
    /// Each listed output's key `P` comes from a teeVM `public_keys` attestation for the
    /// chain's Scrolls VK and [`scrolls::scrolls_signing_nonce`] of the first input and the
    /// output index, passed as [`SpellProverInput::scroll_attestations`].
    /// [`is_correct_with_pins`] checks that this set equals the attested indexes and that
    /// `coins[i].dest` matches [`scrolls::ScrollsPubkey::script_pubkey`] of `P`. Without
    /// attestations it returns `Ok(false)`, the "not yet bound" signal.
    ///
    /// Every spell-output containing a charm whose app has tag [`charms_data::SCROLL`]
    /// MUST have its index listed here.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scrolls: Option<BTreeSet<u32>>,
}

impl NormalizedTransaction {
    /// Return a sorted set of transaction IDs of the inputs.
    pub fn prev_txids(&self) -> Option<BTreeSet<&TxId>> {
        self.ins
            .as_ref()
            .map(|ins| ins.iter().map(|utxo_id| &utxo_id.0).collect())
    }
}

/// Proof of spell correctness.
pub type Proof = Vec<u8>;

/// Normalized representation of a spell.
/// Can be committed as public input.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct NormalizedSpell {
    /// Protocol version.
    pub version: u32,
    /// Transaction data.
    pub tx: NormalizedTransaction,
    /// Maps all `App`s in the transaction to (potentially empty) public input data.
    #[serde(deserialize_with = "sorted_app_map::deserialize")]
    pub app_public_inputs: BTreeMap<App, Data>,
    /// For versioned app modules: maps an app's `vk` (SHA256 of its signing public key) to the
    /// `version` number and Wasm `wasm_hash` that this spell binds the app to. Apps whose `vk`
    /// is absent from this map are simple (immutable): their `vk` is the SHA256 of their Wasm
    /// binary directly.
    #[serde(skip_serializing_if = "BTreeMap::is_empty", default)]
    pub versioned_apps: BTreeMap<B32, VersionedApp>,
}

impl Default for NormalizedSpell {
    fn default() -> Self {
        Self {
            version: CURRENT_VERSION,
            tx: Default::default(),
            app_public_inputs: Default::default(),
            versioned_apps: Default::default(),
        }
    }
}

/// SHA-256 of [`UtxoId::to_bytes`].
pub fn utxo_id_hash(utxo_id: &UtxoId) -> B32 {
    let hash = Sha256::digest(utxo_id.to_bytes());
    B32(hash.into())
}

/// SHA-256 of [`UtxoId::to_bytes`], then the little-endian nonce bytes when `nonce` is `Some`.
pub fn utxo_id_hash_with_nonce(utxo_id: &UtxoId, nonce: Option<u64>) -> B32 {
    let mut hash = Sha256::default();
    hash.update(utxo_id.to_bytes());
    if let Some(nonce) = nonce {
        hash.update(&nonce.to_le_bytes());
    }
    B32(hash.finalize().into())
}

/// Extract spells from previous transactions.
#[tracing::instrument(level = "debug", skip(prev_txs, spell_vk, pins))]
pub fn prev_spells(
    prev_txs: &[Tx],
    spell_vk: &[u8; 32],
    norm_spell: &NormalizedSpell,
    pins: &VerificationPins,
) -> anyhow::Result<BTreeMap<TxId, (NormalizedSpell, usize)>> {
    Ok(prev_spells_and_plain_cardano_txids(prev_txs, spell_vk, norm_spell, pins)?.0)
}

/// IDs of the Cardano transactions in `prev_txs` that carry no valid spell. Such a plain CNT
/// transfer contributes only its ledger `TOKEN` charms to [`prev_spells`], with no
/// `versioned_apps`.
pub fn plain_cardano_prev_txids(
    prev_txs: &[Tx],
    spell_vk: &[u8; 32],
    pins: &VerificationPins,
) -> BTreeSet<TxId> {
    prev_txs
        .iter()
        .filter(|tx| {
            matches!(tx, Tx::Cardano(cardano)
                if cardano.extract_and_verify_spell_with_pins(spell_vk, pins).is_err())
        })
        .map(Tx::tx_id)
        .collect()
}

/// [`prev_spells`] and [`plain_cardano_prev_txids`], verifying each transaction once.
fn prev_spells_and_plain_cardano_txids(
    prev_txs: &[Tx],
    spell_vk: &[u8; 32],
    norm_spell: &NormalizedSpell,
    pins: &VerificationPins,
) -> anyhow::Result<(BTreeMap<TxId, (NormalizedSpell, usize)>, BTreeSet<TxId>)> {
    let mut spells = BTreeMap::new();
    let mut plain_cardano_txids = BTreeSet::new();
    for tx in prev_txs {
        let spell = match tx {
            Tx::Cardano(cardano) => {
                let (spell, plain) =
                    cardano.virtual_spell_and_is_plain(spell_vk, norm_spell, pins)?;
                if plain {
                    plain_cardano_txids.insert(tx.tx_id());
                }
                spell
            }
            _ => extended_normalized_spell(spell_vk, norm_spell, tx, pins)?,
        };
        spells.insert(tx.tx_id(), (spell, tx.tx_outs_len()));
    }
    Ok((spells, plain_cardano_txids))
}

/// Check if the spell is well-formed.
#[tracing::instrument(level = "debug", skip(spell, prev_spells))]
pub fn well_formed(
    spell: &NormalizedSpell,
    prev_spells: &BTreeMap<TxId, (NormalizedSpell, usize)>,
    tx_ins_beamed_source_utxos: &BTreeMap<usize, BeamSource>,
) -> bool {
    check!(spell.version == CURRENT_VERSION);
    check!(ensure_no_zero_amounts(spell).is_ok());
    let directly_created_by_prev_txns = |utxo_id: &UtxoId| -> bool {
        let tx_id = utxo_id.0;
        prev_spells
            .get(&tx_id)
            .is_some_and(|(n_spell, num_tx_outs)| {
                let utxo_index = utxo_id.1;

                let is_beamed_out = beamed_out_to_hash(n_spell, utxo_index).is_some();

                (utxo_index as usize) < *num_tx_outs && !is_beamed_out
            })
    };
    check!({
        spell.tx.outs.iter().all(|n_charm| {
            n_charm
                .keys()
                .all(|&i| i < spell.app_public_inputs.len() as u32)
        })
    });
    let Some(tx_ins) = &spell.tx.ins else {
        eprintln!("no tx.ins");
        return false;
    };
    check!(
        (is_coinbase_hosted_spell(spell) || tx_ins.iter().all(directly_created_by_prev_txns))
            && (spell.tx.refs.iter().flatten()).all(directly_created_by_prev_txns)
    );
    let beamed_source_utxos_point_to_placeholder_dest_utxos = tx_ins_beamed_source_utxos
        .iter()
        .all(|(&i, beaming_source)| {
            let Some(tx_in_utxo_id) = tx_ins.get(i) else {
                return false;
            };
            let prev_txid = tx_in_utxo_id.0;
            let prev_tx = prev_spells.get(&prev_txid);
            let Some((prev_spell, _tx_outs)) = prev_tx else {
                // prev_tx should be provided, so we know it doesn't carry a spell
                return false;
            };
            // tx_in_utxo must exist and either have no Charms or be beamed out
            check!(
                (prev_spell.tx.outs)
                    .get(tx_in_utxo_id.1 as usize)
                    .is_none_or(|charms| charms.is_empty()
                        || beamed_out_to_hash(prev_spell, tx_in_utxo_id.1).is_some())
            );

            let beaming_source_utxo_id = &beaming_source.0;
            let beaming_txid = beaming_source_utxo_id.0;
            let beaming_utxo_index = beaming_source_utxo_id.1;

            prev_spells
                .get(&beaming_txid)
                .and_then(|(n_spell, _tx_outs)| beamed_out_to_hash(n_spell, beaming_utxo_index))
                .is_some_and(|dest_utxo_hash| {
                    dest_utxo_hash == &utxo_id_hash_with_nonce(tx_in_utxo_id, beaming_source.1)
                })
        });
    check!(beamed_source_utxos_point_to_placeholder_dest_utxos);
    true
}

/// Return the list of apps in the spell.
pub fn apps(spell: &NormalizedSpell) -> Vec<App> {
    spell.app_public_inputs.keys().cloned().collect()
}

/// Convert normalized spell to [`charms_data::Transaction`].
pub fn to_tx(
    spell: &NormalizedSpell,
    prev_spells: &BTreeMap<TxId, (NormalizedSpell, usize)>,
    tx_ins_beamed_source_utxos: &BTreeMap<usize, BeamSource>,
    prev_txs: &[Tx],
) -> anyhow::Result<Transaction> {
    let tx_ins = spell
        .tx
        .ins
        .as_ref()
        .ok_or_else(|| anyhow!("spell.tx.ins must be present"))?;
    let coinbase_hosted = is_coinbase_hosted_spell(spell);

    let tx_ins_beamed_source_utxos: BTreeMap<UtxoId, UtxoId> = tx_ins_beamed_source_utxos
        .iter()
        .map(|(&i, bs)| {
            let tx_in = tx_ins.get(i).ok_or_else(|| {
                anyhow!(
                    "beamed source input index {i} out of range (tx.ins len = {})",
                    tx_ins.len()
                )
            })?;
            Ok((tx_in.clone(), bs.0.clone()))
        })
        .collect::<anyhow::Result<_>>()?;

    let from_utxo_id = |utxo_id: &UtxoId| -> anyhow::Result<(UtxoId, Charms)> {
        if coinbase_hosted && tx_ins.contains(utxo_id) {
            return Ok((utxo_id.clone(), Charms::default()));
        }
        let (prev_spell, _) = prev_spells
            .get(&utxo_id.0)
            .ok_or_else(|| anyhow!("missing prev spell for utxo {utxo_id}"))?;
        let charms = match charms_in_utxo(prev_spell, utxo_id) {
            Some(charms) => charms,
            None => match tx_ins_beamed_source_utxos.get(utxo_id) {
                Some(beam_source_utxo_id) => {
                    let (beam_prev_spell, _) =
                        prev_spells.get(&beam_source_utxo_id.0).ok_or_else(|| {
                            anyhow!("missing prev spell for beam source utxo {beam_source_utxo_id}")
                        })?;
                    charms_in_utxo(beam_prev_spell, beam_source_utxo_id).unwrap_or_default()
                }
                None => Charms::default(),
            },
        };
        Ok((utxo_id.clone(), charms))
    };

    let from_normalized_charms =
        |n_charms: &NormalizedCharms| -> Charms { charms(spell, n_charms) };

    let coin_from_input = |utxo_id: &UtxoId| -> anyhow::Result<NativeOutput> {
        if coinbase_hosted {
            return Ok(NativeOutput {
                amount: 0,
                dest: vec![],
                content: None,
            });
        }
        let (prev_spell, _) = prev_spells
            .get(&utxo_id.0)
            .ok_or_else(|| anyhow!("missing prev spell for input utxo {utxo_id}"))?;
        let prev_coins = prev_spell
            .tx
            .coins
            .as_ref()
            .ok_or_else(|| anyhow!("prev spell for {} is missing coins", utxo_id.0))?;
        prev_coins.get(utxo_id.1 as usize).cloned().ok_or_else(|| {
            anyhow!(
                "input utxo {utxo_id} output index {} out of range (prev_coins len = {})",
                utxo_id.1,
                prev_coins.len()
            )
        })
    };

    let prev_txs = prev_txs.iter().map(|tx| (tx.tx_id(), tx.into())).collect();

    Ok(Transaction {
        ins: tx_ins
            .iter()
            .map(from_utxo_id)
            .collect::<anyhow::Result<_>>()?,
        refs: spell
            .tx
            .refs
            .iter()
            .flatten()
            .map(from_utxo_id)
            .collect::<anyhow::Result<_>>()?,
        outs: spell.tx.outs.iter().map(from_normalized_charms).collect(),
        coin_ins: Some(
            tx_ins
                .iter()
                .map(coin_from_input)
                .collect::<anyhow::Result<_>>()?,
        ),
        coin_outs: spell.tx.coins.clone(),
        prev_txs,
        app_public_inputs: spell.app_public_inputs.clone(),
    })
}

/// Charms on `utxo_id` in `prev_spell`, or `None` when that output is missing or empty.
pub fn charms_in_utxo(prev_spell: &NormalizedSpell, utxo_id: &UtxoId) -> Option<Charms> {
    (prev_spell.tx.outs)
        .get(utxo_id.1 as usize)
        .map(|n_charms| charms(prev_spell, n_charms))
        .filter(|c| !c.is_empty())
}

/// Return [`charms_data::Charms`] for the given [`NormalizedCharms`].
pub fn charms(spell: &NormalizedSpell, n_charms: &NormalizedCharms) -> Charms {
    let apps = apps(spell);
    n_charms
        .iter()
        .map(|(&i, data)| (apps[i as usize].clone(), data.clone()))
        .collect()
}

/// Input to [`is_correct_with_pins`] and [`is_correct_with_trusted_pins`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SpellProverInput {
    /// Verification key of the spell-checker that will certify this spell.
    pub self_spell_vk: [u8; 32],
    /// Previous transactions that create the spell's inputs, references, and beam sources.
    pub prev_txs: Vec<Tx>,
    /// Spell to check.
    pub spell: NormalizedSpell,
    /// Beam source of each beamed input, keyed by the input index in [`NormalizedTransaction::ins`].
    pub tx_ins_beamed_source_utxos: BTreeMap<usize, BeamSource>,
    /// App binaries, signatures, and private inputs. `None` allows only simple transfers.
    pub app_input: Option<AppInput>,
    /// teeVM `public_keys(self_spell_vk, [0; 32], {Fn_Dsa_1024_V0_4_0})` response carrying
    /// `V16_FALCON_PUBKEY`. Required by [`is_correct_with_pins`]; optional only for offline
    /// [`is_correct_with_trusted_pins`] checks.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub v16_pubkey_attestation: Option<PublicKeyAttestation>,
    /// For each output in [`NormalizedTransaction::scrolls`]: teeVM
    /// `public_keys(scrolls_vk, scrolls_signing_nonce(ins[0], vout), {scheme})`, where `scheme`
    /// is `Schnorr_Secp256k1` on Bitcoin/Litecoin and `Ecdsa_Secp256k1` on Dogecoin.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub scroll_attestations: Option<BTreeMap<u32, PublicKeyAttestation>>,
    /// Hosting chain of a coinbase-hosted spell, which has no hosting previous transaction.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub scroll_chain: Option<Chain>,
}

/// Previous transactions bound to `spell`: direct creators, plus Ethereum native-source
/// records filled from `prev_txs` when a native record omitted `input_sources`.
pub fn bind_prev_txs(
    spell: &NormalizedSpell,
    tx_ins_beamed_source_utxos: &BTreeMap<usize, BeamSource>,
    prev_txs: &[Tx],
) -> anyhow::Result<Vec<Tx>> {
    let direct = direct_prev_txids(spell, tx_ins_beamed_source_utxos);
    Ok(ethereum_tx::bind_native_sources(&direct, prev_txs)?)
}

/// `pins` with `v16_falcon_pubkey` replaced by the key attested for `self_spell_vk`.
/// Fails closed if `attestation` is `None`.
pub fn attested_pins(
    pins: &VerificationPins,
    self_spell_vk: &[u8; 32],
    attestation: Option<&PublicKeyAttestation>,
) -> anyhow::Result<VerificationPins> {
    let attestation =
        attestation.ok_or_else(|| anyhow!("missing V16_FALCON_PUBKEY attestation"))?;
    ensure!(
        pins.verify_attestation(attestation, self_spell_vk, &[0; 32]),
        "invalid V16_FALCON_PUBKEY attestation"
    );
    let key = attestation
        .key(SignatureScheme::Fn_Dsa_1024_V0_4_0)
        .ok_or_else(|| anyhow!("attestation has no Fn_Dsa_1024_V0_4_0 key"))?;
    if let Some(pinned) = &pins.v16_falcon_pubkey {
        ensure!(
            pinned.as_slice() == key,
            "attested V16_FALCON_PUBKEY differs from the pinned key"
        );
    }
    Ok(VerificationPins {
        v16_falcon_pubkey: Some(key.to_vec()),
        ..pins.clone()
    })
}

#[cfg(feature = "app-runner")]
fn ensure_unique_prev_txids(prev_txs: &[Tx]) -> anyhow::Result<()> {
    let mut seen = BTreeSet::new();
    for tx in prev_txs {
        let tx_id = tx.tx_id();
        ensure!(seen.insert(tx_id), "duplicate previous transaction {tx_id}");
    }
    Ok(())
}

/// Check if the spell is correct. `Ok(false)` means the Scrolls outputs are not bound yet.
///
/// Requires `input.v16_pubkey_attestation` to be `Some(...)` and verifies v16 previous proofs
/// only under that attested `V16_FALCON_PUBKEY`; fails closed if it is `None`.
#[cfg(feature = "app-runner")]
pub fn is_correct_with_pins(
    input: &SpellProverInput,
    pins: &VerificationPins,
) -> anyhow::Result<bool> {
    is_correct_inner(input, pins, false)
}

/// [`is_correct_with_pins`] for an offline host check whose `pins` come from its own build:
/// without `input.v16_pubkey_attestation`, v16 previous proofs verify under
/// `pins.v16_falcon_pubkey`. An attestation, when present, is still verified.
#[cfg(feature = "app-runner")]
pub fn is_correct_with_trusted_pins(
    input: &SpellProverInput,
    pins: &VerificationPins,
) -> anyhow::Result<bool> {
    is_correct_inner(input, pins, true)
}

#[cfg(feature = "app-runner")]
fn is_correct_inner(
    input: &SpellProverInput,
    pins: &VerificationPins,
    trust_pinned_falcon_key: bool,
) -> anyhow::Result<bool> {
    let SpellProverInput {
        self_spell_vk: spell_vk,
        prev_txs,
        spell,
        tx_ins_beamed_source_utxos,
        app_input,
        v16_pubkey_attestation,
        scroll_attestations,
        scroll_chain,
    } = input;

    ensure_unique_prev_txids(prev_txs)?;
    let pins = &match v16_pubkey_attestation {
        None if trust_pinned_falcon_key => pins.clone(),
        attestation => attested_pins(pins, spell_vk, attestation.as_ref())?,
    };
    let prev_owned = bind_prev_txs(spell, tx_ins_beamed_source_utxos, prev_txs)?;
    let prev_txs = &prev_owned;
    ensure_unique_prev_txids(prev_txs)?;

    ensure_ethereum_prev_txs_admissible(spell, prev_txs, pins)?;
    if hosting_ethereum_record(spell, prev_txs).is_some() {
        ethereum_tx::ensure_ethereum_output_coins(spell)?;
    }
    ensure!(beaming_txs_have_finality_proofs_with_pins(
        prev_txs,
        tx_ins_beamed_source_utxos,
        pins
    ));

    let (prev_spells, plain_cardano_txids) =
        prev_spells_and_plain_cardano_txids(prev_txs, spell_vk, spell, pins)?;

    ensure!(well_formed(spell, &prev_spells, tx_ins_beamed_source_utxos));

    ensure!(
        direct_prev_txids(spell, tx_ins_beamed_source_utxos)
            == prev_spells.keys().copied().collect(),
        "prev_txs must be exactly the transactions creating the spell's inputs and references \
         and its beam sources"
    );

    ensure_no_orphan_versioned_apps(spell)?;
    check_input_apps_are_referenced(spell, &prev_spells, tx_ins_beamed_source_utxos)?;
    check_prev_versioned_apps_consistency(&prev_spells)?;
    check_scroll_outputs_are_listed(spell)?;
    check_scroll_outputs_not_beamed(spell)?;

    let host = host_chain(spell, prev_txs, *scroll_chain)?;
    ensure_non_beam_prev_txs_match_host_chain(spell, prev_txs, host)?;

    let scrolls_ok = host_scrolls(
        spell,
        prev_txs,
        scroll_attestations.as_ref(),
        *scroll_chain,
        pins,
    )?;

    let apps = apps(spell);
    let charms_tx = to_tx(spell, &prev_spells, tx_ins_beamed_source_utxos, prev_txs)?;

    check_app_version_continuity_with_plain_cardano(
        spell,
        &prev_spells,
        tx_ins_beamed_source_utxos,
        &plain_cardano_txids,
    )?;

    // Apps whose version changes between any spent charm's prev spell and this spell.
    // Whenever the version changes, the new contract must actually run to authorize the
    // transition -- the previous spell only signed off on `(vk, prev_version, prev_wasm)`.
    let version_changed_apps = collect_version_changed_apps_with_plain_cardano(
        spell,
        &prev_spells,
        tx_ins_beamed_source_utxos,
        &plain_cardano_txids,
    );

    authorize_version_changes(spell, &version_changed_apps, app_input.as_ref())?;

    match app_input {
        None => {
            // Every app must be a simple transfer with an empty public input; the previous
            // spell's authentication of `(vk, version, wasm_hash)` is the only authorization
            // available.
            let non_simple_transfer_apps: Vec<_> = apps
                .iter()
                .filter(|app| !is_simple_transfer(app, &charms_tx))
                .map(|app| app.to_string())
                .collect();
            ensure!(
                non_simple_transfer_apps.is_empty(),
                "no app binaries provided, but the spell is not a simple transfer for: {:?}. \
                 Provide the app binaries so the contracts can run, or restructure the spell \
                 to preserve balances/state.",
                non_simple_transfer_apps
            );
            let apps_with_public_inputs: Vec<_> = apps
                .iter()
                .filter(|app| !spell.app_public_inputs.get(*app).is_some_and(Data::is_empty))
                .map(|app| app.to_string())
                .collect();
            ensure!(
                apps_with_public_inputs.is_empty(),
                "no app binaries provided, but non-empty app_public_inputs were supplied for: {:?}. \
                 Provide the app binaries so the contracts can run.",
                apps_with_public_inputs
            );
        }
        Some(app_input) => {
            // `version_changed_apps` is passed through to `run_all`, which uses it to
            // bypass the simple-transfer fast path for these apps -- so `is_simple_transfer`
            // is called at most once per app (inside `run_all`).
            apps_satisfied(
                app_input,
                &spell.versioned_apps,
                &spell.app_public_inputs,
                &charms_tx,
                &version_changed_apps,
            )?;
        }
    }

    Ok(scrolls_ok)
}

/// Gate on which a version change must hand off to the new app's contract: when any spent
/// charm's app version differs from the spending spell's, `app_input` MUST supply the new
/// Wasm binary so `run_all` can execute it and authorize the transition. Without binaries
/// (the `None` branch of [`is_correct_with_pins`]), no version change is permitted at all.
#[cfg(any(feature = "app-runner", test))]
fn authorize_version_changes(
    spell: &NormalizedSpell,
    version_changed_apps: &BTreeSet<App>,
    app_input: Option<&AppInput>,
) -> anyhow::Result<()> {
    if version_changed_apps.is_empty() {
        return Ok(());
    }
    let Some(app_input) = app_input else {
        return Err(anyhow!(
            "no app binaries provided, but versioned-app version changes were declared \
             for: {:?}. A version change requires running the new app binary to authorize \
             the transition.",
            version_changed_apps
                .iter()
                .map(|a| a.to_string())
                .collect::<Vec<_>>()
        ));
    };
    for app in version_changed_apps {
        let cur_va = spell.versioned_apps.get(&app.vk).ok_or_else(|| {
            anyhow!(
                "internal: app {} is in version_changed_apps but has no versioned_apps \
                 entry in the spending spell",
                app
            )
        })?;
        ensure!(
            app_input.app_binaries.contains_key(&cur_va.wasm_hash),
            "app {}: version is changing to {}; its new binary (wasm_hash {}) must be \
             supplied so the new contract can run and authorize the transition",
            app,
            cur_va.version,
            cur_va.wasm_hash
        );
    }
    Ok(())
}

/// Collect the set of apps whose version differs between a spent charm's source spell and
/// the spending spell. Beamed inputs are resolved to their beam-source spell, the same way
/// [`check_app_version_continuity`] does. Every source is treated as a verified spell; see
/// [`collect_version_changed_apps_with_plain_cardano`].
pub fn collect_version_changed_apps(
    spell: &NormalizedSpell,
    prev_spells: &BTreeMap<TxId, (NormalizedSpell, usize)>,
    tx_ins_beamed_source_utxos: &BTreeMap<usize, BeamSource>,
) -> BTreeSet<App> {
    collect_version_changed_apps_with_plain_cardano(
        spell,
        prev_spells,
        tx_ins_beamed_source_utxos,
        &BTreeSet::new(),
    )
}

/// [`collect_version_changed_apps`], where a charm spent from a [`plain_cardano_prev_txids`]
/// transaction has no version to continue: declaring one in `spell.versioned_apps` counts as a
/// change, so the signed binary must run to authorize it. Likewise, any app in
/// `spell.app_public_inputs` whose `app.vk` is in `spell.versioned_apps` without at least one
/// spent charm from a verified non-plain-Cardano spell already pinning `app.vk` to the exact same
/// `(version, wasm_hash)` is included so its signed binary must execute.
pub fn collect_version_changed_apps_with_plain_cardano(
    spell: &NormalizedSpell,
    prev_spells: &BTreeMap<TxId, (NormalizedSpell, usize)>,
    tx_ins_beamed_source_utxos: &BTreeMap<usize, BeamSource>,
    plain_cardano_txids: &BTreeSet<TxId>,
) -> BTreeSet<App> {
    let mut changed = BTreeSet::new();
    let mut pinned_vks = BTreeSet::new();
    if !is_coinbase_hosted_spell(spell)
        && let Some(tx_ins) = &spell.tx.ins
    {
        for (i, input_utxo_id) in tx_ins.iter().enumerate() {
            let source_utxo_id = tx_ins_beamed_source_utxos
                .get(&i)
                .map(|bs| &bs.0)
                .unwrap_or(input_utxo_id);
            let Some((source_spell, _)) = prev_spells.get(&source_utxo_id.0) else {
                continue;
            };
            let Some(prev_charms) = charms_in_utxo(source_spell, source_utxo_id) else {
                continue;
            };
            let is_plain_cardano = plain_cardano_txids.contains(&source_utxo_id.0);
            for app in prev_charms.keys() {
                let Some((vk, cur_va)) = spell.versioned_apps.get_key_value(&app.vk) else {
                    continue;
                };
                match source_spell.versioned_apps.get(vk) {
                    Some(prev_va) if !is_plain_cardano => {
                        if prev_va == cur_va {
                            pinned_vks.insert(vk);
                        } else {
                            changed.insert(app.clone());
                        }
                    }
                    _ => {
                        changed.insert(app.clone());
                    }
                }
            }
        }
    }
    for app in spell.app_public_inputs.keys() {
        if spell.versioned_apps.contains_key(&app.vk) && !pinned_vks.contains(&app.vk) {
            changed.insert(app.clone());
        }
    }
    changed
}

/// Every entry in `spell.versioned_apps` must correspond to at least one app in
/// `spell.app_public_inputs`. Without this, a prover bypassing the host-side validator
/// could commit a spell carrying "orphan" version pins for vks no app references —
/// those orphans then become part of `prev_spells` for any future spend, where
/// [`check_prev_versioned_apps_consistency`] would happily compare them and could
/// reject otherwise-valid spends whose other prev spell legitimately pinned the same
/// `(vk, version)` to a different `wasm_hash`. The check therefore lives inside
/// [`is_correct_with_pins`] (the check the v16 spell-checker runs), not just
/// in host-side request validation.
pub fn ensure_no_orphan_versioned_apps(spell: &NormalizedSpell) -> anyhow::Result<()> {
    let app_vks: BTreeSet<&B32> = spell.app_public_inputs.keys().map(|app| &app.vk).collect();
    for vk in spell.versioned_apps.keys() {
        ensure!(
            app_vks.contains(vk),
            "versioned_apps contains unused vk: {}",
            vk
        );
    }
    Ok(())
}

/// Every app that appears in any spent input UTXO's charms MUST also appear in the
/// spell's `app_public_inputs`. Without this rule, a spell could spend an input carrying
/// a charm for app `X` without listing `X` — `apps_satisfied` iterates only
/// `app_public_inputs`, so `X`'s contract would be bypassed entirely. For a token that
/// lets value be burned without authorization; for an NFT it lets the NFT be destroyed
/// without the app's permission.
///
/// For beamed inputs the "spent charms" come from the beam source's spell, so we resolve
/// the source spell + utxo the same way [`check_app_version_continuity`] does.
pub fn check_input_apps_are_referenced(
    spell: &NormalizedSpell,
    prev_spells: &BTreeMap<TxId, (NormalizedSpell, usize)>,
    tx_ins_beamed_source_utxos: &BTreeMap<usize, BeamSource>,
) -> anyhow::Result<()> {
    let Some(tx_ins) = &spell.tx.ins else {
        unreachable!("called after well_formed");
    };
    if is_coinbase_hosted_spell(spell) {
        return Ok(());
    }
    let referenced: BTreeSet<&App> = spell.app_public_inputs.keys().collect();

    for (i, input_utxo_id) in tx_ins.iter().enumerate() {
        let (source_spell, source_utxo_id) = match tx_ins_beamed_source_utxos.get(&i) {
            Some(beam_source) => {
                let beam_source_utxo_id = &beam_source.0;
                let (prev_spell, _) = prev_spells.get(&beam_source_utxo_id.0).ok_or_else(|| {
                    anyhow!(
                        "missing prev spell for beam source utxo {} (input #{})",
                        beam_source_utxo_id,
                        i
                    )
                })?;
                (prev_spell, beam_source_utxo_id)
            }
            None => {
                let (prev_spell, _) = prev_spells.get(&input_utxo_id.0).ok_or_else(|| {
                    anyhow!(
                        "missing prev spell for input utxo {} (input #{})",
                        input_utxo_id,
                        i
                    )
                })?;
                (prev_spell, input_utxo_id)
            }
        };
        let Some(input_charms) = charms_in_utxo(source_spell, source_utxo_id) else {
            continue;
        };
        for app in input_charms.keys() {
            ensure!(
                referenced.contains(app),
                "input #{} ({}) carries a charm for app {}, but the spending spell does not \
                 list it in `app_public_inputs`. Spending (or burning) the charm requires \
                 the app to be referenced so its contract can authorize the operation.",
                i,
                source_utxo_id,
                app
            );
        }
    }
    Ok(())
}

/// Enforce that all `prev_spells` agree on the Wasm binary hash for any `(vk, version)`
/// pair they share. A spending spell references several previous transactions and each one
/// independently declares `versioned_apps`; this check rejects the case where two of them
/// claim the same vk + version but bind it to different binaries.
pub fn check_prev_versioned_apps_consistency(
    prev_spells: &BTreeMap<TxId, (NormalizedSpell, usize)>,
) -> anyhow::Result<()> {
    let mut seen: BTreeMap<(&B32, u32), (&B32, &TxId)> = BTreeMap::new();
    for (tx_id, (prev_spell, _)) in prev_spells {
        for (vk, va) in &prev_spell.versioned_apps {
            let key = (vk, va.version);
            match seen.get(&key) {
                Some((prev_hash, prev_source)) => {
                    ensure!(
                        *prev_hash == &va.wasm_hash,
                        "inconsistent Wasm hash for versioned app (vk={}, version={}): {} (in tx {}) vs {} (in tx {})",
                        vk,
                        va.version,
                        prev_hash,
                        prev_source,
                        va.wasm_hash,
                        tx_id
                    );
                }
                None => {
                    seen.insert(key, (&va.wasm_hash, tx_id));
                }
            }
        }
    }
    Ok(())
}

/// Enforce versioned-app continuity from spent charms to the spending spell:
///
/// 1. If the app version stays the same, the Wasm binary hash MUST stay the same.
/// 2. The app version in the spending spell MUST be the same, higher, or `0`.
/// 3. Version `0` is immutable: if the spent charm's app version is `0`, the spending spell's
///    version MUST also be `0`.
///
/// Note: when the version *changes* (rule 2's "higher" or drop-to-`0` case), the spending
/// spell is required by [`is_correct_with_pins`] to supply the new Wasm binary and actually run it,
/// so the new contract authorizes the transition. That requirement is enforced in
/// [`is_correct_with_pins`], not here, which is why this function no longer needs to inspect whether
/// the spell is a "simple transfer" for the app.
///
/// The check is per-input-UTXO, per-app-vk. For beamed inputs, the "previous" spell is the
/// beam source's spell (since that is where the spent charm's metadata lives).
///
/// Scope notes:
/// - Reference inputs (`spell.tx.refs`) are **not** consulted here: refs are read-only and don't
///   "spend" a charm, so the version-bump rules don't apply. Cross-tx version consistency for
///   ref-source spells is still enforced by [`check_prev_versioned_apps_consistency`], which sees
///   every prev spell.
/// - This function tolerates the case where a spent charm's `vk` is not referenced by the spending
///   spell (no successor `(version, wasm_hash)` to constrain). In the full [`is_correct_with_pins`] flow that
///   situation is independently rejected earlier by [`check_input_apps_are_referenced`], because
///   allowing it would let an app's contract be bypassed entirely. Keeping the local tolerance here
///   makes this function a pure per-input rule that can be reasoned about in isolation.
/// - Every source is treated as a verified spell; see
///   [`check_app_version_continuity_with_plain_cardano`].
pub fn check_app_version_continuity(
    spell: &NormalizedSpell,
    prev_spells: &BTreeMap<TxId, (NormalizedSpell, usize)>,
    tx_ins_beamed_source_utxos: &BTreeMap<usize, BeamSource>,
) -> anyhow::Result<()> {
    check_app_version_continuity_with_plain_cardano(
        spell,
        prev_spells,
        tx_ins_beamed_source_utxos,
        &BTreeSet::new(),
    )
}

/// [`check_app_version_continuity`], where a charm spent from a [`plain_cardano_prev_txids`]
/// transaction has no version to continue: the spending spell may declare one, and
/// [`collect_version_changed_apps_with_plain_cardano`] then requires its signed binary to run.
pub fn check_app_version_continuity_with_plain_cardano(
    spell: &NormalizedSpell,
    prev_spells: &BTreeMap<TxId, (NormalizedSpell, usize)>,
    tx_ins_beamed_source_utxos: &BTreeMap<usize, BeamSource>,
    plain_cardano_txids: &BTreeSet<TxId>,
) -> anyhow::Result<()> {
    let Some(tx_ins) = &spell.tx.ins else {
        unreachable!("called after well_formed");
    };
    if is_coinbase_hosted_spell(spell) {
        return Ok(());
    }

    let referenced_vks: BTreeSet<&B32> = spell.app_public_inputs.keys().map(|a| &a.vk).collect();

    for (i, input_utxo_id) in tx_ins.iter().enumerate() {
        // Resolve which prev spell + utxo carries the spent charms (handling beaming).
        let (source_spell, source_utxo_id) = match tx_ins_beamed_source_utxos.get(&i) {
            Some(beam_source) => {
                let beam_source_utxo_id = &beam_source.0;
                let (prev_spell, _) = prev_spells.get(&beam_source_utxo_id.0).ok_or_else(|| {
                    anyhow!(
                        "missing prev spell for beam source utxo {} (input #{})",
                        beam_source_utxo_id,
                        i
                    )
                })?;
                (prev_spell, beam_source_utxo_id)
            }
            None => {
                let (prev_spell, _) = prev_spells.get(&input_utxo_id.0).ok_or_else(|| {
                    anyhow!(
                        "missing prev spell for input utxo {} (input #{})",
                        input_utxo_id,
                        i
                    )
                })?;
                (prev_spell, input_utxo_id)
            }
        };

        let Some(prev_charms) = charms_in_utxo(source_spell, source_utxo_id) else {
            continue;
        };

        for app in prev_charms.keys() {
            let Some(prev_ver) = source_spell.versioned_apps.get(&app.vk) else {
                // Prev spell treated this app as a simple (immutable) app -- its `vk` is
                // SHA-256 of the binary itself. The spending spell must continue to treat
                // it as simple; introducing a `versioned_apps` entry here would silently
                // re-anchor the charm to an arbitrary `(version, wasm_hash)` that nobody
                // ever signed (the simple-transfer path would skip the signature check).
                // A plain Cardano transfer carries no spell, so it lost the version rather
                // than declaring the app simple; there the declaration is a version change.
                ensure!(
                    plain_cardano_txids.contains(&source_utxo_id.0)
                        || !spell.versioned_apps.contains_key(&app.vk),
                    "input #{} ({}), app {}: the spent charm is from a previous spell that \
                     treated this app as simple (no `versioned_apps` entry); the spending \
                     spell cannot retroactively declare it versioned",
                    i,
                    source_utxo_id,
                    app
                );
                continue;
            };

            // Burn / drop: the spending spell doesn't reference this vk at all, so there
            // is no successor (version, wasm_hash) to constrain. In the full `is_correct`
            // flow this is unreachable (`check_input_apps_are_referenced` rejects it
            // first), but the function is also called in isolation by tests, so the
            // local tolerance stays.
            if !referenced_vks.contains(&app.vk) {
                continue;
            }

            let cur_ver = spell.versioned_apps.get(&app.vk).ok_or_else(|| {
                anyhow!(
                    "input #{} ({}): spent charm with versioned app {} is referenced in the \
                     spending spell, but the spending spell does not declare it in \
                     `versioned_apps`",
                    i,
                    source_utxo_id,
                    app
                )
            })?;

            if prev_ver.version == 0 {
                // Rule 3: version 0 is immutable.
                ensure!(
                    cur_ver.version == 0,
                    "input #{} ({}), app {}: spent version is 0, spending spell version must \
                     also be 0 (got {})",
                    i,
                    source_utxo_id,
                    app,
                    cur_ver.version
                );
            } else {
                // Rule 2: spending version must be same, higher, or 0.
                ensure!(
                    cur_ver.version == 0 || cur_ver.version >= prev_ver.version,
                    "input #{} ({}), app {}: spending version ({}) must be 0, equal to, or \
                     higher than the spent version ({})",
                    i,
                    source_utxo_id,
                    app,
                    cur_ver.version,
                    prev_ver.version
                );
            }

            // Rule 1: same version implies same Wasm binary hash.
            if cur_ver.version == prev_ver.version {
                ensure!(
                    cur_ver.wasm_hash == prev_ver.wasm_hash,
                    "input #{} ({}), app {}: spending and spent versions are both {}, but Wasm \
                     hashes differ (spent: {}, spending: {})",
                    i,
                    source_utxo_id,
                    app,
                    cur_ver.version,
                    prev_ver.wasm_hash,
                    cur_ver.wasm_hash
                );
            }
        }
    }
    Ok(())
}

/// Every beam source transaction carries a finality certificate valid under `pins`.
pub fn beaming_txs_have_finality_proofs_with_pins(
    prev_txs: &[Tx],
    tx_ins_beamed_source_utxos: &BTreeMap<usize, BeamSource>,
    pins: &VerificationPins,
) -> bool {
    let prev_txs_by_txid: BTreeMap<TxId, Tx> = by_txid(prev_txs);
    let beaming_source_txids: BTreeSet<&TxId> = tx_ins_beamed_source_utxos
        .values()
        .map(|bs| &(bs.0).0)
        .collect::<BTreeSet<_>>();
    beaming_source_txids.iter().all(|&txid| {
        prev_txs_by_txid
            .get(txid)
            .is_some_and(|tx| tx.proven_final_with_pins(pins))
    })
}

#[cfg(feature = "app-runner")]
fn apps_satisfied(
    app_input: &AppInput,
    versioned_apps: &BTreeMap<B32, VersionedApp>,
    app_public_inputs: &BTreeMap<App, Data>,
    tx: &Transaction,
    version_changed_apps: &BTreeSet<App>,
) -> anyhow::Result<()> {
    let app_runner = AppRunner::new(false);
    app_runner
        .run_all(
            &app_input.app_binaries,
            versioned_apps,
            &app_input.app_signatures,
            &tx,
            app_public_inputs,
            &app_input.app_private_inputs,
            version_changed_apps,
        )
        .context("all apps should run successfully")?;
    Ok(())
}

/// The hosting record is the tx that created `spell.tx.ins[0]`. Beam-source txs are
/// also in `prev_txs` and may live on a different chain, so this does not look at an
/// arbitrary Ethereum entry.
fn hosting_ethereum_record<'a>(
    spell: &NormalizedSpell,
    prev_txs: &'a [Tx],
) -> Option<&'a EthereumTx> {
    let first = spell.tx.ins.as_ref()?.first()?;
    prev_txs.iter().find_map(|tx| match tx {
        Tx::Ethereum(record) if record.tx_id() == first.0 => Some(record),
        _ => None,
    })
}

/// The transactions creating the spell's inputs and references, and its beam sources. The
/// synthetic input of a coinbase-hosted spell has no creating transaction.
fn direct_prev_txids(
    spell: &NormalizedSpell,
    tx_ins_beamed_source_utxos: &BTreeMap<usize, BeamSource>,
) -> BTreeSet<TxId> {
    let ins = (spell.tx.ins.iter().flatten()).filter(|_| !is_coinbase_hosted_spell(spell));
    ins.chain(spell.tx.refs.iter().flatten())
        .map(|utxo| utxo.0)
        .chain(tx_ins_beamed_source_utxos.values().map(|source| source.0.0))
        .collect()
}

fn spell_input_and_ref_txids(spell: &NormalizedSpell) -> BTreeSet<TxId> {
    spell
        .tx
        .ins
        .iter()
        .flatten()
        .chain(spell.tx.refs.iter().flatten())
        .map(|utxo| utxo.0)
        .collect()
}

/// Each Ethereum previous transaction is final, or it created an input or reference of an
/// Ethereum-hosted spell on the same chain and Charms contract.
pub fn ensure_ethereum_prev_txs_admissible(
    spell: &NormalizedSpell,
    prev_txs: &[Tx],
    pins: &VerificationPins,
) -> anyhow::Result<()> {
    let host = hosting_ethereum_record(spell, prev_txs);
    let created = spell_input_and_ref_txids(spell);
    for tx in prev_txs {
        let Tx::Ethereum(record) = tx else {
            continue;
        };
        if record.proven_final_with_pins(pins) {
            continue;
        }
        let spent_here = created.contains(&record.tx_id());
        let Some(host) = host.filter(|_| spent_here) else {
            return Err(anyhow!(
                "Ethereum previous transaction {} is not final and did not \
                 create an input or reference of an Ethereum-hosted spell",
                record.tx_id()
            ));
        };
        ensure!(
            record.chain_id == host.chain_id && record.charms == host.charms,
            "Ethereum previous transaction {} is not on the same chain \
             and contract as the hosting record",
            record.tx_id()
        );
    }
    Ok(())
}

/// The transaction that created `spell.tx.ins[0]` is the spell's host.
/// A request for a different chain cannot be built after proving.
pub fn ensure_requested_chain_matches_host(
    chain: Chain,
    spell: &NormalizedSpell,
    prev_txs: &[Tx],
) -> anyhow::Result<()> {
    let Some(first) = spell.tx.ins.as_ref().and_then(|ins| ins.first()) else {
        return Ok(());
    };
    let Some(host) = prev_txs.iter().find(|tx| tx.tx_id() == first.0) else {
        return Ok(());
    };
    let hosted = match host {
        Tx::Bitcoin(_) => Chain::Bitcoin,
        Tx::Cardano(_) => Chain::Cardano,
        Tx::Dogecoin(_) => Chain::Dogecoin,
        Tx::Ethereum(_) => Chain::Ethereum,
        Tx::Litecoin(_) => Chain::Litecoin,
    };
    ensure!(
        chain == hosted,
        "spell is hosted on {} but the requested chain is {}",
        hosted.as_ref(),
        chain.as_ref()
    );
    Ok(())
}

fn hosting_tx<'a>(spell: &NormalizedSpell, prev_txs: &'a [Tx]) -> Option<&'a Tx> {
    let first = spell.tx.ins.as_ref()?.first()?;
    prev_txs.iter().find(|tx| tx.tx_id() == first.0)
}

/// The chain hosting `spell`, resolved from its first input's previous transaction (or
/// `scroll_chain` for a coinbase-hosted spell). Rejects any mismatch between `scroll_chain`
/// and the hosting chain, and rejects coinbase-hosted spells without a UTXO `scroll_chain`.
pub fn host_chain(
    spell: &NormalizedSpell,
    prev_txs: &[Tx],
    scroll_chain: Option<Chain>,
) -> anyhow::Result<Chain> {
    if is_coinbase_hosted_spell(spell) {
        let Some(declared) = scroll_chain else {
            bail!("cannot determine the chain hosting a coinbase-hosted spell");
        };
        ensure!(
            matches!(declared, Chain::Bitcoin | Chain::Litecoin | Chain::Dogecoin),
            "coinbase-hosted spells are only valid on UTXO chains, not {}",
            declared.as_ref()
        );
        return Ok(declared);
    }
    let host = hosting_tx(spell, prev_txs)
        .map(Chain::from)
        .ok_or_else(|| anyhow!("cannot determine the chain hosting the spell"))?;
    if let Some(declared) = scroll_chain {
        ensure!(
            host == declared,
            "Scrolls chain {} differs from the hosting chain {}",
            declared.as_ref(),
            host.as_ref()
        );
    }
    Ok(host)
}

/// Reject any direct input or reference whose previous transaction is on a different chain
/// than `host_chain`. Beam sources remain allowed on other chains.
pub fn ensure_non_beam_prev_txs_match_host_chain(
    spell: &NormalizedSpell,
    prev_txs: &[Tx],
    host_chain: Chain,
) -> anyhow::Result<()> {
    let chain_by_txid: BTreeMap<TxId, Chain> = prev_txs
        .iter()
        .map(|tx| (tx.tx_id(), Chain::from(tx)))
        .collect();
    let direct_inputs = (!is_coinbase_hosted_spell(spell))
        .then_some(spell.tx.ins.as_deref())
        .flatten()
        .into_iter()
        .flatten();
    for utxo in direct_inputs.chain(spell.tx.refs.iter().flatten()) {
        let &tx_chain = chain_by_txid
            .get(&utxo.0)
            .ok_or_else(|| anyhow!("missing previous transaction {} for non-beam UTXO", utxo.0))?;
        ensure!(
            tx_chain == host_chain,
            "non-beam previous transaction {} is on {}, but the spell is hosted on {}",
            utxo.0,
            tx_chain.as_ref(),
            host_chain.as_ref()
        );
    }
    Ok(())
}

#[cfg(any(feature = "app-runner", test))]
fn host_scrolls(
    spell: &NormalizedSpell,
    prev_txs: &[Tx],
    attestations: Option<&BTreeMap<u32, PublicKeyAttestation>>,
    scroll_chain: Option<Chain>,
    pins: &VerificationPins,
) -> anyhow::Result<bool> {
    let Some(scrolls) = spell.tx.scrolls.as_ref().filter(|s| !s.is_empty()) else {
        return Ok(true);
    };
    let chain = host_chain(spell, prev_txs, scroll_chain)?;
    let (scrolls_vk, scheme) = match chain {
        Chain::Bitcoin => (&pins.scrolls_bitcoin_vk, SignatureScheme::Schnorr_Secp256k1),
        Chain::Litecoin => (
            &pins.scrolls_litecoin_vk,
            SignatureScheme::Schnorr_Secp256k1,
        ),
        Chain::Dogecoin => (&pins.scrolls_dogecoin_vk, SignatureScheme::Ecdsa_Secp256k1),
        Chain::Cardano | Chain::Ethereum => return Ok(true),
    };
    ensure!(
        *scrolls_vk != [0; 32],
        "the {} Scrolls VK is not pinned",
        chain.as_ref()
    );
    let Some(attestations) = attestations else {
        return Ok(false);
    };
    let attested: BTreeSet<u32> = attestations.keys().copied().collect();
    ensure!(
        scrolls == &attested,
        "attested Scrolls outputs ({:?}) do not match `tx.scrolls` ({:?})",
        attested,
        scrolls
    );
    let coins = (spell.tx.coins.as_ref())
        .ok_or_else(|| anyhow!("spell with Scrolls outputs must have `tx.coins` set"))?;
    let first_input = (spell.tx.ins.as_ref().and_then(|ins| ins.first()))
        .ok_or_else(|| anyhow!("spell with Scrolls outputs must have a first input"))?;
    for (&vout, attestation) in attestations {
        ensure!(
            pins.verify_attestation(
                attestation,
                scrolls_vk,
                &scrolls_signing_nonce(first_input, vout),
            ),
            "scroll output #{vout}: invalid Scrolls key attestation"
        );
        let key = attestation
            .key(scheme)
            .ok_or_else(|| anyhow!("scroll output #{vout}: no {scheme} key attested"))?;
        let pubkey = ScrollsPubkey::from_bytes(scheme, key)
            .with_context(|| format!("scroll output #{vout}: invalid {scheme} key"))?;
        let coin = coins.get(vout as usize).ok_or_else(|| {
            anyhow!(
                "scroll output #{vout} is beyond the {} coin outputs",
                coins.len()
            )
        })?;
        ensure!(
            coin.dest == pubkey.script_pubkey().as_bytes(),
            "scroll output #{vout} does not pay the attested Scrolls output"
        );
    }
    Ok(true)
}

/// Every output that carries a charm whose app has tag [`SCROLL`] MUST have its index
/// listed in `spell.tx.scrolls`, and every index in `spell.tx.scrolls` MUST point at a
/// real spell output (`< spell.tx.outs.len()`). Binding each listed output to an attested
/// Scrolls key lives in the private Scrolls host check. These structural rules apply
/// regardless of chain. On Cardano the SCROLL app behaves as a regular non-token app, but
/// the index still has to be declared so the spell shape stays uniform across chains.
#[cfg(any(feature = "app-runner", test))]
fn check_scroll_outputs_are_listed(spell: &NormalizedSpell) -> anyhow::Result<()> {
    let outs_len = spell.tx.outs.len() as u32;
    if let Some(scrolls) = spell.tx.scrolls.as_ref() {
        for &i in scrolls {
            ensure!(
                i < outs_len,
                "`tx.scrolls` references output #{} but the spell only has {} output(s)",
                i,
                outs_len
            );
        }
    }
    let apps = apps(spell);
    for (i, n_charm) in spell.tx.outs.iter().enumerate() {
        let has_scroll = n_charm
            .keys()
            .any(|&app_i| apps[app_i as usize].tag == SCROLL);
        if has_scroll {
            let listed = spell
                .tx
                .scrolls
                .as_ref()
                .is_some_and(|s| s.contains(&(i as u32)));
            ensure!(
                listed,
                "output #{} carries a SCROLL-tagged charm but is not listed in `tx.scrolls`",
                i
            );
        }
    }
    Ok(())
}

/// Reject any spell where an output index appears in both `tx.scrolls` and `tx.beamed_outs`.
///
/// `beamed_outs` is not exposed to app `Transaction`, so listing a Scrolls output as beamed
/// would permanently strand its locked native coins while minted tokens continue circulating.
pub fn check_scroll_outputs_not_beamed(spell: &NormalizedSpell) -> anyhow::Result<()> {
    if let (Some(scrolls), Some(beamed_outs)) = (&spell.tx.scrolls, &spell.tx.beamed_outs) {
        for &i in scrolls {
            ensure!(
                !beamed_outs.contains_key(&i),
                "output #{i} cannot appear in both `tx.scrolls` and `tx.beamed_outs`"
            );
        }
    }
    Ok(())
}

/// Reject a token charm whose output amount is zero.
pub fn ensure_no_zero_amounts(norm_spell: &NormalizedSpell) -> anyhow::Result<()> {
    let apps = apps(norm_spell);
    for out in &norm_spell.tx.outs {
        for (i, data) in out {
            let app = apps
                .get(*i as usize)
                .ok_or(anyhow!("no app for index {}", i))?;
            if app.tag == TOKEN {
                ensure!(
                    data.value::<u64>()? != 0,
                    "zero output amount for app {}",
                    app
                );
            };
        }
    }
    Ok(())
}

/// Destination UTXO hash of beamed output `i`, if [`NormalizedTransaction::beamed_outs`] lists it.
pub fn beamed_out_to_hash(spell: &NormalizedSpell, i: u32) -> Option<&B32> {
    (spell.tx.beamed_outs)
        .as_ref()
        .and_then(|beamed| beamed.get(&i))
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::bitcoin_tx::LitecoinTx;
    #[cfg(feature = "app-runner")]
    use crate::bitcoin_tx::{
        BitcoinTx,
        test_support::{proven_v16_tx, spending},
    };
    #[cfg(feature = "app-runner")]
    use crate::cardano_tx::test_support::plain_token_transfer;
    #[cfg(feature = "app-runner")]
    use crate::scrolls::coinbase_utxo_id;
    use crate::scrolls::{scrolls_p2pkh_script_pubkey, scrolls_p2tr_script_pubkey};
    use crate::tx::{
        EnchantedTx,
        test_falcon::{self, attest},
    };
    use crate::{BeamSource, NormalizedSpell};
    #[cfg(feature = "app-runner")]
    use bitcoin::{hashes::Hash, secp256k1::Message};
    use bitcoin::{
        CompressedPublicKey,
        secp256k1::{Keypair, PublicKey, Secp256k1, SecretKey, XOnlyPublicKey},
    };
    #[cfg(feature = "app-runner")]
    use charms_data::AppSignature;
    use charms_data::{App, Data, NativeOutput, TxId, UtxoId, VersionedApp, util};
    #[cfg(feature = "app-runner")]
    use rand_chacha::{ChaCha20Rng, rand_core::SeedableRng};
    use std::str::FromStr;
    use test_strategy::proptest;

    #[cfg(feature = "app-runner")]
    fn prover_input(spell: NormalizedSpell, prev_txs: Vec<Tx>) -> SpellProverInput {
        SpellProverInput {
            self_spell_vk: [0; 32],
            prev_txs,
            spell,
            tx_ins_beamed_source_utxos: BTreeMap::new(),
            app_input: None,
            v16_pubkey_attestation: None,
            scroll_attestations: None,
            scroll_chain: None,
        }
    }

    #[test]
    fn dummy() {}

    #[test]
    #[cfg(feature = "app-runner")]
    fn an_ethereum_prev_tx_is_not_a_verified_spell() {
        let mut salt = [0u8; 32];
        salt[31] = 7;
        let carried: NormalizedSpell = serde_yaml::from_str(
            r#"
version: 16
tx:
  outs:
    - {}
  coins:
    - amount: 0
      dest: "0102030405060708090a0b0c0d0e0f1011121314"
app_public_inputs: {}
"#,
        )
        .unwrap();
        let plan = crate::ethereum_tx::plan_placeholder(
            &carried,
            &crate::ethereum_tx::PlaceholderRequest {
                chain_id: 1,
                charms: [0x33; 20],
                caller: [0x11; 20],
                salt,
                nonce: None,
            },
        )
        .unwrap();
        plan.record.extract_and_verify_spell(&[0; 32]).unwrap();
        let tx_id = plan.record.tx_id();
        let input = prover_input(carried, vec![crate::tx::Tx::Ethereum(plan.record)]);
        let err = is_correct_with_trusted_pins(&input, &VerificationPins::default()).unwrap_err();
        assert_eq!(
            err.to_string(),
            format!(
                "Ethereum previous transaction {} is not final and did not \
                 create an input or reference of an Ethereum-hosted spell",
                tx_id
            )
        );
    }

    fn b32(hex: &str) -> B32 {
        B32::from_str(hex).unwrap()
    }

    /// Build a `(spell, prev_spells)` pair where the spending spell has a single input UTXO
    /// pointing at a previous spell whose output 0 carries one charm for `app`.
    fn build_continuity_fixture(
        app: App,
        prev_ver: Option<VersionedApp>,
        cur_ver: Option<VersionedApp>,
        reference_in_spending: bool,
    ) -> (NormalizedSpell, BTreeMap<TxId, (NormalizedSpell, usize)>) {
        let prev_tx_id =
            TxId::from_str("1111111111111111111111111111111111111111111111111111111111111111")
                .unwrap();
        let prev_utxo = UtxoId(prev_tx_id, 0);

        let mut prev_spell = NormalizedSpell::default();
        prev_spell.tx.ins = Some(vec![]);
        prev_spell.tx.refs = Some(vec![]);
        prev_spell.tx.outs = vec![{
            let mut c = NormalizedCharms::new();
            c.insert(0, Data::empty());
            c
        }];
        prev_spell
            .tx
            .coins
            .get_or_insert_with(Vec::new)
            .push(NativeOutput {
                amount: 0,
                dest: vec![],
                content: None,
            });
        prev_spell
            .app_public_inputs
            .insert(app.clone(), Data::empty());
        if let Some(v) = prev_ver {
            prev_spell.versioned_apps.insert(app.vk.clone(), v);
        }

        let mut spell = NormalizedSpell::default();
        spell.tx.ins = Some(vec![prev_utxo.clone()]);
        spell.tx.outs = vec![];
        if reference_in_spending {
            spell.app_public_inputs.insert(app.clone(), Data::empty());
        }
        if let Some(v) = cur_ver {
            spell.versioned_apps.insert(app.vk.clone(), v);
        }

        let mut prev_spells = BTreeMap::new();
        prev_spells.insert(prev_tx_id, (prev_spell, 1usize));
        (spell, prev_spells)
    }

    fn versioned(version: u32, hash_hex: &str) -> VersionedApp {
        VersionedApp {
            version,
            wasm_hash: b32(hash_hex),
        }
    }

    /// Build the resolved `Transaction` for a fixture so we can sanity-check
    /// `is_simple_transfer` in tests.
    fn build_tx(
        spell: &NormalizedSpell,
        prev_spells: &BTreeMap<TxId, (NormalizedSpell, usize)>,
    ) -> Transaction {
        to_tx(spell, prev_spells, &BTreeMap::new(), &[]).unwrap()
    }

    fn an_app() -> App {
        App::from_str(
            "t/2222222222222222222222222222222222222222222222222222222222222222/\
             3333333333333333333333333333333333333333333333333333333333333333",
        )
        .unwrap()
    }

    const HASH_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const HASH_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    #[test]
    fn continuity_same_version_same_hash_ok() {
        let app = an_app();
        let (spell, prev_spells) = build_continuity_fixture(
            app,
            Some(versioned(3, HASH_A)),
            Some(versioned(3, HASH_A)),
            true,
        );
        check_app_version_continuity(&spell, &prev_spells, &BTreeMap::new()).unwrap();
    }

    #[test]
    fn continuity_same_version_different_hash_rejected() {
        let app = an_app();
        let (spell, prev_spells) = build_continuity_fixture(
            app,
            Some(versioned(3, HASH_A)),
            Some(versioned(3, HASH_B)),
            true,
        );
        let err = check_app_version_continuity(&spell, &prev_spells, &BTreeMap::new())
            .unwrap_err()
            .to_string();
        assert!(err.contains("Wasm hashes differ"), "got: {err}");
    }

    #[test]
    fn continuity_higher_version_ok() {
        let app = an_app();
        let (spell, prev_spells) = build_continuity_fixture(
            app,
            Some(versioned(3, HASH_A)),
            Some(versioned(7, HASH_B)),
            true,
        );
        check_app_version_continuity(&spell, &prev_spells, &BTreeMap::new()).unwrap();
    }

    #[test]
    fn continuity_lower_version_rejected() {
        let app = an_app();
        let (spell, prev_spells) = build_continuity_fixture(
            app,
            Some(versioned(7, HASH_A)),
            Some(versioned(3, HASH_B)),
            true,
        );
        let err = check_app_version_continuity(&spell, &prev_spells, &BTreeMap::new())
            .unwrap_err()
            .to_string();
        assert!(err.contains("must be 0, equal to, or higher"), "got: {err}");
    }

    #[test]
    fn continuity_drop_to_zero_from_positive_ok() {
        let app = an_app();
        let (spell, prev_spells) = build_continuity_fixture(
            app,
            Some(versioned(5, HASH_A)),
            Some(versioned(0, HASH_B)),
            true,
        );
        check_app_version_continuity(&spell, &prev_spells, &BTreeMap::new()).unwrap();
    }

    #[test]
    fn continuity_zero_to_nonzero_rejected() {
        let app = an_app();
        let (spell, prev_spells) = build_continuity_fixture(
            app,
            Some(versioned(0, HASH_A)),
            Some(versioned(1, HASH_A)),
            true,
        );
        let err = check_app_version_continuity(&spell, &prev_spells, &BTreeMap::new())
            .unwrap_err()
            .to_string();
        assert!(err.contains("spent version is 0"), "got: {err}");
    }

    #[test]
    fn continuity_zero_to_zero_same_hash_ok() {
        let app = an_app();
        let (spell, prev_spells) = build_continuity_fixture(
            app,
            Some(versioned(0, HASH_A)),
            Some(versioned(0, HASH_A)),
            true,
        );
        check_app_version_continuity(&spell, &prev_spells, &BTreeMap::new()).unwrap();
    }

    #[test]
    fn continuity_zero_to_zero_different_hash_rejected() {
        let app = an_app();
        let (spell, prev_spells) = build_continuity_fixture(
            app,
            Some(versioned(0, HASH_A)),
            Some(versioned(0, HASH_B)),
            true,
        );
        let err = check_app_version_continuity(&spell, &prev_spells, &BTreeMap::new())
            .unwrap_err()
            .to_string();
        assert!(err.contains("Wasm hashes differ"), "got: {err}");
    }

    #[test]
    fn continuity_versioned_in_prev_missing_in_spending_rejected() {
        let app = an_app();
        let (spell, prev_spells) =
            build_continuity_fixture(app, Some(versioned(3, HASH_A)), None, true);
        let err = check_app_version_continuity(&spell, &prev_spells, &BTreeMap::new())
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("does not declare it in `versioned_apps`"),
            "got: {err}"
        );
    }

    #[test]
    fn continuity_skipped_when_spending_does_not_reference_vk() {
        let app = an_app();
        // Prev declares versioned, spending doesn't reference the app at all (e.g. burn).
        let (spell, prev_spells) =
            build_continuity_fixture(app, Some(versioned(3, HASH_A)), None, false);
        check_app_version_continuity(&spell, &prev_spells, &BTreeMap::new()).unwrap();
    }

    #[test]
    fn continuity_retro_versionizing_simple_app_rejected() {
        let app = an_app();
        // Prev treats it as a simple app (no `versioned_apps` entry). The spending
        // spell tries to retroactively declare it versioned: rejected, because the
        // simple-transfer path would otherwise accept arbitrary `(version, wasm_hash)`
        // without anyone ever signing it.
        let (spell, prev_spells) =
            build_continuity_fixture(app, None, Some(versioned(2, HASH_A)), true);
        let err = check_app_version_continuity(&spell, &prev_spells, &BTreeMap::new())
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("cannot retroactively declare it versioned"),
            "got: {err}"
        );
    }

    #[test]
    fn continuity_simple_app_stays_simple_ok() {
        let app = an_app();
        // Both prev and current treat the app as simple. Continuity has nothing to
        // enforce; the function is a no-op for this vk.
        let (spell, prev_spells) = build_continuity_fixture(app, None, None, true);
        check_app_version_continuity(&spell, &prev_spells, &BTreeMap::new()).unwrap();
    }

    fn an_nft_app() -> App {
        App::from_str(
            "n/4444444444444444444444444444444444444444444444444444444444444444/\
             5555555555555555555555555555555555555555555555555555555555555555",
        )
        .unwrap()
    }

    /// Build a spell pair where the prev spell has an NFT charm and the spending spell
    /// mirrors it in its output (a "simple transfer"). Both sides may carry an optional
    /// versioned-app entry for the NFT vk.
    fn build_simple_nft_transfer_fixture(
        app: App,
        prev_ver: Option<VersionedApp>,
        cur_ver: Option<VersionedApp>,
    ) -> (NormalizedSpell, BTreeMap<TxId, (NormalizedSpell, usize)>) {
        let prev_tx_id =
            TxId::from_str("1111111111111111111111111111111111111111111111111111111111111111")
                .unwrap();
        let prev_utxo = UtxoId(prev_tx_id, 0);

        let mut prev_spell = NormalizedSpell::default();
        prev_spell.tx.ins = Some(vec![]);
        prev_spell.tx.refs = Some(vec![]);
        prev_spell.tx.outs = vec![{
            let mut c = NormalizedCharms::new();
            c.insert(0, Data::empty());
            c
        }];
        prev_spell
            .tx
            .coins
            .get_or_insert_with(Vec::new)
            .push(NativeOutput {
                amount: 0,
                dest: vec![],
                content: None,
            });
        prev_spell
            .app_public_inputs
            .insert(app.clone(), Data::empty());
        if let Some(v) = prev_ver {
            prev_spell.versioned_apps.insert(app.vk.clone(), v);
        }

        let mut spell = NormalizedSpell::default();
        spell.tx.ins = Some(vec![prev_utxo]);
        spell.tx.outs = vec![{
            let mut c = NormalizedCharms::new();
            c.insert(0, Data::empty()); // mirror the input NFT state -> simple transfer
            c
        }];
        spell.app_public_inputs.insert(app.clone(), Data::empty());
        if let Some(v) = cur_ver {
            spell.versioned_apps.insert(app.vk.clone(), v);
        }

        let mut prev_spells = BTreeMap::new();
        prev_spells.insert(prev_tx_id, (prev_spell, 1usize));
        (spell, prev_spells)
    }

    #[test]
    fn simple_transfer_version_unchanged_ok() {
        let app = an_nft_app();
        let (spell, prev_spells) = build_simple_nft_transfer_fixture(
            app.clone(),
            Some(versioned(3, HASH_A)),
            Some(versioned(3, HASH_A)),
        );
        let tx = build_tx(&spell, &prev_spells);
        // Sanity: this really is a simple transfer.
        assert!(is_simple_transfer(&app, &tx));
        check_app_version_continuity(&spell, &prev_spells, &BTreeMap::new()).unwrap();
    }

    #[test]
    fn simple_transfer_version_bump_allowed_in_continuity() {
        let app = an_nft_app();
        // Continuity no longer rejects version bumps in a simple transfer (rule 4 was
        // dropped). The binary-present + must-run requirement now lives in `is_correct`.
        let (spell, prev_spells) = build_simple_nft_transfer_fixture(
            app.clone(),
            Some(versioned(3, HASH_A)),
            Some(versioned(4, HASH_B)),
        );
        let tx = build_tx(&spell, &prev_spells);
        assert!(is_simple_transfer(&app, &tx));
        check_app_version_continuity(&spell, &prev_spells, &BTreeMap::new()).unwrap();
    }

    #[test]
    fn simple_transfer_drop_to_zero_allowed_in_continuity() {
        let app = an_nft_app();
        // Continuity allows drop-to-0 even for simple transfers (rule 2). Authorization
        // of the version change is enforced in `is_correct`, not here.
        let (spell, prev_spells) = build_simple_nft_transfer_fixture(
            app.clone(),
            Some(versioned(5, HASH_A)),
            Some(versioned(0, HASH_B)),
        );
        let tx = build_tx(&spell, &prev_spells);
        assert!(is_simple_transfer(&app, &tx));
        check_app_version_continuity(&spell, &prev_spells, &BTreeMap::new()).unwrap();
    }

    #[test]
    fn collect_version_changed_apps_detects_bump() {
        let app = an_nft_app();
        let (spell, prev_spells) = build_simple_nft_transfer_fixture(
            app.clone(),
            Some(versioned(3, HASH_A)),
            Some(versioned(4, HASH_B)),
        );
        let changed = collect_version_changed_apps(&spell, &prev_spells, &BTreeMap::new());
        assert!(changed.contains(&app));
    }

    #[test]
    fn collect_version_changed_apps_unchanged_is_empty() {
        let app = an_nft_app();
        let (spell, prev_spells) = build_simple_nft_transfer_fixture(
            app,
            Some(versioned(3, HASH_A)),
            Some(versioned(3, HASH_A)),
        );
        let changed = collect_version_changed_apps(&spell, &prev_spells, &BTreeMap::new());
        assert!(changed.is_empty());
    }

    fn app_input_with(
        binaries: BTreeMap<B32, Vec<u8>>,
        private_inputs: BTreeMap<App, Data>,
    ) -> charms_data::AppInput {
        charms_data::AppInput {
            app_binaries: binaries,
            app_private_inputs: private_inputs,
            app_signatures: BTreeMap::new(),
        }
    }

    #[test]
    fn authorize_version_changes_no_changes_ok_in_either_branch() {
        // Empty change set is always OK, regardless of whether app_input is provided.
        let spell = NormalizedSpell::default();
        let empty: BTreeSet<App> = BTreeSet::new();
        authorize_version_changes(&spell, &empty, None).unwrap();
        let input = app_input_with(BTreeMap::new(), BTreeMap::new());
        authorize_version_changes(&spell, &empty, Some(&input)).unwrap();
    }

    #[test]
    fn authorize_version_changes_without_app_input_rejected() {
        let app = an_nft_app();
        let (spell, _prev_spells) = build_simple_nft_transfer_fixture(
            app.clone(),
            Some(versioned(3, HASH_A)),
            Some(versioned(4, HASH_B)),
        );
        let mut changed = BTreeSet::new();
        changed.insert(app);
        let err = authorize_version_changes(&spell, &changed, None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("no app binaries provided"), "got: {err}");
        assert!(
            err.contains("A version change requires running the new app binary"),
            "got: {err}"
        );
    }

    #[test]
    fn authorize_version_changes_without_new_binary_rejected() {
        let app = an_nft_app();
        let (spell, _prev_spells) = build_simple_nft_transfer_fixture(
            app.clone(),
            Some(versioned(3, HASH_A)),
            Some(versioned(4, HASH_B)),
        );
        let mut changed = BTreeSet::new();
        changed.insert(app);
        // app_input is provided but lacks the new wasm binary (HASH_B).
        let input = app_input_with(BTreeMap::new(), BTreeMap::new());
        let err = authorize_version_changes(&spell, &changed, Some(&input))
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("its new binary (wasm_hash")
                && err.contains(HASH_B)
                && err.contains("must be"),
            "got: {err}"
        );
    }

    #[test]
    fn authorize_version_changes_with_new_binary_ok() {
        let app = an_nft_app();
        let (spell, _prev_spells) = build_simple_nft_transfer_fixture(
            app.clone(),
            Some(versioned(3, HASH_A)),
            Some(versioned(4, HASH_B)),
        );
        let mut changed = BTreeSet::new();
        changed.insert(app);
        let mut binaries = BTreeMap::new();
        binaries.insert(b32(HASH_B), b"any-bytes".to_vec());
        let input = app_input_with(binaries, BTreeMap::new());
        authorize_version_changes(&spell, &changed, Some(&input)).unwrap();
    }

    #[test]
    fn input_apps_referenced_ok_when_listed() {
        let app = an_app();
        // Prev output 0 carries a charm for `app`; spending spell references `app`.
        let (spell, prev_spells) = build_continuity_fixture(app, None, None, true);
        check_input_apps_are_referenced(&spell, &prev_spells, &BTreeMap::new()).unwrap();
    }

    #[test]
    fn input_apps_referenced_burn_without_reference_rejected() {
        let app = an_app();
        // Prev output 0 carries a charm for `app`; spending spell omits it entirely
        // (the soundness-bug scenario: attempting to burn without authorizing the app).
        let (spell, prev_spells) = build_continuity_fixture(app, None, None, false);
        let err = check_input_apps_are_referenced(&spell, &prev_spells, &BTreeMap::new())
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("does not list it in `app_public_inputs`"),
            "got: {err}"
        );
    }

    #[test]
    fn input_apps_referenced_no_input_charms_ok() {
        // Input UTXO has no charms attached -> nothing to require.
        let prev_tx_id =
            TxId::from_str("1111111111111111111111111111111111111111111111111111111111111111")
                .unwrap();
        let prev_utxo = UtxoId(prev_tx_id, 0);

        let mut prev_spell = NormalizedSpell::default();
        prev_spell.tx.ins = Some(vec![]);
        prev_spell.tx.refs = Some(vec![]);
        prev_spell.tx.outs = vec![NormalizedCharms::new()]; // empty charms
        prev_spell
            .tx
            .coins
            .get_or_insert_with(Vec::new)
            .push(NativeOutput {
                amount: 0,
                dest: vec![],
                content: None,
            });

        let mut spell = NormalizedSpell::default();
        spell.tx.ins = Some(vec![prev_utxo]);
        spell.tx.outs = vec![];

        let mut prev_spells = BTreeMap::new();
        prev_spells.insert(prev_tx_id, (prev_spell, 1usize));
        check_input_apps_are_referenced(&spell, &prev_spells, &BTreeMap::new()).unwrap();
    }

    fn prev_spell_with_versioned(vk: &B32, va: VersionedApp) -> NormalizedSpell {
        let mut s = NormalizedSpell::default();
        s.tx.ins = Some(vec![]);
        s.tx.outs = vec![];
        s.versioned_apps.insert(vk.clone(), va);
        s
    }

    #[test]
    fn prev_versioned_apps_consistent_same_hash_ok() {
        let app = an_app();
        let tx1 =
            TxId::from_str("1111111111111111111111111111111111111111111111111111111111111111")
                .unwrap();
        let tx2 =
            TxId::from_str("2222222222222222222222222222222222222222222222222222222222222222")
                .unwrap();
        let mut prev_spells = BTreeMap::new();
        prev_spells.insert(
            tx1,
            (prev_spell_with_versioned(&app.vk, versioned(3, HASH_A)), 1),
        );
        prev_spells.insert(
            tx2,
            (prev_spell_with_versioned(&app.vk, versioned(3, HASH_A)), 1),
        );
        check_prev_versioned_apps_consistency(&prev_spells).unwrap();
    }

    #[test]
    fn prev_versioned_apps_different_hash_same_version_rejected() {
        let app = an_app();
        let tx1 =
            TxId::from_str("1111111111111111111111111111111111111111111111111111111111111111")
                .unwrap();
        let tx2 =
            TxId::from_str("2222222222222222222222222222222222222222222222222222222222222222")
                .unwrap();
        let mut prev_spells = BTreeMap::new();
        prev_spells.insert(
            tx1,
            (prev_spell_with_versioned(&app.vk, versioned(3, HASH_A)), 1),
        );
        prev_spells.insert(
            tx2,
            (prev_spell_with_versioned(&app.vk, versioned(3, HASH_B)), 1),
        );
        let err = check_prev_versioned_apps_consistency(&prev_spells)
            .unwrap_err()
            .to_string();
        assert!(err.contains("inconsistent Wasm hash"), "got: {err}");
    }

    #[test]
    fn prev_versioned_apps_different_versions_ok() {
        // Same vk, different versions, different hashes — fine, they're different versions.
        let app = an_app();
        let tx1 =
            TxId::from_str("1111111111111111111111111111111111111111111111111111111111111111")
                .unwrap();
        let tx2 =
            TxId::from_str("2222222222222222222222222222222222222222222222222222222222222222")
                .unwrap();
        let mut prev_spells = BTreeMap::new();
        prev_spells.insert(
            tx1,
            (prev_spell_with_versioned(&app.vk, versioned(3, HASH_A)), 1),
        );
        prev_spells.insert(
            tx2,
            (prev_spell_with_versioned(&app.vk, versioned(4, HASH_B)), 1),
        );
        check_prev_versioned_apps_consistency(&prev_spells).unwrap();
    }

    #[test]
    fn orphan_versioned_apps_rejected() {
        // versioned_apps lists a vk that doesn't appear in any app in app_public_inputs.
        // This must be rejected by `is_correct` (and so by the zkVM proof), not just by
        // the host-side validator.
        let app = an_app();
        let other_vk = b32("9999999999999999999999999999999999999999999999999999999999999999");
        let mut spell = NormalizedSpell::default();
        spell.tx.ins = Some(vec![]);
        spell.tx.outs = vec![];
        spell.app_public_inputs.insert(app, Data::empty());
        spell
            .versioned_apps
            .insert(other_vk.clone(), versioned(1, HASH_A));
        let err = ensure_no_orphan_versioned_apps(&spell)
            .unwrap_err()
            .to_string();
        assert!(err.contains("unused vk"), "got: {err}");
        assert!(err.contains(&other_vk.to_string()), "got: {err}");
    }

    #[test]
    fn no_orphan_when_vk_is_referenced() {
        let app = an_app();
        let mut spell = NormalizedSpell::default();
        spell.tx.ins = Some(vec![]);
        spell.tx.outs = vec![];
        spell.app_public_inputs.insert(app.clone(), Data::empty());
        spell
            .versioned_apps
            .insert(app.vk.clone(), versioned(1, HASH_A));
        ensure_no_orphan_versioned_apps(&spell).unwrap();
    }

    #[test]
    fn decode_cbor() {
        let s = "a36776657273696f6e0c627478a363696e73825824769119fa89a524c08a7cc0998e9d911eb92151832daa3f7ddae68490860c8f570000000058247863c61916d5787e1e2dd2ef8e3e10bdbb6fa98f8a08b49ed0c6381af383146b03000000646f75747381a2011b00000005d21dba0000a7656d616b6572782a626331716a38766c3665347a356d74396c367365787238683438396e326b3933707674347937686c6d3769657865635f74797065a1677061727469616ca064736964656361736b657072696365821901a31a05f5e10066616d6f756e741a0001992e687175616e746974791b00000005d21dba00656173736574a165746f6b656e7883742f336437666537653463656136313231393437616637336437306535313139626562643861613562376564666537346266616636653737396131383437626439622f6339373564346530633239326662393565666264613563313333313264366163316438623561656666376630663165353537383634356132646137306666356665636f696e7381a266616d6f756e7419022264646573749600140d18b018490b183c0c181918a61854189d184d18fb188e18a518ca101880188c184318cb716170705f7075626c69635f696e70757473a283616298200000000000000000000000000000000000000000000000000000000000000000982018a4187118d318fc18c4183618ae187c18bc0e0c188218a6188c18dc188e00183e18e2181e18f8181918e118ac18f8183418e1181c184318ce184718d8f68361749820183d187f18e718e418ce18a6121819184718af187318d70e1851181918be18bd188a18a518b718ed18fe187418bf18af186e1877189a1818184718bd189b982018c9187518d418e018c2189218fb189518ef18bd18a518c118331218d618ac181d188b185a18ef18f718f018f118e518571886184518a218da187018ff185ff6";
        let ns: NormalizedSpell = util::read(hex::decode(s).unwrap().as_slice()).unwrap();
        dbg!(ns);
    }

    #[proptest]
    fn beaming_source_json_parse_with_nonce(utxo_id: UtxoId, nonce: u64) {
        let s0 = format!(r#"["{}",{}]"#, utxo_id, nonce);
        let bs: BeamSource = serde_json::from_str(&s0).unwrap();
        let s1 = serde_json::to_string(&bs).unwrap();
        assert_eq!(s1, s0);
    }

    #[proptest]
    fn beaming_source_json_parse_no_nonce(utxo_id: UtxoId) {
        let s0 = format!(r#"["{}"]"#, utxo_id);
        let bs: BeamSource = serde_json::from_str(&s0).unwrap();
        let s1 = serde_json::to_string(&bs).unwrap();
        assert_eq!(s1, s0);
    }

    #[proptest]
    fn beaming_source_json_print(bs0: BeamSource) {
        let s = serde_json::to_string(&bs0).unwrap();
        let bs1: BeamSource = serde_json::from_str(&s).unwrap();
        assert_eq!(bs1, bs0);
    }

    /// Build a minimal Bitcoin-shaped spell with `scrolls = {1}`, coin at index 1
    /// carrying `dest_hex` as a hex-decoded scriptPubKey.
    const SCROLLS_BITCOIN_VK: [u8; 32] = [0x5b; 32];
    const SCROLLS_LITECOIN_VK: [u8; 32] = [0x5c; 32];
    const SCROLLS_DOGECOIN_VK: [u8; 32] = [0x5d; 32];

    fn attesting_pins() -> VerificationPins {
        VerificationPins {
            scrolls_bitcoin_vk: SCROLLS_BITCOIN_VK,
            scrolls_litecoin_vk: SCROLLS_LITECOIN_VK,
            scrolls_dogecoin_vk: SCROLLS_DOGECOIN_VK,
            ..test_falcon::attesting_pins()
        }
    }

    fn scrolls_key(seed: u8) -> XOnlyPublicKey {
        let secp = Secp256k1::new();
        let keypair = Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[seed; 32]).unwrap());
        keypair.x_only_public_key().0
    }

    fn scrolls_ecdsa_key(seed: u8) -> CompressedPublicKey {
        let secp = Secp256k1::new();
        let sk = SecretKey::from_slice(&[seed; 32]).unwrap();
        CompressedPublicKey(PublicKey::from_secret_key(&secp, &sk))
    }

    fn attest_scrolls_key(
        scrolls_vk: &[u8; 32],
        first_input: &UtxoId,
        vout: u32,
        key: &XOnlyPublicKey,
    ) -> PublicKeyAttestation {
        attest(
            scrolls_vk,
            &scrolls_signing_nonce(first_input, vout),
            &VerificationPins::default().teevm_canister_id,
            BTreeMap::from([(SignatureScheme::Schnorr_Secp256k1, key.serialize().to_vec())]),
        )
    }

    fn attest_scrolls_ecdsa_key(
        scrolls_vk: &[u8; 32],
        first_input: &UtxoId,
        vout: u32,
        key: &CompressedPublicKey,
    ) -> PublicKeyAttestation {
        attest(
            scrolls_vk,
            &scrolls_signing_nonce(first_input, vout),
            &VerificationPins::default().teevm_canister_id,
            BTreeMap::from([(SignatureScheme::Ecdsa_Secp256k1, key.to_bytes().to_vec())]),
        )
    }

    /// Output 1 is a Scrolls output paying `dest`.
    fn scroll_spell(first_input: UtxoId, dest: Vec<u8>) -> NormalizedSpell {
        let mut spell = NormalizedSpell::default();
        spell.tx.ins = Some(vec![first_input]);
        spell.tx.outs = vec![NormalizedCharms::new(), NormalizedCharms::new()];
        spell.tx.scrolls = Some(BTreeSet::from([1]));
        spell.tx.coins = Some(vec![
            NativeOutput {
                amount: 1_000,
                dest: vec![0x51],
                content: None,
            },
            NativeOutput {
                amount: 1_000,
                dest,
                content: None,
            },
        ]);
        spell
    }

    fn p2tr(key: &XOnlyPublicKey) -> Vec<u8> {
        scrolls_p2tr_script_pubkey(key).to_bytes()
    }

    fn p2pkh(key: &CompressedPublicKey) -> Vec<u8> {
        scrolls_p2pkh_script_pubkey(key).to_bytes()
    }

    #[test]
    fn scroll_outputs_must_pay_the_key_attested_for_their_nonce() {
        let host = Tx::try_from(SAMPLE_BTC_TX_HEX).unwrap();
        let first_input = UtxoId(host.tx_id(), 0);
        let key = scrolls_key(0x42);
        let spell = scroll_spell(first_input.clone(), p2tr(&key));
        let prev_txs = [host];
        let pins = attesting_pins();
        let check = |attestations: Option<BTreeMap<u32, PublicKeyAttestation>>| {
            host_scrolls(&spell, &prev_txs, attestations.as_ref(), None, &pins)
        };

        assert!(!check(None).unwrap());
        let good = attest_scrolls_key(&SCROLLS_BITCOIN_VK, &first_input, 1, &key);
        assert!(check(Some(BTreeMap::from([(1, good.clone())]))).unwrap());

        let wrong_vout = attest_scrolls_key(&SCROLLS_BITCOIN_VK, &first_input, 0, &key);
        let other_input = UtxoId(TxId([0xcd; 32]), 0);
        let wrong_input = attest_scrolls_key(&SCROLLS_BITCOIN_VK, &other_input, 1, &key);
        let litecoin_vk = attest_scrolls_key(&SCROLLS_LITECOIN_VK, &first_input, 1, &key);
        for forged in [wrong_vout, wrong_input, litecoin_vk] {
            let err = check(Some(BTreeMap::from([(1, forged)]))).unwrap_err();
            assert!(
                err.to_string().contains("invalid Scrolls key attestation"),
                "{err}"
            );
        }

        let other_key = attest_scrolls_key(&SCROLLS_BITCOIN_VK, &first_input, 1, &scrolls_key(7));
        let err = check(Some(BTreeMap::from([(1, other_key)]))).unwrap_err();
        assert!(err.to_string().contains("does not pay"), "{err}");

        let extra = attest_scrolls_key(&SCROLLS_BITCOIN_VK, &first_input, 0, &key);
        let err = check(Some(BTreeMap::from([(0, extra), (1, good.clone())]))).unwrap_err();
        assert!(
            err.to_string().contains("do not match `tx.scrolls`"),
            "{err}"
        );

        let unpinned = VerificationPins {
            scrolls_bitcoin_vk: [0; 32],
            ..pins.clone()
        };
        let attested = BTreeMap::from([(1, good)]);
        let err = host_scrolls(&spell, &prev_txs, Some(&attested), None, &unpinned).unwrap_err();
        assert!(err.to_string().contains("not pinned"), "{err}");
    }

    #[test]
    fn litecoin_scroll_outputs_use_the_litecoin_scrolls_vk() {
        let host = Tx::from(LitecoinTx::from_hex(SAMPLE_BTC_TX_HEX).unwrap());
        let first_input = UtxoId(host.tx_id(), 0);
        let key = scrolls_key(0x42);
        let spell = scroll_spell(first_input.clone(), p2tr(&key));
        let prev_txs = [host];
        let pins = attesting_pins();

        let litecoin = attest_scrolls_key(&SCROLLS_LITECOIN_VK, &first_input, 1, &key);
        let attested = BTreeMap::from([(1, litecoin)]);
        assert!(host_scrolls(&spell, &prev_txs, Some(&attested), None, &pins).unwrap());

        let bitcoin = attest_scrolls_key(&SCROLLS_BITCOIN_VK, &first_input, 1, &key);
        let attested = BTreeMap::from([(1, bitcoin)]);
        assert!(host_scrolls(&spell, &prev_txs, Some(&attested), None, &pins).is_err());

        let err = host_scrolls(&spell, &prev_txs, None, Some(Chain::Bitcoin), &pins).unwrap_err();
        assert!(
            err.to_string().contains("differs from the hosting chain"),
            "{err}"
        );
    }

    #[test]
    fn dogecoin_scroll_outputs_use_p2pkh_and_dogecoin_scrolls_vk() {
        let host = Tx::Dogecoin(crate::utxo_tx::DogecoinTx::from_hex(SAMPLE_BTC_TX_HEX).unwrap());
        let first_input = UtxoId(host.tx_id(), 0);
        let key = scrolls_ecdsa_key(0x42);
        let spell = scroll_spell(first_input.clone(), p2pkh(&key));
        let prev_txs = [host];
        let pins = attesting_pins();

        ensure_requested_chain_matches_host(Chain::Dogecoin, &spell, &prev_txs).unwrap();
        assert!(ensure_requested_chain_matches_host(Chain::Bitcoin, &spell, &prev_txs).is_err());

        assert!(!host_scrolls(&spell, &prev_txs, None, None, &pins).unwrap());

        let good = attest_scrolls_ecdsa_key(&SCROLLS_DOGECOIN_VK, &first_input, 1, &key);
        let attested = BTreeMap::from([(1, good.clone())]);
        assert!(host_scrolls(&spell, &prev_txs, Some(&attested), None, &pins).unwrap());

        let bitcoin_vk = attest_scrolls_ecdsa_key(&SCROLLS_BITCOIN_VK, &first_input, 1, &key);
        let litecoin_vk = attest_scrolls_ecdsa_key(&SCROLLS_LITECOIN_VK, &first_input, 1, &key);
        let wrong_vout = attest_scrolls_ecdsa_key(&SCROLLS_DOGECOIN_VK, &first_input, 0, &key);
        let other_input = UtxoId(TxId([0xcd; 32]), 0);
        let wrong_input = attest_scrolls_ecdsa_key(&SCROLLS_DOGECOIN_VK, &other_input, 1, &key);
        for forged in [bitcoin_vk, litecoin_vk, wrong_vout, wrong_input] {
            let attested = BTreeMap::from([(1, forged)]);
            let err = host_scrolls(&spell, &prev_txs, Some(&attested), None, &pins).unwrap_err();
            assert!(
                err.to_string().contains("invalid Scrolls key attestation"),
                "{err}"
            );
        }

        let schnorr_key = scrolls_key(0x42);
        let schnorr = attest_scrolls_key(&SCROLLS_DOGECOIN_VK, &first_input, 1, &schnorr_key);
        let attested = BTreeMap::from([(1, schnorr)]);
        let err = host_scrolls(&spell, &prev_txs, Some(&attested), None, &pins).unwrap_err();
        assert!(
            err.to_string().contains("no ecdsa-secp256k1 key attested"),
            "{err}"
        );

        let p2tr_spell = scroll_spell(first_input.clone(), p2tr(&schnorr_key));
        let attested = BTreeMap::from([(1, good.clone())]);
        let err = host_scrolls(&p2tr_spell, &prev_txs, Some(&attested), None, &pins).unwrap_err();
        assert!(err.to_string().contains("does not pay"), "{err}");

        let other_key =
            attest_scrolls_ecdsa_key(&SCROLLS_DOGECOIN_VK, &first_input, 1, &scrolls_ecdsa_key(7));
        let attested = BTreeMap::from([(1, other_key)]);
        let err = host_scrolls(&spell, &prev_txs, Some(&attested), None, &pins).unwrap_err();
        assert!(err.to_string().contains("does not pay"), "{err}");

        let unpinned = VerificationPins {
            scrolls_dogecoin_vk: [0; 32],
            ..pins.clone()
        };
        let attested = BTreeMap::from([(1, good)]);
        let err = host_scrolls(&spell, &prev_txs, Some(&attested), None, &unpinned).unwrap_err();
        assert!(err.to_string().contains("not pinned"), "{err}");

        let err = host_scrolls(&spell, &prev_txs, None, Some(Chain::Bitcoin), &pins).unwrap_err();
        assert!(
            err.to_string().contains("differs from the hosting chain"),
            "{err}"
        );
    }

    #[test]
    #[cfg(feature = "app-runner")]
    fn coinbase_hosted_dogecoin_scroll_outputs_use_p2pkh_and_declared_chain() {
        let first_input = coinbase_utxo_id(5_000_000);
        let key = scrolls_ecdsa_key(0x42);
        let spell = scroll_spell(first_input.clone(), p2pkh(&key));
        let pins = attesting_pins();
        let attested = BTreeMap::from([(
            1,
            attest_scrolls_ecdsa_key(&SCROLLS_DOGECOIN_VK, &first_input, 1, &key),
        )]);

        let err = host_scrolls(&spell, &[], Some(&attested), None, &pins).unwrap_err();
        assert!(err.to_string().contains("cannot determine"), "{err}");
        assert!(host_scrolls(&spell, &[], Some(&attested), Some(Chain::Dogecoin), &pins).unwrap());
        assert!(host_scrolls(&spell, &[], Some(&attested), Some(Chain::Bitcoin), &pins).is_err());

        let mut input = prover_input(spell, vec![]);
        input.v16_pubkey_attestation = Some(test_falcon::v16_key_attestation(&[0; 32]));
        input.scroll_chain = Some(Chain::Dogecoin);
        assert!(!is_correct_with_pins(&input, &pins).unwrap());
        input.scroll_attestations = Some(attested);
        assert!(is_correct_with_pins(&input, &pins).unwrap());
    }

    #[test]
    #[cfg(feature = "app-runner")]
    fn coinbase_hosted_scroll_outputs_use_the_declared_chain() {
        let first_input = coinbase_utxo_id(840_000);
        let key = scrolls_key(0x42);
        let spell = scroll_spell(first_input.clone(), p2tr(&key));
        let pins = attesting_pins();
        let attested = BTreeMap::from([(
            1,
            attest_scrolls_key(&SCROLLS_BITCOIN_VK, &first_input, 1, &key),
        )]);

        let err = host_scrolls(&spell, &[], Some(&attested), None, &pins).unwrap_err();
        assert!(err.to_string().contains("cannot determine"), "{err}");
        assert!(host_scrolls(&spell, &[], Some(&attested), Some(Chain::Bitcoin), &pins).unwrap());
        assert!(host_scrolls(&spell, &[], Some(&attested), Some(Chain::Litecoin), &pins).is_err());

        let mut input = prover_input(spell, vec![]);
        input.v16_pubkey_attestation = Some(test_falcon::v16_key_attestation(&[0; 32]));
        input.scroll_chain = Some(Chain::Bitcoin);
        assert!(!is_correct_with_pins(&input, &pins).unwrap());
        input.scroll_attestations = Some(attested);
        assert!(is_correct_with_pins(&input, &pins).unwrap());
    }

    #[test]
    #[cfg(feature = "app-runner")]
    fn coinbase_hosted_spell_needs_no_prev_tx_for_its_only_input() {
        let mut spell = NormalizedSpell::default();
        spell.tx.ins = Some(vec![coinbase_utxo_id(840_000)]);
        spell.tx.outs = vec![NormalizedCharms::new()];
        let pins = VerificationPins::default();

        // Missing scroll_chain must be rejected for coinbase-hosted spells.
        let err =
            is_correct_with_trusted_pins(&prover_input(spell.clone(), vec![]), &pins).unwrap_err();
        assert!(err.to_string().contains("cannot determine"), "{err}");

        let mut input = prover_input(spell.clone(), vec![]);
        input.scroll_chain = Some(Chain::Bitcoin);
        assert!(is_correct_with_trusted_pins(&input, &pins).unwrap());

        for non_utxo in [Chain::Cardano, Chain::Ethereum] {
            let mut bad = prover_input(spell.clone(), vec![]);
            bad.scroll_chain = Some(non_utxo);
            let err = is_correct_with_trusted_pins(&bad, &pins).unwrap_err();
            assert!(
                err.to_string().contains("only valid on UTXO chains"),
                "{err}"
            );
        }

        let charms_tx = to_tx(&spell, &BTreeMap::new(), &BTreeMap::new(), &[]).unwrap();
        assert!(charms_tx.ins[0].1.is_empty());
        assert_eq!(charms_tx.coin_ins.unwrap()[0].amount, 0);

        let mut not_coinbase = spell;
        not_coinbase.tx.ins = Some(vec![UtxoId(coinbase_utxo_id(840_000).0, 0)]);
        assert!(is_correct_with_trusted_pins(&prover_input(not_coinbase, vec![]), &pins).is_err());
    }

    #[test]
    #[cfg(feature = "app-runner")]
    fn duplicate_prev_txs_are_rejected() {
        let host = Tx::try_from(SAMPLE_BTC_TX_HEX).unwrap();
        let mut spell = NormalizedSpell::default();
        spell.tx.ins = Some(vec![UtxoId(host.tx_id(), 0)]);
        spell.tx.outs = vec![NormalizedCharms::new()];
        let input = prover_input(spell, vec![host.clone(), host]);
        let err = is_correct_with_pins(&input, &VerificationPins::default()).unwrap_err();
        assert!(
            err.to_string().contains("duplicate previous transaction"),
            "{err}"
        );
    }

    #[test]
    fn v16_falcon_key_comes_only_from_a_valid_attestation() {
        let spell_vk = [0x16; 32];
        let falcon_key = test_falcon::keypair().1.clone();
        let canister = VerificationPins::default().teevm_canister_id;
        let keys = BTreeMap::from([(SignatureScheme::Fn_Dsa_1024_V0_4_0, falcon_key.clone())]);
        let pins = VerificationPins {
            v16_falcon_pubkey: None,
            ..attesting_pins()
        };

        let err = attested_pins(&pins, &spell_vk, None).unwrap_err();
        assert!(
            err.to_string()
                .contains("missing V16_FALCON_PUBKEY attestation"),
            "{err}"
        );
        let pinned_but_unattested = VerificationPins {
            v16_falcon_pubkey: Some(falcon_key.clone()),
            ..pins.clone()
        };
        let err = attested_pins(&pinned_but_unattested, &spell_vk, None).unwrap_err();
        assert!(
            err.to_string()
                .contains("missing V16_FALCON_PUBKEY attestation"),
            "{err}"
        );

        let good = attest(&spell_vk, &[0; 32], &canister, keys.clone());
        assert_eq!(
            (attested_pins(&pins, &spell_vk, Some(&good)).unwrap()).v16_falcon_pubkey,
            Some(falcon_key.clone())
        );
        assert!(attested_pins(&pinned_but_unattested, &spell_vk, Some(&good)).is_ok());

        let wrong_vk = attest(&[0x15; 32], &[0; 32], &canister, keys.clone());
        let wrong_nonce = attest(&spell_vk, &[1; 32], &canister, keys.clone());
        let wrong_canister = attest(&spell_vk, &[0; 32], &[0, 1, 2], keys.clone());
        for forged in [wrong_vk, wrong_nonce, wrong_canister] {
            let err = attested_pins(&pins, &spell_vk, Some(&forged)).unwrap_err();
            assert!(
                err.to_string()
                    .contains("invalid V16_FALCON_PUBKEY attestation"),
                "{err}"
            );
        }

        let ed25519_only = attest(
            &spell_vk,
            &[0; 32],
            &canister,
            BTreeMap::from([(SignatureScheme::Ed25519, vec![0x11; 32])]),
        );
        let err = attested_pins(&pins, &spell_vk, Some(&ed25519_only)).unwrap_err();
        assert!(
            err.to_string().contains("no Fn_Dsa_1024_V0_4_0 key"),
            "{err}"
        );

        let other_pinned = VerificationPins {
            v16_falcon_pubkey: Some(vec![0; falcon_key.len()]),
            ..pins
        };
        let err = attested_pins(&other_pinned, &spell_vk, Some(&good)).unwrap_err();
        assert!(
            err.to_string().contains("differs from the pinned key"),
            "{err}"
        );
    }

    #[test]
    fn scroll_outputs_listed_rejects_out_of_range_index() {
        // `tx.outs` has 1 entry (index 0 only), but `tx.scrolls` claims index 1.
        let mut spell = NormalizedSpell::default();
        spell.tx.outs = vec![NormalizedCharms::new()];
        let mut scrolls = BTreeSet::new();
        scrolls.insert(1u32);
        spell.tx.scrolls = Some(scrolls);
        let err = check_scroll_outputs_are_listed(&spell)
            .unwrap_err()
            .to_string();
        assert!(err.contains("references output #1"), "got: {err}");
        assert!(err.contains("only has 1 output"), "got: {err}");
    }

    #[test]
    fn scroll_outputs_listed_accepts_in_range_non_scroll_index() {
        // An output index can be declared in `tx.scrolls` even when it carries no
        // SCROLL charm (the canister signature is the practical gatekeeper on Bitcoin
        // -- see the reply to greptile on PR #192).
        let mut spell = NormalizedSpell::default();
        spell.tx.outs = vec![NormalizedCharms::new(), NormalizedCharms::new()];
        let mut scrolls = BTreeSet::new();
        scrolls.insert(1u32);
        spell.tx.scrolls = Some(scrolls);
        check_scroll_outputs_are_listed(&spell).unwrap();
    }

    /// Compact-format Bitcoin tx hex (no spell). Reused from `tx::tests::ser_to_json`
    /// so the test doesn't drag in a separate fixture.
    const SAMPLE_BTC_TX_HEX: &str = "0200000000010115ccf0534b7969e5ac0f4699e51bf7805168244057059caa333397fcf8a9acdd0000000000fdffffff027a6faf85150000001600147b458433d0c04323426ef88365bd4cfef141ac7520a107000000000022512087a397fc19d816b6f938dad182a54c778d2d5db8b31f4528a758b989d42f0b78024730440220072d64b2e3bbcd27bd79cb8859c83ca524dad60dc6310569c2a04c997d116381022071d4df703d037a9fe16ccb1a2b8061f10cda86ccbb330a49c5dcc95197436c960121030db9616d96a7b7a8656191b340f77e905ee2885a09a7a1e80b9c8b64ec746fb300000000";
    const SAMPLE_CARDANO_TX_HEX: &str = "84a400d901028182582011a2338987035057f6c36286cf5aadc02573059b2cde9790017eb4e148f0c67a0001828258390174f84e13070bb755eaa01cb717da8c7450daf379948e979f6de99d26ba89ff199fde572546b9a044eb129ad2edb184bd79cde63ab4b47aec1a01312d008258390184f1c3b1fff5241088acc4ce0aec81f45a71a70e35c94e30a70b7cdfeb0785cdec744029db6b4f344b1123497c9cabfeeb94af20fcfddfe01a33e578fd021a000299e90758201e8eb8575d879922d701c12daa7366cb71b6518a9500e083a966a8e66b56ed23a10081825820ea444825bbd5cc97b6c795437849fe55694b52e2f51485ac76ca2d9f991e83305840d59db4fa0b4bb233504f5e6826261a2e18b2e22cb3df4f631ab77d94d62e8df3200536271f3f3a625bc86919714972964f070f909f145b342f2889f58ccc210ff5a11902a2a1636d736765546f6b656f";

    #[test]
    fn hosting_chain_follows_first_input_not_any_prev_tx() {
        let btc_tx = Tx::try_from(SAMPLE_BTC_TX_HEX).unwrap();
        let cardano_tx = Tx::try_from(SAMPLE_CARDANO_TX_HEX).unwrap();
        let btc_txid = btc_tx.tx_id();
        let cardano_txid = cardano_tx.tx_id();

        // Spell's first input points at the *Cardano* tx -> hosting chain is Cardano,
        // even though a Bitcoin tx is also present in `prev_txs` (as it would be for
        // a Cardano spell beaming charms in from a Bitcoin source).
        let mut spell = NormalizedSpell::default();
        spell.tx.ins = Some(vec![UtxoId(cardano_txid, 0)]);
        let prev_txs = vec![cardano_tx.clone(), btc_tx.clone()];
        assert!(matches!(
            hosting_tx(&spell, &prev_txs),
            Some(Tx::Cardano(_))
        ));

        spell.tx.ins = Some(vec![UtxoId(btc_txid, 0)]);
        assert!(matches!(
            hosting_tx(&spell, &prev_txs),
            Some(Tx::Bitcoin(_))
        ));
    }

    #[test]
    #[cfg(feature = "app-runner")]
    fn a_coinbase_hosted_spell_needs_exactly_the_prev_txs_of_its_references() {
        let ref_tx = Tx::try_from(SAMPLE_BTC_TX_HEX).unwrap();
        let unrelated = Tx::try_from(SAMPLE_CARDANO_TX_HEX).unwrap();
        let mut spell = NormalizedSpell::default();
        spell.tx.ins = Some(vec![coinbase_utxo_id(840_000)]);
        spell.tx.refs = Some(vec![UtxoId(ref_tx.tx_id(), 0)]);
        spell.tx.outs = vec![NormalizedCharms::new()];
        let pins = VerificationPins::default();
        let check = |spell: &NormalizedSpell, prev_txs: &[&Tx], chain: Option<Chain>| {
            let prev_txs = prev_txs.iter().map(|&tx| tx.clone()).collect();
            let mut input = prover_input(spell.clone(), prev_txs);
            input.scroll_chain = chain;
            is_correct_with_trusted_pins(&input, &pins)
        };

        assert!(check(&spell, &[&ref_tx], Some(Chain::Bitcoin)).unwrap());
        assert!(check(&spell, &[&ref_tx], None).is_err());
        let wrong_chain_ref = check(&spell, &[&ref_tx], Some(Chain::Litecoin)).unwrap_err();
        assert!(
            wrong_chain_ref
                .to_string()
                .contains("is on bitcoin, but the spell is hosted on litecoin"),
            "{wrong_chain_ref}"
        );
        assert!(check(&spell, &[], Some(Chain::Bitcoin)).is_err());
        let mut without_refs = spell.clone();
        without_refs.tx.refs = None;
        for (spell, prev_txs) in [
            (&spell, vec![&ref_tx, &unrelated]),
            (&without_refs, vec![&ref_tx]),
        ] {
            let err = check(spell, &prev_txs, Some(Chain::Bitcoin)).unwrap_err();
            assert!(
                err.to_string().contains("prev_txs must be exactly"),
                "{err}"
            );
        }
    }

    #[test]
    #[cfg(feature = "app-runner")]
    fn a_reference_may_come_from_a_transaction_no_input_spends() {
        let host = Tx::try_from(SAMPLE_BTC_TX_HEX).unwrap();
        let mut ref_inner = match &host {
            Tx::Bitcoin(b) => b.inner().clone(),
            _ => unreachable!(),
        };
        ref_inner.lock_time = bitcoin::absolute::LockTime::from_height(1).unwrap();
        let ref_tx = Tx::Bitcoin(BitcoinTx::Simple(ref_inner));
        let mut spell = NormalizedSpell::default();
        spell.tx.ins = Some(vec![UtxoId(host.tx_id(), 0)]);
        spell.tx.refs = Some(vec![UtxoId(ref_tx.tx_id(), 0)]);
        spell.tx.outs = vec![NormalizedCharms::new()];
        let pins = VerificationPins::default();

        let input = prover_input(spell.clone(), vec![host.clone(), ref_tx]);
        assert!(is_correct_with_trusted_pins(&input, &pins).unwrap());
        assert!(is_correct_with_trusted_pins(&prover_input(spell, vec![host]), &pins).is_err());
    }

    /// Spends output 0 of `prev`, which holds 100 `app` tokens, into one output.
    #[cfg(feature = "app-runner")]
    fn token_spend(
        app: &App,
        prev: &Tx,
        version: Option<VersionedApp>,
        app_input: Option<AppInput>,
    ) -> SpellProverInput {
        let mut spell = NormalizedSpell::default();
        spell.tx.ins = Some(vec![UtxoId(prev.tx_id(), 0)]);
        spell.app_public_inputs.insert(app.clone(), Data::empty());
        spell.tx.outs = vec![NormalizedCharms::from([(0, Data::from(&100u64))])];
        spell
            .versioned_apps
            .extend(version.map(|v| (app.vk.clone(), v)));
        SpellProverInput {
            app_input,
            ..prover_input(spell, vec![prev.clone()])
        }
    }

    /// A v16 Bitcoin transaction, proven under spell VK `[0; 32]`, whose output 0 holds 100
    /// `app` tokens and whose spell has no `versioned_apps`.
    #[cfg(feature = "app-runner")]
    fn v16_bitcoin_tokens(app: &App) -> Tx {
        let mut carried = NormalizedSpell::default();
        carried.app_public_inputs.insert(app.clone(), Data::empty());
        carried.tx.outs = vec![NormalizedCharms::from([(0, Data::from(&100u64))])];
        let (tx, _) = proven_v16_tx(
            vec![spending([1; 32], 0)],
            1,
            &[0; 32],
            Chain::Bitcoin,
            &carried,
        );
        Tx::Bitcoin(BitcoinTx::Simple(tx))
    }

    #[test]
    #[cfg(feature = "app-runner")]
    fn trusted_pins_verify_v16_prev_txs_under_the_pinned_key_without_an_attestation() {
        let input = token_spend(&an_app(), &v16_bitcoin_tokens(&an_app()), None, None);
        let pins = test_falcon::pins();

        assert!(is_correct_with_trusted_pins(&input, &pins).unwrap());
        let err = is_correct_with_pins(&input, &pins).unwrap_err();
        assert!(
            err.to_string()
                .contains("missing V16_FALCON_PUBKEY attestation"),
            "{err}"
        );
        let err = is_correct_with_trusted_pins(&input, &VerificationPins::default()).unwrap_err();
        assert!(
            err.to_string().contains("no v16 Falcon public key"),
            "{err}"
        );
    }

    #[test]
    #[cfg(feature = "app-runner")]
    fn trusted_pins_still_verify_a_supplied_attestation() {
        let mut input = token_spend(&an_app(), &v16_bitcoin_tokens(&an_app()), None, None);
        let pins = VerificationPins {
            v16_falcon_pubkey: Some(test_falcon::keypair().1.clone()),
            ..attesting_pins()
        };

        input.v16_pubkey_attestation = Some(test_falcon::v16_key_attestation(&[0; 32]));
        assert!(is_correct_with_pins(&input, &pins).unwrap());
        assert!(is_correct_with_trusted_pins(&input, &pins).unwrap());

        input.v16_pubkey_attestation = Some(test_falcon::v16_key_attestation(&[0x15; 32]));
        for check in [is_correct_with_pins, is_correct_with_trusted_pins] {
            let err = check(&input, &pins).unwrap_err();
            assert!(
                err.to_string()
                    .contains("invalid V16_FALCON_PUBKEY attestation"),
                "{err}"
            );
        }
    }

    /// A Wasm module whose `_start` accepts every transaction and whose `__app_version` returns
    /// `version`.
    #[cfg(feature = "app-runner")]
    fn versioned_wasm(version: u8) -> Vec<u8> {
        assert!(version < 0x40, "one-byte SLEB128 immediate");
        [
            &b"\0asm\x01\0\0\0"[..],
            &[0x01, 0x08, 0x02, 0x60, 0x00, 0x00, 0x60, 0x00, 0x01, 0x7f],
            &[0x03, 0x03, 0x02, 0x00, 0x01],
            &[0x05, 0x03, 0x01, 0x00, 0x01],
            &[0x07, 0x23, 0x03, 0x06],
            b"memory",
            &[0x02, 0x00, 0x06],
            b"_start",
            &[0x00, 0x00, 0x0d],
            b"__app_version",
            &[0x00, 0x01],
            &[
                0x0a, 0x09, 0x02, 0x02, 0x00, 0x0b, 0x04, 0x00, 0x41, version, 0x0b,
            ],
        ]
        .concat()
    }

    /// A `TOKEN` app whose `vk` hashes the BIP-340 key with secret `[seed; 32]`, its binary at
    /// `version`, and the `app_input` carrying that binary signed by the key.
    #[cfg(feature = "app-runner")]
    fn signed_token(seed: u8, version: u8) -> (App, VersionedApp, AppInput) {
        let secp = Secp256k1::new();
        let keypair = Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[seed; 32]).unwrap());
        let public_key = keypair.x_only_public_key().0.serialize();
        let wasm = versioned_wasm(version);
        let wasm_hash = B32(Sha256::digest(&wasm).into());
        let signature = secp
            .sign_schnorr_no_aux_rand(&Message::from_digest(wasm_hash.0), &keypair)
            .serialize();
        let app = App {
            tag: TOKEN,
            identity: B32([0x31; 32]),
            vk: B32(Sha256::digest(public_key).into()),
        };
        let app_input = AppInput {
            app_binaries: BTreeMap::from([(wasm_hash.clone(), wasm)]),
            app_private_inputs: BTreeMap::new(),
            app_signatures: BTreeMap::from([(
                app.vk.clone(),
                AppSignature {
                    public_key: B32(public_key),
                    signature,
                },
            )]),
        };
        let version = VersionedApp {
            version: version.into(),
            wasm_hash,
        };
        (app, version, app_input)
    }

    #[test]
    #[cfg(feature = "app-runner")]
    fn tokens_from_a_plain_cardano_transfer_take_a_signed_version() {
        let (app, version, app_input) = signed_token(0x33, 3);
        let prev = Tx::Cardano(plain_token_transfer(&app, 100));
        let pins = VerificationPins::default();
        assert_eq!(
            plain_cardano_prev_txids(&[prev.clone()], &[0; 32], &pins),
            BTreeSet::from([prev.tx_id()])
        );

        let declared = token_spend(&app, &prev, Some(version), Some(app_input));
        assert!(is_correct_with_trusted_pins(&declared, &pins).unwrap());
        let simple = token_spend(&app, &prev, None, None);
        assert!(is_correct_with_trusted_pins(&simple, &pins).unwrap());
    }

    #[test]
    #[cfg(feature = "app-runner")]
    fn a_version_declared_after_a_plain_cardano_transfer_must_run_its_signed_binary() {
        let (app, version, app_input) = signed_token(0x33, 3);
        let prev = Tx::Cardano(plain_token_transfer(&app, 100));
        let pins = VerificationPins::default();
        let check = |app_input: Option<AppInput>| {
            let input = token_spend(&app, &prev, Some(version.clone()), app_input);
            is_correct_with_trusted_pins(&input, &pins).map_err(|e| format!("{e:#}"))
        };

        let err = check(None).unwrap_err();
        assert!(err.contains("version changes were declared"), "{err}");

        let unsigned = AppInput {
            app_signatures: BTreeMap::new(),
            ..app_input.clone()
        };
        let err = check(Some(unsigned)).unwrap_err();
        assert!(err.contains("missing signature for versioned app"), "{err}");

        let other_key = signed_token(0x34, 3).2.app_signatures.into_values();
        let wrong_key = AppInput {
            app_signatures: BTreeMap::from([(app.vk.clone(), other_key.last().unwrap())]),
            ..app_input.clone()
        };
        let err = check(Some(wrong_key)).unwrap_err();
        assert!(err.contains("public key hash does not match"), "{err}");

        let mut forged = app_input;
        forged.app_signatures.get_mut(&app.vk).unwrap().signature[0] ^= 1;
        let err = check(Some(forged)).unwrap_err();
        assert!(err.contains("BIP-340 Schnorr signature"), "{err}");
    }

    #[test]
    #[cfg(feature = "app-runner")]
    fn a_verified_spell_that_kept_the_app_simple_still_rejects_a_version_declaration() {
        let (app, version, app_input) = signed_token(0x33, 3);
        let prev = v16_bitcoin_tokens(&app);
        let pins = attesting_pins();
        let attested = |mut input: SpellProverInput| {
            input.v16_pubkey_attestation = Some(test_falcon::v16_key_attestation(&[0; 32]));
            is_correct_with_pins(&input, &pins)
        };
        assert!(
            plain_cardano_prev_txids(&[prev.clone()], &[0; 32], &test_falcon::pins()).is_empty()
        );

        assert!(attested(token_spend(&app, &prev, None, None)).unwrap());
        let err = attested(token_spend(&app, &prev, Some(version), Some(app_input))).unwrap_err();
        assert!(
            err.to_string()
                .contains("cannot retroactively declare it versioned"),
            "{err}"
        );
    }

    #[test]
    fn a_plain_cardano_source_turns_a_version_declaration_into_a_change() {
        let app = an_app();
        let (spell, prev_spells) =
            build_continuity_fixture(app.clone(), None, Some(versioned(2, HASH_A)), true);
        let plain = prev_spells.keys().copied().collect();
        let no_beams = BTreeMap::new();

        check_app_version_continuity_with_plain_cardano(&spell, &prev_spells, &no_beams, &plain)
            .unwrap();
        assert_eq!(
            collect_version_changed_apps_with_plain_cardano(
                &spell,
                &prev_spells,
                &no_beams,
                &plain
            ),
            BTreeSet::from([app])
        );
        assert!(check_app_version_continuity(&spell, &prev_spells, &no_beams).is_err());
        assert_eq!(
            collect_version_changed_apps(&spell, &prev_spells, &no_beams),
            BTreeSet::from([an_app()])
        );
    }

    #[test]
    #[cfg(feature = "app-runner")]
    fn non_beam_prev_txs_must_match_host_chain_and_scroll_chain_cannot_mismatch() {
        let btc = Tx::try_from(SAMPLE_BTC_TX_HEX).unwrap();
        let ltc_inner = match &btc {
            Tx::Bitcoin(b) => {
                let mut t = b.inner().clone();
                t.lock_time = bitcoin::absolute::LockTime::from_height(2).unwrap();
                t
            }
            _ => unreachable!(),
        };
        let ltc = Tx::Litecoin(LitecoinTx::Simple(ltc_inner));
        let cardano = Tx::try_from(SAMPLE_CARDANO_TX_HEX).unwrap();
        let pins = VerificationPins::default();

        // Direct inputs from two different chains are rejected.
        let mut mixed_ins = NormalizedSpell::default();
        mixed_ins.tx.ins = Some(vec![UtxoId(btc.tx_id(), 0), UtxoId(ltc.tx_id(), 0)]);
        mixed_ins.tx.outs = vec![NormalizedCharms::new()];
        let err = is_correct_with_trusted_pins(
            &prover_input(mixed_ins, vec![btc.clone(), ltc.clone()]),
            &pins,
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("is on litecoin, but the spell is hosted on bitcoin"),
            "{err}"
        );

        // A reference from a different chain is rejected.
        let mut cross_ref = NormalizedSpell::default();
        cross_ref.tx.ins = Some(vec![UtxoId(btc.tx_id(), 0)]);
        cross_ref.tx.refs = Some(vec![UtxoId(cardano.tx_id(), 0)]);
        cross_ref.tx.outs = vec![NormalizedCharms::new()];
        let err = is_correct_with_trusted_pins(
            &prover_input(cross_ref, vec![btc.clone(), cardano]),
            &pins,
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("is on cardano, but the spell is hosted on bitcoin"),
            "{err}"
        );

        // A mismatched scroll_chain is rejected even when the spell has no Scrolls outputs.
        let mut plain = NormalizedSpell::default();
        plain.tx.ins = Some(vec![UtxoId(btc.tx_id(), 0)]);
        plain.tx.outs = vec![NormalizedCharms::new()];
        let mut mismatched = prover_input(plain.clone(), vec![btc.clone()]);
        mismatched.scroll_chain = Some(Chain::Litecoin);
        let err = is_correct_with_trusted_pins(&mismatched, &pins).unwrap_err();
        assert!(
            err.to_string().contains("differs from the hosting chain"),
            "{err}"
        );

        // Matching scroll_chain on a non-coinbase spell is accepted.
        let mut matched = prover_input(plain, vec![btc]);
        matched.scroll_chain = Some(Chain::Bitcoin);
        assert!(is_correct_with_trusted_pins(&matched, &pins).unwrap());
    }

    #[test]
    #[cfg(feature = "app-runner")]
    fn cross_chain_v16_proof_is_rejected_as_direct_prev_tx_and_as_beam_source() {
        let app = an_app();
        let pins = test_falcon::pins();

        // Direct prev_tx: a spell proven for Litecoin replayed as a Bitcoin prev_tx must yield an
        // empty virtual spell, so spending its tokens fails the simple-transfer check.
        let mut carried = NormalizedSpell::default();
        carried.app_public_inputs.insert(app.clone(), Data::empty());
        carried.tx.outs = vec![NormalizedCharms::from([(0, Data::from(&100u64))])];
        let (ltc_proven_tx, _) = proven_v16_tx(
            vec![spending([0x55; 32], 0)],
            1,
            &[0; 32],
            Chain::Litecoin,
            &carried,
        );
        let replayed_as_btc = Tx::Bitcoin(BitcoinTx::Simple(ltc_proven_tx.clone()));
        let err = is_correct_with_trusted_pins(
            &token_spend(&app, &replayed_as_btc, None, None),
            &pins,
        )
        .unwrap_err();
        assert!(err.to_string().contains("not a simple transfer"), "{err}");

        // Same transaction wrapped under its true chain (Litecoin) succeeds.
        let honest_ltc = Tx::Litecoin(LitecoinTx::Simple(ltc_proven_tx));
        assert!(
            is_correct_with_trusted_pins(&token_spend(&app, &honest_ltc, None, None), &pins)
                .unwrap()
        );

        // Beam source: a Bitcoin placeholder claiming a beam from a Litecoin-proven tx replayed
        // with a Bitcoin finality cert (wrapped as Tx::Bitcoin) must be rejected.
        let btc_host = Tx::try_from(SAMPLE_BTC_TX_HEX).unwrap();
        let dest_utxo = UtxoId(btc_host.tx_id(), 0);
        let mut beam_carried = NormalizedSpell::default();
        beam_carried
            .app_public_inputs
            .insert(app.clone(), Data::empty());
        beam_carried.tx.outs = vec![NormalizedCharms::from([(0, Data::from(&100u64))])];
        beam_carried.tx.beamed_outs = Some(BTreeMap::from([(0, utxo_id_hash(&dest_utxo))]));

        let (beam_tx_ltc_proof, _) = proven_v16_tx(
            vec![spending([0x66; 32], 0)],
            1,
            &[0; 32],
            Chain::Litecoin,
            &beam_carried,
        );
        let mut rng = ChaCha20Rng::seed_from_u64(99);
        let (fin_sk, fin_pk) = attestation::test_support::keygen_falcon_1024(&mut rng);
        let txid = *beam_tx_ltc_proof.compute_txid().as_byte_array();
        let btc_fin = finality::FinalityCert {
            block_height: 900_000,
            signature: attestation::test_support::sign_falcon_1024(
                &fin_sk,
                &finality::bitcoin_finality_message(&txid, 900_000),
                &mut rng,
            )
            .unwrap(),
        };
        let ltc_fin = finality::FinalityCert {
            block_height: 2_800_000,
            signature: attestation::test_support::sign_falcon_1024(
                &fin_sk,
                &finality::litecoin_finality_message(&txid, 2_800_000),
                &mut rng,
            )
            .unwrap(),
        };
        let mut beam_pins = test_falcon::pins();
        beam_pins.finality_vkeys.bitcoin = Some(fin_pk.clone());
        beam_pins.finality_vkeys.litecoin = Some(fin_pk);

        let mut claim = NormalizedSpell::default();
        claim.app_public_inputs.insert(app.clone(), Data::empty());
        claim.tx.ins = Some(vec![dest_utxo]);
        claim.tx.outs = vec![NormalizedCharms::from([(0, Data::from(&100u64))])];

        let replayed_beam_src = Tx::Bitcoin(BitcoinTx::extended(
            beam_tx_ltc_proof.clone(),
            None,
            Some(btc_fin),
        ));
        let mut bad_claim = prover_input(claim.clone(), vec![btc_host.clone(), replayed_beam_src]);
        bad_claim
            .tx_ins_beamed_source_utxos
            .insert(0, BeamSource(UtxoId(TxId(txid), 0), None));
        assert!(is_correct_with_trusted_pins(&bad_claim, &beam_pins).is_err());

        // Under its true chain (Litecoin) with Litecoin finality, beaming into Bitcoin succeeds.
        let honest_beam_src = Tx::Litecoin(LitecoinTx::extended(
            beam_tx_ltc_proof,
            None,
            Some(ltc_fin),
        ));
        let mut good_claim = prover_input(claim, vec![btc_host, honest_beam_src]);
        good_claim
            .tx_ins_beamed_source_utxos
            .insert(0, BeamSource(UtxoId(TxId(txid), 0), None));
        assert!(is_correct_with_trusted_pins(&good_claim, &beam_pins).unwrap());
    }

    #[test]
    #[cfg(feature = "app-runner")]
    fn beaming_a_scroll_output_is_rejected_while_beaming_a_separate_token_output_is_allowed() {
        let app = an_app();
        let prev = v16_bitcoin_tokens(&app);
        let first_input = UtxoId(prev.tx_id(), 0);
        let key = scrolls_key(0x42);
        let dest_hash = B32([0xab; 32]);
        let pins = VerificationPins {
            v16_falcon_pubkey: Some(test_falcon::keypair().1.clone()),
            ..attesting_pins()
        };

        // Rejected: output 0 appears in both `tx.scrolls` and `tx.beamed_outs`.
        let mut beamed_scroll = NormalizedSpell::default();
        beamed_scroll
            .app_public_inputs
            .insert(app.clone(), Data::empty());
        beamed_scroll.tx.ins = Some(vec![first_input.clone()]);
        beamed_scroll.tx.outs = vec![NormalizedCharms::from([(0, Data::from(&100u64))])];
        beamed_scroll.tx.scrolls = Some(BTreeSet::from([0]));
        beamed_scroll.tx.beamed_outs = Some(BTreeMap::from([(0, dest_hash.clone())]));
        beamed_scroll.tx.coins = Some(vec![NativeOutput {
            amount: 10_000,
            dest: p2tr(&key),
            content: None,
        }]);
        let err = check_scroll_outputs_not_beamed(&beamed_scroll).unwrap_err();
        assert!(
            err.to_string()
                .contains("cannot appear in both `tx.scrolls` and `tx.beamed_outs`"),
            "{err}"
        );
        let mut bad_input = prover_input(beamed_scroll, vec![prev.clone()]);
        bad_input.scroll_attestations = Some(BTreeMap::from([(
            0,
            attest_scrolls_key(&SCROLLS_BITCOIN_VK, &first_input, 0, &key),
        )]));
        let err = is_correct_with_trusted_pins(&bad_input, &pins).unwrap_err();
        assert!(
            err.to_string()
                .contains("cannot appear in both `tx.scrolls` and `tx.beamed_outs`"),
            "{err}"
        );

        // Allowed: output 0 is a Scrolls output and output 1 is a separate beamed token output.
        let mut separate_beam = NormalizedSpell::default();
        separate_beam
            .app_public_inputs
            .insert(app, Data::empty());
        separate_beam.tx.ins = Some(vec![first_input.clone()]);
        separate_beam.tx.outs = vec![
            NormalizedCharms::new(),
            NormalizedCharms::from([(0, Data::from(&100u64))]),
        ];
        separate_beam.tx.scrolls = Some(BTreeSet::from([0]));
        separate_beam.tx.beamed_outs = Some(BTreeMap::from([(1, dest_hash)]));
        separate_beam.tx.coins = Some(vec![
            NativeOutput {
                amount: 10_000,
                dest: p2tr(&key),
                content: None,
            },
            NativeOutput {
                amount: 546,
                dest: vec![0x51, 0x20],
                content: None,
            },
        ]);
        let mut good_input = prover_input(separate_beam, vec![prev]);
        good_input.scroll_attestations = Some(BTreeMap::from([(
            0,
            attest_scrolls_key(&SCROLLS_BITCOIN_VK, &first_input, 0, &key),
        )]));
        assert!(is_correct_with_trusted_pins(&good_input, &pins).unwrap());
    }

    #[test]
    #[cfg(feature = "app-runner")]
    fn is_correct_with_pins_rejects_missing_v16_pubkey_attestation_even_for_plain_prev_txs() {
        let host = Tx::try_from(SAMPLE_BTC_TX_HEX).unwrap();
        let mut spell = NormalizedSpell::default();
        spell.tx.ins = Some(vec![UtxoId(host.tx_id(), 0)]);
        spell.tx.outs = vec![NormalizedCharms::new()];

        let pins = attesting_pins();
        let mut input = prover_input(spell, vec![host]);
        let err = is_correct_with_pins(&input, &pins).unwrap_err();
        assert!(
            err.to_string()
                .contains("missing V16_FALCON_PUBKEY attestation"),
            "{err}"
        );

        input.v16_pubkey_attestation = Some(test_falcon::v16_key_attestation(&[0; 32]));
        assert!(is_correct_with_pins(&input, &pins).unwrap());
    }

    #[test]
    #[cfg(feature = "app-runner")]
    fn app_input_none_rejects_non_empty_app_public_inputs() {
        let app = an_app();
        let prev = v16_bitcoin_tokens(&app);
        let pins = attesting_pins();

        let mut input = token_spend(&app, &prev, None, None);
        input.v16_pubkey_attestation = Some(test_falcon::v16_key_attestation(&[0; 32]));
        assert!(is_correct_with_pins(&input, &pins).unwrap());

        input
            .spell
            .app_public_inputs
            .insert(app, Data::from(&"unauthenticated"));
        let err = is_correct_with_pins(&input, &pins).unwrap_err();
        assert!(
            err.to_string()
                .contains("non-empty app_public_inputs were supplied"),
            "{err}"
        );
    }

    #[test]
    #[cfg(feature = "app-runner")]
    fn zero_in_zero_out_versioned_app_cannot_forge_version_pin_via_fast_path() {
        let host = Tx::try_from(SAMPLE_BTC_TX_HEX).unwrap();
        let pins = attesting_pins();
        let (token_app, valid_version, valid_app_input) = signed_token(0x44, 2);
        let nft_app = App {
            tag: charms_data::NFT,
            ..token_app.clone()
        };
        let forged_version = VersionedApp {
            version: 2,
            wasm_hash: B32([0xde; 32]),
        };

        for app in [token_app, nft_app] {
            let build_input = |version: VersionedApp, app_input: Option<AppInput>| {
                let mut spell = NormalizedSpell::default();
                spell.tx.ins = Some(vec![UtxoId(host.tx_id(), 0)]);
                spell.tx.outs = vec![NormalizedCharms::new()];
                spell.app_public_inputs.insert(app.clone(), Data::empty());
                spell.versioned_apps.insert(app.vk.clone(), version);
                SpellProverInput {
                    app_input,
                    v16_pubkey_attestation: Some(test_falcon::v16_key_attestation(&[0; 32])),
                    ..prover_input(spell, vec![host.clone()])
                }
            };

            // Forged pin under app_input: None must be rejected.
            let none_input = build_input(forged_version.clone(), None);
            let err = is_correct_with_pins(&none_input, &pins).unwrap_err();
            assert!(
                err.to_string().contains("version changes were declared"),
                "{app}: {err}"
            );

            // Forged pin under app_input: Some(empty) must be rejected (binary required).
            let empty_app_input = AppInput {
                app_binaries: BTreeMap::new(),
                app_private_inputs: BTreeMap::new(),
                app_signatures: BTreeMap::new(),
            };
            let some_empty = build_input(forged_version.clone(), Some(empty_app_input));
            let err = is_correct_with_pins(&some_empty, &pins).unwrap_err();
            assert!(
                err.to_string().contains("must be supplied"),
                "{app}: {err}"
            );

            // Unsigned binary under app_input: Some must be forced through version_changed_apps
            // and fail signature verification rather than hitting the simple-transfer fast path.
            let unsigned_app_input = AppInput {
                app_signatures: BTreeMap::new(),
                ..valid_app_input.clone()
            };
            let some_unsigned = build_input(valid_version.clone(), Some(unsigned_app_input));
            let err = is_correct_with_pins(&some_unsigned, &pins).unwrap_err();
            assert!(
                format!("{err:#}").contains("missing signature for versioned app"),
                "{app}: {err:#}"
            );

            // Validly signed Wasm binary executes and authenticates the pin.
            let some_signed = build_input(valid_version.clone(), Some(valid_app_input.clone()));
            assert!(is_correct_with_pins(&some_signed, &pins).unwrap());
        }
    }

    #[test]
    fn well_formed_and_to_tx_reject_out_of_range_beam_map_keys() {
        let app = an_app();
        let (spell, prev_spells) = build_continuity_fixture(app, None, None, true);
        let prev_tx_id = *prev_spells.keys().next().unwrap();
        let beam_source = BeamSource(UtxoId(prev_tx_id, 0), None);

        for bad_idx in [1usize, 99, usize::MAX] {
            let beamed = BTreeMap::from([(bad_idx, beam_source.clone())]);
            assert!(
                !well_formed(&spell, &prev_spells, &beamed),
                "beam key {bad_idx} must be rejected by well_formed"
            );
            let err = to_tx(&spell, &prev_spells, &beamed, &[]).unwrap_err();
            assert!(
                err.to_string().contains("out of range"),
                "unexpected error for beam key {bad_idx}: {err}"
            );
        }
    }

    #[test]
    fn well_formed_rejects_utxo_index_equal_to_num_tx_outs() {
        let app = an_app();
        let (mut spell, prev_spells) = build_continuity_fixture(app, None, None, true);
        let prev_tx_id = *prev_spells.keys().next().unwrap();
        // prev_spells reports num_tx_outs = 1, so index 0 is valid and index 1 is out of range.
        assert!(well_formed(&spell, &prev_spells, &BTreeMap::new()));

        spell.tx.ins = Some(vec![UtxoId(prev_tx_id, 1)]);
        assert!(!well_formed(&spell, &prev_spells, &BTreeMap::new()));

        // Also rejected when appearing in tx.refs.
        spell.tx.ins = Some(vec![UtxoId(prev_tx_id, 0)]);
        spell.tx.refs = Some(vec![UtxoId(prev_tx_id, 1)]);
        assert!(!well_formed(&spell, &prev_spells, &BTreeMap::new()));
    }

    #[test]
    fn to_tx_rejects_out_of_range_prev_coins_index() {
        let app = an_app();
        let (mut spell, mut prev_spells) = build_continuity_fixture(app, None, None, true);
        let prev_tx_id = *prev_spells.keys().next().unwrap();

        // Output index equals prev_coins.len() (1).
        spell.tx.ins = Some(vec![UtxoId(prev_tx_id, 1)]);
        let err = to_tx(&spell, &prev_spells, &BTreeMap::new(), &[]).unwrap_err();
        assert!(err.to_string().contains("out of range"), "{err}");

        // Valid num_tx_outs (2) but shorter prev_coins (1).
        let (prev_spell, num_outs) = prev_spells.get_mut(&prev_tx_id).unwrap();
        *num_outs = 2;
        assert_eq!(prev_spell.tx.coins.as_ref().unwrap().len(), 1);
        let err = to_tx(&spell, &prev_spells, &BTreeMap::new(), &[]).unwrap_err();
        assert!(err.to_string().contains("out of range"), "{err}");
    }
}

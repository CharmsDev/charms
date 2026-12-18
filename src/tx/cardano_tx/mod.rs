//! Cardano transactions. v16 spells use [`v16`]; the pre-v16 builder stays for spells proven
//! under the retired Scrolls canister.

use anyhow::{anyhow, bail};
use charms_client::{
    NormalizedSpell, beamed_out_to_hash,
    cardano_tx::{OutputContent, non_token_apps, proxy_script_hash},
    charms,
    tx::{EnchantedTx, Tx},
};
use charms_data::{NativeOutput, TxId, util};
use cml_chain::{
    PolicyId as CmlPolicyId, Serialize as CmlSerialize, address::Address, assets::MultiAsset,
    plutus::PlutusV3Script as CmlPlutusV3Script, transaction::DatumOption,
};
use cml_core::serialization::RawBytesEncoding;
use hex_literal::hex;
use pallas_codec::minicbor;
use pallas_primitives::{
    KeepRaw,
    conway::{
        self, BoundedBytes, ExUnits, PlutusData, PlutusScript, PostAlonzoTransactionOutput,
        Redeemer, RedeemerTag, Redeemers, Value, WitnessSet,
    },
};
use pallas_txbuilder::{BuildConway, Input, Output, ScriptKind, StagingTransaction};
use serde::{Deserialize, Serialize as SerdeSerialize};
use std::collections::BTreeMap;

pub mod v16;

pub use charms_data::UtxoId;
#[cfg(feature = "native")]
pub use pre_v16_signing::make_pre_v16_transactions;
pub use v16::{
    V16Cardano, V16Plan, fill_v16_coin_contents, from_v16_spell, plan_v16, sign_cardano_tx,
    v16_datum, v16_spend_address,
};

// Pallas types for internal use
type PallasPolicyId = pallas_crypto::hash::Hash<28>;
type PallasAssetName = pallas_primitives::conway::Bytes;
type PallasPlutusV3Script = PlutusScript<3>;
type PallasMultiasset = BTreeMap<PallasPolicyId, BTreeMap<PallasAssetName, u64>>;

pub const ONE_ADA: u64 = 1000000;
pub const TWO_ADA: u64 = 2000000;

pub const V15_NFT_TX_HASH: [u8; 32] =
    hex!("571e628237e20f35f55d62890d75a5cf9e2e43ceaaf0c8ec0c86ac56e4648e0c");
pub const V15_NFT_OUTPUT_INDEX: u64 = 0;

/// The pre-v16 Cardano Scrolls canister.
pub const SCROLLS_CANISTER_ID: &str = "tty7k-waaaa-aaaak-qvngq-cai";

/// Script hash for the Scrolls withdraw validator (parameterized with the required vkey_hash)
pub const SCROLLS_WITHDRAW_SCRIPT_HASH: [u8; 28] =
    hex!("29764648940a3b7208bc99a246bc96a69817bea017560972432f076f");

#[derive(Debug, Deserialize, SerdeSerialize)]
#[serde(rename_all = "camelCase")]
struct ExecutionUnitPrices {
    price_memory: f64,
    price_steps: f64,
}

#[derive(Debug, Deserialize, SerdeSerialize)]
#[serde(rename_all = "camelCase")]
struct ProtocolParams {
    tx_fee_per_byte: u64,
    tx_fee_fixed: u64,
    min_fee_ref_script_cost_per_byte: u64,
    stake_pool_deposit: u64,
    stake_address_deposit: u64,
    max_value_size: u32,
    max_tx_size: u32,
    utxo_cost_per_byte: u64,
    collateral_percentage: u32,
    max_collateral_inputs: u32,
    execution_unit_prices: ExecutionUnitPrices,
    cost_models: BTreeMap<String, Vec<i64>>,
}

fn load_protocol_params() -> ProtocolParams {
    const PROTOCOL_JSON: &[u8] = include_bytes!("./protocol.json");
    serde_json::from_slice(PROTOCOL_JSON).expect("valid protocol.json")
}

#[cfg(feature = "native")]
mod pre_v16_signing {
    use super::{SCROLLS_CANISTER_ID, from_pre_v16_spell};
    use anyhow::{Context, anyhow};
    use candid::{Decode, Encode, Principal};
    use charms_client::{
        NormalizedSpell,
        cardano_tx::CardanoTx,
        tx::{Tx, by_txid},
    };
    use charms_data::{TxId, UtxoId};
    use cml_chain::{Deserialize, transaction::Transaction};
    use ic_agent::Agent;
    use std::collections::BTreeMap;

    /// Has the pre-v16 Scrolls canister sign `tx_cbor`: it signs the body hash, then fills the
    /// withdraw-0 redeemer.
    pub async fn call_scrolls_sign(tx_cbor: &[u8]) -> anyhow::Result<Vec<u8>> {
        let agent = Agent::builder()
            .with_url("https://ic0.app")
            .build()
            .context("Failed to create ICP agent")?;
        let canister_id =
            Principal::from_text(SCROLLS_CANISTER_ID).context("Failed to parse canister ID")?;
        let args = Encode!(&hex::encode(tx_cbor)).context("Failed to encode Candid arguments")?;
        let response = agent
            .update(&canister_id, "sign")
            .with_arg(args)
            .call_and_wait()
            .await
            .context("Failed to call ICP canister sign method")?;
        let signed_tx_hex = Decode!(&response, anyhow::Result<String, String>)
            .context("Failed to decode signature from canister response")?
            .map_err(|e| anyhow!("Canister returned error: {}", e))?;
        Ok(hex::decode(&signed_tx_hex)?)
    }

    /// The pre-v16 transaction of `spell`, signed by the pre-v16 Scrolls canister.
    pub async fn make_pre_v16_transactions(
        spell: &NormalizedSpell,
        change_address: &str,
        spell_data: &[u8],
        prev_txs: &[Tx],
        collateral_utxo: Option<UtxoId>,
    ) -> anyhow::Result<Vec<Tx>> {
        let change_address = pallas_addresses::Address::from_bech32(change_address)
            .map_err(|e| anyhow!("invalid bech32 address: {:?}", e))?
            .to_vec();
        let prev_txs_by_id: BTreeMap<TxId, Tx> = by_txid(prev_txs);
        let tx_bytes = from_pre_v16_spell(
            spell,
            &prev_txs_by_id,
            &change_address,
            spell_data,
            collateral_utxo,
        )?;
        let signed_tx_bytes = call_scrolls_sign(&tx_bytes).await?;
        let cml_tx = Transaction::from_cbor_bytes(&signed_tx_bytes)
            .map_err(|e| anyhow!("failed to decode as cml tx: {:?}", e))?;
        Ok(vec![Tx::Cardano(CardanoTx::Simple(cml_tx))])
    }
}

/// Convert TxId to pallas transaction hash
fn pallas_tx_hash(tx_id: TxId) -> pallas_crypto::hash::Hash<32> {
    let mut txid_bytes = tx_id.0;
    txid_bytes.reverse(); // Charms use Bitcoin's reverse byte order for txids
    pallas_crypto::hash::Hash::new(txid_bytes)
}

fn txbuilder_input(utxo_id: &UtxoId) -> Input {
    Input::new(pallas_tx_hash(utxo_id.0), utxo_id.1 as u64)
}

/// Extracts owned info from a previous tx output. The `TransactionOutput<'_>` value
/// is bound to the lifetime of internally-decoded CBOR bytes, so we must consume it
/// inside a closure rather than returning it.
fn with_prev_output<F, R>(
    prev_txs_by_id: &BTreeMap<TxId, Tx>,
    utxo_id: &UtxoId,
    f: F,
) -> anyhow::Result<R>
where
    F: FnOnce(&conway::TransactionOutput<'_>) -> R,
{
    let tx = prev_txs_by_id
        .get(&utxo_id.0)
        .ok_or_else(|| anyhow!("could not find prev_tx by id {}", utxo_id.0))?;
    let Tx::Cardano(cardano_tx) = tx else {
        bail!("expected CardanoTx, got {:?}", tx);
    };
    let cbor_bytes = cardano_tx.inner().to_cbor_bytes();
    let pallas_tx: conway::Tx = minicbor::decode(&cbor_bytes)
        .map_err(|e| anyhow!("failed to decode as pallas tx: {}", e))?;
    let output = pallas_tx
        .transaction_body
        .outputs
        .get(utxo_id.1 as usize)
        .ok_or_else(|| anyhow!("could not find output by index {}", utxo_id.1))?;
    Ok(f(output))
}

fn txbuilder_output(
    coin: &NativeOutput,
    assets: Option<&PallasMultiasset>,
) -> anyhow::Result<Output> {
    let (address, lovelace) = (&coin.dest, coin.amount.into());
    let mut output = Output::new(pallas_addresses::Address::from_bytes(address)?, lovelace);
    if let Some(tx_out_data) = &coin.content {
        let tx_out_content: OutputContent = tx_out_data.value()?;
        if let Some(datum_opt) = tx_out_content.datum {
            match datum_opt {
                DatumOption::Hash { datum_hash, .. } => {
                    let datum_hash_bytes: [u8; 32] = datum_hash
                        .to_raw_bytes()
                        .try_into()
                        .expect("datum hash must be 32 bytes");
                    output =
                        output.set_datum_hash(pallas_crypto::hash::Hash::new(datum_hash_bytes));
                }
                DatumOption::Datum { datum, .. } => {
                    let datum_bytes = datum.to_cbor_bytes();
                    output = output.set_inline_datum(datum_bytes);
                }
            };
        };
        for (policy_id, asset_names) in tx_out_content.multiasset.iter() {
            let policy_id = cml_to_pallas_policy_id(policy_id);
            for (asset_name, amount) in asset_names.iter() {
                output = output.add_asset(policy_id, asset_name.inner.clone(), *amount)?;
            }
        }
        if let Some(script_ref) = tx_out_content.script_ref {
            // Native scripts need to be CBOR encoded (it's an enum).
            // Plutus scripts are already CBOR encoded.
            let (kind, bytes) = match script_ref {
                cml_chain::Script::Native { script, .. } => {
                    (ScriptKind::Native, script.to_cbor_bytes())
                }
                cml_chain::Script::PlutusV1 { script, .. } => {
                    (ScriptKind::PlutusV1, script.to_raw_bytes().to_vec())
                }
                cml_chain::Script::PlutusV2 { script, .. } => {
                    (ScriptKind::PlutusV2, script.to_raw_bytes().to_vec())
                }
                cml_chain::Script::PlutusV3 { script, .. } => {
                    (ScriptKind::PlutusV3, script.to_raw_bytes().to_vec())
                }
            };
            output = output.set_inline_script(kind, bytes);
        }
    };
    if let Some(ma) = assets {
        for (policy_id, asset_names) in ma.iter() {
            for (asset_name, amount) in asset_names.iter() {
                output = output.add_asset(*policy_id, asset_name.to_vec(), *amount)?;
            }
        }
    }
    Ok(output)
}

/// Calculate minimum ADA for an output based on protocol parameters
fn min_ada_for_output(output_size_bytes: usize, utxo_cost_per_byte: u64) -> u64 {
    // Cardano minimum UTXO formula: max(lovelace_per_utxo_byte * (utxo_size + 160), min_utxo)
    // The 160 is the constant overhead
    let size_with_overhead = output_size_bytes as u64 + 160;
    utxo_cost_per_byte * size_with_overhead
}

/// Convert cml-chain MultiAsset to pallas Multiasset
fn cml_to_pallas_multiasset(cml_ma: &MultiAsset) -> PallasMultiasset {
    let mut result: PallasMultiasset = BTreeMap::new();
    for (policy, assets) in cml_ma.iter() {
        let policy_bytes: [u8; 28] = policy
            .to_raw_bytes()
            .try_into()
            .expect("policy id is 28 bytes");
        let pallas_policy = PallasPolicyId::new(policy_bytes);
        let mut inner: BTreeMap<PallasAssetName, u64> = BTreeMap::new();
        for (name, amount) in assets.iter() {
            let pallas_name = PallasAssetName::from(name.inner.clone());
            inner.insert(pallas_name, *amount);
        }
        if !inner.is_empty() {
            result.insert(pallas_policy, inner);
        }
    }
    result
}

/// Convert cml-chain PlutusV3Script to pallas PlutusScript<3>
fn cml_to_pallas_script(cml_script: &CmlPlutusV3Script) -> PallasPlutusV3Script {
    // cml_script.inner contains the flat-encoded script bytes
    // The Cardano ledger expects scripts in the witness set to be CBOR-wrapped:
    // script_hash = blake2b-224(0x03 || cbor_bytes)
    // where cbor_bytes = CBOR-encode(flat_bytes) as a bytestring
    // to_cbor_bytes() returns the CBOR-wrapped bytes
    PlutusScript(pallas_primitives::conway::Bytes::from(
        cml_script.to_cbor_bytes(),
    ))
}

/// Convert cml-chain PolicyId to pallas Hash<28>
fn cml_to_pallas_policy_id(cml_policy: &CmlPolicyId) -> PallasPolicyId {
    let policy_bytes: [u8; 28] = cml_policy
        .to_raw_bytes()
        .try_into()
        .expect("policy id is 28 bytes");
    PallasPolicyId::new(policy_bytes)
}

/// Get multi-asset and scripts for charms using cml-chain's multi_asset, converting to pallas types
fn pallas_multi_asset(
    charms: &charms_data::Charms,
    beamed_out: bool,
) -> anyhow::Result<(
    PallasMultiasset,
    BTreeMap<PallasPolicyId, PallasPlutusV3Script>,
)> {
    let (cml_ma, cml_scripts) = charms_client::cardano_tx::multi_asset(charms, beamed_out);

    let pallas_ma = cml_to_pallas_multiasset(&cml_ma);

    let pallas_scripts: BTreeMap<PallasPolicyId, PallasPlutusV3Script> = cml_scripts
        .into_iter()
        .map(|(policy, script)| {
            let pallas_policy = cml_to_pallas_policy_id(&policy);
            let pallas_script = cml_to_pallas_script(&script);
            (pallas_policy, pallas_script)
        })
        .collect();

    Ok((pallas_ma, pallas_scripts))
}

/// Computes the permutation mapping original spell input order to Cardano's sorted order.
/// Returns a vector where `permutation[i]` = position of original spell input `i` in sorted tx.
fn compute_input_permutation(spell_ins: &[UtxoId]) -> Vec<u32> {
    // Create (original_index, utxo_id) pairs and sort by Cardano's canonical order
    let mut indexed: Vec<(usize, &UtxoId)> = spell_ins.iter().enumerate().collect();
    indexed.sort_by_key(|(_, utxo)| {
        // Cardano uses big-endian tx hash, Charms uses little-endian (Bitcoin style)
        let mut tx_hash = utxo.0.0;
        tx_hash.reverse();
        (tx_hash, utxo.1)
    });

    // Build permutation mapping original index to sorted position
    let mut permutation = vec![0u32; spell_ins.len()];
    for (sorted_pos, (original_idx, _)) in indexed.iter().enumerate() {
        permutation[*original_idx] = sorted_pos as u32;
    }
    permutation
}

pub const SCROLLS_VKEY_HASH: [u8; 28] =
    hex!("15bf560dabf4fe7f7ef78ac49c4fa846ebcde7009b1e886dd70d350d");

const DEFAULT_FEE_ADDR: &str = "addr1qyp2t40fprytezw5nnlj6qjxn82ck3yhkvdy3ze9muqzvj2x2862gdndh8y3vc3yja94sf98cyyu2qsjhy8y5949w37qyt3lnt";

/// Builds the pre-v16 transaction of `spell` with pallas: charms under the
/// `CHARMS_APP_PROXY_SCRIPT` policies, the V15 NFT reference script, and the input permutation
/// in the Scrolls withdraw-0 redeemer. Returns CBOR-encoded Conway-era tx bytes.
pub fn from_pre_v16_spell(
    spell: &NormalizedSpell,
    prev_txs_by_id: &BTreeMap<TxId, Tx>,
    change_address: &[u8],
    spell_data: &[u8],
    collateral_utxo: Option<UtxoId>,
) -> anyhow::Result<Vec<u8>> {
    let fee_addr_bytes = Address::from_bech32(DEFAULT_FEE_ADDR)
        .map_err(|e| anyhow!("{e}"))?
        .to_raw_bytes()
        .to_vec();

    let protocol_params = load_protocol_params();
    let collateral_utxo = collateral_utxo.ok_or_else(|| anyhow!("collateral_utxo is required"))?;

    let spell_ins = spell.tx.ins.as_ref().expect("tx ins are expected");
    let spell_outs = &spell.tx.outs;
    let coin_outs = spell.tx.coins.as_ref().expect("spell coins are expected");

    // Collect all scripts for minting
    let mut minting_scripts: BTreeMap<PallasPolicyId, PallasPlutusV3Script> = BTreeMap::new();
    // Proxy scripts by script hash, for spending inputs at proxy script addresses
    let mut spending_scripts: BTreeMap<PallasPolicyId, PallasPlutusV3Script> = BTreeMap::new();

    // Calculate minted/burned assets by comparing inputs and outputs
    let mut input_assets: BTreeMap<PallasPolicyId, BTreeMap<PallasAssetName, u64>> =
        BTreeMap::new();
    let mut output_assets: BTreeMap<PallasPolicyId, BTreeMap<PallasAssetName, u64>> =
        BTreeMap::new();

    // Extract previous spells so we can determine input charms
    let pins = charms_lib::compiled_pins();
    let prev_spells: BTreeMap<TxId, charms_client::NormalizedSpell> = prev_txs_by_id
        .values()
        .map(|tx| {
            Ok((
                tx.tx_id(),
                charms_client::tx::extended_normalized_spell(
                    &charms_lib::SPELL_VK,
                    spell,
                    tx,
                    &pins,
                )?,
            ))
        })
        .collect::<anyhow::Result<_>>()?;

    // Collect input assets and spending scripts
    for utxo_id in spell_ins {
        let prev_ma = with_prev_output(prev_txs_by_id, utxo_id, |output| {
            get_output_multiasset_owned(output)
        })?;
        if let Some(ma) = prev_ma {
            for (policy, assets) in ma.iter() {
                for (name, amount) in assets.iter() {
                    *input_assets
                        .entry(*policy)
                        .or_default()
                        .entry(name.clone())
                        .or_default() += *amount;
                }
            }
        }

        // Collect minting and spending scripts for inputs
        if let Some(prev_spell) = prev_spells.get(&utxo_id.0) {
            if let Some(input_charms) = charms_client::charms_in_utxo(prev_spell, utxo_id) {
                // Collect minting scripts (needed for fully burned tokens)
                let (_, scripts) = pallas_multi_asset(&input_charms, false)?;
                minting_scripts.extend(scripts);

                // Collect spending scripts for inputs with non-token charms
                let non_token_apps = non_token_apps(&input_charms);
                if !non_token_apps.is_empty() {
                    let (script_hash, script) = proxy_script_hash(&non_token_apps);
                    let pallas_hash = cml_to_pallas_policy_id(&script_hash);
                    let pallas_script = cml_to_pallas_script(&script);
                    spending_scripts.insert(pallas_hash, pallas_script);
                }
            }
        }
    }

    // Collect output assets and scripts
    for (i, (spell_out, coin)) in spell_outs.iter().zip(coin_outs.iter()).enumerate() {
        let beamed_out = beamed_out_to_hash(spell, i as u32).is_some();

        let (multiasset, scripts) = pallas_multi_asset(&charms(spell, spell_out), beamed_out)?;
        minting_scripts.extend(scripts);
        for (policy, assets) in multiasset.iter() {
            for (name, amount) in assets.iter() {
                *output_assets
                    .entry(*policy)
                    .or_default()
                    .entry(name.clone())
                    .or_default() += *amount;
            }
        }

        // Also count non-charms native tokens passed through via NativeOutput.content
        if let Some(content_data) = &coin.content {
            let tx_out_content: OutputContent = content_data.value()?;
            for (policy_id, asset_names) in tx_out_content.multiasset.iter() {
                let pallas_policy = cml_to_pallas_policy_id(policy_id);
                for (asset_name, amount) in asset_names.iter() {
                    let pallas_name = PallasAssetName::from(asset_name.inner.clone());
                    *output_assets
                        .entry(pallas_policy)
                        .or_default()
                        .entry(pallas_name)
                        .or_default() += *amount;
                }
            }
        }
    }

    // Build the transaction using pallas-txbuilder
    let mut staging_tx = StagingTransaction::new();

    // Add spell inputs
    for utxo_id in spell_ins {
        staging_tx = staging_tx.input(txbuilder_input(utxo_id));
    }

    // Add spell outputs
    for (i, (spell_out, coin)) in spell_outs.iter().zip(coin_outs.iter()).enumerate() {
        let beamed_out = beamed_out_to_hash(spell, i as u32).is_some();

        let (multiasset, _) = pallas_multi_asset(&charms(spell, spell_out), beamed_out)?;
        let output = txbuilder_output(coin, Some(&multiasset))?;
        staging_tx = staging_tx.output(output);
    }

    // Add spell data output
    // Wrap spell_data in PlutusData::BoundedBytes and CBOR-encode it
    let spell_datum = PlutusData::BoundedBytes(BoundedBytes::from(spell_data.to_vec()));
    let mut spell_datum_cbor = Vec::new();
    minicbor::encode(&spell_datum, &mut spell_datum_cbor).expect("CBOR encoding should not fail");

    // Calculate min ADA for the spell data output
    // The output size includes: address (57 bytes) + datum + overhead
    // Use a more conservative estimate to ensure we meet minimum requirements
    let spell_output_size = change_address.len() + spell_datum_cbor.len() + 50;
    let spell_data_min_ada =
        min_ada_for_output(spell_output_size, protocol_params.utxo_cost_per_byte);
    // Add 10% buffer to ensure we meet minimum
    let spell_data_min_ada = spell_data_min_ada + spell_data_min_ada / 10;

    let spell_data_output = Output::new(
        pallas_addresses::Address::from_bytes(&fee_addr_bytes).expect("valid address"),
        spell_data_min_ada,
    )
    .set_inline_datum(spell_datum_cbor);
    staging_tx = staging_tx.output(spell_data_output);

    // Add collateral input
    staging_tx = staging_tx.collateral_input(txbuilder_input(&collateral_utxo));

    // Add reference input (V10 NFT with script)
    let ref_input = Input::new(
        pallas_crypto::hash::Hash::new(V15_NFT_TX_HASH),
        V15_NFT_OUTPUT_INDEX,
    );
    staging_tx = staging_tx.reference_input(ref_input);

    let mint_map = compute_mint_map(&input_assets, &output_assets);

    // Add mint assets
    for (policy, assets) in &mint_map {
        for (name, amount) in assets {
            staging_tx = staging_tx
                .mint_asset(*policy, name.to_vec(), *amount)
                .map_err(|e| anyhow!("mint error: {:?}", e))?;
        }
    }

    // Create redeemer as CBOR-encoded PlutusData::BoundedBytes
    let redeemer_cbor = redeemer_cbor_bytes(spell);

    // Add mint scripts and redeemers only for policies present in mint_map
    for (policy, _) in &mint_map {
        if let Some(script) = minting_scripts.get(policy) {
            let script_bytes = script.0.to_vec();

            staging_tx = staging_tx
                .script(ScriptKind::PlutusV3, script_bytes)
                .add_mint_redeemer(
                    *policy,
                    redeemer_cbor.clone(),
                    Some(pallas_txbuilder::ExUnits {
                        mem: 250000,
                        steps: 150000000,
                    }),
                );
        }
    }

    // Add spend scripts and redeemers for inputs at proxy script addresses
    if !spending_scripts.is_empty() {
        for utxo_id in spell_ins {
            let address_bytes = with_prev_output(prev_txs_by_id, utxo_id, |output| {
                get_output_address_bytes(output)
            })?;
            if let Some(script_hash) = get_script_payment_hash(&address_bytes) {
                if let Some(script) = spending_scripts.get(&script_hash) {
                    let script_bytes = script.0.to_vec();
                    staging_tx = staging_tx
                        .script(ScriptKind::PlutusV3, script_bytes)
                        .add_spend_redeemer(
                            txbuilder_input(utxo_id),
                            redeemer_cbor.clone(),
                            Some(pallas_txbuilder::ExUnits {
                                mem: 250000,
                                steps: 150000000,
                            }),
                        );
                }
            }
        }
    }

    // Set network ID from change address
    let network_id = if change_address[0] & 0x0F == 0x01 {
        1u8
    } else {
        0u8
    };
    staging_tx = staging_tx.network_id(network_id);

    // Set language view for PlutusV3 cost model (only if there are scripts)
    if !mint_map.is_empty() || !spending_scripts.is_empty() {
        if let Some(v3_costs) = protocol_params.cost_models.get("PlutusV3") {
            staging_tx = staging_tx.add_language(ScriptKind::PlutusV3, v3_costs.clone());
        }
    }

    // Set fee (will be adjusted later)
    staging_tx = staging_tx.fee(500000); // Initial estimate

    // Set change address
    staging_tx = staging_tx.change_address(
        pallas_addresses::Address::from_bytes(change_address).expect("valid address"),
    );

    // Add Scrolls vkey hash to required signatories
    staging_tx = staging_tx.disclosed_signer(SCROLLS_VKEY_HASH.into());

    // Build the transaction with pallas-txbuilder
    let built_tx = staging_tx
        .build_conway_raw()
        .map_err(|e| anyhow!("build error: {:?}", e))?;

    // Calculate total input value from spell inputs (independent of the tx, so do it before the
    // borrowing-scoped decode below).
    let total_input: u64 = spell_ins
        .iter()
        .map(|id| with_prev_output(prev_txs_by_id, id, |o| get_output_coin(o)).unwrap_or(0))
        .sum();

    // Decode-modify-encode within a scope so the borrowed Tx<'_> lifetime is contained.
    let initial_bytes = built_tx.tx_bytes.0;
    let final_bytes = {
        let mut tx: conway::Tx = minicbor::decode(&initial_bytes)
            .map_err(|e| anyhow!("failed to decode built tx: {}", e))?;

        // Add Scrolls withdraw-0 redeemer for the reference script
        // The Scrolls validator just checks that the required vkey is in extra_signatories
        let scrolls_reward_account =
            create_reward_account(&SCROLLS_WITHDRAW_SCRIPT_HASH, network_id);
        let mut withdrawals: BTreeMap<pallas_primitives::conway::Bytes, u64> = BTreeMap::new();
        withdrawals.insert(scrolls_reward_account, 0);
        tx.transaction_body.withdrawals = Some(withdrawals);

        // Compute input permutation and store in the withdraw redeemer
        let permutation = compute_input_permutation(spell_ins);
        let permutation_bytes = util::write(&permutation)?;
        let withdraw_redeemer_data =
            PlutusData::BoundedBytes(BoundedBytes::from(permutation_bytes));
        let withdraw_redeemer = Redeemer {
            tag: RedeemerTag::Reward,
            index: 0, // First (and only) withdrawal
            data: withdraw_redeemer_data,
            ex_units: ExUnits {
                mem: 50000,
                steps: 30000000,
            },
        };

        // Add the withdraw redeemer to the existing redeemers
        match tx.transaction_witness_set.redeemer.as_mut() {
            Some(keep_raw) => match &mut **keep_raw {
                Redeemers::List(list) => list.push(withdraw_redeemer),
                _ => bail!("Unexpected redeemer format"),
            },
            None => {
                tx.transaction_witness_set.redeemer =
                    Some(KeepRaw::from(Redeemers::List(vec![withdraw_redeemer])));
            }
        }

        // Recompute script_data_hash since we added a redeemer
        let new_script_data_hash =
            compute_script_data_hash(&tx.transaction_witness_set, &protocol_params)?;
        tx.transaction_body.script_data_hash = Some(new_script_data_hash);

        // Calculate fee
        // The base fee formula is: txFeeFixed + txFeePerByte * tx_size
        // Plus reference script fee which follows a tiered formula based on script size
        // The Scrolls V10 reference script is ~4700 bytes on-chain (the full PlutusV3 script),
        // which results in approximately 70000 lovelace of reference script fees.
        const REF_SCRIPT_FEE_ESTIMATE: u64 = 75000; // Conservative estimate for V10 ref script

        // Signature overhead: payment key vkeywitness (~102 bytes)
        const SIGNATURE_OVERHEAD: u64 = 110;

        // Calculate current tx size
        let tx_size = {
            let mut buf = Vec::new();
            minicbor::encode(&tx, &mut buf).expect("CBOR encoding should not fail");
            buf.len() as u64
        };

        // Base fee for tx body + signature overhead + change output overhead
        let base_fee = protocol_params.tx_fee_fixed
            + (protocol_params.tx_fee_per_byte * (tx_size + SIGNATURE_OVERHEAD + 70));

        // Total fee including reference script
        let fee = base_fee + REF_SCRIPT_FEE_ESTIMATE;

        tx.transaction_body.fee = fee;

        // Calculate outputs total
        let total_output: u64 = tx
            .transaction_body
            .outputs
            .iter()
            .map(|o| get_output_coin(o))
            .sum();

        // Add change output if needed
        if total_input > total_output + fee {
            let change_amount = total_input - total_output - fee;
            let change_output =
                conway::TransactionOutput::PostAlonzo(KeepRaw::from(PostAlonzoTransactionOutput {
                    address: pallas_primitives::conway::Bytes::from(change_address.to_vec()),
                    value: Value::Coin(change_amount),
                    datum_option: None,
                    script_ref: None,
                }));
            tx.transaction_body.outputs.push(change_output);
        }

        let mut buf = Vec::new();
        minicbor::encode(&tx, &mut buf).expect("CBOR encoding should not fail");
        buf
    };

    Ok(final_bytes)
}

fn compute_mint_map(
    input_assets: &BTreeMap<PallasPolicyId, BTreeMap<PallasAssetName, u64>>,
    output_assets: &BTreeMap<PallasPolicyId, BTreeMap<PallasAssetName, u64>>,
) -> BTreeMap<PallasPolicyId, BTreeMap<PallasAssetName, i64>> {
    // Calculate mint (output - input for each asset)
    let mut mint_map: BTreeMap<PallasPolicyId, BTreeMap<PallasAssetName, i64>> = BTreeMap::new();

    // Add positive amounts (minted)
    for (policy, assets) in output_assets {
        for (name, out_amount) in assets {
            let in_amount = input_assets
                .get(policy)
                .and_then(|a| a.get(name))
                .copied()
                .unwrap_or(0);
            let diff = *out_amount as i64 - in_amount as i64;
            if diff != 0 {
                *mint_map
                    .entry(*policy)
                    .or_default()
                    .entry(name.clone())
                    .or_default() = diff;
            }
        }
    }

    // Add negative amounts (burned)
    for (policy, assets) in input_assets {
        for (name, in_amount) in assets {
            if !output_assets
                .get(policy)
                .map_or(false, |a| a.contains_key(name))
            {
                let diff = -(*in_amount as i64);
                *mint_map
                    .entry(*policy)
                    .or_default()
                    .entry(name.clone())
                    .or_default() = diff;
            }
        }
    }
    mint_map
}

fn get_output_coin(output: &conway::TransactionOutput<'_>) -> u64 {
    match output {
        conway::TransactionOutput::Legacy(legacy) => match &legacy.amount {
            pallas_primitives::alonzo::Value::Coin(c) => *c,
            pallas_primitives::alonzo::Value::Multiasset(c, _) => *c,
        },
        conway::TransactionOutput::PostAlonzo(post) => match &post.value {
            Value::Coin(c) => *c,
            Value::Multiasset(c, _) => *c,
        },
    }
}

/// Returns the multiasset content of the output as an owned BTreeMap of u64 amounts.
fn get_output_multiasset_owned(output: &conway::TransactionOutput<'_>) -> Option<PallasMultiasset> {
    match output {
        conway::TransactionOutput::Legacy(legacy) => match &legacy.amount {
            pallas_primitives::alonzo::Value::Coin(_) => None,
            pallas_primitives::alonzo::Value::Multiasset(_, ma) => {
                let mut result: PallasMultiasset = BTreeMap::new();
                for (p, assets) in ma.iter() {
                    let inner: BTreeMap<PallasAssetName, u64> =
                        assets.iter().map(|(n, a)| (n.clone(), *a)).collect();
                    if !inner.is_empty() {
                        result.insert(*p, inner);
                    }
                }
                if result.is_empty() {
                    None
                } else {
                    Some(result)
                }
            }
        },
        conway::TransactionOutput::PostAlonzo(post) => match &post.value {
            Value::Coin(_) => None,
            Value::Multiasset(_, ma) => {
                let mut result: PallasMultiasset = BTreeMap::new();
                for (p, assets) in ma.iter() {
                    let inner: BTreeMap<PallasAssetName, u64> = assets
                        .iter()
                        .map(|(n, a)| (n.clone(), u64::from(*a)))
                        .collect();
                    if !inner.is_empty() {
                        result.insert(*p, inner);
                    }
                }
                if result.is_empty() {
                    None
                } else {
                    Some(result)
                }
            }
        },
    }
}

fn get_output_address_bytes(output: &conway::TransactionOutput<'_>) -> Vec<u8> {
    match output {
        conway::TransactionOutput::Legacy(legacy) => legacy.address.to_vec(),
        conway::TransactionOutput::PostAlonzo(post) => post.address.to_vec(),
    }
}

/// Extract the script hash from a Shelley address payment credential, if it is a script address.
fn get_script_payment_hash(address_bytes: &[u8]) -> Option<PallasPolicyId> {
    let address = pallas_addresses::Address::from_bytes(address_bytes).ok()?;
    match address {
        pallas_addresses::Address::Shelley(shelley) => match shelley.payment() {
            pallas_addresses::ShelleyPaymentPart::Script(hash) => Some(*hash),
            _ => None,
        },
        _ => None,
    }
}

fn create_reward_account(
    script_hash: &[u8; 28],
    network_id: u8,
) -> pallas_primitives::conway::Bytes {
    // Reward address format: header byte (0xF0 for mainnet script, 0xF1 for testnet script) +
    // 28-byte script hash
    let header = if network_id == 1 { 0xF1u8 } else { 0xF0u8 }; // script credential
    let mut account = Vec::with_capacity(29);
    account.push(header);
    account.extend_from_slice(script_hash);
    pallas_primitives::conway::Bytes::from(account)
}

fn redeemer_cbor_bytes(spell: &NormalizedSpell) -> Vec<u8> {
    let redeemer_raw = raw_redeemer_bytes(spell.version);
    let redeemer_plutus_data = PlutusData::BoundedBytes(BoundedBytes::from(redeemer_raw));
    let mut redeemer_cbor = Vec::new();
    minicbor::encode(&redeemer_plutus_data, &mut redeemer_cbor)
        .expect("CBOR encoding should not fail");
    redeemer_cbor
}

fn raw_redeemer_bytes(protocol_version: u32) -> Vec<u8> {
    // Format: NFT_LABEL (000de140) + "v<protocol_version>" as bytes
    const NFT_LABEL: &[u8] = &[0x00, 0x0d, 0xe1, 0x40];
    let version_string = format!("v{}", protocol_version);
    let mut redeemer_bytes = NFT_LABEL.to_vec();
    redeemer_bytes.extend_from_slice(version_string.as_bytes());
    redeemer_bytes
}

fn compute_script_data_hash(
    witness_set: &WitnessSet<'_>,
    protocol_params: &ProtocolParams,
) -> anyhow::Result<pallas_crypto::hash::Hash<32>> {
    // script_data_hash = hash(redeemers || datums || language_views)
    // Following the pallas-txbuilder ScriptData::hash() implementation

    let mut hash_input = Vec::new();

    // Encode redeemers
    if let Some(ref redeemers) = witness_set.redeemer {
        minicbor::encode(redeemers, &mut hash_input).expect("CBOR encoding should not fail");
    }

    // Encode datums only if present (NOT an empty array when absent)
    if let Some(ref datums) = witness_set.plutus_data {
        let datums_vec: Vec<_> = datums.iter().cloned().collect();
        minicbor::encode(&datums_vec, &mut hash_input).expect("CBOR encoding should not fail");
    }

    // Encode language views (cost models)
    // For PlutusV3 (version 2 in CBOR), format is: { 2: [cost_model_values] }
    if let Some(v3_costs) = protocol_params.cost_models.get("PlutusV3") {
        // Use minicbor Encoder to build the language view CBOR
        let mut encoder = minicbor::Encoder::new(Vec::new());
        encoder.map(1).expect("map encoding");
        encoder.u8(2).expect("key encoding"); // PlutusV3 = 2
        encoder.encode(v3_costs).expect("cost model encoding");
        hash_input.extend_from_slice(encoder.writer());
    }

    Ok(pallas_crypto::hash::Hasher::<256>::hash(&hash_input))
}

#[cfg(test)]
mod tests {
    use super::*;
    use charms_client::{
        cardano_tx::{CardanoTx, tx_hash},
        tx::extract_spell_for_display,
    };
    use charms_data::UtxoId;
    use cml_chain::{
        Deserialize as _, Value as CmlValue,
        address::EnterpriseAddress,
        certs::Credential,
        crypto::Ed25519KeyHash,
        transaction::{
            Transaction, TransactionBody, TransactionInput, TransactionOutput,
            TransactionWitnessSet,
        },
    };
    use pallas_crypto::hash::Hash;

    #[test]
    fn scrolls_vkey_hash() {
        let required_vkey: [u8; 32] =
            hex!("30e99359bc028dbf5a369df63744eb2a2e0e99512d8f6bdb0124ef2f5c7cf80a"); // Scrolls vkey
        let vkey_hash = pallas_crypto::hash::Hasher::<224>::hash(&required_vkey);
        assert_eq!(Hash::new(SCROLLS_VKEY_HASH), vkey_hash);
    }

    #[test]
    fn test_protocol_params_load() {
        let params = load_protocol_params();
        assert!(params.tx_fee_per_byte > 0);
        assert!(params.utxo_cost_per_byte > 0);
    }

    fn key_address(byte: u8) -> cml_chain::address::Address {
        EnterpriseAddress::new(1, Credential::new_pub_key(Ed25519KeyHash::from([byte; 28])))
            .to_address()
    }

    fn funding(seed: u8) -> Tx {
        let input = TransactionInput::new(tx_hash(TxId([seed; 32])), 0);
        let output =
            TransactionOutput::new(key_address(seed), CmlValue::from(10 * ONE_ADA), None, None);
        let body = TransactionBody::new(vec![input].into(), vec![output], 200_000);
        Tx::Cardano(CardanoTx::Simple(Transaction::new(
            body,
            TransactionWitnessSet::new(),
            true,
            None,
        )))
    }

    #[test]
    fn pre_v16_spells_keep_the_scrolls_canister_withdraw_and_v15_reference() {
        let (a, b, collateral) = (funding(1), funding(2), funding(3));
        let mut ins = vec![UtxoId(a.tx_id(), 0), UtxoId(b.tx_id(), 0)];
        ins.sort();
        ins.reverse();
        let spell = NormalizedSpell {
            version: 15,
            tx: charms_client::NormalizedTransaction {
                ins: Some(ins.clone()),
                outs: vec![Default::default()],
                coins: Some(vec![NativeOutput {
                    amount: 2 * ONE_ADA,
                    dest: key_address(9).to_raw_bytes(),
                    content: None,
                }]),
                ..Default::default()
            },
            ..Default::default()
        };
        let spell_data = util::write(&(
            crate::spell::prove::clear_inputs_and_coins(spell.clone()),
            vec![0u8; 8],
        ))
        .unwrap();
        let prev_txs = charms_client::tx::by_txid(&[a, b, collateral.clone()]);

        let tx_bytes = from_pre_v16_spell(
            &spell,
            &prev_txs,
            &key_address(8).to_raw_bytes(),
            &spell_data,
            Some(UtxoId(collateral.tx_id(), 0)),
        )
        .unwrap();
        let tx = Transaction::from_cbor_bytes(&tx_bytes).unwrap();

        assert_eq!(SCROLLS_CANISTER_ID, "tty7k-waaaa-aaaak-qvngq-cai");
        let withdrawals = tx.body.withdrawals.as_ref().unwrap();
        let (account, amount) = withdrawals.iter().next().unwrap();
        assert_eq!(*amount, 0);
        let Credential::Script { hash, .. } = &account.payment else {
            panic!("the withdrawal is from a script credential");
        };
        assert_eq!(hash.to_raw_bytes(), SCROLLS_WITHDRAW_SCRIPT_HASH);
        let signers: Vec<_> = tx.body.required_signers.as_ref().unwrap().iter().collect();
        assert_eq!(signers.len(), 1);
        assert_eq!(signers[0].to_raw_bytes(), SCROLLS_VKEY_HASH);
        let reference = tx.body.reference_inputs.as_ref().unwrap();
        let reference: Vec<_> = reference.iter().collect();
        assert_eq!(reference.len(), 1);
        assert_eq!(reference[0].transaction_id.to_raw_bytes(), V15_NFT_TX_HASH);
        assert_eq!(reference[0].index, V15_NFT_OUTPUT_INDEX);
        let fee_address = Address::from_bech32(DEFAULT_FEE_ADDR).unwrap();
        assert!(
            tx.body
                .outputs
                .iter()
                .any(|out| out.address() == &fee_address && out.datum().is_some()),
            "the pre-v16 spell datum sits at the fee address"
        );

        let shown = extract_spell_for_display(&Tx::Cardano(CardanoTx::Simple(tx))).unwrap();
        assert_eq!(shown.version, 15);
        assert_eq!(
            shown.tx.ins,
            Some(ins),
            "the withdraw-0 redeemer's permutation restores the spell's input order"
        );
    }
}

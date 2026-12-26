//! v16 Cardano transactions. Charms are native assets under per-app `V16_CARDANO_SCRIPT`
//! policies and Scrolls spend addresses, and `CARDANO_VK` co-signs every transaction that runs
//! those scripts. A plain token transfer runs no script and carries no spell.

use super::{ProtocolParams, compute_input_permutation, load_protocol_params};
use crate::spell::prove::{NO_SIGNING_NONCE, TeeVmTransport, clear_inputs_and_coins, pinned};
use anyhow::{Context, anyhow, bail, ensure};
use charms_client::{
    NormalizedSpell, apps, beamed_out_to_hash,
    cardano_tx::{
        CHARMS_APP_PROXY_SCRIPT, OutputContent, asset_name, original_tx_body_hash,
        original_tx_body_hash_from_raw, tx_hash, tx_id, v16_script_for_vk,
    },
    charms,
    pins::V16DeploymentPins,
    tx::Tx,
};
use charms_data::{App, B32, NFT, TOKEN, TxId, UtxoId, util};
use teevm_core::SignatureScheme;
use cml_chain::{
    Deserialize as _, PolicyId, Serialize as _, Value,
    address::{Address, EnterpriseAddress},
    assets::{AssetName, Mint, MultiAsset},
    certs::Credential,
    crypto::{
        Ed25519KeyHash, Ed25519Signature, ScriptHash, Vkey, Vkeywitness, hash::hash_script_data,
    },
    plutus::{
        CostModels, ExUnits, LegacyRedeemer, PlutusData, PlutusV3Script, RedeemerTag, Redeemers,
    },
    transaction::{
        DatumOption, Transaction, TransactionBody, TransactionInput, TransactionOutput,
        TransactionWitnessSet,
    },
};
use cml_core::{ordered_hash_map::OrderedHashMap, serialization::RawBytesEncoding};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_with::{Bytes, serde_as};
use std::collections::{BTreeMap, BTreeSet};

const EX_UNITS_MEM: u64 = 250_000;
const EX_UNITS_STEPS: u64 = 150_000_000;
/// CBOR size of one `[vkey, signature]` witness.
const VKEY_WITNESS_BYTES: u64 = 101;
const PLUTUS_V3_LANGUAGE_VIEW: u64 = 2;

/// `CARDANO_VK`'s private input.
#[serde_as]
#[derive(Serialize, Deserialize, Clone, Debug)]
struct CardanoSignInput {
    #[serde_as(as = "Bytes")]
    tx_cbor: Vec<u8>,
    #[serde_as(as = "Vec<Bytes>")]
    prev_txs_cbor: Vec<Vec<u8>>,
}

/// The v16 pins a Cardano transaction needs.
pub struct V16Cardano<'a> {
    /// Unparameterized `V16_CARDANO_SCRIPT` bytes. `plan_v16` applies `app.vk`.
    pub v16_cardano_script: &'a [u8],
    /// Hash of `CARDANO_VKEY`, required as an extra signer when scripts run.
    pub cardano_vkey_hash: [u8; 28],
    /// Script hash that locks pre-v16 Cardano tokens for migration.
    pub pre_v16_burn_script_hash: [u8; 28],
}

impl<'a> V16Cardano<'a> {
    /// Reads the Cardano pins. `V16_CARDANO_SCRIPT` and `CARDANO_VKEY_HASH` must be set.
    pub fn from_pins(pins: &'a V16DeploymentPins) -> anyhow::Result<Self> {
        Ok(Self {
            v16_cardano_script: (pins.v16_cardano_script.as_deref())
                .context("V16_CARDANO_SCRIPT is not pinned")?,
            cardano_vkey_hash: pinned(pins.cardano_vkey_hash, "CARDANO_VKEY_HASH")?,
            pre_v16_burn_script_hash: (pins.pre_v16_burn_script_hash)
                .unwrap_or(charms_client::cardano_tx::PRE_V16_BURN_SCRIPT_HASH),
        })
    }
}

/// The v16 Scrolls spend address of `app` on `network_id`: `V16_CARDANO_SCRIPT` applied to its VK.
pub fn v16_spend_address(
    v16_cardano_script: &[u8],
    app: &App,
    network_id: u8,
) -> anyhow::Result<Address> {
    let (hash, _) = v16_script_for_vk(v16_cardano_script, &app.vk)?;
    Ok(EnterpriseAddress::new(network_id, Credential::new_script(hash)).to_address())
}

/// The witness-set form of an applied script: the ledger hashes the CBOR-wrapped program.
fn witness_script(script: &PlutusV3Script) -> PlutusV3Script {
    PlutusV3Script::new(script.to_cbor_bytes())
}

fn token_apps(spell: &NormalizedSpell) -> Vec<App> {
    apps(spell)
        .into_iter()
        .filter(|app| app.tag == TOKEN)
        .collect()
}

/// v16 `TOKEN` CNTs `spell` assigns to output `i`. Beamed-out outputs carry none.
fn v16_tokens(
    spell: &NormalizedSpell,
    i: usize,
    v16_cardano_script: &[u8],
) -> anyhow::Result<Vec<(PolicyId, AssetName, u64)>> {
    if beamed_out_to_hash(spell, i as u32).is_some() {
        return Ok(vec![]);
    }
    let Some(n_charms) = spell.tx.outs.get(i) else {
        return Ok(vec![]);
    };
    let mut tokens = vec![];
    for (app, data) in charms(spell, n_charms) {
        if app.tag != TOKEN {
            continue;
        }
        let amount: u64 =
            (data.value()).map_err(|e| anyhow!("output {i}: invalid amount of {app}: {e}"))?;
        if amount > 0 {
            let (policy, _) = v16_script_for_vk(v16_cardano_script, &app.vk)?;
            tokens.push((policy, asset_name(&app), amount));
        }
    }
    Ok(tokens)
}

/// Puts the v16 CNTs of each output into `coins[i].content`, after the coin's own assets, so
/// the proven coins match the transaction outputs exactly.
pub fn fill_v16_coin_contents(
    spell: &mut NormalizedSpell,
    v16_cardano_script: &[u8],
) -> anyhow::Result<()> {
    let spell_assets: BTreeSet<(PolicyId, AssetName)> = (token_apps(spell).iter())
        .map(|app| {
            Ok((
                v16_script_for_vk(v16_cardano_script, &app.vk)?.0,
                asset_name(app),
            ))
        })
        .collect::<anyhow::Result<_>>()?;
    let tokens: Vec<_> = (0..spell.tx.coins.as_ref().map_or(0, Vec::len))
        .map(|i| v16_tokens(spell, i, v16_cardano_script))
        .collect::<anyhow::Result<_>>()?;
    let coins = spell
        .tx
        .coins
        .as_mut()
        .context("spell.tx.coins is required")?;
    for (i, (coin, tokens)) in coins.iter_mut().zip(tokens).enumerate() {
        let content: OutputContent = match &coin.content {
            Some(data) => data
                .value()
                .with_context(|| format!("coins[{i}].content is not an OutputContent"))?,
            None => OutputContent::default(),
        };
        let mut multiasset = MultiAsset::new();
        for (policy, assets) in content.multiasset.iter() {
            for (name, amount) in assets.iter() {
                if !spell_assets.contains(&(*policy, name.clone())) {
                    multiasset.set(*policy, name.clone(), *amount);
                }
            }
        }
        for (policy, name, amount) in tokens {
            multiasset.set(policy, name, amount);
        }
        coin.content = Some(
            (&OutputContent {
                multiasset,
                ..content
            })
                .into(),
        );
    }
    Ok(())
}

/// What a v16 Cardano transaction mints and which scripts it runs.
#[derive(Debug)]
pub struct V16Plan {
    /// Non-zero v16 mint (positive) and burn (negative) amounts.
    pub mint: BTreeMap<(PolicyId, AssetName), i64>,
    /// Inputs at a spell app's v16 spend address, and their script.
    pub spend_inputs: BTreeMap<UtxoId, ScriptHash>,
    /// Pre-v16 CNTs of the spell's token apps among the inputs, locked in the burn script.
    pub pre_v16_locked: MultiAsset,
    /// Applied v16 scripts by hash.
    pub scripts: BTreeMap<ScriptHash, PlutusV3Script>,
    /// No mint, burn, Scrolls spend, beaming or non-token charm: the ledger alone conserves the
    /// tokens, so the transaction needs no spell, script or co-signature.
    pub plain_transfer: bool,
}

impl V16Plan {
    /// True when the transaction mints, burns, or spends a v16 script.
    pub fn runs_scripts(&self) -> bool {
        !self.mint.is_empty() || !self.spend_inputs.is_empty()
    }
}

fn spent_output<'a>(
    prev_txs_by_id: &'a BTreeMap<TxId, Tx>,
    utxo_id: &UtxoId,
) -> anyhow::Result<&'a TransactionOutput> {
    let Some(Tx::Cardano(prev)) = prev_txs_by_id.get(&utxo_id.0) else {
        bail!("prev_txs lacks the Cardano transaction of {utxo_id}");
    };
    (prev.inner().body.outputs.get(utxo_id.1 as usize))
        .with_context(|| format!("{utxo_id} does not exist"))
}

fn paid_script(address: &Address) -> Option<ScriptHash> {
    match address.payment_cred() {
        Some(Credential::Script { hash, .. }) => Some(*hash),
        _ => None,
    }
}

/// Checks `spell`'s outputs against the v16 rules and plans its mint and script runs.
pub fn plan_v16(
    spell: &NormalizedSpell,
    prev_txs_by_id: &BTreeMap<TxId, Tx>,
    v16_cardano_script: &[u8],
) -> anyhow::Result<V16Plan> {
    let apps = apps(spell);
    ensure!(
        apps.iter().all(|app| app.tag != NFT),
        "v16 Cardano spells cannot carry NFT charms"
    );
    let mut app_scripts: BTreeMap<&B32, (ScriptHash, PlutusV3Script)> = BTreeMap::new();
    for app in &apps {
        if !app_scripts.contains_key(&app.vk) {
            app_scripts.insert(&app.vk, v16_script_for_vk(v16_cardano_script, &app.vk)?);
        }
    }
    let spend_scripts: BTreeSet<ScriptHash> = (apps.iter())
        .filter(|app| app.tag != TOKEN)
        .map(|app| app_scripts[&app.vk].0)
        .collect();
    let script_hashes: BTreeSet<ScriptHash> = app_scripts.values().map(|(hash, _)| *hash).collect();

    let coins = spell
        .tx
        .coins
        .as_ref()
        .context("spell.tx.coins is required")?;
    for (i, (n_charms, coin)) in spell.tx.outs.iter().zip(coins).enumerate() {
        let charms = charms(spell, n_charms);
        let non_token: Vec<&App> = charms.keys().filter(|app| app.tag != TOKEN).collect();
        ensure!(
            non_token.len() <= 1,
            "output {i} carries more than one non-token app"
        );
        let address = Address::from_raw_bytes(&coin.dest)
            .map_err(|e| anyhow!("coins[{i}].dest is not a Cardano address: {e}"))?;
        let paid = paid_script(&address);
        match non_token.first() {
            Some(app) => ensure!(
                paid == Some(app_scripts[&app.vk].0),
                "coins[{i}].dest must be the v16 Scrolls spend address of {app}"
            ),
            None => ensure!(
                paid.is_none_or(|hash| !script_hashes.contains(&hash)),
                "coins[{i}].dest pays a v16 spend address without its non-token charm"
            ),
        }
    }

    let tokens: Vec<(PolicyId, PolicyId, AssetName)> = (token_apps(spell).iter())
        .map(|app| {
            let pre_v16 = v16_script_for_vk(CHARMS_APP_PROXY_SCRIPT, &app.vk)?.0;
            Ok((app_scripts[&app.vk].0, pre_v16, asset_name(app)))
        })
        .collect::<anyhow::Result<_>>()?;

    let mut units: BTreeMap<(PolicyId, AssetName), i128> = BTreeMap::new();
    let mut spend_inputs = BTreeMap::new();
    let mut pre_v16_locked = MultiAsset::new();
    for utxo_id in spell.tx.ins.as_ref().context("spell.tx.ins is required")? {
        let output = spent_output(prev_txs_by_id, utxo_id)?;
        if let Some(hash) = paid_script(output.address()) {
            ensure!(
                spend_scripts.contains(&hash),
                "input {utxo_id} is locked by a script other than a spell app's v16 spend script"
            );
            spend_inputs.insert(utxo_id.clone(), hash);
        }
        let multiasset = &output.amount().multiasset;
        for (v16, pre_v16, name) in &tokens {
            if let Some(amount) = multiasset.get(v16, name) {
                *units.entry((*v16, name.clone())).or_default() -= amount as i128;
            }
            if let Some(amount) = multiasset.get(pre_v16, name) {
                let locked = pre_v16_locked.get(pre_v16, name).unwrap_or(0);
                pre_v16_locked.set(*pre_v16, name.clone(), locked + amount);
            }
        }
    }
    for i in 0..coins.len() {
        for (policy, name, amount) in v16_tokens(spell, i, v16_cardano_script)? {
            *units.entry((policy, name)).or_default() += amount as i128;
        }
    }
    let mint = (units.into_iter())
        .filter(|(_, amount)| *amount != 0)
        .map(|(asset, amount)| Ok((asset, i64::try_from(amount).context("mint out of range")?)))
        .collect::<anyhow::Result<BTreeMap<_, _>>>()?;

    let mut scripts = BTreeMap::new();
    let used: BTreeSet<ScriptHash> = (mint.keys().map(|(policy, _)| *policy))
        .chain(spend_inputs.values().copied())
        .collect();
    for (hash, script) in app_scripts.into_values() {
        if used.contains(&hash) {
            scripts.insert(hash, script);
        }
    }

    let plain_transfer = mint.is_empty()
        && spend_inputs.is_empty()
        && pre_v16_locked.is_empty()
        && apps.iter().all(|app| app.tag == TOKEN)
        && spell
            .tx
            .beamed_outs
            .as_ref()
            .is_none_or(|outs| outs.is_empty());
    Ok(V16Plan {
        mint,
        spend_inputs,
        pre_v16_locked,
        scripts,
        plain_transfer,
    })
}

/// `CBOR(spell_without_ins_and_coins, falcon_proof, input_permutation)`.
pub fn v16_datum(spell: &NormalizedSpell, falcon_proof: &[u8]) -> anyhow::Result<Vec<u8>> {
    let permutation = compute_input_permutation(spell.tx.ins.as_deref().unwrap_or_default());
    Ok(util::write(&(
        clear_inputs_and_coins(spell.clone()),
        falcon_proof,
        permutation,
    ))?)
}

fn min_ada(output: &TransactionOutput, params: &ProtocolParams) -> u64 {
    (output.to_cbor_bytes().len() as u64 + 160) * params.utxo_cost_per_byte
}

/// An output holding `multiasset` and `datum` with min-ADA, sized for the widest coin.
fn min_ada_output(
    address: Address,
    multiasset: MultiAsset,
    datum: Option<DatumOption>,
    params: &ProtocolParams,
) -> TransactionOutput {
    let widest = TransactionOutput::new(
        address.clone(),
        Value::new(u64::MAX, multiasset.clone()),
        datum.clone(),
        None,
    );
    let coin = min_ada(&widest, params);
    TransactionOutput::new(address, Value::new(coin, multiasset), datum, None)
}

fn value_of(outputs: &[&TransactionOutput]) -> anyhow::Result<Value> {
    outputs.iter().try_fold(Value::zero(), |acc, out| {
        acc.checked_add(out.amount())
            .map_err(|e| anyhow!("value overflow: {e}"))
    })
}

fn ex_units_fee(params: &ProtocolParams) -> u64 {
    let prices = &params.execution_unit_prices;
    (prices.price_memory * EX_UNITS_MEM as f64 + prices.price_steps * EX_UNITS_STEPS as f64).ceil()
        as u64
}

fn key_hash(address: &Address) -> Option<Ed25519KeyHash> {
    match address.payment_cred() {
        Some(Credential::PubKey { hash, .. }) => Some(*hash),
        _ => None,
    }
}

/// Builds the v16 transaction of `spell`, whose coins already carry their v16 CNTs (see
/// [`fill_v16_coin_contents`]). With `datum` (see [`v16_datum`]) the transaction carries the
/// spell, requires `CARDANO_VKEY_HASH`, and runs the planned scripts; a plain transfer has
/// none of these.
pub fn from_v16_spell(
    spell: &NormalizedSpell,
    plan: &V16Plan,
    datum: Option<Vec<u8>>,
    prev_txs_by_id: &BTreeMap<TxId, Tx>,
    change_address: &[u8],
    collateral_utxo: Option<&UtxoId>,
    v16: &V16Cardano,
) -> anyhow::Result<Transaction> {
    let params = load_protocol_params();
    let ins = spell.tx.ins.as_ref().context("spell.tx.ins is required")?;
    let coins = spell
        .tx
        .coins
        .as_ref()
        .context("spell.tx.coins is required")?;
    let change_address = Address::from_raw_bytes(change_address)
        .map_err(|e| anyhow!("invalid change address: {e}"))?;
    let network_id =
        (change_address.network_id()).map_err(|e| anyhow!("change address has no network: {e}"))?;
    ensure!(
        datum.is_some() || plan.plain_transfer,
        "only a plain transfer may omit the spell"
    );

    let mut inputs: Vec<TransactionInput> = (ins.iter())
        .map(|utxo_id| TransactionInput::new(tx_hash(utxo_id.0), utxo_id.1 as u64))
        .collect();
    inputs.sort_by_key(|input| (input.transaction_id.to_raw_bytes().to_vec(), input.index));

    let mut outputs = vec![];
    for (i, coin) in coins.iter().enumerate() {
        let content: OutputContent = match &coin.content {
            Some(data) => data.value()?,
            None => OutputContent::default(),
        };
        let address = Address::from_raw_bytes(&coin.dest)
            .map_err(|e| anyhow!("coins[{i}].dest is not a Cardano address: {e}"))?;
        let output = TransactionOutput::new(
            address,
            Value::new(coin.amount, content.multiasset),
            content.datum,
            content.script_ref,
        );
        let needed = min_ada(&output, &params);
        ensure!(
            coin.amount >= needed,
            "coins[{i}].amount {} is below the {needed} lovelace min-ADA of its output",
            coin.amount
        );
        outputs.push(output);
    }
    if !plan.pre_v16_locked.is_empty() {
        let burn_script = ScriptHash::from(v16.pre_v16_burn_script_hash);
        let address = EnterpriseAddress::new(network_id, Credential::new_script(burn_script));
        outputs.push(min_ada_output(
            address.to_address(),
            plan.pre_v16_locked.clone(),
            None,
            &params,
        ));
    }
    if let Some(datum) = &datum {
        let datum = DatumOption::new_datum(PlutusData::new_bytes(datum.clone()));
        outputs.push(min_ada_output(
            change_address.clone(),
            MultiAsset::new(),
            Some(datum),
            &params,
        ));
    }

    let mut body = TransactionBody::new(inputs.clone().into(), outputs, 0);
    let mut witness_set = TransactionWitnessSet::new();
    let runs_scripts = datum.is_some() && plan.runs_scripts();
    if datum.is_some() {
        body.required_signers = Some(vec![Ed25519KeyHash::from(v16.cardano_vkey_hash)].into());
    }
    if !plan.mint.is_empty() {
        let mut mint = Mint::new();
        for ((policy, name), amount) in &plan.mint {
            mint.set(*policy, name.clone(), *amount);
        }
        body.mint = Some(mint);
    }
    if runs_scripts {
        let collateral = collateral_utxo
            .context("--collateral-utxo is required for a transaction that runs v16 scripts")?;
        body.collateral_inputs = Some(
            vec![TransactionInput::new(
                tx_hash(collateral.0),
                collateral.1 as u64,
            )]
            .into(),
        );

        let ex_units = || ExUnits::new(EX_UNITS_MEM, EX_UNITS_STEPS);
        let redeemer_data = || PlutusData::new_bytes(vec![]);
        let policies: BTreeSet<PolicyId> = plan.mint.keys().map(|(policy, _)| *policy).collect();
        let mut redeemers: Vec<LegacyRedeemer> = (policies.iter().enumerate())
            .map(|(index, _)| {
                LegacyRedeemer::new(RedeemerTag::Mint, index as u64, redeemer_data(), ex_units())
            })
            .collect();
        for (index, input) in inputs.iter().enumerate() {
            let utxo_id = UtxoId(tx_id(input.transaction_id), input.index as u32);
            if plan.spend_inputs.contains_key(&utxo_id) {
                redeemers.push(LegacyRedeemer::new(
                    RedeemerTag::Spend,
                    index as u64,
                    redeemer_data(),
                    ex_units(),
                ));
            }
        }
        let redeemers = Redeemers::new_arr_legacy_redeemer(redeemers);
        let v3_costs = (params.cost_models.get("PlutusV3"))
            .context("protocol.json has no PlutusV3 cost model")?;
        let cost_models = CostModels::new(OrderedHashMap::from_iter([(
            PLUTUS_V3_LANGUAGE_VIEW,
            v3_costs.clone(),
        )]));
        body.script_data_hash = Some(hash_script_data(&redeemers, &cost_models, None, None));
        witness_set.redeemers = Some(redeemers);
        witness_set.plutus_v3_scripts = Some(
            (plan.scripts.values())
                .map(witness_script)
                .collect::<Vec<_>>()
                .into(),
        );
    }

    let spent: Vec<&TransactionOutput> = (ins.iter())
        .map(|utxo_id| spent_output(prev_txs_by_id, utxo_id))
        .collect::<anyhow::Result<_>>()?;
    let mut signers: BTreeSet<Ed25519KeyHash> = spent
        .iter()
        .filter_map(|out| key_hash(out.address()))
        .collect();
    let collateral_signer = collateral_utxo.filter(|_| runs_scripts).map(|utxo_id| {
        spent_output(prev_txs_by_id, utxo_id)
            .ok()
            .and_then(|o| key_hash(o.address()))
    });
    match collateral_signer {
        Some(Some(signer)) => {
            signers.insert(signer);
        }
        Some(None) => {
            signers.insert(Ed25519KeyHash::from([0xff; 28]));
        }
        None => {}
    }
    let n_witnesses = (signers.len().max(1) + datum.is_some() as usize) as u64;

    let mut minted = MultiAsset::new();
    let mut burned = MultiAsset::new();
    for ((policy, name), amount) in &plan.mint {
        match *amount > 0 {
            true => minted.set(*policy, name.clone(), amount.unsigned_abs()),
            false => burned.set(*policy, name.clone(), amount.unsigned_abs()),
        };
    }
    let available = (value_of(&spent)?)
        .checked_add(&Value::new(0, minted))
        .map_err(|e| anyhow!("value overflow: {e}"))?;
    let paid = (value_of(&body.outputs.iter().collect::<Vec<_>>())?)
        .checked_add(&Value::new(0, burned))
        .map_err(|e| anyhow!("value overflow: {e}"))?;
    let leftover_assets = (available.multiasset.checked_sub(&paid.multiasset))
        .map_err(|_| anyhow!("the outputs carry native assets the inputs do not provide"))?;
    let leftover_coin = (available.coin.checked_sub(paid.coin))
        .context("the inputs do not cover the outputs' lovelace")?;

    let redeemer_count = (witness_set.redeemers.as_ref()).map_or(0, |r| match r {
        Redeemers::ArrLegacyRedeemer {
            arr_legacy_redeemer,
            ..
        } => arr_legacy_redeemer.len(),
        Redeemers::MapRedeemerKeyToRedeemerVal { .. } => 0,
    }) as u64;
    let widest_change = TransactionOutput::new(
        change_address.clone(),
        Value::new(u64::MAX, leftover_assets.clone()),
        None,
        None,
    );
    let mut draft = Transaction::new(body.clone(), witness_set.clone(), true, None);
    draft.body.fee = u64::MAX;
    draft.body.outputs.push(widest_change.clone());
    let size = draft.to_cbor_bytes().len() as u64 + n_witnesses * VKEY_WITNESS_BYTES + 3;
    let mut fee = params.tx_fee_fixed
        + params.tx_fee_per_byte * size
        + redeemer_count * ex_units_fee(&params);

    let change_min_ada = min_ada(&widest_change, &params);
    let change = leftover_coin.checked_sub(fee).with_context(|| {
        format!(
            "the inputs are {} lovelace short of the fee",
            fee - leftover_coin
        )
    })?;
    if change >= change_min_ada || !leftover_assets.is_empty() {
        ensure!(
            change >= change_min_ada,
            "the change of {change} lovelace is below its {change_min_ada} lovelace min-ADA"
        );
        body.outputs.push(TransactionOutput::new(
            change_address,
            Value::new(change, leftover_assets),
            None,
            None,
        ));
    } else {
        fee += change;
    }
    body.fee = fee;
    Ok(Transaction::new(body, witness_set, true, None))
}

/// Has `CARDANO_VK` co-sign `tx` over its original body hash, and attaches the
/// `CARDANO_VKEY` witness without touching the body.
pub async fn sign_cardano_tx<T: TeeVmTransport>(
    transport: &T,
    pins: &V16DeploymentPins,
    tx: &Transaction,
    prev_txs_by_id: &BTreeMap<TxId, Tx>,
) -> anyhow::Result<Transaction> {
    let vk = pinned(pins.cardano_vk, "CARDANO_VK")?;
    let vkey = pinned(pins.cardano_vkey, "CARDANO_VKEY")?;
    let tx_cbor = tx.to_cbor_bytes();
    let body_hash = original_tx_body_hash_from_raw(&tx_cbor)?;
    let spent_txids: BTreeSet<TxId> = (tx.body.inputs.iter())
        .map(|input| tx_id(input.transaction_id))
        .collect();
    let prev_txs_cbor = (spent_txids.iter())
        .map(|txid| match prev_txs_by_id.get(txid) {
            Some(Tx::Cardano(prev)) => Ok(prev.inner().to_cbor_bytes()),
            _ => bail!("prev_txs lacks the Cardano transaction {txid}"),
        })
        .collect::<anyhow::Result<_>>()?;
    let input = CardanoSignInput {
        tx_cbor: tx_cbor.clone(),
        prev_txs_cbor,
    };
    let run = transport
        .run_sealed(
            &vk,
            &util::write(&input)?,
            BTreeSet::from([SignatureScheme::Ed25519]),
            &NO_SIGNING_NONCE,
            Some(body_hash.to_vec()),
        )
        .await?;
    let signature: [u8; 64] =
        (run.signature(SignatureScheme::Ed25519)?.try_into()).expect("signature_len checked");
    let verifying_key =
        VerifyingKey::from_bytes(&vkey).map_err(|e| anyhow!("invalid CARDANO_VKEY: {e}"))?;
    ensure!(
        (verifying_key.verify_strict(&body_hash, &Signature::from_bytes(&signature))).is_ok(),
        "the CARDANO_VK signature does not verify under CARDANO_VKEY"
    );

    let mut signed = Transaction::from_cbor_bytes(&tx_cbor)
        .map_err(|e| anyhow!("could not decode the built transaction: {e}"))?;
    let witness = Vkeywitness::new(
        Vkey::from_raw_bytes(&vkey).map_err(|e| anyhow!("invalid CARDANO_VKEY: {e}"))?,
        Ed25519Signature::from_raw_bytes(&signature).map_err(|e| anyhow!("{e}"))?,
    );
    let mut witnesses: Vec<Vkeywitness> = (signed.witness_set.vkeywitnesses.take())
        .map(|set| set.iter().cloned().collect())
        .unwrap_or_default();
    witnesses.push(witness);
    signed.witness_set.vkeywitnesses = Some(witnesses.into());
    ensure!(
        original_tx_body_hash(&signed) == body_hash,
        "attaching the CARDANO_VKEY witness changed the body"
    );
    Ok(signed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::spell::prove::test_transport::{FakeTeeVm, falcon_keypair, pins};
    use bitcoin::secp256k1::rand::{SeedableRng, rngs::StdRng};
    use charms_client::{
        CURRENT_VERSION, NormalizedCharms, VerificationPins,
        attestation::test_support::sign_falcon_1024,
        cardano_tx::{CardanoTx, PRE_V16_BURN_SCRIPT_HASH},
        tx::{EnchantedTx, by_txid, to_serialized_pv},
    };
    use charms_data::{Data, NativeOutput};

    const SPELL_VK: [u8; 32] = [0x51; 32];
    const ADA: u64 = 1_000_000;

    fn token(byte: u8) -> App {
        App {
            tag: TOKEN,
            identity: B32([byte; 32]),
            vk: B32([byte + 1; 32]),
        }
    }

    fn key_address(byte: u8) -> Address {
        EnterpriseAddress::new(0, Credential::new_pub_key(Ed25519KeyHash::from([byte; 28])))
            .to_address()
    }

    /// A Cardano transaction creating `outputs`, distinct per `seed`.
    fn funding(seed: u8, outputs: Vec<TransactionOutput>) -> Tx {
        let input = TransactionInput::new(tx_hash(TxId([seed; 32])), 0);
        let body = TransactionBody::new(vec![input].into(), outputs, 200_000);
        Tx::Cardano(CardanoTx::Simple(Transaction::new(
            body,
            TransactionWitnessSet::new(),
            true,
            None,
        )))
    }

    fn ada(address: Address, coin: u64, multiasset: MultiAsset) -> TransactionOutput {
        TransactionOutput::new(address, Value::new(coin, multiasset), None, None)
    }

    fn spell(app: &App, ins: Vec<UtxoId>, amount: u64) -> NormalizedSpell {
        let mut spell = NormalizedSpell {
            version: CURRENT_VERSION,
            ..Default::default()
        };
        spell.app_public_inputs.insert(app.clone(), Data::empty());
        spell.tx.ins = Some(ins);
        spell.tx.outs = vec![NormalizedCharms::from([(0, Data::from(&amount))])];
        spell.tx.coins = Some(vec![NativeOutput {
            amount: 2 * ADA,
            dest: key_address(9).to_raw_bytes(),
            content: None,
        }]);
        spell
    }

    fn proof(spell: &NormalizedSpell) -> Vec<u8> {
        sign_falcon_1024(
            &falcon_keypair().0,
            &to_serialized_pv(CURRENT_VERSION, &SPELL_VK, charms_client::tx::Chain::Cardano, spell),
            &mut StdRng::seed_from_u64(3),
        )
        .unwrap()
    }

    fn policy(app: &App) -> PolicyId {
        v16_script_for_vk(&pins().v16_cardano_script.unwrap(), &app.vk)
            .unwrap()
            .0
    }

    fn assets(entries: &[(PolicyId, AssetName, u64)]) -> MultiAsset {
        let mut multiasset = MultiAsset::new();
        for (policy, name, amount) in entries {
            multiasset.set(*policy, name.clone(), *amount);
        }
        multiasset
    }

    fn assert_balanced(tx: &Transaction, prev_txs: &BTreeMap<TxId, Tx>) {
        let spent: u64 = (tx.body.inputs.iter())
            .map(|input| {
                let utxo_id = UtxoId(tx_id(input.transaction_id), input.index as u32);
                spent_output(prev_txs, &utxo_id).unwrap().amount().coin
            })
            .sum();
        let paid: u64 = tx.body.outputs.iter().map(|out| out.amount().coin).sum();
        assert_eq!(spent, paid + tx.body.fee);
        assert!(tx.body.fee > load_protocol_params().tx_fee_fixed);
    }

    #[test]
    fn the_witness_script_hashes_to_the_policy() {
        let (hash, script) =
            v16_script_for_vk(&pins().v16_cardano_script.unwrap(), &B32([7; 32])).unwrap();
        assert_eq!(witness_script(&script).hash(), hash);
    }

    #[tokio::test]
    async fn a_v16_mint_is_cosigned_by_cardano_vk_and_verifies() {
        let pins = pins();
        let v16 = V16Cardano::from_pins(&pins).unwrap();
        let app = token(3);
        let prev = funding(1, vec![ada(key_address(1), 20 * ADA, MultiAsset::new())]);
        let collateral = funding(2, vec![ada(key_address(2), 5 * ADA, MultiAsset::new())]);
        let prev_txs = by_txid(&[prev.clone(), collateral.clone()]);
        let mut spell = spell(&app, vec![UtxoId(prev.tx_id(), 0)], 1000);

        fill_v16_coin_contents(&mut spell, v16.v16_cardano_script).unwrap();
        let plan = plan_v16(&spell, &prev_txs, v16.v16_cardano_script).unwrap();
        assert_eq!(
            plan.mint,
            BTreeMap::from([((policy(&app), asset_name(&app)), 1000)])
        );
        assert!(!plan.plain_transfer);

        let datum = v16_datum(&spell, &proof(&spell)).unwrap();
        let collateral_utxo = UtxoId(collateral.tx_id(), 0);
        let change = key_address(8).to_raw_bytes();
        let err = from_v16_spell(
            &spell,
            &plan,
            Some(datum.clone()),
            &prev_txs,
            &change,
            None,
            &v16,
        )
        .unwrap_err();
        assert_eq!(
            err.to_string(),
            "--collateral-utxo is required for a transaction that runs v16 scripts"
        );
        let tx = from_v16_spell(
            &spell,
            &plan,
            Some(datum),
            &prev_txs,
            &change,
            Some(&collateral_utxo),
            &v16,
        )
        .unwrap();
        assert_balanced(&tx, &prev_txs);
        assert_eq!(
            tx.body.required_signers.as_ref().unwrap().len(),
            1,
            "CARDANO_VKEY_HASH is the one required signer"
        );
        assert!(tx.body.script_data_hash.is_some());
        assert!(tx.body.collateral_inputs.is_some());
        assert_eq!(tx.body.outputs.len(), 3, "coin, spell datum, change");

        let fake = FakeTeeVm::new(pins.teevm_canister_id());
        let signed = sign_cardano_tx(&fake, &pins, &tx, &prev_txs).await.unwrap();
        assert_eq!(original_tx_body_hash(&signed), original_tx_body_hash(&tx));
        let calls = fake.calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, "run");
        assert_eq!(calls[0].1, pins.cardano_vk.unwrap());
        assert_eq!(calls[0].2, NO_SIGNING_NONCE);
        assert_eq!(calls[0].3, Some(original_tx_body_hash(&tx).to_vec()));

        let verified = CardanoTx::Simple(signed)
            .extract_and_verify_spell_with_pins(
                &SPELL_VK,
                &VerificationPins::from_deployment_pins(&pins),
            )
            .unwrap();
        assert_eq!(verified, spell);
        let unsigned = CardanoTx::Simple(tx).extract_and_verify_spell_with_pins(
            &SPELL_VK,
            &VerificationPins::from_deployment_pins(&pins),
        );
        assert!(
            unsigned
                .unwrap_err()
                .to_string()
                .contains("CARDANO_VKEY witness")
        );
    }

    #[test]
    fn a_plain_transfer_carries_no_spell_script_or_cosigner() {
        let pins = pins();
        let v16 = V16Cardano::from_pins(&pins).unwrap();
        let app = token(3);
        let held = assets(&[(policy(&app), asset_name(&app), 1000)]);
        let prev = funding(1, vec![ada(key_address(1), 10 * ADA, held)]);
        let prev_txs = by_txid(&[prev.clone()]);
        let mut spell = spell(&app, vec![UtxoId(prev.tx_id(), 0)], 1000);

        fill_v16_coin_contents(&mut spell, v16.v16_cardano_script).unwrap();
        let plan = plan_v16(&spell, &prev_txs, v16.v16_cardano_script).unwrap();
        assert!(plan.plain_transfer);
        assert!(plan.mint.is_empty());
        let tx = from_v16_spell(
            &spell,
            &plan,
            None,
            &prev_txs,
            &key_address(8).to_raw_bytes(),
            None,
            &v16,
        )
        .unwrap();
        assert_balanced(&tx, &prev_txs);
        assert!(tx.body.required_signers.is_none());
        assert!(tx.body.collateral_inputs.is_none());
        assert!(tx.body.mint.is_none());
        assert!(tx.witness_set.redeemers.is_none());
        assert!(tx.body.outputs.iter().all(|out| out.datum().is_none()));
        assert_eq!(
            tx.body.outputs[0]
                .amount()
                .multiasset
                .get(&policy(&app), &asset_name(&app)),
            Some(1000)
        );
    }

    #[test]
    fn pre_v16_tokens_are_locked_at_the_burn_script_while_v16_tokens_mint() {
        let pins = pins();
        let v16 = V16Cardano::from_pins(&pins).unwrap();
        let app = token(3);
        let pre_v16 = v16_script_for_vk(CHARMS_APP_PROXY_SCRIPT, &app.vk)
            .unwrap()
            .0;
        let held = assets(&[(pre_v16, asset_name(&app), 500)]);
        let prev = funding(1, vec![ada(key_address(1), 20 * ADA, held.clone())]);
        let collateral = funding(2, vec![ada(key_address(2), 5 * ADA, MultiAsset::new())]);
        let prev_txs = by_txid(&[prev.clone(), collateral.clone()]);
        let mut spell = spell(&app, vec![UtxoId(prev.tx_id(), 0)], 500);

        fill_v16_coin_contents(&mut spell, v16.v16_cardano_script).unwrap();
        let plan = plan_v16(&spell, &prev_txs, v16.v16_cardano_script).unwrap();
        assert_eq!(
            plan.mint,
            BTreeMap::from([((policy(&app), asset_name(&app)), 500)])
        );
        assert_eq!(plan.pre_v16_locked, held);
        let datum = v16_datum(&spell, &proof(&spell)).unwrap();
        let tx = from_v16_spell(
            &spell,
            &plan,
            Some(datum),
            &prev_txs,
            &key_address(8).to_raw_bytes(),
            Some(&UtxoId(collateral.tx_id(), 0)),
            &v16,
        )
        .unwrap();
        assert_balanced(&tx, &prev_txs);
        let burn_lock = &tx.body.outputs[1];
        assert_eq!(
            paid_script(burn_lock.address()),
            Some(ScriptHash::from(PRE_V16_BURN_SCRIPT_HASH))
        );
        assert_eq!(burn_lock.amount().multiasset, held);
        let mint = tx.body.mint.as_ref().unwrap();
        assert_eq!(mint.get(&policy(&app), &asset_name(&app)), Some(500));
        assert_eq!(mint.get(&pre_v16, &asset_name(&app)), None);
    }

    #[test]
    fn nft_charms_and_two_non_token_apps_in_one_output_are_rejected() {
        let v16_cardano_script = pins().v16_cardano_script.unwrap();
        let prev = funding(1, vec![ada(key_address(1), 20 * ADA, MultiAsset::new())]);
        let prev_txs = by_txid(&[prev.clone()]);
        let ins = vec![UtxoId(prev.tx_id(), 0)];

        let nft = App {
            tag: NFT,
            ..token(3)
        };
        let err =
            plan_v16(&spell(&nft, ins.clone(), 1), &prev_txs, &v16_cardano_script).unwrap_err();
        assert_eq!(
            err.to_string(),
            "v16 Cardano spells cannot carry NFT charms"
        );

        let (a, b) = (
            App {
                tag: 'c',
                ..token(3)
            },
            App {
                tag: 'c',
                ..token(5)
            },
        );
        let mut two = spell(&a, ins, 1);
        two.app_public_inputs.insert(b, Data::empty());
        two.tx.outs = vec![NormalizedCharms::from([
            (0, Data::empty()),
            (1, Data::empty()),
        ])];
        let err = plan_v16(&two, &prev_txs, &v16_cardano_script).unwrap_err();
        assert_eq!(
            err.to_string(),
            "output 0 carries more than one non-token app"
        );
    }
}

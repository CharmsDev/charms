//! teeVM guest behind `CARDANO_VK`. Checks that a Cardano transaction carries a Falcon-proven v16
//! spell and mints, burns, migrates and pays exactly what that spell commits to, then returns the
//! transaction's original body hash for teeVM to sign as `CARDANO_VKEY`.

#![warn(missing_docs)]

use anyhow::{Context, anyhow, ensure};
use charms_client::{
    CURRENT_VERSION, NormalizedCharms, NormalizedSpell, Proof, apps, beamed_out_to_hash,
    cardano_tx::{
        CHARMS_APP_PROXY_SCRIPT, CardanoTx, PRE_V16_BURN_SCRIPT_HASH, asset_name,
        decode_tx_with_original_body_hash, extract_single_bytes_datum, v16_script_for_vk,
    },
    charms,
    pins::V16DeploymentPins,
    tx::{Chain, to_serialized_pv, verify_spell_proof},
};
use charms_data::{App, B32, NFT, TOKEN, util};
use cml_chain::{
    PolicyId,
    address::Address,
    assets::AssetName,
    certs::Credential,
    crypto::ScriptHash,
    transaction::{Transaction, TransactionOutput},
};
use cml_core::serialization::RawBytesEncoding;
use serde::{Deserialize, Serialize};
use serde_with::{Bytes, serde_as};
use std::collections::{BTreeMap, BTreeSet};

include!(concat!(env!("OUT_DIR"), "/pins.rs"));

/// Guest stdin: the Cardano transaction to check and the transactions it spends.
#[serde_as]
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct CardanoSignInput {
    /// CBOR encoding of the transaction whose body hash teeVM signs.
    #[serde_as(as = "Bytes")]
    pub tx_cbor: Vec<u8>,
    /// Every transaction whose outputs `tx_cbor` spends.
    #[serde_as(as = "Vec<Bytes>")]
    pub prev_txs_cbor: Vec<Vec<u8>>,
}

/// Deployment pins compiled into this guest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pins {
    /// Verification key of the v16 spell checker. `[0; 32]` until pinned.
    pub spell_vk: [u8; 32],
    /// Falcon-1024 key that v16 spell proofs verify under. `None` until pinned.
    pub v16_falcon_pubkey: Option<Vec<u8>>,
    /// Unparameterized `V16_CARDANO_SCRIPT`.
    pub v16_cardano_script: Vec<u8>,
    /// Always-fail script that locks retired pre-v16 CNTs.
    pub pre_v16_burn_script_hash: [u8; 28],
    /// Pre-v16 script behind each token app's pre-v16 minting policy.
    pub charms_app_proxy_script: Vec<u8>,
}

impl Default for Pins {
    fn default() -> Self {
        Self {
            spell_vk: [0; 32],
            v16_falcon_pubkey: None,
            v16_cardano_script: Vec::new(),
            pre_v16_burn_script_hash: PRE_V16_BURN_SCRIPT_HASH,
            charms_app_proxy_script: CHARMS_APP_PROXY_SCRIPT.to_vec(),
        }
    }
}

impl Pins {
    /// Unset `SPELL_VK`, `V16_FALCON_PUBKEY` and `V16_CARDANO_SCRIPT` become `[0; 32]`, `None`
    /// and empty, which [`process`] rejects.
    pub fn from_deployment(pins: &V16DeploymentPins) -> Self {
        Self {
            spell_vk: pins.spell_vk.unwrap_or_default(),
            v16_falcon_pubkey: pins.v16_falcon_pubkey.clone(),
            v16_cardano_script: pins.v16_cardano_script.clone().unwrap_or_default(),
            pre_v16_burn_script_hash: (pins.pre_v16_burn_script_hash)
                .unwrap_or(PRE_V16_BURN_SCRIPT_HASH),
            ..Self::default()
        }
    }
}

/// Pins from the build environment. Unset pins fail closed.
pub fn compiled_pins() -> Pins {
    Pins::from_deployment(
        &V16DeploymentPins::from_json(DEPLOYMENT_PINS_JSON).expect("build.rs validated the pins"),
    )
}

/// Decodes [`CardanoSignInput`] and returns the 32 B original body hash of `tx_cbor`.
pub fn process(stdin: &[u8], pins: &Pins) -> anyhow::Result<Vec<u8>> {
    ensure!(pins.spell_vk != [0; 32], "SPELL_VK is not pinned");
    let falcon_pubkey =
        (pins.v16_falcon_pubkey.as_deref()).context("V16_FALCON_PUBKEY is not pinned")?;
    ensure!(
        !pins.v16_cardano_script.is_empty(),
        "V16_CARDANO_SCRIPT is not pinned"
    );
    let input: CardanoSignInput =
        util::read_exact(stdin).context("could not decode CardanoSignInput")?;
    let (tx, tx_body_hash) =
        decode_tx_with_original_body_hash(&input.tx_cbor).context("invalid tx_cbor")?;
    check_disallowed_body_fields(&tx)?;
    let spent = spent_outputs(&tx, &input.prev_txs_cbor)?;
    let spell = proven_spell(&tx, pins, falcon_pubkey)?;
    check_assets(&tx, &spent, &spell, pins)?;
    Ok(tx_body_hash.to_vec())
}

fn check_disallowed_body_fields(tx: &Transaction) -> anyhow::Result<()> {
    ensure!(
        tx.body.withdrawals.is_none(),
        "v16 Cardano transactions cannot carry withdrawals"
    );
    ensure!(
        tx.body.certs.is_none(),
        "v16 Cardano transactions cannot carry certs"
    );
    ensure!(
        tx.body.voting_procedures.is_none(),
        "v16 Cardano transactions cannot carry voting_procedures"
    );
    ensure!(
        tx.body.proposal_procedures.is_none(),
        "v16 Cardano transactions cannot carry proposal_procedures"
    );
    Ok(())
}

/// The outputs `tx` spends, in input order.
fn spent_outputs(
    tx: &Transaction,
    prev_txs_cbor: &[Vec<u8>],
) -> anyhow::Result<Vec<TransactionOutput>> {
    let mut prev_txs = BTreeMap::new();
    for raw in prev_txs_cbor {
        let (prev, hash) =
            decode_tx_with_original_body_hash(raw).context("invalid prev_txs_cbor entry")?;
        ensure!(
            prev_txs.insert(hash, prev).is_none(),
            "prev_txs_cbor lists a transaction twice"
        );
    }
    let mut seen = BTreeSet::new();
    (tx.body.inputs.iter())
        .map(|input| {
            let utxo = format!("{}#{}", input.transaction_id.to_hex(), input.index);
            let txid: [u8; 32] = input.transaction_id.into();
            ensure!(seen.insert((txid, input.index)), "{utxo} is spent twice");
            let prev = (prev_txs.get(&txid))
                .with_context(|| format!("prev_txs_cbor lacks the transaction of {utxo}"))?;
            (usize::try_from(input.index).ok())
                .and_then(|index| prev.body.outputs.get(index))
                .cloned()
                .with_context(|| format!("{utxo} does not exist"))
        })
        .collect()
}

/// The spell `tx` commits to, once its proof verifies under the pinned keys.
fn proven_spell(
    tx: &Transaction,
    pins: &Pins,
    falcon_pubkey: &[u8],
) -> anyhow::Result<NormalizedSpell> {
    let datum = extract_single_bytes_datum(&tx.body.outputs)?;
    let (_, proof, _): (NormalizedSpell, Proof, Vec<u32>) = util::read_exact(datum.as_slice())
        .context("the spell datum must be (spell, proof, input_permutation)")?;
    let spell = CardanoTx::Simple(tx.clone()).spell_for_display()?;
    ensure!(
        spell.version == CURRENT_VERSION,
        "the spell must be v{CURRENT_VERSION}, got v{}",
        spell.version
    );
    let public_values = to_serialized_pv(CURRENT_VERSION, &pins.spell_vk, Chain::Cardano, &spell);
    verify_spell_proof(
        &proof,
        &public_values,
        &pins.spell_vk,
        CURRENT_VERSION,
        Some(falcon_pubkey),
    )
    .context("the spell proof does not verify under the pinned SPELL_VK")?;
    Ok(spell)
}

/// A spell `TOKEN` app's v16 CNT and the pre-v16 CNT it migrates from.
struct Token<'a> {
    app: &'a App,
    v16: PolicyId,
    pre_v16: PolicyId,
    name: AssetName,
}

/// Checks that `tx` pays, spends, mints and burns only what `spell` allows.
fn check_assets(
    tx: &Transaction,
    spent: &[TransactionOutput],
    spell: &NormalizedSpell,
    pins: &Pins,
) -> anyhow::Result<()> {
    let apps = apps(spell);
    ensure!(
        apps.iter().all(|app| app.tag != NFT),
        "v16 Cardano spells cannot carry NFT charms"
    );
    let mut scripts: BTreeMap<&B32, ScriptHash> = BTreeMap::new();
    for app in &apps {
        if !scripts.contains_key(&app.vk) {
            scripts.insert(
                &app.vk,
                v16_script_for_vk(&pins.v16_cardano_script, &app.vk)?.0,
            );
        }
    }
    let spend_scripts: BTreeSet<ScriptHash> = (apps.iter())
        .filter(|app| app.tag != TOKEN)
        .map(|app| scripts[&app.vk])
        .collect();
    let mut tokens = Vec::new();
    let mut token_assets = BTreeSet::new();
    for app in apps.iter().filter(|app| app.tag == TOKEN) {
        let token = Token {
            app,
            v16: scripts[&app.vk],
            pre_v16: v16_script_for_vk(&pins.charms_app_proxy_script, &app.vk)?.0,
            name: asset_name(app),
        };
        ensure!(
            token_assets.insert((token.v16, token.name.clone())),
            "token apps share the v16 asset of {app}"
        );
        tokens.push(token);
    }
    let burn_script = ScriptHash::from(pins.pre_v16_burn_script_hash);

    check_outputs(tx, spell, &scripts, &tokens, &burn_script)?;
    for (i, prev_out) in spent.iter().enumerate() {
        if let Some(hash) = paid_script(prev_out.address()) {
            ensure!(
                spend_scripts.contains(&hash),
                "input {i} is locked by a script other than a spell app's v16 spend script"
            );
        }
    }
    let expected = expected_mint(tx, spent, &tokens, &burn_script)?;
    check_mint(tx, &expected)?;

    let moves_v16_tokens = (tokens.iter()).any(|t| expected.contains_key(&(t.v16, t.name.clone())));
    let spends_scrolls_output = (spent.iter())
        .any(|out| paid_script(out.address()).is_some_and(|hash| spend_scripts.contains(&hash)));
    ensure!(
        moves_v16_tokens || spends_scrolls_output,
        "the transaction mints no v16 CNTs, burns none, and spends no Scrolls output"
    );
    Ok(())
}

/// Every output of `tx`: at most one non-token app, paying its app's v16 spend script, and
/// exactly the v16 CNTs `spell` assigns it. Pre-v16 CNTs of spell apps may only go to the burn
/// script.
fn check_outputs(
    tx: &Transaction,
    spell: &NormalizedSpell,
    scripts: &BTreeMap<&B32, ScriptHash>,
    tokens: &[Token],
    burn_script: &ScriptHash,
) -> anyhow::Result<()> {
    let no_charms = NormalizedCharms::new();
    for (i, out) in tx.body.outputs.iter().enumerate() {
        let charms = charms(spell, spell.tx.outs.get(i).unwrap_or(&no_charms));
        let is_beamed_out = beamed_out_to_hash(spell, i as u32).is_some();

        let non_token: Vec<&App> = charms.keys().filter(|app| app.tag != TOKEN).collect();
        ensure!(
            non_token.len() <= 1,
            "output {i} carries more than one non-token app"
        );
        let paid_script = paid_script(out.address());
        match non_token.first() {
            Some(app) => ensure!(
                paid_script == Some(scripts[&app.vk]),
                "output {i} must pay the v16 spend script of {app}"
            ),
            None => ensure!(
                paid_script.is_none_or(|hash| !scripts.values().any(|s| *s == hash)),
                "output {i} pays a v16 spend script without its non-token charm"
            ),
        }

        let assets = &out.amount().multiasset;
        for token in tokens {
            let expected = match charms.get(token.app) {
                Some(data) if !is_beamed_out => data
                    .value::<u64>()
                    .map_err(|e| anyhow!("output {i}: invalid token amount: {e}"))?,
                _ => 0,
            };
            ensure!(
                assets.get(&token.v16, &token.name).unwrap_or(0) == expected,
                "output {i} must carry exactly {expected} v16 units of {}",
                token.app
            );
            ensure!(
                paid_script.as_ref() == Some(burn_script)
                    || assets.get(&token.pre_v16, &token.name).unwrap_or(0) == 0,
                "output {i} carries pre-v16 units of {} outside the burn script",
                token.app
            );
        }
    }
    Ok(())
}

/// The mint each token asset needs: v16 units out minus in, and pre-v16 units locked in the burn
/// script minus in, which must not be positive.
fn expected_mint(
    tx: &Transaction,
    spent: &[TransactionOutput],
    tokens: &[Token],
    burn_script: &ScriptHash,
) -> anyhow::Result<BTreeMap<(PolicyId, AssetName), i64>> {
    let outputs = &tx.body.outputs;
    let locked =
        (outputs.iter()).filter(|out| paid_script(out.address()).as_ref() == Some(burn_script));
    let mut expected = BTreeMap::new();
    for token in tokens {
        let v16_mint =
            units(outputs, &token.v16, &token.name) - units(spent, &token.v16, &token.name);
        let pre_v16_mint = units(locked.clone(), &token.pre_v16, &token.name)
            - units(spent, &token.pre_v16, &token.name);
        ensure!(
            pre_v16_mint <= 0,
            "the transaction mints pre-v16 units of {}",
            token.app
        );
        for (policy, amount) in [(token.v16, v16_mint), (token.pre_v16, pre_v16_mint)] {
            if amount != 0 {
                let amount = i64::try_from(amount).context("mint amount out of range")?;
                expected.insert((policy, token.name.clone()), amount);
            }
        }
    }
    Ok(expected)
}

fn check_mint(
    tx: &Transaction,
    expected: &BTreeMap<(PolicyId, AssetName), i64>,
) -> anyhow::Result<()> {
    let mut minted = BTreeMap::new();
    for (policy, assets) in tx.body.mint.iter().flat_map(|mint| mint.iter()) {
        for (name, amount) in assets.iter() {
            minted.insert((*policy, name.clone()), *amount);
        }
    }
    for key @ (policy, name) in minted.keys().chain(expected.keys()) {
        let (got, needed) = (minted.get(key), expected.get(key));
        ensure!(
            got == needed,
            "tx.body.mint has {} of {}.{}, the spell needs {}",
            got.copied().unwrap_or(0),
            policy.to_hex(),
            name.to_raw_hex(),
            needed.copied().unwrap_or(0)
        );
    }
    Ok(())
}

fn paid_script(address: &Address) -> Option<ScriptHash> {
    match address.payment_cred() {
        Some(Credential::Script { hash, .. }) => Some(*hash),
        _ => None,
    }
}

fn units<'a>(
    outputs: impl IntoIterator<Item = &'a TransactionOutput>,
    policy: &PolicyId,
    name: &AssetName,
) -> i128 {
    (outputs.into_iter())
        .map(|out| i128::from(out.amount().multiasset.get(policy, name).unwrap_or(0)))
        .sum()
}

#[cfg(test)]
mod tests;

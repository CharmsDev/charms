use super::request::ProveRequest;
use crate::tx::bitcoin_tx::{
    bitcoin_network, dogecoin_output_script_ok, ensure_dogecoin_coin_dust,
    ensure_litecoin_coin_dust, litecoin_output_script_ok, make_transaction,
};
use anyhow::{Context, anyhow, bail, ensure};
use bitcoin::{PubkeyHash, Script, ScriptBuf, WitnessProgram, WitnessVersion, hashes::Hash};
use charms_client::{
    BeamSource, CURRENT_VERSION, NormalizedSpell, VerificationPins,
    cardano_tx::OutputContent,
    collect_version_changed_apps_with_plain_cardano, ensure_no_orphan_versioned_apps,
    scrolls::is_coinbase_hosted_spell,
    tx::{Chain, EnchantedTx, Tx, by_txid, extract_spell_for_display},
};
use charms_data::{App, AppSignature, B32, Data, TxId};
use std::{
    collections::{BTreeMap, BTreeSet},
    str::FromStr,
};

fn unbound_scrolls_script_pubkey(chain: Chain) -> ScriptBuf {
    match chain {
        Chain::Dogecoin => ScriptBuf::new_p2pkh(&PubkeyHash::all_zeros()),
        _ => ScriptBuf::new_witness_program(
            &WitnessProgram::new(WitnessVersion::V1, &[0u8; 32])
                .expect("32-byte witness v1 program"),
        ),
    }
}

/// Whether `AppRunner::run_all` runs `app`'s binary: it has a public or private input, is not a
/// simple transfer, or changes version.
fn app_runs(
    app: &App,
    public_input: &Data,
    app_private_inputs: &BTreeMap<App, Data>,
    tx: &charms_data::Transaction,
    version_changed_apps: &BTreeSet<App>,
) -> bool {
    !public_input.is_empty()
        || !app_private_inputs.get(app).is_none_or(|w| w.is_empty())
        || !charms_data::is_simple_transfer(app, tx)
        || version_changed_apps.contains(app)
}

/// `binaries` must contain exactly the Wasm hashes of apps whose contracts run.
pub fn ensure_exact_app_binaries(
    norm_spell: &NormalizedSpell,
    app_private_inputs: &BTreeMap<App, Data>,
    tx: &charms_data::Transaction,
    version_changed_apps: &BTreeSet<App>,
    binaries: &BTreeMap<B32, Vec<u8>>,
) -> anyhow::Result<()> {
    let required_binary_hashes: BTreeSet<B32> = norm_spell
        .app_public_inputs
        .iter()
        .filter(|(app, data)| app_runs(app, data, app_private_inputs, tx, version_changed_apps))
        .map(|(app, _)| match norm_spell.versioned_apps.get(&app.vk) {
            Some(va) => va.wasm_hash.clone(),
            None => app.vk.clone(),
        })
        .collect();

    let provided_binary_hashes: BTreeSet<B32> = binaries.keys().cloned().collect();

    ensure!(
        required_binary_hashes == provided_binary_hashes,
        "binaries must contain exactly the required app binaries.\n\
         Required binary hashes: {:?}\n\
         Provided binary hashes: {:?}",
        required_binary_hashes,
        provided_binary_hashes
    );

    Ok(())
}

/// `app_signatures` must contain exactly one entry per versioned app whose binary runs.
/// A simple transfer at an unchanged version is excluded: the spell-level
/// continuity check pins its `(version, wasm_hash)` to whatever the previous spell already
/// authenticated, so no fresh binary or signature is needed.
pub fn ensure_versioned_apps_have_signatures(
    norm_spell: &NormalizedSpell,
    app_private_inputs: &BTreeMap<App, Data>,
    tx: &charms_data::Transaction,
    version_changed_apps: &BTreeSet<App>,
    app_signatures: &BTreeMap<B32, AppSignature>,
) -> anyhow::Result<()> {
    let required_vks: BTreeSet<&B32> = norm_spell
        .app_public_inputs
        .iter()
        .filter(|(app, _)| norm_spell.versioned_apps.contains_key(&app.vk))
        .filter(|(app, data)| app_runs(app, data, app_private_inputs, tx, version_changed_apps))
        .map(|(app, _)| &app.vk)
        .collect();
    let provided_vks: BTreeSet<&B32> = app_signatures.keys().collect();
    ensure!(
        required_vks == provided_vks,
        "app_signatures must contain exactly one entry per non-simple-transfer versioned app \
         referenced in the spell.\n\
         Required app vks: {:?}\n\
         Provided app vks: {:?}",
        required_vks,
        provided_vks
    );
    Ok(())
}

/// `spell.tx.ins` must be present and contain no duplicate UTXO.
pub fn ensure_unique_spell_inputs(spell: &NormalizedSpell) -> anyhow::Result<()> {
    let spell_ins = spell
        .tx
        .ins
        .as_ref()
        .ok_or_else(|| anyhow!("spell.tx.ins must be present"))?;
    let mut seen = BTreeSet::new();
    for utxo_id in spell_ins {
        ensure!(
            seen.insert(utxo_id),
            "spell.tx.ins contains duplicate UTXO: {}",
            utxo_id
        );
    }
    Ok(())
}

/// `prev_txs` must be exactly the transactions that create the spell inputs, refs, and beam sources.
pub fn ensure_all_prev_txs_are_present(
    spell: &NormalizedSpell,
    tx_ins_beamed_source_utxos: &BTreeMap<usize, BeamSource>,
    prev_txs_by_id: &BTreeMap<TxId, Tx>,
) -> anyhow::Result<()> {
    let spell_ins = spell
        .tx
        .ins
        .as_ref()
        .ok_or_else(|| anyhow!("spell.tx.ins must be present"))?;
    // The synthetic coinbase input of a coinbase-hosted spell has no creating transaction.
    let created_ins = match is_coinbase_hosted_spell(spell) {
        true => &[][..],
        false => spell_ins.as_slice(),
    };

    ensure!(
        created_ins
            .iter()
            .all(|utxo_id| prev_txs_by_id.contains_key(&utxo_id.0)),
        "prev_txs MUST contain transactions creating input UTXOs"
    );
    ensure!(
        spell.tx.refs.as_ref().is_none_or(|ins| {
            ins.iter()
                .all(|utxo_id| prev_txs_by_id.contains_key(&utxo_id.0))
        }),
        "prev_txs MUST contain transactions creating ref UTXOs"
    );
    ensure!(
        tx_ins_beamed_source_utxos
            .iter()
            .all(|(&i, beaming_source)| {
                i < spell_ins.len() && prev_txs_by_id.contains_key(&(beaming_source.0).0)
            }),
        "prev_txs MUST contain transactions creating beaming source and destination UTXOs"
    );

    // Ensure prev_txs contains ONLY the required transactions (no extras)
    let mut required_txids = BTreeSet::new();

    // Add transaction IDs from spell inputs
    required_txids.extend(created_ins.iter().map(|utxo_id| &utxo_id.0));

    // Add transaction IDs from spell refs
    if let Some(refs) = spell.tx.refs.as_ref() {
        required_txids.extend(refs.iter().map(|utxo_id| &utxo_id.0));
    }

    // Add transaction IDs from beaming source UTXOs
    required_txids.extend(tx_ins_beamed_source_utxos.values().map(|bs| &(bs.0).0));

    // Check that prev_txs contains exactly the required transactions
    let provided_txids: BTreeSet<_> = prev_txs_by_id.keys().collect();

    ensure!(
        required_txids == provided_txids,
        "prev_txs must contain exactly the transactions producing spell inputs and beaming sources.\n\
         Required: {:?}\n\
         Provided: {:?}",
        required_txids,
        provided_txids
    );

    Ok(())
}

/// Adjust `NativeOutput.content` fields in `norm_spell.tx.coins` according to the target chain.
///
/// - **Cardano**: each `content` is canonicalized through JSON→[`OutputContent`]→[`Data`]
///   round-trip.  If `content` is `None`, the default (empty) [`OutputContent`] is used.
/// - **Bitcoin**, **Litecoin**, **Dogecoin**, and **Ethereum**: every `content` field **must** be
///   `None`; otherwise an error is returned.
pub fn adjust_coin_contents(norm_spell: &mut NormalizedSpell, chain: Chain) -> anyhow::Result<()> {
    let Some(coins) = norm_spell.tx.coins.as_mut() else {
        bail!("coins must be present");
    };
    ensure!(
        coins.len() == norm_spell.tx.outs.len(),
        "coins length ({}) must match outs length ({})",
        coins.len(),
        norm_spell.tx.outs.len()
    );

    for (i, coin) in coins.iter_mut().enumerate() {
        match chain {
            Chain::Bitcoin | Chain::Litecoin | Chain::Dogecoin => {
                ensure!(
                    coin.content.is_none(),
                    "coins[{i}].content must be None for {}",
                    match chain {
                        Chain::Bitcoin => "Bitcoin",
                        Chain::Litecoin => "Litecoin",
                        Chain::Dogecoin => "Dogecoin",
                        _ => unreachable!(),
                    }
                );
            }
            Chain::Ethereum => {
                ensure!(
                    coin.content.is_none(),
                    "coins[{i}].content must be None for Ethereum"
                );
            }
            Chain::Cardano => {
                let output_content: OutputContent = match coin.content.take() {
                    Some(content) => {
                        let json = serde_json::to_value(&content).with_context(|| {
                            format!("coins[{i}].content: failed to serialize to JSON")
                        })?;
                        serde_json::from_value(json).with_context(|| {
                            format!("coins[{i}].content: failed to parse as OutputContent")
                        })?
                    }
                    None => OutputContent::default(),
                };
                coin.content = Some((&output_content).into());
            }
        }
    }

    Ok(())
}

/// Previous spells, and the plain Cardano transfers among `prev_txs`, for the host's checks. A
/// build without `pre-v16-groth16` cannot verify v0 to v15 proofs, so it reads those spells
/// unverified: teeVM's spell checker still verifies them.
pub fn host_prev_spells(
    prev_txs: &[Tx],
    spell_vk: &[u8; 32],
    norm_spell: &NormalizedSpell,
    pins: &VerificationPins,
) -> anyhow::Result<(BTreeMap<TxId, (NormalizedSpell, usize)>, BTreeSet<TxId>)> {
    let mut prev_spells = charms_client::prev_spells(prev_txs, spell_vk, norm_spell, pins)?;
    let mut plain_cardano = charms_client::plain_cardano_prev_txids(prev_txs, spell_vk, pins);
    if !cfg!(feature = "pre-v16-groth16") {
        read_pre_v16_spells_unverified(prev_txs, &mut prev_spells, &mut plain_cardano)?;
    }
    Ok((prev_spells, plain_cardano))
}

fn read_pre_v16_spells_unverified(
    prev_txs: &[Tx],
    prev_spells: &mut BTreeMap<TxId, (NormalizedSpell, usize)>,
    plain_cardano: &mut BTreeSet<TxId>,
) -> anyhow::Result<()> {
    for tx in prev_txs {
        if let Ok(mut spell) = extract_spell_for_display(tx)
            && spell.version < CURRENT_VERSION
            && outputs_reference_listed_apps(&spell)
        {
            spell.tx.coins = Some(tx.all_coin_outs(&spell)?);
            plain_cardano.remove(&tx.tx_id());
            prev_spells.insert(tx.tx_id(), (spell, tx.tx_outs_len()));
        }
    }
    Ok(())
}

fn outputs_reference_listed_apps(spell: &NormalizedSpell) -> bool {
    let apps = spell.app_public_inputs.len() as u32;
    spell
        .tx
        .outs
        .iter()
        .all(|charms| charms.keys().all(|&index| index < apps))
}

/// Cheap structural checks that need no teeVM calls. Run before any paid `public_keys` lookup so
/// malformed, oversized, or duplicate-input requests cannot spend server credits.
pub fn validate_request_structure(
    prove_request: &mut ProveRequest,
    pins: &VerificationPins,
) -> anyhow::Result<()> {
    let chain = prove_request.chain;
    if matches!(chain, Chain::Bitcoin | Chain::Litecoin | Chain::Dogecoin) {
        let ins_len = prove_request.spell.tx.ins.as_ref().map_or(0, Vec::len);
        ensure!(
            ins_len <= crate::tx::scrolls_bitcoin::MAX_SCROLLS_LOOKUPS,
            "spell has {ins_len} inputs, exceeding maximum {}",
            crate::tx::scrolls_bitcoin::MAX_SCROLLS_LOOKUPS
        );
        let scrolls_len = prove_request
            .spell
            .tx
            .scrolls
            .as_ref()
            .map_or(0, BTreeSet::len);
        ensure!(
            scrolls_len <= crate::tx::scrolls_bitcoin::MAX_SCROLLS_LOOKUPS,
            "spell has {scrolls_len} Scrolls outputs, exceeding maximum {}",
            crate::tx::scrolls_bitcoin::MAX_SCROLLS_LOOKUPS
        );
    }
    prove_request.prev_txs = charms_client::bind_prev_txs(
        &prove_request.spell,
        &prove_request.tx_ins_beamed_source_utxos,
        &prove_request.prev_txs,
    )?;
    charms_client::ensure_ethereum_prev_txs_admissible(
        &prove_request.spell,
        &prove_request.prev_txs,
        pins,
    )?;
    charms_client::ensure_requested_chain_matches_host(
        chain,
        &prove_request.spell,
        &prove_request.prev_txs,
    )?;
    if chain == Chain::Ethereum {
        charms_client::ethereum_tx::ensure_ethereum_output_coins(&prove_request.spell)?;
    }

    let prev_txs_by_id = by_txid(&prove_request.prev_txs);
    let norm_spell = &mut prove_request.spell;
    adjust_coin_contents(norm_spell, chain)?;
    ensure_all_prev_txs_are_present(
        norm_spell,
        &prove_request.tx_ins_beamed_source_utxos,
        &prev_txs_by_id,
    )?;
    ensure_unique_spell_inputs(norm_spell)?;
    ensure_no_orphan_versioned_apps(norm_spell)?;
    charms_client::check_scroll_outputs_not_beamed(norm_spell)?;
    charms_client::ensure_non_beam_prev_txs_match_host_chain(
        norm_spell,
        &prove_request.prev_txs,
        chain,
    )?;
    Ok(())
}

/// Checks a [`ProveRequest`] before anything reaches teeVM. `pins` carry the attested
/// `V16_FALCON_PUBKEY`, so v16 previous spells verify. `scrolls_inputs` counts the inputs
/// spending Scrolls outputs, whose witnesses the fee covers.
pub fn validate_prove_request(
    prove_request: &mut ProveRequest,
    spell_vk: &[u8; 32],
    pins: &VerificationPins,
    scrolls_inputs: usize,
) -> anyhow::Result<()> {
    validate_request_structure(prove_request, pins)?;
    let chain = prove_request.chain;

    let prev_txs = &prove_request.prev_txs;
    let prev_txs_by_id = by_txid(prev_txs);
    let norm_spell = &mut prove_request.spell;
    let coinbase_hosted = is_coinbase_hosted_spell(norm_spell);
    let tx_ins_beamed_source_utxos = &prove_request.tx_ins_beamed_source_utxos;

    let (prev_spells, plain_cardano) = host_prev_spells(prev_txs, spell_vk, norm_spell, pins)?;
    let tx = charms_client::to_tx(
        norm_spell,
        &prev_spells,
        tx_ins_beamed_source_utxos,
        prev_txs,
    )?;
    let version_changed_apps = collect_version_changed_apps_with_plain_cardano(
        norm_spell,
        &prev_spells,
        tx_ins_beamed_source_utxos,
        &plain_cardano,
    );
    let app_private_inputs = &prove_request.app_private_inputs;
    ensure_exact_app_binaries(
        norm_spell,
        app_private_inputs,
        &tx,
        &version_changed_apps,
        &prove_request.binaries,
    )?;
    ensure_no_orphan_versioned_apps(norm_spell)?;
    ensure_versioned_apps_have_signatures(
        norm_spell,
        app_private_inputs,
        &tx,
        &version_changed_apps,
        &prove_request.app_signatures,
    )?;

    match chain {
        Chain::Bitcoin | Chain::Litecoin | Chain::Dogecoin => {
            if chain == Chain::Litecoin {
                ensure_litecoin_coin_dust(norm_spell)?;
            } else if chain == Chain::Dogecoin {
                ensure_dogecoin_coin_dust(norm_spell)?;
            }
            if !coinbase_hosted {
                ensure_hosted_tx_builds(
                    chain,
                    norm_spell,
                    &prove_request.change_address,
                    &prev_txs_by_id,
                    prove_request.fee_rate,
                    scrolls_inputs,
                )?;
            }
        }
        Chain::Cardano | Chain::Ethereum => {}
    }
    Ok(())
}

/// Builds the Bitcoin, Litecoin, or Dogecoin transaction with a placeholder 39-byte commitment,
/// so a spell paying addresses of another network, or whose inputs cannot pay its outputs and
/// fee, never reaches teeVM.
pub(super) fn ensure_hosted_tx_builds(
    chain: Chain,
    norm_spell: &NormalizedSpell,
    change_address: &str,
    prev_txs_by_id: &BTreeMap<TxId, Tx>,
    fee_rate: f64,
    scrolls_inputs: usize,
) -> anyhow::Result<()> {
    let script_ok: Box<dyn Fn(&Script) -> bool> = match chain {
        Chain::Bitcoin => {
            let address = bitcoin::Address::from_str(change_address)?;
            let network = bitcoin_network(&address).ok_or_else(|| {
                anyhow!("Unsupported network of change address: {change_address:?}")
            })?;
            Box::new(move |script| bitcoin::Address::from_script(script, network).is_ok())
        }
        Chain::Litecoin => Box::new(litecoin_output_script_ok),
        Chain::Dogecoin => Box::new(dogecoin_output_script_ok),
        Chain::Cardano | Chain::Ethereum => bail!("unsupported chain"),
    };
    let scrolls = norm_spell.tx.scrolls.clone().unwrap_or_default();
    let mut sized = norm_spell.clone();
    let coins = sized.tx.coins.as_mut().context("coins must be present")?;
    for (i, coin) in coins.iter_mut().enumerate() {
        if scrolls.contains(&(i as u32)) && coin.dest.is_empty() {
            coin.dest = unbound_scrolls_script_pubkey(chain).to_bytes();
            continue;
        }
        ensure!(
            script_ok(Script::from_bytes(&coin.dest)),
            "all output addresses must be valid for the network"
        );
    }
    make_transaction(
        chain,
        &sized,
        change_address,
        prev_txs_by_id,
        &[],
        fee_rate,
        scrolls_inputs,
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::absolute::LockTime;
    use bitcoin::hashes::Hash;
    use bitcoin::{
        Amount, OutPoint, PubkeyHash, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness,
    };
    use charms_client::bitcoin_tx::{BitcoinTx, DogecoinTx};
    use charms_client::cardano_tx::{CardanoTx, asset_name, policy_id};
    use charms_client::ethereum_tx::plan_native;
    use charms_client::{
        BeamSource, NormalizedCharms, NormalizedSpell, bind_prev_txs, ethereum_tx::EthereumTx,
        request::ProveRequest, tx::EnchantedTx, utxo_id_hash_with_nonce,
    };
    use charms_data::{App, B32, NativeOutput, TOKEN, UtxoId, VersionedApp, util};
    use cml_chain::{
        Value,
        address::{Address, EnterpriseAddress},
        assets::MultiAsset,
        certs::Credential,
        crypto::{Ed25519KeyHash, TransactionHash},
        transaction::{
            Transaction as CardanoTransaction, TransactionBody, TransactionInput,
            TransactionOutput, TransactionWitnessSet,
        },
    };
    use std::collections::BTreeMap;

    fn validate(request: &mut ProveRequest) -> anyhow::Result<()> {
        validate_prove_request(
            request,
            &charms_verifier::SPELL_VK,
            &charms_verifier::compiled_pins(),
            0,
        )
    }

    fn ethereum_prev() -> Tx {
        Tx::Ethereum(EthereumTx {
            chain_id: 1,
            charms: [3; 20],
            anchor: Some([1; 32]),
            spell: Vec::new(),
            proof: Vec::new(),
            caller: None,
            salt: None,
            finality: None,
            input_sources: Vec::new(),
            spell_vk: None,
        })
    }

    #[test]
    fn ethereum_history_is_rejected_before_proof() {
        let prev = ethereum_prev();
        let Tx::Ethereum(record) = &prev else {
            unreachable!("the fixture is an Ethereum record");
        };
        let expected = format!(
            "Ethereum previous transaction {} is not final and did not \
             create an input or reference of an Ethereum-hosted spell",
            record.tx_id()
        );

        let mut request = ProveRequest {
            spell: NormalizedSpell::default(),
            app_private_inputs: BTreeMap::new(),
            tx_ins_beamed_source_utxos: BTreeMap::new(),
            binaries: BTreeMap::new(),
            app_signatures: BTreeMap::new(),
            prev_txs: vec![prev],
            change_address: "addr".to_string(),
            fee_rate: 1.0,
            chain: Chain::Cardano,
            collateral_utxo: None,
        };
        let err = validate(&mut request).unwrap_err();
        assert_eq!(err.to_string(), expected);
    }

    fn ethereum_hosted_spell(amount: u64, dest: Vec<u8>) -> (NormalizedSpell, Vec<Tx>) {
        let mut salt = [0u8; 32];
        salt[31] = 9;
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
        let plan = charms_client::ethereum_tx::plan_placeholder(
            &carried,
            &charms_client::ethereum_tx::PlaceholderRequest {
                chain_id: 1,
                charms: [0x33; 20],
                caller: [0x11; 20],
                salt,
                nonce: None,
            },
        )
        .unwrap();
        let mut spell = NormalizedSpell::default();
        spell.tx.ins = Some(vec![charms_data::UtxoId(plan.record.tx_id(), 0)]);
        spell.tx.outs = vec![charms_client::NormalizedCharms::new()];
        spell.tx.coins = Some(vec![charms_data::NativeOutput {
            amount,
            dest,
            content: None,
        }]);
        (spell, vec![Tx::Ethereum(plan.record)])
    }

    fn request(spell: NormalizedSpell, prev_txs: Vec<Tx>, chain: Chain) -> ProveRequest {
        ProveRequest {
            spell,
            app_private_inputs: BTreeMap::new(),
            tx_ins_beamed_source_utxos: BTreeMap::new(),
            binaries: BTreeMap::new(),
            app_signatures: BTreeMap::new(),
            prev_txs,
            change_address: "addr".to_string(),
            fee_rate: 1.0,
            chain,
            collateral_utxo: None,
        }
    }

    #[test]
    fn an_ethereum_spell_with_a_nonzero_amount_is_rejected_before_proof() {
        let (spell, prev_txs) = ethereum_hosted_spell(1, vec![1; 20]);
        let mut request = request(spell, prev_txs, Chain::Ethereum);
        let err = validate(&mut request).unwrap_err();
        assert_eq!(err.to_string(), "coins[0].amount must be 0");
    }

    #[test]
    fn an_ethereum_spell_with_a_short_destination_is_rejected_before_proof() {
        let (spell, prev_txs) = ethereum_hosted_spell(0, vec![1; 19]);
        let mut request = request(spell, prev_txs, Chain::Ethereum);
        let err = validate(&mut request).unwrap_err();
        assert_eq!(err.to_string(), "coins[0].dest must be a 20-byte address");
    }

    #[test]
    fn an_ethereum_hosted_spell_requested_on_cardano_is_rejected() {
        let (spell, prev_txs) = ethereum_hosted_spell(0, vec![1; 20]);
        let mut request = request(spell, prev_txs, Chain::Cardano);
        let err = validate(&mut request).unwrap_err();
        assert_eq!(
            err.to_string(),
            "spell is hosted on ethereum but the requested chain is cardano"
        );
    }

    fn token_app() -> App {
        App {
            tag: TOKEN,
            identity: B32([1; 32]),
            vk: B32([2; 32]),
        }
    }

    fn eth_coin(dest: [u8; 20]) -> NativeOutput {
        NativeOutput {
            amount: 0,
            dest: dest.to_vec(),
            content: None,
        }
    }

    fn token_output(amount: u64) -> NormalizedCharms {
        let mut charms = NormalizedCharms::new();
        charms.insert(0, Data::from(&amount));
        charms
    }

    #[test]
    fn a_proof_free_beam_claim_binds_its_creator_before_the_exact_prev_check() {
        let mut minted = NormalizedSpell::default();
        minted.app_public_inputs.insert(token_app(), Data::empty());
        minted.tx.ins = Some(Vec::new());
        minted.tx.outs = vec![token_output(8_000)];
        minted.tx.coins = Some(vec![eth_coin([0x44; 20])]);
        let creator = EthereumTx {
            chain_id: 1,
            charms: [0x33; 20],
            anchor: Some([9; 32]),
            spell: util::write(&minted).unwrap(),
            proof: Vec::new(),
            caller: None,
            salt: None,
            finality: None,
            input_sources: Vec::new(),
            spell_vk: None,
        };
        let funding = BitcoinTx::Simple(Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(Txid::from_byte_array([1; 32]), 0),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(1_000),
                script_pubkey: ScriptBuf::new(),
            }],
        });
        let claim_input = UtxoId(funding.tx_id(), 0);
        let creator_id = creator.tx_id();
        let mut beam_spell = NormalizedSpell::default();
        beam_spell
            .app_public_inputs
            .insert(token_app(), Data::empty());
        beam_spell.tx.ins = Some(vec![UtxoId(creator_id, 0)]);
        beam_spell.tx.outs = vec![token_output(8_000)];
        beam_spell.tx.coins = Some(vec![eth_coin([0; 20])]);
        beam_spell.tx.beamed_outs = Some(BTreeMap::from([(
            0,
            utxo_id_hash_with_nonce(&claim_input, None),
        )]));
        let planned = plan_native(&beam_spell, &[Tx::Ethereum(creator.clone())]).unwrap();
        let expected_sources = planned.record.input_sources.clone();
        let beam_id = planned.record.tx_id();
        let mut unrelated = planned.record.clone();
        unrelated.anchor = Some([4; 32]);
        unrelated.input_sources.clear();
        unrelated.spell.clear();
        let mut beam = planned.record;
        beam.input_sources.clear();
        let mut claim = NormalizedSpell::default();
        claim.app_public_inputs.insert(token_app(), Data::empty());
        claim.tx.ins = Some(vec![claim_input]);
        claim.tx.outs = vec![token_output(8_000)];
        claim.tx.coins = Some(vec![NativeOutput {
            amount: 1_000,
            dest: vec![0x51; 22],
            content: None,
        }]);
        let beamed = BTreeMap::from([(0, BeamSource(UtxoId(beam.tx_id(), 0), None))]);
        let prev = vec![
            Tx::Bitcoin(funding),
            Tx::Ethereum(beam),
            Tx::Ethereum(creator),
        ];
        let raw = ensure_all_prev_txs_are_present(&claim, &beamed, &by_txid(&prev)).unwrap_err();
        assert!(raw.to_string().contains("exactly the transactions"));

        let bound = bind_prev_txs(&claim, &beamed, &prev).unwrap();
        ensure_all_prev_txs_are_present(&claim, &beamed, &by_txid(&bound)).unwrap();
        assert!(bound.iter().all(|tx| tx.tx_id() != creator_id));
        let Tx::Ethereum(filled) = bound.iter().find(|tx| tx.tx_id() == beam_id).unwrap() else {
            panic!("the beam record stays");
        };
        assert_eq!(filled.input_sources, expected_sources);

        let with_extra = {
            let mut txs = prev.clone();
            txs.push(Tx::Ethereum(unrelated.clone()));
            txs
        };
        let bound_extra = bind_prev_txs(&claim, &beamed, &with_extra).unwrap();
        let extra =
            ensure_all_prev_txs_are_present(&claim, &beamed, &by_txid(&bound_extra)).unwrap_err();
        assert!(extra.to_string().contains("exactly the transactions"));

        let mut request = request(claim, prev, Chain::Bitcoin);
        request.tx_ins_beamed_source_utxos = beamed;
        let err = validate(&mut request).unwrap_err();
        let text = err.to_string();
        assert!(!text.contains("exactly the transactions"));
        assert!(!text.contains("no creator"));
        assert!(request.prev_txs.iter().all(|tx| tx.tx_id() != creator_id));
    }

    /// A mainnet v12 transaction whose output 0 holds 11600000000 units of its second app.
    fn v12_tx() -> Tx {
        serde_json::from_str(include_str!("../../charms-verifier/test/bitcoin-tx.json")).unwrap()
    }

    fn mainnet_p2wpkh() -> ScriptBuf {
        ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array([0x42; 20]))
    }

    /// Spends outputs 0 and 1 of `v12`, moving output 0's tokens unchanged.
    fn v12_transfer(v12: &Tx) -> ProveRequest {
        let source = extract_spell_for_display(v12).unwrap();
        let token = source.app_public_inputs.keys().nth(1).unwrap().clone();
        let mut spell = NormalizedSpell::default();
        spell.app_public_inputs.insert(token, Data::empty());
        spell.tx.ins = Some(vec![UtxoId(v12.tx_id(), 0), UtxoId(v12.tx_id(), 1)]);
        spell.tx.outs = vec![NormalizedCharms::from([(0, source.tx.outs[0][&1].clone())])];
        spell.tx.coins = Some(vec![NativeOutput {
            amount: 546,
            dest: mainnet_p2wpkh().to_bytes(),
            content: None,
        }]);
        let mut request = request(spell, vec![v12.clone()], Chain::Bitcoin);
        request.change_address =
            bitcoin::Address::from_script(&mainnet_p2wpkh(), bitcoin::Network::Bitcoin)
                .unwrap()
                .to_string();
        request
    }

    #[test]
    fn spending_v12_tokens_unchanged_is_a_simple_transfer() {
        let mut request = v12_transfer(&v12_tx());
        assert_eq!(request.spell.tx.outs[0][&0], Data::from(&11_600_000_000u64));
        validate(&mut request).unwrap();
    }

    #[cfg(feature = "pre-v16-groth16")]
    #[test]
    fn a_build_with_groth16_verifies_v12_proofs() {
        let v12 = v12_tx();
        let request = v12_transfer(&v12);
        let prev_spells = charms_client::prev_spells(
            &[v12.clone()],
            &charms_verifier::SPELL_VK,
            &request.spell,
            &charms_verifier::compiled_pins(),
        )
        .unwrap();
        assert_eq!(
            prev_spells[&v12.tx_id()].0.tx.outs[0],
            extract_spell_for_display(&v12).unwrap().tx.outs[0]
        );
    }

    #[test]
    fn a_build_that_cannot_verify_pre_v16_proofs_still_reads_their_charms() {
        let v12 = v12_tx();
        let Tx::Bitcoin(BitcoinTx::Simple(mut inner)) = v12.clone() else {
            panic!("the fixture is a plain Bitcoin transaction");
        };
        let (spell, mut proof) =
            charms_client::bitcoin_tx::parse_spell_and_proof_from_op_return(&inner).unwrap();
        *proof.last_mut().unwrap() ^= 1;
        let op_return = (inner.output.iter_mut())
            .find(|out| out.script_pubkey.is_op_return())
            .unwrap();
        op_return.script_pubkey =
            crate::tx::bitcoin_tx::spell_op_return(&util::write(&(&spell, proof)).unwrap())
                .unwrap();
        let unverifiable = Tx::Bitcoin(BitcoinTx::Simple(inner));
        let id = unverifiable.tx_id();
        let request = v12_transfer(&unverifiable);
        let prev_txs = [unverifiable.clone()];
        let pins = charms_verifier::compiled_pins();

        let mut prev_spells =
            charms_client::prev_spells(&prev_txs, &charms_verifier::SPELL_VK, &request.spell, &pins)
                .unwrap();
        assert!(prev_spells[&id].0.tx.outs.iter().all(|c| c.is_empty()));

        let mut plain_cardano = BTreeSet::new();
        read_pre_v16_spells_unverified(&prev_txs, &mut prev_spells, &mut plain_cardano).unwrap();
        let mut expected_spell = extract_spell_for_display(&unverifiable).unwrap();
        expected_spell.tx.coins = Some(unverifiable.all_coin_outs(&expected_spell).unwrap());
        assert_eq!(
            prev_spells[&id],
            (expected_spell, unverifiable.tx_outs_len())
        );
        assert_eq!(
            prev_spells[&id].0.tx.outs[0],
            extract_spell_for_display(&v12).unwrap().tx.outs[0]
        );
    }

    #[test]
    fn an_unverified_legacy_spell_with_an_unknown_app_index_stays_charmless() {
        let mut carried = NormalizedSpell::default();
        carried.version = 12;
        carried.tx.outs = vec![NormalizedCharms::from([(0, Data::from(&1u64))])];
        let payload = util::write(&(&carried, Vec::<u8>::new())).unwrap();
        let tx = Tx::Bitcoin(BitcoinTx::Simple(Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(Txid::from_byte_array([0x61; 32]), 0),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![
                TxOut {
                    value: Amount::from_sat(10_000),
                    script_pubkey: mainnet_p2wpkh(),
                },
                TxOut {
                    value: Amount::ZERO,
                    script_pubkey: crate::tx::bitcoin_tx::spell_op_return(&payload).unwrap(),
                },
            ],
        }));
        let shown = extract_spell_for_display(&tx).unwrap();
        assert_eq!(shown.version, 12);
        assert!(shown.app_public_inputs.is_empty());
        assert!(shown.tx.outs[0].contains_key(&0));

        let mut prev_spells = charms_client::prev_spells(
            std::slice::from_ref(&tx),
            &charms_verifier::SPELL_VK,
            &NormalizedSpell::default(),
            &charms_verifier::compiled_pins(),
        )
        .unwrap();
        let mut plain_cardano = BTreeSet::new();
        read_pre_v16_spells_unverified(
            std::slice::from_ref(&tx),
            &mut prev_spells,
            &mut plain_cardano,
        )
        .unwrap();
        assert!(
            prev_spells[&tx.tx_id()]
                .0
                .tx
                .outs
                .iter()
                .all(|charms| charms.is_empty())
        );

        let mut spend = NormalizedSpell::default();
        spend.tx.ins = Some(vec![UtxoId(tx.tx_id(), 0)]);
        spend.tx.outs = vec![NormalizedCharms::new()];
        spend.tx.coins = Some(vec![NativeOutput {
            amount: 1_000,
            dest: vec![0x51],
            content: None,
        }]);
        let built = charms_client::to_tx(
            &spend,
            &prev_spells,
            &BTreeMap::new(),
            std::slice::from_ref(&tx),
        )
        .unwrap();
        assert!(built.ins[0].1.is_empty());
        assert_eq!(built.coin_ins.unwrap()[0].amount, 10_000);
    }

    fn funding_tx(seed: u8) -> Tx {
        Tx::Bitcoin(BitcoinTx::Simple(Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(Txid::from_byte_array([seed; 32]), 0),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(1_000),
                script_pubkey: mainnet_p2wpkh(),
            }],
        }))
    }

    #[test]
    fn a_coinbase_hosted_spell_needs_exactly_its_ref_creators() {
        let referenced = funding_tx(1);
        let mut spell = NormalizedSpell::default();
        spell.tx.ins = Some(vec![charms_client::scrolls::coinbase_utxo_id(840_000)]);
        spell.tx.refs = Some(vec![UtxoId(referenced.tx_id(), 0)]);
        spell.tx.outs = vec![NormalizedCharms::new()];
        spell.tx.coins = Some(vec![NativeOutput {
            amount: 1_000,
            dest: mainnet_p2wpkh().to_bytes(),
            content: None,
        }]);
        assert!(is_coinbase_hosted_spell(&spell));
        let no_beams = BTreeMap::new();

        let missing = ensure_all_prev_txs_are_present(&spell, &no_beams, &BTreeMap::new());
        assert!(
            missing
                .unwrap_err()
                .to_string()
                .contains("creating ref UTXOs")
        );
        ensure_all_prev_txs_are_present(&spell, &no_beams, &by_txid(&[referenced.clone()]))
            .unwrap();
        let extra = by_txid(&[referenced.clone(), funding_tx(2)]);
        let err = ensure_all_prev_txs_are_present(&spell, &no_beams, &extra).unwrap_err();
        assert!(err.to_string().contains("exactly the transactions"));

        let mut request = request(spell, vec![referenced, funding_tx(2)], Chain::Bitcoin);
        let err = validate(&mut request).unwrap_err();
        assert!(
            err.to_string().contains("exactly the transactions"),
            "{err}"
        );
    }

    /// A datum-less Cardano transfer whose output 0 holds `amount` pre-v16 `app` CNTs.
    fn plain_cardano_transfer(app: &App, amount: u64) -> (Tx, Address) {
        let mut multiasset = MultiAsset::new();
        multiasset.set(policy_id(app).0, asset_name(app), amount);
        let key_hash = Ed25519KeyHash::from([7; 28]);
        let address = EnterpriseAddress::new(0, Credential::new_pub_key(key_hash)).to_address();
        let value = Value::new(2_000_000, multiasset);
        let output = TransactionOutput::new(address.clone(), value, None, None);
        let input = TransactionInput::new(TransactionHash::from([0x52; 32]), 0);
        let body = TransactionBody::new(vec![input].into(), vec![output], 200_000);
        let tx = CardanoTransaction::new(body, TransactionWitnessSet::new(), true, None);
        (Tx::Cardano(CardanoTx::Simple(tx)), address)
    }

    #[test]
    fn a_version_declared_after_a_plain_cardano_transfer_needs_its_binary_and_signature() {
        let app = token_app();
        let (plain, address) = plain_cardano_transfer(&app, 100);
        let wasm_hash = B32([7; 32]);
        let declared = |binary: bool, signature: bool| {
            let mut spell = NormalizedSpell::default();
            spell.app_public_inputs.insert(app.clone(), Data::empty());
            spell.versioned_apps.insert(
                app.vk.clone(),
                VersionedApp {
                    version: 2,
                    wasm_hash: wasm_hash.clone(),
                },
            );
            spell.tx.ins = Some(vec![UtxoId(plain.tx_id(), 0)]);
            spell.tx.outs = vec![token_output(100)];
            spell.tx.coins = Some(vec![NativeOutput {
                amount: 2_000_000,
                dest: address.to_raw_bytes(),
                content: None,
            }]);
            let mut request = request(spell, vec![plain.clone()], Chain::Cardano);
            if binary {
                request
                    .binaries
                    .insert(wasm_hash.clone(), b"\0asm".to_vec());
            }
            if signature {
                let signature = AppSignature {
                    public_key: B32([3; 32]),
                    signature: [4; 64],
                };
                request.app_signatures.insert(app.vk.clone(), signature);
            }
            validate(&mut request)
        };

        let err = declared(false, false).unwrap_err();
        assert!(
            err.to_string().contains("binaries must contain exactly"),
            "{err}"
        );
        let err = declared(true, false).unwrap_err();
        assert!(
            err.to_string()
                .contains("app_signatures must contain exactly"),
            "{err}"
        );
        declared(true, true).unwrap();
    }

    #[test]
    fn unverified_pre_v16_preflight_keeps_trailing_change_outputs() {
        let v12_tx: Tx =
            serde_json::from_str(include_str!("../../charms-verifier/test/bitcoin-tx.json")).unwrap();
        let mut prev_spells = BTreeMap::new();
        let mut plain_cardano = BTreeSet::new();
        read_pre_v16_spells_unverified(
            std::slice::from_ref(&v12_tx),
            &mut prev_spells,
            &mut plain_cardano,
        )
        .unwrap();

        let (prev_spell, num_outs) = &prev_spells[&v12_tx.tx_id()];
        assert!(*num_outs > prev_spell.tx.outs.len());
        let prev_coins = prev_spell.tx.coins.as_ref().unwrap();
        assert_eq!(prev_coins.len(), *num_outs);

        let change_vout = (*num_outs - 1) as u32;
        let mut spell = NormalizedSpell::default();
        spell.tx.ins = Some(vec![UtxoId(v12_tx.tx_id(), change_vout)]);
        spell.tx.outs = vec![Default::default()];
        spell.tx.coins = Some(vec![NativeOutput {
            amount: 1_000,
            dest: vec![0x51],
            content: None,
        }]);
        let tx = charms_client::to_tx(
            &spell,
            &prev_spells,
            &BTreeMap::new(),
            std::slice::from_ref(&v12_tx),
        )
        .unwrap();
        let coin_ins = tx.coin_ins.unwrap();
        assert_eq!(coin_ins.len(), 1);
        assert_eq!(coin_ins[0], prev_coins[change_vout as usize]);
    }

    #[test]
    fn cardano_consolidation_accepts_more_than_64_inputs() {
        let app = token_app();
        let count = crate::tx::scrolls_bitcoin::MAX_SCROLLS_LOOKUPS + 1;
        let key_hash = Ed25519KeyHash::from([7; 28]);
        let address = EnterpriseAddress::new(0, Credential::new_pub_key(key_hash)).to_address();
        let outputs: Vec<TransactionOutput> = (0..count)
            .map(|_| {
                let mut multiasset = MultiAsset::new();
                multiasset.set(policy_id(&app).0, asset_name(&app), 1);
                TransactionOutput::new(
                    address.clone(),
                    Value::new(2_000_000, multiasset),
                    None,
                    None,
                )
            })
            .collect();
        let input = TransactionInput::new(TransactionHash::from([0x63; 32]), 0);
        let body = TransactionBody::new(vec![input].into(), outputs, 200_000);
        let prev = Tx::Cardano(CardanoTx::Simple(CardanoTransaction::new(
            body,
            TransactionWitnessSet::new(),
            true,
            None,
        )));

        let mut spell = NormalizedSpell::default();
        spell.app_public_inputs.insert(app, Data::empty());
        spell.tx.ins = Some((0..count as u32).map(|i| UtxoId(prev.tx_id(), i)).collect());
        spell.tx.outs = vec![token_output(count as u64)];
        spell.tx.coins = Some(vec![NativeOutput {
            amount: 2_000_000,
            dest: address.to_raw_bytes(),
            content: None,
        }]);
        let mut req = request(spell, vec![prev], Chain::Cardano);
        validate(&mut req).unwrap();
    }

    #[test]
    fn dogecoin_validation_checks_scrolls_content_and_legacy_scripts() {
        let p2pkh = ScriptBuf::new_p2pkh(&PubkeyHash::from_byte_array([0x12; 20]));
        let mut change_payload = vec![30u8];
        change_payload.extend_from_slice(&[0x34; 20]);
        let doge_change = base58ck::encode_check(&change_payload);

        let prev = Tx::Dogecoin(DogecoinTx::Simple(Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(Txid::from_byte_array([0xdd; 32]), 0),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(10_000_000),
                script_pubkey: p2pkh.clone(),
            }],
        }));

        let make_req = |dest: Vec<u8>, content: Option<Data>, scrolls: Option<BTreeSet<u32>>| {
            let mut spell = NormalizedSpell::default();
            spell.tx.ins = Some(vec![UtxoId(prev.tx_id(), 0)]);
            spell.tx.outs = vec![NormalizedCharms::new()];
            spell.tx.coins = Some(vec![NativeOutput {
                amount: 2_000_000,
                dest,
                content,
            }]);
            spell.tx.scrolls = scrolls;
            let mut req = request(spell, vec![prev.clone()], Chain::Dogecoin);
            req.change_address = doge_change.clone();
            req
        };

        // Valid Dogecoin P2PKH spell passes.
        validate(&mut make_req(p2pkh.to_bytes(), None, None)).unwrap();

        validate(&mut make_req(
            p2pkh.to_bytes(),
            None,
            Some(BTreeSet::from([0])),
        ))
        .unwrap();
        validate(&mut make_req(
            Vec::new(),
            None,
            Some(BTreeSet::from([0])),
        ))
        .unwrap();

        let oversized_scrolls: BTreeSet<u32> =
            (0..=crate::tx::scrolls_bitcoin::MAX_SCROLLS_LOOKUPS as u32).collect();
        let err = validate(&mut make_req(
            p2pkh.to_bytes(),
            None,
            Some(oversized_scrolls),
        ))
        .unwrap_err();
        assert!(err.to_string().contains("exceeding maximum"), "{err}");

        let mut oversized_ins_req = make_req(p2pkh.to_bytes(), None, None);
        oversized_ins_req.spell.tx.ins = Some(
            (0..=crate::tx::scrolls_bitcoin::MAX_SCROLLS_LOOKUPS as u32)
                .map(|vout| UtxoId(prev.tx_id(), vout))
                .collect(),
        );
        let err = validate(&mut oversized_ins_req).unwrap_err();
        assert!(err.to_string().contains("exceeding maximum"), "{err}");

        // Non-None coin content rejected on Dogecoin.
        let err = validate(&mut make_req(
            p2pkh.to_bytes(),
            Some(Data::from(&1u64)),
            None,
        ))
        .unwrap_err();
        assert!(
            err.to_string().contains("content must be None for Dogecoin"),
            "{err}"
        );

        // SegWit output script rejected on Dogecoin.
        let err = validate(&mut make_req(mainnet_p2wpkh().to_bytes(), None, None)).unwrap_err();
        assert!(
            err.to_string()
                .contains("all output addresses must be valid for the network"),
            "{err}"
        );
    }

    #[test]
    fn beamed_scroll_output_and_mixed_chain_prev_txs_are_rejected_before_proof() {
        let mut btc_inner = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(Txid::from_byte_array([0x11; 32]), 0),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(10_000),
                script_pubkey: mainnet_p2wpkh(),
            }],
        };
        let btc_prev = Tx::Bitcoin(BitcoinTx::Simple(btc_inner.clone()));
        btc_inner.lock_time = LockTime::from_height(1).unwrap();
        let ltc_prev = Tx::Litecoin(charms_client::bitcoin_tx::LitecoinTx::Simple(btc_inner));

        let coins = Some(vec![NativeOutput {
            amount: 1_000,
            dest: mainnet_p2wpkh().to_bytes(),
            content: None,
        }]);

        let mut beamed_scroll = NormalizedSpell::default();
        beamed_scroll.tx.ins = Some(vec![UtxoId(btc_prev.tx_id(), 0)]);
        beamed_scroll.tx.outs = vec![BTreeMap::new()];
        beamed_scroll.tx.coins = coins.clone();
        beamed_scroll.tx.scrolls = Some(BTreeSet::from([0]));
        beamed_scroll.tx.beamed_outs = Some(BTreeMap::from([(0, B32([0xaa; 32]))]));
        let mut req = request(beamed_scroll, vec![btc_prev.clone()], Chain::Bitcoin);
        let err = validate(&mut req).unwrap_err();
        assert!(
            err.to_string()
                .contains("cannot appear in both `tx.scrolls` and `tx.beamed_outs`"),
            "{err}"
        );

        let mut mixed_inputs = NormalizedSpell::default();
        mixed_inputs.tx.ins = Some(vec![
            UtxoId(btc_prev.tx_id(), 0),
            UtxoId(ltc_prev.tx_id(), 0),
        ]);
        mixed_inputs.tx.outs = vec![BTreeMap::new()];
        mixed_inputs.tx.coins = coins.clone();
        let mut req = request(
            mixed_inputs,
            vec![btc_prev.clone(), ltc_prev.clone()],
            Chain::Bitcoin,
        );
        let err = validate(&mut req).unwrap_err();
        assert!(err.to_string().contains("non-beam previous transaction"), "{err}");

        let mut mixed_ref = NormalizedSpell::default();
        mixed_ref.tx.ins = Some(vec![UtxoId(btc_prev.tx_id(), 0)]);
        mixed_ref.tx.refs = Some(vec![UtxoId(ltc_prev.tx_id(), 0)]);
        mixed_ref.tx.outs = vec![BTreeMap::new()];
        mixed_ref.tx.coins = coins;
        let mut req = request(mixed_ref, vec![btc_prev, ltc_prev], Chain::Bitcoin);
        let err = validate(&mut req).unwrap_err();
        assert!(err.to_string().contains("non-beam previous transaction"), "{err}");
    }
}

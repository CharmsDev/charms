//! `charms tx show-spell` and `charms tx build`.

use crate::{
    cli,
    cli::{ShowSpellParams, TxBuildParams},
};
use anyhow::{Result, bail, ensure};
use charms_client::{
    bitcoin_tx::{BitcoinTx, DogecoinTx, LitecoinTx},
    cardano_tx::CardanoTx,
    ethereum_tx::ENVELOPE_PREFIX,
    tx::{Chain, Tx},
};

/// Named by the error a build without `charms-client/pre-v16-groth16` returns for a v0 to v15
/// proof.
const PRE_V16_GROTH16_DISABLED: &str = "pre-v16-groth16";

/// Extracts the spell from `params.tx` and prints it.
pub fn tx_show_spell(params: ShowSpellParams) -> Result<()> {
    let ShowSpellParams { chain, tx, json } = params;
    match chain {
        Chain::Bitcoin => show_verified_spell(&Tx::Bitcoin(BitcoinTx::from_hex(&tx)?), json),
        Chain::Cardano => show_verified_spell(&Tx::Cardano(CardanoTx::from_hex(&tx)?), json),
        Chain::Dogecoin => show_verified_spell(&Tx::Dogecoin(DogecoinTx::from_hex(&tx)?), json),
        Chain::Ethereum => show_ethereum_spell(&tx, json),
        Chain::Litecoin => show_verified_spell(&Tx::Litecoin(LitecoinTx::from_hex(&tx)?), json),
    }
}

/// Prints the verified spell. A pre-v16 Groth16 proof, which this build cannot check, prints
/// the spell unverified with a warning.
fn show_verified_spell(tx: &Tx, json: bool) -> Result<()> {
    match charms_verifier::extract_and_verify_spell(tx) {
        Ok(spell) => cli::print_output(&spell, json)?,
        Err(e) if e.contains(PRE_V16_GROTH16_DISABLED) => {
            match charms_client::tx::extract_spell_for_display(tx) {
                Ok(spell) => {
                    eprintln!("warning: {e}; the spell below is NOT verified");
                    cli::print_output(&spell, json)?
                }
                Err(_) => print_no_spell(),
            }
        }
        Err(e) => {
            tracing::debug!("spell verification failed: {e}");
            print_no_spell()
        }
    }
    Ok(())
}

fn print_no_spell() {
    eprintln!("No spell found in the transaction");
}

/// CHET records keep the proof check. A raw `transact` prints the spell in its calldata.
/// Any other raw transaction has no spell.
fn show_ethereum_spell(tx: &str, json: bool) -> Result<()> {
    let hex_str = tx.trim();
    let hex_str = hex_str
        .strip_prefix("0x")
        .or_else(|| hex_str.strip_prefix("0X"))
        .unwrap_or(hex_str);
    let bytes = hex::decode(hex_str).map_err(|_| anyhow::anyhow!("invalid hex"))?;
    if bytes.starts_with(ENVELOPE_PREFIX) {
        let Some(eth) = charms_client::ethereum_tx::from_envelope_hex(hex_str)? else {
            bail!("invalid hex");
        };
        return show_verified_spell(&Tx::Ethereum(eth), json);
    }
    match charms::ethereum_raw::spell_from_raw_transaction(&bytes)? {
        Some(spell) => cli::print_output(&spell, json)?,
        None => print_no_spell(),
    }
    Ok(())
}

/// Encodes an Ethereum Charms record as `transact` calldata JSON.
pub fn tx_build(params: TxBuildParams) -> Result<()> {
    ensure!(
        params.chain == Chain::Ethereum,
        "tx build is implemented for ethereum"
    );
    println!("{}", ethereum_transact_json(&params.tx)?);
    Ok(())
}

pub(crate) fn ethereum_transact_json(tx_hex: &str) -> Result<String> {
    let Some(record) = charms_client::ethereum_tx::from_envelope_hex(tx_hex)? else {
        bail!("expected the Ethereum record hex");
    };
    let call = charms_client::ethereum_tx::transact_call(&record)?;
    Ok(serde_json::to_string(&call)?)
}

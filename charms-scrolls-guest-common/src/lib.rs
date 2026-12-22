//! Spend verification shared by the Bitcoin and Litecoin Scrolls teeVM guests. A guest outputs
//! the Tapscript sighash of one Scrolls input once the spending transaction carries a v16 spell
//! proven under the pinned `(SPELL_VK, V16_FALCON_PUBKEY)`.

#![warn(missing_docs)]

use anyhow::{Context, ensure};
use bitcoin::{Amount, ScriptBuf, Transaction, TxOut, XOnlyPublicKey, consensus::deserialize};
use charms_client::{
    CURRENT_VERSION,
    bitcoin_tx::{BitcoinTx, LitecoinTx, UtxoChain, UtxoTx},
    pins::V16DeploymentPins,
    scrolls::{
        ScrollsSpendInput, extract_coinbase_height, scrolls_p2tr_script_pubkey,
        scrolls_tapscript_sighash,
    },
    tx::VerificationPins,
};
use charms_data::util;

/// Fixtures for Scrolls guest tests.
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;

/// The chain a Scrolls guest serves, fixed when the guest is built.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScrollsChain {
    /// Bitcoin Scrolls outputs and transactions.
    Bitcoin,
    /// Litecoin Scrolls outputs and transactions.
    Litecoin,
}

/// v16's spell-checker. Unset pins fail closed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScrollsPins {
    /// Verification key of the v16 spell checker. `[0; 32]` until pinned.
    pub spell_vk: [u8; 32],
    /// Falcon-1024 key that v16 spell proofs verify under. `None` until pinned.
    pub v16_falcon_pubkey: Option<Vec<u8>>,
}

impl ScrollsPins {
    /// Copy the spell-checker pins. Unset values stay fail-closed.
    pub fn from_deployment(pins: &V16DeploymentPins) -> Self {
        Self {
            spell_vk: pins.spell_vk.unwrap_or_default(),
            v16_falcon_pubkey: pins.v16_falcon_pubkey.clone(),
        }
    }
}

/// Decodes [`ScrollsSpendInput`], verifies the spend, and returns the 32 B Tapscript sighash
/// (`TapSighashType::Default`) of the Scrolls input.
pub fn verify_and_sighash(
    stdin: &[u8],
    pins: &ScrollsPins,
    chain: ScrollsChain,
) -> anyhow::Result<[u8; 32]> {
    ensure!(pins.spell_vk != [0; 32], "SPELL_VK is not pinned");
    let falcon_pubkey =
        (pins.v16_falcon_pubkey.clone()).context("V16_FALCON_PUBKEY is not pinned")?;

    let input: ScrollsSpendInput =
        util::read(stdin).context("could not decode ScrollsSpendInput")?;
    let spending_tx: Transaction =
        deserialize(&input.spending_tx).context("could not decode spending_tx")?;
    let creating_tx: Transaction =
        deserialize(&input.creating_tx).context("could not decode creating_tx")?;

    let index = input.input_index as usize;
    ensure!(
        index < spending_tx.input.len(),
        "input_index {index} is out of range"
    );
    ensure!(
        input.prevouts.len() == spending_tx.input.len(),
        "prevouts must list every input of spending_tx"
    );

    let first = creating_tx
        .input
        .first()
        .context("creating_tx has no inputs")?;
    if first.previous_output.is_null() {
        ensure!(
            creating_tx.is_coinbase(),
            "null outpoint in a non-coinbase creating_tx"
        );
        extract_coinbase_height(first.script_sig.as_bytes())?;
    }

    let outpoint = spending_tx.input[index].previous_output;
    ensure!(
        creating_tx.compute_txid() == outpoint.txid,
        "creating_tx did not create the Scrolls input"
    );
    let created = (creating_tx.output.get(outpoint.vout as usize))
        .with_context(|| format!("creating_tx has no output {}", outpoint.vout))?;
    let prevouts: Vec<TxOut> = (input.prevouts.into_iter())
        .map(|(value, script_pubkey)| TxOut {
            value: Amount::from_sat(value),
            script_pubkey: ScriptBuf::from_bytes(script_pubkey),
        })
        .collect();
    ensure!(
        prevouts[index] == *created,
        "prevouts[{index}] is not the output the Scrolls input spends"
    );

    let pubkey =
        XOnlyPublicKey::from_slice(&input.scrolls_pubkey).context("invalid scrolls_pubkey")?;
    ensure!(
        prevouts[index].script_pubkey == scrolls_p2tr_script_pubkey(&pubkey),
        "the Scrolls input does not pay the Taproot output of scrolls_pubkey"
    );

    match (chain, input.spell) {
        (ScrollsChain::Bitcoin, Some(spell)) => verify_op_return_v16_spell(
            &BitcoinTx::extended(spending_tx.clone(), Some(spell), None),
            pins,
            falcon_pubkey,
        )?,
        (ScrollsChain::Bitcoin, None) => verify_op_return_v16_spell(
            &BitcoinTx::Simple(spending_tx.clone()),
            pins,
            falcon_pubkey,
        )?,
        (ScrollsChain::Litecoin, Some(spell)) => verify_op_return_v16_spell(
            &LitecoinTx::extended(spending_tx.clone(), Some(spell), None),
            pins,
            falcon_pubkey,
        )?,
        (ScrollsChain::Litecoin, None) => verify_op_return_v16_spell(
            &LitecoinTx::Simple(spending_tx.clone()),
            pins,
            falcon_pubkey,
        )?,
    }

    scrolls_tapscript_sighash(&spending_tx, index, &prevouts, &pubkey)
}

/// BIP-341 `TapSighashType::Default` commits to outputs (`OP_RETURN`) but never to witness data,
/// so Scrolls must reject witness-hosted spells and accept only `OP_RETURN` spells (inline or
/// 32-byte BLAKE3 commitment matched against `Extended.spell`).
fn verify_op_return_v16_spell<C: UtxoChain>(
    tx: &UtxoTx<C>,
    pins: &ScrollsPins,
    falcon_pubkey: Vec<u8>,
) -> anyhow::Result<()> {
    let (spell, _) = tx.parse_spell_and_proof_op_return()?;
    ensure!(
        spell.version == CURRENT_VERSION,
        "the spending spell must be v{CURRENT_VERSION}, got v{}",
        spell.version
    );

    let verification = VerificationPins {
        v16_falcon_pubkey: Some(falcon_pubkey),
        ..Default::default()
    };
    tx.extract_and_verify_op_return_spell_with_pins(&pins.spell_vk, &verification)
        .context("the spending spell does not verify")?;
    Ok(())
}

#[cfg(test)]
mod tests;

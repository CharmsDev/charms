//! Spend verification shared by the Bitcoin and Litecoin Scrolls teeVM guests. A guest outputs
//! the Tapscript sighash of one Scrolls input once the spending transaction carries a v16 spell
//! proven under the pinned `(SPELL_VK, V16_FALCON_PUBKEY)`.

use anyhow::{Context, ensure};
use bitcoin::{Amount, ScriptBuf, Transaction, TxOut, XOnlyPublicKey, consensus::deserialize};
use charms_client::{
    CURRENT_VERSION,
    bitcoin_tx::{BitcoinTx, LitecoinTx, parse_spell_and_proof_from_op_return},
    scrolls::{
        ScrollsSpendInput, extract_coinbase_height, scrolls_p2tr_script_pubkey,
        scrolls_tapscript_sighash,
    },
    tx::{EnchantedTx, Tx, VerificationPins},
};
use charms_data::util;
use charms_teevm::pins::V16DeploymentPins;

#[cfg(any(test, feature = "test-support"))]
pub mod test_support;

/// The chain a Scrolls guest serves, fixed when the guest is built.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScrollsChain {
    Bitcoin,
    Litecoin,
}

/// v16's spell-checker. Unset pins fail closed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScrollsPins {
    pub spell_vk: [u8; 32],
    pub v16_falcon_pubkey: Option<Vec<u8>>,
}

impl ScrollsPins {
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
    // 1. Pins.
    ensure!(pins.spell_vk != [0; 32], "SPELL_VK is not pinned");
    let falcon_pubkey =
        (pins.v16_falcon_pubkey.clone()).context("V16_FALCON_PUBKEY is not pinned")?;

    // 2. Decode.
    let input: ScrollsSpendInput =
        util::read(stdin).context("could not decode ScrollsSpendInput")?;
    let spending_tx: Transaction =
        deserialize(&input.spending_tx).context("could not decode spending_tx")?;
    let creating_tx: Transaction =
        deserialize(&input.creating_tx).context("could not decode creating_tx")?;

    // 3. The Scrolls input and the prevouts of every input.
    let index = input.input_index as usize;
    ensure!(
        index < spending_tx.input.len(),
        "input_index {index} is out of range"
    );
    ensure!(
        input.prevouts.len() == spending_tx.input.len(),
        "prevouts must list every input of spending_tx"
    );

    // 4. A coinbase creator needs a BIP34 height for its signing nonce.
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

    // 5. `creating_tx` created the Scrolls input, as `prevouts` says.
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

    // 6. The Scrolls input pays `<P> OP_CHECKSIG` behind `NUMS_H`.
    let pubkey =
        XOnlyPublicKey::from_slice(&input.scrolls_pubkey).context("invalid scrolls_pubkey")?;
    ensure!(
        prevouts[index].script_pubkey == scrolls_p2tr_script_pubkey(&pubkey),
        "the Scrolls input does not pay the Taproot output of scrolls_pubkey"
    );

    // 7. One spell `OP_RETURN`, carrying a v16 spell.
    let (spell, _) = parse_spell_and_proof_from_op_return(&spending_tx)?;
    ensure!(
        spell.version == CURRENT_VERSION,
        "the spending spell must be v{CURRENT_VERSION}, got v{}",
        spell.version
    );

    // 8-9. Fill inputs and coins from `spending_tx`, then verify the Falcon proof of
    // `(SPELL_VK, spell)`.
    let tx = match chain {
        ScrollsChain::Bitcoin => Tx::Bitcoin(BitcoinTx::Simple(spending_tx.clone())),
        ScrollsChain::Litecoin => Tx::from(LitecoinTx::new(spending_tx.clone())),
    };
    let verification = VerificationPins {
        v16_falcon_pubkey: Some(falcon_pubkey),
        ..Default::default()
    };
    tx.extract_and_verify_spell_with_pins(&pins.spell_vk, &verification)
        .context("the spending spell does not verify")?;

    // 10. Sighash.
    scrolls_tapscript_sighash(&spending_tx, index, &prevouts, &pubkey)
}

#[cfg(test)]
mod tests;

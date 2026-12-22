//! Bitcoin and Litecoin Scrolls outputs. teeVM's Scrolls module keys each output by
//! `scrolls_signing_nonce(ins[0], vout)` and signs a spend only for a proven v16 spell.

use crate::spell::prove::{TeeVmTransport, pinned, verify_bip340};
use anyhow::{Context, anyhow, bail, ensure};
use bitcoin::{Transaction, TxOut, XOnlyPublicKey, consensus::serialize, hashes::Hash};
use charms_client::{
    NormalizedSpell,
    attestation::PublicKeyAttestation,
    pins::V16DeploymentPins,
    scrolls::{
        ScrollsSpendInput, scrolls_p2tr_script_pubkey, scrolls_signing_nonce,
        scrolls_signing_nonce_from_creating_tx, scrolls_tapscript_sighash, scrolls_witness,
    },
    tx::{Chain, Tx},
};
use charms_data::{TxId, util};
use std::collections::{BTreeMap, BTreeSet};
use teevm_core::SignatureScheme;

const SCHNORR: SignatureScheme = SignatureScheme::Schnorr_Secp256k1;

/// Maximum Scrolls `public_keys` lookups a single prove request may trigger.
pub const MAX_SCROLLS_LOOKUPS: usize = 64;

/// The pinned Scrolls module VK for `chain`.
pub fn scrolls_vk(pins: &V16DeploymentPins, chain: Chain) -> anyhow::Result<[u8; 32]> {
    match chain {
        Chain::Bitcoin => pinned(pins.scrolls_bitcoin_vk, "SCROLLS_BITCOIN_VK"),
        Chain::Litecoin => pinned(pins.scrolls_litecoin_vk, "SCROLLS_LITECOIN_VK"),
        Chain::Cardano | Chain::Dogecoin | Chain::Ethereum => {
            bail!("{} has no Scrolls Taproot outputs", chain.as_ref())
        }
    }
}

fn attested_key(attestation: &PublicKeyAttestation) -> anyhow::Result<XOnlyPublicKey> {
    let key = (attestation.key(SCHNORR))
        .ok_or_else(|| anyhow!("teeVM attested no Schnorr_Secp256k1 key"))?;
    XOnlyPublicKey::from_slice(key).context("teeVM attested an invalid x-only key")
}

/// For each `spell.tx.scrolls` output of a Bitcoin or Litecoin spell, fetches teeVM's attested
/// Scrolls key and pays its Taproot output from `coins[vout].dest`. A coinbase-hosted spell
/// keys its outputs by its `coinbase_utxo_id(height)` input.
pub async fn fill_scroll_outputs<T: TeeVmTransport>(
    transport: &T,
    pins: &V16DeploymentPins,
    spell: &mut NormalizedSpell,
    chain: Chain,
) -> anyhow::Result<Option<BTreeMap<u32, PublicKeyAttestation>>> {
    if !matches!(chain, Chain::Bitcoin | Chain::Litecoin) {
        return Ok(None);
    }
    let Some(scrolls) = spell.tx.scrolls.clone().filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    ensure!(
        scrolls.len() <= MAX_SCROLLS_LOOKUPS,
        "spell has {} Scrolls outputs, exceeding maximum {MAX_SCROLLS_LOOKUPS}",
        scrolls.len()
    );
    let vk = scrolls_vk(pins, chain)?;
    let first_input = (spell.tx.ins.as_ref().and_then(|ins| ins.first()).cloned())
        .context("a spell with Scrolls outputs must have a first input")?;
    let coins_len = spell.tx.coins.as_ref().map_or(0, Vec::len);
    let mut attestations = BTreeMap::new();
    for vout in scrolls {
        ensure!(
            (vout as usize) < coins_len,
            "tx.scrolls references output #{vout} but tx.coins only has {coins_len} entries"
        );
        let attestation = transport
            .public_keys(
                &vk,
                &scrolls_signing_nonce(&first_input, vout),
                BTreeSet::from([SCHNORR]),
            )
            .await?;
        let dest = scrolls_p2tr_script_pubkey(&attested_key(&attestation)?).to_bytes();
        if let Some(coins) = spell.tx.coins.as_mut() {
            coins[vout as usize].dest = dest;
        }
        attestations.insert(vout, attestation);
    }
    Ok(Some(attestations))
}

/// The attested key and `signing_nonce` of each input spending a Scrolls output.
pub type ScrollsInputs = BTreeMap<usize, (XOnlyPublicKey, [u8; 32])>;

/// Inputs of `tx` spending a Scrolls output, by key rather than by spell: a P2TR prevout that
/// pays the Scrolls Taproot output of the key teeVM attests for its creating transaction's
/// `signing_nonce`. The creator may be a coinbase or carry no spell. Creators missing from
/// `prev_txs_by_id`, and coinbases without a BIP34 height, are skipped.
pub async fn detect_scrolls_inputs<T: TeeVmTransport>(
    transport: &T,
    pins: &V16DeploymentPins,
    chain: Chain,
    tx: &Transaction,
    prev_txs_by_id: &BTreeMap<TxId, Tx>,
) -> anyhow::Result<ScrollsInputs> {
    ensure!(
        tx.input.len() <= MAX_SCROLLS_LOOKUPS,
        "transaction has {} inputs, exceeding maximum {MAX_SCROLLS_LOOKUPS} for Scrolls detection",
        tx.input.len()
    );
    let mut detected = BTreeMap::new();
    let mut keys_by_nonce: BTreeMap<[u8; 32], XOnlyPublicKey> = BTreeMap::new();
    for (index, tx_in) in tx.input.iter().enumerate() {
        let out_point = tx_in.previous_output;
        let Some(Ok(creating_tx)) =
            (prev_txs_by_id.get(&TxId(out_point.txid.to_byte_array()))).map(bitcoin_tx)
        else {
            continue;
        };
        let Some(prevout) = creating_tx.output.get(out_point.vout as usize) else {
            continue;
        };
        if !prevout.script_pubkey.is_p2tr() {
            continue;
        }
        let Ok(signing_nonce) = scrolls_signing_nonce_from_creating_tx(creating_tx, out_point.vout)
        else {
            continue;
        };
        let pubkey = match keys_by_nonce.get(&signing_nonce) {
            Some(&cached) => cached,
            None => {
                let attestation = transport
                    .public_keys(
                        &scrolls_vk(pins, chain)?,
                        &signing_nonce,
                        BTreeSet::from([SCHNORR]),
                    )
                    .await?;
                let key = attested_key(&attestation)?;
                keys_by_nonce.insert(signing_nonce, key);
                key
            }
        };
        if prevout.script_pubkey == scrolls_p2tr_script_pubkey(&pubkey) {
            detected.insert(index, (pubkey, signing_nonce));
        }
    }
    Ok(detected)
}

/// Has teeVM sign Scrolls input `input_index` of `spending_tx`, which carries a proven v16
/// spell, under the attested `pubkey` of `signing_nonce`, and attaches the Tapscript witness.
#[allow(clippy::too_many_arguments)]
pub async fn sign_scrolls_input<T: TeeVmTransport>(
    transport: &T,
    pins: &V16DeploymentPins,
    chain: Chain,
    spending_tx: &mut Transaction,
    input_index: usize,
    creating_tx: &Transaction,
    prevouts: &[TxOut],
    (pubkey, signing_nonce): (XOnlyPublicKey, [u8; 32]),
    spell: Option<&[u8]>,
) -> anyhow::Result<()> {
    let vk = scrolls_vk(pins, chain)?;
    ensure!(
        prevouts.get(input_index).map(|out| &out.script_pubkey)
            == Some(&scrolls_p2tr_script_pubkey(&pubkey)),
        "input {input_index} does not pay the Scrolls Taproot output of its attested key"
    );
    let sighash = scrolls_tapscript_sighash(spending_tx, input_index, prevouts, &pubkey)?;
    let input = ScrollsSpendInput {
        spending_tx: serialize(spending_tx),
        input_index: input_index as u32,
        creating_tx: serialize(creating_tx),
        prevouts: (prevouts.iter())
            .map(|out| (out.value.to_sat(), out.script_pubkey.to_bytes()))
            .collect(),
        scrolls_pubkey: pubkey.serialize(),
        spell: spell.map(ToOwned::to_owned),
    };
    let run = transport
        .run_sealed(
            &vk,
            &util::write(&input)?,
            BTreeSet::from([SCHNORR]),
            &signing_nonce,
            Some(sighash.to_vec()),
        )
        .await?;
    let signature: [u8; 64] = (run.signature(SCHNORR)?.try_into()).expect("signature_len checked");
    ensure!(
        verify_bip340(&pubkey.serialize(), &sighash, &signature),
        "the Scrolls signature of input {input_index} does not verify"
    );
    spending_tx.input[input_index].witness = scrolls_witness(&signature, &pubkey);
    Ok(())
}

fn bitcoin_tx(tx: &Tx) -> anyhow::Result<&Transaction> {
    match tx {
        Tx::Bitcoin(tx) => Ok(tx.inner()),
        Tx::Litecoin(tx) => Ok(tx.inner()),
        _ => bail!("expected a Bitcoin or Litecoin transaction"),
    }
}

/// Signs every input of `spending_tx` that [`detect_scrolls_inputs`] found.
#[allow(clippy::too_many_arguments)]
pub async fn sign_scrolls_inputs<T: TeeVmTransport>(
    transport: &T,
    pins: &V16DeploymentPins,
    chain: Chain,
    spending_tx: &mut Transaction,
    prev_txs_by_id: &BTreeMap<TxId, Tx>,
    detected: &ScrollsInputs,
    spell: Option<&[u8]>,
) -> anyhow::Result<()> {
    if detected.is_empty() {
        return Ok(());
    }
    let prevouts: Vec<TxOut> = (spending_tx.input.iter())
        .map(|tx_in| {
            let out_point = tx_in.previous_output;
            let prev = (prev_txs_by_id.get(&TxId(out_point.txid.to_byte_array())))
                .with_context(|| format!("prev_txs lacks {}", out_point.txid))?;
            (bitcoin_tx(prev)?
                .output
                .get(out_point.vout as usize)
                .cloned())
            .with_context(|| format!("{out_point} does not exist"))
        })
        .collect::<anyhow::Result<_>>()?;
    for (&index, &key) in detected {
        let txid = (spending_tx.input.get(index))
            .with_context(|| format!("input_index {index} is out of range"))?
            .previous_output
            .txid;
        let creating_tx = bitcoin_tx(&prev_txs_by_id[&TxId(txid.to_byte_array())])?.clone();
        sign_scrolls_input(
            transport,
            pins,
            chain,
            spending_tx,
            index,
            &creating_tx,
            &prevouts,
            key,
            spell,
        )
        .await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        spell::prove::test_transport::{FakeTeeVm, pins},
        tx::bitcoin_tx::tx_input,
    };
    use bitcoin::{Amount, ScriptBuf, WPubkeyHash};
    use charms_client::{
        bitcoin_tx::BitcoinTx,
        scrolls::coinbase_utxo_id,
        tx::{EnchantedTx, by_txid},
    };
    use charms_data::{NativeOutput, UtxoId};
    use hex_literal::hex;

    fn scroll_spell(first_input: UtxoId) -> NormalizedSpell {
        let mut spell = NormalizedSpell::default();
        spell.tx.ins = Some(vec![first_input]);
        spell.tx.outs = vec![Default::default(), Default::default(), Default::default()];
        spell.tx.coins = Some(vec![
            NativeOutput {
                amount: 1_000,
                dest: vec![],
                content: None,
            };
            3
        ]);
        spell.tx.scrolls = Some(BTreeSet::from([2]));
        spell
    }

    #[test]
    fn signing_nonces_match_the_v16_vectors() {
        let txid = TxId(hex!(
            "201f1e1d1c1b1a191817161514131211100f0e0d0c0b0a090807060504030201"
        ));
        assert_eq!(
            scrolls_signing_nonce(&UtxoId(txid, 1), 2),
            hex!("466f47be73d2a242a9fe0a79612941e3c0e627f0f12de6188447e0287fbfe61a")
        );
        assert_eq!(
            scrolls_signing_nonce(&coinbase_utxo_id(840_000), 2),
            hex!("8625b23fcd0597a6890e06bf889afe097283636fb46a5c763fa0c67d387aa831")
        );
    }

    #[tokio::test]
    async fn scroll_outputs_pay_the_attested_key_of_their_signing_nonce() {
        let pins = pins();
        let teevm = FakeTeeVm::new(pins.teevm_canister_id());
        let first_input = UtxoId(TxId([1; 32]), 0);
        let mut spell = scroll_spell(first_input.clone());
        let attestations = fill_scroll_outputs(&teevm, &pins, &mut spell, Chain::Bitcoin)
            .await
            .unwrap()
            .unwrap();
        let nonce = scrolls_signing_nonce(&first_input, 2);
        let key = FakeTeeVm::schnorr_keypair(&[0x52; 32], &nonce)
            .x_only_public_key()
            .0;
        let coins = spell.tx.coins.as_ref().unwrap();
        assert_eq!(coins[2].dest, scrolls_p2tr_script_pubkey(&key).to_bytes());
        assert!(coins[0].dest.is_empty() && coins[1].dest.is_empty());
        assert_eq!(attestations.keys().copied().collect::<Vec<_>>(), vec![2]);
        assert!(attestations[&2].verify_with_key(
            &crate::spell::prove::test_transport::falcon_keypair().1,
            &[0x52; 32],
            &nonce,
            pins.teevm_canister_id()
        ));
    }

    #[tokio::test]
    async fn a_coinbase_hosted_spell_keys_scroll_outputs_by_its_height() {
        let pins = pins();
        let teevm = FakeTeeVm::new(pins.teevm_canister_id());
        let coinbase = coinbase_utxo_id(840_000);
        let mut spell = scroll_spell(coinbase.clone());
        fill_scroll_outputs(&teevm, &pins, &mut spell, Chain::Litecoin)
            .await
            .unwrap()
            .unwrap();
        let calls = teevm.calls.lock().unwrap();
        assert_eq!(calls[0].1, [0x53; 32], "Litecoin uses SCROLLS_LITECOIN_VK");
        assert_eq!(calls[0].2, scrolls_signing_nonce(&coinbase, 2));
    }

    #[tokio::test]
    async fn spells_without_scroll_outputs_or_off_bitcoin_make_no_call() {
        let pins = pins();
        let teevm = FakeTeeVm::new(pins.teevm_canister_id());
        let mut spell = scroll_spell(UtxoId(TxId([1; 32]), 0));
        for chain in [Chain::Cardano, Chain::Dogecoin, Chain::Ethereum] {
            assert!(
                fill_scroll_outputs(&teevm, &pins, &mut spell, chain)
                    .await
                    .unwrap()
                    .is_none()
            );
        }
        spell.tx.scrolls = None;
        assert!(
            fill_scroll_outputs(&teevm, &pins, &mut spell, Chain::Bitcoin)
                .await
                .unwrap()
                .is_none()
        );
        assert!(teevm.calls.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn inputs_without_a_taproot_prevout_need_no_scrolls_key() {
        let teevm = FakeTeeVm::new(&[]);
        let creator = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: tx_input(&[UtxoId(TxId([1; 32]), 0)]),
            output: vec![TxOut {
                value: Amount::from_sat(1_000),
                script_pubkey: ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([2; 20])),
            }],
        };
        let creator = Tx::Bitcoin(BitcoinTx::Simple(creator));
        let spending = Transaction {
            input: tx_input(&[UtxoId(creator.tx_id(), 0), UtxoId(TxId([3; 32]), 0)]),
            output: vec![],
            ..bitcoin_tx(&creator).unwrap().clone()
        };
        let prev_txs = by_txid(&[creator]);

        let detected = detect_scrolls_inputs(
            &teevm,
            &V16DeploymentPins::default(),
            Chain::Bitcoin,
            &spending,
            &prev_txs,
        )
        .await
        .unwrap();

        assert!(detected.is_empty());
        assert!(teevm.calls.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn detect_scrolls_inputs_deduplicates_nonces_and_caps_input_count() {
        let pins = pins();
        let teevm = FakeTeeVm::new(pins.teevm_canister_id());
        let first_in = UtxoId(TxId([0x41; 32]), 0);
        let nonce = scrolls_signing_nonce(&first_in, 0);
        let key = FakeTeeVm::schnorr_keypair(&[0x52; 32], &nonce)
            .x_only_public_key()
            .0;
        let creator = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: tx_input(&[first_in]),
            output: vec![TxOut {
                value: Amount::from_sat(10_000),
                script_pubkey: scrolls_p2tr_script_pubkey(&key),
            }],
        };
        let creator = Tx::Bitcoin(BitcoinTx::Simple(creator));
        let repeated = UtxoId(creator.tx_id(), 0);
        let prev_txs = by_txid(&[creator]);

        let duplicated = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: tx_input(&[repeated.clone(), repeated.clone(), repeated]),
            output: vec![],
        };
        let detected = detect_scrolls_inputs(&teevm, &pins, Chain::Bitcoin, &duplicated, &prev_txs)
            .await
            .unwrap();
        assert_eq!(detected.len(), 3);
        assert_eq!(
            teevm.calls.lock().unwrap().len(),
            1,
            "identical signing nonces must share one public_keys call"
        );

        teevm.calls.lock().unwrap().clear();
        let oversized = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: tx_input(&vec![UtxoId(TxId([0x99; 32]), 0); MAX_SCROLLS_LOOKUPS + 1]),
            output: vec![],
        };
        let err = detect_scrolls_inputs(&teevm, &pins, Chain::Bitcoin, &oversized, &prev_txs)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("exceeding maximum"), "{err}");
        assert!(teevm.calls.lock().unwrap().is_empty());
    }

    #[test]
    fn bitcoin_and_litecoin_scrolls_vks_are_distinct_pins() {
        let pins = pins();
        assert_eq!(scrolls_vk(&pins, Chain::Bitcoin).unwrap(), [0x52; 32]);
        assert_eq!(scrolls_vk(&pins, Chain::Litecoin).unwrap(), [0x53; 32]);
        assert!(scrolls_vk(&pins, Chain::Cardano).is_err());
        assert!(scrolls_vk(&pins, Chain::Dogecoin).is_err());
        let err = scrolls_vk(&V16DeploymentPins::default(), Chain::Bitcoin).unwrap_err();
        assert_eq!(err.to_string(), "SCROLLS_BITCOIN_VK is not pinned");
    }
}

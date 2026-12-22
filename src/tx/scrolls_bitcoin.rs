//! Bitcoin, Litecoin, and Dogecoin Scrolls outputs. teeVM's Scrolls module keys each output by
//! `scrolls_signing_nonce(ins[0], vout)` and signs a spend only for a proven v16 spell: BIP-340
//! Schnorr behind Taproot on Bitcoin and Litecoin, and low-S ECDSA behind P2PKH on Dogecoin.

use crate::spell::prove::{TeeVmTransport, pinned, verify_bip340};
use anyhow::{Context, anyhow, bail, ensure};
use bitcoin::{Transaction, TxOut, consensus::serialize, hashes::Hash};
use charms_client::{
    NormalizedSpell,
    attestation::PublicKeyAttestation,
    pins::V16DeploymentPins,
    scrolls::{
        ScrollsPubkey, ScrollsSpendInput, scrolls_p2pkh_script_sig, scrolls_signing_nonce,
        scrolls_signing_nonce_from_creating_tx, scrolls_witness, verify_ecdsa_low_s,
    },
    tx::{Chain, Tx},
};
use charms_data::{TxId, util};
use std::collections::{BTreeMap, BTreeSet};
use teevm_core::SignatureScheme;

/// Maximum Scrolls `public_keys` lookups a single prove request may trigger.
pub const MAX_SCROLLS_LOOKUPS: usize = 64;

fn optional_scrolls_vk(pins: &V16DeploymentPins, chain: Chain) -> anyhow::Result<Option<[u8; 32]>> {
    match chain {
        Chain::Bitcoin => Ok(pins.scrolls_bitcoin_vk),
        Chain::Litecoin => Ok(pins.scrolls_litecoin_vk),
        Chain::Dogecoin => Ok(pins.scrolls_dogecoin_vk),
        Chain::Cardano | Chain::Ethereum => {
            bail!("{} has no Scrolls outputs", chain.as_ref())
        }
    }
}

/// The pinned Scrolls module VK for `chain`.
pub fn scrolls_vk(pins: &V16DeploymentPins, chain: Chain) -> anyhow::Result<[u8; 32]> {
    match chain {
        Chain::Bitcoin => pinned(pins.scrolls_bitcoin_vk, "SCROLLS_BITCOIN_VK"),
        Chain::Litecoin => pinned(pins.scrolls_litecoin_vk, "SCROLLS_LITECOIN_VK"),
        Chain::Dogecoin => pinned(pins.scrolls_dogecoin_vk, "SCROLLS_DOGECOIN_VK"),
        Chain::Cardano | Chain::Ethereum => {
            bail!("{} has no Scrolls outputs", chain.as_ref())
        }
    }
}

/// The Scrolls signature scheme for `chain`.
pub fn scrolls_scheme(chain: Chain) -> anyhow::Result<SignatureScheme> {
    match chain {
        Chain::Bitcoin | Chain::Litecoin => Ok(SignatureScheme::Schnorr_Secp256k1),
        Chain::Dogecoin => Ok(SignatureScheme::Ecdsa_Secp256k1),
        Chain::Cardano | Chain::Ethereum => {
            bail!("{} has no Scrolls outputs", chain.as_ref())
        }
    }
}

fn attested_key(
    attestation: &PublicKeyAttestation,
    scheme: SignatureScheme,
) -> anyhow::Result<ScrollsPubkey> {
    let key = (attestation.key(scheme))
        .ok_or_else(|| anyhow!("teeVM attested no {} key", scheme.id()))?;
    ScrollsPubkey::from_bytes(scheme, key)
        .with_context(|| format!("teeVM attested an invalid {} key", scheme.id()))
}

/// For each `spell.tx.scrolls` output of a Bitcoin, Litecoin, or Dogecoin spell, fetches teeVM's
/// attested Scrolls key and writes its locking script (`P2TR` on Bitcoin/Litecoin, `P2PKH` on
/// Dogecoin) into `coins[vout].dest`. A coinbase-hosted spell keys its outputs by its
/// `coinbase_utxo_id(height)` input.
pub async fn fill_scroll_outputs<T: TeeVmTransport>(
    transport: &T,
    pins: &V16DeploymentPins,
    spell: &mut NormalizedSpell,
    chain: Chain,
) -> anyhow::Result<Option<BTreeMap<u32, PublicKeyAttestation>>> {
    if !matches!(chain, Chain::Bitcoin | Chain::Litecoin | Chain::Dogecoin) {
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
    let scheme = scrolls_scheme(chain)?;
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
                BTreeSet::from([scheme]),
            )
            .await?;
        let dest = attested_key(&attestation, scheme)?
            .script_pubkey()
            .to_bytes();
        if let Some(coins) = spell.tx.coins.as_mut() {
            coins[vout as usize].dest = dest;
        }
        attestations.insert(vout, attestation);
    }
    Ok(Some(attestations))
}

/// The attested key and `signing_nonce` of each input spending a Scrolls output.
pub type ScrollsInputs = BTreeMap<usize, (ScrollsPubkey, [u8; 32])>;

/// Inputs of `tx` spending a Scrolls output, by key rather than by spell: a P2TR prevout
/// (Bitcoin/Litecoin) or P2PKH prevout (Dogecoin) that pays the Scrolls output of the key teeVM
/// attests for its creating transaction's `signing_nonce`. The creator may be a coinbase or carry
/// no spell. Creators missing from `prev_txs_by_id`, and coinbases without a BIP34 height, are
/// skipped.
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
    let scheme = scrolls_scheme(chain)?;
    let Some(vk) = optional_scrolls_vk(pins, chain)? else {
        return Ok(BTreeMap::new());
    };
    let mut detected = BTreeMap::new();
    let mut keys_by_nonce: BTreeMap<[u8; 32], ScrollsPubkey> = BTreeMap::new();
    for (index, tx_in) in tx.input.iter().enumerate() {
        let out_point = tx_in.previous_output;
        let Some(Ok(creating_tx)) =
            (prev_txs_by_id.get(&TxId(out_point.txid.to_byte_array()))).map(utxo_tx)
        else {
            continue;
        };
        let Some(prevout) = creating_tx.output.get(out_point.vout as usize) else {
            continue;
        };
        let is_candidate = match scheme {
            SignatureScheme::Schnorr_Secp256k1 => prevout.script_pubkey.is_p2tr(),
            SignatureScheme::Ecdsa_Secp256k1 => prevout.script_pubkey.is_p2pkh(),
            _ => false,
        };
        if !is_candidate {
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
                    .public_keys(&vk, &signing_nonce, BTreeSet::from([scheme]))
                    .await?;
                let key = attested_key(&attestation, scheme)?;
                keys_by_nonce.insert(signing_nonce, key);
                key
            }
        };
        if prevout.script_pubkey == pubkey.script_pubkey() {
            detected.insert(index, (pubkey, signing_nonce));
        }
    }
    Ok(detected)
}

/// Has teeVM sign Scrolls input `input_index` of `spending_tx`, which carries a proven v16
/// spell, under the attested `pubkey` of `signing_nonce`, and attaches the Tapscript witness
/// (Bitcoin/Litecoin) or P2PKH `scriptSig` (Dogecoin).
#[allow(clippy::too_many_arguments)]
pub async fn sign_scrolls_input<T: TeeVmTransport>(
    transport: &T,
    pins: &V16DeploymentPins,
    chain: Chain,
    spending_tx: &mut Transaction,
    input_index: usize,
    creating_tx: &Transaction,
    prevouts: &[TxOut],
    (pubkey, signing_nonce): (ScrollsPubkey, [u8; 32]),
    spell: Option<&[u8]>,
) -> anyhow::Result<()> {
    let vk = scrolls_vk(pins, chain)?;
    let expected_scheme = scrolls_scheme(chain)?;
    ensure!(
        pubkey.scheme() == expected_scheme,
        "Scrolls pubkey scheme {} does not match {} scheme {}",
        pubkey.scheme().id(),
        chain.as_ref(),
        expected_scheme.id()
    );
    ensure!(
        prevouts.get(input_index).map(|out| &out.script_pubkey) == Some(&pubkey.script_pubkey()),
        "input {input_index} does not pay the Scrolls output of its attested key"
    );
    let sighash = pubkey.sighash(spending_tx, input_index, prevouts)?;
    let input = ScrollsSpendInput {
        spending_tx: serialize(spending_tx),
        input_index: input_index as u32,
        creating_tx: serialize(creating_tx),
        prevouts: (prevouts.iter())
            .map(|out| (out.value.to_sat(), out.script_pubkey.to_bytes()))
            .collect(),
        scrolls_pubkey: pubkey.to_bytes(),
        spell: spell.map(ToOwned::to_owned),
    };
    let run = transport
        .run_sealed(
            &vk,
            &util::write(&input)?,
            BTreeSet::from([pubkey.scheme()]),
            &signing_nonce,
            Some(sighash.to_vec()),
        )
        .await?;
    let signature: [u8; 64] = (run.signature(pubkey.scheme())?.try_into())
        .expect("signature_len checked");
    match pubkey {
        ScrollsPubkey::Schnorr(pk) => {
            ensure!(
                verify_bip340(&pk.serialize(), &sighash, &signature),
                "the Scrolls signature of input {input_index} does not verify"
            );
            spending_tx.input[input_index].witness = scrolls_witness(&signature, &pk);
        }
        ScrollsPubkey::Ecdsa(pk) => {
            ensure!(
                verify_ecdsa_low_s(&pk, &sighash, &signature),
                "the Scrolls signature of input {input_index} does not verify"
            );
            spending_tx.input[input_index].script_sig = scrolls_p2pkh_script_sig(&signature, &pk)?;
            spending_tx.input[input_index].witness.clear();
        }
    }
    Ok(())
}

fn utxo_tx(tx: &Tx) -> anyhow::Result<&Transaction> {
    match tx {
        Tx::Bitcoin(tx) => Ok(tx.inner()),
        Tx::Litecoin(tx) => Ok(tx.inner()),
        Tx::Dogecoin(tx) => Ok(tx.inner()),
        _ => bail!("expected a Bitcoin, Litecoin, or Dogecoin transaction"),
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
            (utxo_tx(prev)?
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
        let creating_tx = utxo_tx(&prev_txs_by_id[&TxId(txid.to_byte_array())])?.clone();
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
        spell::prove::{
            SealedRun,
            test_transport::{FakeTeeVm, pins},
        },
        tx::bitcoin_tx::tx_input,
    };
    use bitcoin::{
        Amount, PubkeyHash, ScriptBuf, ScriptHash, WPubkeyHash, script::Instruction,
        secp256k1::ecdsa,
    };
    use charms_client::{
        bitcoin_tx::{BitcoinTx, DogecoinTx},
        scrolls::{
            SCROLLS_P2PKH_INPUT_WEIGHT_UNITS, coinbase_utxo_id, scrolls_p2pkh_script_pubkey,
            scrolls_p2pkh_sighash, scrolls_p2tr_script_pubkey,
        },
        tx::{EnchantedTx, by_txid},
    };
    use charms_data::{NativeOutput, UtxoId};
    use hex_literal::hex;
    use std::sync::Mutex;

    struct RecordingTransport {
        inner: FakeTeeVm,
        public_key_schemes: Mutex<Vec<BTreeSet<SignatureScheme>>>,
        run_schemes: Mutex<Vec<BTreeSet<SignatureScheme>>>,
    }

    impl RecordingTransport {
        fn new(canister_id: &[u8]) -> Self {
            Self {
                inner: FakeTeeVm::new(canister_id),
                public_key_schemes: Mutex::new(Vec::new()),
                run_schemes: Mutex::new(Vec::new()),
            }
        }
    }

    impl TeeVmTransport for RecordingTransport {
        async fn public_keys(
            &self,
            vk: &[u8; 32],
            signing_nonce: &[u8; 32],
            schemes: BTreeSet<SignatureScheme>,
        ) -> anyhow::Result<PublicKeyAttestation> {
            self.public_key_schemes.lock().unwrap().push(schemes.clone());
            self.inner.public_keys(vk, signing_nonce, schemes).await
        }

        async fn run_sealed(
            &self,
            vk: &[u8; 32],
            private_input: &[u8],
            schemes: BTreeSet<SignatureScheme>,
            signing_nonce: &[u8; 32],
            committed: Option<Vec<u8>>,
        ) -> anyhow::Result<SealedRun> {
            self.run_schemes.lock().unwrap().push(schemes.clone());
            self.inner
                .run_sealed(vk, private_input, schemes, signing_nonce, committed)
                .await
        }
    }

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
    async fn dogecoin_scroll_outputs_request_ecdsa_and_write_p2pkh() {
        let pins = pins();
        let teevm = RecordingTransport::new(pins.teevm_canister_id());
        let first_input = UtxoId(TxId([0x1a; 32]), 1);
        let mut spell = scroll_spell(first_input.clone());
        let attestations = fill_scroll_outputs(&teevm, &pins, &mut spell, Chain::Dogecoin)
            .await
            .unwrap()
            .unwrap();
        let nonce = scrolls_signing_nonce(&first_input, 2);
        let key = FakeTeeVm::ecdsa_pubkey(&[0x58; 32], &nonce);
        let expected_spk = scrolls_p2pkh_script_pubkey(&key);
        assert_eq!(expected_spk.len(), 25);
        assert!(expected_spk.is_p2pkh());
        let coins = spell.tx.coins.as_ref().unwrap();
        assert_eq!(coins[2].dest, expected_spk.to_bytes());
        assert!(coins[0].dest.is_empty() && coins[1].dest.is_empty());
        assert_eq!(
            *teevm.public_key_schemes.lock().unwrap(),
            vec![BTreeSet::from([SignatureScheme::Ecdsa_Secp256k1])]
        );
        assert!(attestations[&2].verify_with_key(
            &crate::spell::prove::test_transport::falcon_keypair().1,
            &[0x58; 32],
            &nonce,
            pins.teevm_canister_id()
        ));

        let coinbase = coinbase_utxo_id(5_000_000);
        let mut cb_spell = scroll_spell(coinbase.clone());
        let cb_attestations = fill_scroll_outputs(&teevm, &pins, &mut cb_spell, Chain::Dogecoin)
            .await
            .unwrap()
            .unwrap();
        let cb_nonce = scrolls_signing_nonce(&coinbase, 2);
        let cb_key = FakeTeeVm::ecdsa_pubkey(&[0x58; 32], &cb_nonce);
        assert_eq!(
            cb_spell.tx.coins.as_ref().unwrap()[2].dest,
            scrolls_p2pkh_script_pubkey(&cb_key).to_bytes()
        );
        assert!(cb_attestations[&2].verify_with_key(
            &crate::spell::prove::test_transport::falcon_keypair().1,
            &[0x58; 32],
            &cb_nonce,
            pins.teevm_canister_id()
        ));
    }

    #[tokio::test]
    async fn spells_without_scroll_outputs_or_off_utxo_chains_make_no_call() {
        let pins = pins();
        let teevm = FakeTeeVm::new(pins.teevm_canister_id());
        let mut spell = scroll_spell(UtxoId(TxId([1; 32]), 0));
        for chain in [Chain::Cardano, Chain::Ethereum] {
            assert!(
                fill_scroll_outputs(&teevm, &pins, &mut spell, chain)
                    .await
                    .unwrap()
                    .is_none()
            );
        }
        spell.tx.scrolls = None;
        for chain in [Chain::Bitcoin, Chain::Litecoin, Chain::Dogecoin] {
            assert!(
                fill_scroll_outputs(&teevm, &pins, &mut spell, chain)
                    .await
                    .unwrap()
                    .is_none()
            );
        }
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
            ..utxo_tx(&creator).unwrap().clone()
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
    async fn dogecoin_detect_scrolls_inputs_skips_non_p2pkh_dedups_and_caps() {
        let pins = pins();
        let teevm = RecordingTransport::new(pins.teevm_canister_id());
        let p2tr_key = FakeTeeVm::schnorr_keypair(&[0x52; 32], &[0x11; 32])
            .x_only_public_key()
            .0;
        let non_p2pkh_creator = Tx::Dogecoin(DogecoinTx::Simple(Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: tx_input(&[UtxoId(TxId([0x21; 32]), 0)]),
            output: vec![
                TxOut {
                    value: Amount::from_sat(5_000_000),
                    script_pubkey: ScriptBuf::new_p2sh(&ScriptHash::from_byte_array([0x31; 20])),
                },
                TxOut {
                    value: Amount::from_sat(5_000_000),
                    script_pubkey: scrolls_p2tr_script_pubkey(&p2tr_key),
                },
                TxOut {
                    value: Amount::from_sat(5_000_000),
                    script_pubkey: ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([0x32; 20])),
                },
            ],
        }));
        let non_p2pkh_spending = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: tx_input(&[
                UtxoId(non_p2pkh_creator.tx_id(), 0),
                UtxoId(non_p2pkh_creator.tx_id(), 1),
                UtxoId(non_p2pkh_creator.tx_id(), 2),
            ]),
            output: vec![],
        };
        let detected = detect_scrolls_inputs(
            &teevm,
            &V16DeploymentPins::default(),
            Chain::Dogecoin,
            &non_p2pkh_spending,
            &by_txid(&[non_p2pkh_creator]),
        )
        .await
        .unwrap();
        assert!(detected.is_empty());
        assert!(teevm.inner.calls.lock().unwrap().is_empty());

        let first_in = UtxoId(TxId([0x41; 32]), 0);
        let nonce = scrolls_signing_nonce(&first_in, 0);
        let scrolls_key = FakeTeeVm::ecdsa_pubkey(&[0x58; 32], &nonce);
        let scrolls_creator = Tx::Dogecoin(DogecoinTx::Simple(Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: tx_input(&[first_in]),
            output: vec![TxOut {
                value: Amount::from_sat(10_000_000),
                script_pubkey: scrolls_p2pkh_script_pubkey(&scrolls_key),
            }],
        }));
        let user_creator = Tx::Dogecoin(DogecoinTx::Simple(Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: tx_input(&[UtxoId(TxId([0x42; 32]), 0)]),
            output: vec![TxOut {
                value: Amount::from_sat(10_000_000),
                script_pubkey: ScriptBuf::new_p2pkh(&PubkeyHash::from_byte_array([0x77; 20])),
            }],
        }));
        let scrolls_utxo = UtxoId(scrolls_creator.tx_id(), 0);
        let user_utxo = UtxoId(user_creator.tx_id(), 0);
        let prev_txs = by_txid(&[scrolls_creator, user_creator]);

        let spending = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: tx_input(&[scrolls_utxo.clone(), user_utxo, scrolls_utxo]),
            output: vec![],
        };
        let detected =
            detect_scrolls_inputs(&teevm, &pins, Chain::Dogecoin, &spending, &prev_txs)
                .await
                .unwrap();
        assert_eq!(detected.len(), 2);
        assert_eq!(detected[&0], (ScrollsPubkey::Ecdsa(scrolls_key), nonce));
        assert_eq!(detected[&2], (ScrollsPubkey::Ecdsa(scrolls_key), nonce));
        assert!(!detected.contains_key(&1));
        assert_eq!(
            teevm.inner.calls.lock().unwrap().len(),
            2,
            "identical Scrolls nonces share one public_keys call; user P2PKH makes one"
        );
        assert!(
            teevm
                .public_key_schemes
                .lock()
                .unwrap()
                .iter()
                .all(|s| *s == BTreeSet::from([SignatureScheme::Ecdsa_Secp256k1]))
        );

        teevm.inner.calls.lock().unwrap().clear();
        let oversized = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: tx_input(&vec![UtxoId(TxId([0x99; 32]), 0); MAX_SCROLLS_LOOKUPS + 1]),
            output: vec![],
        };
        let err = detect_scrolls_inputs(&teevm, &pins, Chain::Dogecoin, &oversized, &prev_txs)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("exceeding maximum"), "{err}");
        assert!(teevm.inner.calls.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn dogecoin_sign_scrolls_input_populates_strict_der_p2pkh_script_sig() {
        let pins = pins();
        let teevm = RecordingTransport::new(pins.teevm_canister_id());
        let first_in = UtxoId(TxId([0x61; 32]), 2);
        let nonce = scrolls_signing_nonce(&first_in, 0);
        let pk = FakeTeeVm::ecdsa_pubkey(&[0x58; 32], &nonce);
        let spk = scrolls_p2pkh_script_pubkey(&pk);
        let creating_tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: tx_input(&[first_in]),
            output: vec![TxOut {
                value: Amount::from_sat(20_000_000),
                script_pubkey: spk.clone(),
            }],
        };
        let prevouts = vec![creating_tx.output[0].clone()];
        let mut spending_tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: tx_input(&[UtxoId(
                TxId(creating_tx.compute_txid().to_byte_array()),
                0,
            )]),
            output: vec![TxOut {
                value: Amount::from_sat(19_000_000),
                script_pubkey: ScriptBuf::new_p2pkh(&PubkeyHash::from_byte_array([0x12; 20])),
            }],
        };
        let expected_sighash = scrolls_p2pkh_sighash(&spending_tx, 0, &spk).unwrap();

        sign_scrolls_input(
            &teevm,
            &pins,
            Chain::Dogecoin,
            &mut spending_tx,
            0,
            &creating_tx,
            &prevouts,
            (ScrollsPubkey::Ecdsa(pk), nonce),
            Some(b"spell-cbor"),
        )
        .await
        .unwrap();

        assert_eq!(
            *teevm.run_schemes.lock().unwrap(),
            vec![BTreeSet::from([SignatureScheme::Ecdsa_Secp256k1])]
        );
        let calls = teevm.inner.calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, "run");
        assert_eq!(calls[0].1, [0x58; 32]);
        assert_eq!(calls[0].2, nonce);
        assert_eq!(calls[0].3, Some(expected_sighash.to_vec()));

        let tx_in = &spending_tx.input[0];
        assert!(tx_in.witness.is_empty());
        assert!(tx_in.script_sig.len() <= (SCROLLS_P2PKH_INPUT_WEIGHT_UNITS / 4) as usize);
        let mut instrs = tx_in.script_sig.instructions();
        let sig_push = match instrs.next().unwrap().unwrap() {
            Instruction::PushBytes(bytes) => bytes.as_bytes().to_vec(),
            other => panic!("expected signature push, got {other:?}"),
        };
        let pk_push = match instrs.next().unwrap().unwrap() {
            Instruction::PushBytes(bytes) => bytes.as_bytes().to_vec(),
            other => panic!("expected pubkey push, got {other:?}"),
        };
        assert!(instrs.next().is_none());
        assert_eq!(pk_push, pk.to_bytes());
        assert_eq!(*sig_push.last().unwrap(), 0x01);
        let der = &sig_push[..sig_push.len() - 1];
        let parsed = ecdsa::Signature::from_der(der).unwrap();
        let compact = parsed.serialize_compact();
        assert!(verify_ecdsa_low_s(&pk, &expected_sighash, &compact));
        assert_eq!(
            tx_in.script_sig,
            scrolls_p2pkh_script_sig(&compact, &pk).unwrap()
        );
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
    fn bitcoin_litecoin_and_dogecoin_scrolls_vks_are_distinct_pins() {
        let pins = pins();
        assert_eq!(scrolls_vk(&pins, Chain::Bitcoin).unwrap(), [0x52; 32]);
        assert_eq!(scrolls_vk(&pins, Chain::Litecoin).unwrap(), [0x53; 32]);
        assert_eq!(scrolls_vk(&pins, Chain::Dogecoin).unwrap(), [0x58; 32]);
        assert!(scrolls_vk(&pins, Chain::Cardano).is_err());
        assert!(scrolls_vk(&pins, Chain::Ethereum).is_err());
        assert_eq!(
            scrolls_scheme(Chain::Bitcoin).unwrap(),
            SignatureScheme::Schnorr_Secp256k1
        );
        assert_eq!(
            scrolls_scheme(Chain::Litecoin).unwrap(),
            SignatureScheme::Schnorr_Secp256k1
        );
        assert_eq!(
            scrolls_scheme(Chain::Dogecoin).unwrap(),
            SignatureScheme::Ecdsa_Secp256k1
        );
        assert!(scrolls_scheme(Chain::Cardano).is_err());
        assert!(scrolls_scheme(Chain::Ethereum).is_err());
        let err = scrolls_vk(&V16DeploymentPins::default(), Chain::Bitcoin).unwrap_err();
        assert_eq!(err.to_string(), "SCROLLS_BITCOIN_VK is not pinned");
        let err = scrolls_vk(&V16DeploymentPins::default(), Chain::Dogecoin).unwrap_err();
        assert_eq!(err.to_string(), "SCROLLS_DOGECOIN_VK is not pinned");
    }

    #[tokio::test]
    async fn detect_scrolls_inputs_skips_when_scrolls_vk_is_unpinned() {
        let teevm = FakeTeeVm::new(&[]);
        let p2pkh = ScriptBuf::new_p2pkh(&bitcoin::PubkeyHash::from_byte_array([0x11; 20]));
        let creator = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: tx_input(&[UtxoId(TxId([0x21; 32]), 0)]),
            output: vec![TxOut {
                value: Amount::from_sat(10_000_000),
                script_pubkey: p2pkh,
            }],
        };
        let creator = Tx::Dogecoin(charms_client::bitcoin_tx::DogecoinTx::Simple(creator));
        let spending = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: tx_input(&[UtxoId(creator.tx_id(), 0)]),
            output: vec![],
        };
        let prev_txs = by_txid(&[creator]);

        let mut pins = pins();
        pins.scrolls_dogecoin_vk = None;
        let detected =
            detect_scrolls_inputs(&teevm, &pins, Chain::Dogecoin, &spending, &prev_txs)
                .await
                .unwrap();
        assert!(detected.is_empty());
        assert!(teevm.calls.lock().unwrap().is_empty());
    }
}

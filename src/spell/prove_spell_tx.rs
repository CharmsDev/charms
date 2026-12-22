//! Proves a [`ProveRequest`] on teeVM and builds the hosting chain's transaction.

use super::{
    prove::{TeeVmSpellProver, TeeVmTransport, clear_inputs_and_coins},
    request::ProveRequest,
    validate::{ensure_hosted_tx_builds, validate_prove_request, validate_request_structure},
};
use crate::tx::{
    bitcoin_tx,
    cardano_tx::{self, V16Cardano},
    scrolls_bitcoin,
};
use anyhow::anyhow;
use charms_client::{
    NormalizedSpell, SpellProverInput, attested_pins,
    bitcoin_tx::{BitcoinTx, DogecoinTx, LitecoinTx},
    cardano_tx::CardanoTx,
    ethereum_tx::{hosting_chain, record_with_proof},
    scrolls::is_coinbase_hosted_spell,
    tx::{Chain, Tx, by_txid},
};
use charms_data::{AppInput, util};
use cml_chain::address::Address;

/// Validates a [`ProveRequest`], proves it on teeVM, and builds the chain transactions.
pub struct ProveSpellTxImpl<T> {
    /// Spell prover that talks to teeVM.
    pub prover: TeeVmSpellProver<T>,
}

impl<T: TeeVmTransport> ProveSpellTxImpl<T> {
    /// A prover that uses `prover` for teeVM calls.
    pub fn new(prover: TeeVmSpellProver<T>) -> Self {
        Self { prover }
    }

    /// Validates `prove_request`, proves the spell, and returns the unsigned chain transactions.
    #[tracing::instrument(level = "info", skip_all)]
    pub async fn prove_spell_tx(&self, mut prove_request: ProveRequest) -> anyhow::Result<Vec<Tx>> {
        let prover = &self.prover;
        let spell_vk = prover.spell_vk()?;
        validate_request_structure(&mut prove_request, &prover.verification_pins())?;
        let attestation = prover
            .v16_pubkey_attestation(&prove_request.prev_txs)
            .await?;
        let pins = attested_pins(&prover.verification_pins(), &spell_vk, attestation.as_ref())?;
        validate_prove_request(&mut prove_request, &spell_vk, &pins, 0)?;

        let scrolls_inputs = match prove_request.chain {
            chain @ (Chain::Bitcoin | Chain::Litecoin | Chain::Dogecoin) => {
                let prev_txs_by_id = by_txid(&prove_request.prev_txs);
                let detected = scrolls_bitcoin::detect_scrolls_inputs(
                    &prover.transport,
                    &prover.pins,
                    chain,
                    &hosted_inputs(&prove_request.spell),
                    &prev_txs_by_id,
                )
                .await?;
                if !detected.is_empty() && !is_coinbase_hosted_spell(&prove_request.spell) {
                    ensure_hosted_tx_builds(
                        chain,
                        &prove_request.spell,
                        &prove_request.change_address,
                        &prev_txs_by_id,
                        prove_request.fee_rate,
                        detected.len(),
                    )?;
                }
                detected
            }
            Chain::Cardano | Chain::Ethereum => Default::default(),
        };

        let ProveRequest {
            spell: mut norm_spell,
            app_private_inputs,
            tx_ins_beamed_source_utxos,
            binaries,
            app_signatures,
            prev_txs,
            change_address,
            fee_rate,
            chain,
            collateral_utxo,
        } = prove_request;
        let prev_txs_by_id = by_txid(&prev_txs);
        let app_input = (!binaries.is_empty()).then(|| AppInput {
            app_binaries: binaries,
            app_private_inputs,
            app_signatures,
        });
        let mut input = SpellProverInput {
            self_spell_vk: spell_vk,
            prev_txs,
            spell: Default::default(),
            tx_ins_beamed_source_utxos,
            app_input,
            v16_pubkey_attestation: attestation,
            scroll_attestations: None,
            scroll_chain: None,
        };

        match chain {
            Chain::Bitcoin | Chain::Litecoin | Chain::Dogecoin => {
                input.scroll_attestations = scrolls_bitcoin::fill_scroll_outputs(
                    &prover.transport,
                    &prover.pins,
                    &mut norm_spell,
                    chain,
                )
                .await?;
                input.scroll_chain = is_coinbase_hosted_spell(&norm_spell).then_some(chain);
                input.spell = norm_spell.clone();
                let proof = prover.prove(input).await?;
                let spell_data = util::write(&(clear_inputs_and_coins(norm_spell.clone()), proof))?;
                let tx = bitcoin_tx::make_transaction(
                    chain,
                    &norm_spell,
                    &change_address,
                    &prev_txs_by_id,
                    &spell_data,
                    fee_rate,
                    scrolls_inputs.len(),
                )?;
                let mut inner = match &tx {
                    Tx::Bitcoin(tx) => tx.inner().clone(),
                    Tx::Litecoin(tx) => tx.inner().clone(),
                    Tx::Dogecoin(tx) => tx.inner().clone(),
                    _ => unreachable!(
                        "make_transaction builds Bitcoin, Litecoin, and Dogecoin transactions"
                    ),
                };
                scrolls_bitcoin::sign_scrolls_inputs(
                    &prover.transport,
                    &prover.pins,
                    chain,
                    &mut inner,
                    &prev_txs_by_id,
                    &scrolls_inputs,
                    Some(spell_data.as_slice()),
                )
                .await?;
                Ok(vec![match chain {
                    Chain::Bitcoin => {
                        Tx::Bitcoin(BitcoinTx::extended(inner, Some(spell_data), None))
                    }
                    Chain::Litecoin => {
                        Tx::Litecoin(LitecoinTx::extended(inner, Some(spell_data), None))
                    }
                    Chain::Dogecoin => {
                        Tx::Dogecoin(DogecoinTx::extended(inner, Some(spell_data), None))
                    }
                    _ => unreachable!(),
                }])
            }
            Chain::Cardano => {
                let v16 = V16Cardano::from_pins(&prover.pins)?;
                cardano_tx::fill_v16_coin_contents(&mut norm_spell, v16.v16_cardano_script)?;
                let plan =
                    cardano_tx::plan_v16(&norm_spell, &prev_txs_by_id, v16.v16_cardano_script)?;
                let change_address = Address::from_bech32(&change_address)
                    .map_err(|e| anyhow!("invalid Cardano change address: {e}"))?
                    .to_raw_bytes()
                    .to_vec();
                let build = |datum| {
                    cardano_tx::from_v16_spell(
                        &norm_spell,
                        &plan,
                        datum,
                        &prev_txs_by_id,
                        &change_address,
                        collateral_utxo.as_ref(),
                        &v16,
                    )
                };
                if plan.plain_transfer {
                    return Ok(vec![Tx::Cardano(CardanoTx::Simple(build(None)?))]);
                }
                input.spell = norm_spell.clone();
                let proof = prover.prove(input).await?;
                let tx = build(Some(cardano_tx::v16_datum(&norm_spell, &proof)?))?;
                let signed = cardano_tx::sign_cardano_tx(
                    &prover.transport,
                    &prover.pins,
                    &tx,
                    &prev_txs_by_id,
                )
                .await?;
                Ok(vec![Tx::Cardano(CardanoTx::Simple(signed))])
            }
            Chain::Ethereum => {
                let (chain_id, charms) = hosting_chain(&norm_spell, &input.prev_txs)?;
                input.spell = norm_spell.clone();
                let falcon_proof = prover.prove(input).await?;
                let schnorr = prover
                    .sign_eth_proof(chain_id, charms, &norm_spell, &falcon_proof)
                    .await?;
                let proof = [schnorr.as_slice(), &falcon_proof].concat();
                let record = record_with_proof(&norm_spell, proof, chain_id, charms, spell_vk)?;
                Ok(vec![Tx::Ethereum(record)])
            }
        }
    }
}

fn hosted_inputs(spell: &NormalizedSpell) -> bitcoin::Transaction {
    bitcoin::Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: bitcoin_tx::tx_input(spell.tx.ins.as_deref().unwrap_or_default()),
        output: vec![],
    }
}

/// Whether `err` came from a teeVM call rather than from the request.
pub fn is_teevm_failure(err: &anyhow::Error) -> bool {
    err.chain()
        .any(|cause| cause.to_string() == super::prove::TEEVM_CALL_FAILED)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::spell::prove::{
        test_transport::{FakeTeeVm, pins, prover},
        verify_bip340,
    };
    use crate::tx::bitcoin_tx::{
        CHANGE_OUTPUT_WEIGHT_UNITS, KEY_PATH_WITNESS_WEIGHT_UNITS, LEGACY_P2PKH_INPUT_WEIGHT_UNITS,
        prevout,
    };
    use bitcoin::{
        Amount, CompressedPublicKey, FeeRate, Network, OutPoint, PubkeyHash, ScriptBuf, TxIn,
        TxOut, Txid, WPubkeyHash, Weight, Witness,
        hashes::Hash,
        script::{Builder, Instruction},
        secp256k1::{Keypair, Message, Secp256k1, SecretKey, ecdsa},
    };
    use charms_client::{
        NormalizedCharms, NormalizedSpell, VerificationPins,
        bitcoin_tx::{DogecoinTx, spell_commitment_op_return},
        ethereum_tx::{EthereumTx, PlaceholderRequest, eth_verifier_digest, plan_placeholder},
        is_correct_with_pins, plain_cardano_prev_txids,
        scrolls::{
            SCROLLS_P2PKH_INPUT_WEIGHT_UNITS, SCROLLS_WITNESS_WEIGHT_UNITS, coinbase_utxo_id,
            scrolls_p2pkh_script_pubkey, scrolls_p2pkh_script_sig, scrolls_p2pkh_sighash,
            scrolls_p2tr_script_pubkey, scrolls_signing_nonce, scrolls_tapscript_sighash,
            verify_ecdsa_low_s,
        },
        tx::{EnchantedTx, to_serialized_pv},
    };
    use charms_data::{
        App, AppSignature, B32, Data, NativeOutput, TOKEN, TxId, UtxoId, VersionedApp,
    };
    use charms_client::attestation::FALCON_1024_SIG_LEN;
    use cml_chain::{
        Value,
        address::EnterpriseAddress,
        assets::MultiAsset,
        certs::Credential,
        crypto::{Ed25519KeyHash, TransactionHash},
        transaction::{
            Transaction as CardanoTransaction, TransactionBody, TransactionInput,
            TransactionOutput, TransactionWitnessSet,
        },
    };
    use sha2::{Digest, Sha256};
    use std::collections::{BTreeMap, BTreeSet};

    const SPELL_VK: [u8; 32] = [0x51; 32];

    pub(crate) fn request(spell: NormalizedSpell, prev_txs: Vec<Tx>, chain: Chain) -> ProveRequest {
        ProveRequest {
            spell,
            app_private_inputs: Default::default(),
            tx_ins_beamed_source_utxos: Default::default(),
            binaries: Default::default(),
            app_signatures: Default::default(),
            prev_txs,
            change_address: "addr".to_string(),
            fee_rate: 1.0,
            chain,
            collateral_utxo: None,
        }
    }

    pub(crate) fn prove_spell_tx() -> ProveSpellTxImpl<FakeTeeVm> {
        ProveSpellTxImpl::new(prover())
    }

    /// teeVM may have been asked for public keys, but ran nothing.
    fn assert_never_ran(prove_spell_tx: &ProveSpellTxImpl<FakeTeeVm>) {
        let calls = prove_spell_tx.prover.transport.calls.lock().unwrap();
        assert!(calls.iter().all(|call| call.0 != "run"), "{calls:?}");
    }

    #[tokio::test]
    async fn ethereum_history_does_not_reach_the_prover() {
        let record = EthereumTx {
            chain_id: 1,
            charms: [3; 20],
            anchor: Some([1; 32]),
            spell: Vec::new(),
            proof: Vec::new(),
            spell_vk: None,
            caller: None,
            salt: None,
            finality: None,
            input_sources: Vec::new(),
        };
        let expected = format!(
            "Ethereum previous transaction {} is not final and did not \
             create an input or reference of an Ethereum-hosted spell",
            record.tx_id()
        );
        let prove_spell_tx = prove_spell_tx();
        let err = prove_spell_tx
            .prove_spell_tx(request(
                NormalizedSpell::default(),
                vec![Tx::Ethereum(record)],
                Chain::Cardano,
            ))
            .await
            .unwrap_err();
        assert_eq!(err.to_string(), expected);
        assert_never_ran(&prove_spell_tx);
    }

    /// A spell spending an Ethereum placeholder record's output 0 into one Ethereum output.
    pub(crate) fn ethereum_hosted(amount: u64) -> (NormalizedSpell, Vec<Tx>) {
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
        let plan = plan_placeholder(
            &carried,
            &PlaceholderRequest {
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
            dest: vec![1; 20],
            content: None,
        }]);
        (spell, vec![Tx::Ethereum(plan.record)])
    }

    #[tokio::test]
    async fn an_ethereum_hosted_spell_does_not_reach_a_cardano_prover() {
        let (spell, prev_txs) = ethereum_hosted(0);
        let prove_spell_tx = prove_spell_tx();
        let err = prove_spell_tx
            .prove_spell_tx(request(spell, prev_txs, Chain::Cardano))
            .await
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "spell is hosted on ethereum but the requested chain is cardano"
        );
        assert_never_ran(&prove_spell_tx);
    }

    #[tokio::test]
    async fn a_bad_ethereum_output_does_not_reach_the_prover() {
        let (spell, prev_txs) = ethereum_hosted(1);
        let prove_spell_tx = prove_spell_tx();
        let err = prove_spell_tx
            .prove_spell_tx(request(spell, prev_txs, Chain::Ethereum))
            .await
            .unwrap_err();
        assert_eq!(err.to_string(), "coins[0].amount must be 0");
        assert_never_ran(&prove_spell_tx);
    }

    fn p2wpkh(byte: u8) -> ScriptBuf {
        ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([byte; 20]))
    }

    #[tokio::test]
    async fn a_bitcoin_spell_with_a_scrolls_output_is_proven_built_and_verifies() {
        let prev = Tx::Bitcoin(BitcoinTx::Simple(bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![TxIn::default()],
            output: vec![TxOut {
                value: Amount::from_sat(100_000),
                script_pubkey: p2wpkh(1),
            }],
        }));
        let first_input = UtxoId(prev.tx_id(), 0);
        let mut spell = NormalizedSpell::default();
        spell.tx.ins = Some(vec![first_input.clone()]);
        spell.tx.outs = vec![NormalizedCharms::new(); 2];
        spell.tx.coins = Some(vec![
            NativeOutput {
                amount: 40_000,
                dest: p2wpkh(2).to_bytes(),
                content: None,
            },
            NativeOutput {
                amount: 20_000,
                dest: Vec::new(),
                content: None,
            },
        ]);
        spell.tx.scrolls = Some(BTreeSet::from([1]));
        let mut request = request(spell, vec![prev], Chain::Bitcoin);
        request.change_address = bitcoin::Address::from_script(&p2wpkh(3), Network::Regtest)
            .unwrap()
            .to_string();
        request.fee_rate = 2.0;

        let txs = prove_spell_tx().prove_spell_tx(request).await.unwrap();

        let [Tx::Bitcoin(tx)] = txs.as_slice() else {
            panic!("one Bitcoin transaction: {txs:?}");
        };
        assert!(matches!(
            tx,
            BitcoinTx::Extended {
                spell: Some(_),
                finality: None,
                ..
            }
        ));
        let outputs = &tx.inner().output;
        assert_eq!(outputs.len(), 4, "coins, then the spell, then change");
        assert_eq!(outputs[0].script_pubkey, p2wpkh(2));
        let scroll_key =
            FakeTeeVm::schnorr_keypair(&[0x52; 32], &scrolls_signing_nonce(&first_input, 1))
                .x_only_public_key()
                .0;
        assert_eq!(
            outputs[1].script_pubkey,
            scrolls_p2tr_script_pubkey(&scroll_key)
        );
        assert!(outputs[2].script_pubkey.is_op_return());
        assert_eq!(outputs[2].script_pubkey.len(), 39);
        assert_eq!(
            outputs[2].script_pubkey,
            spell_commitment_op_return(tx.spell_bytes().unwrap())
        );
        assert_eq!(outputs[3].script_pubkey, p2wpkh(3));
        let verified = Tx::Bitcoin(tx.clone())
            .extract_and_verify_spell_with_pins(
                &SPELL_VK,
                &VerificationPins::from_deployment_pins(&pins()),
            )
            .unwrap();
        assert_eq!(verified.tx.ins, Some(vec![first_input]));
        assert_eq!(verified.tx.scrolls, Some(BTreeSet::from([1])));
    }

    #[tokio::test]
    async fn an_ethereum_proof_is_the_eth_verifier_schnorr_then_the_falcon_proof() {
        let (spell, prev_txs) = ethereum_hosted(0);

        let txs = prove_spell_tx()
            .prove_spell_tx(request(spell, prev_txs, Chain::Ethereum))
            .await
            .unwrap();

        let [Tx::Ethereum(record)] = txs.as_slice() else {
            panic!("one Ethereum record: {txs:?}");
        };
        assert_eq!(record.proof.len(), 64 + FALCON_1024_SIG_LEN);
        assert_eq!(record.proof.len(), 1344);
        let (schnorr, falcon) = record.proof.split_at(64);
        let proven = record.decode().unwrap();
        let digest = eth_verifier_digest(
            record.chain_id,
            &record.charms,
            &to_serialized_pv(16, &SPELL_VK, &proven),
            falcon,
        );
        let eth_verifier = pins().eth_verifier_pubkey.unwrap();
        assert!(verify_bip340(
            &eth_verifier,
            &digest,
            schnorr.try_into().unwrap()
        ));
        Tx::Ethereum(record.clone())
            .extract_and_verify_spell_with_pins(
                &SPELL_VK,
                &VerificationPins::from_deployment_pins(&pins()),
            )
            .unwrap();
    }

    #[test]
    fn teevm_failures_are_told_apart_from_bad_requests() {
        let teevm = anyhow!("canister rejected").context(crate::spell::prove::TEEVM_CALL_FAILED);
        assert!(is_teevm_failure(&teevm.context("proving")));
        assert!(!is_teevm_failure(&anyhow!("coins[0].amount must be 0")));
    }

    fn scrolls_key(signing_nonce: &[u8; 32]) -> bitcoin::XOnlyPublicKey {
        FakeTeeVm::schnorr_keypair(&[0x52; 32], signing_nonce)
            .x_only_public_key()
            .0
    }

    fn bitcoin_tx(input: TxIn, output: TxOut) -> Tx {
        Tx::Bitcoin(BitcoinTx::Simple(bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![input],
            output: vec![output],
        }))
    }

    fn spending(txid: [u8; 32], vout: u32) -> TxIn {
        TxIn {
            previous_output: OutPoint::new(Txid::from_byte_array(txid), vout),
            ..Default::default()
        }
    }

    /// A user's Taproot output whose key is not a Scrolls key.
    fn user_p2tr() -> Tx {
        let secp = Secp256k1::new();
        let key = Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[0x21; 32]).unwrap());
        let script_pubkey = ScriptBuf::new_p2tr(&secp, key.x_only_public_key().0, None);
        bitcoin_tx(
            spending([0x22; 32], 0),
            TxOut {
                value: Amount::from_sat(30_000),
                script_pubkey,
            },
        )
    }

    /// Proves a spell spending output 0 of each of `prev_txs` into one coin, and checks the
    /// fee covers a Scrolls witness for each of the first `scrolls` inputs and a key-path
    /// witness for the rest.
    async fn spend_bitcoin_outputs(
        prev_txs: Vec<Tx>,
        scrolls: usize,
    ) -> (
        bitcoin::Transaction,
        Vec<TxOut>,
        ProveSpellTxImpl<FakeTeeVm>,
    ) {
        let ins: Vec<UtxoId> = prev_txs.iter().map(|tx| UtxoId(tx.tx_id(), 0)).collect();
        let prevouts: Vec<TxOut> = (prev_txs.iter())
            .map(|tx| prevout(tx, 0).unwrap().clone())
            .collect();
        let mut spell = NormalizedSpell::default();
        spell.tx.ins = Some(ins.clone());
        spell.tx.outs = vec![NormalizedCharms::new()];
        spell.tx.coins = Some(vec![NativeOutput {
            amount: 10_000,
            dest: p2wpkh(2).to_bytes(),
            content: None,
        }]);
        let mut request = request(spell, prev_txs, Chain::Bitcoin);
        request.change_address = bitcoin::Address::from_script(&p2wpkh(3), Network::Regtest)
            .unwrap()
            .to_string();
        request.fee_rate = 2.0;
        let prove_spell_tx = prove_spell_tx();

        let txs = prove_spell_tx.prove_spell_tx(request).await.unwrap();

        let [Tx::Bitcoin(tx)] = txs.as_slice() else {
            panic!("one Bitcoin transaction: {txs:?}");
        };
        assert!(matches!(
            tx,
            BitcoinTx::Extended {
                spell: Some(_),
                finality: None,
                ..
            }
        ));
        assert_eq!(tx.inner().output[1].script_pubkey.len(), 39);
        assert_eq!(
            tx.inner().output[1].script_pubkey,
            spell_commitment_op_return(tx.spell_bytes().unwrap())
        );
        Tx::Bitcoin(tx.clone())
            .extract_and_verify_spell_with_pins(
                &SPELL_VK,
                &VerificationPins::from_deployment_pins(&pins()),
            )
            .unwrap();
        let tx = tx.inner().clone();
        assert_eq!(tx.output.last().unwrap().script_pubkey, p2wpkh(3));
        let mut unsigned = tx.clone();
        unsigned.output.pop();
        unsigned
            .input
            .iter_mut()
            .for_each(|input| input.witness = Witness::new());
        let witnesses = SCROLLS_WITNESS_WEIGHT_UNITS * scrolls as u64
            + KEY_PATH_WITNESS_WEIGHT_UNITS * (ins.len() - scrolls) as u64;
        let reserved = unsigned.weight() + Weight::from_wu(witnesses + CHANGE_OUTPUT_WEIGHT_UNITS);
        let fee = FeeRate::from_sat_per_kwu(500).fee_wu(reserved).unwrap();
        let paid: Amount = prevouts.iter().map(|out| out.value).sum::<Amount>()
            - tx.output.iter().map(|out| out.value).sum::<Amount>();
        assert_eq!(paid, fee);
        (tx, prevouts, prove_spell_tx)
    }

    /// The Scrolls witness of input 0 is a valid Tapscript spend by `key`, and teeVM was asked
    /// to sign under `signing_nonce`.
    fn assert_scrolls_signed(
        tx: &bitcoin::Transaction,
        prevouts: &[TxOut],
        key: &bitcoin::XOnlyPublicKey,
        signing_nonce: &[u8; 32],
        prove_spell_tx: &ProveSpellTxImpl<FakeTeeVm>,
    ) {
        let witness = &tx.input[0].witness;
        assert_eq!(witness.size() as u64, SCROLLS_WITNESS_WEIGHT_UNITS);
        let sighash = scrolls_tapscript_sighash(tx, 0, prevouts, key).unwrap();
        let signature: [u8; 64] = witness.nth(0).unwrap().try_into().unwrap();
        assert!(verify_bip340(&key.serialize(), &sighash, &signature));
        let calls = prove_spell_tx.prover.transport.calls.lock().unwrap();
        let scrolls_runs: Vec<_> = (calls.iter())
            .filter(|call| call.0 == "run" && call.1 == [0x52; 32])
            .collect();
        assert_eq!(scrolls_runs.len(), 1, "{calls:?}");
        assert_eq!(&scrolls_runs[0].2, signing_nonce);
        assert_eq!(scrolls_runs[0].3, Some(sighash.to_vec()));
    }

    #[tokio::test]
    async fn a_scrolls_output_of_a_spell_less_coinbase_is_detected_fee_estimated_and_signed() {
        let signing_nonce = scrolls_signing_nonce(&coinbase_utxo_id(840_000), 0);
        let key = scrolls_key(&signing_nonce);
        let coinbase = bitcoin_tx(
            TxIn {
                previous_output: OutPoint::null(),
                script_sig: Builder::new().push_int(840_000).into_script(),
                ..Default::default()
            },
            TxOut {
                value: Amount::from_sat(50_000),
                script_pubkey: scrolls_p2tr_script_pubkey(&key),
            },
        );

        let (tx, prevouts, prove_spell_tx) =
            spend_bitcoin_outputs(vec![coinbase, user_p2tr()], 1).await;

        assert_scrolls_signed(&tx, &prevouts, &key, &signing_nonce, &prove_spell_tx);
        assert!(
            tx.input[1].witness.is_empty(),
            "the user signs their own input"
        );
    }

    #[tokio::test]
    async fn a_scrolls_output_of_a_plain_transaction_is_detected_fee_estimated_and_signed() {
        let signing_nonce = scrolls_signing_nonce(&UtxoId(TxId([9; 32]), 3), 0);
        let key = scrolls_key(&signing_nonce);
        let creator = bitcoin_tx(
            spending([9; 32], 3),
            TxOut {
                value: Amount::from_sat(50_000),
                script_pubkey: scrolls_p2tr_script_pubkey(&key),
            },
        );

        let (tx, prevouts, prove_spell_tx) = spend_bitcoin_outputs(vec![creator], 1).await;

        assert_scrolls_signed(&tx, &prevouts, &key, &signing_nonce, &prove_spell_tx);
    }

    #[tokio::test]
    async fn a_user_taproot_input_is_not_taken_for_a_scrolls_input() {
        let (tx, _, prove_spell_tx) = spend_bitcoin_outputs(vec![user_p2tr()], 0).await;

        assert!(tx.input[0].witness.is_empty());
        let calls = prove_spell_tx.prover.transport.calls.lock().unwrap();
        assert!(
            calls
                .iter()
                .all(|call| !(call.0 == "run" && call.1 == [0x52; 32])),
            "{calls:?}"
        );
    }

    const ADA: u64 = 1_000_000;

    /// A Wasm module whose `_start` accepts every transaction and whose `__app_version` returns
    /// `version`.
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

    /// A versioned `TOKEN` app keyed by the BIP-340 secret `[seed; 32]`, and its binary at
    /// `version` signed by that key.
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

    fn key_address(byte: u8) -> Address {
        EnterpriseAddress::new(0, Credential::new_pub_key(Ed25519KeyHash::from([byte; 28])))
            .to_address()
    }

    fn ada_funding(seed: u8, lovelace: u64) -> Tx {
        let input = TransactionInput::new(TransactionHash::from([seed; 32]), 0);
        let value = Value::new(lovelace, MultiAsset::new());
        let output = TransactionOutput::new(key_address(seed), value, None, None);
        let body = TransactionBody::new(vec![input].into(), vec![output], 200_000);
        let tx = CardanoTransaction::new(body, TransactionWitnessSet::new(), true, None);
        Tx::Cardano(CardanoTx::Simple(tx))
    }

    /// Spends `ins` into one output holding `amount` of `app`, declaring `version`.
    fn token_request(
        app: &App,
        version: Option<&VersionedApp>,
        ins: &[&Tx],
        amount: u64,
        app_input: Option<&AppInput>,
    ) -> ProveRequest {
        let mut spell = NormalizedSpell::default();
        spell.app_public_inputs.insert(app.clone(), Data::empty());
        if let Some(version) = version {
            spell.versioned_apps.insert(app.vk.clone(), version.clone());
        }
        spell.tx.ins = Some(ins.iter().map(|tx| UtxoId(tx.tx_id(), 0)).collect());
        spell.tx.outs = vec![NormalizedCharms::from([(0, Data::from(&amount))])];
        spell.tx.coins = Some(vec![NativeOutput {
            amount: 2 * ADA,
            dest: key_address(9).to_raw_bytes(),
            content: None,
        }]);
        let prev_txs = ins.iter().map(|tx| (*tx).clone()).collect();
        let mut request = request(spell, prev_txs, Chain::Cardano);
        request.change_address = key_address(8).to_bech32(None).unwrap();
        request.collateral_utxo = Some(UtxoId(TxId([0x77; 32]), 0));
        if let Some(app_input) = app_input {
            request.binaries = app_input.app_binaries.clone();
            request.app_signatures = app_input.app_signatures.clone();
        }
        request
    }

    async fn prove_one(prove_spell_tx: &ProveSpellTxImpl<FakeTeeVm>, request: ProveRequest) -> Tx {
        let txs = prove_spell_tx.prove_spell_tx(request).await.unwrap();
        let [tx] = txs.try_into().unwrap();
        tx
    }

    fn runs(prove_spell_tx: &ProveSpellTxImpl<FakeTeeVm>) -> usize {
        let calls = prove_spell_tx.prover.transport.calls.lock().unwrap();
        calls.iter().filter(|call| call.0 == "run").count()
    }

    #[tokio::test]
    async fn a_versioned_cardano_token_moved_plainly_can_be_burned() {
        let (app, version, app_input) = signed_token(0x33, 1);
        let pins = VerificationPins::from_deployment_pins(&pins());
        let prove_spell_tx = prove_spell_tx();

        let funding = ada_funding(1, 20 * ADA);
        let mint = token_request(&app, Some(&version), &[&funding], 1000, Some(&app_input));
        let minted = prove_one(&prove_spell_tx, mint).await;
        minted
            .extract_and_verify_spell_with_pins(&SPELL_VK, &pins)
            .unwrap();

        let runs_before_transfer = runs(&prove_spell_tx);
        let fees = ada_funding(2, 10 * ADA);
        let transfer = token_request(&app, None, &[&minted, &fees], 1000, None);
        let plain = prove_one(&prove_spell_tx, transfer).await;
        assert_eq!(
            runs(&prove_spell_tx),
            runs_before_transfer,
            "nothing to prove"
        );
        let Tx::Cardano(CardanoTx::Simple(plain_tx)) = &plain else {
            panic!("a Cardano transaction: {plain:?}");
        };
        assert!(
            plain_tx
                .body
                .outputs
                .iter()
                .all(|out| out.datum().is_none())
        );
        assert!(plain_tx.body.required_signers.is_none());
        assert_eq!(
            plain_cardano_prev_txids(&[plain.clone()], &SPELL_VK, &pins),
            BTreeSet::from([plain.tx_id()])
        );

        let fees = ada_funding(3, 20 * ADA);
        let burn = token_request(
            &app,
            Some(&version),
            &[&plain, &fees],
            600,
            Some(&app_input),
        );
        let burned = prove_one(&prove_spell_tx, burn).await;

        let proven = burned
            .extract_and_verify_spell_with_pins(&SPELL_VK, &pins)
            .unwrap();
        let input = SpellProverInput {
            self_spell_vk: SPELL_VK,
            prev_txs: vec![plain, fees],
            spell: proven,
            tx_ins_beamed_source_utxos: BTreeMap::new(),
            app_input: Some(app_input),
            v16_pubkey_attestation: None,
            scroll_attestations: None,
            scroll_chain: None,
        };
        assert!(is_correct_with_pins(&input, &pins).unwrap());
    }

    #[tokio::test]
    async fn duplicate_or_oversized_taproot_inputs_make_zero_teevm_calls() {
        let prove_spell_tx = prove_spell_tx();
        let first_in = UtxoId(TxId([0x71; 32]), 0);
        let nonce = scrolls_signing_nonce(&first_in, 0);
        let key = FakeTeeVm::schnorr_keypair(&[0x52; 32], &nonce)
            .x_only_public_key()
            .0;
        let creator = bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: bitcoin::OutPoint {
                    txid: bitcoin::Txid::from_byte_array(first_in.0.0),
                    vout: first_in.1,
                },
                ..Default::default()
            }],
            output: vec![TxOut {
                value: Amount::from_sat(100_000),
                script_pubkey: scrolls_p2tr_script_pubkey(&key),
            }],
        };
        let prev = Tx::Bitcoin(BitcoinTx::Simple(creator));
        let repeated = UtxoId(prev.tx_id(), 0);
        let change_spk = ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([0x11; 20]));
        let change_addr = bitcoin::Address::from_script(&change_spk, Network::Bitcoin)
            .unwrap()
            .to_string();

        let mut dup_spell = NormalizedSpell::default();
        dup_spell.tx.ins = Some(vec![repeated.clone(); 10]);
        dup_spell.tx.outs = vec![Default::default()];
        dup_spell.tx.coins = Some(vec![NativeOutput {
            amount: 1_000,
            dest: change_spk.to_bytes(),
            content: None,
        }]);
        let mut dup_req = request(dup_spell, vec![prev.clone()], Chain::Bitcoin);
        dup_req.change_address = change_addr.clone();
        let err = prove_spell_tx.prove_spell_tx(dup_req).await.unwrap_err();
        assert!(err.to_string().contains("duplicate"), "{err}");
        assert!(
            prove_spell_tx
                .prover
                .transport
                .calls
                .lock()
                .unwrap()
                .is_empty(),
            "duplicate inputs must be rejected before calling teeVM"
        );

        let mut big_spell = NormalizedSpell::default();
        big_spell.tx.ins = Some(
            (0..=scrolls_bitcoin::MAX_SCROLLS_LOOKUPS as u32)
                .map(|i| UtxoId(prev.tx_id(), i))
                .collect(),
        );
        big_spell.tx.outs = vec![Default::default()];
        big_spell.tx.coins = Some(vec![NativeOutput {
            amount: 1_000,
            dest: change_spk.to_bytes(),
            content: None,
        }]);
        let mut big_req = request(big_spell, vec![prev], Chain::Bitcoin);
        big_req.change_address = change_addr;
        let err = prove_spell_tx.prove_spell_tx(big_req).await.unwrap_err();
        assert!(err.to_string().contains("exceeding maximum"), "{err}");
        assert!(
            prove_spell_tx
                .prover
                .transport
                .calls
                .lock()
                .unwrap()
                .is_empty(),
            "oversized inputs must be rejected before calling teeVM"
        );
    }

    #[tokio::test]
    async fn a_dogecoin_spell_is_proven_built_without_scrolls_and_verifies() {
        let p2pkh_in = ScriptBuf::new_p2pkh(&PubkeyHash::from_byte_array([0x11; 20]));
        let p2pkh_out = ScriptBuf::new_p2pkh(&PubkeyHash::from_byte_array([0x22; 20]));
        let mut change_payload = vec![30u8];
        change_payload.extend_from_slice(&[0x33; 20]);
        let change_addr = base58ck::encode_check(&change_payload);

        let prev = Tx::Dogecoin(DogecoinTx::Simple(bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![TxIn::default()],
            output: vec![TxOut {
                value: Amount::from_sat(10_000_000),
                script_pubkey: p2pkh_in,
            }],
        }));
        let first_input = UtxoId(prev.tx_id(), 0);
        let mut spell = NormalizedSpell::default();
        spell.tx.ins = Some(vec![first_input.clone()]);
        spell.tx.outs = vec![NormalizedCharms::new()];
        spell.tx.coins = Some(vec![NativeOutput {
            amount: 4_000_000,
            dest: p2pkh_out.to_bytes(),
            content: None,
        }]);
        let mut req = request(spell, vec![prev], Chain::Dogecoin);
        req.change_address = change_addr;
        req.fee_rate = 1.0;

        let txs = prove_spell_tx().prove_spell_tx(req).await.unwrap();
        let [Tx::Dogecoin(tx)] = txs.as_slice() else {
            panic!("one Dogecoin transaction: {txs:?}");
        };
        assert!(matches!(
            tx,
            DogecoinTx::Extended {
                spell: Some(_),
                finality: None,
                ..
            }
        ));
        let outputs = &tx.inner().output;
        assert_eq!(outputs.len(), 3, "coin, then the spell, then change");
        assert_eq!(outputs[0].script_pubkey, p2pkh_out);
        assert!(outputs[1].script_pubkey.is_op_return());
        assert_eq!(outputs[1].script_pubkey.len(), 39);
        assert_eq!(
            outputs[1].script_pubkey,
            spell_commitment_op_return(tx.spell_bytes().unwrap())
        );
        let verified = Tx::Dogecoin(tx.clone())
            .extract_and_verify_spell_with_pins(
                &SPELL_VK,
                &VerificationPins::from_deployment_pins(&pins()),
            )
            .unwrap();
        assert_eq!(verified.tx.ins, Some(vec![first_input]));
    }

    fn doge_p2pkh(byte: u8) -> ScriptBuf {
        ScriptBuf::new_p2pkh(&PubkeyHash::from_byte_array([byte; 20]))
    }

    fn doge_change_address(byte: u8) -> String {
        let mut payload = vec![30u8];
        payload.extend_from_slice(&[byte; 20]);
        base58ck::encode_check(&payload)
    }

    fn dogecoin_tx(input: TxIn, output: TxOut) -> Tx {
        Tx::Dogecoin(DogecoinTx::Simple(bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![input],
            output: vec![output],
        }))
    }

    fn assert_dogecoin_scrolls_signed(
        tx: &bitcoin::Transaction,
        input_index: usize,
        key: &CompressedPublicKey,
        signing_nonce: &[u8; 32],
        prove_spell_tx: &ProveSpellTxImpl<FakeTeeVm>,
    ) {
        let tx_in = &tx.input[input_index];
        assert!(tx_in.witness.is_empty());
        assert!(tx_in.script_sig.len() <= (SCROLLS_P2PKH_INPUT_WEIGHT_UNITS / 4) as usize);
        let spk = scrolls_p2pkh_script_pubkey(key);
        let sighash = scrolls_p2pkh_sighash(tx, input_index, &spk).unwrap();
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
        assert_eq!(pk_push, key.to_bytes());
        assert_eq!(*sig_push.last().unwrap(), 0x01);
        let compact = ecdsa::Signature::from_der(&sig_push[..sig_push.len() - 1])
            .unwrap()
            .serialize_compact();
        assert!(verify_ecdsa_low_s(key, &sighash, &compact));
        assert_eq!(
            tx_in.script_sig,
            scrolls_p2pkh_script_sig(&compact, key).unwrap()
        );

        let calls = prove_spell_tx.prover.transport.calls.lock().unwrap();
        let scrolls_runs: Vec<_> = (calls.iter())
            .filter(|call| call.0 == "run" && call.1 == [0x58; 32])
            .collect();
        assert_eq!(scrolls_runs.len(), 1, "{calls:?}");
        assert_eq!(&scrolls_runs[0].2, signing_nonce);
        assert_eq!(scrolls_runs[0].3, Some(sighash.to_vec()));
    }

    async fn spend_dogecoin_outputs(
        prev_txs: Vec<Tx>,
        vouts: &[u32],
        scrolls: usize,
    ) -> (bitcoin::Transaction, ProveSpellTxImpl<FakeTeeVm>) {
        let ins: Vec<UtxoId> = prev_txs
            .iter()
            .zip(vouts)
            .map(|(tx, &vout)| UtxoId(tx.tx_id(), vout))
            .collect();
        let prevouts: Vec<TxOut> = prev_txs
            .iter()
            .zip(vouts)
            .map(|(tx, &vout)| prevout(tx, vout).unwrap().clone())
            .collect();
        let mut spell = NormalizedSpell::default();
        spell.tx.ins = Some(ins.clone());
        spell.tx.outs = vec![NormalizedCharms::new()];
        spell.tx.coins = Some(vec![NativeOutput {
            amount: 5_000_000,
            dest: doge_p2pkh(0x22).to_bytes(),
            content: None,
        }]);
        let mut req = request(spell, prev_txs, Chain::Dogecoin);
        req.change_address = doge_change_address(0x33);
        req.fee_rate = 10.0;
        let prover = prove_spell_tx();

        let txs = prover.prove_spell_tx(req).await.unwrap();
        let [Tx::Dogecoin(tx)] = txs.as_slice() else {
            panic!("one Dogecoin transaction: {txs:?}");
        };
        assert!(matches!(
            tx,
            DogecoinTx::Extended {
                spell: Some(_),
                finality: None,
                ..
            }
        ));
        assert_eq!(tx.inner().output[1].script_pubkey.len(), 39);
        assert_eq!(
            tx.inner().output[1].script_pubkey,
            spell_commitment_op_return(tx.spell_bytes().unwrap())
        );
        Tx::Dogecoin(tx.clone())
            .extract_and_verify_spell_with_pins(
                &SPELL_VK,
                &VerificationPins::from_deployment_pins(&pins()),
            )
            .unwrap();
        let inner = tx.inner().clone();
        assert_eq!(inner.output.last().unwrap().script_pubkey, doge_p2pkh(0x33));
        let mut unsigned = inner.clone();
        unsigned.output.pop();
        unsigned.input.iter_mut().for_each(|input| {
            input.script_sig = ScriptBuf::new();
            input.witness = Witness::new();
        });
        let sig_weight = SCROLLS_P2PKH_INPUT_WEIGHT_UNITS * scrolls as u64
            + LEGACY_P2PKH_INPUT_WEIGHT_UNITS * (ins.len() - scrolls) as u64;
        let reserved = unsigned.weight() + Weight::from_wu(sig_weight + CHANGE_OUTPUT_WEIGHT_UNITS);
        let fee = FeeRate::from_sat_per_kwu(2_500).fee_wu(reserved).unwrap();
        let paid: Amount = prevouts.iter().map(|out| out.value).sum::<Amount>()
            - inner.output.iter().map(|out| out.value).sum::<Amount>();
        assert_eq!(paid, fee);
        (inner, prover)
    }

    #[tokio::test]
    async fn a_dogecoin_spell_with_a_scrolls_output_is_proven_built_and_verifies() {
        let prev = dogecoin_tx(
            spending([0x11; 32], 0),
            TxOut {
                value: Amount::from_sat(30_000_000),
                script_pubkey: doge_p2pkh(0x11),
            },
        );
        let first_input = UtxoId(prev.tx_id(), 0);
        let mut spell = NormalizedSpell::default();
        spell.tx.ins = Some(vec![first_input.clone()]);
        spell.tx.outs = vec![NormalizedCharms::new(); 2];
        spell.tx.coins = Some(vec![
            NativeOutput {
                amount: 10_000_000,
                dest: doge_p2pkh(0x22).to_bytes(),
                content: None,
            },
            NativeOutput {
                amount: 12_000_000,
                dest: Vec::new(),
                content: None,
            },
        ]);
        spell.tx.scrolls = Some(BTreeSet::from([1]));
        let mut req = request(spell, vec![prev], Chain::Dogecoin);
        req.change_address = doge_change_address(0x33);
        req.fee_rate = 10.0;

        let txs = prove_spell_tx().prove_spell_tx(req).await.unwrap();
        let [Tx::Dogecoin(tx)] = txs.as_slice() else {
            panic!("one Dogecoin transaction: {txs:?}");
        };
        let outputs = &tx.inner().output;
        assert_eq!(outputs.len(), 4, "coins, then the spell, then change");
        assert_eq!(outputs[0].script_pubkey, doge_p2pkh(0x22));
        let scroll_nonce = scrolls_signing_nonce(&first_input, 1);
        let scroll_key = FakeTeeVm::ecdsa_pubkey(&[0x58; 32], &scroll_nonce);
        assert_eq!(
            outputs[1].script_pubkey,
            scrolls_p2pkh_script_pubkey(&scroll_key)
        );
        assert_eq!(outputs[1].script_pubkey.len(), 25);
        assert!(outputs[1].script_pubkey.is_p2pkh());
        assert_eq!(
            outputs[2].script_pubkey,
            spell_commitment_op_return(tx.spell_bytes().unwrap())
        );
        assert_eq!(outputs[3].script_pubkey, doge_p2pkh(0x33));

        let verified = Tx::Dogecoin(tx.clone())
            .extract_and_verify_spell_with_pins(
                &SPELL_VK,
                &VerificationPins::from_deployment_pins(&pins()),
            )
            .unwrap();
        assert_eq!(verified.tx.ins, Some(vec![first_input]));
        assert_eq!(verified.tx.scrolls, Some(BTreeSet::from([1])));
    }

    #[tokio::test]
    async fn dogecoin_spell_created_and_coinbase_scrolls_outputs_are_detected_and_signed() {
        let funding = dogecoin_tx(
            spending([0x41; 32], 0),
            TxOut {
                value: Amount::from_sat(30_000_000),
                script_pubkey: doge_p2pkh(0x41),
            },
        );
        let first_input = UtxoId(funding.tx_id(), 0);
        let mut create_spell = NormalizedSpell::default();
        create_spell.tx.ins = Some(vec![first_input.clone()]);
        create_spell.tx.outs = vec![NormalizedCharms::new(); 2];
        create_spell.tx.coins = Some(vec![
            NativeOutput {
                amount: 5_000_000,
                dest: doge_p2pkh(0x42).to_bytes(),
                content: None,
            },
            NativeOutput {
                amount: 15_000_000,
                dest: Vec::new(),
                content: None,
            },
        ]);
        create_spell.tx.scrolls = Some(BTreeSet::from([1]));
        let mut create_req = request(create_spell, vec![funding], Chain::Dogecoin);
        create_req.change_address = doge_change_address(0x43);
        create_req.fee_rate = 10.0;
        let created = prove_one(&prove_spell_tx(), create_req).await;

        let user_funding = dogecoin_tx(
            spending([0x44; 32], 0),
            TxOut {
                value: Amount::from_sat(10_000_000),
                script_pubkey: doge_p2pkh(0x44),
            },
        );
        let spell_nonce = scrolls_signing_nonce(&first_input, 1);
        let spell_key = FakeTeeVm::ecdsa_pubkey(&[0x58; 32], &spell_nonce);

        let (spent_tx, prover) =
            spend_dogecoin_outputs(vec![created, user_funding.clone()], &[1, 0], 1).await;
        assert_dogecoin_scrolls_signed(&spent_tx, 0, &spell_key, &spell_nonce, &prover);
        assert!(
            spent_tx.input[1].script_sig.is_empty() && spent_tx.input[1].witness.is_empty(),
            "the user signs their own P2PKH input"
        );

        let cb_nonce = scrolls_signing_nonce(&coinbase_utxo_id(5_200_000), 0);
        let cb_key = FakeTeeVm::ecdsa_pubkey(&[0x58; 32], &cb_nonce);
        let coinbase = dogecoin_tx(
            TxIn {
                previous_output: OutPoint::null(),
                script_sig: Builder::new().push_int(5_200_000).into_script(),
                ..Default::default()
            },
            TxOut {
                value: Amount::from_sat(20_000_000),
                script_pubkey: scrolls_p2pkh_script_pubkey(&cb_key),
            },
        );
        let (cb_spent_tx, cb_prover) =
            spend_dogecoin_outputs(vec![coinbase, user_funding], &[0, 0], 1).await;
        assert_dogecoin_scrolls_signed(&cb_spent_tx, 0, &cb_key, &cb_nonce, &cb_prover);
        assert!(
            cb_spent_tx.input[1].script_sig.is_empty() && cb_spent_tx.input[1].witness.is_empty(),
            "the user signs their own P2PKH input"
        );
    }

    #[tokio::test]
    async fn a_user_p2pkh_input_on_dogecoin_is_not_signed_by_scrolls() {
        let user_funding = dogecoin_tx(
            spending([0x45; 32], 0),
            TxOut {
                value: Amount::from_sat(20_000_000),
                script_pubkey: doge_p2pkh(0x45),
            },
        );
        let (tx, prover) = spend_dogecoin_outputs(vec![user_funding], &[0], 0).await;

        assert!(tx.input[0].script_sig.is_empty());
        assert!(tx.input[0].witness.is_empty());
        let calls = prover.prover.transport.calls.lock().unwrap();
        assert!(
            calls
                .iter()
                .all(|call| !(call.0 == "run" && call.1 == [0x58; 32])),
            "{calls:?}"
        );
    }

    #[tokio::test]
    async fn ordinary_dogecoin_spell_proves_when_scrolls_vk_is_unpinned() {
        let mut pins = pins();
        pins.scrolls_dogecoin_vk = None;
        let prover = ProveSpellTxImpl::new(
            TeeVmSpellProver::new(FakeTeeVm::new(pins.teevm_canister_id()), pins.clone())
                .with_test_attestation_key(
                    crate::spell::prove::test_transport::falcon_keypair()
                        .1
                        .clone(),
                ),
        );

        let user_funding = dogecoin_tx(
            spending([0x46; 32], 0),
            TxOut {
                value: Amount::from_sat(20_000_000),
                script_pubkey: doge_p2pkh(0x46),
            },
        );
        let first_input = UtxoId(user_funding.tx_id(), 0);
        let mut spell = NormalizedSpell::default();
        spell.tx.ins = Some(vec![first_input.clone()]);
        spell.tx.outs = vec![NormalizedCharms::new()];
        spell.tx.coins = Some(vec![NativeOutput {
            amount: 5_000_000,
            dest: doge_p2pkh(0x47).to_bytes(),
            content: None,
        }]);
        let mut req = request(spell.clone(), vec![user_funding.clone()], Chain::Dogecoin);
        req.change_address = doge_change_address(0x48);
        req.fee_rate = 1.0;

        let txs = prover.prove_spell_tx(req).await.unwrap();
        let [Tx::Dogecoin(tx)] = txs.as_slice() else {
            panic!("one Dogecoin transaction: {txs:?}");
        };
        assert!(tx.inner().input[0].script_sig.is_empty());
        assert!(
            prover
                .prover
                .transport
                .calls
                .lock()
                .unwrap()
                .iter()
                .all(|call| call.0 != "public_keys")
        );

        spell.tx.scrolls = Some(BTreeSet::from([0]));
        spell.tx.coins.as_mut().unwrap()[0].dest.clear();
        let mut scroll_req = request(spell, vec![user_funding], Chain::Dogecoin);
        scroll_req.change_address = doge_change_address(0x48);
        scroll_req.fee_rate = 1.0;
        let err = prover.prove_spell_tx(scroll_req).await.unwrap_err();
        assert_eq!(err.to_string(), "SCROLLS_DOGECOIN_VK is not pinned");
    }
}

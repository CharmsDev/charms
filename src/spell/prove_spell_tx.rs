//! Proves a [`ProveRequest`] on teeVM and builds the hosting chain's transaction.

use super::{
    prove::{TeeVmSpellProver, TeeVmTransport, clear_inputs_and_coins},
    request::ProveRequest,
    validate::validate_prove_request,
};
use crate::tx::{
    bitcoin_tx,
    cardano_tx::{self, V16Cardano},
    scrolls_bitcoin,
};
use anyhow::anyhow;
use charms_client::{
    SpellProverInput, attested_pins,
    bitcoin_tx::{BitcoinTx, LitecoinTx},
    cardano_tx::CardanoTx,
    ethereum_tx::{hosting_chain, record_with_proof},
    scrolls::is_coinbase_hosted_spell,
    tx::{Chain, Tx, by_txid},
};
use charms_data::{AppInput, util};
use cml_chain::address::Address;

pub struct ProveSpellTxImpl<T> {
    pub prover: TeeVmSpellProver<T>,
}

impl<T: TeeVmTransport> ProveSpellTxImpl<T> {
    pub fn new(prover: TeeVmSpellProver<T>) -> Self {
        Self { prover }
    }

    #[tracing::instrument(level = "info", skip_all)]
    pub async fn prove_spell_tx(&self, mut prove_request: ProveRequest) -> anyhow::Result<Vec<Tx>> {
        let prover = &self.prover;
        let spell_vk = prover.spell_vk()?;
        let attestation = prover
            .v16_pubkey_attestation(&prove_request.prev_txs)
            .await?;
        let pins = attested_pins(&prover.verification_pins(), &spell_vk, attestation.as_ref())?;
        validate_prove_request(&mut prove_request, &spell_vk, &pins)?;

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
            Chain::Bitcoin | Chain::Litecoin => {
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
                )?;
                let mut inner = match &tx {
                    Tx::Bitcoin(tx) => tx.inner().clone(),
                    Tx::Litecoin(tx) => tx.inner().clone(),
                    _ => unreachable!("make_transaction builds Bitcoin and Litecoin transactions"),
                };
                scrolls_bitcoin::sign_scrolls_inputs(
                    &prover.transport,
                    &prover.pins,
                    chain,
                    &mut inner,
                    &prev_txs_by_id,
                )
                .await?;
                Ok(vec![match chain {
                    Chain::Bitcoin => Tx::Bitcoin(BitcoinTx::Simple(inner)),
                    _ => Tx::Litecoin(LitecoinTx::new(inner).into()),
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

/// Whether `err` came from a teeVM call rather than from the request.
pub fn is_teevm_failure(err: &anyhow::Error) -> bool {
    err.chain()
        .any(|cause| cause.to_string() == super::prove::TEEVM_CALL_FAILED)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::spell::prove::{
        test_transport::{FakeTeeVm, pins, prover},
        verify_bip340,
    };
    use bitcoin::{Amount, Network, ScriptBuf, TxIn, TxOut, WPubkeyHash, hashes::Hash};
    use charms_client::{
        NormalizedCharms, NormalizedSpell, VerificationPins,
        ethereum_tx::{EthereumTx, PlaceholderRequest, eth_verifier_digest, plan_placeholder},
        scrolls::{scrolls_p2tr_script_pubkey, scrolls_signing_nonce},
        tx::{EnchantedTx, to_serialized_pv},
    };
    use charms_data::{NativeOutput, UtxoId};
    use charms_teevm::crypto::FALCON_1024_SIG_LEN;
    use std::collections::BTreeSet;

    const SPELL_VK: [u8; 32] = [0x51; 32];

    fn request(spell: NormalizedSpell, prev_txs: Vec<Tx>, chain: Chain) -> ProveRequest {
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

    fn prove_spell_tx() -> ProveSpellTxImpl<FakeTeeVm> {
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
            signature: None,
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

    fn ethereum_hosted(amount: u64) -> (NormalizedSpell, Vec<Tx>) {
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
}

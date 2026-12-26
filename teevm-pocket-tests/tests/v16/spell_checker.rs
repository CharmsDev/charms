//! AE1 and AE2: `SPELL_VK` proofs, and which previous proofs the spell checker admits.

use std::collections::BTreeMap;

use charms_client::{
    SpellProverInput, is_correct_with_pins,
    tx::{Chain, EnchantedTx, Tx, to_serialized_pv},
};
use teevm_core::verify_stdout;

use crate::{
    fixtures::*,
    flows::{Proven, flows, prover_input},
    world::{FALCON, World, assert_refused_because, outcome, world},
};

fn verifies(w: &World, tx: Tx) -> anyhow::Result<charms_client::NormalizedSpell> {
    tx.extract_and_verify_spell_with_pins(&w.spell_vk, &w.verification)
}

#[test]
fn a_v16_proof_verifies_on_bitcoin_and_the_same_bytes_verify_on_litecoin() {
    let f = flows();
    let w = world();
    let bitcoin: [&Proven; 5] = [
        &f.beam_source,
        &f.kitchen_sink,
        &f.transfer,
        &f.bitcoin_spend.proven,
        &f.metadata.proven,
    ];
    for proven in bitcoin {
        let public_values = to_serialized_pv(16, &w.spell_vk, Chain::Bitcoin, &proven.input.spell);
        assert!(verify_stdout(FALCON, w.falcon_pubkey(), &public_values, &proven.proof));
        assert_eq!(verifies(w, btc(proven.tx.clone())).unwrap(), proven.input.spell);
        assert!(
            verifies(w, ltc(proven.tx.clone())).is_err(),
            "a Bitcoin proof must not verify as Litecoin"
        );
    }
    for proven in [&f.litecoin_creation, &f.litecoin_spend.proven] {
        assert_eq!(verifies(w, ltc(proven.tx.clone())).unwrap(), proven.input.spell);
    }
    for proven in [&f.dogecoin_creation, &f.dogecoin_spend.proven] {
        assert_eq!(verifies(w, doge(proven.tx.clone())).unwrap(), proven.input.spell);
    }

    let mut moved = f.transfer.tx.clone();
    moved.output[0].value += bitcoin::Amount::from_sat(1);
    assert!(verifies(w, btc(moved)).is_err(), "the proof covers the copied-back coins");
}

#[test]
fn a_pre_v16_groth16_prev_tx_verifies_under_its_own_spell_vk() {
    let f = flows();
    let w = world();
    let kitchen_sink = &f.kitchen_sink.input;
    assert!(kitchen_sink.prev_txs.iter().any(|tx| *tx == btc(f.v12.clone())));
    let v12 = btc(f.v12.clone()).extract_and_verify_spell_with_pins(&w.spell_vk, &w.verification);
    assert!(v12.unwrap().version < 16, "the v12 proof is Groth16 under its own VK");
}

/// A v16 prev_tx that does not verify contributes no charms, so the spell spends charms it lacks.
const UNVERIFIED_PREV_TX: &str = "the spell is not a simple transfer";

/// Runs the spell checker and requires it to refuse, for the `reason` the native verifier gives.
fn refused(w: &World, input: &SpellProverInput, why: &str, reason: &str) {
    let native = outcome(is_correct_with_pins(input, &w.verification));
    eprintln!("{why}: native verifier says {native}");
    let teevm = w.teevm();
    assert_refused_because(&w.spell_check(&teevm, input).result, &native, reason);
}

#[test]
fn a_v16_prev_tx_verifies_only_with_the_attested_falcon_key() {
    let f = flows();
    let w = world();
    let transfer = &f.transfer.input;
    assert!(transfer.app_input.is_none(), "only the v16 proof can admit the transfer");

    let missing = SpellProverInput {
        v16_pubkey_attestation: None,
        ..transfer.clone()
    };
    refused(w, &missing, "no attestation", "missing V16_FALCON_PUBKEY attestation");

    let mut forged = w.v16_key.clone();
    forged.attestation[10] ^= 1;
    let forged = SpellProverInput {
        v16_pubkey_attestation: Some(forged),
        ..transfer.clone()
    };
    let invalid = "invalid V16_FALCON_PUBKEY attestation";
    refused(w, &forged, "forged attestation", invalid);

    let (other_nonce, other_vk) = {
        let teevm = w.teevm();
        let (_, other_nonce) = w.attested_key(&teevm, &w.spell_vk, &[1; 32], FALCON);
        let (_, other_vk) = w.attested_key(&teevm, &w.dev.metadata.vk(), &[0; 32], FALCON);
        (other_nonce, other_vk)
    };
    for (why, attestation) in [
        ("attestation for signing_nonce [1; 32]", other_nonce),
        ("attestation for METADATA_VK", other_vk),
    ] {
        let input = SpellProverInput {
            v16_pubkey_attestation: Some(attestation),
            ..transfer.clone()
        };
        refused(w, &input, why, invalid);
    }
}

#[test]
fn a_v16_prev_tx_committing_another_vk_fails_proof_verification() {
    let f = flows();
    let w = world();
    let source = &f.beam_source;
    let mut carried = token_spell(&[1000, 500]);
    carried.tx.beamed_outs = source.input.spell.tx.beamed_outs.clone();
    let foreign_proof = {
        let teevm = w.teevm();
        let foreign_vk = w.dev.metadata.vk();
        let (_, foreign_key) = w.attested_key(&teevm, &foreign_vk, &[0; 32], FALCON);
        let foreign_input = SpellProverInput {
            self_spell_vk: foreign_vk,
            v16_pubkey_attestation: Some(foreign_key),
            ..source.input.clone()
        };
        let run = w.spell_check(&teevm, &foreign_input);
        let response = run.result.expect("the spell checker proves for any attested self_spell_vk");
        let public_values =
            to_serialized_pv(16, &foreign_vk, Chain::Bitcoin, &foreign_input.spell);
        assert_eq!(response.committed.as_slice(), public_values, "it commits the foreign VK");
        let proof = response.signatures[&FALCON].to_vec();
        assert!(verify_stdout(FALCON, w.falcon_pubkey(), &public_values, &proof));
        proof
    };
    let unsigned_source = {
        let mut tx = source.tx.clone();
        tx.output.pop();
        tx
    };
    let foreign_source = with_spell(unsigned_source, &carried, &foreign_proof);
    assert!(verifies(w, btc(foreign_source.clone())).is_err());

    let tx = bitcoin_tx(vec![spending(&utxo(&foreign_source, 1))], vec![plain(1000)]);
    let spell = committed(with_spell(tx, &token_spell(&[500]), &[]), btc);
    let input = SpellProverInput {
        app_input: None,
        tx_ins_beamed_source_utxos: BTreeMap::new(),
        ..prover_input(w, spell, vec![btc(foreign_source)])
    };
    refused(w, &input, "v16 prev_tx proven under another VK", UNVERIFIED_PREV_TX);
}

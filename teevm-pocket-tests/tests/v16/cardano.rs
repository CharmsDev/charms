//! AE6: `CARDANO_VK` cosigns proven v16 Cardano transactions with `CARDANO_VKEY`.

use std::collections::BTreeSet;

use charms_client::{
    SpellProverInput,
    cardano_tx::{
        CardanoTx, asset_name, original_tx_body_hash, original_tx_body_hash_from_raw,
        v16_policy_id,
    },
    tx::EnchantedTx,
};
use charms_cardano_guest::{Pins, process};
use charms_data::{NativeOutput, UtxoId};
use cml_chain::{Serialize as _, Value};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use teevm_core::{Error as CanisterError, SignatureScheme};

use crate::{
    fixtures::*,
    flows::{cardano, cardano_stdin, cosigned, flows, prover_input},
    world::{World, assert_refused_because, outcome, world},
};

fn ed25519() -> BTreeSet<SignatureScheme> {
    BTreeSet::from([SignatureScheme::Ed25519])
}

#[test]
fn cardano_vk_signs_the_original_body_hash_of_a_proven_mint() {
    let f = flows();
    let w = world();
    let flow = &f.cardano;
    let raw = flow.signed.to_cbor_bytes();
    assert_eq!(original_tx_body_hash_from_raw(&raw).unwrap(), flow.body_hash);
    let native = process(&flow.stdin, &Pins::from_deployment(&w.pins)).unwrap();
    assert_eq!(native, flow.body_hash, "teeVM signed what the native guest outputs");
    let vkey = VerifyingKey::from_bytes(&w.cardano_vkey).unwrap();
    let signature = Signature::from_bytes(&flow.signature);
    vkey.verify_strict(&flow.body_hash, &signature).unwrap();

    let verify = |tx| CardanoTx::Simple(tx).extract_and_verify_spell_with_pins(&w.spell_vk, &w.verification);
    assert_eq!(verify(flow.signed.clone()).unwrap(), flow.input.spell);
    assert!(verify(flow.unsigned.clone()).is_err(), "a v16 spell needs CARDANO_VK's witness");
    let other_key = SigningKey::from_bytes(&[0x77; 32]);
    let other_signature = other_key.sign(&flow.body_hash).to_bytes();
    let other = cosigned(flow.unsigned.clone(), other_key.verifying_key().as_bytes(), &other_signature);
    assert!(verify(other).is_err(), "only CARDANO_VKEY_HASH's witness counts");
}

#[test]
fn the_cosigned_transaction_is_a_v16_prev_tx() {
    let f = flows();
    let w = world();
    let source = &f.cardano.signed;
    let mut spell = token_spell(&[1000]);
    spell.tx.ins = Some(vec![UtxoId(cardano(source.clone()).tx_id(), 0)]);
    spell.tx.coins = Some(vec![NativeOutput {
        amount: 2_000_000,
        dest: vec![0x61; 29],
        content: None,
    }]);
    let input = SpellProverInput {
        app_input: None,
        ..prover_input(w, spell, vec![cardano(source.clone())])
    };
    let teevm = w.teevm();
    w.prove(&teevm, &input);
}

fn refuses(w: &World, why: &str, stdin: &[u8], committed: Option<Vec<u8>>, reason: &str) {
    let native = outcome(process(stdin, &Pins::from_deployment(&w.pins)));
    let teevm = w.teevm();
    let run = teevm.run(w.user, &w.dev.cardano.vk(), stdin, ed25519(), [0; 32], committed);
    eprintln!("{why}: {:?}; natively: {native}", run.result);
    assert_refused_because(&run.result, &native, reason);
}

#[test]
fn cardano_vk_refuses_what_v16_does_not_allow() {
    let f = flows();
    let w = world();
    let flow = &f.cardano;

    let mut moved = flow.unsigned.clone();
    moved.body.outputs[0].set_amount(Value::from(3_000_000u64));
    let moved_hash = original_tx_body_hash(&moved);
    let stdin = cardano_stdin(&moved, &[flow.funding.clone()]);
    let unproven = "the spell proof does not verify";
    refuses(w, "a mutated body", &stdin, Some(moved_hash.to_vec()), unproven);
    let stdin = cardano_stdin(&flow.unsigned, &[]);
    let lacking = "prev_txs_cbor lacks the transaction of";
    refuses(w, "missing prev_txs", &stdin, Some(flow.body_hash.to_vec()), lacking);
    let mut other_prev = flow.funding.clone();
    other_prev.body.fee = 200_001;
    let stdin = cardano_stdin(&flow.unsigned, &[other_prev]);
    refuses(w, "a prev_tx with another hash", &stdin, None, lacking);
    let mut overminted = flow.unsigned.clone();
    let mint = overminted.body.mint.as_mut().unwrap();
    let (policy, _) = v16_policy_id(&w.scripts.v16_charms, &token()).unwrap();
    mint.set(policy, asset_name(&token()), 1001);
    let stdin = cardano_stdin(&overminted, &[flow.funding.clone()]);
    let overminting = "the spell needs 1000";
    refuses(w, "a mint amount the spell does not sign", &stdin, None, overminting);

    let teevm = w.teevm();
    let mismatched = teevm.run(
        w.user,
        &w.dev.cardano.vk(),
        &flow.stdin,
        ed25519(),
        [0; 32],
        Some(vec![0x42; 32]),
    );
    let expected = CanisterError::InvalidOutput("output does not match committed".to_string());
    assert_eq!(mismatched.result, Err(expected));
}

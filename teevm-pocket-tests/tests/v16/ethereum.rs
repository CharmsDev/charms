//! AE9: `ETH_VERIFIER_VK` signs, under `ETH_VERIFIER_PUBKEY`, only proofs committed to
//! `SPELL_VK`, and a later spell verifies the proved record recursively.

use charms_client::{
    SpellProverInput,
    ethereum_tx::{ETH_V16_PROOF_LEN, eth_verifier_digest},
    tx::{Chain, EnchantedTx, Tx, to_serialized_pv},
};
use charms_data::util;
use charms_eth_verifier_guest::{Pins, process};
use teevm_core::verify_stdout;

use crate::{
    fixtures::*,
    flows::{flows, verify_bip340},
    world::{FALCON, World, assert_refused_because, outcome, world},
};

#[test]
fn eth_verifier_signs_the_digest_charms_apply_checks() {
    let f = flows();
    let w = world();
    let flow = &f.ethereum;
    let public_values = to_serialized_pv(16, &w.spell_vk, Chain::Ethereum, &flow.input.spell);
    let digest = eth_verifier_digest(ETH_CHAIN_ID, &ETH_CHARMS_PROXY, &public_values, &flow.proof);
    assert_eq!(digest, flow.digest);
    let native = process(&util::write(&flow.stdin).unwrap(), &Pins::from_deployment(&w.pins));
    assert_eq!(native.unwrap(), digest, "teeVM signed what the native guest outputs");
    assert!(verify_bip340(&w.eth_verifier_pubkey, &flow.digest, &flow.signature));
    assert_eq!(w.pins.eth_verifier_pubkey, Some(w.eth_verifier_pubkey));

    let mut flipped = flow.signature;
    flipped[40] ^= 1;
    assert!(!verify_bip340(&w.eth_verifier_pubkey, &flow.digest, &flipped));
    for (chain_id, proxy) in [(ETH_CHAIN_ID + 1, ETH_CHARMS_PROXY), (ETH_CHAIN_ID, [0x33; 20])] {
        let replayed = eth_verifier_digest(chain_id, &proxy, &public_values, &flow.proof);
        assert!(!verify_bip340(&w.eth_verifier_pubkey, &replayed, &flow.signature));
    }
}

#[test]
fn a_later_spell_verifies_the_proved_record_recursively() {
    let f = flows();
    let w = world();
    let record = &f.ethereum.record;
    assert_eq!(record.proof.len(), ETH_V16_PROOF_LEN);
    assert_eq!(record.spell_vk, Some(w.spell_vk));
    let verified = Tx::Ethereum(record.clone())
        .extract_and_verify_spell_with_pins(&w.spell_vk, &w.verification)
        .unwrap();
    assert_eq!(verified, f.ethereum.input.spell);
    assert!(f.ethereum.spend.app_input.is_none(), "only the record's proof admits the transfer");
}

/// The Ethereum spell proven by the spell checker under a foreign deployed VK.
fn foreign_proof(w: &World, input: &SpellProverInput) -> ([u8; 32], Vec<u8>) {
    let teevm = w.teevm();
    let foreign_vk = w.dev.metadata.vk();
    let (_, foreign_key) = w.attested_key(&teevm, &foreign_vk, &[0; 32], FALCON);
    let foreign = SpellProverInput {
        self_spell_vk: foreign_vk,
        v16_pubkey_attestation: Some(foreign_key),
        ..input.clone()
    };
    let response = w.spell_check(&teevm, &foreign).result.unwrap();
    let public_values = to_serialized_pv(16, &foreign_vk, Chain::Ethereum, &input.spell);
    assert_eq!(response.committed.as_slice(), public_values);
    let proof = response.signatures[&FALCON].to_vec();
    assert!(verify_stdout(FALCON, w.falcon_pubkey(), &public_values, &proof));
    (foreign_vk, proof)
}

#[test]
fn eth_verifier_refuses_any_other_spell_vk_or_a_bad_proof() {
    let f = flows();
    let w = world();
    let flow = &f.ethereum;
    let (foreign_vk, foreign) = foreign_proof(w, &flow.input);
    let mut flipped = flow.proof.clone();
    flipped[600] ^= 1;
    let mut other_spell = flow.input.spell.clone();
    other_spell.tx.coins.as_mut().unwrap()[0].dest[0] ^= 1;
    let unproven = "the Falcon proof does not verify under V16_FALCON_PUBKEY";
    let cases = [
        (
            "the foreign VK with its valid proof",
            EthVerifierInput {
                spell_vk: foreign_vk,
                falcon_proof: foreign.clone(),
                ..flow.stdin.clone()
            },
            "spell_vk is not the pinned SPELL_VK",
        ),
        (
            "SPELL_VK with the foreign VK's proof",
            EthVerifierInput {
                falcon_proof: foreign,
                ..flow.stdin.clone()
            },
            unproven,
        ),
        (
            "a flipped Falcon byte",
            EthVerifierInput {
                falcon_proof: flipped,
                ..flow.stdin.clone()
            },
            unproven,
        ),
        (
            "another spell",
            EthVerifierInput {
                spell_cbor: util::write(&other_spell).unwrap(),
                ..flow.stdin.clone()
            },
            unproven,
        ),
    ];
    let pins = Pins::from_deployment(&w.pins);
    let teevm = w.teevm();
    for (why, stdin, reason) in cases {
        let stdin = util::write(&stdin).unwrap();
        let native = outcome(process(&stdin, &pins));
        let run = teevm.run(w.user, &w.dev.eth_verifier.vk(), &stdin, schnorr(), [0; 32], None);
        eprintln!("{why}: {:?}; natively: {native}", run.result);
        assert_refused_because(&run.result, &native, reason);
    }
}

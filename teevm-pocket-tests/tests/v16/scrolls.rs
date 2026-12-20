//! AE5: Scrolls outputs keyed per chain by `SCROLLS_BITCOIN_VK` and `SCROLLS_LITECOIN_VK`, and
//! their spends signed by the Scrolls guests.

use std::collections::{BTreeMap, BTreeSet};

use bitcoin::{Transaction, Witness};
use charms_client::{
    SpellProverInput, is_correct_with_pins,
    scrolls::{
        ScrollsSpendInput, coinbase_utxo_id, scrolls_p2tr_script_pubkey, scrolls_signing_nonce,
        scrolls_witness,
    },
    tx::Tx,
};
use charms_data::{Data, UtxoId, util};
use charms_scrolls_guest_common::{ScrollsChain, ScrollsPins, verify_and_sighash};
use sha2::{Digest, Sha256};
use teevm_core::Error as CanisterError;

use crate::{
    fixtures::*,
    flows::{
        SCHNORR, ScrollsSpend, consensus_verify, flows, prover_input, scrolls_key, scrolls_stdin,
        signature_bytes, verify_bip340,
    },
    world::{World, assert_refused_because, outcome, world},
};

#[test]
fn bitcoin_and_litecoin_scrolls_keys_differ_for_the_same_nonce() {
    let w = world();
    let teevm = w.teevm();
    let (bitcoin_vk, litecoin_vk) = (w.dev.scrolls_bitcoin.vk(), w.dev.scrolls_litecoin.vk());
    assert_ne!(bitcoin_vk, litecoin_vk);

    // A coinbase creator's nonce preimage: the BIP34 height (LE) padded to 32 bytes, vout
    // 0xffffffff, then the Scrolls output's vout.
    let mut preimage = [0u8; 40];
    preimage[..4].copy_from_slice(&COINBASE_HEIGHT.to_le_bytes());
    preimage[32..36].copy_from_slice(&u32::MAX.to_le_bytes());
    let coinbase_nonce: [u8; 32] = Sha256::digest(preimage).into();
    assert_eq!(scrolls_signing_nonce(&coinbase_utxo_id(COINBASE_HEIGHT), 0), coinbase_nonce);

    let (p_btc, _) = scrolls_key(w, &teevm, &bitcoin_vk, &coinbase_nonce);
    let (p_ltc, _) = scrolls_key(w, &teevm, &litecoin_vk, &coinbase_nonce);
    assert_ne!(p_btc, p_ltc);

    let parent = utxo(&funding(0x50), 0).0;
    let nonces = [
        coinbase_nonce,
        scrolls_signing_nonce(&coinbase_utxo_id(COINBASE_HEIGHT + 1), 0),
        scrolls_signing_nonce(&coinbase_utxo_id(COINBASE_HEIGHT), 1),
        scrolls_signing_nonce(&UtxoId(parent.clone(), 0), 0),
        scrolls_signing_nonce(&UtxoId(parent, 1), 0),
    ];
    let keys: BTreeSet<_> = (nonces.iter())
        .map(|nonce| scrolls_key(w, &teevm, &bitcoin_vk, nonce).0.serialize())
        .collect();
    assert_eq!(keys.len(), nonces.len(), "heights, vouts, and sibling inputs get their own keys");
}

fn assert_spend_is_valid(spend: &ScrollsSpend) {
    assert_eq!(spend.inputs.len(), spend.signed.input.len());
    for (index, input) in spend.inputs.iter().enumerate() {
        assert!(verify_bip340(&input.pubkey.serialize(), &input.sighash, &input.signature));
        consensus_verify(&spend.signed, index, &spend.prevouts)
            .unwrap_or_else(|e| panic!("input {index} fails libbitcoinconsensus: {e:?}"));

        let mut unsigned = spend.signed.clone();
        unsigned.input[index].witness = Witness::new();
        assert!(consensus_verify(&unsigned, index, &spend.prevouts).is_err());
        let mut flipped = input.signature;
        flipped[0] ^= 1;
        let mut forged = spend.signed.clone();
        forged.input[index].witness = scrolls_witness(&flipped, &input.pubkey);
        assert!(consensus_verify(&forged, index, &spend.prevouts).is_err());
    }
    let coinbase = &spend.inputs[1].creating_tx;
    assert!(coinbase.is_coinbase());
    assert_eq!(coinbase.input[0].script_sig.as_bytes(), [0x03, 0x40, 0xd1, 0x0c]);
}

#[test]
fn scrolls_spends_pass_libbitcoinconsensus_on_both_chains() {
    let f = flows();
    assert_spend_is_valid(&f.bitcoin_spend);
    assert_spend_is_valid(&f.litecoin_spend);
}

/// Has the Scrolls guest at `guest_vk` sign input `index` of `spend`, and attaches that
/// signature to the input.
fn signed_by(w: &World, spend: &ScrollsSpend, index: usize, guest_vk: &[u8; 32]) -> Transaction {
    let input = &spend.inputs[index];
    let teevm = w.teevm();
    let run = teevm.run(
        w.user,
        guest_vk,
        &input.stdin,
        schnorr(),
        input.signing_nonce,
        Some(input.sighash.to_vec()),
    );
    let signature = signature_bytes::<64>(&run, SCHNORR);
    let (guest_key, _) = scrolls_key(w, &teevm, guest_vk, &input.signing_nonce);
    assert_ne!(guest_key, input.pubkey);
    assert!(verify_bip340(&guest_key.serialize(), &input.sighash, &signature));
    let mut tx = spend.signed.clone();
    tx.input[index].witness = scrolls_witness(&signature, &input.pubkey);
    tx
}

#[test]
fn each_chain_rejects_the_other_chains_spend_signature() {
    let f = flows();
    let w = world();
    let cases = [
        (&f.bitcoin_spend, w.dev.scrolls_litecoin.vk()),
        (&f.litecoin_spend, w.dev.scrolls_bitcoin.vk()),
    ];
    for (spend, other_guest) in cases {
        for index in 0..spend.inputs.len() {
            let tx = signed_by(w, spend, index, &other_guest);
            assert!(consensus_verify(&tx, index, &spend.prevouts).is_err());
        }
    }
}

#[test]
fn a_scrolls_guest_refuses_a_bad_spend() {
    let f = flows();
    let w = world();
    let spend = &f.bitcoin_spend;
    let input = &spend.inputs[0];
    let guest_vk = w.dev.scrolls_bitcoin.vk();

    let mut bad_proof = spend.proven.tx.clone();
    *bad_proof.output.last_mut().unwrap() = spell_output(&scroll_burn_spell(1), &[7; 1280]);
    let bad_proof = scrolls_stdin(&bad_proof, 0, &spend.prevouts, &input.creating_tx, &input.pubkey);
    let coinbase = &spend.inputs[1].creating_tx;
    let other_creator = scrolls_stdin(&spend.proven.tx, 0, &spend.prevouts, coinbase, &input.pubkey);
    let mut wrong_pubkey: ScrollsSpendInput = util::read(input.stdin.as_slice()).unwrap();
    wrong_pubkey.scrolls_pubkey = spend.inputs[1].pubkey.serialize();
    let mut wrong_prevouts: ScrollsSpendInput = util::read(input.stdin.as_slice()).unwrap();
    wrong_prevouts.prevouts[0].0 += 1;

    let pins = ScrollsPins::from_deployment(&w.pins);
    let native = verify_and_sighash(&input.stdin, &pins, ScrollsChain::Bitcoin).unwrap();
    assert_eq!(native, input.sighash, "teeVM signed what the native guest outputs");

    let teevm = w.teevm();
    for (why, stdin, reason) in [
        ("a proof that does not verify", bad_proof, "the spending spell does not verify"),
        (
            "a creating_tx that did not create the input",
            other_creator,
            "creating_tx did not create the Scrolls input",
        ),
        (
            "a scrolls_pubkey the input does not pay",
            util::write(&wrong_pubkey).unwrap(),
            "does not pay the Taproot output of scrolls_pubkey",
        ),
        (
            "prevouts that are not what the input spends",
            util::write(&wrong_prevouts).unwrap(),
            "prevouts[0] is not the output the Scrolls input spends",
        ),
    ] {
        let native = outcome(verify_and_sighash(&stdin, &pins, ScrollsChain::Bitcoin));
        let run = teevm.run(w.user, &guest_vk, &stdin, schnorr(), input.signing_nonce, None);
        eprintln!("{why}: {:?}; natively: {native}", run.result);
        assert_refused_because(&run.result, &native, reason);
    }
    let mismatched = teevm.run(
        w.user,
        &guest_vk,
        &input.stdin,
        schnorr(),
        input.signing_nonce,
        Some(vec![0x42; 32]),
    );
    let expected = CanisterError::InvalidOutput("output does not match committed".to_string());
    assert_eq!(mismatched.result, Err(expected));
}

/// A spell creating one Scrolls output at vout 1 paying the key of `scrolls_vk`, with the
/// attestation of `attestation_vk`'s key.
fn creation(
    w: &World,
    host: fn(Transaction) -> Tx,
    seed: u8,
    scrolls_vk: &[u8; 32],
    attestation_vk: &[u8; 32],
) -> SpellProverInput {
    let teevm = w.teevm();
    let source = funding(seed);
    let first = utxo(&source, 0);
    let nonce = scrolls_signing_nonce(&first, 1);
    let (pubkey, _) = scrolls_key(w, &teevm, scrolls_vk, &nonce);
    let (_, attestation) = scrolls_key(w, &teevm, attestation_vk, &nonce);
    let mut carried = spell_of(&[vec![], vec![(scroll_app(), Data::from(&"state"))]]);
    carried.tx.scrolls = Some(BTreeSet::from([1]));
    let tx = bitcoin_tx(
        vec![spending(&first)],
        vec![plain(1000), paying(1000, scrolls_p2tr_script_pubkey(&pubkey))],
    );
    let spell = committed(with_spell(tx, &carried, &[]), host);
    SpellProverInput {
        scroll_attestations: Some(BTreeMap::from([(1, attestation)])),
        ..prover_input(w, spell, vec![host(source)])
    }
}

fn refused(w: &World, why: &str, input: &SpellProverInput, reason: &str) {
    let native = outcome(is_correct_with_pins(input, &w.verification));
    eprintln!("{why}: native verifier says {native}");
    let teevm = w.teevm();
    assert_refused_because(&w.spell_check(&teevm, input).result, &native, reason);
}

#[test]
fn scrolls_creation_needs_an_attestation_from_this_chains_vk() {
    let w = world();
    let (bitcoin_vk, litecoin_vk) = (w.dev.scrolls_bitcoin.vk(), w.dev.scrolls_litecoin.vk());
    let control = creation(w, btc, 0x2a, &bitcoin_vk, &bitcoin_vk);
    assert!(matches!(is_correct_with_pins(&control, &w.verification), Ok(true)));

    let invalid = "scroll output #1: invalid Scrolls key attestation";
    let bitcoin = creation(w, btc, 0x2b, &litecoin_vk, &litecoin_vk);
    refused(w, "Bitcoin output keyed by SCROLLS_LITECOIN_VK", &bitcoin, invalid);
    let litecoin = creation(w, ltc, 0x2c, &bitcoin_vk, &bitcoin_vk);
    refused(w, "Litecoin output keyed by SCROLLS_BITCOIN_VK", &litecoin, invalid);
    let mismatched = creation(w, btc, 0x2d, &bitcoin_vk, &litecoin_vk);
    refused(w, "SCROLLS_LITECOIN_VK attestation for a Bitcoin output", &mismatched, invalid);

    let mut forged = creation(w, btc, 0x2e, &bitcoin_vk, &bitcoin_vk);
    let attestations = forged.scroll_attestations.as_mut().unwrap();
    attestations.get_mut(&1).unwrap().attestation[3] ^= 1;
    refused(w, "forged attestation", &forged, invalid);
    let mut missing = creation(w, btc, 0x2f, &bitcoin_vk, &bitcoin_vk);
    missing.scroll_attestations = None;
    refused(w, "missing attestation", &missing, "Ok(false)");
}

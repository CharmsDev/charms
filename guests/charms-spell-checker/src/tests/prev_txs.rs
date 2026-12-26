use super::*;
use bitcoin::consensus::encode::deserialize_hex;
use charms_client::{
    V15_SPELL_VK, bitcoin_tx::parse_spell_and_proof_from_op_return, charms_in_utxo,
    verify_spell_proof,
};

/// A released v12 Bitcoin transaction whose output 0 holds token charms.
pub(super) fn v12_source() -> Transaction {
    let json = repo_json("charms-verifier/test/bitcoin-tx.json");
    deserialize_hex(json["bitcoin"].as_str().unwrap()).unwrap()
}

/// A spell moving the charms of `source`'s output 0 unchanged into one output.
pub(super) fn transfer_of_output_0(source: &Transaction) -> NormalizedSpell {
    let charms = charms_in_utxo(&committed(source), &utxo(source, 0)).unwrap();
    let mut spell = NormalizedSpell::default();
    spell.app_public_inputs = charms
        .keys()
        .map(|app| (app.clone(), Data::empty()))
        .collect();
    spell.tx.outs = vec![
        (charms.values().enumerate())
            .map(|(i, data)| (i as u32, data.clone()))
            .collect(),
    ];
    hosted(&[utxo(source, 0)], &spell)
}

#[test]
fn a_v16_prev_tx_verifies_under_the_key_attested_for_self_spell_vk() {
    let source = token_source(1000);
    let spell = hosted(&[utxo(&source, 0)], &token_spell(&[1000]));
    let input = prover_input(spell, vec![btc(source)]);
    check(&input).unwrap();

    let unattested = SpellProverInput {
        v16_pubkey_attestation: None,
        ..input.clone()
    };
    assert_rejected(&unattested, "missing V16_FALCON_PUBKEY attestation");

    let other_vk = [0x17; 32];
    let forged = [
        attest(&other_vk, &[0; 32], falcon_keys()),
        attest(&SELF_VK, &[1; 32], falcon_keys()),
        attest_with(&falcon_key(99).0, &SELF_VK, &[0; 32], falcon_keys()),
    ];
    for attestation in forged {
        let input = SpellProverInput {
            v16_pubkey_attestation: Some(attestation),
            ..input.clone()
        };
        assert_rejected(&input, "invalid V16_FALCON_PUBKEY attestation");
    }

    let as_other_vk = SpellProverInput {
        self_spell_vk: other_vk,
        v16_pubkey_attestation: Some(attest(&other_vk, &[0; 32], falcon_keys())),
        ..input
    };
    assert_rejected(&as_other_vk, "not a simple transfer");
}

#[test]
fn a_v16_prev_tx_committing_another_spell_vk_is_not_verified() {
    let foreign = proven(
        bitcoin_tx(vec![spending(&utxo(&funding(0xaa), 0))], vec![plain(5_000)]),
        &token_spell(&[1000]),
        &[0x17; 32],
    );
    let spell = hosted(&[utxo(&foreign, 0)], &token_spell(&[1000]));
    assert_rejected(
        &prover_input(spell, vec![btc(foreign)]),
        "not a simple transfer",
    );
}

#[test]
fn a_released_v12_prev_tx_verifies_with_groth16() {
    let source = v12_source();
    let input = prover_input(transfer_of_output_0(&source), vec![btc(source.clone())]);
    check(&input).unwrap();

    let missing_attestation = SpellProverInput {
        v16_pubkey_attestation: None,
        ..input
    };
    assert_rejected(&missing_attestation, "missing V16_FALCON_PUBKEY attestation");

    let (carried, mut proof) = parse_spell_and_proof_from_op_return(&source).unwrap();
    proof[100] ^= 1;
    let spell_output = (source.output.iter())
        .position(|output| output.script_pubkey.is_op_return())
        .unwrap();
    let mut tampered = source;
    tampered.output[spell_output] = with_spell(bitcoin_tx(vec![], vec![]), &carried, &proof)
        .output
        .remove(0);
    let input = prover_input(transfer_of_output_0(&tampered), vec![btc(tampered)]);
    assert_rejected(&input, "not a simple transfer");
}

#[test]
fn the_released_v15_proof_verifies_under_v15_spell_vk() {
    let vector = repo_json("ethereum/test/vectors/v15-proof.json");
    let bytes = |field: &str| {
        hex::decode(vector[field].as_str().unwrap().trim_start_matches("0x")).unwrap()
    };
    let (proof, public_values) = (bytes("proof"), bytes("publicValues"));
    assert_eq!(bytes("programVKey"), V15_SPELL_VK);
    verify_spell_proof(&proof, &public_values, &V15_SPELL_VK, 15, None).unwrap();

    let mut tampered = public_values.clone();
    tampered[40] ^= 1;
    assert!(verify_spell_proof(&proof, &tampered, &V15_SPELL_VK, 15, None).is_err());
    assert!(verify_spell_proof(&proof, &public_values, &SELF_VK, 16, Some(&falcon().1)).is_err());
}

#[test]
fn a_commitment_op_return_prev_tx_verifies_and_rejects_missing_or_mismatched_spell() {
    let wrap = |chain: Chain, tx: &Transaction, spell_cbor: Option<Vec<u8>>| match chain {
        Chain::Bitcoin => Tx::Bitcoin(BitcoinTx::extended(tx.clone(), spell_cbor, None)),
        Chain::Litecoin => Tx::Litecoin(LitecoinTx::extended(tx.clone(), spell_cbor, None)),
        Chain::Dogecoin => Tx::Dogecoin(DogecoinTx::extended(tx.clone(), spell_cbor, None)),
        _ => unreachable!(),
    };
    let chains = [Chain::Bitcoin, Chain::Litecoin, Chain::Dogecoin];
    for chain in chains {
        let (source, spell_cbor) = proven_commitment(
            bitcoin_tx(vec![spending(&utxo(&funding(0xaa), 0))], vec![plain(5_000)]),
            &token_spell(&[1000]),
            &SELF_VK,
            chain,
        );
        assert_eq!(source.output.last().unwrap().script_pubkey.len(), 39);
        let spell = hosted(&[utxo(&source, 0)], &token_spell(&[1000]));
        check(&prover_input(
            spell.clone(),
            vec![wrap(chain, &source, Some(spell_cbor.clone()))],
        ))
        .unwrap();

        for other in chains.into_iter().filter(|&c| c != chain) {
            assert_rejected(
                &prover_input(
                    spell.clone(),
                    vec![wrap(other, &source, Some(spell_cbor.clone()))],
                ),
                "not a simple transfer",
            );
        }
    }

    let (source, spell_cbor) = proven_commitment(
        bitcoin_tx(vec![spending(&utxo(&funding(0xaa), 0))], vec![plain(5_000)]),
        &token_spell(&[1000]),
        &SELF_VK,
        Chain::Bitcoin,
    );
    let spell = hosted(&[utxo(&source, 0)], &token_spell(&[1000]));

    // Missing Extended.spell (both Simple and Extended { spell: None }) must fail closed.
    for missing in [
        btc(source.clone()),
        ltc(source.clone()),
        doge(source.clone()),
        Tx::Bitcoin(BitcoinTx::extended(source.clone(), None, None)),
        Tx::Dogecoin(DogecoinTx::extended(source.clone(), None, None)),
    ] {
        assert_rejected(
            &prover_input(spell.clone(), vec![missing]),
            "missing off-chain spell bytes",
        );
    }

    // Mismatched BLAKE3 preimage must fail closed.
    let mut wrong_cbor = spell_cbor;
    wrong_cbor[0] ^= 0xff;
    for mismatched in [
        Tx::Bitcoin(BitcoinTx::extended(
            source.clone(),
            Some(wrong_cbor.clone()),
            None,
        )),
        Tx::Dogecoin(DogecoinTx::extended(source, Some(wrong_cbor), None)),
    ] {
        assert_rejected(
            &prover_input(spell.clone(), vec![mismatched]),
            "does not match OP_RETURN commitment",
        );
    }
}

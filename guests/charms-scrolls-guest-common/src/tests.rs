use super::{test_support::*, *};
use bitcoin::{
    OutPoint, Txid, Witness,
    consensus::serialize,
    hashes::Hash,
    key::{Keypair, Secp256k1},
    opcodes::{
        OP_FALSE,
        all::{OP_ENDIF, OP_IF},
    },
    script::{PushBytes, PushBytesBuf},
    secp256k1::{Message, SecretKey},
};
use charms_client::{
    bitcoin_tx::LEGACY_SPELL_MARKER,
    scrolls::{
        scrolls_p2pkh_script_pubkey, scrolls_p2pkh_script_sig, scrolls_p2pkh_sighash,
        scrolls_tapscript_sighash, scrolls_witness, verify_ecdsa_low_s,
    },
    tx::{Chain, EnchantedTx},
};

const CHAINS: [(ScrollsChain, Chain); 2] = [
    (ScrollsChain::Bitcoin, Chain::Bitcoin),
    (ScrollsChain::Litecoin, Chain::Litecoin),
];

fn run(spend: &Spend, chain: ScrollsChain) -> anyhow::Result<[u8; 32]> {
    verify_and_sighash(&spend.stdin(), &spend.pins, chain)
}

fn assert_rejected(spend: &Spend, expected: &str) {
    for (chain, _) in CHAINS {
        let err = run(spend, chain).unwrap_err();
        assert!(
            format!("{err:#}").contains(expected),
            "`{err:#}` should mention `{expected}`"
        );
    }
}

fn with_input(spend: &Spend, edit: impl FnOnce(&mut ScrollsSpendInput)) -> Spend {
    let mut input = spend.input.clone();
    edit(&mut input);
    Spend {
        pins: spend.pins.clone(),
        spending_tx: spend.spending_tx.clone(),
        prevouts: spend.prevouts.clone(),
        input,
    }
}

/// The spending transaction with the Scrolls input signed by `key` over `sighash`.
fn signed(spend: &Spend, sighash: [u8; 32], key: &Keypair) -> Vec<u8> {
    let secp = Secp256k1::new();
    let sig = secp.sign_schnorr_no_aux_rand(&Message::from_digest(sighash), key);
    let mut tx = spend.spending_tx.clone();
    let pubkey = scrolls_key(0x42).x_only_public_key().0;
    tx.input[0].witness = scrolls_witness(sig.as_ref(), &pubkey);
    serialize(&tx)
}

fn consensus_verify(tx: &[u8], prevouts: &[bitcoin::TxOut]) -> Result<(), bitcoinconsensus::Error> {
    let utxos: Vec<bitcoinconsensus::Utxo> = (prevouts.iter())
        .map(|out| bitcoinconsensus::Utxo {
            script_pubkey: out.script_pubkey.as_bytes().as_ptr(),
            script_pubkey_len: out.script_pubkey.len() as u32,
            value: out.value.to_sat() as i64,
        })
        .collect();
    bitcoinconsensus::verify_with_flags(
        prevouts[0].script_pubkey.as_bytes(),
        prevouts[0].value.to_sat(),
        tx,
        Some(&utxos),
        0,
        bitcoinconsensus::VERIFY_ALL_PRE_TAPROOT | bitcoinconsensus::VERIFY_TAPROOT,
    )
}

#[test]
fn a_proven_spend_yields_the_sighash_that_unlocks_the_scrolls_output() {
    let pubkey = scrolls_key(0x42).x_only_public_key().0;
    for (scrolls_chain, host_chain) in CHAINS {
        let spend = spend_for(host_chain);
        let expected =
            scrolls_tapscript_sighash(&spend.spending_tx, 0, &spend.prevouts, &pubkey).unwrap();
        assert_eq!(run(&spend, scrolls_chain).unwrap(), expected);

        let other = match scrolls_chain {
            ScrollsChain::Bitcoin => ScrollsChain::Litecoin,
            ScrollsChain::Litecoin => ScrollsChain::Bitcoin,
            ScrollsChain::Dogecoin => unreachable!(),
        };
        let err = run(&spend, other).unwrap_err();
        assert!(
            format!("{err:#}").contains("the spending spell does not verify"),
            "proof for {host_chain:?} must be rejected on {other:?}: `{err:#}`"
        );
    }

    let spend = spend_for(Chain::Bitcoin);
    let sighash = run(&spend, ScrollsChain::Bitcoin).unwrap();
    consensus_verify(
        &signed(&spend, sighash, &scrolls_key(0x42)),
        &spend.prevouts,
    )
    .unwrap();
    assert!(
        consensus_verify(
            &signed(&spend, sighash, &scrolls_key(0x43)),
            &spend.prevouts
        )
        .is_err()
    );
    let mut other_tx = spend.spending_tx.clone();
    other_tx.output[0].value -= bitcoin::Amount::from_sat(1);
    let replayed = Spend {
        spending_tx: other_tx,
        ..with_input(&spend, |_| {})
    };
    let replayed = signed(&replayed, sighash, &scrolls_key(0x42));
    assert!(consensus_verify(&replayed, &spend.prevouts).is_err());
}

#[test]
fn unfinalized_pins_fail_closed() {
    let spend = spend();
    let cases = [
        (ScrollsPins::default(), "SPELL_VK is not pinned"),
        (
            ScrollsPins {
                spell_vk: [0; 32],
                ..spend.pins.clone()
            },
            "SPELL_VK is not pinned",
        ),
        (
            ScrollsPins {
                v16_falcon_pubkey: None,
                ..spend.pins.clone()
            },
            "V16_FALCON_PUBKEY is not pinned",
        ),
    ];
    for (pins, expected) in cases {
        let unpinned = Spend {
            pins,
            ..with_input(&spend, |_| {})
        };
        assert_rejected(&unpinned, expected);
    }
}

#[test]
fn the_spell_must_be_proven_under_the_pinned_keys() {
    let spend = spend();
    for pins in [
        ScrollsPins {
            spell_vk: [0x17; 32],
            ..spend.pins.clone()
        },
        ScrollsPins {
            v16_falcon_pubkey: Some(falcon_key(99).1),
            ..spend.pins.clone()
        },
    ] {
        let other = Spend {
            pins,
            ..with_input(&spend, |_| {})
        };
        assert_rejected(&other, "the spending spell does not verify");
    }

    let mut tampered = spend.spending_tx.clone();
    tampered.output[0].value -= bitcoin::Amount::from_sat(1);
    let tampered = with_input(&spend, |input| input.spending_tx = serialize(&tampered));
    assert_rejected(&tampered, "the spending spell does not verify");
}

#[test]
fn the_spending_tx_must_carry_one_v16_spell() {
    let spend = spend();
    let mut no_spell = spend.spending_tx.clone();
    no_spell.output.pop();
    let no_spell = with_input(&spend, |input| input.spending_tx = serialize(&no_spell));
    assert_rejected(&no_spell, "expected a spell OP_RETURN output");

    let mut two_spells = spend.spending_tx.clone();
    two_spells.output.push(two_spells.output[1].clone());
    let two_spells = with_input(&spend, |input| input.spending_tx = serialize(&two_spells));
    assert_rejected(&two_spells, "expected at most one spell OP_RETURN output");

    let funding = OutPoint::new(Txid::from_byte_array([0xaa; 32]), 0);
    let mut v15 = empty_spell();
    v15.version = 15;
    let v15 = spend_with(creating_tx(vec![spending(funding)]), &v15);
    assert_rejected(&v15, "must be v16, got v15");
}

#[test]
fn witness_hosted_spell_without_op_return_is_rejected_on_bitcoin() {
    let spend = spend_commitment();
    let spell_cbor = spend.input.spell.clone().unwrap();

    // Move the valid, Falcon-proven v16 spell CBOR out of OP_RETURN into the last input's
    // Taproot script-path witness so BIP-341 TapSighashType::Default would not commit to it.
    let mut witness_tx = spend.spending_tx.clone();
    witness_tx.output.pop();
    let mut script_builder = ScriptBuf::builder()
        .push_opcode(OP_FALSE)
        .push_opcode(OP_IF)
        .push_slice(<&PushBytes>::try_from(LEGACY_SPELL_MARKER).unwrap());
    for chunk in spell_cbor.chunks(520) {
        script_builder = script_builder.push_slice(PushBytesBuf::try_from(chunk.to_vec()).unwrap());
    }
    let leaf_script = script_builder.push_opcode(OP_ENDIF).into_script();
    let control_block = [0xc0u8; 33];
    witness_tx.input.last_mut().unwrap().witness =
        Witness::from_slice(&[leaf_script.as_bytes(), &control_block]);

    // Sanity check: the witness-hosted spell is genuinely valid under BitcoinTx's fallback path.
    let verification = VerificationPins {
        v16_falcon_pubkey: spend.pins.v16_falcon_pubkey.clone(),
        ..Default::default()
    };
    BitcoinTx::Simple(witness_tx.clone())
        .extract_and_verify_spell_with_pins(&spend.pins.spell_vk, &verification)
        .expect("witness-hosted v16 spell should parse and verify on BitcoinTx");

    // Scrolls MUST reject it on both Bitcoin and Litecoin because it lacks a spell OP_RETURN.
    let witness_spend = with_input(&spend, |input| {
        input.spending_tx = serialize(&witness_tx);
        input.spell = None;
    });
    assert_rejected(&witness_spend, "expected a spell OP_RETURN output");
}

#[test]
fn commitment_backed_spends_verify_when_offchain_spell_matches_and_fail_otherwise() {
    let pubkey = scrolls_key(0x42).x_only_public_key().0;
    for (scrolls_chain, host_chain) in CHAINS {
        let spend = spend_commitment_for(host_chain);
        assert_eq!(
            spend.spending_tx.output.last().unwrap().script_pubkey.len(),
            39
        );
        let expected =
            scrolls_tapscript_sighash(&spend.spending_tx, 0, &spend.prevouts, &pubkey).unwrap();
        assert_eq!(run(&spend, scrolls_chain).unwrap(), expected);

        let other = match scrolls_chain {
            ScrollsChain::Bitcoin => ScrollsChain::Litecoin,
            ScrollsChain::Litecoin => ScrollsChain::Bitcoin,
            ScrollsChain::Dogecoin => unreachable!(),
        };
        assert!(run(&spend, other).is_err());
    }

    let spend = spend_commitment_for(Chain::Bitcoin);
    let sighash = run(&spend, ScrollsChain::Bitcoin).unwrap();
    consensus_verify(
        &signed(&spend, sighash, &scrolls_key(0x42)),
        &spend.prevouts,
    )
    .unwrap();

    // Missing off-chain spell bytes fails closed on both chains.
    let missing = with_input(&spend, |input| input.spell = None);
    assert_rejected(&missing, "missing off-chain spell bytes");

    // Mismatched BLAKE3 digest fails closed on both chains.
    let mismatched = with_input(&spend, |input| {
        input.spell.as_mut().unwrap()[0] ^= 0xff;
    });
    assert_rejected(&mismatched, "BLAKE3 digest does not match");

    // Unexpected off-chain spell bytes on an inline OP_RETURN spend fails closed.
    let inline_with_extra = with_input(&super::test_support::spend(), |input| {
        input.spell = Some(vec![1, 2, 3]);
    });
    assert_rejected(&inline_with_extra, "unexpected off-chain spell attachment");

    // Commitment-backed v15 spell is rejected by the version guard.
    let funding = OutPoint::new(Txid::from_byte_array([0xaa; 32]), 0);
    let mut v15 = empty_spell();
    v15.version = 15;
    let v15 = spend_commitment_with(creating_tx(vec![spending(funding)]), &v15);
    assert_rejected(&v15, "must be v16, got v15");
}

#[test]
fn the_scrolls_input_must_spend_the_attested_output() {
    let spend = spend();
    let other_creator = creating_tx(vec![spending(OutPoint::new(
        Txid::from_byte_array([0xcc; 32]),
        0,
    ))]);
    let cases: [(fn(&mut ScrollsSpendInput), &str); 7] = [
        (
            |input| input.input_index = 2,
            "input_index 2 is out of range",
        ),
        (
            |input| {
                input.prevouts.pop();
            },
            "prevouts must list every input",
        ),
        (
            |input| input.prevouts[0].0 += 1,
            "is not the output the Scrolls input spends",
        ),
        (
            |input| input.input_index = 1,
            "creating_tx did not create the Scrolls input",
        ),
        (
            |input| {
                input.scrolls_pubkey = scrolls_key(0x43).x_only_public_key().0.serialize().to_vec();
            },
            "does not pay the Taproot output of scrolls_pubkey",
        ),
        (
            |input| input.scrolls_pubkey = vec![0xff; 32],
            "invalid scrolls_pubkey",
        ),
        (
            |input| input.scrolls_pubkey = dogecoin_scrolls_key(0x42).1.to_bytes().to_vec(),
            "invalid scrolls_pubkey",
        ),
    ];
    for (edit, expected) in cases {
        assert_rejected(&with_input(&spend, edit), expected);
    }
    let foreign = with_input(&spend, |input| {
        input.creating_tx = serialize(&other_creator)
    });
    assert_rejected(&foreign, "creating_tx did not create the Scrolls input");
}

#[test]
fn a_coinbase_creator_needs_a_bip34_height() {
    let at_840000 = creating_tx(vec![coinbase(&[0x03, 0x40, 0xd1, 0x0c])]);
    for (scrolls_chain, host_chain) in CHAINS {
        let spend = spend_with_chain(host_chain, at_840000.clone(), &empty_spell());
        run(&spend, scrolls_chain).unwrap();
    }

    let pre_bip34 = creating_tx(vec![coinbase(&[0x4f])]);
    assert_rejected(
        &spend_with(pre_bip34, &empty_spell()),
        "does not start with a height push",
    );
    let funding = OutPoint::new(Txid::from_byte_array([0xaa; 32]), 0);
    let not_coinbase = creating_tx(vec![coinbase(&[0x03, 0x40, 0xd1, 0x0c]), spending(funding)]);
    assert_rejected(
        &spend_with(not_coinbase, &empty_spell()),
        "null outpoint in a non-coinbase creating_tx",
    );
}

#[test]
fn malformed_input_is_rejected() {
    let spend = spend();
    for (chain, _) in CHAINS {
        let err = verify_and_sighash(&[0xff, 0x00], &spend.pins, chain).unwrap_err();
        assert!(format!("{err:#}").contains("could not decode ScrollsSpendInput"));
    }
    let trailing = with_input(&spend, |input| input.spending_tx.push(0));
    assert_rejected(&trailing, "could not decode spending_tx");
    let truncated = with_input(&spend, |input| {
        input.creating_tx.pop();
    });
    assert_rejected(&truncated, "could not decode creating_tx");
}

fn assert_dogecoin_rejected(spend: &Spend, expected: &str) {
    let err = run(spend, ScrollsChain::Dogecoin).unwrap_err();
    assert!(
        format!("{err:#}").contains(expected),
        "`{err:#}` should mention `{expected}`"
    );
}

fn signed_dogecoin(
    spend: &Spend,
    sighash: [u8; 32],
    signing_key: &SecretKey,
    script_pubkey_key: &CompressedPublicKey,
) -> Transaction {
    let secp = Secp256k1::new();
    let sig = secp
        .sign_ecdsa(&Message::from_digest(sighash), signing_key)
        .serialize_compact();
    let mut tx = spend.spending_tx.clone();
    tx.input[0].script_sig = scrolls_p2pkh_script_sig(&sig, script_pubkey_key).unwrap();
    tx
}

fn consensus_verify_p2pkh(
    tx: &Transaction,
    prevouts: &[bitcoin::TxOut],
) -> Result<(), bitcoinconsensus::Error> {
    bitcoinconsensus::verify_with_flags(
        prevouts[0].script_pubkey.as_bytes(),
        prevouts[0].value.to_sat(),
        &serialize(tx),
        None,
        0,
        bitcoinconsensus::VERIFY_ALL_PRE_TAPROOT,
    )
}

#[test]
fn dogecoin_proven_inline_and_commitment_spends_unlock_p2pkh_under_consensus() {
    let (sk, pk) = dogecoin_scrolls_key(0x42);
    let (wrong_sk, _) = dogecoin_scrolls_key(0x43);
    let spk = scrolls_p2pkh_script_pubkey(&pk);

    for spend in [dogecoin_spend(), dogecoin_spend_commitment()] {
        let expected = scrolls_p2pkh_sighash(&spend.spending_tx, 0, &spk).unwrap();
        let sighash = run(&spend, ScrollsChain::Dogecoin).unwrap();
        assert_eq!(sighash, expected);

        let secp = Secp256k1::new();
        let sig = secp
            .sign_ecdsa(&Message::from_digest(sighash), &sk)
            .serialize_compact();
        assert!(verify_ecdsa_low_s(&pk, &sighash, &sig));

        let signed_tx = signed_dogecoin(&spend, sighash, &sk, &pk);
        consensus_verify_p2pkh(&signed_tx, &spend.prevouts).unwrap();

        let wrong_key_tx = signed_dogecoin(&spend, sighash, &wrong_sk, &pk);
        assert!(consensus_verify_p2pkh(&wrong_key_tx, &spend.prevouts).is_err());

        let mut mutated_out = signed_tx.clone();
        mutated_out.output[0].value -= bitcoin::Amount::from_sat(1);
        assert!(consensus_verify_p2pkh(&mutated_out, &spend.prevouts).is_err());

        let mut mutated_op_return = signed_tx.clone();
        let mut spk_bytes = mutated_op_return
            .output
            .last()
            .unwrap()
            .script_pubkey
            .to_bytes();
        *spk_bytes.last_mut().unwrap() ^= 0x01;
        mutated_op_return.output.last_mut().unwrap().script_pubkey =
            ScriptBuf::from_bytes(spk_bytes);
        assert!(consensus_verify_p2pkh(&mutated_op_return, &spend.prevouts).is_err());
    }
}

#[test]
fn dogecoin_unfinalized_pins_and_invalid_proofs_are_rejected() {
    let spend = dogecoin_spend();
    for (pins, expected) in [
        (ScrollsPins::default(), "SPELL_VK is not pinned"),
        (
            ScrollsPins {
                spell_vk: [0; 32],
                ..spend.pins.clone()
            },
            "SPELL_VK is not pinned",
        ),
        (
            ScrollsPins {
                v16_falcon_pubkey: None,
                ..spend.pins.clone()
            },
            "V16_FALCON_PUBKEY is not pinned",
        ),
        (
            ScrollsPins {
                spell_vk: [0x17; 32],
                ..spend.pins.clone()
            },
            "the spending spell does not verify",
        ),
        (
            ScrollsPins {
                v16_falcon_pubkey: Some(falcon_key(99).1),
                ..spend.pins.clone()
            },
            "the spending spell does not verify",
        ),
    ] {
        let mutated = Spend {
            pins,
            ..with_input(&spend, |_| {})
        };
        assert_dogecoin_rejected(&mutated, expected);
    }

    let mut tampered = spend.spending_tx.clone();
    tampered.output[0].value -= bitcoin::Amount::from_sat(1);
    let tampered = with_input(&spend, |input| input.spending_tx = serialize(&tampered));
    assert_dogecoin_rejected(&tampered, "the spending spell does not verify");
}

#[test]
fn dogecoin_spending_tx_must_carry_one_v16_op_return_spell() {
    let spend = dogecoin_spend();

    let mut no_spell = spend.spending_tx.clone();
    no_spell.output.pop();
    let no_spell = with_input(&spend, |input| input.spending_tx = serialize(&no_spell));
    assert_dogecoin_rejected(&no_spell, "expected a spell OP_RETURN output");

    let mut two_spells = spend.spending_tx.clone();
    two_spells.output.push(two_spells.output[1].clone());
    let two_spells = with_input(&spend, |input| input.spending_tx = serialize(&two_spells));
    assert_dogecoin_rejected(&two_spells, "expected at most one spell OP_RETURN output");

    let funding = OutPoint::new(Txid::from_byte_array([0xaa; 32]), 0);
    let mut v15 = empty_spell();
    v15.version = 15;
    let v15 = dogecoin_spend_with(dogecoin_creating_tx(vec![spending(funding)]), &v15);
    assert_dogecoin_rejected(&v15, "must be v16, got v15");

    let commit = dogecoin_spend_commitment();
    let spell_cbor = commit.input.spell.clone().unwrap();
    let mut witness_tx = commit.spending_tx.clone();
    witness_tx.output.pop();
    let mut script_builder = ScriptBuf::builder()
        .push_opcode(OP_FALSE)
        .push_opcode(OP_IF)
        .push_slice(<&PushBytes>::try_from(LEGACY_SPELL_MARKER).unwrap());
    for chunk in spell_cbor.chunks(520) {
        script_builder = script_builder.push_slice(PushBytesBuf::try_from(chunk.to_vec()).unwrap());
    }
    let leaf_script = script_builder.push_opcode(OP_ENDIF).into_script();
    let control_block = [0xc0u8; 33];
    witness_tx.input.last_mut().unwrap().witness =
        Witness::from_slice(&[leaf_script.as_bytes(), &control_block]);
    let witness_spend = with_input(&commit, |input| {
        input.spending_tx = serialize(&witness_tx);
        input.spell = None;
    });
    assert_dogecoin_rejected(&witness_spend, "expected a spell OP_RETURN output");
}

#[test]
fn dogecoin_commitment_backed_edge_cases_are_rejected() {
    let spend = dogecoin_spend_commitment();
    assert_eq!(spend.spending_tx.output.last().unwrap().script_pubkey.len(), 39);

    let missing = with_input(&spend, |input| input.spell = None);
    assert_dogecoin_rejected(&missing, "missing off-chain spell bytes");

    let mismatched = with_input(&spend, |input| {
        input.spell.as_mut().unwrap()[0] ^= 0xff;
    });
    assert_dogecoin_rejected(&mismatched, "BLAKE3 digest does not match");

    let inline_with_extra = with_input(&dogecoin_spend(), |input| {
        input.spell = Some(vec![1, 2, 3]);
    });
    assert_dogecoin_rejected(&inline_with_extra, "unexpected off-chain spell attachment");

    let funding = OutPoint::new(Txid::from_byte_array([0xaa; 32]), 0);
    let mut v15 = empty_spell();
    v15.version = 15;
    let v15 = dogecoin_spend_commitment_with(dogecoin_creating_tx(vec![spending(funding)]), &v15);
    assert_dogecoin_rejected(&v15, "must be v16, got v15");
}

#[test]
fn dogecoin_scrolls_input_and_pubkey_checks() {
    let spend = dogecoin_spend();
    let other_creator = dogecoin_creating_tx(vec![spending(OutPoint::new(
        Txid::from_byte_array([0xcc; 32]),
        0,
    ))]);

    let cases: [(fn(&mut ScrollsSpendInput), &str); 9] = [
        (
            |input| input.input_index = 2,
            "input_index 2 is out of range",
        ),
        (
            |input| {
                input.prevouts.pop();
            },
            "prevouts must list every input",
        ),
        (
            |input| input.prevouts[0].0 += 1,
            "is not the output the Scrolls input spends",
        ),
        (
            |input| input.input_index = 1,
            "creating_tx did not create the Scrolls input",
        ),
        (
            |input| input.scrolls_pubkey = dogecoin_scrolls_key(0x43).1.to_bytes().to_vec(),
            "does not pay the P2PKH output of scrolls_pubkey",
        ),
        (
            |input| {
                input.scrolls_pubkey = scrolls_key(0x42).x_only_public_key().0.serialize().to_vec();
            },
            "invalid scrolls_pubkey",
        ),
        (
            |input| {
                input.scrolls_pubkey = dogecoin_scrolls_key(0x42)
                    .1
                    .0
                    .serialize_uncompressed()
                    .to_vec();
            },
            "invalid scrolls_pubkey",
        ),
        (
            |input| input.scrolls_pubkey = vec![0xff; 33],
            "invalid scrolls_pubkey",
        ),
        (
            |input| {
                let mut invalid_point = vec![0xff; 33];
                invalid_point[0] = 0x02;
                input.scrolls_pubkey = invalid_point;
            },
            "invalid scrolls_pubkey",
        ),
    ];
    for (edit, expected) in cases {
        assert_dogecoin_rejected(&with_input(&spend, edit), expected);
    }

    let foreign = with_input(&spend, |input| {
        input.creating_tx = serialize(&other_creator);
    });
    assert_dogecoin_rejected(&foreign, "creating_tx did not create the Scrolls input");
}

#[test]
fn dogecoin_coinbase_creator_needs_a_bip34_height() {
    let at_840000 = dogecoin_creating_tx(vec![coinbase(&[0x03, 0x40, 0xd1, 0x0c])]);
    let spend = dogecoin_spend_with(at_840000, &empty_spell());
    run(&spend, ScrollsChain::Dogecoin).unwrap();

    let pre_bip34 = dogecoin_creating_tx(vec![coinbase(&[0x4f])]);
    assert_dogecoin_rejected(
        &dogecoin_spend_with(pre_bip34, &empty_spell()),
        "does not start with a height push",
    );

    let funding = OutPoint::new(Txid::from_byte_array([0xaa; 32]), 0);
    let not_coinbase =
        dogecoin_creating_tx(vec![coinbase(&[0x03, 0x40, 0xd1, 0x0c]), spending(funding)]);
    assert_dogecoin_rejected(
        &dogecoin_spend_with(not_coinbase, &empty_spell()),
        "null outpoint in a non-coinbase creating_tx",
    );
}

#[test]
fn dogecoin_malformed_input_is_rejected() {
    let spend = dogecoin_spend();
    let err = verify_and_sighash(&[0xff, 0x00], &spend.pins, ScrollsChain::Dogecoin).unwrap_err();
    assert!(format!("{err:#}").contains("could not decode ScrollsSpendInput"));

    let trailing = with_input(&spend, |input| input.spending_tx.push(0));
    assert_dogecoin_rejected(&trailing, "could not decode spending_tx");

    let truncated = with_input(&spend, |input| {
        input.creating_tx.pop();
    });
    assert_dogecoin_rejected(&truncated, "could not decode creating_tx");
}

#[test]
fn trailing_stdin_bytes_are_rejected() {
    let spend = spend();
    let mut bytes = spend.stdin();
    assert!(verify_and_sighash(&bytes, &spend.pins, ScrollsChain::Bitcoin).is_ok());

    bytes.push(0x00);
    let err = format!(
        "{:#}",
        verify_and_sighash(&bytes, &spend.pins, ScrollsChain::Bitcoin).unwrap_err()
    );
    assert!(err.contains("trailing bytes"), "{err}");
}

use super::*;
use bitcoin::{
    XOnlyPublicKey,
    key::{Keypair, Secp256k1},
    secp256k1::SecretKey,
};
use charms_client::{
    scrolls::{coinbase_utxo_id, scrolls_p2tr_script_pubkey, scrolls_signing_nonce},
    tx::Chain,
};
use charms_data::NativeOutput;
use std::collections::BTreeSet;

pub(super) fn scrolls_key(seed: u8) -> XOnlyPublicKey {
    let secp = Secp256k1::new();
    let secret_key = SecretKey::from_slice(&[seed; 32]).unwrap();
    Keypair::from_secret_key(&secp, &secret_key)
        .x_only_public_key()
        .0
}

fn scrolls_keys(key: &XOnlyPublicKey) -> BTreeMap<SignatureScheme, Vec<u8>> {
    BTreeMap::from([(SignatureScheme::Schnorr_Secp256k1, key.serialize().to_vec())])
}

fn attest_scrolls_key(
    scrolls_vk: &[u8; 32],
    first_input: &UtxoId,
    vout: u32,
    key: &XOnlyPublicKey,
) -> PublicKeyAttestation {
    attest(
        scrolls_vk,
        &scrolls_signing_nonce(first_input, vout),
        scrolls_keys(key),
    )
}

/// Output `vout` of the returned spell holds SCROLL state; the other outputs are empty.
fn scroll_spell(n_outs: usize, vout: u32) -> NormalizedSpell {
    let mut spell = NormalizedSpell::default();
    spell
        .app_public_inputs
        .insert(scroll_app(0x61), Data::empty());
    spell.tx.outs = vec![NormalizedCharms::new(); n_outs];
    spell.tx.outs[vout as usize] = NormalizedCharms::from([(0, Data::from(&"state"))]);
    spell.tx.scrolls = Some(BTreeSet::from([vout]));
    spell
}

/// A spell spending a funding output whose output 1 holds SCROLL state at the Scrolls address
/// of `key`, hosted on Bitcoin or Litecoin as `host` wraps the funding transaction.
pub(super) fn scroll_input(key: &XOnlyPublicKey, host: fn(Transaction) -> Tx) -> SpellProverInput {
    let source = funding(0xbb);
    let tx = bitcoin_tx(
        vec![spending(&utxo(&source, 0))],
        vec![
            plain(1_000),
            TxOut {
                value: Amount::from_sat(1_000),
                script_pubkey: scrolls_p2tr_script_pubkey(key),
            },
        ],
    );
    let spell = committed(&with_spell(tx, &scroll_spell(2, 1), &[]));
    SpellProverInput {
        app_input: Some(accept_all_binaries()),
        v16_pubkey_attestation: None,
        ..prover_input(spell, vec![host(source)])
    }
}

fn with_attestations(
    input: &SpellProverInput,
    attestations: &[(u32, PublicKeyAttestation)],
) -> SpellProverInput {
    SpellProverInput {
        scroll_attestations: Some(attestations.iter().cloned().collect()),
        ..input.clone()
    }
}

#[test]
fn scroll_outputs_must_pay_the_key_attested_for_their_nonce() {
    let key = scrolls_key(0x42);
    let input = scroll_input(&key, btc);
    let first_input = input.spell.tx.ins.as_ref().unwrap()[0].clone();
    let good = attest_scrolls_key(&SCROLLS_BITCOIN_VK, &first_input, 1, &key);
    check(&with_attestations(&input, &[(1, good.clone())])).unwrap();

    assert_rejected(&input, "no key attestations");
    let wrong_vout = attest_scrolls_key(&SCROLLS_BITCOIN_VK, &first_input, 0, &key);
    let wrong_input =
        attest_scrolls_key(&SCROLLS_BITCOIN_VK, &UtxoId(TxId([0xcd; 32]), 0), 1, &key);
    let litecoin_vk = attest_scrolls_key(&SCROLLS_LITECOIN_VK, &first_input, 1, &key);
    let forged = attest_with(
        &falcon_key(99).0,
        &SCROLLS_BITCOIN_VK,
        &scrolls_signing_nonce(&first_input, 1),
        scrolls_keys(&key),
    );
    for bad in [wrong_vout, wrong_input, litecoin_vk, forged] {
        assert_rejected(
            &with_attestations(&input, &[(1, bad)]),
            "invalid Scrolls key attestation",
        );
    }

    let other_key = attest_scrolls_key(&SCROLLS_BITCOIN_VK, &first_input, 1, &scrolls_key(7));
    assert_rejected(
        &with_attestations(&input, &[(1, other_key)]),
        "does not pay",
    );
    let extra = attest_scrolls_key(&SCROLLS_BITCOIN_VK, &first_input, 0, &key);
    assert_rejected(
        &with_attestations(&input, &[(0, extra), (1, good)]),
        "do not match `tx.scrolls`",
    );
}

#[test]
fn litecoin_scroll_outputs_need_the_litecoin_scrolls_vk() {
    let key = scrolls_key(0x42);
    let input = scroll_input(&key, ltc);
    let first_input = input.spell.tx.ins.as_ref().unwrap()[0].clone();
    let litecoin = attest_scrolls_key(&SCROLLS_LITECOIN_VK, &first_input, 1, &key);
    check(&with_attestations(&input, &[(1, litecoin)])).unwrap();

    let bitcoin = attest_scrolls_key(&SCROLLS_BITCOIN_VK, &first_input, 1, &key);
    assert_rejected(
        &with_attestations(&input, &[(1, bitcoin)]),
        "invalid Scrolls key attestation",
    );
}

#[test]
fn an_unlisted_scroll_output_is_rejected() {
    let key = scrolls_key(0x42);
    let mut input = scroll_input(&key, btc);
    input.spell.tx.scrolls = None;
    assert_rejected(&input, "is not listed in `tx.scrolls`");
}

#[test]
fn coinbase_hosted_scroll_outputs_use_the_bip34_height_nonce() {
    let key = scrolls_key(0x42);
    let mut spell = scroll_spell(3, 2);
    spell.tx.ins = Some(vec![coinbase_utxo_id(840_000)]);
    spell.tx.coins = Some(vec![
        NativeOutput {
            amount: 312_500_000,
            dest: vec![0x51],
            content: None,
        },
        NativeOutput {
            amount: 0,
            dest: vec![0x51],
            content: None,
        },
        NativeOutput {
            amount: 1_000,
            dest: scrolls_p2tr_script_pubkey(&key).to_bytes(),
            content: None,
        },
    ]);
    let nonce: [u8; 32] =
        hex::decode("8625b23fcd0597a6890e06bf889afe097283636fb46a5c763fa0c67d387aa831")
            .unwrap()
            .try_into()
            .unwrap();
    let attested = attest(&SCROLLS_BITCOIN_VK, &nonce, scrolls_keys(&key));
    let input = SpellProverInput {
        app_input: Some(accept_all_binaries()),
        v16_pubkey_attestation: None,
        scroll_attestations: Some(BTreeMap::from([(2, attested)])),
        scroll_chain: Some(Chain::Bitcoin),
        ..prover_input(spell, vec![])
    };
    check(&input).unwrap();

    let undeclared = SpellProverInput {
        scroll_chain: None,
        ..input.clone()
    };
    assert_rejected(&undeclared, "cannot determine the chain");
    let litecoin = SpellProverInput {
        scroll_chain: Some(Chain::Litecoin),
        ..input
    };
    assert_rejected(&litecoin, "invalid Scrolls key attestation");
}

fn coinbase(script_sig: &[u8]) -> Transaction {
    bitcoin_tx(vec![coinbase_input(script_sig)], vec![plain(312_500_000)])
}

#[test]
fn a_spell_bearing_coinbase_needs_a_bip34_height() {
    const HEIGHT_840000: &[u8] = &[0x03, 0x40, 0xd1, 0x0c];
    let carried = token_spell(&[1000]);
    let good = proven(coinbase(HEIGHT_840000), &carried, &SELF_VK);
    assert_eq!(
        committed(&good).tx.ins,
        Some(vec![coinbase_utxo_id(840_000)])
    );
    let spend = |source: &Transaction| {
        let spell = hosted(&[utxo(source, 0)], &token_spell(&[1000]));
        prover_input(spell, vec![btc(source.clone())])
    };
    check(&spend(&good)).unwrap();

    let proof = charms_client::bitcoin_tx::parse_spell_and_proof_from_op_return(&good)
        .unwrap()
        .1;
    let unparseable = with_spell(coinbase(&[0x4f]), &carried, &proof);
    assert_rejected(&spend(&unparseable), "not a simple transfer");
}

#[test]
fn a_spell_less_pre_bip34_coinbase_is_an_empty_prev_tx() {
    let source = coinbase(&[0x4f]);
    let mut empty = NormalizedSpell::default();
    empty.tx.outs = vec![NormalizedCharms::new()];
    let spell = hosted(&[utxo(&source, 0)], &empty);
    check(&prover_input(spell, vec![btc(source)])).unwrap();
}

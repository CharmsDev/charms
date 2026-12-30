use super::*;
use charms_client::{
    apps,
    attestation::FALCON_1024_SIG_LEN,
    cardano_tx::{CardanoTx, asset_name, original_tx_body_hash, v16_policy_id, v16_script_for_vk},
    tx::EnchantedTx,
};
use charms_data::NativeOutput;
use cml_chain::{
    Value,
    address::{Address, EnterpriseAddress},
    assets::MultiAsset,
    certs::Credential,
    crypto::{Ed25519KeyHash, Ed25519Signature, TransactionHash, Vkey, Vkeywitness},
    plutus::PlutusData,
    transaction::{
        DatumOption, Transaction as CardanoTransaction, TransactionBody, TransactionInput,
        TransactionOutput, TransactionWitnessSet,
    },
};
use cml_core::serialization::RawBytesEncoding;
use ed25519_dalek::Signer;
use pallas_crypto::hash::Hasher;

/// The unparameterized Charms main script, standing in for `V16_CARDANO_SCRIPT`.
const V16_SCRIPT_HEX: &str = "5902210101002229800aba2aba1aba0aab9faab9eaab9dab9a9bae0039bae0024888888889660033001300537540152259800800c5300103d87a80008992cc004006266e9520003300a300b0024bd7044cc00c00c0050091805800a010918049805000cdc3a400091111991194c004c02cdd5000cc03c01e44464b30013008300f37540031325980099b87323322330020020012259800800c00e2646644b30013372201400515980099b8f00a0028800c01901544cc014014c06c0110151bae3014001375a602a002602e00280a8c8c8cc004004dd59806980a1baa300d3014375400844b3001001801c4c8cc896600266e4403000a2b30013371e0180051001803202c899802802980e002202c375c602a0026eacc058004c0600050160a5eb7bdb180520004800a264b3001300a301137540031323322330020020012259800800c528456600266ebc00cc050c0600062946266004004603200280990161bab30163017301730173017301730173017301730173013375400a66e952004330143374a90011980a180a98091baa0014bd7025eb822c8080c050c054c054c054c044dd5180518089baa0018b201e301330103754003164038600a6eb0c020c03cdd5000cc03c00d222259800980400244ca600201d375c005004400c6eb8c04cc040dd5002c56600266e1d200200489919914c0040426eb801200c8028c050004c050c054004c040dd5002c5900e201c1807180780118068021801801a29344d9590031";

pub(super) fn v16_script() -> Vec<u8> {
    hex::decode(V16_SCRIPT_HEX).unwrap()
}

/// Holder of the `CARDANO_VKEY_HASH` key.
pub(super) fn cosigner() -> SigningKey {
    ed25519_key(0x21)
}

pub(super) fn vkey_hash(key: &SigningKey) -> [u8; 28] {
    *Hasher::<224>::hash(key.verifying_key().as_bytes())
}

pub(super) fn key_address(seed: u8) -> Address {
    let hash = Ed25519KeyHash::from_raw_bytes(&[seed; 28]).unwrap();
    EnterpriseAddress::new(0, Credential::new_pub_key(hash)).to_address()
}

fn spend_address(app: &App) -> Address {
    let (hash, _) = v16_script_for_vk(&v16_script(), &app.vk).unwrap();
    EnterpriseAddress::new(0, Credential::new_script(hash)).to_address()
}

fn v16_tokens(app: &App, amount: u64) -> MultiAsset {
    let mut multiasset = MultiAsset::new();
    let (policy, _) = v16_policy_id(&v16_script(), app).unwrap();
    multiasset.set(policy, asset_name(app), amount);
    multiasset
}

pub(super) fn output(address: Address, multiasset: MultiAsset) -> TransactionOutput {
    TransactionOutput::new(address, Value::new(2_000_000, multiasset), None, None)
}

/// `outputs` plus a trailing datum output carrying `(spell, proof, [0])`, spending one input.
fn carrying(
    spell: &NormalizedSpell,
    outputs: &[TransactionOutput],
    proof: Vec<u8>,
) -> CardanoTransaction {
    let datum = PlutusData::new_bytes(util::write(&(spell, proof, vec![0u32])).unwrap());
    let mut outputs = outputs.to_vec();
    outputs.push(TransactionOutput::new(
        key_address(9),
        Value::from(1_000_000u64),
        Some(DatumOption::new_datum(datum)),
        None,
    ));
    let input = TransactionInput::new(TransactionHash::from([0x41; 32]), 0);
    let mut body = TransactionBody::new(vec![input].into(), outputs, 200_000);
    let signer = Ed25519KeyHash::from_raw_bytes(&vkey_hash(&cosigner())).unwrap();
    body.required_signers = Some(vec![signer].into());
    CardanoTransaction::new(body, TransactionWitnessSet::new(), true, None)
}

fn cosign(tx: &mut CardanoTransaction, key: &SigningKey) {
    let signature = key.sign(&original_tx_body_hash(tx));
    let witness = Vkeywitness::new(
        Vkey::from_raw_bytes(key.verifying_key().as_bytes()).unwrap(),
        Ed25519Signature::from_raw_bytes(&signature.to_bytes()).unwrap(),
    );
    tx.witness_set.vkeywitnesses = Some(vec![witness].into());
}

/// A transaction carrying `spell` and its proof under `spell_vk`, cosigned by [`cosigner`].
fn v16_tx_under(
    spell_vk: &[u8; 32],
    spell: &NormalizedSpell,
    outputs: &[TransactionOutput],
) -> CardanoTransaction {
    let committed = CardanoTx::Simple(carrying(spell, outputs, vec![]))
        .spell_for_display()
        .unwrap();
    let mut tx = carrying(spell, outputs, prove(spell_vk, Chain::Cardano, &committed));
    cosign(&mut tx, &cosigner());
    tx
}

pub(super) fn v16_tx(spell: &NormalizedSpell, outputs: &[TransactionOutput]) -> CardanoTransaction {
    v16_tx_under(&SELF_VK, spell, outputs)
}

pub(super) fn cardano(tx: CardanoTransaction) -> Tx {
    Tx::Cardano(CardanoTx::Simple(tx))
}

/// `carried` spending output 0 of `source`, with one ADA-only coin per spell output.
fn spend_cardano(source: &CardanoTransaction, carried: NormalizedSpell) -> SpellProverInput {
    let mut spell = carried;
    spell.tx.ins = Some(vec![UtxoId(cardano(source.clone()).tx_id(), 0)]);
    let coin = NativeOutput {
        amount: 2_000_000,
        dest: vec![0x61; 29],
        content: None,
    };
    spell.tx.coins = Some(vec![coin; spell.tx.outs.len()]);
    prover_input(spell, vec![cardano(source.clone())])
}

#[test]
fn a_cosigned_v16_cardano_prev_tx_verifies() {
    let source = v16_tx(
        &token_spell(&[1000]),
        &[output(key_address(1), v16_tokens(&token(), 1000))],
    );
    check(&spend_cardano(&source, token_spell(&[1000]))).unwrap();
    assert_rejected(
        &spend_cardano(&source, token_spell(&[999])),
        "not a simple transfer",
    );
}

#[test]
fn non_token_state_needs_a_cosigned_v16_prev_tx() {
    let scroll = scroll_app(0x61);
    let mut carried = token_spell(&[1000]);
    carried
        .app_public_inputs
        .insert(scroll.clone(), Data::empty());
    let index = |app: &App| apps(&carried).iter().position(|a| a == app).unwrap() as u32;
    carried.tx.outs = vec![NormalizedCharms::from([
        (index(&scroll), Data::from(&"state")),
        (index(&token()), Data::from(&1000u64)),
    ])];
    let outputs = [output(spend_address(&scroll), v16_tokens(&token(), 1000))];
    let cosigned = v16_tx(&carried, &outputs);
    let token_only = |source: &CardanoTransaction| spend_cardano(source, token_spell(&[1000]));
    assert_rejected(&token_only(&cosigned), "carries a charm for app");

    let mut unsigned = cosigned.clone();
    unsigned.witness_set.vkeywitnesses = None;
    let mut wrong_key = cosigned.clone();
    cosign(&mut wrong_key, &ed25519_key(0x22));
    for tampered_witness in [unsigned, wrong_key] {
        assert_rejected(
            &token_only(&tampered_witness),
            "no valid CARDANO_VKEY witness",
        );
    }

    let mut not_required = cosigned.clone();
    not_required.body.required_signers = None;
    cosign(&mut not_required, &cosigner());
    let other_vk = v16_tx_under(&[0x17; 32], &carried, &outputs);
    for plain in [not_required, other_vk] {
        check(&token_only(&plain)).unwrap();
    }
}

#[test]
fn a_plain_transfer_is_read_from_the_ledger() {
    let plain = carrying(
        &token_spell(&[1000]),
        &[output(
            spend_address(&scroll_app(0x61)),
            v16_tokens(&token(), 7),
        )],
        vec![0; FALCON_1024_SIG_LEN],
    );
    assert_rejected(
        &spend_cardano(&plain, token_spell(&[1000])),
        "not a simple transfer",
    );
    check(&spend_cardano(&plain, token_spell(&[7]))).unwrap();
}

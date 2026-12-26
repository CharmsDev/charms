//! AE8: `METADATA_VK` signs a reference NFT's metadata at the height a Bitcoin finality
//! certificate proves.

use bitcoin::hashes::Hash;
use charms_client::{
    SpellProverInput, bitcoin_tx::BitcoinTx, ethereum_tx::metadata_v16_digest,
    finality::{FinalityCert, bitcoin_finality_message}, tx::{Chain, to_serialized_pv},
};
use charms_data::{App, B32, Data, TOKEN, util};
use charms_metadata_guest::{Pins, process};

use crate::{
    fixtures::*,
    flows::{certified, flows, hex_field, verify_bip340},
    world::{FALCON, assert_refused_because, outcome, world},
};

#[test]
fn metadata_vk_signs_the_v16_digest_at_the_certified_height() {
    let f = flows();
    let w = world();
    let flow = &f.metadata;
    assert_eq!(flow.version, (1 << 63) + FINAL_HEIGHT);
    let vector = metadata_vector();
    let vector_app = App {
        tag: TOKEN,
        identity: B32(hex_field(&vector, "identity")),
        vk: B32(hex_field(&vector, "vk")),
    };
    assert_eq!(app_key(&vector_app), hex_field(&vector, "appKey"));

    let metadata_hash = hex_field(&vector, "metadataHash");
    let app_key = app_key(&metadata_token());
    let digest = |chain_id, proxy: &[u8; 20], version| {
        metadata_v16_digest(chain_id, proxy, &app_key, version, &metadata_hash)
    };
    assert_eq!(flow.digest, digest(ETH_CHAIN_ID, &ETH_CHARMS_PROXY, flow.version));
    let native = process(&util::write(&flow.stdin).unwrap(), &Pins::from_deployment(&w.pins));
    assert_eq!(native.unwrap(), flow.digest, "teeVM signed what the native guest outputs");
    assert!(verify_bip340(&w.metadata_pubkey, &flow.digest, &flow.signature));
    assert_eq!(w.pins.metadata_signer_v16_pubkey, Some(w.metadata_pubkey));
    for replayed in [
        digest(ETH_CHAIN_ID + 1, &ETH_CHARMS_PROXY, flow.version),
        digest(ETH_CHAIN_ID, &[0x33; 20], flow.version),
        digest(ETH_CHAIN_ID, &ETH_CHARMS_PROXY, flow.version + 1),
    ] {
        assert!(!verify_bip340(&w.metadata_pubkey, &replayed, &flow.signature));
    }
}

#[test]
fn metadata_vk_refuses_uncertified_or_forged_certificates_and_other_vks() {
    let f = flows();
    let w = world();
    let flow = &f.metadata;
    let tx = flow.proven.tx.clone();
    let txid = tx.compute_txid().to_byte_array();
    let message = bitcoin_finality_message(&txid, FINAL_HEIGHT);
    let forged_signature = sign_finality(LITECOIN_FINALITY, &message);

    let foreign_proof = {
        let teevm = w.teevm();
        let foreign_vk = w.dev.metadata.vk();
        let (_, foreign_key) = w.attested_key(&teevm, &foreign_vk, &[0; 32], FALCON);
        let input = SpellProverInput {
            self_spell_vk: foreign_vk,
            v16_pubkey_attestation: Some(foreign_key),
            ..flow.proven.input.clone()
        };
        let response = w.spell_check(&teevm, &input).result.unwrap();
        let public_values = to_serialized_pv(16, &foreign_vk, Chain::Bitcoin, &input.spell);
        assert_eq!(response.committed.as_slice(), public_values);
        response.signatures[&FALCON].to_vec()
    };
    let mut foreign_tx = tx.clone();
    foreign_tx.output.pop();
    let carried = spell_of(&[vec![(reference_nft(), Data::from(&reference_data()))]]);
    let foreign_tx = with_spell(foreign_tx, &carried, &foreign_proof);

    let input = |tx: BitcoinTx, app: App| MetadataGuestInput {
        tx,
        app,
        ..flow.stdin.clone()
    };
    let uncertified = "the Bitcoin finality certificate does not verify";
    let cases = [
        (
            "no finality certificate",
            input(BitcoinTx::Simple(tx.clone()), metadata_token()),
            "the transaction needs a Bitcoin finality certificate",
        ),
        (
            "a certificate by another key",
            input(
                BitcoinTx::extended(
                    tx.clone(),
                    None,
                    Some(FinalityCert {
                        block_height: FINAL_HEIGHT,
                        signature: forged_signature,
                    }),
                ),
                metadata_token(),
            ),
            uncertified,
        ),
        (
            "a certificate for another height",
            input(
                BitcoinTx::extended(
                    tx.clone(),
                    None,
                    Some(FinalityCert {
                        block_height: FINAL_HEIGHT + 1,
                        signature: sign_finality(BITCOIN_FINALITY, &message),
                    }),
                ),
                metadata_token(),
            ),
            uncertified,
        ),
        (
            "a token whose reference NFT it does not create",
            input(certified(tx.clone(), FINAL_HEIGHT), token()),
            "the transaction does not create the reference NFT",
        ),
        (
            "a spell proven under another VK",
            input(certified(foreign_tx, FINAL_HEIGHT), metadata_token()),
            "the spell does not verify",
        ),
    ];
    let pins = Pins::from_deployment(&w.pins);
    let teevm = w.teevm();
    for (why, stdin, reason) in cases {
        let stdin = util::write(&stdin).unwrap();
        let native = outcome(process(&stdin, &pins));
        let run = teevm.run(w.user, &w.dev.metadata.vk(), &stdin, schnorr(), [0; 32], None);
        eprintln!("{why}: {:?}; natively: {native}", run.result);
        assert_refused_because(&run.result, &native, reason);
    }
}

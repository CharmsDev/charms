//! AE10: how each module may and may not be deployed.

use std::collections::BTreeSet;

use candid::Principal;
use charms_client::scrolls::{ScrollsPubkey, verify_ecdsa_low_s};
use charms_data::util;
use serde_bytes::ByteBuf;
use teevm_core::{
    DeployResult, Error as CanisterError, ModuleMetadata, SignatureScheme, Signed, module_hash,
};
use teevm_pocket_tests::{guests::with_custom_section, teevm::TeeVm};

use crate::{
    fixtures::{EthVerifierInput, schnorr},
    flows::{ECDSA, SCHNORR, flows, verify_bip340},
    world::{DevKey, World, assert_refused_because, outcome, world},
};

const SECTION: &str = "teevm-pocket-tests";
const FROZEN_VERSION: u32 = u32::MAX;

fn invalid(result: DeployResult, message: &str) {
    match result {
        Err(CanisterError::InvalidArgument(m)) if m == message => {}
        other => panic!("expected InvalidArgument({message:?}), got {other:?}"),
    }
}

fn version_of(teevm: &TeeVm, vk: &[u8; 32]) -> u32 {
    match teevm.module_metadata(vk) {
        Ok(ModuleMetadata::Updatable { version, .. }) => version,
        other => panic!("not an updatable module: {other:?}"),
    }
}

fn runtime_key(
    w: &World,
    teevm: &TeeVm,
    vk: &[u8; 32],
    nonce: &[u8; 32],
    scheme: SignatureScheme,
) -> Vec<u8> {
    w.attested_key(teevm, vk, nonce, scheme).0
}

#[test]
fn the_spell_checker_deploys_once_and_is_never_replaced() {
    let w = world();
    let teevm = w.teevm();
    let wasm = &w.guests.spell_checker;
    let ok = teevm.deploy_via_relay(wasm, &w.spell_vk, None).unwrap();
    assert_eq!(ok.vk.as_slice(), w.spell_vk, "redeploying the same bytes is a no-op");

    let signed = w.dev.metadata.sign(1, wasm, None);
    let forbidden = "signed is not allowed for an immutable module";
    invalid(teevm.deploy_via_relay(wasm, &w.spell_vk, Some(signed)), forbidden);
    let other = with_custom_section(wasm, SECTION, b"replacement");
    let signed = w.dev.metadata.sign(2, &other, Some(module_hash(wasm)));
    invalid(teevm.deploy_via_relay(&other, &w.spell_vk, Some(signed)), forbidden);
    invalid(
        teevm.deploy_via_relay(&other, &w.spell_vk, None),
        "vk does not match the wasm",
    );

    assert_eq!(teevm.module_metadata(&w.spell_vk), Ok(ModuleMetadata::Immutable));
    let (key, _) = w.attested_key(&teevm, &w.spell_vk, &[0; 32], SignatureScheme::Fn_Dsa_1024_V0_4_0);
    assert_eq!(key, w.falcon_pubkey());
}

#[test]
fn f6_replacement_keeps_each_guests_vk_and_runtime_keys() {
    let f = flows();
    let w = world();
    let teevm = w.teevm();
    let bitcoin_scroll = &f.bitcoin_spend.inputs[0];
    let litecoin_scroll = &f.litecoin_spend.inputs[0];
    let dogecoin_scroll = &f.dogecoin_spend.inputs[0];
    let guests: [(&str, &DevKey, &Vec<u8>, [u8; 32], SignatureScheme); 5] = [
        ("scrolls-bitcoin", &w.dev.scrolls_bitcoin, &w.guests.scrolls_bitcoin, bitcoin_scroll.signing_nonce, SCHNORR),
        ("scrolls-litecoin", &w.dev.scrolls_litecoin, &w.guests.scrolls_litecoin, litecoin_scroll.signing_nonce, SCHNORR),
        ("scrolls-dogecoin", &w.dev.scrolls_dogecoin, &w.guests.scrolls_dogecoin, dogecoin_scroll.signing_nonce, ECDSA),
        ("eth-verifier", &w.dev.eth_verifier, &w.guests.eth_verifier, [0; 32], SCHNORR),
        ("metadata", &w.dev.metadata, &w.guests.metadata, [0; 32], SCHNORR),
    ];
    for (name, dev, original, nonce, scheme) in guests {
        let vk = dev.vk();
        let initial_key = runtime_key(w, &teevm, &vk, &nonce, scheme);
        assert_eq!(version_of(&teevm, &vk), 1, "{name} starts at version 1");

        let equal = with_custom_section(original, SECTION, b"equal version");
        let signed = dev.sign(1, &equal, Some(module_hash(original)));
        let deployed = teevm.deploy(w.user, &equal, &vk, Some(signed)).unwrap();
        assert_eq!(deployed.vk.as_slice(), vk);
        assert_eq!(version_of(&teevm, &vk), 1);
        assert_eq!(runtime_key(w, &teevm, &vk, &nonce, scheme), initial_key, "{name}");

        let higher = with_custom_section(original, SECTION, b"higher version");
        let signed = dev.sign(2, &higher, Some(module_hash(&equal)));
        let deployed = teevm.deploy(w.user, &higher, &vk, Some(signed)).unwrap();
        assert_eq!(deployed.vk.as_slice(), vk);
        assert_eq!(version_of(&teevm, &vk), 2);
        assert_eq!(runtime_key(w, &teevm, &vk, &nonce, scheme), initial_key, "{name}");
    }
    assert_eq!(
        bitcoin_scroll.pubkey.to_bytes(),
        runtime_key(w, &teevm, &w.dev.scrolls_bitcoin.vk(), &bitcoin_scroll.signing_nonce, SCHNORR),
    );
    assert_eq!(
        dogecoin_scroll.pubkey.to_bytes(),
        runtime_key(w, &teevm, &w.dev.scrolls_dogecoin.vk(), &dogecoin_scroll.signing_nonce, ECDSA),
    );
    assert_eq!(
        w.eth_verifier_pubkey.as_slice(),
        runtime_key(w, &teevm, &w.dev.eth_verifier.vk(), &[0; 32], SCHNORR).as_slice(),
    );
    assert_eq!(
        w.metadata_pubkey.as_slice(),
        runtime_key(w, &teevm, &w.dev.metadata.vk(), &[0; 32], SCHNORR).as_slice(),
    );

    // The replaced guests still verify proofs under the pinned SPELL_VK and V16_FALCON_PUBKEY.
    for (dev, scroll) in [
        (&w.dev.scrolls_bitcoin, bitcoin_scroll),
        (&w.dev.scrolls_litecoin, litecoin_scroll),
        (&w.dev.scrolls_dogecoin, dogecoin_scroll),
    ] {
        let scheme = scroll.pubkey.scheme();
        let run = teevm.run(
            w.user,
            &dev.vk(),
            &scroll.stdin,
            BTreeSet::from([scheme]),
            scroll.signing_nonce,
            Some(scroll.sighash.to_vec()),
        );
        let signature: [u8; 64] = run.result.unwrap().signatures[&scheme].to_vec().try_into().unwrap();
        match scroll.pubkey {
            ScrollsPubkey::Schnorr(pk) => {
                assert!(verify_bip340(&pk.serialize(), &scroll.sighash, &signature));
            }
            ScrollsPubkey::Ecdsa(pk) => {
                assert!(verify_ecdsa_low_s(&pk, &scroll.sighash, &signature));
            }
        }
    }
    let ethereum = &f.ethereum;
    let stdin = util::write(&ethereum.stdin).unwrap();
    let run = teevm.run(w.user, &w.dev.eth_verifier.vk(), &stdin, schnorr(), [0; 32], Some(ethereum.digest.to_vec()));
    let signature = &run.result.unwrap().signatures[&SCHNORR];
    assert!(verify_bip340(&w.eth_verifier_pubkey, &ethereum.digest, signature));
    let metadata = &f.metadata;
    let stdin = util::write(&metadata.stdin).unwrap();
    let run = teevm.run(w.user, &w.dev.metadata.vk(), &stdin, schnorr(), [0; 32], Some(metadata.digest.to_vec()));
    let signature = &run.result.unwrap().signatures[&SCHNORR];
    assert!(verify_bip340(&w.metadata_pubkey, &metadata.digest, signature));

    // ...and still reject a proof committed to any other VK.
    let foreign = EthVerifierInput {
        spell_vk: [0x17; 32],
        ..ethereum.stdin.clone()
    };
    let stdin = util::write(&foreign).unwrap();
    let native = outcome(charms_eth_verifier_guest::process(
        &stdin,
        &charms_eth_verifier_guest::Pins::from_deployment(&w.pins),
    ));
    let run = teevm.run(w.user, &w.dev.eth_verifier.vk(), &stdin, schnorr(), [0; 32], None);
    assert_refused_because(&run.result, &native, "spell_vk is not the pinned SPELL_VK");
}

#[test]
fn cardano_vk_refuses_every_deploy_f6_does_not_allow() {
    let w = world();
    let teevm = w.teevm();
    let vk = w.dev.cardano.vk();
    let current = &w.guests.cardano;
    let current_hash = module_hash(current);
    let stub_hash = module_hash(&w.guests.cardano_stub);
    let next = with_custom_section(current, SECTION, b"refused");
    let before = teevm.module_metadata(&vk).unwrap();
    let probe_credits = teevm.credits(w.probe);
    let deploy = |caller: Principal, signed: Signed| teevm.deploy(caller, &next, &vk, Some(signed));

    // Refused before charging: the probe's credit is untouched.
    invalid(
        deploy(w.probe, w.dev.cardano.sign(1, &next, Some(current_hash))),
        "version must not be lower than 2, got 1",
    );
    invalid(
        deploy(w.probe, w.dev.cardano.sign(3, &next, None)),
        "previous wasm hash is required to replace a deployed module",
    );
    invalid(
        deploy(w.probe, w.dev.cardano.sign(3, &next, Some(stub_hash))),
        "previous wasm hash does not match the deployed module",
    );
    invalid(
        deploy(w.probe, w.dev.metadata.sign(3, &next, Some(current_hash))),
        "public key does not match the stored key",
    );
    let ed25519 = Signed {
        version: 3,
        signature_scheme: SignatureScheme::Ed25519,
        public_key: ByteBuf::from(w.cardano_vkey.to_vec()),
        previous_hash: Some(ByteBuf::from(current_hash.to_vec())),
        signature: ByteBuf::from(vec![0; 64]),
    };
    invalid(deploy(w.probe, ed25519), "signature scheme does not match the stored scheme");
    invalid(
        teevm.deploy(w.probe, &next, &vk, None),
        "signed is required for an updatable module",
    );
    assert_eq!(teevm.credits(w.probe), probe_credits, "nothing was charged");

    // Checked after charging.
    let mut forged = w.dev.cardano.sign(3, &next, Some(current_hash));
    forged.signature[100] ^= 1;
    invalid(deploy(w.user, forged), "signature did not verify");
    let signed_for_other_bytes = w.dev.cardano.sign(3, current, Some(current_hash));
    invalid(deploy(w.user, signed_for_other_bytes), "signature did not verify");

    assert_eq!(teevm.module_metadata(&vk).unwrap(), before);
    let (vkey, _) = w.attested_key(&teevm, &vk, &[0; 32], SignatureScheme::Ed25519);
    assert_eq!(vkey, w.cardano_vkey);
}

#[test]
fn chain_guests_refuse_an_unsigned_deploy() {
    let w = world();
    let teevm = w.teevm();
    let probe_credits = teevm.credits(w.probe);
    for (dev, wasm) in [
        (&w.dev.scrolls_bitcoin, &w.guests.scrolls_bitcoin),
        (&w.dev.scrolls_litecoin, &w.guests.scrolls_litecoin),
        (&w.dev.scrolls_dogecoin, &w.guests.scrolls_dogecoin),
        (&w.dev.cardano, &w.guests.cardano),
        (&w.dev.eth_verifier, &w.guests.eth_verifier),
        (&w.dev.metadata, &w.guests.metadata),
    ] {
        invalid(
            teevm.deploy(w.probe, wasm, &dev.vk(), None),
            "signed is required for an updatable module",
        );
    }
    assert_eq!(teevm.credits(w.probe), probe_credits);
}

#[test]
fn a_frozen_module_takes_no_further_deploy() {
    let w = world();
    let teevm = w.teevm();
    let dev = DevKey::generate(106);
    let vk = dev.vk();
    let first = &w.guests.cardano_stub;
    teevm.deploy(w.user, first, &vk, Some(dev.sign(1, first, None))).unwrap();
    let frozen = with_custom_section(first, SECTION, b"frozen");
    let signed = dev.sign(FROZEN_VERSION, &frozen, Some(module_hash(first)));
    teevm.deploy(w.user, &frozen, &vk, Some(signed)).unwrap();
    assert_eq!(version_of(&teevm, &vk), FROZEN_VERSION);

    let later = with_custom_section(first, SECTION, b"after the freeze");
    let probe_credits = teevm.credits(w.probe);
    for version in [FROZEN_VERSION, 2] {
        let signed = dev.sign(version, &later, Some(module_hash(&frozen)));
        invalid(
            teevm.deploy(w.probe, &later, &vk, Some(signed)),
            "updatable module is frozen",
        );
    }
    assert_eq!(teevm.credits(w.probe), probe_credits);
}

#[test]
fn anonymous_callers_are_refused() {
    let w = world();
    let teevm = w.teevm();
    let anonymous = Principal::anonymous();
    let dev = DevKey::generate(107);
    let wasm = &w.guests.cardano_stub;
    let refused = CanisterError::Unauthorized("paid methods need an authenticated caller".to_string());
    let deployed = teevm.deploy(anonymous, wasm, &dev.vk(), Some(dev.sign(1, wasm, None)));
    assert_eq!(deployed, Err(refused.clone()));
    let keys = teevm.public_keys(anonymous, &w.spell_vk, &[0; 32], schnorr());
    assert_eq!(keys, Err(refused.clone()));
    let prepared = teevm.prepare(anonymous, &w.spell_vk, &[7; 32]).unwrap_err();
    assert_eq!(prepared.error, refused);
}

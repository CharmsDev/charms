//! The canister and keys every other test stands on (AE10's bootstrap half).

use std::collections::BTreeSet;

use charms_client::pins::V16DeploymentPins;
use pallas_crypto::hash::Hasher;
use teevm_core::{ModuleMetadata, SignatureScheme, module_hash};
use teevm_pocket_tests::{guests::repo_root, hedge::check_value, teevm::HedgeState};

use crate::world::{FALCON, HEDGE_SECRET, assert_refused, world};

#[test]
fn the_hedge_secret_is_provisioned() {
    let w = world();
    assert_eq!(w.provisioned.state, HedgeState::Ready);
    let check = w.provisioned.check_value.as_ref().map(|value| value.to_vec());
    assert_eq!(check, Some(check_value(&HEDGE_SECRET).to_vec()));
    assert_eq!(w.teevm().hedge_status(), Ok(w.provisioned.clone()));
}

#[test]
fn the_attestation_key_is_certified_in_the_ic_state_tree() {
    let w = world();
    let teevm = w.teevm();
    let response = teevm.attestation_key();
    assert_eq!(response.public_key, w.attestation_key.public_key);
    teevm.verify_attestation_key(&response).unwrap();

    let mut other_key = response.clone();
    other_key.public_key[0] ^= 1;
    let err = teevm.verify_attestation_key(&other_key).unwrap_err();
    assert_eq!(err.to_string(), "the certificate does not certify the attestation key");
    let mut forged = response;
    let last = forged.certificate.len() - 1;
    forged.certificate[last] ^= 1;
    assert!(teevm.verify_attestation_key(&forged).is_err());
}

#[test]
fn every_module_has_its_own_vk() {
    let w = world();
    let vks = [
        w.spell_vk,
        w.dev.scrolls_bitcoin.vk(),
        w.dev.scrolls_litecoin.vk(),
        w.dev.scrolls_dogecoin.vk(),
        w.dev.cardano.vk(),
        w.dev.eth_verifier.vk(),
        w.dev.metadata.vk(),
    ];
    assert_eq!(BTreeSet::from(vks).len(), vks.len());
    let dev_keys = [
        &w.dev.scrolls_bitcoin.public,
        &w.dev.scrolls_litecoin.public,
        &w.dev.scrolls_dogecoin.public,
        &w.dev.cardano.public,
        &w.dev.eth_verifier.public,
        &w.dev.metadata.public,
    ];
    assert_eq!(BTreeSet::from(dev_keys).len(), dev_keys.len());

    let json = serde_json::to_string(&w.pins).unwrap();
    assert_eq!(V16DeploymentPins::from_json(&json).unwrap(), w.pins);
}

#[test]
fn cardano_vk_bootstraps_from_a_stub_that_cannot_sign() {
    let w = world();
    assert_refused(&w.stub_run.result);
    assert_eq!(w.stub_run.instructions, None, "a trapped run logs no count");

    let teevm = w.teevm();
    let cardano_vk = w.dev.cardano.vk();
    let Ok(ModuleMetadata::Updatable {
        version,
        signature_scheme,
        public_key,
        previous_hash,
        ..
    }) = teevm.module_metadata(&cardano_vk)
    else {
        panic!("CARDANO_VK holds an updatable module");
    };
    assert_eq!((version, signature_scheme), (2, FALCON));
    assert_eq!(public_key.as_slice(), w.dev.cardano.public);
    let stub_hash = module_hash(&w.guests.cardano_stub);
    assert_eq!(previous_hash.map(|hash| hash.into_vec()), Some(stub_hash.to_vec()));

    let (vkey, _) = w.attested_key(&teevm, &cardano_vk, &[0; 32], SignatureScheme::Ed25519);
    assert_eq!(vkey, w.cardano_vkey, "the replacement keeps CARDANO_VKEY");
    assert_eq!(*Hasher::<224>::hash(&vkey), w.cardano_vkey_hash);
    assert_eq!(w.pins.cardano_vkey_hash, Some(w.cardano_vkey_hash));
    assert_eq!(w.pins.v16_cardano_script.as_ref(), Some(&w.scripts.v16_charms));

    let aiken_toml = std::fs::read_to_string(repo_root().join("cardano/aiken.toml")).unwrap();
    assert!(
        aiken_toml.contains(&"00".repeat(28)),
        "the validator compiled in a copy; cardano/aiken.toml keeps its placeholder"
    );
}

#[test]
fn the_spell_checker_is_immutable_and_publishes_the_v16_falcon_key() {
    let w = world();
    let teevm = w.teevm();
    assert_eq!(teevm.module_metadata(&w.spell_vk), Ok(ModuleMetadata::Immutable));
    let (key, _) = w.attested_key(&teevm, &w.spell_vk, &[0; 32], FALCON);
    assert_eq!(key, w.falcon_pubkey());
    assert_eq!(w.pins.v16_falcon_pubkey.as_deref(), Some(key.as_slice()));
    assert_eq!(w.pins.spell_vk, Some(w.spell_vk));
}
//! Extract a spell from a chain transaction and verify it.
//!
//! [`extract_and_verify_spell`] uses the [`SPELL_VK`] and pins compiled into this build.
//! The `wasm32-wasip3` component, built with `--features component`, exports the same check as
//! `extract-and-verify-spell`. Default features verify released v0 to v15 Groth16 proofs. They also
//! compile the Litecoin scrypt header-chain checker. Build with `--no-default-features`
//! to leave those checks out.
//! This crate does not prove spells.

#![warn(missing_docs)]

use charms_client::tx::Tx;
pub use charms_client::{
    CURRENT_VERSION, NormalizedCharms, NormalizedSpell, NormalizedTransaction, VerificationPins,
    bitcoin_tx, cardano_tx, request, tx,
};
pub use charms_data::pins::V16DeploymentPins;

#[cfg(all(feature = "component", target_os = "wasi", target_env = "p3"))]
mod component;

include!(concat!(env!("OUT_DIR"), "/pins.rs"));

/// Every deployment pin this build was compiled with, including those [`VerificationPins`]
/// does not carry.
pub fn compiled_deployment_pins() -> V16DeploymentPins {
    V16DeploymentPins::from_json(DEPLOYMENT_PINS_JSON)
        .expect("build.rs validated the deployment pins")
}

/// The [`VerificationPins`] this build was compiled with. Unpinned keys fail closed.
pub fn compiled_pins() -> VerificationPins {
    VerificationPins::from_deployment_pins(&compiled_deployment_pins())
}

/// The spell `tx` carries, verified under [`SPELL_VK`] and [`compiled_pins`].
pub fn extract_and_verify_spell(tx: &Tx) -> Result<NormalizedSpell, String> {
    extract_and_verify_spell_with_pins(tx, &SPELL_VK, &compiled_pins())
}

/// CBOR of the spell [`extract_and_verify_spell`] returns for JSON `tx_json`.
///
/// CBOR is the protocol encoding. JSON cannot represent every [`charms_data::Data`] map key.
pub fn extract_and_verify_spell_cbor(tx_json: &str) -> Result<Vec<u8>, String> {
    let tx: Tx = serde_json::from_str(tx_json).map_err(|e| e.to_string())?;
    let spell = extract_and_verify_spell(&tx)?;
    charms_data::util::write(&spell).map_err(|e| e.to_string())
}

/// The spell `tx` carries, verified under `spell_vk` and `pins`.
pub fn extract_and_verify_spell_with_pins(
    tx: &Tx,
    spell_vk: &[u8; 32],
    pins: &VerificationPins,
) -> Result<NormalizedSpell, String> {
    charms_client::tx::committed_normalized_spell(spell_vk, tx, pins).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use charms_client::{
        attestation::test_support::{keygen_falcon_1024, sign_falcon_1024},
        ethereum_tx::record_with_proof,
        tx::to_serialized_pv,
    };
    use charms_data::{NativeOutput, TxId, UtxoId};
    use rand_chacha::{ChaCha20Rng, rand_core::SeedableRng};

    #[test]
    fn the_compiled_deployment_pins_are_the_pins_the_build_environment_set() {
        let set = V16DeploymentPins::from_env(|name| std::env::var(name).ok()).unwrap();
        assert_eq!(compiled_deployment_pins(), set);
    }

    #[test]
    fn the_compiled_constants_match_the_compiled_pins() {
        let pins = compiled_deployment_pins();
        assert_eq!(SPELL_VK, pins.spell_vk.unwrap_or([0; 32]));
        assert_eq!(V16_FALCON_PUBKEY, pins.v16_falcon_pubkey.as_deref());
        assert_eq!(
            compiled_pins(),
            VerificationPins::from_deployment_pins(&pins)
        );
        if pins == V16DeploymentPins::default() {
            assert_eq!(SPELL_VK, [0; 32]);
            assert_eq!(V16_FALCON_PUBKEY, None);
            assert_eq!(compiled_pins(), VerificationPins::default());
        }
    }

    fn released_pre_v16_txs() -> Vec<Tx> {
        [
            include_str!("../test/bitcoin-tx.json"),
            include_str!("../test/cardano-tx.json"),
        ]
        .into_iter()
        .map(|json| serde_json::from_str(json).unwrap())
        .collect()
    }

    #[cfg(not(feature = "pre-v16-groth16"))]
    #[test]
    fn released_pre_v16_spells_need_the_groth16_verifier() {
        for tx in released_pre_v16_txs() {
            let spell = tx::extract_spell_for_display(&tx).unwrap();
            assert!(spell.version < CURRENT_VERSION);
            let err = extract_and_verify_spell(&tx).unwrap_err();
            assert!(err.contains("pre-v16-groth16"), "{err}");
        }
    }

    #[cfg(feature = "pre-v16-groth16")]
    #[test]
    fn released_pre_v16_spells_verify() {
        for tx in released_pre_v16_txs() {
            let spell = extract_and_verify_spell(&tx).unwrap();
            assert!(spell.version < CURRENT_VERSION);
            assert_eq!(
                spell.tx.ins,
                tx::extract_spell_for_display(&tx).unwrap().tx.ins
            );
        }
    }

    #[cfg(feature = "pre-v16-groth16")]
    #[test]
    fn cbor_extract_and_verify_matches_the_typed_check() {
        let tx_json = include_str!("../test/bitcoin-tx.json");
        let spell_cbor = extract_and_verify_spell_cbor(tx_json).unwrap();
        let spell: NormalizedSpell = charms_data::util::read(spell_cbor.as_slice()).unwrap();
        let tx: Tx = serde_json::from_str(tx_json).unwrap();
        assert_eq!(spell, extract_and_verify_spell(&tx).unwrap());
        assert_eq!(spell.version, 12);
    }

    #[test]
    fn cbor_keeps_data_maps_with_non_string_keys() {
        let data = charms_data::Data::from(&ciborium::Value::Map(vec![(
            ciborium::Value::Bytes(vec![1, 2, 3]),
            ciborium::Value::Integer(7.into()),
        )]));
        let bytes = charms_data::util::write(&data).unwrap();
        let decoded: charms_data::Data = charms_data::util::read(bytes.as_slice()).unwrap();
        assert_eq!(decoded, data);
        serde_json::to_string(&data).expect_err("JSON rejects byte-string map keys");
    }

    #[cfg(feature = "spv")]
    #[test]
    fn a_litecoin_scrypt_header_chain_is_final() {
        let json = include_str!("../test/litecoin-block-proof.json");
        let carried: charms_client::litecoin_tx::LitecoinCarried =
            serde_json::from_str(json).unwrap();
        assert!(carried.scrypt_chain_is_final());

        let mut short: serde_json::Value = serde_json::from_str(json).unwrap();
        short["headers"].as_array_mut().unwrap().pop();
        let short: charms_client::litecoin_tx::LitecoinCarried =
            serde_json::from_value(short).unwrap();
        assert!(!short.scrypt_chain_is_final());
    }

    #[test]
    fn a_v16_ethereum_record_verifies_under_its_spell_vk_and_falcon_key() {
        let mut spell = NormalizedSpell::default();
        spell.tx.ins = Some(vec![UtxoId(TxId([9; 32]), 0)]);
        spell.tx.outs = vec![NormalizedCharms::new()];
        spell.tx.coins = Some(vec![NativeOutput {
            amount: 0,
            dest: vec![1; 20],
            content: None,
        }]);
        let spell_vk = [7; 32];
        let mut rng = ChaCha20Rng::seed_from_u64(16);
        let (secret_key, public_key) = keygen_falcon_1024(&mut rng);
        let public_values = to_serialized_pv(CURRENT_VERSION, &spell_vk, &spell);
        let falcon_proof = sign_falcon_1024(&secret_key, &public_values, &mut rng).unwrap();
        let proof = [vec![0; 64], falcon_proof].concat();
        let record = record_with_proof(&spell, proof, 1, [0x33; 20], spell_vk).unwrap();
        let tx = Tx::Ethereum(record);

        let pins = VerificationPins {
            v16_falcon_pubkey: Some(public_key),
            ..compiled_pins()
        };
        assert_eq!(
            extract_and_verify_spell_with_pins(&tx, &spell_vk, &pins).unwrap(),
            spell
        );
        extract_and_verify_spell_with_pins(&tx, &[8; 32], &pins).expect_err("another spell VK");
        extract_and_verify_spell_with_pins(&tx, &spell_vk, &VerificationPins::default())
            .expect_err("no V16_FALCON_PUBKEY");
    }
}

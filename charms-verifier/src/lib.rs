//! Extract a spell from a chain transaction and verify it.
//!
//! [`extract_and_verify_spell`] uses the [`SPELL_VK`] and pins compiled into this build.
//! The `wasm32-wasip3` component, built with `--features component`, exports the same check as
//! `extract-and-verify-spell`. Default features verify released v0 to v15 Groth16 proofs.
//! Build with `--no-default-features` to leave those checks out.
//! This crate does not prove spells.

#![warn(missing_docs)]

use charms_client::tx::Tx;
pub use charms_client::{
    CURRENT_VERSION, NormalizedCharms, NormalizedSpell, NormalizedTransaction, VerificationPins,
    bitcoin_tx, cardano_tx, pins::V16DeploymentPins, request, tx, utxo_tx,
};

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
        let default_pins = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("v16-mainnet-pins.json")
            .into_os_string()
            .into_string()
            .expect("default pins path is valid UTF-8");
        let set = V16DeploymentPins::from_env(|name| match std::env::var(name) {
            Ok(v) => Some(v),
            Err(std::env::VarError::NotPresent) => {
                (name == charms_client::pins::PINS_FILE_ENV).then(|| default_pins.clone())
            }
            Err(std::env::VarError::NotUnicode(_)) => panic!("{name} is not valid UTF-8"),
        })
        .unwrap();
        assert_eq!(compiled_deployment_pins(), set);
    }

    #[test]
    fn the_default_build_embeds_the_production_mainnet_pins() {
        if std::env::var_os(charms_client::pins::PINS_FILE_ENV).is_some()
            || std::env::vars_os().any(|(k, _)| {
                k.to_string_lossy()
                    .starts_with(charms_client::pins::PIN_ENV_PREFIX)
            })
        {
            return;
        }
        let mainnet = V16DeploymentPins::from_json(include_str!("../v16-mainnet-pins.json"))
            .expect("committed v16-mainnet-pins.json must be valid");
        assert_eq!(compiled_deployment_pins(), mainnet);
        assert_ne!(SPELL_VK, [0; 32]);
        assert!(V16_FALCON_PUBKEY.is_some());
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

    #[test]
    fn v16_utxo_commitment_op_return_verifies_for_bitcoin_and_dogecoin() {
        fn encode_hex(bytes: &[u8]) -> String {
            bytes.iter().map(|b| format!("{b:02x}")).collect()
        }

        let prev_txid = [0x11u8; 32];
        // P2PKH output script: OP_DUP OP_HASH160 PUSH20(<hash>) OP_EQUALVERIFY OP_CHECKSIG
        let mut coin_script = vec![0x76, 0xa9, 0x14];
        coin_script.extend_from_slice(&[0x22; 20]);
        coin_script.extend_from_slice(&[0x88, 0xac]);
        let coin_amount: u64 = 10_000_000;

        let mut carried = NormalizedSpell::default();
        carried.tx.outs = vec![NormalizedCharms::new()];

        let mut committed = carried.clone();
        committed.tx.ins = Some(vec![UtxoId(TxId(prev_txid), 0)]);
        committed.tx.coins = Some(vec![NativeOutput {
            amount: coin_amount,
            dest: coin_script.clone(),
            content: None,
        }]);

        let spell_vk = [0x16; 32];
        let mut rng = ChaCha20Rng::seed_from_u64(42);
        let (secret_key, public_key) = keygen_falcon_1024(&mut rng);

        let build_tx = |chain: tx::Chain, rng: &mut ChaCha20Rng| -> (String, Vec<u8>) {
            let public_values = to_serialized_pv(CURRENT_VERSION, &spell_vk, chain, &committed);
            let proof = sign_falcon_1024(&secret_key, &public_values, rng).unwrap();
            let spell_cbor = charms_data::util::write(&(&carried, proof)).unwrap();

            let commitment_script = utxo_tx::spell_commitment_op_return(&spell_cbor);
            assert_eq!(commitment_script.len(), 39);

            let mut raw_tx = Vec::new();
            raw_tx.extend_from_slice(&2u32.to_le_bytes()); // version 2
            raw_tx.push(1); // 1 input
            raw_tx.extend_from_slice(&prev_txid);
            raw_tx.extend_from_slice(&0u32.to_le_bytes()); // vout 0
            raw_tx.push(0); // empty script_sig
            raw_tx.extend_from_slice(&u32::MAX.to_le_bytes()); // sequence
            raw_tx.push(2); // 2 outputs
            raw_tx.extend_from_slice(&coin_amount.to_le_bytes());
            raw_tx.push(coin_script.len() as u8);
            raw_tx.extend_from_slice(&coin_script);
            raw_tx.extend_from_slice(&0u64.to_le_bytes());
            raw_tx.push(commitment_script.len() as u8);
            raw_tx.extend_from_slice(commitment_script.as_bytes());
            raw_tx.extend_from_slice(&0u32.to_le_bytes()); // locktime

            (encode_hex(&raw_tx), spell_cbor)
        };

        let (btc_hex, btc_spell_cbor) = build_tx(tx::Chain::Bitcoin, &mut rng);
        let (doge_hex, doge_spell_cbor) = build_tx(tx::Chain::Dogecoin, &mut rng);
        let bitcoin_inner = utxo_tx::BitcoinTx::from_hex(&btc_hex).unwrap();
        let dogecoin_inner = utxo_tx::DogecoinTx::from_hex(&doge_hex).unwrap();

        let pins = VerificationPins {
            v16_falcon_pubkey: Some(public_key),
            ..compiled_pins()
        };

        for tx in [
            Tx::Bitcoin(utxo_tx::BitcoinTx::extended(
                bitcoin_inner.inner().clone(),
                Some(btc_spell_cbor.clone()),
                None,
            )),
            Tx::Dogecoin(utxo_tx::DogecoinTx::extended(
                dogecoin_inner.inner().clone(),
                Some(doge_spell_cbor.clone()),
                None,
            )),
        ] {
            let verified = extract_and_verify_spell_with_pins(&tx, &spell_vk, &pins).unwrap();
            assert_eq!(verified, committed);

            let roundtripped: Tx =
                serde_json::from_str(&serde_json::to_string(&tx).unwrap()).unwrap();
            assert_eq!(
                extract_and_verify_spell_with_pins(&roundtripped, &spell_vk, &pins).unwrap(),
                committed
            );

            extract_and_verify_spell_with_pins(&tx, &[0x17; 32], &pins)
                .expect_err("another spell VK");
            extract_and_verify_spell_with_pins(&tx, &spell_vk, &VerificationPins::default())
                .expect_err("no V16_FALCON_PUBKEY");
        }

        // Cross-chain replay of a v16 proof must fail.
        extract_and_verify_spell_with_pins(
            &Tx::Dogecoin(utxo_tx::DogecoinTx::extended(
                bitcoin_inner.inner().clone(),
                Some(btc_spell_cbor),
                None,
            )),
            &spell_vk,
            &pins,
        )
        .expect_err("Bitcoin proof replayed on Dogecoin");
        extract_and_verify_spell_with_pins(
            &Tx::Bitcoin(utxo_tx::BitcoinTx::extended(
                dogecoin_inner.inner().clone(),
                Some(doge_spell_cbor),
                None,
            )),
            &spell_vk,
            &pins,
        )
        .expect_err("Dogecoin proof replayed on Bitcoin");

        // Missing off-chain spell bytes for a 32-byte commitment must fail.
        extract_and_verify_spell_with_pins(&Tx::Dogecoin(dogecoin_inner), &spell_vk, &pins)
            .expect_err("missing off-chain spell bytes");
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
        let public_values =
            to_serialized_pv(CURRENT_VERSION, &spell_vk, tx::Chain::Ethereum, &spell);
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

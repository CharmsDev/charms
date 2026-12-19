//! Charms v16 deployment pins for build-time injection. A key stays `None` until its production
//! value is finalized at deployment.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use serde_with::{hex::Hex, serde_as};

use crate::{
    TeeVmError, crypto::FALCON_1024_PUBKEY_LEN, types::PRODUCTION_TEEVM_CANISTER_ID_BYTES,
};

/// Path of a JSON file holding [`V16DeploymentPins`].
pub const PINS_FILE_ENV: &str = "CHARMS_V16_PINS_FILE";
/// Prefix of per-field overrides: `CHARMS_V16_SPELL_VK` sets `spell_vk`.
pub const PIN_ENV_PREFIX: &str = "CHARMS_V16_";

/// Byte fields are hex strings in JSON.
#[serde_as]
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct V16DeploymentPins {
    /// Canonical principal bytes. `None` means [`PRODUCTION_TEEVM_CANISTER_ID_BYTES`].
    #[serde_as(as = "Option<Hex>")]
    pub teevm_canister_id: Option<Vec<u8>>,
    /// Falcon-1024 canister attestation key. `None` until pinned.
    #[serde_as(as = "Option<Hex>")]
    pub attestation_key: Option<Vec<u8>>,
    /// Verification key of the immutable v16 spell checker. `None` until pinned.
    #[serde_as(as = "Option<Hex>")]
    pub spell_vk: Option<[u8; 32]>,
    /// Falcon-1024 key that v16 spell proofs verify under. `None` until pinned.
    #[serde_as(as = "Option<Hex>")]
    pub v16_falcon_pubkey: Option<Vec<u8>>,
    /// Verification key of the Bitcoin Scrolls guest. `None` until pinned.
    #[serde_as(as = "Option<Hex>")]
    pub scrolls_bitcoin_vk: Option<[u8; 32]>,
    /// Verification key of the Litecoin Scrolls guest. `None` until pinned.
    #[serde_as(as = "Option<Hex>")]
    pub scrolls_litecoin_vk: Option<[u8; 32]>,
    /// Verification key of the Cardano guest. `None` until pinned.
    #[serde_as(as = "Option<Hex>")]
    pub cardano_vk: Option<[u8; 32]>,
    /// Ed25519 key that [`Self::cardano_vk`] derives. `None` until pinned.
    #[serde_as(as = "Option<Hex>")]
    pub cardano_vkey: Option<[u8; 32]>,
    /// 28-byte hash of [`Self::cardano_vkey`]. `None` until pinned.
    #[serde_as(as = "Option<Hex>")]
    pub cardano_vkey_hash: Option<[u8; 28]>,
    /// Unparameterized `V16_CARDANO_SCRIPT`. `None` until pinned.
    #[serde_as(as = "Option<Hex>")]
    pub v16_cardano_script: Option<Vec<u8>>,
    /// Hash of the always-fail `pre_v16_burn` script. `None` until pinned.
    #[serde_as(as = "Option<Hex>")]
    pub pre_v16_burn_script_hash: Option<[u8; 28]>,
    /// Verification key of the Ethereum verifier guest. `None` until pinned.
    #[serde_as(as = "Option<Hex>")]
    pub eth_verifier_vk: Option<[u8; 32]>,
    /// BIP-340 key that [`Self::eth_verifier_vk`] derives. `None` until pinned.
    #[serde_as(as = "Option<Hex>")]
    pub eth_verifier_pubkey: Option<[u8; 32]>,
    /// Verification key of the metadata guest. `None` until pinned.
    #[serde_as(as = "Option<Hex>")]
    pub metadata_vk: Option<[u8; 32]>,
    /// BIP-340 key that [`Self::metadata_vk`] derives. `None` until pinned.
    #[serde_as(as = "Option<Hex>")]
    pub metadata_signer_v16_pubkey: Option<[u8; 32]>,
    /// Ed25519 key of the Bitcoin finality canister. `None` until pinned.
    #[serde_as(as = "Option<Hex>")]
    pub bitcoin_finality_vkey: Option<[u8; 32]>,
    /// Ed25519 key of the Litecoin finality canister. `None` until pinned.
    #[serde_as(as = "Option<Hex>")]
    pub litecoin_finality_vkey: Option<[u8; 32]>,
    /// Ed25519 key of the Cardano finality canister. `None` until pinned.
    #[serde_as(as = "Option<Hex>")]
    pub cardano_finality_vkey: Option<[u8; 32]>,
    /// Ed25519 key of the Ethereum finality canister. `None` until pinned.
    #[serde_as(as = "Option<Hex>")]
    pub ethereum_finality_vkey: Option<[u8; 32]>,
}

impl V16DeploymentPins {
    /// Parses a JSON object of hex-encoded pins. Unknown fields are rejected.
    pub fn from_json(json: &str) -> Result<Self, TeeVmError> {
        Self::from_fields(parse_object(json)?)
    }

    /// Reads the [`PINS_FILE_ENV`] file when set, then applies `CHARMS_V16_<FIELD>` hex
    /// overrides. A build script passes `|name| std::env::var(name).ok()`.
    pub fn from_env(env: impl Fn(&str) -> Option<String>) -> Result<Self, TeeVmError> {
        let mut fields = match env(PINS_FILE_ENV) {
            Some(path) => parse_object(
                &std::fs::read_to_string(&path).map_err(|e| invalid(format!("{path}: {e}")))?,
            )?,
            None => Map::new(),
        };
        for name in field_names() {
            if let Some(hex) = env(&format!("{PIN_ENV_PREFIX}{}", name.to_ascii_uppercase())) {
                fields.insert(name, Value::String(hex));
            }
        }
        Self::from_fields(fields)
    }

    /// Canonical principal bytes of the teeVM canister. Unset pins use
    /// [`PRODUCTION_TEEVM_CANISTER_ID_BYTES`].
    pub fn teevm_canister_id(&self) -> &[u8] {
        self.teevm_canister_id
            .as_deref()
            .unwrap_or(PRODUCTION_TEEVM_CANISTER_ID_BYTES)
    }

    fn from_fields(fields: Map<String, Value>) -> Result<Self, TeeVmError> {
        let pins: Self = serde_json::from_value(Value::Object(fields)).map_err(invalid)?;
        if pins
            .teevm_canister_id
            .as_ref()
            .is_some_and(|id| id.is_empty() || id.len() > 29)
        {
            return Err(invalid("teevm_canister_id must be 1 to 29 principal bytes"));
        }
        for (name, key) in [
            ("attestation_key", &pins.attestation_key),
            ("v16_falcon_pubkey", &pins.v16_falcon_pubkey),
        ] {
            if key
                .as_ref()
                .is_some_and(|key| key.len() != FALCON_1024_PUBKEY_LEN)
            {
                return Err(invalid(format!(
                    "{name} must be {FALCON_1024_PUBKEY_LEN} bytes"
                )));
            }
        }
        let vks: Vec<_> = [
            pins.spell_vk,
            pins.scrolls_bitcoin_vk,
            pins.scrolls_litecoin_vk,
            pins.cardano_vk,
            pins.eth_verifier_vk,
            pins.metadata_vk,
        ]
        .into_iter()
        .flatten()
        .collect();
        if vks.iter().collect::<BTreeSet<_>>().len() != vks.len() {
            return Err(invalid("module VKs must be pairwise distinct"));
        }
        Ok(pins)
    }
}

/// Derived struct deserialization also accepts a JSON array, so the object shape is checked here.
fn parse_object(json: &str) -> Result<Map<String, Value>, TeeVmError> {
    match serde_json::from_str(json).map_err(invalid)? {
        Value::Object(fields) => Ok(fields),
        _ => Err(invalid("pins must be a JSON object")),
    }
}

fn field_names() -> Vec<String> {
    match serde_json::to_value(V16DeploymentPins::default()) {
        Ok(Value::Object(fields)) => fields.into_iter().map(|(name, _)| name).collect(),
        _ => unreachable!("pins serialize to a JSON object"),
    }
}

fn invalid(reason: impl ToString) -> TeeVmError {
    TeeVmError::InvalidPins(reason.to_string())
}

#[cfg(test)]
mod tests {
    use std::{collections::HashMap, path::PathBuf};

    use serde_json::json;

    use super::*;

    fn full_pins() -> V16DeploymentPins {
        V16DeploymentPins {
            teevm_canister_id: Some(vec![0, 0, 0, 0, 2, 0, 0, 7, 1, 1]),
            attestation_key: Some(vec![0x0a; FALCON_1024_PUBKEY_LEN]),
            spell_vk: Some([1; 32]),
            v16_falcon_pubkey: Some(vec![0x0b; FALCON_1024_PUBKEY_LEN]),
            scrolls_bitcoin_vk: Some([2; 32]),
            scrolls_litecoin_vk: Some([3; 32]),
            cardano_vk: Some([4; 32]),
            cardano_vkey: Some([5; 32]),
            cardano_vkey_hash: Some([6; 28]),
            v16_cardano_script: Some(vec![7; 100]),
            pre_v16_burn_script_hash: Some([8; 28]),
            eth_verifier_vk: Some([9; 32]),
            eth_verifier_pubkey: Some([10; 32]),
            metadata_vk: Some([11; 32]),
            metadata_signer_v16_pubkey: Some([12; 32]),
            bitcoin_finality_vkey: Some([13; 32]),
            litecoin_finality_vkey: Some([14; 32]),
            cardano_finality_vkey: Some([15; 32]),
            ethereum_finality_vkey: Some([16; 32]),
        }
    }

    fn env(vars: Vec<(String, String)>) -> impl Fn(&str) -> Option<String> {
        let vars: HashMap<_, _> = vars.into_iter().collect();
        move |name| vars.get(name).cloned()
    }

    fn temp_file(name: &str, contents: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!("{name}-{}.json", std::process::id()));
        std::fs::write(&path, contents).unwrap();
        path
    }

    #[test]
    fn unset_pins_use_the_production_canister() {
        let pins = V16DeploymentPins::from_json("{}").unwrap();
        assert_eq!(pins, V16DeploymentPins::default());
        assert_eq!(pins.teevm_canister_id(), PRODUCTION_TEEVM_CANISTER_ID_BYTES);
    }

    #[test]
    fn json_encodes_pins_as_hex() {
        let json = serde_json::to_value(full_pins()).unwrap();
        assert_eq!(json["teevm_canister_id"], "00000000020000070101");
        assert_eq!(json["spell_vk"], "01".repeat(32));
        assert_eq!(json["cardano_vkey_hash"], "06".repeat(28));
        let pins = V16DeploymentPins::from_json(&json.to_string()).unwrap();
        assert_eq!(pins, full_pins());
        assert_eq!(pins.teevm_canister_id(), [0, 0, 0, 0, 2, 0, 0, 7, 1, 1]);
    }

    #[test]
    fn malformed_pins_are_rejected() {
        for json in [
            json!([]),
            json!({ "spell_vkey": "01".repeat(32) }),
            json!({ "spell_vk": "01".repeat(31) }),
            json!({ "spell_vk": "zz".repeat(32) }),
            json!({ "cardano_vkey_hash": "01".repeat(32) }),
            json!({ "teevm_canister_id": "" }),
            json!({ "teevm_canister_id": "01".repeat(30) }),
            json!({ "attestation_key": "01".repeat(FALCON_1024_PUBKEY_LEN - 1) }),
            json!({ "v16_falcon_pubkey": "01".repeat(32) }),
            json!({ "spell_vk": "01".repeat(32), "metadata_vk": "01".repeat(32) }),
            json!({ "scrolls_bitcoin_vk": "02".repeat(32), "scrolls_litecoin_vk": "02".repeat(32) }),
        ] {
            assert!(
                matches!(
                    V16DeploymentPins::from_json(&json.to_string()),
                    Err(TeeVmError::InvalidPins(_))
                ),
                "{json}"
            );
        }
    }

    #[test]
    fn every_pin_has_an_env_override() {
        let Value::Object(fields) = serde_json::to_value(full_pins()).unwrap() else {
            unreachable!()
        };
        let vars = fields
            .into_iter()
            .map(|(name, hex)| {
                (
                    format!("CHARMS_V16_{}", name.to_ascii_uppercase()),
                    hex.as_str().unwrap().into(),
                )
            })
            .collect();
        assert_eq!(V16DeploymentPins::from_env(env(vars)).unwrap(), full_pins());
    }

    #[test]
    fn env_overrides_take_precedence_over_the_pins_file() {
        let file = temp_file(
            "charms-teevm-pins",
            &json!({ "spell_vk": "01".repeat(32), "metadata_vk": "02".repeat(32) }).to_string(),
        );
        let pins = V16DeploymentPins::from_env(env(vec![
            (PINS_FILE_ENV.into(), file.display().to_string()),
            ("CHARMS_V16_SPELL_VK".into(), "03".repeat(32)),
            ("SPELL_VK".into(), "04".repeat(32)),
        ]));
        let duplicate = V16DeploymentPins::from_env(env(vec![
            (PINS_FILE_ENV.into(), file.display().to_string()),
            ("CHARMS_V16_SPELL_VK".into(), "02".repeat(32)),
        ]));
        std::fs::remove_file(&file).unwrap();
        assert_eq!(
            pins.unwrap(),
            V16DeploymentPins {
                spell_vk: Some([3; 32]),
                metadata_vk: Some([2; 32]),
                ..Default::default()
            }
        );
        assert!(matches!(duplicate, Err(TeeVmError::InvalidPins(_))));
    }

    #[test]
    fn unreadable_or_non_object_pins_file_is_rejected() {
        let file = temp_file("charms-teevm-pins-array", "[]");
        let array = V16DeploymentPins::from_env(env(vec![(
            PINS_FILE_ENV.into(),
            file.display().to_string(),
        )]));
        std::fs::remove_file(&file).unwrap();
        assert!(matches!(array, Err(TeeVmError::InvalidPins(_))));
        let missing = V16DeploymentPins::from_env(env(vec![(
            PINS_FILE_ENV.into(),
            file.display().to_string(),
        )]));
        assert!(matches!(missing, Err(TeeVmError::InvalidPins(_))));
    }
}

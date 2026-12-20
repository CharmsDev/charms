//! Wire representation of teeVM `public_keys` attestations and serde helpers for
//! [`teevm_core::SignatureScheme`].

#[cfg(any(test, feature = "test-support"))]
use fn_dsa::{DomainContext, HASH_ID_RAW, VerifyingKey as _, VerifyingKey1024};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use serde_with::{Bytes, DeserializeAs, IfIsHumanReadable, SerializeAs, hex::Hex, serde_as};
use std::collections::BTreeMap;
#[cfg(any(test, feature = "test-support"))]
use teevm_core::{PUBLIC_KEYS_CONTEXT, public_key_len, public_keys_message};
use teevm_core::{SignatureScheme, SigningNonce, Vk, verify_public_keys};

/// Byte length of a Falcon-1024 (`fn-dsa-1024-v0-4-0`) signature.
pub const FALCON_1024_SIG_LEN: usize =
    teevm_core::signature_len(SignatureScheme::Fn_Dsa_1024_V0_4_0);

/// Serde adapter for [`SignatureScheme`] using the Candid variant names
/// (`Ecdsa_Secp256k1`, `Schnorr_Secp256k1`, `Ed25519`, `Fn_Dsa_1024_V0_4_0`).
pub struct SignatureSchemeSerde;

impl SerializeAs<SignatureScheme> for SignatureSchemeSerde {
    fn serialize_as<S: Serializer>(
        source: &SignatureScheme,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        scheme_serde::serialize(source, serializer)
    }
}

impl<'de> DeserializeAs<'de, SignatureScheme> for SignatureSchemeSerde {
    fn deserialize_as<D: Deserializer<'de>>(deserializer: D) -> Result<SignatureScheme, D::Error> {
        scheme_serde::deserialize(deserializer)
    }
}

/// `#[serde(with = "charms_client::attestation::scheme_serde")]` module for [`SignatureScheme`].
pub mod scheme_serde {
    use super::*;

    /// Serializes `scheme` as its Candid variant name.
    pub fn serialize<S: Serializer>(
        scheme: &SignatureScheme,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let name = match scheme {
            SignatureScheme::Ecdsa_Secp256k1 => "Ecdsa_Secp256k1",
            SignatureScheme::Schnorr_Secp256k1 => "Schnorr_Secp256k1",
            SignatureScheme::Ed25519 => "Ed25519",
            SignatureScheme::Fn_Dsa_1024_V0_4_0 => "Fn_Dsa_1024_V0_4_0",
        };
        serializer.serialize_str(name)
    }

    /// Deserializes a Candid variant name into [`SignatureScheme`].
    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<SignatureScheme, D::Error> {
        let name = String::deserialize(deserializer)?;
        match name.as_str() {
            "Ecdsa_Secp256k1" => Ok(SignatureScheme::Ecdsa_Secp256k1),
            "Schnorr_Secp256k1" => Ok(SignatureScheme::Schnorr_Secp256k1),
            "Ed25519" => Ok(SignatureScheme::Ed25519),
            "Fn_Dsa_1024_V0_4_0" => Ok(SignatureScheme::Fn_Dsa_1024_V0_4_0),
            other => Err(de::Error::unknown_variant(
                other,
                &[
                    "Ecdsa_Secp256k1",
                    "Schnorr_Secp256k1",
                    "Ed25519",
                    "Fn_Dsa_1024_V0_4_0",
                ],
            )),
        }
    }
}

/// Wire form of teeVM's `public_keys` reply carried inside [`crate::SpellProverInput`].
///
/// JSON encodes byte fields as hex; CBOR encodes them as byte strings.
#[serde_as]
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PublicKeyAttestation {
    /// Derived public keys returned by `public_keys`, keyed by scheme.
    #[serde_as(as = "BTreeMap<SignatureSchemeSerde, IfIsHumanReadable<Hex, Bytes>>")]
    pub keys: BTreeMap<SignatureScheme, Vec<u8>>,
    /// Falcon-1024 attestation signature over the canonical `(vk, signing_nonce, canister_id, keys)`
    /// payload under `teevm/v0/public-keys`.
    #[serde_as(as = "IfIsHumanReadable<Hex, Bytes>")]
    pub attestation: Vec<u8>,
}

impl PublicKeyAttestation {
    /// The attested public key for `scheme`, if present.
    pub fn key(&self, scheme: SignatureScheme) -> Option<&[u8]> {
        self.keys.get(&scheme).map(Vec::as_slice)
    }

    /// Verifies [`Self::attestation`] against `teevm_core::PINNED_ATTESTATION_KEY` for
    /// `(vk, signing_nonce, canister_id, keys)`.
    pub fn verify(&self, vk: &[u8; 32], signing_nonce: &[u8; 32], canister_id: &[u8]) -> bool {
        verify_public_keys(
            &Vk::new(*vk),
            &SigningNonce::new(*signing_nonce),
            canister_id,
            &self.keys,
            &self.attestation,
        )
    }

    /// Verifies [`Self::attestation`] against a runtime test `attestation_key`.
    ///
    /// Exists only for host unit tests and PocketIC native pre-flight checks where the canister's
    /// attestation key is generated after the test binary is compiled. Production builds and Wasm
    /// guests always verify via [`Self::verify`] against compile-time
    /// `teevm_core::PINNED_ATTESTATION_KEY`.
    #[cfg(any(test, feature = "test-support"))]
    pub fn verify_with_key(
        &self,
        attestation_key: &[u8],
        vk: &[u8; 32],
        signing_nonce: &[u8; 32],
        canister_id: &[u8],
    ) -> bool {
        if self.keys.is_empty()
            || self
                .keys
                .iter()
                .any(|(scheme, key)| key.len() != public_key_len(*scheme))
        {
            return false;
        }
        let Some(message) = public_keys_message(
            &Vk::new(*vk),
            &SigningNonce::new(*signing_nonce),
            canister_id,
            &self.keys,
        ) else {
            return false;
        };
        VerifyingKey1024::decode(attestation_key).is_some_and(|key| {
            key.verify(
                &self.attestation,
                &DomainContext(PUBLIC_KEYS_CONTEXT),
                &HASH_ID_RAW,
                &message,
            )
        })
    }
}

/// Falcon-1024 signing helpers for host unit tests and PocketIC fixtures.
#[cfg(any(test, feature = "test-support"))]
pub mod test_support {
    use anyhow::{Result, bail};
    use fn_dsa::{
        CryptoRng, DOMAIN_NONE, DomainContext, FN_DSA_LOGN_1024, HASH_ID_RAW,
        KeyPairGenerator as _, KeyPairGenerator1024, RngCore, SigningKey as _, SigningKey1024,
        sign_key_size, signature_size, vrfy_key_size,
    };
    use teevm_core::PUBLIC_KEYS_CONTEXT;

    /// Generates a Falcon-1024 `(secret_key, public_key)` pair.
    pub fn keygen_falcon_1024<R: CryptoRng + RngCore>(rng: &mut R) -> (Vec<u8>, Vec<u8>) {
        let mut secret_key = vec![0u8; sign_key_size(FN_DSA_LOGN_1024)];
        let mut public_key = vec![0u8; vrfy_key_size(FN_DSA_LOGN_1024)];
        KeyPairGenerator1024::default().keygen(
            FN_DSA_LOGN_1024,
            rng,
            &mut secret_key,
            &mut public_key,
        );
        (secret_key, public_key)
    }

    /// Signs `message` under `DOMAIN_NONE` and `HASH_ID_RAW` (stdout and deploy signatures).
    pub fn sign_falcon_1024<R: CryptoRng + RngCore>(
        secret_key: &[u8],
        message: &[u8],
        rng: &mut R,
    ) -> Result<Vec<u8>> {
        sign_with_domain(secret_key, &DOMAIN_NONE, message, rng)
    }

    /// Signs an encoded `public_keys_message` under `teevm/v0/public-keys`.
    pub fn sign_public_keys_attestation<R: CryptoRng + RngCore>(
        attestation_secret_key: &[u8],
        message: &[u8],
        rng: &mut R,
    ) -> Result<Vec<u8>> {
        sign_with_domain(
            attestation_secret_key,
            &DomainContext(PUBLIC_KEYS_CONTEXT),
            message,
            rng,
        )
    }

    fn sign_with_domain<R: CryptoRng + RngCore>(
        secret_key: &[u8],
        domain: &DomainContext<'_>,
        message: &[u8],
        rng: &mut R,
    ) -> Result<Vec<u8>> {
        let Some(mut key) = SigningKey1024::decode(secret_key) else {
            bail!("invalid Falcon-1024 secret key");
        };
        let mut signature = vec![0u8; signature_size(FN_DSA_LOGN_1024)];
        key.sign(rng, domain, &HASH_ID_RAW, message, &mut signature);
        Ok(signature)
    }
}

#[cfg(test)]
mod tests {
    use super::{test_support::*, *};
    use rand_chacha::{ChaCha20Rng, rand_core::SeedableRng};
    use serde_json::json;
    use teevm_core::{MAINNET_ATTESTATION_KEY, PINNED_ATTESTATION_KEY, public_keys_message};

    fn sample() -> PublicKeyAttestation {
        PublicKeyAttestation {
            keys: BTreeMap::from([
                (SignatureScheme::Ed25519, vec![0xab; 32]),
                (SignatureScheme::Ecdsa_Secp256k1, vec![0x02; 33]),
            ]),
            attestation: vec![0xcd, 0xef],
        }
    }

    #[test]
    fn json_and_cbor_preserve_candid_scheme_names() {
        let attestation = sample();
        let json = serde_json::to_value(&attestation).unwrap();
        assert_eq!(
            json,
            json!({
                "keys": {
                    "Ecdsa_Secp256k1": "02".repeat(33),
                    "Ed25519": "ab".repeat(32),
                },
                "attestation": "cdef",
            })
        );
        assert_eq!(
            serde_json::from_value::<PublicKeyAttestation>(json).unwrap(),
            attestation
        );

        let mut cbor = Vec::new();
        ciborium::into_writer(&attestation, &mut cbor).unwrap();
        let value: ciborium::Value = ciborium::from_reader(cbor.as_slice()).unwrap();
        let entries = value.as_map().expect("CBOR map");
        let field = |name: &str| {
            entries
                .iter()
                .find(|(k, _)| k.as_text() == Some(name))
                .map(|(_, v)| v)
                .unwrap_or_else(|| panic!("missing CBOR field {name}"))
        };
        assert_eq!(
            field("attestation"),
            &ciborium::Value::Bytes(vec![0xcd, 0xef])
        );
        assert_eq!(
            field("keys").as_map().expect("keys CBOR map"),
            &vec![
                (
                    ciborium::Value::Text("Ecdsa_Secp256k1".into()),
                    ciborium::Value::Bytes(vec![0x02; 33]),
                ),
                (
                    ciborium::Value::Text("Ed25519".into()),
                    ciborium::Value::Bytes(vec![0xab; 32]),
                ),
            ]
        );
        assert_eq!(
            ciborium::from_reader::<PublicKeyAttestation, _>(cbor.as_slice()).unwrap(),
            attestation
        );
    }

    #[test]
    fn pins_constants_match_teevm_core() {
        assert_eq!(
            charms_data::pins::MAINNET_TEEVM_CANISTER_ID.as_slice(),
            teevm_core::MAINNET_TEEVM_PRINCIPAL.as_slice()
        );
        assert_eq!(
            charms_data::pins::FALCON_1024_PUBKEY_LEN,
            teevm_core::ATTESTATION_KEY_LEN
        );
    }

    #[test]
    fn verify_checks_pinned_key_and_test_key_binds_inputs() {
        let mut rng = ChaCha20Rng::seed_from_u64(99);
        let (sk, pk) = keygen_falcon_1024(&mut rng);
        let vk = [0x11; 32];
        let nonce = [0x22; 32];
        let canister = [0x01, 0x02];
        let keys = BTreeMap::from([(SignatureScheme::Ed25519, vec![0x42; 32])]);
        let msg = public_keys_message(&Vk::new(vk), &SigningNonce::new(nonce), &canister, &keys)
            .unwrap();
        let sig = sign_public_keys_attestation(&sk, &msg, &mut rng).unwrap();
        let attestation = PublicKeyAttestation {
            keys,
            attestation: sig,
        };

        if PINNED_ATTESTATION_KEY.as_slice() != pk.as_slice() {
            if !cfg!(feature = "test-overrides") {
                assert_eq!(PINNED_ATTESTATION_KEY, MAINNET_ATTESTATION_KEY);
            }
            assert!(!attestation.verify(&vk, &nonce, &canister));
        }

        assert!(attestation.verify_with_key(&pk, &vk, &nonce, &canister));
        assert!(!attestation.verify_with_key(&pk, &[0x12; 32], &nonce, &canister));
        assert!(!attestation.verify_with_key(&pk, &vk, &[0x23; 32], &canister));
        assert!(!attestation.verify_with_key(&pk, &vk, &nonce, &[0x01, 0x03]));
    }
}

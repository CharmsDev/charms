//! Production teeVM identity, `public_keys` attestations, and, with the `candid` feature, the
//! canister wire types from the pinned `teevm.did`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_with::{Bytes, IfIsHumanReadable, hex::Hex, serde_as};

use crate::{SignatureScheme, crypto::verify_public_keys_attestation};

/// Text form of the production teeVM canister principal.
pub const PRODUCTION_TEEVM_CANISTER_ID: &str = "tacke-5iaaa-aaaay-aae4q-cai";
/// Text form of the subnet that hosts [`PRODUCTION_TEEVM_CANISTER_ID`].
pub const PRODUCTION_TEEVM_SUBNET: &str =
    "re2t4-faa75-v3vhk-kdmdr-uyrkl-aik2l-ixd6u-p3fyr-zlfkc-6c5af-zae";
/// Canonical principal bytes of [`PRODUCTION_TEEVM_CANISTER_ID`].
pub const PRODUCTION_TEEVM_CANISTER_ID_BYTES: &[u8] =
    &[0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x01, 0x39, 0x01, 0x01];

/// A `public_keys` response: nonce-scoped module keys and the canister's attestation over them.
#[serde_as]
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PublicKeyAttestation {
    /// Public keys keyed by scheme. JSON encodes each key as hex. CBOR encodes it as bytes.
    #[serde_as(as = "BTreeMap<_, IfIsHumanReadable<Hex, Bytes>>")]
    pub keys: BTreeMap<SignatureScheme, Vec<u8>>,
    /// Falcon-1024 signature over the [`crate::crypto::public_keys_attestation_message`].
    #[serde_as(as = "IfIsHumanReadable<Hex, Bytes>")]
    pub attestation: Vec<u8>,
}

impl PublicKeyAttestation {
    /// The attested public key for `scheme`, if [`Self::keys`] contains it.
    pub fn key(&self, scheme: SignatureScheme) -> Option<&[u8]> {
        self.keys.get(&scheme).map(Vec::as_slice)
    }

    /// See [`verify_public_keys_attestation`].
    pub fn verify(
        &self,
        attestation_key: &[u8],
        vk: &[u8; 32],
        signing_nonce: &[u8; 32],
        canister_id: &[u8],
    ) -> bool {
        verify_public_keys_attestation(
            attestation_key,
            vk,
            signing_nonce,
            canister_id,
            &self.keys,
            &self.attestation,
        )
    }
}

#[cfg(feature = "candid")]
pub use wire::*;

/// Candid types of the pinned `teevm.did`.
#[cfg(feature = "candid")]
mod wire {
    use std::collections::{BTreeMap, BTreeSet};

    use candid::{CandidType, Deserialize};
    use serde_bytes::ByteBuf;

    use super::PublicKeyAttestation;
    use crate::{SignatureScheme, crypto::SignedDeploy};

    /// Developer signature block of an updatable [`DeployRequest`].
    #[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
    pub struct Signed {
        /// At least 1 on a first deploy. On update, not lower than the stored version.
        /// [`crate::crypto::FROZEN_VERSION`] freezes the module.
        pub version: u32,
        /// Verifying scheme for [`Self::public_key`]. Immutable for this VK.
        pub signature_scheme: SignatureScheme,
        /// Verifying key for [`Self::signature_scheme`]. Immutable for this VK.
        pub public_key: ByteBuf,
        /// `None` on the first deploy. `Some` is [`crate::crypto::wasm_hash`] of the Wasm stored
        /// at `vk` on a replacement.
        pub previous_hash: Option<ByteBuf>,
        /// Developer signature of [`crate::crypto::deploy_signed_message`].
        pub signature: ByteBuf,
    }

    /// Argument of the `deploy` method.
    #[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
    pub struct DeployRequest {
        /// WASI preview 1 command module, raw or gzipped.
        pub wasm_module: ByteBuf,
        /// 32-byte module VK.
        pub vk: ByteBuf,
        /// `None` deploys an immutable module. `Some` deploys or updates an updatable module.
        pub signed: Option<Signed>,
    }

    /// Success value of the `deploy` method.
    #[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
    pub struct DeployResponse {
        /// 32-byte module VK.
        pub vk: ByteBuf,
    }

    /// Candid result of the `deploy` method.
    pub type DeployResult = Result<DeployResponse, CanisterError>;

    /// Argument of the `module_metadata` method.
    #[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
    pub struct ModuleMetadataRequest {
        /// 32-byte module VK.
        pub vk: ByteBuf,
    }

    /// Whether the module at a VK is immutable or developer-signed.
    #[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
    pub enum ModuleMetadata {
        /// The module was deployed with `signed: None`. Its VK is [`crate::crypto::immutable_vk`].
        Immutable,
        /// The module was deployed with a developer signature.
        Updatable {
            /// Stored deploy version.
            version: u32,
            /// Scheme of `public_key`.
            signature_scheme: SignatureScheme,
            /// Developer verifying key.
            public_key: ByteBuf,
            /// [`crate::crypto::wasm_hash`] of the Wasm this signature replaced. `None` on a
            /// first deploy.
            previous_hash: Option<ByteBuf>,
            /// Developer signature of [`crate::crypto::deploy_signed_message`].
            signature: ByteBuf,
        },
    }

    /// Candid result of the `module_metadata` method.
    pub type ModuleMetadataResult = Result<ModuleMetadata, CanisterError>;

    /// Argument of the `public_keys` method.
    #[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
    pub struct PublicKeyRequest {
        /// 32-byte module VK.
        pub vk: ByteBuf,
        /// 32-byte public label mixed into each scheme's signing-key derivation.
        pub signing_nonce: ByteBuf,
        /// Non-empty set of signature schemes to derive public keys for.
        pub schemes: BTreeSet<SignatureScheme>,
    }

    /// Success value of the `public_keys` method.
    #[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
    pub struct PublicKeyResponse {
        /// Requested scheme public keys.
        pub keys: BTreeMap<SignatureScheme, ByteBuf>,
        /// Falcon-1024 attestation over the canonical `(vk, signing_nonce, canister_id, keys)`
        /// encoding.
        pub attestation: ByteBuf,
    }

    /// Candid result of the `public_keys` method.
    pub type PublicKeyResult = Result<PublicKeyResponse, CanisterError>;

    /// Success value of the `attestation_key` query.
    #[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
    pub struct AttestationKeyResponse {
        /// Canister-wide Falcon-1024 attestation verifying key.
        pub public_key: ByteBuf,
        /// CBOR IC certificate over `/canister/<id>/certified_data`.
        pub certificate: ByteBuf,
    }

    /// Candid result of the `attestation_key` query.
    pub type AttestationKeyResult = Result<AttestationKeyResponse, CanisterError>;

    /// Argument of the `prepare` method.
    #[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
    pub struct PrepareRequest {
        /// 32-byte module VK.
        pub vk: ByteBuf,
        /// 32-byte nonce that selects the HPKE input key.
        pub nonce: ByteBuf,
    }

    /// Success value of the `prepare` method.
    #[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
    pub struct PrepareResponse {
        /// HPKE public key that private inputs seal to.
        pub encryption_key: ByteBuf,
    }

    /// Error value of the `prepare` method.
    #[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
    pub struct PrepareError {
        /// Canister error for this `prepare` call.
        pub error: CanisterError,
        /// Still set when the only problem is that the module is not deployed yet.
        pub encryption_key: Option<ByteBuf>,
    }

    /// Candid result of the `prepare` method.
    pub type PrepareResult = Result<PrepareResponse, PrepareError>;

    /// Argument of the `run` method.
    #[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
    pub struct RunRequest {
        /// 32-byte module VK.
        pub vk: ByteBuf,
        /// 32-byte `prepare` nonce selecting the HPKE input key.
        pub nonce: ByteBuf,
        /// Private input sealed to the `prepare` key for `(vk, nonce)`.
        pub encrypted_input: ByteBuf,
        /// Non-empty set of signature schemes to sign stdout with.
        pub schemes: BTreeSet<SignatureScheme>,
        /// 32-byte public label mixed into each scheme's signing-key derivation.
        pub signing_nonce: ByteBuf,
        /// Optional expected stdout. When present, stdout must match these exact bytes to be
        /// signed.
        pub committed: Option<ByteBuf>,
    }

    /// Success value of the `run` method.
    #[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
    pub struct RunResponse {
        /// The guest's raw stdout, which is the signed message.
        pub committed: ByteBuf,
        /// Signature of [`Self::committed`] for each requested scheme.
        pub signatures: BTreeMap<SignatureScheme, ByteBuf>,
    }

    /// Candid result of the `run` method.
    pub type RunResult = Result<RunResponse, CanisterError>;

    /// The canister's `Error` variant.
    #[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
    pub enum CanisterError {
        /// An argument was rejected. The string names the reason.
        InvalidArgument(String),
        /// The Wasm module was rejected. The string names the reason.
        InvalidModule(String),
        /// No module is stored at the requested VK.
        ModuleNotFound,
        /// A key this call needs is still being fetched, or the operator has not provisioned the
        /// hedge secret yet.
        NotReady,
        /// Key derivation failed. The string names the reason.
        KeyDerivationFailed(String),
        /// The private input did not decrypt for this caller, VK, and nonce.
        DecryptionFailed,
        /// The guest trapped or otherwise failed. The string names the reason.
        GuestFailed(String),
        /// Guest stdout exceeded the canister limit.
        OutputTooLarge,
        /// Guest stdout does not meet a requested scheme's requirement.
        InvalidOutput(String),
        /// The caller is not allowed to invoke this method. The string names the reason.
        Unauthorized(String),
        /// The ledger has no account for the caller.
        NoCreditAccount,
        /// Ledger charge failed, or the reservation exceeded the available balance.
        BillingFailed(String),
    }

    impl From<SignedDeploy> for Signed {
        fn from(signed: SignedDeploy) -> Self {
            Signed {
                version: signed.version,
                signature_scheme: signed.signature_scheme,
                public_key: ByteBuf::from(signed.public_key),
                previous_hash: signed
                    .previous_hash
                    .map(|hash| ByteBuf::from(hash.to_vec())),
                signature: ByteBuf::from(signed.signature),
            }
        }
    }

    impl From<PublicKeyResponse> for PublicKeyAttestation {
        fn from(response: PublicKeyResponse) -> Self {
            PublicKeyAttestation {
                keys: response
                    .keys
                    .into_iter()
                    .map(|(scheme, key)| (scheme, key.into_vec()))
                    .collect(),
                attestation: response.attestation.into_vec(),
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use std::{collections::HashSet, path::Path};

        use candid::{
            Principal,
            types::{FuncMode, Type, TypeEnv, internal::TypeContainer, subtype::equal},
        };
        use candid_parser::utils::CandidSource;

        use super::*;
        use crate::types::{PRODUCTION_TEEVM_CANISTER_ID, PRODUCTION_TEEVM_CANISTER_ID_BYTES};

        #[test]
        fn production_canister_id_bytes() {
            let principal = Principal::from_text("tacke-5iaaa-aaaay-aae4q-cai").unwrap();
            assert_eq!(principal.as_slice(), PRODUCTION_TEEVM_CANISTER_ID_BYTES);
            assert_eq!(
                Principal::from_slice(PRODUCTION_TEEVM_CANISTER_ID_BYTES).to_text(),
                PRODUCTION_TEEVM_CANISTER_ID
            );
        }

        fn rust_type<T: CandidType>(env: &mut TypeEnv) -> Type {
            let mut container = TypeContainer::new();
            let ty = container.add::<T>();
            env.merge_type(container.env, ty)
        }

        #[test]
        fn wire_types_match_the_pinned_teevm_did() {
            let did = Path::new(env!("CARGO_MANIFEST_DIR")).join("teevm.did");
            let (mut env, actor) = CandidSource::File(&did).load().unwrap();
            let methods = env.as_service(&actor.unwrap()).unwrap().to_vec();
            let modeled = [
                (
                    "attestation_key",
                    None,
                    rust_type::<AttestationKeyResult>(&mut env),
                    true,
                ),
                (
                    "deploy",
                    Some(rust_type::<DeployRequest>(&mut env)),
                    rust_type::<DeployResult>(&mut env),
                    false,
                ),
                (
                    "module_metadata",
                    Some(rust_type::<ModuleMetadataRequest>(&mut env)),
                    rust_type::<ModuleMetadataResult>(&mut env),
                    true,
                ),
                (
                    "prepare",
                    Some(rust_type::<PrepareRequest>(&mut env)),
                    rust_type::<PrepareResult>(&mut env),
                    false,
                ),
                (
                    "public_keys",
                    Some(rust_type::<PublicKeyRequest>(&mut env)),
                    rust_type::<PublicKeyResult>(&mut env),
                    false,
                ),
                (
                    "run",
                    Some(rust_type::<RunRequest>(&mut env)),
                    rust_type::<RunResult>(&mut env),
                    false,
                ),
            ];
            for (name, arg, ret, query) in modeled {
                let (_, method) = methods.iter().find(|(method, _)| method == name).unwrap();
                let func = env.as_func(method).unwrap();
                assert_eq!(func.modes == [FuncMode::Query], query, "{name} mode");
                assert_eq!(func.args.len(), usize::from(arg.is_some()), "{name} arity");
                if let Some(arg) = arg {
                    equal(&mut HashSet::new(), &env, &func.args[0], &arg)
                        .unwrap_or_else(|error| panic!("{name} argument: {error}"));
                }
                assert_eq!(func.rets.len(), 1, "{name} returns");
                equal(&mut HashSet::new(), &env, &func.rets[0], &ret)
                    .unwrap_or_else(|error| panic!("{name} result: {error}"));
            }

            let (_, prepare) = methods
                .iter()
                .find(|(method, _)| method == "prepare")
                .unwrap();
            let prepare_arg = env.as_func(prepare).unwrap().args[0].clone();
            let other = rust_type::<ModuleMetadataRequest>(&mut env);
            assert!(equal(&mut HashSet::new(), &env, &prepare_arg, &other).is_err());
        }

        #[test]
        fn public_key_response_becomes_an_attestation() {
            let response = PublicKeyResponse {
                keys: BTreeMap::from([(SignatureScheme::Ed25519, ByteBuf::from(vec![1, 2]))]),
                attestation: ByteBuf::from(vec![3]),
            };
            let attestation = PublicKeyAttestation::from(response);
            assert_eq!(
                attestation.key(SignatureScheme::Ed25519),
                Some([1, 2].as_slice())
            );
            assert_eq!(attestation.key(SignatureScheme::Ecdsa_Secp256k1), None);
            assert_eq!(attestation.attestation, [3]);
        }

        #[test]
        fn signed_deploy_becomes_candid_signed() {
            let signed = Signed::from(SignedDeploy {
                version: 2,
                signature_scheme: SignatureScheme::Fn_Dsa_1024_V0_4_0,
                public_key: vec![4],
                previous_hash: Some([5; 32]),
                signature: vec![6],
            });
            assert_eq!(
                signed,
                Signed {
                    version: 2,
                    signature_scheme: SignatureScheme::Fn_Dsa_1024_V0_4_0,
                    public_key: ByteBuf::from(vec![4]),
                    previous_hash: Some(ByteBuf::from(vec![5; 32])),
                    signature: ByteBuf::from(vec![6]),
                }
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use rand_chacha_03::{ChaCha20Rng, rand_core::SeedableRng};

    use super::*;
    use crate::crypto::{
        keygen_falcon_1024, public_keys_attestation_message, sign_public_keys_attestation,
    };

    fn sample() -> PublicKeyAttestation {
        PublicKeyAttestation {
            keys: BTreeMap::from([
                (SignatureScheme::Ed25519, vec![0xab, 0xab]),
                (SignatureScheme::Ecdsa_Secp256k1, vec![0x01]),
            ]),
            attestation: vec![0xcd, 0xef],
        }
    }

    #[test]
    fn json_encodes_bytes_as_hex() {
        let json = serde_json::to_value(sample()).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "keys": { "Ecdsa_Secp256k1": "01", "Ed25519": "abab" },
                "attestation": "cdef",
            })
        );
        assert_eq!(
            serde_json::from_value::<PublicKeyAttestation>(json).unwrap(),
            sample()
        );
    }

    #[test]
    fn cbor_encodes_bytes_as_byte_strings() {
        let mut cbor = Vec::new();
        ciborium::into_writer(&sample(), &mut cbor).unwrap();
        let value: ciborium::Value = ciborium::from_reader(cbor.as_slice()).unwrap();
        let field = |name: &str| {
            value
                .as_map()
                .unwrap()
                .iter()
                .find(|(key, _)| key.as_text() == Some(name))
                .unwrap()
                .1
                .clone()
        };
        assert_eq!(
            field("attestation"),
            ciborium::Value::Bytes(vec![0xcd, 0xef])
        );
        assert_eq!(
            field("keys").as_map().unwrap()[1],
            (
                ciborium::Value::Text("Ed25519".into()),
                ciborium::Value::Bytes(vec![0xab, 0xab])
            )
        );
        assert_eq!(
            ciborium::from_reader::<PublicKeyAttestation, _>(cbor.as_slice()).unwrap(),
            sample()
        );
    }

    #[test]
    fn verify_binds_the_attested_keys() {
        let (secret_key, attestation_key) =
            keygen_falcon_1024(&mut ChaCha20Rng::from_seed([1; 32]));
        let (vk, nonce) = ([2; 32], [3; 32]);
        let mut attestation = PublicKeyAttestation {
            keys: BTreeMap::from([(SignatureScheme::Ed25519, vec![4; 32])]),
            attestation: Vec::new(),
        };
        let message = public_keys_attestation_message(
            &vk,
            &nonce,
            PRODUCTION_TEEVM_CANISTER_ID_BYTES,
            &attestation.keys,
        )
        .unwrap();
        attestation.attestation = sign_public_keys_attestation(
            &secret_key,
            &message,
            &mut ChaCha20Rng::from_seed([5; 32]),
        )
        .unwrap();
        assert!(attestation.verify(
            &attestation_key,
            &vk,
            &nonce,
            PRODUCTION_TEEVM_CANISTER_ID_BYTES
        ));
        assert!(!attestation.verify(
            &attestation_key,
            &vk,
            &[6; 32],
            PRODUCTION_TEEVM_CANISTER_ID_BYTES
        ));
        attestation
            .keys
            .insert(SignatureScheme::Ed25519, vec![7; 32]);
        assert!(!attestation.verify(
            &attestation_key,
            &vk,
            &nonce,
            PRODUCTION_TEEVM_CANISTER_ID_BYTES
        ));
    }
}

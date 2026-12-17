use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_with::{hex::Hex, serde_as, Bytes, IfIsHumanReadable};

use crate::{crypto::verify_public_keys_attestation, SignatureScheme};

pub const PRODUCTION_TEEVM_CANISTER_ID: &str = "tacke-5iaaa-aaaay-aae4q-cai";
pub const PRODUCTION_TEEVM_SUBNET: &str =
    "re2t4-faa75-v3vhk-kdmdr-uyrkl-aik2l-ixd6u-p3fyr-zlfkc-6c5af-zae";
/// Canonical principal bytes of [`PRODUCTION_TEEVM_CANISTER_ID`].
pub const PRODUCTION_TEEVM_CANISTER_ID_BYTES: &[u8] =
    &[0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x01, 0x39, 0x01, 0x01];

/// A `public_keys` response: nonce-scoped module keys and the canister's attestation over them.
#[serde_as]
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PublicKeyAttestation {
    #[serde_as(as = "BTreeMap<_, IfIsHumanReadable<Hex, Bytes>>")]
    pub keys: BTreeMap<SignatureScheme, Vec<u8>>,
    #[serde_as(as = "IfIsHumanReadable<Hex, Bytes>")]
    pub attestation: Vec<u8>,
}

impl PublicKeyAttestation {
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
    use crate::{crypto::SignedDeploy, SignatureScheme};

    #[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
    pub struct Signed {
        pub version: u32,
        pub signature_scheme: SignatureScheme,
        pub public_key: ByteBuf,
        pub previous_hash: Option<ByteBuf>,
        pub signature: ByteBuf,
    }

    #[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
    pub struct DeployRequest {
        pub wasm_module: ByteBuf,
        pub vk: ByteBuf,
        pub signed: Option<Signed>,
    }

    #[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
    pub struct DeployResponse {
        pub vk: ByteBuf,
    }

    pub type DeployResult = Result<DeployResponse, CanisterError>;

    #[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
    pub struct ModuleMetadataRequest {
        pub vk: ByteBuf,
    }

    #[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
    pub enum ModuleMetadata {
        Immutable,
        Updatable {
            version: u32,
            signature_scheme: SignatureScheme,
            public_key: ByteBuf,
            previous_hash: Option<ByteBuf>,
            signature: ByteBuf,
        },
    }

    pub type ModuleMetadataResult = Result<ModuleMetadata, CanisterError>;

    #[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
    pub struct PublicKeyRequest {
        pub vk: ByteBuf,
        pub signing_nonce: ByteBuf,
        pub schemes: BTreeSet<SignatureScheme>,
    }

    #[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
    pub struct PublicKeyResponse {
        pub keys: BTreeMap<SignatureScheme, ByteBuf>,
        pub attestation: ByteBuf,
    }

    pub type PublicKeyResult = Result<PublicKeyResponse, CanisterError>;

    #[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
    pub struct AttestationKeyResponse {
        pub public_key: ByteBuf,
        /// CBOR IC certificate over `/canister/<id>/certified_data`.
        pub certificate: ByteBuf,
    }

    pub type AttestationKeyResult = Result<AttestationKeyResponse, CanisterError>;

    #[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
    pub struct PrepareRequest {
        pub vk: ByteBuf,
        pub nonce: ByteBuf,
    }

    #[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
    pub struct PrepareResponse {
        pub encryption_key: ByteBuf,
    }

    #[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
    pub struct PrepareError {
        pub error: CanisterError,
        pub encryption_key: Option<ByteBuf>,
    }

    pub type PrepareResult = Result<PrepareResponse, PrepareError>;

    #[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
    pub struct RunRequest {
        pub vk: ByteBuf,
        pub nonce: ByteBuf,
        pub encrypted_input: ByteBuf,
        pub schemes: BTreeSet<SignatureScheme>,
        pub signing_nonce: ByteBuf,
        pub committed: Option<ByteBuf>,
    }

    #[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
    pub struct RunResponse {
        pub committed: ByteBuf,
        pub signatures: BTreeMap<SignatureScheme, ByteBuf>,
    }

    pub type RunResult = Result<RunResponse, CanisterError>;

    /// The canister's `Error` variant.
    #[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
    pub enum CanisterError {
        InvalidArgument(String),
        InvalidModule(String),
        ModuleNotFound,
        NotReady,
        KeyDerivationFailed(String),
        DecryptionFailed,
        GuestFailed(String),
        OutputTooLarge,
        InvalidOutput(String),
        Unauthorized(String),
        NoCreditAccount,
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
            types::{internal::TypeContainer, subtype::equal, FuncMode, Type, TypeEnv},
            Principal,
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
    use rand_chacha_03::{rand_core::SeedableRng, ChaCha20Rng};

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

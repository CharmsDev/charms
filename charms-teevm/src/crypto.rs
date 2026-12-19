//! teeVM v0 Falcon-1024 (`fn-dsa-1024-v0-4-0`) signatures, `public_keys` attestations, module
//! VKs, and the developer deploy digest.

use std::collections::BTreeMap;

use fn_dsa::{
    CryptoRng, DOMAIN_NONE, DomainContext, FN_DSA_LOGN_1024, HASH_ID_RAW, KeyPairGenerator as _,
    KeyPairGenerator1024, RngCore, SigningKey as _, SigningKey1024, VerifyingKey as _,
    VerifyingKey1024, sign_key_size, signature_size, vrfy_key_size,
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{SignatureScheme, TeeVmError};

/// Byte length of a Falcon-1024 (`fn-dsa-1024-v0-4-0`) public key.
pub const FALCON_1024_PUBKEY_LEN: usize = vrfy_key_size(FN_DSA_LOGN_1024);
/// Byte length of a Falcon-1024 signature.
pub const FALCON_1024_SIG_LEN: usize = signature_size(FN_DSA_LOGN_1024);
/// Byte length of a Falcon-1024 secret key.
pub const FALCON_1024_SIGNKEY_LEN: usize = sign_key_size(FN_DSA_LOGN_1024);
const _: () = assert!(
    FALCON_1024_PUBKEY_LEN == SignatureScheme::Fn_Dsa_1024_V0_4_0.public_key_len()
        && FALCON_1024_SIG_LEN == SignatureScheme::Fn_Dsa_1024_V0_4_0.signature_len()
);

/// A deploy at this version freezes an updatable module against every later deploy.
pub const FROZEN_VERSION: u32 = u32::MAX;
/// fn-dsa domain of `public_keys` attestations. Run stdout and deploys use `DOMAIN_NONE`.
pub const FN_DSA_PUBLIC_KEYS_CONTEXT: &[u8] = b"teevm/v0/public-keys";
/// Domain prefix hashed with the attestation public key into the canister's certified data.
pub const CERTIFIED_ATTESTATION_KEY_DOMAIN: &[u8] = b"teevm/v0/certified-attestation-key";
const PUBLIC_KEYS_DOMAIN: DomainContext<'static> = DomainContext(FN_DSA_PUBLIC_KEYS_CONTEXT);

/// Verifies a run-stdout or developer-deploy signature (`DOMAIN_NONE`, `HASH_ID_RAW`).
pub fn verify_falcon_1024(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    verify_with_domain(public_key, &DOMAIN_NONE, message, signature)
}

/// Returns `(secret_key, public_key)`.
pub fn keygen_falcon_1024<R: CryptoRng + RngCore>(rng: &mut R) -> (Zeroizing<Vec<u8>>, Vec<u8>) {
    let mut secret_key = Zeroizing::new(vec![0u8; FALCON_1024_SIGNKEY_LEN]);
    let mut public_key = vec![0u8; FALCON_1024_PUBKEY_LEN];
    KeyPairGenerator1024::default().keygen(FN_DSA_LOGN_1024, rng, &mut secret_key, &mut public_key);
    (secret_key, public_key)
}

/// Signs `message` under `DOMAIN_NONE` and `HASH_ID_RAW`. The signature is returned only after it
/// verifies under the secret key's own public key.
pub fn sign_falcon_1024<R: CryptoRng + RngCore>(
    secret_key: &[u8],
    message: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>, TeeVmError> {
    sign_with_domain(secret_key, &DOMAIN_NONE, message, rng)
}

/// Signs an encoded [`public_keys_attestation_message`] the way the canister's attestation key
/// does, under [`FN_DSA_PUBLIC_KEYS_CONTEXT`].
pub fn sign_public_keys_attestation<R: CryptoRng + RngCore>(
    attestation_secret_key: &[u8],
    message: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>, TeeVmError> {
    sign_with_domain(attestation_secret_key, &PUBLIC_KEYS_DOMAIN, message, rng)
}

/// The message a `public_keys` attestation signs:
///
/// ```text
/// vk (32) || signing_nonce (32) || u8(canister_id.len()) || canister_id || u8(keys.len())
///   || for each (scheme, key) in ascending scheme id order:
///        u8(scheme_id.len()) || scheme_id || u16be(key.len()) || key
/// ```
///
/// `canister_id` is the canonical principal bytes. Returns `None` if a length does not fit its
/// prefix.
pub fn public_keys_attestation_message<K: AsRef<[u8]>>(
    vk: &[u8; 32],
    signing_nonce: &[u8; 32],
    canister_id: &[u8],
    keys: &BTreeMap<SignatureScheme, K>,
) -> Option<Vec<u8>> {
    let canister_id_len = u8::try_from(canister_id.len()).ok()?;
    let key_count = u8::try_from(keys.len()).ok()?;
    let mut message = Vec::new();
    message.extend_from_slice(vk);
    message.extend_from_slice(signing_nonce);
    message.push(canister_id_len);
    message.extend_from_slice(canister_id);
    message.push(key_count);
    for (scheme, key) in keys {
        let scheme_id = scheme.id().as_bytes();
        let key = key.as_ref();
        message.push(u8::try_from(scheme_id.len()).ok()?);
        message.extend_from_slice(scheme_id);
        message.extend_from_slice(&u16::try_from(key.len()).ok()?.to_be_bytes());
        message.extend_from_slice(key);
    }
    Some(message)
}

/// Verifies a `public_keys` attestation under the pinned canister `attestation_key`.
///
/// Callers supply their own expected `vk`, `signing_nonce`, and `canister_id`, and check that
/// `keys` holds the schemes they need. Rejects empty `keys` and keys of the wrong length.
pub fn verify_public_keys_attestation<K: AsRef<[u8]>>(
    attestation_key: &[u8],
    vk: &[u8; 32],
    signing_nonce: &[u8; 32],
    canister_id: &[u8],
    keys: &BTreeMap<SignatureScheme, K>,
    attestation: &[u8],
) -> bool {
    if keys.is_empty()
        || keys
            .iter()
            .any(|(scheme, key)| key.as_ref().len() != scheme.public_key_len())
    {
        return false;
    }
    public_keys_attestation_message(vk, signing_nonce, canister_id, keys).is_some_and(|message| {
        verify_with_domain(attestation_key, &PUBLIC_KEYS_DOMAIN, &message, attestation)
    })
}

/// `SHA-256("teevm/v0/certified-attestation-key" || public_key)`, the canister's certified data.
pub fn certified_attestation_key_hash(public_key: &[u8]) -> [u8; 32] {
    Sha256::new()
        .chain_update(CERTIFIED_ATTESTATION_KEY_DOMAIN)
        .chain_update(public_key)
        .finalize()
        .into()
}

/// BLAKE3 of a decompressed Wasm module: the `new_hash` and `previous_hash` of deploys.
pub fn wasm_hash(decompressed_wasm: &[u8]) -> [u8; 32] {
    *blake3::hash(decompressed_wasm).as_bytes()
}

/// The VK of an immutable (`signed: None`) module.
pub fn immutable_vk(decompressed_wasm: &[u8]) -> [u8; 32] {
    wasm_hash(decompressed_wasm)
}

/// `BLAKE3(scheme_id || dev_pubkey)`: the VK of an updatable module, fixed across replacements.
pub fn updatable_vk(scheme: SignatureScheme, dev_pubkey: &[u8]) -> [u8; 32] {
    *blake3::Hasher::new()
        .update(scheme.id().as_bytes())
        .update(dev_pubkey)
        .finalize()
        .as_bytes()
}

/// `BLAKE3(u32be(version) || new_hash)` on a first deploy, with `previous_hash` appended on a
/// replacement. Developers sign these 32 bytes.
pub fn deploy_signed_message(
    version: u32,
    new_hash: &[u8; 32],
    previous_hash: Option<&[u8; 32]>,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&version.to_be_bytes()).update(new_hash);
    if let Some(previous_hash) = previous_hash {
        hasher.update(previous_hash);
    }
    *hasher.finalize().as_bytes()
}

/// The developer-signed half of an updatable deploy (Candid `Signed`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedDeploy {
    /// At least 1 on a first deploy. On update, not lower than the stored version.
    /// [`FROZEN_VERSION`] freezes the module.
    pub version: u32,
    /// Verifying scheme for [`Self::public_key`]. Developer deploys use
    /// [`SignatureScheme::Fn_Dsa_1024_V0_4_0`].
    pub signature_scheme: SignatureScheme,
    /// Developer verifying key. Immutable for this VK.
    pub public_key: Vec<u8>,
    /// `None` on a first deploy. On a replacement, [`wasm_hash`] of the stored Wasm.
    pub previous_hash: Option<[u8; 32]>,
    /// Developer signature of [`deploy_signed_message`].
    pub signature: Vec<u8>,
}

impl SignedDeploy {
    /// [`updatable_vk`] of [`Self::signature_scheme`] and [`Self::public_key`].
    pub fn vk(&self) -> [u8; 32] {
        updatable_vk(self.signature_scheme, &self.public_key)
    }
}

/// Signs a `Fn_Dsa_1024_V0_4_0` deploy of `new_wasm` (decompressed). `previous_hash` is `None`
/// on the first deploy and the [`wasm_hash`] of the stored Wasm on a replacement.
pub fn sign_updatable_deploy<R: CryptoRng + RngCore>(
    dev_secret_key: &[u8],
    dev_public_key: &[u8],
    version: u32,
    new_wasm: &[u8],
    previous_hash: Option<[u8; 32]>,
    rng: &mut R,
) -> Result<SignedDeploy, TeeVmError> {
    require_version(version, 1)?;
    let key = SigningKey1024::decode(dev_secret_key).ok_or(TeeVmError::InvalidSecretKey)?;
    if falcon_public_key(&key) != dev_public_key {
        return Err(TeeVmError::KeyPairMismatch);
    }
    let message = deploy_signed_message(version, &wasm_hash(new_wasm), previous_hash.as_ref());
    Ok(SignedDeploy {
        version,
        signature_scheme: SignatureScheme::Fn_Dsa_1024_V0_4_0,
        public_key: dev_public_key.to_vec(),
        previous_hash,
        signature: sign_falcon_1024(dev_secret_key, &message, rng)?,
    })
}

/// Applies teeVM's `deploy` checks to `signed` at `expected_vk`.
///
/// `stored_version` and `stored_wasm_hash` describe the module stored at `expected_vk`: both
/// `None` before the first deploy, both `Some` for a replacement.
pub fn verify_updatable_deploy(
    signed: &SignedDeploy,
    expected_vk: &[u8; 32],
    new_wasm_hash: &[u8; 32],
    stored_version: Option<u32>,
    stored_wasm_hash: Option<&[u8; 32]>,
) -> Result<(), TeeVmError> {
    if signed.signature_scheme != SignatureScheme::Fn_Dsa_1024_V0_4_0 {
        return Err(TeeVmError::UnsupportedScheme(signed.signature_scheme));
    }
    if VerifyingKey1024::decode(&signed.public_key).is_none() {
        return Err(TeeVmError::InvalidPublicKey);
    }
    if signed.vk() != *expected_vk {
        return Err(TeeVmError::VkMismatch);
    }
    match (stored_version, stored_wasm_hash) {
        (None, None) => {
            require_version(signed.version, 1)?;
            if signed.previous_hash.is_some() {
                return Err(TeeVmError::UnexpectedPreviousHash);
            }
        }
        (Some(stored_version), Some(stored_wasm_hash)) => {
            if stored_version == FROZEN_VERSION {
                return Err(TeeVmError::Frozen);
            }
            require_version(signed.version, stored_version)?;
            match &signed.previous_hash {
                None => return Err(TeeVmError::MissingPreviousHash),
                Some(previous_hash) if previous_hash != stored_wasm_hash => {
                    return Err(TeeVmError::PreviousHashMismatch);
                }
                Some(_) => {}
            }
        }
        _ => {
            return Err(TeeVmError::InvalidArgument(
                "stored_version and stored_wasm_hash must both be set or both be absent".into(),
            ));
        }
    }
    let message =
        deploy_signed_message(signed.version, new_wasm_hash, signed.previous_hash.as_ref());
    if verify_falcon_1024(&signed.public_key, &message, &signed.signature) {
        Ok(())
    } else {
        Err(TeeVmError::InvalidSignature)
    }
}

fn require_version(version: u32, minimum: u32) -> Result<(), TeeVmError> {
    if version >= minimum {
        Ok(())
    } else {
        Err(TeeVmError::InvalidVersion { version, minimum })
    }
}

fn falcon_public_key(key: &SigningKey1024) -> Vec<u8> {
    let mut public_key = vec![0u8; FALCON_1024_PUBKEY_LEN];
    key.to_verifying_key(&mut public_key);
    public_key
}

fn sign_with_domain<R: CryptoRng + RngCore>(
    secret_key: &[u8],
    domain: &DomainContext<'_>,
    message: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>, TeeVmError> {
    let mut key = SigningKey1024::decode(secret_key).ok_or(TeeVmError::InvalidSecretKey)?;
    let mut signature = vec![0u8; FALCON_1024_SIG_LEN];
    key.sign(rng, domain, &HASH_ID_RAW, message, &mut signature)
        .ok_or(TeeVmError::SigningFailed)?;
    if !verify_with_domain(&falcon_public_key(&key), domain, message, &signature) {
        return Err(TeeVmError::SigningFailed);
    }
    Ok(signature)
}

fn verify_with_domain(
    public_key: &[u8],
    domain: &DomainContext<'_>,
    message: &[u8],
    signature: &[u8],
) -> bool {
    VerifyingKey1024::decode(public_key)
        .is_some_and(|key| key.verify(signature, domain, &HASH_ID_RAW, message))
}

#[cfg(test)]
mod tests {
    use rand_chacha_03::{ChaCha20Rng, rand_core::SeedableRng};

    use super::*;
    use crate::SignatureScheme::{Ecdsa_Secp256k1, Ed25519, Fn_Dsa_1024_V0_4_0, Schnorr_Secp256k1};

    const SEED: [u8; 32] = [0x42; 32];
    const FINGERPRINT_NONCE: [u8; 32] = [0x24; 32];
    const FINGERPRINT_RAW_RAND: [u8; 32] = [0x58; 32];
    const FINGERPRINT_CANISTER_ID: [u8; 10] = [0, 0, 0, 0, 2, 0, 0, 7, 1, 1];
    // teeVM `derive` public keys for `mix_signing_nonce(SEED, scheme, FINGERPRINT_NONCE)`.
    const ECDSA_KEY: &str = "0330d1a2d32fa7d3e21b377ed9aca1694e2a3f0ea30abb3b659ae80dade1266e04";
    const SCHNORR_KEY: &str = "e5a2a8733f170f342e2402e99f8f37ab4840b4ca7998db5f0c661f4efbc1030c";
    const ED25519_KEY: &str = "f1e9f97411aa68ca4e882a5d401cf5d4879357ed060f4dd7334cdbd09ec9c7a0";
    const WASM_V1: &[u8] = b"\0asm\x01\0\0\0v1";
    const WASM_V2: &[u8] = b"\0asm\x01\0\0\0v2";

    type KeyPair = (Zeroizing<Vec<u8>>, Vec<u8>);

    fn kdf(context: &str, parts: &[&[u8]]) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new_derive_key(context);
        for part in parts {
            hasher.update(part);
        }
        *hasher.finalize().as_bytes()
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        hex::encode(Sha256::digest(bytes))
    }

    fn teevm_keypair(seed: [u8; 32]) -> KeyPair {
        keygen_falcon_1024(&mut ChaCha20Rng::from_seed(seed))
    }

    /// teeVM's hedged Falcon signing RNG for the fingerprint `raw_rand`.
    fn teevm_signing_rng(secret_key: &[u8], message: &[u8], domain: &[u8]) -> ChaCha20Rng {
        let aux = kdf(
            "teevm/v0/signing-aux",
            &[&FINGERPRINT_RAW_RAND, b"fn-dsa-1024-v0-4-0"],
        );
        let seed = kdf(
            "teevm/v0/fn-dsa-0.4.0/signing-seed",
            &[secret_key, message, &aux, domain],
        );
        ChaCha20Rng::from_seed(seed)
    }

    fn fingerprint_keys() -> BTreeMap<SignatureScheme, Vec<u8>> {
        let falcon_seed = kdf(
            "teevm/v0/signing-nonce",
            &[&SEED, &FINGERPRINT_NONCE, b"fn-dsa-1024-v0-4-0"],
        );
        BTreeMap::from([
            (Ecdsa_Secp256k1, hex::decode(ECDSA_KEY).unwrap()),
            (Schnorr_Secp256k1, hex::decode(SCHNORR_KEY).unwrap()),
            (Ed25519, hex::decode(ED25519_KEY).unwrap()),
            (Fn_Dsa_1024_V0_4_0, teevm_keypair(falcon_seed).1),
        ])
    }

    fn attestation_keypair() -> KeyPair {
        teevm_keypair(kdf("teevm/v0/signing-seed", &[&SEED, &[0x11; 32]]))
    }

    fn attest(
        secret_key: &[u8],
        vk: &[u8; 32],
        nonce: &[u8; 32],
        keys: &BTreeMap<SignatureScheme, Vec<u8>>,
    ) -> Vec<u8> {
        let message =
            public_keys_attestation_message(vk, nonce, &FINGERPRINT_CANISTER_ID, keys).unwrap();
        sign_public_keys_attestation(secret_key, &message, &mut ChaCha20Rng::from_seed([1; 32]))
            .unwrap()
    }

    #[test]
    fn fingerprint_keys_are_the_teevm_derived_keys() {
        let keys = fingerprint_keys();
        assert_eq!(
            SignatureScheme::ALL.map(|scheme| sha256_hex(&keys[&scheme])),
            [
                "b90e5d89bef278e4cb9419ec6ed67369ad0c10c03dfa3fdbd5dc1d4a75728af1",
                "8db8f46d9ffaf26196104e17a5e8a861cb307f2a19e441700930966807d48d64",
                "db0052e48692c68d784c4959127ff8b56d4cc91e31e644020bb0684fedc794c2",
                "921383fa4b39f97a57561e8d04339c96e31260d200cb1b54c68f68634d69a5f1",
            ]
        );
    }

    #[test]
    fn falcon_signature_matches_the_teevm_signing_fingerprint() {
        let falcon_seed = kdf(
            "teevm/v0/signing-nonce",
            &[&SEED, &FINGERPRINT_NONCE, b"fn-dsa-1024-v0-4-0"],
        );
        let (secret_key, public_key) = teevm_keypair(falcon_seed);
        let message = Sha256::digest(b"committed stdout");
        let mut rng = teevm_signing_rng(&secret_key, &message, b"");
        let signature = sign_falcon_1024(&secret_key, &message, &mut rng).unwrap();
        assert_eq!(
            sha256_hex(&signature),
            "d7a92a92adc3c0536551c204d8ca26d11f27c4bcd7ecad01f12b2406c3603611"
        );
        assert!(verify_falcon_1024(&public_key, &message, &signature));
        assert!(!verify_falcon_1024(
            &public_key,
            b"other stdout",
            &signature
        ));
    }

    #[test]
    fn attestation_matches_the_teevm_attestation_fingerprint() {
        let (secret_key, attestation_key) = attestation_keypair();
        let vk = [0xaa; 32];
        let keys = fingerprint_keys();
        let message = public_keys_attestation_message(
            &vk,
            &FINGERPRINT_NONCE,
            &FINGERPRINT_CANISTER_ID,
            &keys,
        )
        .unwrap();
        let mut rng = teevm_signing_rng(&secret_key, &message, FN_DSA_PUBLIC_KEYS_CONTEXT);
        let attestation = sign_public_keys_attestation(&secret_key, &message, &mut rng).unwrap();
        assert_eq!(
            sha256_hex(&attestation),
            "e97d32b75104c4ec0e52f3c941b7d6b7c2e4cf622852bf76f132ff93c0e6e82d"
        );
        assert!(verify_public_keys_attestation(
            &attestation_key,
            &vk,
            &FINGERPRINT_NONCE,
            &FINGERPRINT_CANISTER_ID,
            &keys,
            &attestation
        ));
    }

    #[test]
    fn attestation_rejects_any_other_binding() {
        let (secret_key, attestation_key) = attestation_keypair();
        let (vk, nonce) = ([0xab; 32], [0xcd; 32]);
        let keys = fingerprint_keys();
        let attestation = attest(&secret_key, &vk, &nonce, &keys);
        let verifies = |key: &[u8],
                        vk: &[u8; 32],
                        nonce: &[u8; 32],
                        canister_id: &[u8],
                        keys: &BTreeMap<SignatureScheme, Vec<u8>>,
                        attestation: &[u8]| {
            verify_public_keys_attestation(key, vk, nonce, canister_id, keys, attestation)
        };
        let canister_id = FINGERPRINT_CANISTER_ID;
        assert!(verifies(
            &attestation_key,
            &vk,
            &nonce,
            &canister_id,
            &keys,
            &attestation
        ));

        let other_key = teevm_keypair([0x22; 32]).1;
        assert!(!verifies(
            &other_key,
            &vk,
            &nonce,
            &canister_id,
            &keys,
            &attestation
        ));
        assert!(!verifies(
            &attestation_key,
            &[0xac; 32],
            &nonce,
            &canister_id,
            &keys,
            &attestation
        ));
        assert!(!verifies(
            &attestation_key,
            &vk,
            &[0xce; 32],
            &canister_id,
            &keys,
            &attestation
        ));
        let mut other_canister = canister_id;
        other_canister[9] ^= 1;
        assert!(!verifies(
            &attestation_key,
            &vk,
            &nonce,
            &other_canister,
            &keys,
            &attestation
        ));
        assert!(!verifies(
            &attestation_key,
            &vk,
            &nonce,
            &canister_id[..9],
            &keys,
            &attestation
        ));

        let mut swapped = keys.clone();
        swapped.insert(Ed25519, keys[&Schnorr_Secp256k1].clone());
        swapped.insert(Schnorr_Secp256k1, keys[&Ed25519].clone());
        assert!(!verifies(
            &attestation_key,
            &vk,
            &nonce,
            &canister_id,
            &swapped,
            &attestation
        ));
        let mut subset = keys.clone();
        subset.remove(&Ecdsa_Secp256k1);
        assert!(!verifies(
            &attestation_key,
            &vk,
            &nonce,
            &canister_id,
            &subset,
            &attestation
        ));
        let mut flipped = attestation.clone();
        flipped[10] ^= 1;
        assert!(!verifies(
            &attestation_key,
            &vk,
            &nonce,
            &canister_id,
            &keys,
            &flipped
        ));

        for (scheme, len) in [
            (Ecdsa_Secp256k1, 32),
            (Schnorr_Secp256k1, 33),
            (Ed25519, 31),
            (Fn_Dsa_1024_V0_4_0, 1792),
        ] {
            let bad_len = BTreeMap::from([(scheme, vec![0x55; len])]);
            let signed = attest(&secret_key, &vk, &nonce, &bad_len);
            assert!(!verifies(
                &attestation_key,
                &vk,
                &nonce,
                &canister_id,
                &bad_len,
                &signed
            ));
        }
        let empty = BTreeMap::new();
        let signed_empty = attest(&secret_key, &vk, &nonce, &empty);
        assert!(!verifies(
            &attestation_key,
            &vk,
            &nonce,
            &canister_id,
            &empty,
            &signed_empty
        ));

        let message = public_keys_attestation_message(&vk, &nonce, &canister_id, &keys).unwrap();
        let stdout =
            sign_falcon_1024(&secret_key, &message, &mut ChaCha20Rng::from_seed([2; 32])).unwrap();
        assert!(verify_falcon_1024(&attestation_key, &message, &stdout));
        assert!(!verifies(
            &attestation_key,
            &vk,
            &nonce,
            &canister_id,
            &keys,
            &stdout
        ));
        assert!(!verify_falcon_1024(
            &attestation_key,
            &message,
            &attestation
        ));
    }

    #[test]
    fn attestation_message_wire_format() {
        let (vk, nonce) = ([0x12; 32], [0x34; 32]);
        let entries = [
            ("ecdsa-secp256k1", Ecdsa_Secp256k1, vec![0x99; 33]),
            ("ed25519", Ed25519, vec![0xaa; 32]),
            ("fn-dsa-1024-v0-4-0", Fn_Dsa_1024_V0_4_0, vec![0xbb; 1793]),
            ("schnorr-secp256k1", Schnorr_Secp256k1, vec![0xcc; 32]),
        ];
        let keys: BTreeMap<_, _> = entries
            .iter()
            .rev()
            .map(|(_, scheme, key)| (*scheme, key.clone()))
            .collect();
        let mut expected = [&vk[..], &nonce, &[10], &FINGERPRINT_CANISTER_ID, &[4]].concat();
        for (scheme_id, _, key) in &entries {
            expected.push(scheme_id.len() as u8);
            expected.extend_from_slice(scheme_id.as_bytes());
            expected.extend_from_slice(&(key.len() as u16).to_be_bytes());
            expected.extend_from_slice(key);
        }
        assert_eq!(
            public_keys_attestation_message(&vk, &nonce, &FINGERPRINT_CANISTER_ID, &keys),
            Some(expected)
        );
        assert_eq!(
            public_keys_attestation_message(&vk, &nonce, &[0; 256], &keys),
            None
        );
        let oversized = BTreeMap::from([(Ed25519, vec![0; 65_536])]);
        assert_eq!(
            public_keys_attestation_message(&vk, &nonce, &FINGERPRINT_CANISTER_ID, &oversized),
            None
        );
    }

    #[test]
    fn certified_attestation_key_hash_matches_teevm() {
        let attestation_key = attestation_keypair().1;
        assert_eq!(
            sha256_hex(&attestation_key),
            "295e9baf4e8ddec09eef41b8f0b3d75fb5c3f619e0e99b3eeee1ccaaac048b79"
        );
        assert_eq!(
            hex::encode(certified_attestation_key_hash(&attestation_key)),
            "e4b5ec1082b9d13afb22d91efe88eb65e53be0496da43489508c09ece3c23be0"
        );
    }

    #[test]
    fn module_vks_and_deploy_digest() {
        let wasm = b"\0asm\x01\0\0\0";
        assert_eq!(immutable_vk(wasm), *blake3::hash(wasm).as_bytes());
        let key = [0x5a; 1793];
        let prefixed = [b"fn-dsa-1024-v0-4-0".as_slice(), &key].concat();
        assert_eq!(
            updatable_vk(Fn_Dsa_1024_V0_4_0, &key),
            *blake3::hash(&prefixed).as_bytes()
        );
        assert_ne!(
            updatable_vk(Fn_Dsa_1024_V0_4_0, &key),
            updatable_vk(Ed25519, &key)
        );
        let (new_hash, previous) = ([0x44; 32], [0x22; 32]);
        let first = [&4u32.to_be_bytes()[..], &new_hash].concat();
        assert_eq!(
            deploy_signed_message(4, &new_hash, None),
            *blake3::hash(&first).as_bytes()
        );
        assert_eq!(
            deploy_signed_message(4, &new_hash, Some(&previous)),
            *blake3::hash(&[first.as_slice(), &previous].concat()).as_bytes()
        );
    }

    fn signed_deploy(
        dev: &KeyPair,
        version: u32,
        wasm: &[u8],
        previous_hash: Option<[u8; 32]>,
    ) -> SignedDeploy {
        let mut rng = ChaCha20Rng::from_seed([7; 32]);
        sign_updatable_deploy(&dev.0, &dev.1, version, wasm, previous_hash, &mut rng).unwrap()
    }

    #[test]
    fn first_deploy_needs_version_one_and_no_previous_hash() {
        let dev = teevm_keypair([1; 32]);
        let vk = updatable_vk(Fn_Dsa_1024_V0_4_0, &dev.1);
        let signed = signed_deploy(&dev, 1, WASM_V1, None);
        assert_eq!(signed.vk(), vk);
        verify_updatable_deploy(&signed, &vk, &wasm_hash(WASM_V1), None, None).unwrap();
        assert!(matches!(
            verify_updatable_deploy(&signed, &vk, &wasm_hash(WASM_V2), None, None),
            Err(TeeVmError::InvalidSignature)
        ));

        let with_previous = signed_deploy(&dev, 1, WASM_V1, Some([0x22; 32]));
        assert!(matches!(
            verify_updatable_deploy(&with_previous, &vk, &wasm_hash(WASM_V1), None, None),
            Err(TeeVmError::UnexpectedPreviousHash)
        ));

        let mut rng = ChaCha20Rng::from_seed([7; 32]);
        assert!(matches!(
            sign_updatable_deploy(&dev.0, &dev.1, 0, WASM_V1, None, &mut rng),
            Err(TeeVmError::InvalidVersion {
                version: 0,
                minimum: 1
            })
        ));
        let message = deploy_signed_message(0, &wasm_hash(WASM_V1), None);
        let version_zero = SignedDeploy {
            version: 0,
            signature: sign_falcon_1024(&dev.0, &message, &mut rng).unwrap(),
            ..signed
        };
        assert!(matches!(
            verify_updatable_deploy(&version_zero, &vk, &wasm_hash(WASM_V1), None, None),
            Err(TeeVmError::InvalidVersion {
                version: 0,
                minimum: 1
            })
        ));
    }

    #[test]
    fn replacement_needs_the_stored_hash_and_no_lower_version() {
        let dev = teevm_keypair([1; 32]);
        let vk = updatable_vk(Fn_Dsa_1024_V0_4_0, &dev.1);
        let (stored_hash, new_hash) = (wasm_hash(WASM_V1), wasm_hash(WASM_V2));
        let verify = |signed: &SignedDeploy| {
            verify_updatable_deploy(signed, &vk, &new_hash, Some(3), Some(&stored_hash))
        };
        for version in [3, 4, FROZEN_VERSION] {
            verify(&signed_deploy(&dev, version, WASM_V2, Some(stored_hash))).unwrap();
        }
        assert!(matches!(
            verify(&signed_deploy(&dev, 2, WASM_V2, Some(stored_hash))),
            Err(TeeVmError::InvalidVersion {
                version: 2,
                minimum: 3
            })
        ));
        assert!(matches!(
            verify(&signed_deploy(&dev, 3, WASM_V2, None)),
            Err(TeeVmError::MissingPreviousHash)
        ));
        let wrong_previous = signed_deploy(&dev, 3, WASM_V2, Some([0x22; 32]));
        assert!(matches!(
            verify(&wrong_previous),
            Err(TeeVmError::PreviousHashMismatch)
        ));
        let relabeled = SignedDeploy {
            previous_hash: Some(stored_hash),
            ..wrong_previous
        };
        assert!(matches!(
            verify(&relabeled),
            Err(TeeVmError::InvalidSignature)
        ));

        let signed = signed_deploy(&dev, 3, WASM_V2, Some(stored_hash));
        for (stored_version, stored) in [(Some(3), None), (None, Some(&stored_hash))] {
            assert!(matches!(
                verify_updatable_deploy(&signed, &vk, &new_hash, stored_version, stored),
                Err(TeeVmError::InvalidArgument(_))
            ));
        }
    }

    #[test]
    fn frozen_module_rejects_every_later_deploy() {
        let dev = teevm_keypair([1; 32]);
        let vk = updatable_vk(Fn_Dsa_1024_V0_4_0, &dev.1);
        let stored_hash = wasm_hash(WASM_V1);
        let signed = signed_deploy(&dev, FROZEN_VERSION, WASM_V2, Some(stored_hash));
        assert!(matches!(
            verify_updatable_deploy(
                &signed,
                &vk,
                &wasm_hash(WASM_V2),
                Some(FROZEN_VERSION),
                Some(&stored_hash)
            ),
            Err(TeeVmError::Frozen)
        ));
    }

    #[test]
    fn wrong_scheme_key_or_signature_is_rejected() {
        let dev = teevm_keypair([1; 32]);
        let other = teevm_keypair([2; 32]);
        let vk = updatable_vk(Fn_Dsa_1024_V0_4_0, &dev.1);
        let new_hash = wasm_hash(WASM_V1);

        let impostor = signed_deploy(&other, 1, WASM_V1, None);
        assert!(matches!(
            verify_updatable_deploy(&impostor, &vk, &new_hash, None, None),
            Err(TeeVmError::VkMismatch)
        ));

        let signed = signed_deploy(&dev, 1, WASM_V1, None);
        let ed25519 = SignedDeploy {
            signature_scheme: Ed25519,
            ..signed.clone()
        };
        assert!(matches!(
            verify_updatable_deploy(&ed25519, &ed25519.vk(), &new_hash, None, None),
            Err(TeeVmError::UnsupportedScheme(Ed25519))
        ));

        let undecodable = SignedDeploy {
            public_key: vec![0; FALCON_1024_PUBKEY_LEN],
            ..signed.clone()
        };
        assert!(matches!(
            verify_updatable_deploy(&undecodable, &undecodable.vk(), &new_hash, None, None),
            Err(TeeVmError::InvalidPublicKey)
        ));

        let mut tampered = signed;
        tampered.signature[1] ^= 1;
        assert!(matches!(
            verify_updatable_deploy(&tampered, &vk, &new_hash, None, None),
            Err(TeeVmError::InvalidSignature)
        ));

        let mut rng = ChaCha20Rng::from_seed([7; 32]);
        assert!(matches!(
            sign_updatable_deploy(&dev.0, &other.1, 1, WASM_V1, None, &mut rng),
            Err(TeeVmError::KeyPairMismatch)
        ));
        assert!(matches!(
            sign_updatable_deploy(
                &[0; FALCON_1024_SIGNKEY_LEN],
                &dev.1,
                1,
                WASM_V1,
                None,
                &mut rng
            ),
            Err(TeeVmError::InvalidSecretKey)
        ));
    }
}

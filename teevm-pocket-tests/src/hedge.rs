//! Sealing the teeVM hedge secret S to the canister's provisioning key.

use anyhow::anyhow;
use hpke::{
    Deserializable as _, OpModeS, Serializable as _, aead::ChaCha20Poly1305, kdf::HkdfSha256,
    kem::MlKem1024P384, rand_core::CryptoRng,
};
use sha2::{Digest, Sha256};

const INFO_PREFIX: &[u8] = b"teevm/v0/hedge-provision";
const CHECK_DOMAIN: &str = "teevm/v0/hedge-check";

/// The `provision` argument: `encapsulated key (1665 B) || ciphertext`, single-shot HPKE base
/// mode (MLKEM1024-P384, HKDF-SHA256, ChaCha20-Poly1305) with
/// `info = "teevm/v0/hedge-provision" || u32be(len) || canister_id || SHA-256(provisioning_pk)`.
pub fn seal_provision<R: CryptoRng>(
    provisioning_pk: &[u8],
    canister_id: &[u8],
    secret: &[u8; 32],
    rng: &mut R,
) -> anyhow::Result<Vec<u8>> {
    let public_key = <MlKem1024P384 as hpke::Kem>::PublicKey::from_bytes(provisioning_pk)
        .map_err(|e| anyhow!("invalid provisioning key: {e:?}"))?;
    let id_len = u32::try_from(canister_id.len())?.to_be_bytes();
    let pk_hash = Sha256::digest(provisioning_pk);
    let info = [INFO_PREFIX, &id_len, canister_id, &pk_hash].concat();
    let (encapped, ciphertext) =
        hpke::single_shot_seal_with_rng::<ChaCha20Poly1305, HkdfSha256, MlKem1024P384>(
            &OpModeS::Base,
            &public_key,
            &info,
            secret,
            &[],
            rng,
        )
        .map_err(|e| anyhow!("sealing S failed: {e:?}"))?;
    Ok([encapped.to_bytes().as_slice(), &ciphertext].concat())
}

/// `BLAKE3-KDF("teevm/v0/hedge-check", S)`, which `provision` reports once it holds S.
pub fn check_value(secret: &[u8; 32]) -> [u8; 32] {
    blake3::derive_key(CHECK_DOMAIN, secret)
}

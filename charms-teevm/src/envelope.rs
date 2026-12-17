//! teeVM v0 private-input envelope: single-shot HPKE base mode with MLKEM1024-P384,
//! HKDF-SHA256, and ChaCha20-Poly1305. The wire format is `encapsulated key || ciphertext`.

use hpke::{
    aead::ChaCha20Poly1305, kdf::HkdfSha256, kem::MlKem1024P384, rand_core::CryptoRng,
    Deserializable as _, OpModeS, Serializable as _,
};

use crate::TeeVmError;

/// ML-KEM-1024 ciphertext (1568 bytes) followed by an uncompressed P-384 point (97 bytes).
pub const ENCAPPED_KEY_LEN: usize = 1665;
const INFO_PREFIX: &[u8] = b"teevm/v0/private-input";

type Kem = MlKem1024P384;

/// Seals `plaintext` to the `encryption_key` that `prepare` returned for `(vk, nonce)`.
///
/// `caller` is the canonical principal bytes of the principal that will call `run`. A proxy
/// canister that calls `run` is that principal, not the user behind it.
pub fn seal_private_input<R: CryptoRng>(
    encryption_key: &[u8],
    vk: &[u8; 32],
    nonce: &[u8; 32],
    caller: &[u8],
    plaintext: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>, TeeVmError> {
    let public_key = <Kem as hpke::Kem>::PublicKey::from_bytes(encryption_key)?;
    let (encapped, ciphertext) =
        hpke::single_shot_seal_with_rng::<ChaCha20Poly1305, HkdfSha256, Kem>(
            &OpModeS::Base,
            &public_key,
            &info(vk, nonce, caller)?,
            plaintext,
            &[],
            rng,
        )?;
    Ok([encapped.to_bytes().as_slice(), &ciphertext].concat())
}

/// `"teevm/v0/private-input" || vk || nonce || u32be(caller.len()) || caller`.
fn info(vk: &[u8; 32], nonce: &[u8; 32], caller: &[u8]) -> Result<Vec<u8>, TeeVmError> {
    let caller_len = u32::try_from(caller.len())
        .map_err(|_| TeeVmError::InvalidArgument("caller does not fit a u32 length".into()))?;
    Ok([INFO_PREFIX, vk, nonce, &caller_len.to_be_bytes(), caller].concat())
}

#[cfg(test)]
mod tests {
    use hpke::{Kem as _, OpModeR};
    use rand_chacha_010::{rand_core::SeedableRng, ChaCha20Rng};
    use sha2::{Digest, Sha256};

    use super::*;
    use crate::types::PRODUCTION_TEEVM_CANISTER_ID_BYTES;

    type PrivateKey = <Kem as hpke::Kem>::PrivateKey;

    const VK: [u8; 32] = [2; 32];
    const NONCE: [u8; 32] = [3; 32];

    fn recipient(seed: u8) -> (PrivateKey, Vec<u8>) {
        let private_key = PrivateKey::from_bytes(&[seed; 32]).unwrap();
        let public_key = Kem::sk_to_pk(&private_key).to_bytes().to_vec();
        (private_key, public_key)
    }

    fn seal(encryption_key: &[u8], caller: &[u8], plaintext: &[u8]) -> Vec<u8> {
        let mut rng = ChaCha20Rng::from_seed([8; 32]);
        seal_private_input(encryption_key, &VK, &NONCE, caller, plaintext, &mut rng).unwrap()
    }

    /// The canister side of the teeVM wire format, independent of this module's `info`.
    fn open(
        private_key: &PrivateKey,
        vk: &[u8; 32],
        nonce: &[u8; 32],
        caller: &[u8],
        sealed: &[u8],
    ) -> Option<Vec<u8>> {
        let (encapped, ciphertext) = sealed.split_at_checked(ENCAPPED_KEY_LEN)?;
        let encapped = <Kem as hpke::Kem>::EncappedKey::from_bytes(encapped).ok()?;
        let caller_len = u32::try_from(caller.len()).unwrap().to_be_bytes();
        let info = [
            b"teevm/v0/private-input".as_slice(),
            vk,
            nonce,
            &caller_len,
            caller,
        ]
        .concat();
        hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, Kem>(
            &OpModeR::Base,
            private_key,
            &encapped,
            &info,
            ciphertext,
            &[],
        )
        .ok()
    }

    #[test]
    fn sealed_bytes_match_teevm_seal() {
        let (_, public_key) = recipient(7);
        assert_eq!(
            hex::encode(Sha256::digest(&public_key)),
            "f7182fa70ff38f82bc48a28133949ce6888c79e636093437cc5dfb949e0df276"
        );
        let cases: [(&[u8], &[u8], &str); 3] = [
            (
                &[0x02, 0xab],
                b"secret",
                "54b66053136393bdbd78698030a2589caaa838cc1951f1da34cbc264c804623c",
            ),
            (
                PRODUCTION_TEEVM_CANISTER_ID_BYTES,
                b"",
                "15dde05cc120209696372e92cf5722e2fa36bda1661c5b330a3a5c194c85df2a",
            ),
            (
                &[0x04; 29],
                &[0x5a; 4096],
                "5850eb556a55ccb53dbe7065d0a305bbcd895c1292cd02edc9a67a9211397d91",
            ),
        ];
        for (caller, plaintext, expected) in cases {
            let sealed = seal(&public_key, caller, plaintext);
            assert_eq!(sealed.len(), ENCAPPED_KEY_LEN + plaintext.len() + 16);
            assert_eq!(hex::encode(Sha256::digest(&sealed)), expected);
        }
    }

    #[test]
    fn opens_only_for_the_sealed_binding() {
        let (private_key, public_key) = recipient(7);
        let caller = PRODUCTION_TEEVM_CANISTER_ID_BYTES;
        let sealed = seal(&public_key, caller, b"witness");
        assert_eq!(
            open(&private_key, &VK, &NONCE, caller, &sealed).as_deref(),
            Some(b"witness".as_slice())
        );
        assert_eq!(open(&private_key, &VK, &NONCE, &caller[..9], &sealed), None);
        assert_eq!(open(&private_key, &VK, &NONCE, &[0x04; 29], &sealed), None);
        assert_eq!(open(&private_key, &[9; 32], &NONCE, caller, &sealed), None);
        assert_eq!(open(&private_key, &VK, &[9; 32], caller, &sealed), None);
        assert_eq!(open(&recipient(9).0, &VK, &NONCE, caller, &sealed), None);
    }

    #[test]
    fn rejects_a_malformed_encryption_key() {
        let (_, public_key) = recipient(7);
        let mut rng = ChaCha20Rng::from_seed([8; 32]);
        for key in [&public_key[..public_key.len() - 1], &[]] {
            assert!(matches!(
                seal_private_input(key, &VK, &NONCE, &[1], b"x", &mut rng),
                Err(TeeVmError::Hpke(_))
            ));
        }
    }
}

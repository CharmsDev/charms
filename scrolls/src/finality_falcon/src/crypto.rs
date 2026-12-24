//! Domain constants and thin Falcon-1024 hedged-key helpers over `teevm_hedge`.

use teevm_hedge::falcon::{FalconError, KeyPair, keygen, sign};
use zeroize::Zeroizing;

/// Default ICP vetKD key name used when canisters are initialized without an override.
pub const DEFAULT_VETKD_KEY_NAME: &str = "key_1";

/// vetKD context shared across Charms finality canisters (each chain uses its own vetKD input).
pub const VETKD_CONTEXT: &[u8] = b"charms/finality/v1/fn-dsa-1024-v0-4-0/vetkd";

/// Symmetric key derivation domain applied to the fetched vetKey to obtain `seed0`.
pub const VETKD_SEED_DOMAIN: &str = "charms/finality/v1/fn-dsa-1024-v0-4-0/seed";

/// BLAKE3-KDF domain mixing the vetKD seed with the operator hedge secret `S`.
pub const HEDGE_KDF_DOMAIN: &str = "charms/finality/v1/fn-dsa-1024-v0-4-0/hedge";

/// BLAKE3-KDF domain deriving a vetKD transport key seed from ICP `raw_rand`.
pub const TRANSPORT_SEED_DOMAIN: &str = "charms/finality/v1/fn-dsa-1024-v0-4-0/transport-seed";

/// BLAKE3-KDF domain deriving per-signature auxiliary randomness from ICP `raw_rand`.
pub const SIGNING_AUX_DOMAIN: &str = "charms/finality/v1/fn-dsa-1024-v0-4-0/signing-aux";

/// Prefix passed to `teevm_hedge::falcon::sign`, which derives
/// `"charms/finality/v1/fn-dsa-0.4.0/signing-seed"`.
pub const SIGNING_KDF_PREFIX: &str = "charms/finality/v1";

/// Chain identifier selecting the vetKD derivation input for a finality canister.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FinalityChain {
    /// Bitcoin finality canister (`finality_bitcoin`).
    Bitcoin,
    /// Litecoin finality canister (`finality_litecoin`).
    Litecoin,
    /// Dogecoin finality canister (`finality_dogecoin`).
    Dogecoin,
    /// Cardano finality canister (`finality_cardano`).
    Cardano,
    /// Ethereum finality canister (`scrolls_ethereum`).
    Ethereum,
}

impl FinalityChain {
    /// Returns the chain-specific vetKD `input` byte string.
    pub const fn vetkd_input(self) -> &'static [u8] {
        match self {
            Self::Bitcoin => b"bitcoin",
            Self::Litecoin => b"litecoin",
            Self::Dogecoin => b"dogecoin",
            Self::Cardano => b"cardano",
            Self::Ethereum => b"ethereum",
        }
    }
}

/// Validates a vetKD key name, rejecting empty names and names containing whitespace.
pub fn validate_vetkd_key_name(name: &str) -> Result<String, String> {
    if name.is_empty() {
        return Err("vetkd_key_name must not be empty".to_string());
    }
    if name.chars().any(char::is_whitespace) {
        return Err("vetkd_key_name must not contain whitespace".to_string());
    }
    Ok(name.to_string())
}

/// Combines the vetKD seed `seed0` with the operator hedge secret `hedge` using `teevm_hedge::kdf`.
pub fn hedge_seed(seed0: &[u8; 32], hedge: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    teevm_hedge::kdf(HEDGE_KDF_DOMAIN, seed0, hedge)
}

/// Derives the hedged Falcon-1024 keypair from `seed0` and the operator hedge secret `hedge`.
pub fn keypair_from_parts(seed0: &[u8; 32], hedge: &[u8; 32]) -> KeyPair {
    let seed = hedge_seed(seed0, hedge);
    keygen(&seed)
}

/// Derives a 32-byte vetKD transport key seed from `raw_rand` under [`TRANSPORT_SEED_DOMAIN`].
pub fn derive_transport_seed(raw_rand: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(blake3::derive_key(TRANSPORT_SEED_DOMAIN, raw_rand))
}

/// Derives 32 bytes of auxiliary signing randomness from `raw_rand` under [`SIGNING_AUX_DOMAIN`].
pub fn derive_signing_aux(raw_rand: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(blake3::derive_key(SIGNING_AUX_DOMAIN, raw_rand))
}

/// Signs a 32-byte finality message digest with an existing Falcon-1024 keypair and `raw_rand`.
pub fn sign_with_keypair(
    pair: &KeyPair,
    message: &[u8; 32],
    raw_rand: &[u8; 32],
) -> Result<Vec<u8>, FalconError> {
    let aux = derive_signing_aux(raw_rand);
    sign(SIGNING_KDF_PREFIX, &pair.secret_key, &[], message, &aux)
}

/// Derives the hedged keypair, signs `message`, drops the secret key, and returns `(pk, sig)`.
pub fn sign_from_parts(
    seed0: &[u8; 32],
    hedge: &[u8; 32],
    message: &[u8; 32],
    raw_rand: &[u8; 32],
) -> Result<(Vec<u8>, Vec<u8>), FalconError> {
    let pair = keypair_from_parts(seed0, hedge);
    let signature = sign_with_keypair(&pair, message, raw_rand)?;
    let KeyPair {
        public_key,
        secret_key,
    } = pair;
    drop(secret_key);
    Ok((public_key, signature))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use charms_client::finality::{bitcoin_finality_message, verify_falcon_finality};
    use sha2::{Digest, Sha256};
    use teevm_hedge::falcon::{IMPL_TAG, PUBLIC_KEY_LEN, SIGNATURE_LEN, verify};

    use super::*;

    const SEED0: [u8; 32] = [0x11; 32];
    const HEDGE: [u8; 32] = [0x22; 32];
    const RAW_RAND: [u8; 32] = [0x33; 32];
    const TXID: [u8; 32] = [0x44; 32];
    const BLOCK_HEIGHT: u64 = 840_000;

    #[test]
    fn pinned_hedged_key_derivation_and_signature_vectors() {
        let message = bitcoin_finality_message(&TXID, BLOCK_HEIGHT);
        let seed = hedge_seed(&SEED0, &HEDGE);
        let (public_key, signature) = sign_from_parts(&SEED0, &HEDGE, &message, &RAW_RAND).unwrap();

        assert_eq!(public_key.len(), PUBLIC_KEY_LEN);
        assert_eq!(signature.len(), SIGNATURE_LEN);
        assert!(verify(&public_key, &[], &message, &signature));
        assert!(verify_falcon_finality(
            Some(&public_key),
            &message,
            &signature
        ));

        let pair = keypair_from_parts(&SEED0, &HEDGE);
        assert_eq!(pair.public_key, public_key);
        let sig_from_pair = sign_with_keypair(&pair, &message, &RAW_RAND).unwrap();
        assert_eq!(sig_from_pair, signature);

        let seed_hex = hex::encode(seed.as_slice());
        let pk_sha256 = hex::encode(Sha256::digest(&public_key));
        let sig_sha256 = hex::encode(Sha256::digest(&signature));
        assert_eq!(
            seed_hex,
            "246ba9393c157ec55b2632103d709b918e03de976adcdf2373548ba5162a0610"
        );
        assert_eq!(
            pk_sha256,
            "74b52be9238f19782a2766f6acdcd8ed52e09f465f4fd2bb681e2980a61a97a1"
        );
        assert_eq!(
            sig_sha256,
            "1cd69022def8223d40e133996c58057e3ab150be1bfa8988b22a75b69d43825a"
        );
    }

    #[test]
    fn changing_seed_hedge_message_or_raw_rand_changes_outputs() {
        let message = bitcoin_finality_message(&TXID, BLOCK_HEIGHT);
        let (pk, sig) = sign_from_parts(&SEED0, &HEDGE, &message, &RAW_RAND).unwrap();

        let (pk_seed, sig_seed) =
            sign_from_parts(&[0x12; 32], &HEDGE, &message, &RAW_RAND).unwrap();
        assert_ne!(pk_seed, pk);
        assert_ne!(sig_seed, sig);
        assert!(!verify_falcon_finality(Some(&pk), &message, &sig_seed));

        let (pk_hedge, sig_hedge) =
            sign_from_parts(&SEED0, &[0x23; 32], &message, &RAW_RAND).unwrap();
        assert_ne!(pk_hedge, pk);
        assert_ne!(sig_hedge, sig);
        assert!(!verify_falcon_finality(Some(&pk), &message, &sig_hedge));

        let other_message = bitcoin_finality_message(&TXID, BLOCK_HEIGHT + 1);
        let (pk_msg, sig_msg) = sign_from_parts(&SEED0, &HEDGE, &other_message, &RAW_RAND).unwrap();
        assert_eq!(pk_msg, pk);
        assert_ne!(sig_msg, sig);
        assert!(verify_falcon_finality(Some(&pk), &other_message, &sig_msg));
        assert!(!verify_falcon_finality(Some(&pk), &message, &sig_msg));

        let (pk_rand, sig_rand) = sign_from_parts(&SEED0, &HEDGE, &message, &[0x34; 32]).unwrap();
        assert_eq!(pk_rand, pk);
        assert_ne!(sig_rand, sig);
        assert!(verify_falcon_finality(Some(&pk), &message, &sig_rand));
    }

    #[test]
    fn domains_and_chain_inputs_are_separated_from_each_other_and_teevm() {
        let chains = [
            FinalityChain::Bitcoin,
            FinalityChain::Litecoin,
            FinalityChain::Dogecoin,
            FinalityChain::Cardano,
            FinalityChain::Ethereum,
        ];
        let inputs: BTreeSet<&[u8]> = chains.iter().map(|c| c.vetkd_input()).collect();
        assert_eq!(inputs.len(), chains.len());
        assert_eq!(FinalityChain::Bitcoin.vetkd_input(), b"bitcoin");
        assert_eq!(FinalityChain::Litecoin.vetkd_input(), b"litecoin");
        assert_eq!(FinalityChain::Dogecoin.vetkd_input(), b"dogecoin");
        assert_eq!(FinalityChain::Cardano.vetkd_input(), b"cardano");
        assert_eq!(FinalityChain::Ethereum.vetkd_input(), b"ethereum");

        let signing_seed_domain = format!("{SIGNING_KDF_PREFIX}/{IMPL_TAG}/signing-seed");
        let domains: BTreeSet<&str> = [
            std::str::from_utf8(VETKD_CONTEXT).unwrap(),
            VETKD_SEED_DOMAIN,
            HEDGE_KDF_DOMAIN,
            TRANSPORT_SEED_DOMAIN,
            SIGNING_AUX_DOMAIN,
            SIGNING_KDF_PREFIX,
            signing_seed_domain.as_str(),
        ]
        .into_iter()
        .collect();
        assert_eq!(domains.len(), 7);
        for domain in &domains {
            assert!(
                domain.starts_with("charms/finality/v1"),
                "unexpected prefix: {domain}"
            );
            assert!(
                !domain.contains("teevm/v0"),
                "collides with teevm/v0: {domain}"
            );
            assert!(
                !domain.contains("teevm/signer/v0"),
                "collides with teevm/signer/v0: {domain}"
            );
        }

        assert_ne!(
            *derive_transport_seed(&RAW_RAND),
            *derive_signing_aux(&RAW_RAND)
        );
    }

    #[test]
    fn validate_vetkd_key_name_rejects_empty_and_whitespace() {
        assert_eq!(validate_vetkd_key_name("key_1").unwrap(), "key_1");
        assert_eq!(
            validate_vetkd_key_name("dfx_test_key").unwrap(),
            "dfx_test_key"
        );
        assert!(validate_vetkd_key_name("").is_err());
        assert!(validate_vetkd_key_name(" ").is_err());
        assert!(validate_vetkd_key_name("key 1").is_err());
        assert!(validate_vetkd_key_name("key_1\n").is_err());
        assert!(validate_vetkd_key_name("\tkey_1").is_err());
    }

    #[test]
    fn manifest_exact_pins_fn_dsa_hpke_and_teevm_hedge() {
        let manifest = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"));
        assert!(manifest.lines().any(|line| {
            let trimmed = line.trim();
            trimmed.starts_with("fn-dsa ") && trimmed.contains("\"=0.4.0\"")
        }));
        assert!(manifest.lines().any(|line| {
            let trimmed = line.trim();
            trimmed.starts_with("hpke ") && trimmed.contains("\"=0.15.3\"")
        }));
        assert!(manifest.lines().any(|line| {
            let trimmed = line.trim();
            trimmed.starts_with("teevm-hedge ")
                && trimmed.contains("version = \"0.3.0\"")
                && !trimmed.contains("git =")
        }));

        let lockfile = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.lock"));
        assert!(
            !lockfile.contains("git+https://github.com/teevm/teevm"),
            "scrolls/Cargo.lock still references git+https://github.com/teevm/teevm"
        );
        let hedge_packages: Vec<&str> = lockfile
            .split("[[package]]")
            .filter(|block| block.lines().any(|l| l.trim() == "name = \"teevm-hedge\""))
            .collect();
        assert_eq!(hedge_packages.len(), 1);
        assert!(
            hedge_packages[0]
                .lines()
                .any(|l| l.trim() == "version = \"0.3.0\"")
        );
        assert!(
            hedge_packages[0].lines().any(|l| l.trim()
                == "source = \"registry+https://github.com/rust-lang/crates.io-index\"")
        );
        assert!(hedge_packages[0].lines().any(|l| {
            l.trim()
                == "checksum = \"7bdaf07431c5e0cb584d18dba8a38f420fedf1994beebf51eb5530e5ad6f54ce\""
        }));
    }
}

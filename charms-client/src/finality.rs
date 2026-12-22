//! Domain-separated Falcon-1024 finality certificates signed by the dedicated finality canisters.

use crate::{
    attestation::FALCON_1024_SIG_LEN,
    ethereum_tx::{ETHEREUM_FINALITY, EthereumFinality},
    pins::FALCON_1024_PUBKEY_LEN,
};
use serde::{Deserialize, Serialize};
use serde_with::{hex::Hex, serde_as};
use sha2::{Digest, Sha256};
use teevm_core::{SignatureScheme, verify_stdout};

/// Domain tag for Bitcoin finality messages.
pub const BITCOIN_FINALITY_DOMAIN: &[u8] = b"charms/bitcoin/finality/v1";
/// Domain tag for Litecoin finality messages.
pub const LITECOIN_FINALITY_DOMAIN: &[u8] = b"charms/litecoin/finality/v1";
/// Domain tag for Dogecoin finality messages.
pub const DOGECOIN_FINALITY_DOMAIN: &[u8] = b"charms/dogecoin/finality/v1";
/// Domain tag for Cardano finality messages.
pub const CARDANO_FINALITY_DOMAIN: &[u8] = b"charms/cardano/finality/v1";

/// Falcon-1024 finality certificate issued by a chain's finality canister.
#[serde_as]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FinalityCert {
    /// Height of the finalized block containing the transaction.
    #[serde(default)]
    pub block_height: u64,
    /// Falcon-1024 signature over the chain's finality message.
    #[serde_as(as = "Hex")]
    pub signature: Vec<u8>,
}

fn pow_finality_message(domain: &[u8], txid: &[u8; 32], block_height: u64) -> [u8; 32] {
    Sha256::new()
        .chain_update(domain)
        .chain_update(txid)
        .chain_update(block_height.to_be_bytes())
        .finalize()
        .into()
}

/// `txid` is in internal byte order (`TxId.0`, as in the wire encoding of an outpoint).
pub fn bitcoin_finality_message(txid: &[u8; 32], block_height: u64) -> [u8; 32] {
    pow_finality_message(BITCOIN_FINALITY_DOMAIN, txid, block_height)
}

/// `txid` is in internal byte order (`TxId.0`, as in the wire encoding of an outpoint).
pub fn litecoin_finality_message(txid: &[u8; 32], block_height: u64) -> [u8; 32] {
    pow_finality_message(LITECOIN_FINALITY_DOMAIN, txid, block_height)
}

/// `txid` is in internal byte order (`TxId.0`, as in the wire encoding of an outpoint).
pub fn dogecoin_finality_message(txid: &[u8; 32], block_height: u64) -> [u8; 32] {
    pow_finality_message(DOGECOIN_FINALITY_DOMAIN, txid, block_height)
}

/// `tx_body_hash` is Blake2b-256 of the original transaction body bytes.
pub fn cardano_finality_message(tx_body_hash: &[u8; 32]) -> [u8; 32] {
    Sha256::new()
        .chain_update(CARDANO_FINALITY_DOMAIN)
        .chain_update(tx_body_hash)
        .finalize()
        .into()
}

/// Falcon-1024 (`Fn_Dsa_1024_V0_4_0`) finality certificate verification.
///
/// Fails closed when `vkey` is `None`, `vkey` is not [`FALCON_1024_PUBKEY_LEN`] bytes, or
/// `signature` is not [`FALCON_1024_SIG_LEN`] bytes.
pub fn verify_falcon_finality(vkey: Option<&[u8]>, message: &[u8; 32], signature: &[u8]) -> bool {
    let Some(vkey) = vkey else {
        return false;
    };
    if vkey.len() != FALCON_1024_PUBKEY_LEN || signature.len() != FALCON_1024_SIG_LEN {
        return false;
    }
    verify_stdout(SignatureScheme::Fn_Dsa_1024_V0_4_0, vkey, message, signature)
}

/// Falcon-1024 verification keys of the dedicated finality canisters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FinalityVkeys {
    /// Bitcoin finality canister Falcon-1024 key. `None` never verifies.
    pub bitcoin: Option<Vec<u8>>,
    /// Litecoin finality canister Falcon-1024 key. `None` never verifies.
    pub litecoin: Option<Vec<u8>>,
    /// Dogecoin finality canister Falcon-1024 key. `None` never verifies.
    pub dogecoin: Option<Vec<u8>>,
    /// Cardano finality canister Falcon-1024 key. `None` never verifies.
    pub cardano: Option<Vec<u8>>,
    /// Ethereum finality pin: key, chain id, and Charms proxy.
    pub ethereum: EthereumFinality,
}

impl Default for FinalityVkeys {
    fn default() -> Self {
        Self {
            bitcoin: None,
            litecoin: None,
            dogecoin: None,
            cardano: None,
            ethereum: ETHEREUM_FINALITY,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attestation::test_support::{keygen_falcon_1024, sign_falcon_1024};
    use rand_chacha::{ChaCha20Rng, rand_core::SeedableRng};

    #[test]
    fn messages_are_domain_separated() {
        let txid = [7u8; 32];
        assert_ne!(
            bitcoin_finality_message(&txid, 1),
            litecoin_finality_message(&txid, 1)
        );
        assert_ne!(
            bitcoin_finality_message(&txid, 1),
            dogecoin_finality_message(&txid, 1)
        );
        assert_ne!(
            litecoin_finality_message(&txid, 1),
            dogecoin_finality_message(&txid, 1)
        );
        assert_ne!(
            bitcoin_finality_message(&txid, 1),
            bitcoin_finality_message(&txid, 2)
        );
        assert_ne!(
            cardano_finality_message(&txid),
            bitcoin_finality_message(&txid, 0)
        );
        assert_ne!(
            cardano_finality_message(&txid),
            dogecoin_finality_message(&txid, 0)
        );

        let mut preimage = BITCOIN_FINALITY_DOMAIN.to_vec();
        preimage.extend(txid);
        preimage.extend(840_000u64.to_be_bytes());
        let expected: [u8; 32] = Sha256::digest(&preimage).into();
        assert_eq!(bitcoin_finality_message(&txid, 840_000), expected);

        let mut doge_preimage = DOGECOIN_FINALITY_DOMAIN.to_vec();
        doge_preimage.extend(txid);
        doge_preimage.extend(5_000_000u64.to_be_bytes());
        let expected_doge: [u8; 32] = Sha256::digest(&doge_preimage).into();
        assert_eq!(dogecoin_finality_message(&txid, 5_000_000), expected_doge);
    }

    #[test]
    fn falcon_finality_verifies_and_fails_closed() {
        let mut rng = ChaCha20Rng::seed_from_u64(55);
        let (sk, pk) = keygen_falcon_1024(&mut rng);
        let message = cardano_finality_message(&[1u8; 32]);
        let signature = sign_falcon_1024(&sk, &message, &mut rng).unwrap();

        assert!(verify_falcon_finality(Some(&pk), &message, &signature));
        assert!(!verify_falcon_finality(
            Some(&pk),
            &cardano_finality_message(&[2u8; 32]),
            &signature
        ));
        assert!(!verify_falcon_finality(None, &message, &signature));
        assert!(!verify_falcon_finality(
            Some(&pk[..FALCON_1024_PUBKEY_LEN - 1]),
            &message,
            &signature
        ));
        assert!(!verify_falcon_finality(
            Some(&pk),
            &message,
            &signature[..FALCON_1024_SIG_LEN - 1]
        ));
        let mut bad = signature;
        bad[10] ^= 1;
        assert!(!verify_falcon_finality(Some(&pk), &message, &bad));
    }

    #[test]
    fn finality_cert_serde_defaults_and_rejects_unknown_fields() {
        let cert = FinalityCert {
            block_height: 42,
            signature: vec![0xab; FALCON_1024_SIG_LEN],
        };
        let json = serde_json::to_string(&cert).unwrap();
        assert_eq!(serde_json::from_str::<FinalityCert>(&json).unwrap(), cert);

        let no_height = format!(r#"{{"signature":"{}"}}"#, "cd".repeat(16));
        let decoded: FinalityCert = serde_json::from_str(&no_height).unwrap();
        assert_eq!(decoded.block_height, 0);
        assert_eq!(decoded.signature, vec![0xcd; 16]);

        let unknown = format!(r#"{{"signature":"{}","extra":1}}"#, "cd".repeat(16));
        assert!(serde_json::from_str::<FinalityCert>(&unknown).is_err());
    }
}

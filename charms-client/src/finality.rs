//! Domain-separated Ed25519 finality certificates signed by the dedicated finality canisters.

use crate::ethereum_tx::{ETHEREUM_FINALITY, EthereumFinality};
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

const BITCOIN_FINALITY_DOMAIN: &[u8] = b"charms/bitcoin/finality/v1";
const LITECOIN_FINALITY_DOMAIN: &[u8] = b"charms/litecoin/finality/v1";
const CARDANO_FINALITY_DOMAIN: &[u8] = b"charms/cardano/finality/v1";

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

/// `tx_body_hash` is Blake2b-256 of the original transaction body bytes.
pub fn cardano_finality_message(tx_body_hash: &[u8; 32]) -> [u8; 32] {
    Sha256::new()
        .chain_update(CARDANO_FINALITY_DOMAIN)
        .chain_update(tx_body_hash)
        .finalize()
        .into()
}

/// Strict Ed25519 verification. The all-zero key marks an unfinalized pin and never verifies.
pub fn verify_ed25519_finality(vkey: &[u8; 32], message: &[u8; 32], signature: &[u8; 64]) -> bool {
    if *vkey == [0u8; 32] {
        return false;
    }
    let Ok(vkey) = VerifyingKey::from_bytes(vkey) else {
        return false;
    };
    vkey.verify_strict(message, &Signature::from_bytes(signature))
        .is_ok()
}

#[derive(Clone, Debug, PartialEq, Eq)]
/// Ed25519 verification keys of the dedicated finality canisters.
pub struct FinalityVkeys {
    /// Bitcoin finality canister key. All zeros never verifies.
    pub bitcoin: [u8; 32],
    /// Litecoin finality canister key. All zeros never verifies.
    pub litecoin: [u8; 32],
    /// Cardano finality canister key. All zeros never verifies.
    pub cardano: [u8; 32],
    /// Ethereum finality pin: key, chain id, and Charms proxy.
    pub ethereum: EthereumFinality,
}

impl Default for FinalityVkeys {
    fn default() -> Self {
        Self {
            bitcoin: [0; 32],
            litecoin: [0; 32],
            cardano: [0; 32],
            ethereum: ETHEREUM_FINALITY,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn messages_are_domain_separated() {
        let txid = [7u8; 32];
        assert_ne!(
            bitcoin_finality_message(&txid, 1),
            litecoin_finality_message(&txid, 1)
        );
        assert_ne!(
            bitcoin_finality_message(&txid, 1),
            bitcoin_finality_message(&txid, 2)
        );
        assert_ne!(
            cardano_finality_message(&txid),
            bitcoin_finality_message(&txid, 0)
        );

        let mut preimage = b"charms/bitcoin/finality/v1".to_vec();
        preimage.extend(txid);
        preimage.extend(840_000u64.to_be_bytes());
        let expected: [u8; 32] = Sha256::digest(&preimage).into();
        assert_eq!(bitcoin_finality_message(&txid, 840_000), expected);
    }

    #[test]
    fn ed25519_finality_verifies_and_fails_closed() {
        let key = SigningKey::from_bytes(&[5u8; 32]);
        let vkey = key.verifying_key().to_bytes();
        let message = cardano_finality_message(&[1u8; 32]);
        let signature = key.sign(&message).to_bytes();

        assert!(verify_ed25519_finality(&vkey, &message, &signature));
        assert!(!verify_ed25519_finality(
            &vkey,
            &cardano_finality_message(&[2u8; 32]),
            &signature
        ));
        assert!(!verify_ed25519_finality(&[0u8; 32], &message, &signature));
        let mut bad = signature;
        bad[0] ^= 1;
        assert!(!verify_ed25519_finality(&vkey, &message, &bad));
    }
}

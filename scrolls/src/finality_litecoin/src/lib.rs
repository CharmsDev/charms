//! ICP canister that certifies Litecoin transaction finality.
//!
//! `certify_final` checks Merkle inclusion, the block height, and accumulated scrypt
//! header work, then signs the Litecoin finality message with Ed25519.

#![warn(missing_docs)]

mod verify;

use bitcoin::{
    MerkleBlock, Transaction, Work, block::Header, consensus::deserialize, hashes::Hash,
};
use candid::{CandidType, Deserialize};
use charms_client::finality::litecoin_finality_message;
#[cfg(test)]
use ed25519_dalek::Signer;
use getrandom::register_custom_getrandom;
#[cfg(not(test))]
use ic_cdk_management_canister::{
    SchnorrAlgorithm, SchnorrKeyId, SchnorrPublicKeyArgs, SignWithSchnorrArgs,
    cost_sign_with_schnorr, schnorr_public_key, sign_with_schnorr,
};
use verify::{litecoin_finality_work, verify_litecoin_finality};

const MAX_HEADERS: usize = 256;
const MAX_TX_BYTES: usize = 1_000_000;
const MAX_PROOF_BYTES: usize = 512_000;
const HEADER_BYTES: usize = 80;
#[cfg(not(test))]
const VERIFY_CYCLES_FEE: u128 = 5_000_000_000;

/// Consensus-encoded Litecoin data proving `tx` final: `coinbase_proof` places `coinbase_tx`
/// first in the block `tx_proof` places `tx` in, and `headers` extend that block.
#[derive(CandidType, Deserialize, Clone, Debug)]
struct FinalityProof {
    tx: Vec<u8>,
    coinbase_tx: Vec<u8>,
    coinbase_proof: Vec<u8>,
    tx_proof: Vec<u8>,
    headers: Vec<Vec<u8>>,
}

/// Ed25519 signature over `litecoin_finality_message(txid, block_height)`.
#[derive(CandidType, Deserialize, Clone, Debug)]
struct FinalityCert {
    block_height: u64,
    signature: Vec<u8>,
}

#[ic_cdk::update]
async fn certify_final(proof: FinalityProof) -> Result<FinalityCert, String> {
    check_bounds(&proof).map_err(|e| format!("Input error: {e}"))?;
    charge_certify_cycles()?;
    let (message, block_height) = finality_message(&proof, litecoin_finality_work())
        .map_err(|e| format!("Input error: {e}"))?;
    let signature = sign(&message).await?;
    Ok(FinalityCert {
        block_height,
        signature,
    })
}

fn check_bounds(proof: &FinalityProof) -> anyhow::Result<()> {
    anyhow::ensure!(
        proof.headers.len() <= MAX_HEADERS,
        "too many headers: {} > {MAX_HEADERS}",
        proof.headers.len()
    );
    anyhow::ensure!(
        proof.tx.len() <= MAX_TX_BYTES,
        "tx exceeds {MAX_TX_BYTES} bytes"
    );
    anyhow::ensure!(
        proof.coinbase_tx.len() <= MAX_TX_BYTES,
        "coinbase_tx exceeds {MAX_TX_BYTES} bytes"
    );
    anyhow::ensure!(
        proof.coinbase_proof.len() <= MAX_PROOF_BYTES,
        "coinbase_proof exceeds {MAX_PROOF_BYTES} bytes"
    );
    anyhow::ensure!(
        proof.tx_proof.len() <= MAX_PROOF_BYTES,
        "tx_proof exceeds {MAX_PROOF_BYTES} bytes"
    );
    anyhow::ensure!(
        proof.headers.iter().all(|h| h.len() == HEADER_BYTES),
        "each header must be {HEADER_BYTES} bytes"
    );
    Ok(())
}

#[ic_cdk::update]
async fn vkey() -> Result<String, String> {
    public_key().await.map(hex::encode)
}

fn finality_message(proof: &FinalityProof, min_work: Work) -> anyhow::Result<([u8; 32], u64)> {
    let tx: Transaction = deserialize(&proof.tx)?;
    let coinbase_tx: Transaction = deserialize(&proof.coinbase_tx)?;
    let coinbase_proof: MerkleBlock = deserialize(&proof.coinbase_proof)?;
    let tx_proof: MerkleBlock = deserialize(&proof.tx_proof)?;
    let headers = proof
        .headers
        .iter()
        .map(|header| deserialize(header))
        .collect::<Result<Vec<Header>, _>>()?;
    let block_height = verify_litecoin_finality(
        &tx,
        &coinbase_tx,
        &coinbase_proof,
        &tx_proof,
        &headers,
        min_work,
    )?;
    let message = litecoin_finality_message(&tx.compute_txid().to_byte_array(), block_height);
    Ok((message, block_height))
}

#[cfg(not(test))]
fn derivation_path() -> Vec<Vec<u8>> {
    vec![b"finality".to_vec(), b"litecoin".to_vec()]
}

#[cfg(not(test))]
fn key_id() -> SchnorrKeyId {
    SchnorrKeyId {
        algorithm: SchnorrAlgorithm::Ed25519,
        name: "key_1".into(),
    }
}

#[cfg(not(test))]
async fn public_key() -> Result<Vec<u8>, String> {
    let args = SchnorrPublicKeyArgs {
        canister_id: None,
        derivation_path: derivation_path(),
        key_id: key_id(),
    };
    let result = schnorr_public_key(&args)
        .await
        .map_err(|e| format!("System error: Schnorr public key: {e}"))?;
    Ok(result.public_key)
}

#[cfg(not(test))]
fn charge_certify_cycles() -> Result<(), String> {
    let probe = SignWithSchnorrArgs {
        message: vec![0u8; 32],
        derivation_path: derivation_path(),
        key_id: key_id(),
        aux: None,
    };
    let sign_cost =
        cost_sign_with_schnorr(&probe).map_err(|e| format!("System error: signing cost: {e}"))?;
    let required = sign_cost.saturating_add(VERIFY_CYCLES_FEE);
    let available = ic_cdk::api::msg_cycles_available();
    if available < required {
        return Err(format!(
            "Input error: certification requires {required} cycles, attached {available}"
        ));
    }
    if ic_cdk::api::msg_cycles_accept(required) < required {
        return Err("Input error: could not accept cycles for certification".into());
    }
    Ok(())
}

#[cfg(not(test))]
async fn sign(message: &[u8; 32]) -> Result<Vec<u8>, String> {
    let args = SignWithSchnorrArgs {
        message: message.to_vec(),
        derivation_path: derivation_path(),
        key_id: key_id(),
        aux: None,
    };
    let result = sign_with_schnorr(&args)
        .await
        .map_err(|e| format!("System error: signing: {e}"))?;
    Ok(result.signature)
}

#[cfg(test)]
fn charge_certify_cycles() -> Result<(), String> {
    Ok(())
}

#[cfg(test)]
async fn public_key() -> Result<Vec<u8>, String> {
    Ok(tests::signing_key().verifying_key().to_bytes().to_vec())
}

#[cfg(test)]
async fn sign(message: &[u8; 32]) -> Result<Vec<u8>, String> {
    Ok(tests::signing_key().sign(message).to_bytes().to_vec())
}

register_custom_getrandom!(custom_getrandom);

fn custom_getrandom(_dest: &mut [u8]) -> Result<(), getrandom::Error> {
    Err(getrandom::Error::UNSUPPORTED)
}

::ic_cdk::__candid::export_service!(::ic_cdk::__candid);

/// Pointer to a C string of this canister's Candid interface.
#[unsafe(no_mangle)]
pub fn get_candid_pointer() -> *mut std::os::raw::c_char {
    let c_string = std::ffi::CString::new(__export_service()).unwrap();
    c_string.into_raw()
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::consensus::encode::deserialize_hex;
    use charms_client::{
        bitcoin_tx::LitecoinTx,
        finality::verify_ed25519_finality,
        litecoin_tx::{LitecoinCarried, LitecoinFinalityCert},
        tx::{EnchantedTx, VerificationPins},
    };
    use ed25519_dalek::SigningKey;
    use std::task::{Context, Poll, Waker};
    use verify::tests::{MAINNET_COINBASE, MAINNET_HEADERS, MAINNET_HEIGHT, MAINNET_PROOF};

    pub(super) fn signing_key() -> SigningKey {
        SigningKey::from_bytes(&[0x1c; 32])
    }

    fn block_on<F: Future>(future: F) -> F::Output {
        let mut context = Context::from_waker(Waker::noop());
        match std::pin::pin!(future).poll(&mut context) {
            Poll::Ready(value) => value,
            Poll::Pending => panic!("the canister call waited"),
        }
    }

    fn bytes(hex: &str) -> Vec<u8> {
        hex::decode(hex).unwrap()
    }

    fn mainnet_proof() -> FinalityProof {
        FinalityProof {
            tx: bytes(MAINNET_COINBASE),
            coinbase_tx: bytes(MAINNET_COINBASE),
            coinbase_proof: bytes(MAINNET_PROOF),
            tx_proof: bytes(MAINNET_PROOF),
            headers: MAINNET_HEADERS.iter().map(|hex| bytes(hex)).collect(),
        }
    }

    #[test]
    fn the_certificate_verifies_as_litecoin_finality() {
        let cert = block_on(certify_final(mainnet_proof())).unwrap();
        assert_eq!(cert.block_height, MAINNET_HEIGHT);
        let finality_vkey: [u8; 32] = hex::decode(block_on(vkey()).unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let signature: [u8; 64] = cert.signature.try_into().unwrap();
        let tx = LitecoinTx::new(deserialize_hex(MAINNET_COINBASE).unwrap());
        let message =
            litecoin_finality_message(&tx.inner().compute_txid().to_byte_array(), MAINNET_HEIGHT);
        assert!(verify_ed25519_finality(
            &finality_vkey,
            &message,
            &signature
        ));

        let mut pins = VerificationPins::default();
        pins.finality_vkeys.litecoin = finality_vkey;
        let certified = LitecoinCarried::WithFinalityCert(LitecoinFinalityCert {
            tx,
            block_height: cert.block_height,
            signature,
        });
        assert!(certified.proven_final_with_pins(&pins));
        pins.finality_vkeys.bitcoin = finality_vkey;
        pins.finality_vkeys.litecoin = [0; 32];
        assert!(!certified.proven_final_with_pins(&pins));
    }

    #[test]
    fn five_mainnet_blocks_are_not_certified() {
        let mut proof = mainnet_proof();
        proof.headers.pop();
        let err = block_on(certify_final(proof)).unwrap_err();
        assert_eq!(err, "Input error: insufficient work");
    }

    #[test]
    fn too_many_headers_are_rejected_before_deserializing() {
        let mut proof = mainnet_proof();
        proof.headers = vec![vec![0; HEADER_BYTES]; MAX_HEADERS + 1];
        let err = block_on(certify_final(proof)).unwrap_err();
        assert!(err.contains("too many headers"), "{err}");
    }

    #[test]
    fn did_file_matches_the_service() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/finality_litecoin.did");
        let on_disk = std::fs::read_to_string(path).unwrap_or_default();
        assert_eq!(on_disk, __export_service());
    }
}

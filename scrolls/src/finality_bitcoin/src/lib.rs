//! ICP canister that certifies Bitcoin transaction finality.
//!
//! `certify_final` checks Merkle inclusion, the BIP34 height, and accumulated header
//! work, then signs the Bitcoin finality message with Ed25519.

#![warn(missing_docs)]

mod verify;

use bitcoin::{MerkleBlock, Transaction, block::Header, consensus::deserialize, hashes::Hash};
use candid::{CandidType, Deserialize};
use charms_client::{bitcoin_tx::FINALITY_TARGET_BITS, finality::bitcoin_finality_message};
#[cfg(test)]
use ed25519_dalek::Signer;
use getrandom::register_custom_getrandom;
#[cfg(not(test))]
use ic_cdk_management_canister::{
    SchnorrAlgorithm, SchnorrKeyId, SchnorrPublicKeyArgs, SignWithSchnorrArgs,
    cost_sign_with_schnorr, schnorr_public_key, sign_with_schnorr,
};
use verify::verify_bitcoin_finality;

const MAX_HEADERS: usize = 256;
const MAX_TX_BYTES: usize = 1_000_000;
const MAX_PROOF_BYTES: usize = 512_000;
const HEADER_BYTES: usize = 80;
#[cfg(not(test))]
const VERIFY_CYCLES_FEE: u128 = 5_000_000_000;

/// Consensus-encoded Bitcoin data proving `tx` final: `coinbase_proof` places `coinbase_tx`
/// first in the block `tx_proof` places `tx` in, and `headers` extend that block.
#[derive(CandidType, Deserialize, Clone, Debug)]
struct FinalityProof {
    tx: Vec<u8>,
    coinbase_tx: Vec<u8>,
    coinbase_proof: Vec<u8>,
    tx_proof: Vec<u8>,
    headers: Vec<Vec<u8>>,
}

/// Ed25519 signature over `bitcoin_finality_message(txid, block_height)`.
#[derive(CandidType, Deserialize, Clone, Debug)]
struct FinalityCert {
    block_height: u64,
    signature: Vec<u8>,
}

#[ic_cdk::update]
async fn certify_final(proof: FinalityProof) -> Result<FinalityCert, String> {
    certify(&proof, FINALITY_TARGET_BITS).await
}

#[ic_cdk::update]
async fn vkey() -> Result<String, String> {
    public_key().await.map(hex::encode)
}

async fn certify(
    proof: &FinalityProof,
    min_finality_target_bits: u32,
) -> Result<FinalityCert, String> {
    check_bounds(proof).map_err(|e| format!("Input error: {e}"))?;
    charge_certify_cycles()?;
    let (message, block_height) = finality_message(proof, min_finality_target_bits)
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

fn finality_message(
    proof: &FinalityProof,
    min_finality_target_bits: u32,
) -> anyhow::Result<([u8; 32], u64)> {
    let tx: Transaction = deserialize(&proof.tx)?;
    let coinbase_tx: Transaction = deserialize(&proof.coinbase_tx)?;
    let coinbase_proof: MerkleBlock = deserialize(&proof.coinbase_proof)?;
    let tx_proof: MerkleBlock = deserialize(&proof.tx_proof)?;
    let headers = proof
        .headers
        .iter()
        .map(|header| deserialize(header))
        .collect::<Result<Vec<Header>, _>>()?;
    let block_height = verify_bitcoin_finality(
        &tx,
        &coinbase_tx,
        &coinbase_proof,
        &tx_proof,
        &headers,
        min_finality_target_bits,
    )?;
    let message = bitcoin_finality_message(&tx.compute_txid().to_byte_array(), block_height);
    Ok((message, block_height))
}

#[cfg(not(test))]
fn derivation_path() -> Vec<Vec<u8>> {
    vec![b"finality".to_vec(), b"bitcoin".to_vec()]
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
    use bitcoin::consensus::serialize;
    use charms_client::{
        bitcoin_tx::BitcoinTx,
        finality::verify_ed25519_finality,
        tx::{EnchantedTx, VerificationPins},
    };
    use ed25519_dalek::SigningKey;
    use std::task::{Context, Poll, Waker};
    use verify::tests::{SIX_REGTEST_BLOCKS_BITS, fixture};

    pub(super) fn signing_key() -> SigningKey {
        SigningKey::from_bytes(&[0xb7; 32])
    }

    fn block_on<F: Future>(future: F) -> F::Output {
        let mut context = Context::from_waker(Waker::noop());
        match std::pin::pin!(future).poll(&mut context) {
            Poll::Ready(value) => value,
            Poll::Pending => panic!("the canister call waited"),
        }
    }

    fn finality_proof() -> (Transaction, FinalityProof) {
        let f = fixture();
        let proof = FinalityProof {
            tx: serialize(&f.tx),
            coinbase_tx: serialize(&f.coinbase_tx),
            coinbase_proof: serialize(&f.coinbase_proof),
            tx_proof: serialize(&f.tx_proof),
            headers: f.headers.iter().map(serialize).collect(),
        };
        (f.tx, proof)
    }

    #[test]
    fn the_certificate_verifies_as_bitcoin_finality() {
        let (tx, proof) = finality_proof();
        let cert = block_on(certify(&proof, SIX_REGTEST_BLOCKS_BITS)).unwrap();
        assert_eq!(cert.block_height, 840_000);
        let finality_vkey: [u8; 32] = hex::decode(block_on(vkey()).unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let signature: [u8; 64] = cert.signature.try_into().unwrap();
        let message = bitcoin_finality_message(&tx.compute_txid().to_byte_array(), 840_000);
        assert!(verify_ed25519_finality(
            &finality_vkey,
            &message,
            &signature
        ));

        let mut pins = VerificationPins::default();
        pins.finality_vkeys.bitcoin = finality_vkey;
        let certified = BitcoinTx::WithFinalityCert {
            tx: tx.clone(),
            block_height: cert.block_height,
            signature,
        };
        assert!(certified.proven_final_with_pins(&pins));
        let wrong_height = BitcoinTx::WithFinalityCert {
            tx,
            block_height: cert.block_height + 1,
            signature,
        };
        assert!(!wrong_height.proven_final_with_pins(&pins));
    }

    #[test]
    fn the_mainnet_threshold_rejects_regtest_work() {
        let (_, proof) = finality_proof();
        let err = block_on(certify_final(proof)).unwrap_err();
        assert_eq!(err, "Input error: insufficient work");
    }

    #[test]
    fn undecodable_input_is_rejected() {
        let (_, mut proof) = finality_proof();
        proof.headers.push(vec![0; 79]);
        let err = block_on(certify(&proof, SIX_REGTEST_BLOCKS_BITS)).unwrap_err();
        assert!(err.starts_with("Input error: "), "{err}");
    }

    #[test]
    fn too_many_headers_are_rejected_before_deserializing() {
        let (_, mut proof) = finality_proof();
        proof.headers = vec![vec![0; HEADER_BYTES]; MAX_HEADERS + 1];
        let err = block_on(certify(&proof, SIX_REGTEST_BLOCKS_BITS)).unwrap_err();
        assert!(err.contains("too many headers"), "{err}");
    }

    #[test]
    fn did_file_matches_the_service() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/finality_bitcoin.did");
        let on_disk = std::fs::read_to_string(path).unwrap_or_default();
        assert_eq!(on_disk, __export_service());
    }
}

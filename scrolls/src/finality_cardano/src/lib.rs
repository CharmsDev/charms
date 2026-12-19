//! ICP canister that certifies Cardano transaction finality.
//!
//! `certify_final` verifies a Mithril certificate chain back to the pinned mainnet
//! genesis key, checks Merkle inclusion and depth, then signs the Cardano finality
//! message with Ed25519.

#![warn(missing_docs)]

mod mithril_verify;

use std::cell::RefCell;

use candid::{CandidType, Deserialize};
use charms_client::{
    cardano_tx::original_tx_body_hash_from_raw, finality::cardano_finality_message,
};
#[cfg(test)]
use ed25519_dalek::Signer;
use getrandom::register_custom_getrandom;
#[cfg(not(test))]
use ic_cdk_management_canister::{
    SchnorrAlgorithm, SchnorrKeyId, SchnorrPublicKeyArgs, SignWithSchnorrArgs,
    cost_sign_with_schnorr, schnorr_public_key, sign_with_schnorr,
};
use mithril_verify::{
    MIN_CARDANO_FINALITY_DEPTH, MITHRIL_GENESIS_VK, MITHRIL_NETWORK, VerifiedChain,
    parse_certificate, parse_transactions_proof,
};

/// A Cardano transaction and the Mithril data proving it final.
#[derive(CandidType, Deserialize, Clone, Debug)]
struct FinalityProof {
    /// The raw transaction CBOR.
    tx: Vec<u8>,
    /// Mithril certificate JSON, in chain order, extending a verified certificate or starting at
    /// the genesis certificate.
    certificates: Vec<String>,
    /// Mithril Cardano transactions proof JSON for `tx`, against a verified certificate.
    transactions_proof: String,
}

/// Ed25519 signature over `cardano_finality_message(tx_body_hash)`.
#[derive(CandidType, Deserialize, Clone, Debug)]
struct FinalityCert {
    tx_body_hash: Vec<u8>,
    signature: Vec<u8>,
}

thread_local! {
    static CHAIN: RefCell<VerifiedChain> =
        RefCell::new(VerifiedChain::new(MITHRIL_GENESIS_VK, MITHRIL_NETWORK));
}

const MAX_CERTIFICATES_PER_CALL: usize = 16;
const MAX_CERT_JSON_BYTES: usize = 262_144;
const MAX_TX_BYTES: usize = 65_536;
const MAX_TRANSACTIONS_PROOF_BYTES: usize = 262_144;
#[cfg(not(test))]
const VERIFY_CYCLES_PER_CERT: u128 = 5_000_000_000;
#[cfg(not(test))]
const VERIFY_CYCLES_BASE: u128 = 5_000_000_000;

/// Verifies and caches Mithril certificate JSON, for chains too large for one `certify_final`.
#[ic_cdk::update]
fn add_certificates(certificates: Vec<String>) -> Result<(), String> {
    check_certificates_bounds(&certificates).map_err(input_error)?;
    charge_verify_cycles(certificates.len())?;
    CHAIN
        .with_borrow_mut(|chain| add(chain, &certificates))
        .map_err(input_error)
}

#[ic_cdk::query]
fn is_verified(certificate_hash: String) -> bool {
    CHAIN.with_borrow(|chain| chain.contains(&certificate_hash))
}

#[ic_cdk::update]
async fn certify_final(proof: FinalityProof) -> Result<FinalityCert, String> {
    check_proof_bounds(&proof).map_err(input_error)?;
    charge_certify_cycles(proof.certificates.len())?;
    let tx_body_hash = CHAIN
        .with_borrow_mut(|chain| verify_final(chain, &proof))
        .map_err(input_error)?;
    certify(tx_body_hash).await
}

fn check_certificates_bounds(certificates: &[String]) -> anyhow::Result<()> {
    anyhow::ensure!(
        certificates.len() <= MAX_CERTIFICATES_PER_CALL,
        "too many certificates: {} > {MAX_CERTIFICATES_PER_CALL}",
        certificates.len()
    );
    for certificate in certificates {
        anyhow::ensure!(
            certificate.len() <= MAX_CERT_JSON_BYTES,
            "certificate JSON exceeds {MAX_CERT_JSON_BYTES} bytes"
        );
    }
    Ok(())
}

fn check_proof_bounds(proof: &FinalityProof) -> anyhow::Result<()> {
    anyhow::ensure!(
        proof.tx.len() <= MAX_TX_BYTES,
        "tx exceeds {MAX_TX_BYTES} bytes"
    );
    anyhow::ensure!(
        proof.transactions_proof.len() <= MAX_TRANSACTIONS_PROOF_BYTES,
        "transactions_proof exceeds {MAX_TRANSACTIONS_PROOF_BYTES} bytes"
    );
    check_certificates_bounds(&proof.certificates)
}

#[ic_cdk::update]
async fn vkey() -> Result<String, String> {
    public_key().await.map(hex::encode)
}

fn input_error(e: anyhow::Error) -> String {
    format!("Input error: {e:#}")
}

fn add(chain: &mut VerifiedChain, certificates: &[String]) -> anyhow::Result<()> {
    let certificates = certificates
        .iter()
        .map(|json| parse_certificate(json))
        .collect::<anyhow::Result<Vec<_>>>()?;
    chain.extend(&certificates)
}

fn verify_final(chain: &mut VerifiedChain, proof: &FinalityProof) -> anyhow::Result<[u8; 32]> {
    let tx_body_hash = original_tx_body_hash_from_raw(&proof.tx)?;
    add(chain, &proof.certificates)?;
    let transactions_proof = parse_transactions_proof(&proof.transactions_proof)?;
    chain.verify_transaction(
        &tx_body_hash,
        &transactions_proof,
        MIN_CARDANO_FINALITY_DEPTH,
    )?;
    Ok(tx_body_hash)
}

async fn certify(tx_body_hash: [u8; 32]) -> Result<FinalityCert, String> {
    let signature = sign(&cardano_finality_message(&tx_body_hash)).await?;
    Ok(FinalityCert {
        tx_body_hash: tx_body_hash.to_vec(),
        signature,
    })
}

#[cfg(not(test))]
fn derivation_path() -> Vec<Vec<u8>> {
    vec![b"finality".to_vec(), b"cardano".to_vec()]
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
fn accept_cycles(required: u128, label: &str) -> Result<(), String> {
    let available = ic_cdk::api::msg_cycles_available();
    if available < required {
        return Err(format!(
            "Input error: {label} requires {required} cycles, attached {available}"
        ));
    }
    if ic_cdk::api::msg_cycles_accept(required) < required {
        return Err(format!("Input error: could not accept cycles for {label}"));
    }
    Ok(())
}

#[cfg(not(test))]
fn charge_verify_cycles(cert_count: usize) -> Result<(), String> {
    let required = VERIFY_CYCLES_BASE
        .saturating_add(VERIFY_CYCLES_PER_CERT.saturating_mul(cert_count as u128));
    accept_cycles(required, "verification")
}

#[cfg(not(test))]
fn charge_certify_cycles(cert_count: usize) -> Result<(), String> {
    let probe = SignWithSchnorrArgs {
        message: vec![0u8; 32],
        derivation_path: derivation_path(),
        key_id: key_id(),
        aux: None,
    };
    let sign_cost =
        cost_sign_with_schnorr(&probe).map_err(|e| format!("System error: signing cost: {e}"))?;
    let verify_cost = VERIFY_CYCLES_BASE
        .saturating_add(VERIFY_CYCLES_PER_CERT.saturating_mul(cert_count as u128));
    accept_cycles(sign_cost.saturating_add(verify_cost), "certification")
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
fn charge_verify_cycles(_cert_count: usize) -> Result<(), String> {
    Ok(())
}

#[cfg(test)]
fn charge_certify_cycles(_cert_count: usize) -> Result<(), String> {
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
    use charms_client::{
        cardano_tx::CardanoTx,
        finality::verify_ed25519_finality,
        tx::{EnchantedTx, VerificationPins},
    };
    use ed25519_dalek::SigningKey;
    use mithril_common::messages::CertificateMessage;
    use mithril_verify::tests::{Fixture, TX, TX_BLOCK, fixture, tx_body_hash};
    use std::task::{Context, Poll, Waker};

    const GENESIS_CERTIFICATE: &str = include_str!("../testdata/genesis-certificate.json");

    pub(super) fn signing_key() -> SigningKey {
        SigningKey::from_bytes(&[0xca; 32])
    }

    fn block_on<F: Future>(future: F) -> F::Output {
        let mut context = Context::from_waker(Waker::noop());
        match std::pin::pin!(future).poll(&mut context) {
            Poll::Ready(value) => value,
            Poll::Pending => panic!("the canister call waited"),
        }
    }

    fn finality_proof(f: Fixture) -> FinalityProof {
        let certificates = f
            .certificates
            .into_iter()
            .map(|certificate| {
                let message = CertificateMessage::try_from(certificate).unwrap();
                serde_json::to_string(&message).unwrap()
            })
            .collect();
        FinalityProof {
            tx: TX.to_vec(),
            certificates,
            transactions_proof: serde_json::to_string(&f.proof).unwrap(),
        }
    }

    #[test]
    fn the_certificate_verifies_as_cardano_finality() {
        let finality_vkey: [u8; 32] = hex::decode(block_on(vkey()).unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let mut pins = VerificationPins::default();
        pins.finality_vkeys.cardano = finality_vkey;
        let tx = CardanoTx::from_hex(&hex::encode(TX))
            .unwrap()
            .inner()
            .clone();

        for depth in [MIN_CARDANO_FINALITY_DEPTH, MIN_CARDANO_FINALITY_DEPTH + 1] {
            let f = fixture(MITHRIL_NETWORK, TX_BLOCK + depth);
            let mut chain = VerifiedChain::new(f.genesis_vk, MITHRIL_NETWORK);
            let proof = finality_proof(f);
            let cert = block_on(certify(verify_final(&mut chain, &proof).unwrap())).unwrap();
            assert_eq!(cert.tx_body_hash, tx_body_hash());

            let signature: [u8; 64] = cert.signature.try_into().unwrap();
            let message = cardano_finality_message(&tx_body_hash());
            assert!(verify_ed25519_finality(
                &finality_vkey,
                &message,
                &signature
            ));
            let certified = CardanoTx::WithFinalityCert {
                tx: tx.clone(),
                signature,
            };
            assert!(certified.proven_final_with_pins(&pins));
            assert!(!certified.proven_final_with_pins(&VerificationPins::default()));
        }
    }

    #[test]
    fn a_shallow_transaction_gets_no_certificate() {
        let f = fixture(MITHRIL_NETWORK, TX_BLOCK + MIN_CARDANO_FINALITY_DEPTH - 1);
        let mut chain = VerifiedChain::new(f.genesis_vk, MITHRIL_NETWORK);
        let err = verify_final(&mut chain, &finality_proof(f)).unwrap_err();
        assert_eq!(err.to_string(), "the transaction is not 180 blocks deep");
    }

    #[test]
    fn the_canister_trusts_only_the_mainnet_genesis_key() {
        let f = fixture(MITHRIL_NETWORK, TX_BLOCK + MIN_CARDANO_FINALITY_DEPTH);
        let err = block_on(certify_final(finality_proof(f))).unwrap_err();
        assert!(err.starts_with("Input error: certificate "), "{err}");
        assert!(err.contains("genesis signature"), "{err}");

        let genesis_hash = parse_certificate(GENESIS_CERTIFICATE).unwrap().hash;
        assert!(!is_verified(genesis_hash.clone()));
        add_certificates(vec![GENESIS_CERTIFICATE.to_string()]).unwrap();
        assert!(is_verified(genesis_hash));
    }

    #[test]
    fn undecodable_input_is_rejected() {
        let f = fixture(MITHRIL_NETWORK, TX_BLOCK + MIN_CARDANO_FINALITY_DEPTH);
        let mut proof = finality_proof(f);
        proof.tx = vec![0xff];
        let err = block_on(certify_final(proof)).unwrap_err();
        assert!(err.starts_with("Input error: "), "{err}");
        let err = add_certificates(vec!["{}".to_string()]).unwrap_err();
        assert!(
            err.starts_with("Input error: invalid certificate JSON"),
            "{err}"
        );
    }

    #[test]
    fn too_many_certificates_are_rejected_before_parsing() {
        let batch = vec!["{}".to_string(); MAX_CERTIFICATES_PER_CALL + 1];
        let err = add_certificates(batch).unwrap_err();
        assert!(err.contains("too many certificates"), "{err}");
    }

    #[test]
    fn did_file_matches_the_service() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/finality_cardano.did");
        let on_disk = std::fs::read_to_string(path).unwrap_or_default();
        assert_eq!(on_disk, __export_service());
    }
}

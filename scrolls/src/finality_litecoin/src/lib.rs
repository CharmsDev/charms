//! ICP canister that certifies Litecoin transaction finality.
//!
//! `certify_final` checks Merkle inclusion, the block height, and accumulated scrypt
//! header work, then signs the Litecoin finality message with hedged Falcon-1024.

#![warn(missing_docs)]

mod verify;

use std::rc::Rc;
use std::time::Duration;

use bitcoin::{
    MerkleBlock, Transaction, Work, block::Header, consensus::deserialize, hashes::Hash,
};
use candid::{CandidType, Deserialize};
use charms_client::finality::litecoin_finality_message;
use finality_falcon::{
    FinalityChain, FinalitySigner, HedgeStatusResult, InitArgs, ProvisionResult,
    ProvisioningKeyResult, StableHedgeStore, schedule_warmup,
};
use serde_bytes::ByteBuf;
use verify::{litecoin_finality_work, verify_litecoin_finality};

const FINALITY_CHAIN: FinalityChain = FinalityChain::Litecoin;

const MAX_HEADERS: usize = 256;
const MAX_TX_BYTES: usize = 1_000_000;
const MAX_PROOF_BYTES: usize = 512_000;
const HEADER_BYTES: usize = 80;
#[cfg(not(test))]
const VERIFY_CYCLES_FEE: u128 = 5_000_000_000;

thread_local! {
    static SIGNER: Rc<FinalitySigner> = Rc::new(FinalitySigner::new());
}

fn signer() -> Rc<FinalitySigner> {
    SIGNER.with(Rc::clone)
}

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

/// Falcon-1024 signature over `litecoin_finality_message(txid, block_height)`.
#[derive(CandidType, Deserialize, Clone, Debug)]
struct FinalityCert {
    block_height: u64,
    signature: Vec<u8>,
}

#[ic_cdk::init]
fn init(args: Option<InitArgs>) {
    StableHedgeStore
        .init(args)
        .unwrap_or_else(|e| ic_cdk::trap(&e));
}

#[ic_cdk::post_upgrade]
fn post_upgrade(args: Option<InitArgs>) {
    StableHedgeStore
        .post_upgrade(args)
        .unwrap_or_else(|e| ic_cdk::trap(&e));
    if FinalitySigner::is_ready(&StableHedgeStore) {
        schedule_warmup(Duration::ZERO, || async {
            if !FinalitySigner::is_ready(&StableHedgeStore) {
                return Ok(());
            }
            let key_name = StableHedgeStore.vetkd_key_name();
            let signer = signer();
            if signer.has_cached_keypair(&StableHedgeStore, &key_name) {
                return Ok(());
            }
            signer
                .ensure_keypair(&StableHedgeStore, &key_name, FINALITY_CHAIN)
                .await
                .map(|_| ())
        });
    }
}

#[ic_cdk::update]
async fn provisioning_key() -> ProvisioningKeyResult {
    FinalitySigner::provisioning_key().await
}

#[ic_cdk::update]
async fn provision(sealed: ByteBuf) -> ProvisionResult {
    let key_name = StableHedgeStore.vetkd_key_name();
    signer()
        .provision(
            &StableHedgeStore,
            &key_name,
            FINALITY_CHAIN,
            sealed.as_slice(),
        )
        .await
}

#[ic_cdk::update]
fn hedge_status() -> HedgeStatusResult {
    FinalitySigner::hedge_status(&StableHedgeStore)
}

#[ic_cdk::update]
async fn certify_final(proof: FinalityProof) -> Result<FinalityCert, String> {
    check_bounds(&proof).map_err(|e| format!("Input error: {e}"))?;
    signer().require_signing_ready(&StableHedgeStore)?;
    check_certify_cycles_available()?;
    let (message, block_height) = finality_message(&proof, litecoin_finality_work())
        .map_err(|e| format!("Input error: {e}"))?;
    accept_certify_cycles()?;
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

#[ic_cdk::query]
fn vkey() -> Result<String, String> {
    let key_name = StableHedgeStore.vetkd_key_name();
    signer()
        .public_key_query(&StableHedgeStore, &key_name)
        .map(hex::encode)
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
fn check_certify_cycles_available() -> Result<(), String> {
    let available = ic_cdk::api::msg_cycles_available();
    if available < VERIFY_CYCLES_FEE {
        return Err(format!(
            "Input error: certification requires {VERIFY_CYCLES_FEE} cycles, attached {available}"
        ));
    }
    Ok(())
}

#[cfg(not(test))]
fn accept_certify_cycles() -> Result<(), String> {
    if ic_cdk::api::msg_cycles_accept(VERIFY_CYCLES_FEE) < VERIFY_CYCLES_FEE {
        return Err("Input error: could not accept cycles for certification".into());
    }
    Ok(())
}

#[cfg(not(test))]
async fn sign(message: &[u8; 32]) -> Result<Vec<u8>, String> {
    let key_name = StableHedgeStore.vetkd_key_name();
    signer()
        .sign(&StableHedgeStore, &key_name, FINALITY_CHAIN, message)
        .await
}

#[cfg(test)]
fn check_certify_cycles_available() -> Result<(), String> {
    Ok(())
}

#[cfg(test)]
fn accept_certify_cycles() -> Result<(), String> {
    Ok(())
}

#[cfg(test)]
async fn sign(message: &[u8; 32]) -> Result<Vec<u8>, String> {
    tests::sign_test(message)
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
    use charms_client::bitcoin_tx::LitecoinTx;
    use charms_client::finality::verify_falcon_finality;
    use finality_falcon::{
        CachedPublicKey, FinalityHedgeStore, HedgeSlot, PROVISIONED_TAG, PUBLIC_KEY_LEN,
        RecordBytes, SECRET_LEN, SIGNATURE_LEN, check_value, keypair_from_parts, sign_from_parts,
    };
    use std::task::{Context, Poll, Waker};
    use verify::tests::{MAINNET_COINBASE, MAINNET_HEADERS, MAINNET_HEIGHT, MAINNET_PROOF};

    const TEST_SEED0: [u8; 32] = [0x11; 32];
    const TEST_HEDGE: [u8; 32] = [0x1c; 32];
    const TEST_RAW_RAND: [u8; 32] = [0x33; 32];

    fn setup_test_hedge() {
        let key_name = StableHedgeStore.vetkd_key_name();
        StableHedgeStore.write(&RecordBytes::provisioned(&TEST_HEDGE));
        let pair = keypair_from_parts(&TEST_SEED0, &TEST_HEDGE);
        StableHedgeStore
            .store_cached_public_key(&CachedPublicKey {
                check_value: check_value(&TEST_HEDGE),
                vetkd_key_name: key_name,
                public_key: pair.public_key,
            })
            .unwrap();
    }

    pub(super) fn sign_test(message: &[u8; 32]) -> Result<Vec<u8>, String> {
        let record = StableHedgeStore.read();
        let bytes = record.as_slice();
        if bytes.first() != Some(&PROVISIONED_TAG) || bytes.len() != 1 + SECRET_LEN {
            return Err("System error: hedge secret is not provisioned".to_string());
        }
        let hedge: &[u8; SECRET_LEN] = bytes[1..1 + SECRET_LEN]
            .try_into()
            .map_err(|_| "System error: invalid hedge secret length".to_string())?;
        let (_pk, sig) = sign_from_parts(&TEST_SEED0, hedge, message, &TEST_RAW_RAND)
            .map_err(|e| format!("System error: {e}"))?;
        Ok(sig)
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
        setup_test_hedge();
        let cert = block_on(certify_final(mainnet_proof())).unwrap();
        assert_eq!(cert.block_height, MAINNET_HEIGHT);
        assert_eq!(cert.signature.len(), SIGNATURE_LEN);

        let vkey_hex = vkey().unwrap();
        assert_eq!(vkey_hex.len(), PUBLIC_KEY_LEN * 2);
        let finality_vkey = hex::decode(vkey_hex).unwrap();
        assert_eq!(finality_vkey.len(), PUBLIC_KEY_LEN);

        let tx = LitecoinTx::new(deserialize_hex(MAINNET_COINBASE).unwrap());
        let txid = tx.inner().compute_txid().to_byte_array();
        let message = litecoin_finality_message(&txid, MAINNET_HEIGHT);
        assert!(verify_falcon_finality(
            Some(&finality_vkey),
            &message,
            &cert.signature
        ));

        let wrong_height_message = litecoin_finality_message(&txid, cert.block_height + 1);
        assert!(!verify_falcon_finality(
            Some(&finality_vkey),
            &wrong_height_message,
            &cert.signature
        ));
        let bitcoin_message =
            charms_client::finality::bitcoin_finality_message(&txid, MAINNET_HEIGHT);
        assert!(!verify_falcon_finality(
            Some(&finality_vkey),
            &bitcoin_message,
            &cert.signature
        ));
    }

    #[test]
    fn unprovisioned_canister_rejects_vkey_and_certify_final() {
        std::thread::spawn(|| {
            let err = vkey().unwrap_err();
            assert!(err.contains("not provisioned"), "{err}");
            let err = block_on(certify_final(mainnet_proof())).unwrap_err();
            assert!(err.contains("not provisioned"), "{err}");
        })
        .join()
        .unwrap();
    }

    #[test]
    fn five_mainnet_blocks_are_not_certified() {
        setup_test_hedge();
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
    fn candid_interface_matches_did() {
        assert_eq!(
            include_str!("../finality_litecoin.did").trim(),
            __export_service().trim()
        );
    }
}

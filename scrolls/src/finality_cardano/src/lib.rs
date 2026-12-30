//! ICP canister that certifies Cardano transaction finality.
//!
//! `certify_final` verifies a Mithril certificate chain back to the pinned mainnet
//! genesis key, checks Merkle inclusion and depth for both the transaction (`T1`) and a
//! confirming transaction (`T2`) referencing a regular output of `T1`, then signs the
//! Cardano finality message with hedged Falcon-1024.

#![warn(missing_docs)]

mod mithril_verify;
mod stable;

use std::cell::RefCell;
use std::rc::Rc;
use std::time::Duration;

use candid::{CandidType, Deserialize};
use charms_client::{
    cardano_tx::verify_tx_confirmed_by, finality::cardano_finality_message,
};
use finality_falcon::{
    FinalityChain, FinalitySigner, HedgeStatusResult, InitArgs, ProvisionResult,
    ProvisioningKeyResult, StableHedgeStore, schedule_warmup,
};
use mithril_verify::{
    MIN_CARDANO_FINALITY_DEPTH, MITHRIL_GENESIS_VK, MITHRIL_NETWORK, VerifiedChain,
    parse_certificate, parse_transactions_proof,
};
use serde_bytes::ByteBuf;

const FINALITY_CHAIN: FinalityChain = FinalityChain::Cardano;

/// A Cardano transaction (`T1`), a confirming transaction (`T2`) referencing a regular output of
/// `T1`, and the Mithril data proving both final.
#[derive(CandidType, Deserialize, Clone, Debug)]
struct FinalityProof {
    /// The raw transaction CBOR of the transaction being certified (`T1`).
    tx: Vec<u8>,
    /// Mithril certificate JSON, in chain order, extending a verified certificate or starting at
    /// the genesis certificate.
    certificates: Vec<String>,
    /// Mithril Cardano transactions proof JSON for `tx` (`T1`), against a verified certificate.
    transactions_proof: String,
    /// Raw transaction CBOR of a confirming transaction (`T2`) referencing `(tx_id(T1), i)` with
    /// `i < len(T1.body.outputs)` in `inputs`, `reference_inputs`, or `collateral_inputs`.
    confirming_tx: Vec<u8>,
    /// Mithril Cardano transactions proof JSON for `confirming_tx` (`T2`), against a verified
    /// certificate.
    confirming_transactions_proof: String,
}

/// Falcon-1024 signature over `cardano_finality_message(tx_body_hash)`.
#[derive(CandidType, Deserialize, Clone, Debug)]
struct FinalityCert {
    tx_body_hash: Vec<u8>,
    signature: Vec<u8>,
}

#[cfg(not(feature = "test-overrides"))]
fn genesis_vk() -> [u8; 32] {
    MITHRIL_GENESIS_VK
}

#[cfg(feature = "test-overrides")]
fn genesis_vk() -> [u8; 32] {
    match option_env!("FINALITY_CARDANO_TEST_GENESIS_VK") {
        Some(hex_vk) => hex::decode(hex_vk)
            .expect("FINALITY_CARDANO_TEST_GENESIS_VK must be valid hex")
            .try_into()
            .expect("FINALITY_CARDANO_TEST_GENESIS_VK must be 32 bytes"),
        None => MITHRIL_GENESIS_VK,
    }
}

thread_local! {
    static CHAIN: RefCell<VerifiedChain> =
        RefCell::new(VerifiedChain::new(genesis_vk(), MITHRIL_NETWORK));
    static SIGNER: Rc<FinalitySigner> = Rc::new(FinalitySigner::new());
}

fn signer() -> Rc<FinalitySigner> {
    SIGNER.with(Rc::clone)
}

const MAX_CERTIFICATES_PER_CALL: usize = 16;
const MAX_CERT_JSON_BYTES: usize = 262_144;
const MAX_TX_BYTES: usize = 65_536;
const MAX_TRANSACTIONS_PROOF_BYTES: usize = 262_144;
#[cfg(not(test))]
const VERIFY_CYCLES_PER_CERT: u128 = 5_000_000_000;
#[cfg(not(test))]
const VERIFY_CYCLES_BASE: u128 = 5_000_000_000;

fn log_upgrade(msg: &str) {
    #[cfg(target_arch = "wasm32")]
    ic_cdk::println!("{msg}");
    #[cfg(not(target_arch = "wasm32"))]
    eprintln!("{msg}");
}

fn save_chain_to_stable() {
    let mem = stable::chain_memory();
    CHAIN.with_borrow(|chain| {
        if let Err(err) = stable::save(&mem, chain) {
            stable::clear(&mem);
            log_upgrade(&format!(
                "finality_cardano: failed to persist Mithril chain in pre_upgrade: {err:#}"
            ));
        }
    });
}

fn restore_chain_from_stable() {
    let mem = stable::chain_memory();
    let expected_vk = genesis_vk();
    let restored = match stable::load(&mem, expected_vk, MITHRIL_NETWORK) {
        Ok(Some(chain)) => chain,
        Ok(None) => VerifiedChain::new(expected_vk, MITHRIL_NETWORK),
        Err(err) => {
            stable::clear(&mem);
            log_upgrade(&format!(
                "finality_cardano: ignoring incompatible or corrupt Mithril chain in post_upgrade: {err:#}"
            ));
            VerifiedChain::new(expected_vk, MITHRIL_NETWORK)
        }
    };
    CHAIN.with_borrow_mut(|chain| *chain = restored);
}

#[ic_cdk::init]
fn init(args: Option<InitArgs>) {
    StableHedgeStore
        .init(args)
        .unwrap_or_else(|e| ic_cdk::trap(&e));
}

#[ic_cdk::pre_upgrade]
fn pre_upgrade() {
    save_chain_to_stable();
}

#[ic_cdk::post_upgrade]
fn post_upgrade(args: Option<InitArgs>) {
    StableHedgeStore
        .post_upgrade(args)
        .unwrap_or_else(|e| ic_cdk::trap(&e));
    restore_chain_from_stable();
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
    signer().require_signing_ready(&StableHedgeStore)?;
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
    anyhow::ensure!(
        proof.confirming_tx.len() <= MAX_TX_BYTES,
        "confirming_tx exceeds {MAX_TX_BYTES} bytes"
    );
    anyhow::ensure!(
        proof.confirming_transactions_proof.len() <= MAX_TRANSACTIONS_PROOF_BYTES,
        "confirming_transactions_proof exceeds {MAX_TRANSACTIONS_PROOF_BYTES} bytes"
    );
    check_certificates_bounds(&proof.certificates)
}

#[ic_cdk::query]
fn vkey() -> Result<String, String> {
    let key_name = StableHedgeStore.vetkd_key_name();
    signer()
        .public_key_query(&StableHedgeStore, &key_name)
        .map(hex::encode)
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
    let (tx_body_hash, confirming_tx_body_hash) =
        verify_tx_confirmed_by(&proof.tx, &proof.confirming_tx)?;
    add(chain, &proof.certificates)?;
    let transactions_proof = parse_transactions_proof(&proof.transactions_proof)?;
    chain.verify_transaction(
        &tx_body_hash,
        &transactions_proof,
        MIN_CARDANO_FINALITY_DEPTH,
    )?;
    let confirming_transactions_proof =
        parse_transactions_proof(&proof.confirming_transactions_proof)?;
    chain.verify_transaction(
        &confirming_tx_body_hash,
        &confirming_transactions_proof,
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
fn verify_cycles_required(cert_count: usize) -> u128 {
    VERIFY_CYCLES_BASE.saturating_add(VERIFY_CYCLES_PER_CERT.saturating_mul(cert_count as u128))
}

#[cfg(not(test))]
fn check_cycles_available(required: u128, label: &str) -> Result<(), String> {
    let available = ic_cdk::api::msg_cycles_available();
    if available < required {
        return Err(format!(
            "Input error: {label} requires {required} cycles, attached {available}"
        ));
    }
    Ok(())
}

#[cfg(not(test))]
fn accept_cycles(required: u128, label: &str) -> Result<(), String> {
    if ic_cdk::api::msg_cycles_accept(required) < required {
        return Err(format!("Input error: could not accept cycles for {label}"));
    }
    Ok(())
}

#[cfg(not(test))]
fn charge_verify_cycles(cert_count: usize) -> Result<(), String> {
    let required = verify_cycles_required(cert_count);
    check_cycles_available(required, "verification")?;
    accept_cycles(required, "verification")
}

#[cfg(not(test))]
fn charge_certify_cycles(cert_count: usize) -> Result<(), String> {
    let required = verify_cycles_required(cert_count);
    check_cycles_available(required, "certification")?;
    accept_cycles(required, "certification")
}

#[cfg(not(test))]
async fn sign(message: &[u8; 32]) -> Result<Vec<u8>, String> {
    let key_name = StableHedgeStore.vetkd_key_name();
    signer()
        .sign(&StableHedgeStore, &key_name, FINALITY_CHAIN, message)
        .await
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
    use charms_client::cardano_tx::original_tx_body_hash_from_raw;
    use charms_client::finality::verify_falcon_finality;
    use finality_falcon::{
        CachedPublicKey, FinalityHedgeStore, HedgeSlot, PROVISIONED_TAG, PUBLIC_KEY_LEN,
        RecordBytes, SECRET_LEN, SIGNATURE_LEN, check_value, keypair_from_parts, sign_from_parts,
    };
    use ic_stable_structures::Memory;
    use mithril_common::messages::CertificateMessage;
    use mithril_verify::tests::{
        ConfirmingInputKind, Fixture, TX_BLOCK, build_cardano_tx, build_confirming_tx, fixture,
        fixture_with_txs, sample_t1, sample_t2, tx_body_hash,
    };
    use std::task::{Context, Poll, Waker};

    const GENESIS_CERTIFICATE: &str = include_str!("../testdata/genesis-certificate.json");
    const TEST_SEED0: [u8; 32] = [0x11; 32];
    const TEST_HEDGE: [u8; 32] = [0xca; 32];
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

    fn finality_proof_for(f: Fixture, tx: Vec<u8>, confirming_tx: Vec<u8>) -> FinalityProof {
        let certificates = f
            .certificates
            .into_iter()
            .map(|certificate| {
                let message = CertificateMessage::try_from(certificate).unwrap();
                serde_json::to_string(&message).unwrap()
            })
            .collect();
        let proof_json = serde_json::to_string(&f.proof).unwrap();
        FinalityProof {
            tx,
            certificates,
            transactions_proof: proof_json.clone(),
            confirming_tx,
            confirming_transactions_proof: proof_json,
        }
    }

    fn finality_proof(f: Fixture) -> FinalityProof {
        finality_proof_for(f, sample_t1(), sample_t2())
    }

    #[test]
    fn the_certificate_verifies_as_cardano_finality() {
        setup_test_hedge();
        let vkey_hex = vkey().unwrap();
        assert_eq!(vkey_hex.len(), PUBLIC_KEY_LEN * 2);
        let finality_vkey = hex::decode(vkey_hex).unwrap();
        assert_eq!(finality_vkey.len(), PUBLIC_KEY_LEN);

        for depth in [MIN_CARDANO_FINALITY_DEPTH, MIN_CARDANO_FINALITY_DEPTH + 1] {
            let f = fixture(MITHRIL_NETWORK, TX_BLOCK + depth);
            let mut chain = VerifiedChain::new(f.genesis_vk, MITHRIL_NETWORK);
            let proof = finality_proof(f);
            let cert = block_on(certify(verify_final(&mut chain, &proof).unwrap())).unwrap();
            assert_eq!(cert.tx_body_hash, tx_body_hash());
            assert_eq!(cert.signature.len(), SIGNATURE_LEN);

            let message = cardano_finality_message(&tx_body_hash());
            assert!(verify_falcon_finality(
                Some(&finality_vkey),
                &message,
                &cert.signature
            ));
            let wrong_message = cardano_finality_message(&[0u8; 32]);
            assert!(!verify_falcon_finality(
                Some(&finality_vkey),
                &wrong_message,
                &cert.signature
            ));
        }
    }

    #[test]
    fn unprovisioned_canister_rejects_vkey_and_certify_final() {
        std::thread::spawn(|| {
            let err = vkey().unwrap_err();
            assert!(err.contains("not provisioned"), "{err}");
            let f = fixture(MITHRIL_NETWORK, TX_BLOCK + MIN_CARDANO_FINALITY_DEPTH);
            let err = block_on(certify_final(finality_proof(f))).unwrap_err();
            assert!(err.contains("not provisioned"), "{err}");
        })
        .join()
        .unwrap();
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
        setup_test_hedge();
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
        setup_test_hedge();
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
    fn invalid_t1_without_t2_is_rejected() {
        let invalid_t1 = build_cardano_tx(1, true, false);
        let invalid_t1_hash = original_tx_body_hash_from_raw(&invalid_t1).unwrap();
        let f = fixture_with_txs(
            MITHRIL_NETWORK,
            &[(TX_BLOCK, invalid_t1_hash)],
            TX_BLOCK + MIN_CARDANO_FINALITY_DEPTH,
        );
        let mut chain = VerifiedChain::new(f.genesis_vk, MITHRIL_NETWORK);
        let mut proof = finality_proof_for(f, invalid_t1, Vec::new());
        proof.confirming_transactions_proof.clear();
        let err = verify_final(&mut chain, &proof).unwrap_err();
        assert!(
            format!("{err:#}").contains("invalid confirming transaction"),
            "{err:#}"
        );

        let empty_t1 = build_cardano_tx(0, true, false);
        let empty_t1_hash = original_tx_body_hash_from_raw(&empty_t1).unwrap();
        let t2 = build_confirming_tx(empty_t1_hash, 0, ConfirmingInputKind::Input);
        let t2_hash = original_tx_body_hash_from_raw(&t2).unwrap();
        let f = fixture_with_txs(
            MITHRIL_NETWORK,
            &[(TX_BLOCK, empty_t1_hash), (TX_BLOCK, t2_hash)],
            TX_BLOCK + MIN_CARDANO_FINALITY_DEPTH,
        );
        let mut chain = VerifiedChain::new(f.genesis_vk, MITHRIL_NETWORK);
        let proof = finality_proof_for(f, empty_t1, t2);
        let err = verify_final(&mut chain, &proof).unwrap_err();
        assert!(
            format!("{err:#}").contains("at least one output"),
            "{err:#}"
        );
    }

    #[test]
    fn t2_referencing_collateral_return_index_is_rejected() {
        let t1 = build_cardano_tx(1, true, false);
        let t1_hash = original_tx_body_hash_from_raw(&t1).unwrap();
        for kind in [
            ConfirmingInputKind::Input,
            ConfirmingInputKind::ReferenceInput,
            ConfirmingInputKind::CollateralInput,
        ] {
            for bad_index in [1u64, 1u64 << 32] {
                let t2 = build_confirming_tx(t1_hash, bad_index, kind);
                let t2_hash = original_tx_body_hash_from_raw(&t2).unwrap();
                let f = fixture_with_txs(
                    MITHRIL_NETWORK,
                    &[(TX_BLOCK, t1_hash), (TX_BLOCK, t2_hash)],
                    TX_BLOCK + MIN_CARDANO_FINALITY_DEPTH,
                );
                let mut chain = VerifiedChain::new(f.genesis_vk, MITHRIL_NETWORK);
                let proof = finality_proof_for(f, t1.clone(), t2);
                let err = verify_final(&mut chain, &proof).unwrap_err();
                assert!(
                    format!("{err:#}").contains("does not reference any regular output"),
                    "kind={kind:?}, index={bad_index}: {err:#}"
                );
            }
        }
    }

    #[test]
    fn uncertified_or_shallow_t2_is_rejected() {
        let t1 = sample_t1();
        let t1_hash = original_tx_body_hash_from_raw(&t1).unwrap();
        let t2 = sample_t2();
        let t2_hash = original_tx_body_hash_from_raw(&t2).unwrap();

        let f = fixture_with_txs(
            MITHRIL_NETWORK,
            &[(TX_BLOCK, t1_hash)],
            TX_BLOCK + MIN_CARDANO_FINALITY_DEPTH,
        );
        let mut chain = VerifiedChain::new(f.genesis_vk, MITHRIL_NETWORK);
        let proof = finality_proof_for(f, t1.clone(), t2.clone());
        let err = verify_final(&mut chain, &proof).unwrap_err();
        assert!(
            format!("{err:#}").contains("the proof does not certify"),
            "{err:#}"
        );

        let f = fixture_with_txs(
            MITHRIL_NETWORK,
            &[(TX_BLOCK, t1_hash), (TX_BLOCK + 1, t2_hash)],
            TX_BLOCK + MIN_CARDANO_FINALITY_DEPTH,
        );
        let mut chain = VerifiedChain::new(f.genesis_vk, MITHRIL_NETWORK);
        let proof = finality_proof_for(f, t1, t2);
        let err = verify_final(&mut chain, &proof).unwrap_err();
        assert_eq!(err.to_string(), "the transaction is not 180 blocks deep");
    }

    #[test]
    fn valid_t1_with_t2_via_inputs_reference_inputs_and_collateral_inputs_is_accepted() {
        setup_test_hedge();
        let finality_vkey = hex::decode(vkey().unwrap()).unwrap();
        let t1 = sample_t1();
        let t1_hash = original_tx_body_hash_from_raw(&t1).unwrap();

        for kind in [
            ConfirmingInputKind::Input,
            ConfirmingInputKind::ReferenceInput,
            ConfirmingInputKind::CollateralInput,
        ] {
            let t2 = build_confirming_tx(t1_hash, 0, kind);
            let t2_hash = original_tx_body_hash_from_raw(&t2).unwrap();
            let f = fixture_with_txs(
                MITHRIL_NETWORK,
                &[(TX_BLOCK, t1_hash), (TX_BLOCK, t2_hash)],
                TX_BLOCK + MIN_CARDANO_FINALITY_DEPTH,
            );
            let mut chain = VerifiedChain::new(f.genesis_vk, MITHRIL_NETWORK);
            let proof = finality_proof_for(f, t1.clone(), t2);
            let verified_hash = verify_final(&mut chain, &proof).unwrap();
            assert_eq!(verified_hash, t1_hash);
            let cert = block_on(certify(verified_hash)).unwrap();
            assert!(verify_falcon_finality(
                Some(&finality_vkey),
                &cardano_finality_message(&t1_hash),
                &cert.signature
            ));
        }
    }

    #[test]
    fn candid_interface_matches_did() {
        assert_eq!(
            include_str!("../finality_cardano.did").trim(),
            __export_service().trim()
        );
    }

    #[test]
    fn upgrade_roundtrip_persists_chain_and_preserves_stable_hedge_store() {
        std::thread::spawn(|| {
            setup_test_hedge();
            let expected_record = StableHedgeStore.read();
            let expected_key_name = StableHedgeStore.vetkd_key_name();
            let expected_pk = StableHedgeStore.load_cached_public_key().unwrap();

            // 1. Existing canister with no persisted chain (MemoryId(3) unallocated) upgrades cleanly.
            assert_eq!(stable::chain_memory().size(), 0);
            restore_chain_from_stable();
            let genesis_hash = parse_certificate(GENESIS_CERTIFICATE).unwrap().hash;
            assert!(!is_verified(genesis_hash.clone()));

            // 2. Certificates added before upgrade survive pre_upgrade -> heap wipe -> post_upgrade.
            add_certificates(vec![GENESIS_CERTIFICATE.to_string()]).unwrap();
            assert!(is_verified(genesis_hash.clone()));
            save_chain_to_stable();

            // Simulate heap wipe on upgrade.
            CHAIN.with_borrow_mut(|chain| {
                *chain = VerifiedChain::new(genesis_vk(), MITHRIL_NETWORK)
            });
            assert!(!is_verified(genesis_hash.clone()));

            restore_chain_from_stable();
            assert!(is_verified(genesis_hash.clone()));

            // 3. Corrupt stable bytes fail closed to an empty chain without trapping.
            stable::chain_memory().write(0, b"CORRUPT_DATA");
            restore_chain_from_stable();
            assert!(!is_verified(genesis_hash.clone()));

            // 4. Wrong genesis_vk / wrong network snapshots fail closed without trapping.
            let mut wrong_vk = genesis_vk();
            wrong_vk[0] ^= 0xff;
            let wrong_vk_chain = VerifiedChain::new(wrong_vk, MITHRIL_NETWORK);
            stable::save(&stable::chain_memory(), &wrong_vk_chain).unwrap();
            add_certificates(vec![GENESIS_CERTIFICATE.to_string()]).unwrap();
            assert!(is_verified(genesis_hash.clone()));
            restore_chain_from_stable();
            assert!(!is_verified(genesis_hash.clone()));

            let wrong_net_chain = VerifiedChain::new(genesis_vk(), "preprod");
            stable::save(&stable::chain_memory(), &wrong_net_chain).unwrap();
            add_certificates(vec![GENESIS_CERTIFICATE.to_string()]).unwrap();
            assert!(is_verified(genesis_hash.clone()));
            restore_chain_from_stable();
            assert!(!is_verified(genesis_hash));

            // 5. StableHedgeStore slots (MemoryId 0..=2) are completely untouched.
            assert_eq!(
                StableHedgeStore.read().as_slice(),
                expected_record.as_slice()
            );
            assert_eq!(StableHedgeStore.vetkd_key_name(), expected_key_name);
            assert_eq!(
                StableHedgeStore.load_cached_public_key().unwrap(),
                expected_pk
            );
        })
        .join()
        .unwrap();
    }
}

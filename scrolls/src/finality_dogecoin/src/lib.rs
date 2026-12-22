//! ICP canister that certifies Dogecoin transaction finality.
//!
//! Maintains a checkpointed, DigiShield + AuxPoW validated canonical Dogecoin header tree rooted
//! at mainnet height 6,507,432 (`k = 60`, `W = 1,440`, `MAX_REORG_DEPTH = 20,160`).
//! `submit_headers` permissionlessly validates wire AuxPoW headers (discarding AuxPoW payloads
//! after verification), and `certify_final` checks tip freshness, hybrid depth/chainwork finality,
//! and transaction Merkle inclusion before signing
//! `SHA-256("charms/dogecoin/finality/v1" || txid || u64_be(height))` with hedged Falcon-1024.

#![warn(missing_docs)]

use std::cell::RefCell;
use std::rc::Rc;
use std::time::Duration;

use charms_client::finality::dogecoin_finality_message;
use finality_falcon::{
    FIRST_APP_MEMORY_ID, FinalityChain, FinalitySigner, HedgeStatusResult, InitArgs,
    ProvisionResult, ProvisioningKeyResult, StableHedgeStore, app_memory, schedule_warmup,
};
use finality_pow::{
    DOGECOIN_MAINNET, DOGECOIN_MAINNET_CHECKPOINT, FinalityCert, FinalityProof, HeaderTree,
    StableHeaderStore, SubmitHeadersResult, TipInfo, check_batch_bounds, check_proof_bounds,
};
use ic_stable_structures::memory_manager::MemoryId;
use serde_bytes::ByteBuf;

const FINALITY_CHAIN: FinalityChain = FinalityChain::Dogecoin;

const MAX_HEADERS_PER_BATCH: usize = 64;
const MAX_WIRE_HEADER_BYTES: usize = 100_000;
#[cfg(not(test))]
const SUBMIT_CYCLES_BASE: u128 = 500_000_000;
#[cfg(not(test))]
const SUBMIT_CYCLES_PER_HEADER: u128 = 500_000_000;
#[cfg(not(test))]
const VERIFY_CYCLES_FEE: u128 = 5_000_000_000;

thread_local! {
    static SIGNER: Rc<FinalitySigner> = Rc::new(FinalitySigner::new());
    static TREE: RefCell<HeaderTree<StableHeaderStore>> = RefCell::new(init_header_tree());
}

fn init_header_tree() -> HeaderTree<StableHeaderStore> {
    let store = StableHeaderStore::init(
        app_memory(MemoryId::new(FIRST_APP_MEMORY_ID)),
        app_memory(MemoryId::new(FIRST_APP_MEMORY_ID + 1)),
        app_memory(MemoryId::new(FIRST_APP_MEMORY_ID + 2)),
        app_memory(MemoryId::new(FIRST_APP_MEMORY_ID + 3)),
    );
    HeaderTree::new(DOGECOIN_MAINNET, DOGECOIN_MAINNET_CHECKPOINT, store)
        .unwrap_or_else(|e| panic!("failed to initialize Dogecoin header tree: {e}"))
}

fn signer() -> Rc<FinalitySigner> {
    SIGNER.with(Rc::clone)
}

#[ic_cdk::init]
fn init(args: Option<InitArgs>) {
    StableHedgeStore
        .init(args)
        .unwrap_or_else(|e| ic_cdk::trap(&e));
    TREE.with(|_| {});
}

#[ic_cdk::post_upgrade]
fn post_upgrade(args: Option<InitArgs>) {
    StableHedgeStore
        .post_upgrade(args)
        .unwrap_or_else(|e| ic_cdk::trap(&e));
    TREE.with(|_| {});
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

#[ic_cdk::query]
fn vkey() -> Result<String, String> {
    let key_name = StableHedgeStore.vetkd_key_name();
    signer()
        .public_key_query(&StableHedgeStore, &key_name)
        .map(hex::encode)
}

#[ic_cdk::query]
fn tip() -> TipInfo {
    TREE.with(|tree| tree.borrow().tip_info())
}

#[ic_cdk::inspect_message]
fn inspect_message() {
    match ic_cdk::api::msg_method_name().as_str() {
        "submit_headers" | "certify_final" => {
            ic_cdk::trap("method requires cycles via an inter-canister call");
        }
        _ => ic_cdk::api::accept_message(),
    }
}

#[ic_cdk::update]
fn submit_headers(headers: Vec<Vec<u8>>) -> Result<SubmitHeadersResult, String> {
    check_batch_bounds(&headers, MAX_HEADERS_PER_BATCH, MAX_WIRE_HEADER_BYTES)
        .map_err(|e| format!("Input error: {e}"))?;
    charge_submit_cycles(headers.len())?;
    let refs: Vec<&[u8]> = headers.iter().map(Vec::as_slice).collect();
    let now = verifier_time();
    TREE.with(|tree| tree.borrow_mut().submit_headers(&refs, now))
        .map_err(|e| format!("Input error: {e}"))
}

#[ic_cdk::update]
async fn certify_final(proof: FinalityProof) -> Result<FinalityCert, String> {
    check_proof_bounds(&proof).map_err(|e| format!("Input error: {e}"))?;
    signer().require_signing_ready(&StableHedgeStore)?;
    charge_certify_cycles()?;
    let now = verifier_time();
    let verified = TREE
        .with(|tree| tree.borrow().verify_final_proof(&proof, now))
        .map_err(|e| format!("Input error: {e}"))?;
    let message = dogecoin_finality_message(&verified.txid, verified.block_height);
    let signature = sign(&message).await?;
    Ok(FinalityCert {
        block_height: verified.block_height,
        signature,
    })
}

#[cfg(not(test))]
fn verifier_time() -> u64 {
    ic_cdk::api::time() / 1_000_000_000
}

#[cfg(not(test))]
fn charge_submit_cycles(header_count: usize) -> Result<(), String> {
    let required = SUBMIT_CYCLES_BASE
        .saturating_add(SUBMIT_CYCLES_PER_HEADER.saturating_mul(header_count as u128));
    let available = ic_cdk::api::msg_cycles_available();
    if available < required {
        return Err(format!(
            "Input error: submit_headers requires {required} cycles, attached {available}"
        ));
    }
    if ic_cdk::api::msg_cycles_accept(required) < required {
        return Err("Input error: could not accept cycles for submit_headers".into());
    }
    Ok(())
}

#[cfg(not(test))]
fn charge_certify_cycles() -> Result<(), String> {
    let available = ic_cdk::api::msg_cycles_available();
    if available < VERIFY_CYCLES_FEE {
        return Err(format!(
            "Input error: certification requires {VERIFY_CYCLES_FEE} cycles, attached {available}"
        ));
    }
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
fn verifier_time() -> u64 {
    tests::test_time()
}

#[cfg(test)]
fn charge_submit_cycles(_header_count: usize) -> Result<(), String> {
    Ok(())
}

#[cfg(test)]
fn charge_certify_cycles() -> Result<(), String> {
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
    use std::cell::Cell;
    use std::task::{Context, Poll, Waker};

    use charms_client::finality::verify_falcon_finality;
    use finality_falcon::{
        CachedPublicKey, FinalityHedgeStore, HedgeSlot, PROVISIONED_TAG, PUBLIC_KEY_LEN,
        RecordBytes, SECRET_LEN, SIGNATURE_LEN, check_value, keypair_from_parts, sign_from_parts,
    };
    use finality_pow::PureHeader;
    use serde::Deserialize;

    use super::*;

    const TEST_SEED0: [u8; 32] = [0x11; 32];
    const TEST_HEDGE: [u8; 32] = [0xd0; 32];
    const TEST_RAW_RAND: [u8; 32] = [0x33; 32];

    thread_local! {
        static TEST_TIME: Cell<u64> = const { Cell::new(0) };
    }

    pub(super) fn test_time() -> u64 {
        TEST_TIME.with(Cell::get)
    }

    #[derive(Deserialize)]
    struct ChainFixture {
        headers: Vec<String>,
        block_height: u64,
        block_hash_internal: String,
        tx_hex: String,
        tx_index: u32,
        merkle_branch_internal: Vec<String>,
    }

    #[derive(Deserialize)]
    struct Fixtures {
        dogecoin: ChainFixture,
    }

    fn fixture() -> ChainFixture {
        let f: Fixtures = serde_json::from_str(include_str!(
            "../../finality_pow/testdata/mainnet_fixtures.json"
        ))
        .expect("valid mainnet_fixtures.json");
        f.dogecoin
    }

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

    fn mainnet_proof(f: &ChainFixture) -> FinalityProof {
        FinalityProof {
            tx: hex::decode(&f.tx_hex).unwrap(),
            block_hash: hex::decode(&f.block_hash_internal).unwrap(),
            merkle_branch: f
                .merkle_branch_internal
                .iter()
                .map(|h| hex::decode(h).unwrap())
                .collect(),
            tx_index: f.tx_index,
        }
    }

    #[test]
    fn mainnet_auxpow_headers_and_certificate_verify_as_dogecoin_finality() {
        std::thread::spawn(|| {
            setup_test_hedge();
            let f = fixture();
            let headers: Vec<Vec<u8>> = f.headers.iter().map(|h| hex::decode(h).unwrap()).collect();
            let tip60_time = u64::from(PureHeader::from_bytes(&headers[59][..80]).unwrap().time);
            TEST_TIME.with(|t| t.set(tip60_time));

            assert_eq!(tip().height, 6_507_432);

            let res59 = submit_headers(headers[..59].to_vec()).unwrap();
            assert_eq!(res59.accepted, 59);
            assert_eq!(res59.tip_height, 6_507_491);

            let proof = mainnet_proof(&f);
            let err = block_on(certify_final(proof.clone())).unwrap_err();
            assert!(err.contains("insufficient depth"), "{err}");

            let res60 = submit_headers(vec![headers[59].clone()]).unwrap();
            assert_eq!(res60.accepted, 1);
            assert_eq!(res60.tip_height, 6_507_492);

            let cert = block_on(certify_final(proof)).unwrap();
            assert_eq!(cert.block_height, f.block_height);
            assert_eq!(cert.signature.len(), SIGNATURE_LEN);

            let vkey_hex = vkey().unwrap();
            assert_eq!(vkey_hex.len(), PUBLIC_KEY_LEN * 2);
            let finality_vkey = hex::decode(vkey_hex).unwrap();
            let verified = TREE.with(|t| {
                t.borrow()
                    .verify_final_proof(&mainnet_proof(&f), tip60_time)
                    .unwrap()
            });
            let message = dogecoin_finality_message(&verified.txid, f.block_height);
            assert!(verify_falcon_finality(
                Some(&finality_vkey),
                &message,
                &cert.signature
            ));
            assert!(!verify_falcon_finality(
                Some(&finality_vkey),
                &charms_client::finality::litecoin_finality_message(&verified.txid, f.block_height),
                &cert.signature
            ));
        })
        .join()
        .unwrap();
    }

    #[test]
    fn unprovisioned_canister_rejects_vkey_and_certify_final() {
        std::thread::spawn(|| {
            let f = fixture();
            let err = vkey().unwrap_err();
            assert!(err.contains("not provisioned"), "{err}");
            let err = block_on(certify_final(mainnet_proof(&f))).unwrap_err();
            assert!(err.contains("not provisioned"), "{err}");
        })
        .join()
        .unwrap();
    }

    #[test]
    fn bounds_reject_oversized_batches_and_bad_block_hash() {
        std::thread::spawn(|| {
            let err = submit_headers(vec![vec![0u8; 80]; MAX_HEADERS_PER_BATCH + 1]).unwrap_err();
            assert!(err.contains("too many headers"), "{err}");

            let mut proof = mainnet_proof(&fixture());
            proof.block_hash = vec![0u8; 31];
            let err = block_on(certify_final(proof)).unwrap_err();
            assert!(err.contains("block_hash must be 32 bytes"), "{err}");
        })
        .join()
        .unwrap();
    }

    #[test]
    fn candid_interface_matches_did() {
        assert_eq!(
            include_str!("../finality_dogecoin.did").trim(),
            __export_service().trim()
        );
    }
}

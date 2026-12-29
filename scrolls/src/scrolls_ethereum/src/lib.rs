//! ICP canister that certifies Ethereum beam finality with a beacon light client.
//!
//! `certify_final` signs the Ethereum finality message with hedged Falcon-1024 after a
//! light-client check and a proof of `beamSourceAt`.

#![warn(missing_docs)]

mod light;
mod stable;
mod trie;

#[cfg(test)]
mod consensus_fixture;

use candid::{CandidType, Deserialize};
use finality_falcon::{
    DEFAULT_VETKD_KEY_NAME, FinalityChain, FinalityHedgeStore, FinalitySigner, HedgeStatusResult,
    ProvisionResult, ProvisioningKeyResult, validate_vetkd_key_name,
};
use ic_cdk_management_canister::{
    HttpMethod, HttpRequest, HttpRequestResult, TransformArgs, transform_context_from_query,
};
use light::{
    Chain, Persisted, execution_block_hash, finality_payload, needs_period_update,
    period_of_finalized_header, stored_period, update_payloads, update_period_to_fetch,
};
use serde::Serialize;
use serde_bytes::ByteBuf;
use std::{cell::RefCell, rc::Rc, time::Duration};
use trie::{ERC1967_SLOT, ExecProofs, StorageProof, mapping_key};

const MAX_RESPONSE_BYTES: u64 = 128 * 1024;
const DAY: Duration = Duration::from_secs(24 * 60 * 60);
const SIGN_CYCLES_FEE: u128 = 5_000_000_000;

thread_local! {
    static STATE: RefCell<Persisted> = const {
        RefCell::new(Persisted {
            chain: Chain {
                beacon_api: String::new(),
                execution_api: String::new(),
                charms: [0; 20],
                implementation: [0; 20],
                proxy_code_hash: [0; 32],
                beam_source_slot: 0,
                ws_period_epochs: 1,
                vetkd_key_name: String::new(),
            },
            store: None,
            signatures: light::SignatureCache::empty(),
        })
    };
    static SIGNER: Rc<FinalitySigner> = Rc::new(FinalitySigner::new());
}

fn signer() -> Rc<FinalitySigner> {
    SIGNER.with(Rc::clone)
}

fn vetkd_key_name() -> String {
    STATE.with(|state| {
        let name = &state.borrow().chain.vetkd_key_name;
        if name.is_empty() {
            DEFAULT_VETKD_KEY_NAME.to_string()
        } else {
            name.clone()
        }
    })
}

#[derive(CandidType, Deserialize, Clone)]
struct DeployConfig {
    beacon_api: String,
    execution_api: String,
    charms: Vec<u8>,
    implementation: Vec<u8>,
    proxy_code_hash: Vec<u8>,
    beam_source_slot: u64,
    ws_period_epochs: u64,
    vetkd_key_name: Option<String>,
}

#[derive(CandidType, Deserialize, Clone)]
struct StorageProofArg {
    key: Vec<u8>,
    proof: Vec<Vec<u8>>,
}

#[derive(CandidType, Deserialize, Clone)]
struct CertifyProofs {
    updates: Vec<Vec<u8>>,
    finality: Vec<u8>,
    account_proof: Vec<Vec<u8>>,
    storage_proofs: Vec<StorageProofArg>,
}

#[derive(CandidType, Serialize)]
struct FinalityStatus {
    finalized_slot: u64,
    finalized_epoch: u64,
    current_period: u64,
    implementation: Vec<u8>,
}

#[ic_cdk::init]
fn init(config: DeployConfig) {
    let chain = parse_config(config).unwrap_or_else(|e| ic_cdk::trap(&e));
    STATE.with(|state| state.borrow_mut().chain = chain);
    let state = snapshot();
    stable::save_all(&state, &mut stable::IcStable).unwrap_or_else(|e| ic_cdk::trap(&e));
    schedule_daily();
}

#[ic_cdk::post_upgrade]
fn post_upgrade(config: Option<DeployConfig>) {
    let loaded = stable::load(&stable::IcStable).unwrap_or_else(|e| ic_cdk::trap(&e));
    let legacy = loaded.is_legacy();
    let mut persisted = loaded.into_persisted();
    let before = persisted.clone();
    if let Some(config) = config {
        persisted.chain = parse_config(config).unwrap_or_else(|e| ic_cdk::trap(&e));
    }
    let key_name_changed = before.chain.vetkd_key_name != persisted.chain.vetkd_key_name;
    // `certify_final` now returns a cached signature before `light::certify` re-checks the chain
    // pins, so any pin that changes what a signature attests must invalidate the cache. `charms`
    // is in the signed message; `implementation`, `proxy_code_hash` and `beam_source_slot` gate
    // the storage proof. A `vetkd_key_name` change already clears it (the keypair changes too).
    let verification_pins_changed = before.chain.charms != persisted.chain.charms
        || before.chain.implementation != persisted.chain.implementation
        || before.chain.proxy_code_hash != persisted.chain.proxy_code_hash
        || before.chain.beam_source_slot != persisted.chain.beam_source_slot;
    if key_name_changed || verification_pins_changed {
        persisted.signatures = light::SignatureCache::empty();
    }
    align_signatures(&mut persisted);
    if legacy {
        stable::save_all(&persisted, &mut stable::IcStable).unwrap_or_else(|e| ic_cdk::trap(&e));
    } else {
        stable::flush(&before, &persisted, &mut stable::IcStable)
            .unwrap_or_else(|e| ic_cdk::trap(&e));
        if key_name_changed {
            stable::EthHedgeStore
                .clear_cached_public_key()
                .unwrap_or_else(|e| ic_cdk::trap(&e));
        }
    }
    STATE.with(|state| *state.borrow_mut() = persisted);
    if FinalitySigner::is_ready(&stable::EthHedgeStore) {
        schedule_warmup();
    }
    schedule_daily();
}

#[ic_cdk::update]
async fn provisioning_key() -> ProvisioningKeyResult {
    FinalitySigner::provisioning_key().await
}

#[ic_cdk::update]
async fn provision(sealed: ByteBuf) -> ProvisionResult {
    let key_name = vetkd_key_name();
    signer()
        .provision(
            &stable::EthHedgeStore,
            &key_name,
            FinalityChain::Ethereum,
            &sealed,
        )
        .await
}

#[ic_cdk::update]
fn hedge_status() -> HedgeStatusResult {
    FinalitySigner::hedge_status(&stable::EthHedgeStore)
}

#[ic_cdk::update]
fn reset_checkpoint(bootstrap: Vec<u8>) -> Result<(), String> {
    require_controller()?;
    let now = ic_now_secs();
    let before = snapshot();
    let result = STATE.with(|state| {
        let state = &mut *state.borrow_mut();
        state.store = Some(light::reset_checkpoint(
            &bootstrap,
            now,
            state.chain.ws_period_epochs,
        )?);
        Ok(())
    });
    commit(&before);
    result
}

#[ic_cdk::update]
fn set_ws_period(epochs: u64) -> Result<(), String> {
    require_controller()?;
    if epochs == 0 {
        return Err("Input error: ws_period_epochs must be non-zero".into());
    }
    let before = snapshot();
    STATE.with(|state| state.borrow_mut().chain.ws_period_epochs = epochs);
    commit(&before);
    Ok(())
}

#[ic_cdk::query]
fn finality_public_key() -> Vec<u8> {
    let key_name = vetkd_key_name();
    signer()
        .public_key_query(&stable::EthHedgeStore, &key_name)
        .unwrap_or_else(|e| ic_cdk::trap(&e))
}

#[ic_cdk::query]
fn finality_status() -> FinalityStatus {
    STATE.with(|state| {
        let state = state.borrow();
        let (slot, period) = match &state.store {
            Some(store) => (store.finalized_header.beacon().slot, stored_period(store)),
            None => (0, 0),
        };
        FinalityStatus {
            finalized_slot: slot,
            finalized_epoch: slot / 32,
            current_period: period,
            implementation: state.chain.implementation.to_vec(),
        }
    })
}

#[ic_cdk::update]
async fn certify_final(
    eth_tx_id: Vec<u8>,
    proofs: Option<CertifyProofs>,
) -> Result<Vec<u8>, String> {
    let eth_tx_id: [u8; 32] = eth_tx_id
        .try_into()
        .map_err(|_| "Input error: eth_tx_id must be 32 bytes".to_string())?;
    if proofs
        .as_ref()
        .is_some_and(|proofs| proofs.updates.len() > 1)
    {
        return Err("Input error: at most one light client update".into());
    }
    signer().require_signing_ready(&stable::EthHedgeStore)?;
    // A signature already issued for this `eth_tx_id` under the current finalized header is
    // returned before any fetch, verification or fee: the signed message does not depend on the
    // header, and the cache only holds ids that already verified. Cache hits cost 0 cycles.
    // This runs before `checkpoint_flags`, so a cached id is still served after the checkpoint
    // leaves the weak-subjectivity window. That is intended: it returns the signature issued
    // while the checkpoint was fresh and signs nothing new; cache misses still hit the check.
    if let Some(signature) = cached_signature(&eth_tx_id) {
        return Ok(signature);
    }
    // Cheap shape checks on supplied proofs run before the fee, like the sibling canisters'
    // proof bounds, so a malformed argument is rejected with a full refund.
    let supplied = proofs
        .map(|proofs| -> Result<_, String> {
            let exec = exec_from_args(&eth_tx_id, proofs.account_proof, proofs.storage_proofs)?;
            Ok((proofs.finality, proofs.updates.into_iter().next(), exec))
        })
        .transpose()?;
    // Take the fetch quote (fetch path only) and the signing fee together, before any
    // verification, so a rejected proof still pays for the light-client and trie work it causes,
    // like the sibling finality canisters. The total is checked before either amount is accepted,
    // so a call that cannot cover both keeps none of its cycles.
    admit_fetches_and_signing_fee(supplied.is_some())?;
    let (finality, supplied_update, supplied_exec) = match supplied {
        Some((finality, update, exec)) => (finality, update, Some(exec)),
        None => (fetch_finality().await?, None, None),
    };
    let needs_update = STATE.with(|state| {
        let state = state.borrow();
        let store = state
            .store
            .as_ref()
            .ok_or_else(|| "Input error: checkpoint is not set".to_string())?;
        needs_period_update(store, &finality)
    })?;
    let update = if needs_update {
        match supplied_update {
            Some(update) => Some(update),
            None if supplied_exec.is_none() => Some(fetch_update().await?),
            None => None,
        }
    } else {
        supplied_update
    };
    let exec = match supplied_exec {
        Some(exec) => exec,
        None => {
            let block = execution_block_hash(&finality)?;
            fetch_execution_proof(&eth_tx_id, block).await?
        }
    };
    let before = snapshot();
    let message = STATE.with(|state| {
        let now = ic_now_secs();
        let state = &mut *state.borrow_mut();
        light::certify(
            &mut state.store,
            now,
            &state.chain,
            &eth_tx_id,
            update.as_deref(),
            &finality,
            &exec,
        )
    });
    commit(&before);
    issue_signature(eth_tx_id, message?).await
}

#[ic_cdk::query]
fn transform_http(args: TransformArgs) -> HttpRequestResult {
    HttpRequestResult {
        status: args.response.status,
        headers: vec![],
        body: args.response.body,
    }
}

fn exec_from_args(
    eth_tx_id: &[u8; 32],
    account_proof: Vec<Vec<u8>>,
    storage_proof_args: Vec<StorageProofArg>,
) -> Result<ExecProofs, String> {
    let beam_source_slot = STATE.with(|state| state.borrow().chain.beam_source_slot);
    let beam_key = mapping_key(eth_tx_id, beam_source_slot);
    let mut storage_proofs = Vec::new();
    for proof in storage_proof_args {
        let key: [u8; 32] = proof
            .key
            .try_into()
            .map_err(|_| "Input error: storage proof key must be 32 bytes".to_string())?;
        if key != beam_key && key != ERC1967_SLOT {
            return Err("Input error: storage proof key".into());
        }
        storage_proofs.push(StorageProof {
            key,
            proof: proof.proof,
        });
    }
    Ok(ExecProofs {
        account_proof,
        storage_proofs,
    })
}

fn parse_config(config: DeployConfig) -> Result<Chain, String> {
    check_url(&config.beacon_api, "beacon_api")?;
    check_url(&config.execution_api, "execution_api")?;
    if config.ws_period_epochs == 0 {
        return Err("Input error: ws_period_epochs must be non-zero".into());
    }
    let vetkd_key_name = match config.vetkd_key_name {
        Some(name) => validate_vetkd_key_name(&name).map_err(|e| format!("Input error: {e}"))?,
        None => DEFAULT_VETKD_KEY_NAME.to_string(),
    };
    Ok(Chain {
        beacon_api: config.beacon_api.trim_end_matches('/').to_string(),
        execution_api: config.execution_api.trim_end_matches('/').to_string(),
        charms: fixed::<20>(config.charms, "charms")?,
        implementation: fixed::<20>(config.implementation, "implementation")?,
        proxy_code_hash: fixed::<32>(config.proxy_code_hash, "proxy_code_hash")?,
        beam_source_slot: config.beam_source_slot,
        ws_period_epochs: config.ws_period_epochs,
        vetkd_key_name,
    })
}

fn fixed<const N: usize>(bytes: Vec<u8>, name: &str) -> Result<[u8; N], String> {
    bytes
        .try_into()
        .map_err(|_| format!("Input error: {name} has the wrong length"))
}

fn check_url(url: &str, name: &str) -> Result<(), String> {
    if url.starts_with("https://") && !url.contains('@') && !url.contains(char::is_whitespace) {
        Ok(())
    } else {
        Err(format!("Input error: {name} must be an https URL"))
    }
}

fn require_controller() -> Result<(), String> {
    if ic_cdk::api::is_controller(&ic_cdk::api::msg_caller()) {
        Ok(())
    } else {
        Err("Input error: caller is not the controller".into())
    }
}

fn ic_now_secs() -> u64 {
    ic_cdk::api::time() / 1_000_000_000
}

fn schedule_daily() {
    ic_cdk_timers::set_timer_interval(DAY, || async {
        if let Err(e) = tick().await {
            ic_cdk::println!("light client tick failed: {e}");
        }
    });
}

fn schedule_warmup() {
    finality_falcon::schedule_warmup(Duration::ZERO, || async {
        if !FinalitySigner::is_ready(&stable::EthHedgeStore) {
            return Ok(());
        }
        let key_name = vetkd_key_name();
        if signer().has_cached_keypair(&stable::EthHedgeStore, &key_name) {
            return Ok(());
        }
        if let Err(e) = signer()
            .ensure_keypair(&stable::EthHedgeStore, &key_name, FinalityChain::Ethereum)
            .await
        {
            ic_cdk::println!("finality key warmup failed: {e}");
            return Err(e);
        }
        Ok(())
    });
}

async fn tick() -> Result<(), String> {
    let period = STATE.with(|state| {
        let state = state.borrow();
        let store = state.store.as_ref()?;
        let now = ic_now_secs();
        if light::outside_weak_subjectivity(
            store.finalized_header.beacon().slot,
            now,
            state.chain.ws_period_epochs,
        ) {
            return None;
        }
        Some(update_period_to_fetch(store))
    });
    let Some(period) = period else {
        return Ok(());
    };
    let body = match http_get(&updates_url(period), "application/octet-stream").await {
        Ok(body) => body,
        Err(error) if error.contains("HTTP 404") => return Ok(()),
        Err(error) => return Err(error),
    };
    let payloads = update_payloads(&body)?;
    let Some(payload) = payloads
        .iter()
        .find(|payload| period_of_finalized_header(payload).ok() == Some(period))
    else {
        return Ok(());
    };
    let now = ic_now_secs();
    let before = snapshot();
    let applied = STATE.with(|state| {
        let state = &mut *state.borrow_mut();
        let Some(store) = state.store.as_mut() else {
            return Ok(());
        };
        light::apply_period_update(store, payload, now, state.chain.ws_period_epochs)
    });
    commit(&before);
    applied
}

async fn fetch_update() -> Result<Vec<u8>, String> {
    let period = STATE.with(|state| -> Result<u64, String> {
        let state = state.borrow();
        let store = state
            .store
            .as_ref()
            .ok_or_else(|| "Input error: checkpoint is not set".to_string())?;
        Ok(update_period_to_fetch(store))
    })?;
    let body = http_get(&updates_url(period), "application/octet-stream").await?;
    let payloads = update_payloads(&body)?;
    payloads
        .into_iter()
        .find(|payload| period_of_finalized_header(payload).ok() == Some(period))
        .ok_or_else(|| "System error: beacon API returned no update for the stored period".into())
}

async fn fetch_finality() -> Result<Vec<u8>, String> {
    let body = http_get(&finality_url(), "application/octet-stream").await?;
    finality_payload(&body)
}

async fn fetch_execution_proof(
    eth_tx_id: &[u8; 32],
    block_hash: alloy::primitives::B256,
) -> Result<ExecProofs, String> {
    let (url, charms, slot) = STATE.with(|state| {
        let chain = &state.borrow().chain;
        (
            chain.execution_api.clone(),
            chain.charms,
            chain.beam_source_slot,
        )
    });
    let beam_key = mapping_key(eth_tx_id, slot);
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "eth_getProof",
        "params": [
            format!("0x{}", hex::encode(charms)),
            [format!("0x{}", hex::encode(beam_key)), format!("0x{}", hex::encode(ERC1967_SLOT))],
            format!("0x{}", hex::encode(block_hash.as_slice())),
        ],
    })
    .to_string()
    .into_bytes();
    let response = http_post(&url, &body).await?;
    parse_eth_proof(&response, beam_key)
}

fn parse_eth_proof(body: &[u8], beam_key: [u8; 32]) -> Result<ExecProofs, String> {
    let value: serde_json::Value =
        serde_json::from_slice(body).map_err(|e| format!("System error: eth_getProof: {e}"))?;
    if let Some(error) = value.get("error") {
        return Err(format!("System error: eth_getProof: {error}"));
    }
    let result = value
        .get("result")
        .ok_or_else(|| "System error: eth_getProof has no result".to_string())?;
    let account_proof = hex_list(result.get("accountProof"))?;
    let storage = result
        .get("storageProof")
        .and_then(|proof| proof.as_array())
        .ok_or_else(|| "System error: eth_getProof has no storageProof".to_string())?;
    let mut storage_proofs = Vec::new();
    for proof in storage {
        let key = decode_word(proof.get("key").and_then(|key| key.as_str()).unwrap_or(""))?;
        let nodes = hex_list(proof.get("proof"))?;
        if key != beam_key && key != ERC1967_SLOT {
            return Err("System error: eth_getProof returned an unexpected key".into());
        }
        storage_proofs.push(StorageProof { key, proof: nodes });
    }
    Ok(ExecProofs {
        account_proof,
        storage_proofs,
    })
}

fn hex_list(value: Option<&serde_json::Value>) -> Result<Vec<Vec<u8>>, String> {
    let list = value
        .and_then(|value| value.as_array())
        .ok_or_else(|| "System error: proof list".to_string())?;
    list.iter()
        .map(|item| {
            let text = item
                .as_str()
                .ok_or_else(|| "System error: proof node".to_string())?;
            decode_hex(text)
        })
        .collect()
}

fn decode_word(text: &str) -> Result<[u8; 32], String> {
    let bytes = decode_hex(text)?;
    if bytes.len() > 32 {
        return Err("System error: storage key".into());
    }
    let mut word = [0u8; 32];
    word[32 - bytes.len()..].copy_from_slice(&bytes);
    Ok(word)
}

fn decode_hex(text: &str) -> Result<Vec<u8>, String> {
    let text = text.strip_prefix("0x").unwrap_or(text);
    if !text.len().is_multiple_of(2) {
        return Err("System error: odd hex length".into());
    }
    hex::decode(text).map_err(|e| format!("System error: hex: {e}"))
}

fn updates_url(period: u64) -> String {
    let base = STATE.with(|state| state.borrow().chain.beacon_api.clone());
    format!("{base}/eth/v1/beacon/light_client/updates?start_period={period}&count=1")
}

fn finality_url() -> String {
    let base = STATE.with(|state| state.borrow().chain.beacon_api.clone());
    format!("{base}/eth/v1/beacon/light_client/finality_update")
}

/// Accept the proof-fetch quote and the [`SIGN_CYCLES_FEE`] from the caller in one step.
///
/// The fetch quote is taken only on the fetch path (`proofs = None`); the signing fee is always
/// taken. The total is compared against the attached cycles once, before either amount is
/// accepted, so an underfunded call keeps none of its cycles and its first rejection already
/// reports the full price. Charging before any verification mirrors the Bitcoin, Litecoin and
/// Cardano finality canisters: a rejected proof still pays for the work it causes.
fn admit_fetches_and_signing_fee(proofs_supplied: bool) -> Result<(), String> {
    let (set, fresh) = checkpoint_flags();
    let quote = if proofs_supplied || !set || !fresh {
        0
    } else {
        fetch_quote()
    };
    let required = light::certification_cycles(
        set,
        fresh,
        proofs_supplied,
        ic_cdk::api::msg_cycles_available(),
        quote,
        SIGN_CYCLES_FEE,
    )?;
    let accepted = ic_cdk::api::msg_cycles_accept(required);
    if accepted < required {
        return Err("Input error: could not accept cycles for certification".into());
    }
    Ok(())
}

fn checkpoint_flags() -> (bool, bool) {
    STATE.with(|state| {
        let state = state.borrow();
        let Some(store) = state.store.as_ref() else {
            return (false, false);
        };
        let fresh = !light::outside_weak_subjectivity(
            store.finalized_header.beacon().slot,
            ic_now_secs(),
            state.chain.ws_period_epochs,
        );
        (true, fresh)
    })
}

fn fetch_quote() -> u128 {
    let finality = http_get_request(&finality_url(), "application/octet-stream").get_cost();
    let update = http_get_request(&updates_url(u64::MAX), "application/octet-stream").get_cost();
    let url = STATE.with(|state| state.borrow().chain.execution_api.clone());
    let execution = http_post_request(&url, &execution_quote_body()).get_cost();
    finality.saturating_add(update).saturating_add(execution)
}

fn execution_quote_body() -> Vec<u8> {
    let charms = [0xffu8; 20];
    let beam_key = [0xffu8; 32];
    let block = [0xffu8; 32];
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "eth_getProof",
        "params": [
            format!("0x{}", hex::encode(charms)),
            [
                format!("0x{}", hex::encode(beam_key)),
                format!("0x{}", hex::encode(ERC1967_SLOT)),
            ],
            format!("0x{}", hex::encode(block)),
        ],
    })
    .to_string()
    .into_bytes()
}

fn http_get_request(url: &str, accept: &str) -> HttpRequest {
    HttpRequest::new(url)
        .with_method(HttpMethod::GET)
        .with_header("Accept", accept)
        .with_max_response_bytes(MAX_RESPONSE_BYTES)
        .with_transform(transform_context_from_query(
            "transform_http".into(),
            vec![],
        ))
}

fn http_post_request(url: &str, body: &[u8]) -> HttpRequest {
    HttpRequest::new(url)
        .with_method(HttpMethod::POST)
        .with_header("Content-Type", "application/json")
        .with_body(body.to_vec())
        .with_max_response_bytes(MAX_RESPONSE_BYTES)
        .with_transform(transform_context_from_query(
            "transform_http".into(),
            vec![],
        ))
}

async fn http_get(url: &str, accept: &str) -> Result<Vec<u8>, String> {
    let response = http_get_request(url, accept)
        .send()
        .await
        .map_err(|e| format!("System error: HTTP outcall failed: {e}"))?;
    http_ok(response)
}

async fn http_post(url: &str, body: &[u8]) -> Result<Vec<u8>, String> {
    let response = http_post_request(url, body)
        .send()
        .await
        .map_err(|e| format!("System error: HTTP outcall failed: {e}"))?;
    http_ok(response)
}

fn http_ok(response: HttpRequestResult) -> Result<Vec<u8>, String> {
    let status: u16 = response
        .status
        .0
        .try_into()
        .map_err(|_| "System error: HTTP status".to_string())?;
    if status == 200 {
        Ok(response.body)
    } else {
        let body = String::from_utf8_lossy(&response.body);
        let body = body.chars().take(200).collect::<String>();
        Err(format!("System error: HTTP {status}: {body}"))
    }
}

async fn issue_signature(eth_tx_id: [u8; 32], message: [u8; 32]) -> Result<Vec<u8>, String> {
    signer().require_signing_ready(&stable::EthHedgeStore)?;
    let header = STATE
        .with(|state| {
            state
                .borrow()
                .store
                .as_ref()
                .map(light::finalized_beacon_root)
        })
        .ok_or_else(|| "Input error: checkpoint is not set".to_string())?;
    // The signing fee is taken upfront in `certify_final`. This late cache check still catches a
    // concurrent call that issued the same signature while this one was awaiting fetches.
    if let Some(signature) = STATE.with(|state| state.borrow().signatures.get(&eth_tx_id, &header))
    {
        return Ok(signature);
    }
    let key_name = vetkd_key_name();
    let signature = signer()
        .sign(
            &stable::EthHedgeStore,
            &key_name,
            FinalityChain::Ethereum,
            &message,
        )
        .await?;
    if signature.len() != finality_falcon::SIGNATURE_LEN {
        return Err("System error: signature length".into());
    }
    let before = snapshot();
    STATE.with(|state| {
        let state = &mut *state.borrow_mut();
        match state.store.as_ref().map(light::finalized_beacon_root) {
            Some(current) => {
                state
                    .signatures
                    .remember(&current, &header, eth_tx_id, signature.clone());
            }
            None => state.signatures.retain_current(None),
        }
    });
    commit(&before);
    Ok(signature)
}

/// The signature already issued for `eth_tx_id` under the store's current finalized beacon header,
/// or `None`. Uses the same header as [`issue_signature`], so a hit is a signature over the exact
/// same message.
fn cached_signature(eth_tx_id: &[u8; 32]) -> Option<Vec<u8>> {
    STATE.with(|state| {
        let state = state.borrow();
        let header = state.store.as_ref().map(light::finalized_beacon_root)?;
        state.signatures.get(eth_tx_id, &header)
    })
}

fn align_signatures(state: &mut Persisted) {
    let header = state.store.as_ref().map(light::finalized_beacon_root);
    state.signatures.retain_current(header);
}

fn snapshot() -> Persisted {
    STATE.with(|state| state.borrow().clone())
}

fn commit(before: &Persisted) {
    STATE.with(|state| {
        let state = &mut *state.borrow_mut();
        align_signatures(state);
        stable::flush(before, state, &mut stable::IcStable).unwrap_or_else(|e| ic_cdk::trap(&e));
    });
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
    use charms_client::{
        ethereum_tx::finality_message as client_ethereum_finality_message,
        finality::verify_falcon_finality,
    };

    use super::*;

    fn sample_config(vetkd_key_name: Option<String>) -> DeployConfig {
        DeployConfig {
            beacon_api: "https://beacon.example/".into(),
            execution_api: "https://execution.example/".into(),
            charms: vec![0x11; 20],
            implementation: vec![0x22; 20],
            proxy_code_hash: vec![0x33; 32],
            beam_source_slot: 7,
            ws_period_epochs: 3532,
            vetkd_key_name,
        }
    }

    #[test]
    fn candid_interface_matches_did() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/scrolls_ethereum.did");
        let on_disk = std::fs::read_to_string(path).unwrap();
        assert_eq!(on_disk, super::__export_service());
    }

    #[test]
    fn upgrade_hook_is_absent() {
        let src = include_str!("lib.rs");
        let hook = ["pre", "_upgrade"].concat();
        assert!(!src.contains(&hook), "upgrade hook is still present");
    }

    #[test]
    fn parse_config_defaults_and_validates_vetkd_key_name() {
        let default_chain = parse_config(sample_config(None)).unwrap();
        assert_eq!(default_chain.vetkd_key_name, DEFAULT_VETKD_KEY_NAME);

        let custom_chain = parse_config(sample_config(Some("test_key_1".into()))).unwrap();
        assert_eq!(custom_chain.vetkd_key_name, "test_key_1");

        assert!(parse_config(sample_config(Some(String::new()))).is_err());
        assert!(parse_config(sample_config(Some("key 1".into()))).is_err());
    }

    #[test]
    fn falcon_finality_signature_verifies_with_charms_client() {
        let charms = [0x11u8; 20];
        let eth_tx_id = [0x22u8; 32];
        let message = light::finality_message(&charms, &eth_tx_id);
        let client_message = client_ethereum_finality_message(light::CHAIN_ID, &charms, &eth_tx_id);
        assert_eq!(message, client_message);

        let seed0 = [0x33u8; 32];
        let hedge = [0x44u8; 32];
        let raw_rand = [0x55u8; 32];
        let (public_key, signature) =
            finality_falcon::sign_from_parts(&seed0, &hedge, &message, &raw_rand).unwrap();

        assert_eq!(public_key.len(), finality_falcon::PUBLIC_KEY_LEN);
        assert_eq!(signature.len(), finality_falcon::SIGNATURE_LEN);
        assert!(verify_falcon_finality(
            Some(&public_key),
            &client_message,
            &signature
        ));

        let wrong_message = client_ethereum_finality_message(light::CHAIN_ID, &charms, &[0x99; 32]);
        assert!(!verify_falcon_finality(
            Some(&public_key),
            &wrong_message,
            &signature
        ));
        let mut tampered = signature;
        tampered[0] ^= 1;
        assert!(!verify_falcon_finality(
            Some(&public_key),
            &client_message,
            &tampered
        ));
    }
}

use alloy::primitives::{B256, U256, b256, fixed_bytes};
use helios_consensus_core::{
    apply_bootstrap, apply_finality_update, apply_update, calc_sync_period,
    consensus_spec::{ConsensusSpec, MainnetConsensusSpec},
    get_bits,
    types::{
        Bootstrap, BootstrapElectra, FinalityUpdate, FinalityUpdateElectra, Fork, Forks,
        LightClientStore, Update, UpdateElectra,
    },
    verify_bootstrap, verify_finality_update, verify_update,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use ssz::Decode;
use std::collections::BTreeMap;
use tree_hash::TreeHash;

use crate::trie::{ExecProofs, check_storage};

/// Ethereum mainnet genesis time in Unix seconds.
pub const GENESIS_TIME: u64 = 1_606_824_023;
/// Ethereum mainnet chain id, mixed into [`finality_message`].
pub const CHAIN_ID: u64 = 1;
const GENESIS_ROOT: B256 =
    b256!("4b363db94e286120d76eb905340fdd4e54bfe9f06bf33ff6cf5ad27f511bfe95");
const DOMAIN: &[u8] = b"charms/ethereum/finality/v1";

/// Helios light-client store for Ethereum mainnet.
pub type Store = LightClientStore<MainnetConsensusSpec>;

fn default_vetkd_key_name() -> String {
    finality_falcon::DEFAULT_VETKD_KEY_NAME.to_string()
}

/// Deploy-time Ethereum endpoints and Charms contract pins.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Chain {
    /// Beacon API base URL.
    pub beacon_api: String,
    /// Execution API base URL.
    pub execution_api: String,
    /// Charms proxy address.
    pub charms: [u8; 20],
    /// Expected implementation address stored in the ERC-1967 slot.
    pub implementation: [u8; 20],
    /// Expected code hash of the Charms proxy account.
    pub proxy_code_hash: [u8; 32],
    /// Storage slot of the `beamSourceAt` mapping.
    pub beam_source_slot: u64,
    /// Weak-subjectivity window in epochs.
    pub ws_period_epochs: u64,
    /// ICP vetKD key name used to derive the hedged Falcon-1024 signing key.
    #[serde(default = "default_vetkd_key_name")]
    pub vetkd_key_name: String,
}

/// One cached finality signature, tagged with the beacon header it was issued under.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignatureRecord {
    /// Ethereum transaction id that was certified.
    pub eth_tx_id: [u8; 32],
    /// Beacon header root current when the signature was issued.
    pub header: [u8; 32],
    /// Falcon-1024 signature bytes.
    pub signature: Vec<u8>,
}

pub(crate) struct StoredSignature {
    pub eth_tx_id: [u8; 32],
    pub signature: Vec<u8>,
}

pub(crate) struct CurrentSignatures {
    pub header: [u8; 32],
    pub entries: Vec<StoredSignature>,
}

/// Maximum number of Falcon-1024 signatures cached per finalized beacon header.
pub const MAX_CACHED_SIGNATURES: usize = 256;

/// Signatures issued for the current finalized beacon header.
///
/// Records whose headers disagree stay in `pending` until [`SignatureCache::retain_current`]
/// sees a matching header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignatureCache {
    header: Option<[u8; 32]>,
    by_tx: BTreeMap<[u8; 32], Vec<u8>>,
    pending: Vec<SignatureRecord>,
}

impl SignatureCache {
    /// An empty cache.
    pub const fn empty() -> Self {
        Self {
            header: None,
            by_tx: BTreeMap::new(),
            pending: Vec::new(),
        }
    }

    fn insert_bounded(&mut self, eth_tx_id: [u8; 32], signature: Vec<u8>) {
        if !self.by_tx.contains_key(&eth_tx_id) && self.by_tx.len() >= MAX_CACHED_SIGNATURES {
            self.by_tx.pop_first();
        }
        self.by_tx.insert(eth_tx_id, signature);
    }

    /// Number of signatures stored for the current header.
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.by_tx.len()
    }

    /// Whether the cache holds no current signatures and no pending records.
    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.by_tx.is_empty() && self.pending.is_empty()
    }

    /// The cached signature for `eth_tx_id` when `header` is the current header.
    pub fn get(&self, eth_tx_id: &[u8; 32], header: &[u8; 32]) -> Option<Vec<u8>> {
        if self.header != Some(*header) {
            return None;
        }
        self.by_tx.get(eth_tx_id).cloned()
    }

    /// Drops signatures that are not for `header`. `None` clears the cache.
    /// Pending records whose header matches `header` move into the current map.
    pub fn retain_current(&mut self, header: Option<[u8; 32]>) {
        let Some(header) = header else {
            *self = Self::empty();
            return;
        };
        if self.header != Some(header) {
            self.by_tx.clear();
            self.header = Some(header);
        }
        let pending = std::mem::take(&mut self.pending);
        for record in pending {
            if record.header == header {
                self.insert_bounded(record.eth_tx_id, record.signature);
            }
        }
    }

    /// Records `signature` for `eth_tx_id` when `signed_header` equals `current`.
    /// First updates the cache to `current`.
    pub fn remember(
        &mut self,
        current: &[u8; 32],
        signed_header: &[u8; 32],
        eth_tx_id: [u8; 32],
        signature: Vec<u8>,
    ) {
        self.retain_current(Some(*current));
        if signed_header == current {
            self.insert_bounded(eth_tx_id, signature);
        }
    }

    pub(crate) fn retain_signature_len(&mut self, len: usize) {
        self.by_tx.retain(|_, signature| signature.len() == len);
        if self.by_tx.is_empty() {
            self.header = None;
        }
        self.pending.retain(|record| record.signature.len() == len);
    }

    pub(crate) fn export_current(&self) -> Option<CurrentSignatures> {
        let header = self.header?;
        if self.by_tx.is_empty() {
            return None;
        }
        let entries = self
            .by_tx
            .iter()
            .map(|(eth_tx_id, signature)| StoredSignature {
                eth_tx_id: *eth_tx_id,
                signature: signature.clone(),
            })
            .collect();
        Some(CurrentSignatures { header, entries })
    }

    pub(crate) fn import_current(exported: Option<CurrentSignatures>) -> Self {
        let Some(exported) = exported else {
            return Self::empty();
        };
        let mut cache = Self {
            header: Some(exported.header),
            by_tx: BTreeMap::new(),
            pending: Vec::new(),
        };
        for entry in exported.entries {
            cache.insert_bounded(entry.eth_tx_id, entry.signature);
        }
        cache
    }

    fn from_records(records: Vec<SignatureRecord>) -> Self {
        let Some(first) = records.first() else {
            return Self::empty();
        };
        let header = first.header;
        if records.iter().all(|record| record.header == header) {
            let mut by_tx = BTreeMap::new();
            for record in records {
                by_tx.insert(record.eth_tx_id, record.signature);
            }
            return Self {
                header: Some(header),
                by_tx,
                pending: Vec::new(),
            };
        }
        Self {
            header: None,
            by_tx: BTreeMap::new(),
            pending: records,
        }
    }
}

impl Default for SignatureCache {
    fn default() -> Self {
        Self::empty()
    }
}

impl Serialize for SignatureCache {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut records = Vec::new();
        if let Some(header) = self.header {
            records.extend(
                self.by_tx
                    .iter()
                    .map(|(eth_tx_id, signature)| SignatureRecord {
                        eth_tx_id: *eth_tx_id,
                        header,
                        signature: signature.clone(),
                    }),
            );
        }
        records.extend(self.pending.iter().cloned());
        records.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for SignatureCache {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(Self::from_records(Vec::<SignatureRecord>::deserialize(
            deserializer,
        )?))
    }
}

/// Canister state written to stable memory.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Persisted {
    /// Deploy-time chain pins.
    pub chain: Chain,
    /// Light-client store after a checkpoint. `None` until [`reset_checkpoint`].
    pub store: Option<Store>,
    /// Finality signatures for the current beacon header.
    #[serde(default)]
    pub signatures: SignatureCache,
}

/// Beacon slot at Unix time `now_secs`. Each slot is 12 seconds after [`GENESIS_TIME`].
pub fn current_slot(now_secs: u64) -> u64 {
    now_secs.saturating_sub(GENESIS_TIME) / 12
}

/// Whether `bits` participating members meet the two-thirds sync-committee quorum of `committee`.
pub fn participation_reaches_quorum(bits: u64, committee: u64) -> bool {
    bits * 3 >= committee * 2
}

/// Whether the current epoch is more than `ws_period_epochs` past the finalized epoch.
pub fn outside_weak_subjectivity(
    finalized_slot: u64,
    now_secs: u64,
    ws_period_epochs: u64,
) -> bool {
    let finalized_epoch = finalized_slot / MainnetConsensusSpec::slots_per_epoch();
    let current_epoch = current_slot(now_secs) / MainnetConsensusSpec::slots_per_epoch();
    current_epoch > finalized_epoch.saturating_add(ws_period_epochs)
}

/// Cycles a cache-miss `certify_final` must accept: the proof-fetch quote when the caller omitted
/// proofs, plus the signing fee.
///
/// Fails when the checkpoint is unset or outside the weak-subjectivity window, when a required
/// quote is zero, or when the caller attached fewer cycles than the total. The error names the
/// total, so an underfunded caller learns the full price on the first rejection.
pub fn certification_cycles(
    checkpoint_is_set: bool,
    within_weak_subjectivity: bool,
    proofs_supplied: bool,
    cycles_available: u128,
    fetch_quote: u128,
    sign_fee: u128,
) -> Result<u128, String> {
    if !checkpoint_is_set {
        return Err("Input error: checkpoint is not set".into());
    }
    if !within_weak_subjectivity {
        return Err("Input error: checkpoint is outside the weak subjectivity window".into());
    }
    let fetch_cycles = if proofs_supplied { 0 } else { fetch_quote };
    if sign_fee == 0 || (!proofs_supplied && fetch_cycles == 0) {
        return Err("System error: certification quote is zero".into());
    }
    let required = fetch_cycles.saturating_add(sign_fee);
    if cycles_available < required {
        return Err(format!(
            "Input error: certification requires {required} cycles, attached {cycles_available}"
        ));
    }
    Ok(required)
}

/// Tree-hash root of the store's finalized beacon header.
pub fn finalized_beacon_root(store: &Store) -> [u8; 32] {
    store.finalized_header.beacon().tree_hash_root().0
}

/// `SHA-256("charms/ethereum/finality/v1" || chain_id || charms || eth_tx_id)`.
/// `chain_id` is [`CHAIN_ID`] as 32 big-endian bytes.
pub fn finality_message(charms: &[u8; 20], eth_tx_id: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(DOMAIN);
    hasher.update(U256::from(CHAIN_ID).to_be_bytes::<32>());
    hasher.update(charms);
    hasher.update(eth_tx_id);
    hasher.finalize().into()
}

/// Builds a light-client store from a bootstrap payload.
///
/// The bootstrap must verify against the checkpoint header root and sit inside
/// the weak-subjectivity window.
pub fn reset_checkpoint(
    bytes: &[u8],
    now_secs: u64,
    ws_period_epochs: u64,
) -> Result<Store, String> {
    let bootstrap = decode_bootstrap(bytes)?;
    let root = bootstrap.header().beacon().tree_hash_root();
    verify_bootstrap(&bootstrap, root, &mainnet_forks())
        .map_err(|e| format!("Input error: bootstrap: {e}"))?;
    let slot = bootstrap.header().beacon().slot;
    if outside_weak_subjectivity(slot, now_secs, ws_period_epochs) {
        return Err("Input error: bootstrap is outside the weak subjectivity window".into());
    }
    let mut store = Store::default();
    apply_bootstrap(&mut store, &bootstrap);
    Ok(store)
}

/// Sync-committee period of the store's finalized header.
pub fn stored_period(store: &Store) -> u64 {
    calc_sync_period::<MainnetConsensusSpec>(store.finalized_header.beacon().slot)
}

/// Period of the next light-client update to fetch.
///
/// When the store already has a next sync committee, this is [`stored_period`] plus one.
pub fn update_period_to_fetch(store: &Store) -> u64 {
    let stored = stored_period(store);
    if store.next_sync_committee.is_none() {
        stored
    } else {
        stored + 1
    }
}

/// Sync-committee period of the finalized header in a light-client update.
pub fn period_of_finalized_header(update: &[u8]) -> Result<u64, String> {
    let update = decode_update(update)?;
    Ok(calc_sync_period::<MainnetConsensusSpec>(
        update.finalized_header().beacon().slot,
    ))
}

/// Advances the light client if needed, checks `proofs` against the finalized
/// execution header, and returns [`finality_message`] for `eth_tx_id`.
///
/// `store` must already hold a checkpoint. `update` is required when the stored
/// committee cannot verify `finality`.
pub fn certify(
    store: &mut Option<Store>,
    now_secs: u64,
    chain: &Chain,
    eth_tx_id: &[u8; 32],
    update: Option<&[u8]>,
    finality: &[u8],
    proofs: &ExecProofs,
) -> Result<[u8; 32], String> {
    let store = store
        .as_mut()
        .ok_or_else(|| "Input error: checkpoint is not set".to_string())?;
    reject_if_stale(store, now_secs, chain.ws_period_epochs)?;
    let finality_update = decode_finality(finality)?;
    let fin_root = finality_update.finalized_header().beacon().tree_hash_root();
    if fin_root != store.finalized_header.beacon().tree_hash_root() {
        let signature_slot = *finality_update.signature_slot();
        if !period_covered(store, signature_slot) {
            let update = update.ok_or_else(|| {
                "Input error: stored committee cannot verify this finality update".to_string()
            })?;
            apply_period_update(store, update, now_secs, chain.ws_period_epochs)?;
        }
        if fin_root != store.finalized_header.beacon().tree_hash_root() {
            reject_if_stale(store, now_secs, chain.ws_period_epochs)?;
            quorum(finality_update.sync_aggregate())?;
            verify_finality_update(
                &finality_update,
                current_slot(now_secs),
                store,
                GENESIS_ROOT,
                &mainnet_forks(),
            )
            .map_err(|e| format!("Input error: finality update: {e}"))?;
            apply_finality_update(store, &finality_update);
            if fin_root != store.finalized_header.beacon().tree_hash_root() {
                return Err(
                    "Input error: finality update did not advance the finalized header".into(),
                );
            }
        }
    }

    let execution = store
        .finalized_header
        .execution()
        .map_err(|_| "Input error: finalized header has no execution payload".to_string())?;
    check_storage(
        *execution.state_root(),
        *execution.block_number(),
        chain,
        eth_tx_id,
        proofs,
    )?;
    Ok(finality_message(&chain.charms, eth_tx_id))
}

/// Verifies a light-client `update` and applies it to `store`.
pub fn apply_period_update(
    store: &mut Store,
    bytes: &[u8],
    now_secs: u64,
    ws_period_epochs: u64,
) -> Result<(), String> {
    reject_if_stale(store, now_secs, ws_period_epochs)?;
    let update = decode_update(bytes)?;
    quorum(update.sync_aggregate())?;
    verify_update(
        &update,
        current_slot(now_secs),
        store,
        GENESIS_ROOT,
        &mainnet_forks(),
    )
    .map_err(|e| format!("Input error: light client update: {e}"))?;
    apply_update(store, &update);
    Ok(())
}

/// Whether `finality` needs a light-client update before the store can verify it.
///
/// Returns `false` when `finality` names the header the store already holds.
pub fn needs_period_update(store: &Store, finality: &[u8]) -> Result<bool, String> {
    let update = decode_finality(finality)?;
    if update.finalized_header().beacon().tree_hash_root()
        == store.finalized_header.beacon().tree_hash_root()
    {
        return Ok(false);
    }
    Ok(!period_covered(store, *update.signature_slot()))
}

/// Execution block hash of the finalized header in `finality`.
pub fn execution_block_hash(finality: &[u8]) -> Result<B256, String> {
    let update = decode_finality(finality)?;
    let execution = update
        .finalized_header()
        .execution()
        .map_err(|_| "Input error: finality update has no execution payload".to_string())?;
    Ok(*execution.block_hash())
}

/// Light-client update payloads from raw SSZ or from Beacon API octet-stream chunks.
pub fn update_payloads(bytes: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    if decode_update(bytes).is_ok() {
        return Ok(vec![bytes.to_vec()]);
    }
    let payloads = parse_update_chunks(bytes)?;
    if payloads.is_empty() {
        return Err("Input error: no light client update".into());
    }
    for payload in &payloads {
        decode_update(payload)?;
    }
    Ok(payloads)
}

/// One finality-update payload from raw SSZ or from a single Beacon API chunk.
pub fn finality_payload(bytes: &[u8]) -> Result<Vec<u8>, String> {
    if decode_finality(bytes).is_ok() {
        return Ok(bytes.to_vec());
    }
    let payloads = parse_update_chunks(bytes)?;
    if payloads.len() != 1 {
        return Err("Input error: finality update".into());
    }
    decode_finality(&payloads[0])?;
    Ok(payloads[0].clone())
}

/// Beacon API octet-stream updates are a sequence of response chunks:
/// little-endian length, 4-byte fork digest, then the SSZ payload.
pub fn parse_update_chunks(bytes: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    let mut pos = 0usize;
    let mut payloads = Vec::new();
    if bytes.is_empty() {
        return Ok(payloads);
    }
    while pos < bytes.len() {
        if bytes.len() - pos < 8 {
            return Err("Input error: truncated light client update chunk".into());
        }
        let chunk_len = u64::from_le_bytes(bytes[pos..pos + 8].try_into().expect("8")) as usize;
        pos += 8;
        if chunk_len < 4 || bytes.len() - pos < chunk_len {
            return Err("Input error: light client update chunk length".into());
        }
        payloads.push(bytes[pos + 4..pos + chunk_len].to_vec());
        pos += chunk_len;
    }
    Ok(payloads)
}

fn reject_if_stale(store: &Store, now_secs: u64, ws_period_epochs: u64) -> Result<(), String> {
    if outside_weak_subjectivity(
        store.finalized_header.beacon().slot,
        now_secs,
        ws_period_epochs,
    ) {
        Err("Input error: checkpoint is outside the weak subjectivity window".into())
    } else {
        Ok(())
    }
}

fn period_covered(store: &Store, signature_slot: u64) -> bool {
    let store_period =
        calc_sync_period::<MainnetConsensusSpec>(store.finalized_header.beacon().slot);
    let signature_period = calc_sync_period::<MainnetConsensusSpec>(signature_slot);
    if store.next_sync_committee.is_some() {
        signature_period == store_period || signature_period == store_period + 1
    } else {
        signature_period == store_period
    }
}

fn quorum<S: ConsensusSpec>(
    aggregate: &helios_consensus_core::types::SyncAggregate<S>,
) -> Result<(), String> {
    let bits = get_bits::<S>(&aggregate.sync_committee_bits);
    let size = S::sync_committee_size();
    if participation_reaches_quorum(bits, size) {
        Ok(())
    } else {
        Err(format!(
            "Input error: sync committee participation {bits} of {size}"
        ))
    }
}

fn decode_update(bytes: &[u8]) -> Result<Update<MainnetConsensusSpec>, String> {
    let inner = UpdateElectra::<MainnetConsensusSpec>::from_ssz_bytes(bytes)
        .map_err(|e| format!("Input error: light client update: {e:?}"))?;
    Ok(Update::Electra(inner))
}

fn decode_finality(bytes: &[u8]) -> Result<FinalityUpdate<MainnetConsensusSpec>, String> {
    let inner = FinalityUpdateElectra::<MainnetConsensusSpec>::from_ssz_bytes(bytes)
        .map_err(|e| format!("Input error: finality update: {e:?}"))?;
    Ok(FinalityUpdate::Electra(inner))
}

fn decode_bootstrap(bytes: &[u8]) -> Result<Bootstrap<MainnetConsensusSpec>, String> {
    let inner = BootstrapElectra::<MainnetConsensusSpec>::from_ssz_bytes(bytes)
        .map_err(|e| format!("Input error: bootstrap: {e:?}"))?;
    Ok(Bootstrap::Electra(inner))
}

fn mainnet_forks() -> Forks {
    Forks {
        genesis: Fork {
            epoch: 0,
            fork_version: fixed_bytes!("00000000"),
        },
        altair: Fork {
            epoch: 74_240,
            fork_version: fixed_bytes!("01000000"),
        },
        bellatrix: Fork {
            epoch: 144_896,
            fork_version: fixed_bytes!("02000000"),
        },
        capella: Fork {
            epoch: 194_048,
            fork_version: fixed_bytes!("03000000"),
        },
        deneb: Fork {
            epoch: 269_568,
            fork_version: fixed_bytes!("04000000"),
        },
        electra: Fork {
            epoch: 364_032,
            fork_version: fixed_bytes!("05000000"),
        },
        fulu: Fork {
            epoch: 411_392,
            fork_version: fixed_bytes!("06000000"),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_is_the_domain_hash() {
        let expected =
            hex::decode("f135357a203055459dfaf7ca289af532e3e48e5797907eb32819090e49baf794")
                .unwrap();
        let message = finality_message(&[0x11; 20], &[0x22; 32]);
        assert_eq!(message.to_vec(), expected);
    }

    #[test]
    fn quorum_boundary_is_342_of_512() {
        assert!(!participation_reaches_quorum(341, 512));
        assert!(participation_reaches_quorum(342, 512));
        assert!(participation_reaches_quorum(512, 512));
    }

    #[test]
    fn weak_subjectivity_rejects_the_next_epoch() {
        let finalized_slot = 100 * 32;
        let ws = 10;
        let inside = GENESIS_TIME + (110 * 32) * 12;
        let past = GENESIS_TIME + (111 * 32) * 12;
        assert!(!outside_weak_subjectivity(finalized_slot, inside, ws));
        assert!(outside_weak_subjectivity(finalized_slot, past, ws));
    }

    #[test]
    fn slot_zero_is_genesis() {
        assert_eq!(current_slot(GENESIS_TIME), 0);
        assert_eq!(current_slot(GENESIS_TIME + 12), 1);
        assert_eq!(current_slot(GENESIS_TIME + 11), 0);
    }

    #[test]
    fn garbage_bootstrap_is_rejected() {
        let err = reset_checkpoint(&[0, 1, 2, 3], GENESIS_TIME, 3532).unwrap_err();
        assert!(err.starts_with("Input error: bootstrap:"), "{err}");
    }

    #[test]
    fn one_chunk_round_trips_its_payload() {
        let payload = b"electra-update".to_vec();
        let mut bytes = Vec::new();
        let chunk_len = (4 + payload.len()) as u64;
        bytes.extend_from_slice(&chunk_len.to_le_bytes());
        bytes.extend_from_slice(&[9, 9, 9, 9]);
        bytes.extend_from_slice(&payload);
        let parsed = parse_update_chunks(&bytes).unwrap();
        assert_eq!(parsed, vec![payload]);
    }

    #[test]
    fn truncated_chunk_is_rejected() {
        let err = parse_update_chunks(&[4, 0, 0, 0, 0, 0, 0, 0, 1, 2]).unwrap_err();
        assert_eq!(err, "Input error: light client update chunk length");
    }

    #[test]
    fn certification_requires_a_ready_checkpoint_and_the_full_price() {
        let unset = certification_cycles(false, true, false, 50, 10, 5).unwrap_err();
        assert_eq!(unset, "Input error: checkpoint is not set");
        let stale = certification_cycles(true, false, true, 50, 10, 5).unwrap_err();
        assert_eq!(
            stale,
            "Input error: checkpoint is outside the weak subjectivity window"
        );
        // Fetch path: the first rejection names the fetch quote plus the signing fee, including
        // when the attached cycles cover the quote alone.
        let short = certification_cycles(true, true, false, 10, 10, 5).unwrap_err();
        assert_eq!(
            short,
            "Input error: certification requires 15 cycles, attached 10"
        );
        assert_eq!(
            certification_cycles(true, true, false, 15, 10, 5).unwrap(),
            15
        );
        // Supplied proofs: only the signing fee, whatever the fetch quote.
        let short = certification_cycles(true, true, true, 4, 10, 5).unwrap_err();
        assert_eq!(
            short,
            "Input error: certification requires 5 cycles, attached 4"
        );
        assert_eq!(certification_cycles(true, true, true, 5, 0, 5).unwrap(), 5);
        // A zero quote fails closed instead of making a fetch or a signature free.
        let free_fetch = certification_cycles(true, true, false, 50, 0, 5).unwrap_err();
        assert_eq!(free_fetch, "System error: certification quote is zero");
        let free_sign = certification_cycles(true, true, true, 50, 0, 0).unwrap_err();
        assert_eq!(free_sign, "System error: certification quote is zero");
    }

    #[test]
    fn signature_cache_keeps_only_the_current_header() {
        let mut cache = SignatureCache::empty();
        let old = [2u8; 32];
        let new = [3u8; 32];
        let sig_len = finality_falcon::SIGNATURE_LEN;
        cache.remember(&old, &old, [1; 32], vec![9; sig_len]);
        cache.remember(&old, &old, [4; 32], vec![8; sig_len]);
        assert_eq!(cache.len(), 2);
        assert_eq!(cache.get(&[1; 32], &old).unwrap(), vec![9; sig_len]);

        cache.remember(&new, &old, [1; 32], vec![7; sig_len]);
        assert_eq!(cache.len(), 0);
        assert!(cache.get(&[1; 32], &old).is_none());
        assert!(cache.get(&[4; 32], &old).is_none());
        assert!(cache.get(&[1; 32], &new).is_none());

        cache.remember(&new, &new, [1; 32], vec![6; sig_len]);
        assert_eq!(cache.len(), 1);
        assert_eq!(cache.get(&[1; 32], &new).unwrap(), vec![6; sig_len]);
        assert!(cache.get(&[4; 32], &new).is_none());
    }

    #[test]
    fn store_json_keeps_the_finalized_slot() {
        let sig_len = finality_falcon::SIGNATURE_LEN;
        let mut store = Store::default();
        store.finalized_header.beacon_mut().slot = 99;
        let persisted = Persisted {
            chain: Chain {
                beacon_api: "https://beacon.example".into(),
                execution_api: "https://execution.example".into(),
                charms: [1; 20],
                implementation: [2; 20],
                proxy_code_hash: [3; 32],
                beam_source_slot: 7,
                ws_period_epochs: 3532,
                vetkd_key_name: finality_falcon::DEFAULT_VETKD_KEY_NAME.into(),
            },
            store: Some(store),
            signatures: {
                let mut cache = SignatureCache::empty();
                cache.remember(&[6; 32], &[6; 32], [5; 32], vec![7; sig_len]);
                cache
            },
        };
        let bytes = serde_json::to_vec(&persisted).unwrap();
        let back: Persisted = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(back.store.unwrap().finalized_header.beacon().slot, 99);
        assert_eq!(back.chain.beam_source_slot, 7);
        assert_eq!(
            back.chain.vetkd_key_name,
            finality_falcon::DEFAULT_VETKD_KEY_NAME
        );
        assert_eq!(back.signatures, persisted.signatures);

        let mut value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        value.as_object_mut().unwrap().remove("signatures");
        value
            .as_object_mut()
            .unwrap()
            .insert("public_key".into(), serde_json::json!(vec![4u8; 32]));
        value
            .get_mut("chain")
            .unwrap()
            .as_object_mut()
            .unwrap()
            .remove("vetkd_key_name");
        let older: Persisted = serde_json::from_value(value).unwrap();
        assert!(older.signatures.is_empty());
        assert_eq!(
            older.chain.vetkd_key_name,
            finality_falcon::DEFAULT_VETKD_KEY_NAME
        );

        let legacy = vec![
            SignatureRecord {
                eth_tx_id: [5; 32],
                header: [6; 32],
                signature: vec![7; sig_len],
            },
            SignatureRecord {
                eth_tx_id: [8; 32],
                header: [9; 32],
                signature: vec![1; sig_len],
            },
        ];
        let mut loaded: SignatureCache =
            serde_json::from_slice(&serde_json::to_vec(&legacy).unwrap()).unwrap();
        assert_eq!(loaded.len(), 0);
        loaded.retain_current(Some([6; 32]));
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded.get(&[5; 32], &[6; 32]).unwrap(), vec![7; sig_len]);
        let kept: Vec<SignatureRecord> =
            serde_json::from_slice(&serde_json::to_vec(&loaded).unwrap()).unwrap();
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].header, [6; 32]);
        assert_eq!(kept[0].eth_tx_id, [5; 32]);
    }
}

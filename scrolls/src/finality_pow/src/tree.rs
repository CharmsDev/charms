//! Unified checkpointed, retarget-validated canonical PoW header-chain engine.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use anyhow::{anyhow, ensure};
use bitcoin::{Transaction, consensus::deserialize};
use candid::{CandidType, Deserialize};

use crate::{
    auxpow::validate_dogecoin_auxpow_wire,
    chain::{ChainSpec, Checkpoint, PowRule},
    compact::decode_compact_target,
    header::{PURE_HEADER_LEN, PureHeader},
    merkle::verify_tx_inclusion,
    retarget::expected_next_target,
    scrypt_pow::scrypt_pow_hash,
    u256::U256,
};

/// Two hours in seconds, used for future header timestamp rejection and tip freshness checks.
pub const TWO_HOURS_SECS: u64 = 2 * 60 * 60;

/// Maximum serialized transaction size accepted by `certify_final` (1 MB).
pub const MAX_TX_BYTES: usize = 1_000_000;

/// Maximum total bytes accepted in a single `submit_headers` batch (1.5 MB).
pub const MAX_BATCH_BYTES: usize = 1_500_000;

/// Validates `submit_headers` batch bounds at the canister boundary before parsing headers.
pub fn check_batch_bounds(
    headers: &[Vec<u8>],
    max_headers: usize,
    max_header_bytes: usize,
) -> anyhow::Result<()> {
    ensure!(
        headers.len() <= max_headers,
        "too many headers in batch: {} > {max_headers}",
        headers.len()
    );
    let mut total_bytes: usize = 0;
    for (idx, wire) in headers.iter().enumerate() {
        ensure!(
            wire.len() >= PURE_HEADER_LEN && wire.len() <= max_header_bytes,
            "header[{idx}] length {} outside [{PURE_HEADER_LEN}, {max_header_bytes}]",
            wire.len()
        );
        total_bytes = total_bytes.saturating_add(wire.len());
        ensure!(
            total_bytes <= MAX_BATCH_BYTES,
            "header batch exceeds {MAX_BATCH_BYTES} bytes"
        );
    }
    Ok(())
}

/// Validates [`FinalityProof`] byte bounds at the canister boundary before accepting cycles.
pub fn check_proof_bounds(proof: &FinalityProof) -> anyhow::Result<()> {
    ensure!(
        proof.tx.len() <= MAX_TX_BYTES,
        "tx exceeds {MAX_TX_BYTES} bytes"
    );
    ensure!(
        proof.block_hash.len() == 32,
        "block_hash must be 32 bytes, got {}",
        proof.block_hash.len()
    );
    ensure!(
        proof.merkle_branch.len() <= crate::merkle::MAX_MERKLE_BRANCH_LEN,
        "merkle_branch exceeds {} hashes",
        crate::merkle::MAX_MERKLE_BRANCH_LEN
    );
    ensure!(
        proof.merkle_branch.iter().all(|h| h.len() == 32),
        "each merkle_branch entry must be 32 bytes"
    );
    Ok(())
}

/// Stored header record inside the canonical header tree (80-byte pure header, height, chainwork).
///
/// AuxPoW payloads are discarded after validation and never persisted here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoredHeader {
    /// Raw 80-byte pure header.
    pub raw: [u8; PURE_HEADER_LEN],
    /// Block height above genesis.
    pub height: u64,
    /// Cumulative chainwork from the checkpoint (`chainwork(H_0) = work(H_0)`).
    pub chainwork: U256,
}

impl StoredHeader {
    /// Parses the stored 80-byte pure header.
    pub fn header(&self) -> PureHeader {
        PureHeader::from_array(self.raw)
    }
}

/// Summary of the current canonical tip returned by `tip` queries.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct TipInfo {
    /// Canonical tip height.
    pub height: u64,
    /// Canonical tip block hash (32 bytes, internal byte order).
    pub hash: Vec<u8>,
    /// Canonical tip header timestamp (Unix seconds).
    pub time: u32,
    /// Cumulative chainwork from the checkpoint (32 bytes, big-endian).
    pub chainwork: Vec<u8>,
}

/// Result returned by `submit_headers`.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct SubmitHeadersResult {
    /// Number of newly accepted headers in the batch (duplicates already in the tree are skipped).
    pub accepted: u32,
    /// Canonical tip height after applying the batch.
    pub tip_height: u64,
    /// Canonical tip block hash (32 bytes, internal byte order) after applying the batch.
    pub tip_hash: Vec<u8>,
}

/// Input to `certify_final` across all PoW finality canisters.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct FinalityProof {
    /// Consensus-encoded raw transaction bytes.
    pub tx: Vec<u8>,
    /// Canonical block hash (32 bytes, internal byte order).
    pub block_hash: Vec<u8>,
    /// Sibling 32-byte Merkle branch hashes from leaf to root (internal byte order).
    pub merkle_branch: Vec<Vec<u8>>,
    /// Zero-based transaction index within the block.
    pub tx_index: u32,
}

/// Falcon-1024 finality certificate returned by `certify_final`.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct FinalityCert {
    /// Height of the finalized canonical block containing the transaction.
    pub block_height: u64,
    /// 1,280-byte hedged Falcon-1024 signature over the chain's finality message digest.
    pub signature: Vec<u8>,
}

/// Verified transaction inclusion and canonical block height ready for Falcon-1024 signing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifiedFinalTx {
    /// Transaction ID (`tx.compute_txid()`) in internal byte order.
    pub txid: [u8; 32],
    /// Canonical height of the finalized block containing `tx`.
    pub block_height: u64,
}

/// Persistence backend for [`HeaderTree`].
pub trait HeaderStore {
    /// Current canonical `(tip_hash, tip_height)`, or `None` if uninitialized.
    fn tip(&self) -> Option<([u8; 32], u64)>;

    /// Sets the canonical `(tip_hash, tip_height)`.
    fn set_tip(&mut self, hash: [u8; 32], height: u64);

    /// Looks up a header by identity hash.
    fn get_header(&self, hash: &[u8; 32]) -> Option<StoredHeader>;

    /// Inserts a validated header by identity hash.
    fn insert_header(&mut self, hash: [u8; 32], record: StoredHeader);

    /// Removes a pruned side-branch header by identity hash.
    fn remove_header(&mut self, hash: &[u8; 32]);

    /// Looks up the canonical block hash at `height`.
    fn get_canonical(&self, height: u64) -> Option<[u8; 32]>;

    /// Sets the canonical block hash at `height`.
    fn set_canonical(&mut self, height: u64, hash: [u8; 32]);

    /// Removes a canonical height entry (used when a heavier shorter fork reorgs `tip`).
    fn remove_canonical(&mut self, height: u64);

    /// Records a non-canonical side-branch block in the height-ordered pruning index.
    fn insert_side_block(&mut self, height: u64, hash: [u8; 32]);

    /// Removes a block from the side-branch pruning index.
    fn remove_side_block(&mut self, height: u64, hash: [u8; 32]);

    /// Returns the lowest height currently present in the side-branch index, in O(1).
    fn first_side_block_height(&self) -> Option<u64>;

    /// Returns all currently indexed side-branch `(height, hash)` entries in ascending height order.
    fn side_blocks_sorted(&self) -> Vec<(u64, [u8; 32])>;
}

/// Pure in-memory [`HeaderStore`] for unit tests and non-canister use.
#[derive(Clone, Debug, Default)]
pub struct InMemoryStore {
    tip: Option<([u8; 32], u64)>,
    headers: HashMap<[u8; 32], StoredHeader>,
    canonical: BTreeMap<u64, [u8; 32]>,
    side_blocks: BTreeSet<(u64, [u8; 32])>,
}

impl InMemoryStore {
    /// Creates an empty in-memory store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of headers currently retained in the store (canonical + unpruned side branches).
    pub fn header_count(&self) -> usize {
        self.headers.len()
    }

    /// Number of non-canonical side-branch headers currently retained in the store.
    pub fn side_block_count(&self) -> usize {
        self.side_blocks.len()
    }
}

impl HeaderStore for InMemoryStore {
    fn tip(&self) -> Option<([u8; 32], u64)> {
        self.tip
    }

    fn set_tip(&mut self, hash: [u8; 32], height: u64) {
        self.tip = Some((hash, height));
    }

    fn get_header(&self, hash: &[u8; 32]) -> Option<StoredHeader> {
        self.headers.get(hash).copied()
    }

    fn insert_header(&mut self, hash: [u8; 32], record: StoredHeader) {
        self.headers.insert(hash, record);
    }

    fn remove_header(&mut self, hash: &[u8; 32]) {
        self.headers.remove(hash);
    }

    fn get_canonical(&self, height: u64) -> Option<[u8; 32]> {
        self.canonical.get(&height).copied()
    }

    fn set_canonical(&mut self, height: u64, hash: [u8; 32]) {
        self.canonical.insert(height, hash);
    }

    fn remove_canonical(&mut self, height: u64) {
        self.canonical.remove(&height);
    }

    fn insert_side_block(&mut self, height: u64, hash: [u8; 32]) {
        self.side_blocks.insert((height, hash));
    }

    fn remove_side_block(&mut self, height: u64, hash: [u8; 32]) {
        self.side_blocks.remove(&(height, hash));
    }

    fn first_side_block_height(&self) -> Option<u64> {
        self.side_blocks.first().map(|(h, _)| *h)
    }

    fn side_blocks_sorted(&self) -> Vec<(u64, [u8; 32])> {
        self.side_blocks.iter().copied().collect()
    }
}

/// Atomic staging overlay so a failed header in `submit_headers` leaves the backing store untouched.
struct StagedDiff {
    tip: ([u8; 32], u64),
    inserted_headers: HashMap<[u8; 32], StoredHeader>,
    removed_headers: HashSet<[u8; 32]>,
    canonical_writes: BTreeMap<u64, Option<[u8; 32]>>,
    side_added: BTreeSet<(u64, [u8; 32])>,
    side_removed: BTreeSet<(u64, [u8; 32])>,
    /// Loaded lazily at most once per batch when pruning actually expires a side block.
    cached_side_blocks: Option<BTreeSet<(u64, [u8; 32])>>,
}

impl StagedDiff {
    fn new(tip: ([u8; 32], u64)) -> Self {
        Self {
            tip,
            inserted_headers: HashMap::new(),
            removed_headers: HashSet::new(),
            canonical_writes: BTreeMap::new(),
            side_added: BTreeSet::new(),
            side_removed: BTreeSet::new(),
            cached_side_blocks: None,
        }
    }

    fn get_header<S: HeaderStore>(&self, base: &S, hash: &[u8; 32]) -> Option<StoredHeader> {
        if self.removed_headers.contains(hash) {
            return None;
        }
        if let Some(record) = self.inserted_headers.get(hash) {
            return Some(*record);
        }
        base.get_header(hash)
    }

    fn insert_header(&mut self, hash: [u8; 32], record: StoredHeader) {
        self.removed_headers.remove(&hash);
        self.inserted_headers.insert(hash, record);
    }

    fn remove_header(&mut self, hash: &[u8; 32]) {
        self.inserted_headers.remove(hash);
        self.removed_headers.insert(*hash);
    }

    fn get_canonical<S: HeaderStore>(&self, base: &S, height: u64) -> Option<[u8; 32]> {
        if let Some(override_val) = self.canonical_writes.get(&height) {
            return *override_val;
        }
        base.get_canonical(height)
    }

    fn set_canonical(&mut self, height: u64, hash: [u8; 32]) {
        self.canonical_writes.insert(height, Some(hash));
    }

    fn remove_canonical(&mut self, height: u64) {
        self.canonical_writes.insert(height, None);
    }

    fn insert_side_block(&mut self, height: u64, hash: [u8; 32]) {
        self.side_removed.remove(&(height, hash));
        self.side_added.insert((height, hash));
        if let Some(set) = &mut self.cached_side_blocks {
            set.insert((height, hash));
        }
    }

    fn remove_side_block(&mut self, height: u64, hash: [u8; 32]) {
        self.side_added.remove(&(height, hash));
        self.side_removed.insert((height, hash));
        if let Some(set) = &mut self.cached_side_blocks {
            set.remove(&(height, hash));
        }
    }

    fn has_stale_side_blocks<S: HeaderStore>(&self, base: &S, cutoff: u64) -> bool {
        if let Some(set) = &self.cached_side_blocks {
            return set.first().is_some_and(|(h, _)| *h < cutoff);
        }
        if self.side_added.first().is_some_and(|(h, _)| *h < cutoff) {
            return true;
        }
        base.first_side_block_height().is_some_and(|h| h < cutoff)
    }

    fn ensure_side_blocks_loaded<S: HeaderStore>(&mut self, base: &S) {
        if self.cached_side_blocks.is_none() {
            let mut set: BTreeSet<(u64, [u8; 32])> =
                base.side_blocks_sorted().into_iter().collect();
            for key in &self.side_removed {
                set.remove(key);
            }
            for key in &self.side_added {
                set.insert(*key);
            }
            self.cached_side_blocks = Some(set);
        }
    }

    fn commit<S: HeaderStore>(self, store: &mut S) {
        for hash in &self.removed_headers {
            store.remove_header(hash);
        }
        for (hash, record) in self.inserted_headers {
            store.insert_header(hash, record);
        }
        for (height, val) in self.canonical_writes {
            match val {
                Some(hash) => store.set_canonical(height, hash),
                None => store.remove_canonical(height),
            }
        }
        for (height, hash) in self.side_removed {
            store.remove_side_block(height, hash);
        }
        for (height, hash) in self.side_added {
            store.insert_side_block(height, hash);
        }
        store.set_tip(self.tip.0, self.tip.1);
    }
}

/// Unified checkpointed, retarget-validated canonical header-chain engine.
pub struct HeaderTree<S: HeaderStore> {
    spec: ChainSpec,
    checkpoint: Checkpoint,
    pow_limit: U256,
    store: S,
}

impl<S: HeaderStore> HeaderTree<S> {
    /// Creates or reopens a [`HeaderTree`] over `store`, seeding the checkpoint `H_0` if `store`
    /// is empty.
    pub fn new(spec: ChainSpec, checkpoint: Checkpoint, mut store: S) -> anyhow::Result<Self> {
        let pow_limit = spec.pow_limit();
        let h0 = PureHeader::from_array(checkpoint.header);
        let h0_hash = h0.block_hash();
        ensure!(
            h0_hash == checkpoint.expected_hash,
            "checkpoint header hash mismatch for {}",
            spec.name
        );
        let h0_target = decode_compact_target(h0.bits, pow_limit)?;
        let h0_work = U256::work_from_target(h0_target)
            .ok_or_else(|| anyhow!("checkpoint target has zero work"))?;

        match store.tip() {
            None => {
                store.insert_header(
                    h0_hash,
                    StoredHeader {
                        raw: checkpoint.header,
                        height: checkpoint.height,
                        chainwork: h0_work,
                    },
                );
                store.set_canonical(checkpoint.height, h0_hash);
                store.set_tip(h0_hash, checkpoint.height);
            }
            Some(_) => {
                ensure!(
                    store.get_canonical(checkpoint.height) == Some(h0_hash),
                    "persisted header store does not match checkpoint for {}",
                    spec.name
                );
            }
        }

        Ok(Self {
            spec,
            checkpoint,
            pow_limit,
            store,
        })
    }

    /// Returns the chain specification.
    pub const fn spec(&self) -> &ChainSpec {
        &self.spec
    }

    /// Returns the root checkpoint.
    pub const fn checkpoint(&self) -> &Checkpoint {
        &self.checkpoint
    }

    /// Borrows the underlying store.
    pub fn store(&self) -> &S {
        &self.store
    }

    /// Returns summary metadata for the current canonical tip.
    pub fn tip_info(&self) -> TipInfo {
        let (tip_hash, tip_height) = self.store.tip().expect("initialized");
        let tip = self.store.get_header(&tip_hash).expect("tip header exists");
        let header = tip.header();
        TipInfo {
            height: tip_height,
            hash: tip_hash.to_vec(),
            time: header.time,
            chainwork: tip.chainwork.to_be_bytes().to_vec(),
        }
    }

    /// Looks up a header by identity hash.
    pub fn get_header(&self, hash: &[u8; 32]) -> Option<StoredHeader> {
        self.store.get_header(hash)
    }

    /// Looks up the canonical block hash at `height`.
    pub fn canonical_hash_at(&self, height: u64) -> Option<[u8; 32]> {
        self.store.get_canonical(height)
    }

    /// Permissionlessly validates and inserts a batch of wire headers in order.
    ///
    /// Already-known headers in the tree are skipped idempotently. If any header in `batch` fails
    /// validation, the entire batch is rejected with zero mutations to the store.
    pub fn submit_headers(
        &mut self,
        batch: &[&[u8]],
        verifier_time: u64,
    ) -> anyhow::Result<SubmitHeadersResult> {
        let initial_tip = self
            .store
            .tip()
            .expect("HeaderTree store must be initialized");
        let mut overlay = StagedDiff::new(initial_tip);
        let mut accepted: u32 = 0;

        for (idx, wire) in batch.iter().enumerate() {
            ensure!(
                wire.len() >= PURE_HEADER_LEN,
                "header[{idx}] shorter than {PURE_HEADER_LEN} bytes"
            );
            if matches!(self.spec.pow_rule, PowRule::Sha256d | PowRule::Scrypt) {
                ensure!(
                    wire.len() == PURE_HEADER_LEN,
                    "header[{idx}] must be exactly {PURE_HEADER_LEN} bytes, got {}",
                    wire.len()
                );
            }

            let pure_preview = PureHeader::from_bytes(&wire[..PURE_HEADER_LEN])?;
            let block_hash = pure_preview.block_hash();

            if overlay.get_header(&self.store, &block_hash).is_some() {
                continue;
            }

            // 1. Parent P exists in T and P.height >= tip.height - MAX_REORG_DEPTH.
            let parent = overlay
                .get_header(&self.store, &pure_preview.prev_blockhash)
                .ok_or_else(|| anyhow!("header[{idx}]: unknown parent header"))?;
            let min_parent_height = overlay
                .tip
                .1
                .saturating_sub(self.spec.finality.max_reorg_depth);
            ensure!(
                parent.height >= min_parent_height,
                "header[{idx}]: parent height {} is deeper than max reorg depth ({min_parent_height})",
                parent.height
            );
            let parent_header = parent.header();

            // 2. Canonical nBits <= powLimit AND B.nBits == ExpectedNextTarget(P, ancestors).
            let target = decode_compact_target(pure_preview.bits, self.pow_limit)
                .map_err(|e| anyhow!("header[{idx}]: {e}"))?;
            let expected_bits = expected_next_target(
                self.spec.retarget_rule,
                self.pow_limit,
                parent.height,
                parent_header.bits,
                parent_header.time,
                |target_height| {
                    self.ancestor_time_on_branch(
                        &overlay,
                        pure_preview.prev_blockhash,
                        parent,
                        target_height,
                    )
                },
            )
            .map_err(|e| anyhow!("header[{idx}]: {e}"))?;
            ensure!(
                pure_preview.bits == expected_bits,
                "header[{idx}]: unexpected nBits {:#010x}, expected {expected_bits:#010x}",
                pure_preview.bits
            );

            // 3. Cheap timestamp bounds before expensive PoW: B.time > MTP_11(P) and <= verifier_time + 2h.
            let mtp = self.mtp_11(&overlay, parent)?;
            ensure!(
                u64::from(pure_preview.time) > u64::from(mtp),
                "header[{idx}]: timestamp {} must exceed MTP(11) {mtp}",
                pure_preview.time
            );
            let max_allowed_time = verifier_time.saturating_add(TWO_HOURS_SECS);
            ensure!(
                u64::from(pure_preview.time) <= max_allowed_time,
                "header[{idx}]: timestamp {} exceeds verifier_time + 2h ({max_allowed_time})",
                pure_preview.time
            );

            // 4. Chain-specific PoW (and full AuxPoW for Dogecoin).
            let pure = match self.spec.pow_rule {
                PowRule::Sha256d => {
                    ensure!(
                        U256::from_le_bytes(block_hash) <= target,
                        "header[{idx}]: SHA-256d PoW misses target"
                    );
                    pure_preview
                }
                PowRule::Scrypt => {
                    let pow_hash = scrypt_pow_hash(&pure_preview.raw);
                    ensure!(
                        U256::from_le_bytes(pow_hash) <= target,
                        "header[{idx}]: Scrypt PoW misses target"
                    );
                    pure_preview
                }
                PowRule::DogecoinAuxPow => validate_dogecoin_auxpow_wire(wire, target)
                    .map_err(|e| anyhow!("header[{idx}]: {e}"))?,
            };

            // 5. Insert the 80-byte pure header with chainwork(B) (AuxPoW payload discarded).
            let block_work = U256::work_from_target(target)
                .ok_or_else(|| anyhow!("header[{idx}]: target work overflow"))?;
            let new_chainwork = parent
                .chainwork
                .checked_add(block_work)
                .ok_or_else(|| anyhow!("header[{idx}]: chainwork overflow"))?;
            let new_height = parent
                .height
                .checked_add(1)
                .ok_or_else(|| anyhow!("header[{idx}]: height overflow"))?;
            let record = StoredHeader {
                raw: pure.raw,
                height: new_height,
                chainwork: new_chainwork,
            };
            overlay.insert_header(block_hash, record);

            // 6. Tip selection (strict `>` keeps incumbent on equal-work ties) and pruning.
            let (cur_tip_hash, cur_tip_height) = overlay.tip;
            let cur_tip = overlay
                .get_header(&self.store, &cur_tip_hash)
                .expect("current tip exists");

            if new_chainwork > cur_tip.chainwork {
                if pure.prev_blockhash == cur_tip_hash {
                    overlay.set_canonical(new_height, block_hash);
                    overlay.tip = (block_hash, new_height);
                } else {
                    self.reorg_canonical(
                        &mut overlay,
                        cur_tip_hash,
                        cur_tip_height,
                        block_hash,
                        new_height,
                    )?;
                }
                self.prune_stale_side_branches(&mut overlay);
            } else {
                overlay.insert_side_block(new_height, block_hash);
            }

            accepted = accepted.saturating_add(1);
        }

        let (tip_hash, tip_height) = overlay.tip;
        overlay.commit(&mut self.store);

        Ok(SubmitHeadersResult {
            accepted,
            tip_height,
            tip_hash: tip_hash.to_vec(),
        })
    }

    /// Verifies freshness, canonical inclusion, hybrid depth + work finality, and Merkle inclusion
    /// of `tx` in `block_hash`, returning `(txid, block_height)` ready for signing.
    pub fn verify_final(
        &self,
        tx: &Transaction,
        block_hash: [u8; 32],
        merkle_branch: &[[u8; 32]],
        tx_index: u32,
        verifier_time: u64,
    ) -> anyhow::Result<VerifiedFinalTx> {
        let (tip_hash, tip_height) = self.store.tip().expect("initialized");
        let tip = self.store.get_header(&tip_hash).expect("tip header exists");
        let tip_header = tip.header();

        // 1. Freshness: tip.time >= verifier_time - 2h.
        let min_tip_time = verifier_time.saturating_sub(TWO_HOURS_SECS);
        ensure!(
            u64::from(tip_header.time) >= min_tip_time,
            "stale header tip: tip.time {} < verifier_time - 2h ({min_tip_time})",
            tip_header.time
        );

        // 2. Canonical block B at height h satisfying both hybrid finality checks.
        let block = self
            .store
            .get_header(&block_hash)
            .ok_or_else(|| anyhow!("unknown block hash"))?;
        ensure!(
            self.store.get_canonical(block.height) == Some(block_hash),
            "block is not on the canonical chain"
        );

        let k = self.spec.finality.k;
        let w = self.spec.finality.w;
        ensure!(
            block.height <= tip_height,
            "block height {} exceeds tip height {tip_height}",
            block.height
        );
        let depth = tip_height
            .checked_sub(block.height)
            .and_then(|d| d.checked_add(1))
            .ok_or_else(|| anyhow!("depth arithmetic overflow"))?;
        ensure!(depth >= k, "insufficient depth: {depth} < required {k}");

        let w_ref = self.reference_block_work(tip_height, k, w)?;
        let required_work = w_ref
            .checked_mul_u64(k)
            .ok_or_else(|| anyhow!("required work overflow"))?;
        let parent_chainwork = if block.height == self.checkpoint.height {
            U256::ZERO
        } else {
            let parent_hash = self
                .store
                .get_canonical(block.height - 1)
                .ok_or_else(|| anyhow!("missing canonical parent header"))?;
            self.store
                .get_header(&parent_hash)
                .ok_or_else(|| anyhow!("missing canonical parent record"))?
                .chainwork
        };
        let accumulated_work = tip
            .chainwork
            .checked_sub(parent_chainwork)
            .ok_or_else(|| anyhow!("chainwork subtraction underflow"))?;
        ensure!(
            accumulated_work >= required_work,
            "insufficient chainwork above block for hybrid finality"
        );

        // 3. Merkle inclusion against stored canonical header merkle_root (with 64-byte leaf guard).
        let block_header = block.header();
        let txid = verify_tx_inclusion(tx, block_header.merkle_root, merkle_branch, tx_index)?;

        Ok(VerifiedFinalTx {
            txid,
            block_height: block.height,
        })
    }

    /// Parses a Candid [`FinalityProof`] and runs [`Self::verify_final`].
    pub fn verify_final_proof(
        &self,
        proof: &FinalityProof,
        verifier_time: u64,
    ) -> anyhow::Result<VerifiedFinalTx> {
        check_proof_bounds(proof)?;
        let tx: Transaction = deserialize(&proof.tx)?;
        let block_hash: [u8; 32] = proof
            .block_hash
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("block_hash must be 32 bytes"))?;
        let branch: Vec<[u8; 32]> = proof
            .merkle_branch
            .iter()
            .map(|h| {
                h.as_slice()
                    .try_into()
                    .map_err(|_| anyhow!("merkle_branch hash must be 32 bytes"))
            })
            .collect::<anyhow::Result<_>>()?;
        self.verify_final(&tx, block_hash, &branch, proof.tx_index, verifier_time)
    }

    /// Computes `w_ref = (chainwork(tip - k) - chainwork(tip - k - W)) / W`, clamped to available
    /// post-checkpoint history (including `H_0`) at bootstrap.
    fn reference_block_work(&self, tip_height: u64, k: u64, w: u64) -> anyhow::Result<U256> {
        let h0 = self.checkpoint.height;
        let hi_height = tip_height.saturating_sub(k).max(h0);
        let hi_hash = self
            .store
            .get_canonical(hi_height)
            .ok_or_else(|| anyhow!("missing canonical header at w_ref upper bound {hi_height}"))?;
        let hi_chainwork = self
            .store
            .get_header(&hi_hash)
            .ok_or_else(|| anyhow!("missing header record at {hi_height}"))?
            .chainwork;

        let lo_exclusive = tip_height.saturating_sub(k).saturating_sub(w);
        let (window_work, window_len) = if lo_exclusive >= h0 {
            let lo_hash = self.store.get_canonical(lo_exclusive).ok_or_else(|| {
                anyhow!("missing canonical header at w_ref lower bound {lo_exclusive}")
            })?;
            let lo_chainwork = self
                .store
                .get_header(&lo_hash)
                .ok_or_else(|| anyhow!("missing header record at {lo_exclusive}"))?
                .chainwork;
            let diff = hi_chainwork
                .checked_sub(lo_chainwork)
                .ok_or_else(|| anyhow!("w_ref chainwork underflow"))?;
            let len = hi_height - lo_exclusive;
            (diff, len)
        } else {
            // Bootstrap clamp: conceptual chainwork(h_0 - 1) == 0, covering blocks h_0..=hi_height.
            let len = hi_height - h0 + 1;
            (hi_chainwork, len)
        };

        ensure!(window_len > 0, "w_ref window length must be positive");
        Ok(window_work.div_u64(window_len))
    }

    fn ancestor_time_on_branch(
        &self,
        overlay: &StagedDiff,
        parent_hash: [u8; 32],
        parent: StoredHeader,
        target_height: u64,
    ) -> anyhow::Result<u32> {
        let h0 = self.checkpoint.height;
        if target_height < h0 {
            ensure!(
                target_height + 1 == h0,
                "pre-checkpoint ancestor lookup at height {target_height} failed: only h0 - 1 ({}) can be served from checkpoint.retarget_ref_time; an earlier height indicates a non-boundary checkpoint or invalid lookup",
                h0.saturating_sub(1),
            );
            return Ok(self.checkpoint.retarget_ref_time);
        }

        ensure!(
            target_height <= parent.height,
            "requested ancestor height {target_height} > parent height {}",
            parent.height
        );
        if target_height == parent.height {
            return Ok(parent.header().time);
        }

        // Walk back from parent until we hit target_height or land on the canonical chain (O(1) jump).
        let mut cur_hash = parent_hash;
        let mut cur = parent;
        while cur.height > target_height {
            if overlay.get_canonical(&self.store, cur.height) == Some(cur_hash) {
                let canon_hash = overlay
                    .get_canonical(&self.store, target_height)
                    .ok_or_else(|| {
                        anyhow!("missing canonical ancestor at height {target_height}")
                    })?;
                let canon = overlay
                    .get_header(&self.store, &canon_hash)
                    .ok_or_else(|| anyhow!("missing header record at height {target_height}"))?;
                return Ok(canon.header().time);
            }
            cur_hash = cur.header().prev_blockhash;
            cur = overlay
                .get_header(&self.store, &cur_hash)
                .ok_or_else(|| anyhow!("missing ancestor header along side branch"))?;
        }
        Ok(cur.header().time)
    }

    fn mtp_11(&self, overlay: &StagedDiff, parent: StoredHeader) -> anyhow::Result<u32> {
        let h0 = self.checkpoint.height;
        let mut times = [0u32; 11];
        let mut count = 0usize;
        let mut cur = parent;

        loop {
            times[count] = cur.header().time;
            count += 1;
            if count == 11 || cur.height == h0 {
                break;
            }
            let prev_hash = cur.header().prev_blockhash;
            cur = overlay
                .get_header(&self.store, &prev_hash)
                .ok_or_else(|| anyhow!("missing ancestor header for MTP(11)"))?;
        }

        // Backfill remaining slots from checkpoint's 11 prior timestamps `[t(h_0 - 11)..=t(h_0 - 1)]`.
        if count < 11 {
            let needed = 11 - count;
            let start = 11 - needed;
            times[count..11].copy_from_slice(&self.checkpoint.prior_timestamps[start..11]);
        }

        times.sort_unstable();
        Ok(times[5])
    }

    fn reorg_canonical(
        &self,
        overlay: &mut StagedDiff,
        old_tip_hash: [u8; 32],
        old_tip_height: u64,
        new_tip_hash: [u8; 32],
        new_tip_height: u64,
    ) -> anyhow::Result<()> {
        // Walk back along the new branch until we reach a block already on the canonical chain (LCA).
        let mut new_branch: Vec<(u64, [u8; 32])> = Vec::new();
        let mut cursor_hash = new_tip_hash;
        let lca_height = loop {
            let rec = overlay
                .get_header(&self.store, &cursor_hash)
                .ok_or_else(|| anyhow!("missing header during reorg"))?;
            if overlay.get_canonical(&self.store, rec.height) == Some(cursor_hash) {
                break rec.height;
            }
            new_branch.push((rec.height, cursor_hash));
            ensure!(
                rec.height > self.checkpoint.height,
                "reorg cannot detach checkpoint header"
            );
            cursor_hash = rec.header().prev_blockhash;
        };

        // Detach old canonical blocks `(lca_height, old_tip_height]` into `side_blocks`.
        let mut h = old_tip_height;
        let mut old_hash = old_tip_hash;
        while h > lca_height {
            overlay.insert_side_block(h, old_hash);
            if h > new_tip_height {
                overlay.remove_canonical(h);
            }
            let rec = overlay
                .get_header(&self.store, &old_hash)
                .ok_or_else(|| anyhow!("missing old canonical header at {h}"))?;
            old_hash = rec.header().prev_blockhash;
            h -= 1;
        }

        // Attach new canonical blocks `(lca_height, new_tip_height]`.
        for (height, hash) in new_branch.into_iter().rev() {
            overlay.remove_side_block(height, hash);
            overlay.set_canonical(height, hash);
        }

        overlay.tip = (new_tip_hash, new_tip_height);
        Ok(())
    }

    fn prune_stale_side_branches(&self, overlay: &mut StagedDiff) {
        let cutoff = overlay
            .tip
            .1
            .saturating_sub(self.spec.finality.max_reorg_depth);
        if !overlay.has_stale_side_blocks(&self.store, cutoff) {
            return;
        }
        overlay.ensure_side_blocks_loaded(&self.store);

        let mut pruned: HashSet<[u8; 32]> = HashSet::new();
        let mut to_remove: Vec<(u64, [u8; 32])> = Vec::new();
        let mut max_pruned_height: Option<u64> = None;

        if let Some(set) = &overlay.cached_side_blocks {
            for &(height, hash) in set {
                if height >= cutoff {
                    let Some(max_h) = max_pruned_height else {
                        break;
                    };
                    if height > max_h.saturating_add(1) {
                        break;
                    }
                }
                let should_prune = if height < cutoff {
                    true
                } else {
                    overlay
                        .get_header(&self.store, &hash)
                        .is_some_and(|rec| pruned.contains(&rec.header().prev_blockhash))
                };
                if should_prune {
                    to_remove.push((height, hash));
                    pruned.insert(hash);
                    max_pruned_height = Some(height);
                }
            }
        }

        for (height, hash) in to_remove {
            overlay.remove_side_block(height, hash);
            overlay.remove_header(&hash);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::{LITECOIN_MAINNET, LITECOIN_MAINNET_CHECKPOINT};

    #[test]
    fn ancestor_time_on_branch_serves_only_h0_minus_1_from_checkpoint_retarget_ref_time() {
        let cp = LITECOIN_MAINNET_CHECKPOINT;
        let tree = HeaderTree::new(LITECOIN_MAINNET, cp, InMemoryStore::new()).unwrap();
        let h0 = cp.height;
        let h0_hash = cp.expected_hash;
        let h0_rec = tree.get_header(&h0_hash).unwrap();
        let overlay = StagedDiff::new((h0_hash, h0));

        assert_eq!(
            tree.ancestor_time_on_branch(&overlay, h0_hash, h0_rec, h0 - 1)
                .unwrap(),
            cp.retarget_ref_time
        );

        for invalid_height in [h0 - 2, 0] {
            let err = tree
                .ancestor_time_on_branch(&overlay, h0_hash, h0_rec, invalid_height)
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("only h0 - 1") && err.contains("checkpoint.retarget_ref_time"),
                "unexpected error for height {invalid_height}: {err}"
            );
            assert!(
                err.contains("non-boundary checkpoint") && err.contains("invalid lookup"),
                "unexpected error for height {invalid_height}: {err}"
            );
        }
    }
}

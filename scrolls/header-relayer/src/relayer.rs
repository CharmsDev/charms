//! Core header relay engine: bounded catch-up batching, two-tier fork/reorg resolution, and
//! read-only status reporting across Bitcoin, Litecoin, and Dogecoin finality canisters.

use anyhow::{anyhow, bail, ensure};
use serde::Serialize;

use crate::candid_types::{SubmitHeadersResult, TipInfo};
use crate::config::{ChainConfig, RelayerConfig, FRESHNESS_WINDOW_SECS, MAX_CANISTER_BATCH_BYTES};
use crate::header::{
    internal_to_rpc_hex, verify_contiguous_chain, wire_block_hash, PURE_HEADER_LEN,
};
use crate::http::{BudgetedHttpClient, HttpClient};
use crate::ic::{FinalityCanister, IcCanisterClient};
use crate::source::{ChainSource, HttpChainSource};

/// Summary of one cron tick across all three configured chains.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct TickReport {
    /// Unix timestamp (seconds) when the tick ran.
    pub now: u64,
    /// Total outbound HTTP subrequests consumed during the tick.
    pub subrequests_used: usize,
    /// Per-chain relay outcomes.
    pub chains: Vec<ChainSyncOutcome>,
}

/// Outcome of relaying a single chain during a cron tick.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct ChainSyncOutcome {
    /// Chain identifier (`bitcoin`, `litecoin`, `dogecoin`).
    pub chain: &'static str,
    /// Whether relaying was enabled for this chain.
    pub enabled: bool,
    /// Outcome state (`disabled`, `up_to_date`, `canister_ahead`, `synced`, `reorg_synced`,
    /// `reorg_in_progress`, `error`).
    pub status: &'static str,
    /// Newly accepted headers across all `submit_headers` calls in this tick.
    pub accepted: u32,
    /// Number of `submit_headers` canister calls sent in this tick.
    pub batches_submitted: usize,
    /// Canister tip height after the tick (when known).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub canister_tip_height: Option<u64>,
    /// Canister tip hash in RPC display hex after the tick (when known).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub canister_tip_hash: Option<String>,
    /// Upstream canonical tip height (when known).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_tip_height: Option<u64>,
    /// Remaining blocks behind the upstream tip after this tick (when known).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remaining_lag: Option<u64>,
    /// Non-empty when a reorg walkback was performed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reorg_ancestor_height: Option<u64>,
    /// Error message when `status == "error"`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Read-only JSON payload served by `GET /health` and `GET /status`.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct StatusReport {
    /// `true` iff every enabled chain was queried without error and is within the 2-hour window.
    pub ok: bool,
    /// Unix timestamp (seconds) when status was collected.
    pub now: u64,
    /// Canister finality freshness window in seconds (`7200`).
    pub freshness_window_secs: u64,
    /// Per-chain status snapshots.
    pub chains: Vec<ChainStatus>,
}

/// Read-only status snapshot for a single chain.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct ChainStatus {
    /// Chain identifier (`bitcoin`, `litecoin`, `dogecoin`).
    pub chain: &'static str,
    /// Whether this chain has a configured canister ID.
    pub enabled: bool,
    /// Configured canister principal text.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub canister_id: Option<String>,
    /// Canister canonical tip height.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub canister_tip_height: Option<u64>,
    /// Canister canonical tip block hash (RPC display hex).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub canister_tip_hash: Option<String>,
    /// Canister canonical tip header timestamp (Unix seconds).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub canister_tip_time: Option<u32>,
    /// Upstream source canonical tip height.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_tip_height: Option<u64>,
    /// Upstream source canonical tip block hash (RPC display hex).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_tip_hash: Option<String>,
    /// Blocks the canister lags behind the upstream tip (`0` if up to date or ahead).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lag_blocks: Option<u64>,
    /// Seconds elapsed since `canister_tip_time`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tip_age_secs: Option<u64>,
    /// `true` iff `tip_age_secs <= FRESHNESS_WINDOW_SECS`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fresh: Option<bool>,
    /// Error encountered while querying canister or upstream source.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Runs one scheduled relay tick across all configured chains under the subrequest budget.
pub async fn run_cron_tick<C: HttpClient>(config: &RelayerConfig, http: &C) -> TickReport {
    let budgeted = BudgetedHttpClient::new(http, config.max_subrequests_per_tick);
    let mut outcomes = Vec::with_capacity(config.chains.len());

    for chain_cfg in &config.chains {
        let Some(canister_id) = chain_cfg.canister_id else {
            outcomes.push(disabled_outcome(chain_cfg));
            continue;
        };
        if let Err(err) = chain_cfg.validate_enabled() {
            outcomes.push(error_outcome(chain_cfg, err.to_string()));
            continue;
        }
        let canister = IcCanisterClient::new(&budgeted, &config.ic_host, canister_id);
        let source = HttpChainSource::new(&budgeted, chain_cfg);
        let outcome =
            match sync_chain(chain_cfg, &canister, &source, config.max_reorg_walkback).await {
                Ok(ok) => ok,
                Err(err) => error_outcome(chain_cfg, err.to_string()),
            };
        outcomes.push(outcome);
    }

    TickReport {
        now: http.now_secs(),
        subrequests_used: budgeted.used(),
        chains: outcomes,
    }
}

/// Collects a read-only tip and freshness snapshot across all configured chains.
pub async fn collect_status<C: HttpClient>(config: &RelayerConfig, http: &C) -> StatusReport {
    let now = http.now_secs();
    let budgeted = BudgetedHttpClient::new(http, config.max_subrequests_per_tick);
    let mut statuses = Vec::with_capacity(config.chains.len());
    let mut all_ok = true;

    for chain_cfg in &config.chains {
        let Some(canister_id) = chain_cfg.canister_id else {
            statuses.push(ChainStatus {
                chain: chain_cfg.chain.as_str(),
                enabled: false,
                canister_id: None,
                canister_tip_height: None,
                canister_tip_hash: None,
                canister_tip_time: None,
                source_tip_height: None,
                source_tip_hash: None,
                lag_blocks: None,
                tip_age_secs: None,
                fresh: None,
                error: None,
            });
            continue;
        };
        if let Err(err) = chain_cfg.validate_enabled() {
            all_ok = false;
            statuses.push(error_status(
                chain_cfg,
                canister_id.to_text(),
                err.to_string(),
            ));
            continue;
        }
        let canister = IcCanisterClient::new(&budgeted, &config.ic_host, canister_id);
        let source = HttpChainSource::new(&budgeted, chain_cfg);
        let status =
            collect_chain_status(chain_cfg, canister_id.to_text(), &canister, &source, now).await;
        if status.error.is_some() || status.fresh != Some(true) {
            all_ok = false;
        }
        statuses.push(status);
    }

    StatusReport {
        ok: all_ok,
        now,
        freshness_window_secs: FRESHNESS_WINDOW_SECS,
        chains: statuses,
    }
}

async fn collect_chain_status<K: FinalityCanister, S: ChainSource>(
    chain_cfg: &ChainConfig,
    canister_id_text: String,
    canister: &K,
    source: &S,
    now: u64,
) -> ChainStatus {
    let tip = match canister.tip().await {
        Ok(t) => t,
        Err(err) => {
            return error_status(
                chain_cfg,
                canister_id_text,
                format!("canister tip query failed: {err}"),
            );
        }
    };
    let src_tip = match source.tip().await {
        Ok(t) => t,
        Err(err) => {
            let age = now.saturating_sub(u64::from(tip.time));
            return ChainStatus {
                chain: chain_cfg.chain.as_str(),
                enabled: true,
                canister_id: Some(canister_id_text),
                canister_tip_height: Some(tip.height),
                canister_tip_hash: Some(internal_to_rpc_hex(&tip.hash)),
                canister_tip_time: Some(tip.time),
                source_tip_height: None,
                source_tip_hash: None,
                lag_blocks: None,
                tip_age_secs: Some(age),
                fresh: Some(age <= FRESHNESS_WINDOW_SECS),
                error: Some(format!("source tip query failed: {err}")),
            };
        }
    };
    let lag_blocks = src_tip.height.saturating_sub(tip.height);
    let tip_age_secs = now.saturating_sub(u64::from(tip.time));
    let fresh = tip_age_secs <= FRESHNESS_WINDOW_SECS;
    ChainStatus {
        chain: chain_cfg.chain.as_str(),
        enabled: true,
        canister_id: Some(canister_id_text),
        canister_tip_height: Some(tip.height),
        canister_tip_hash: Some(internal_to_rpc_hex(&tip.hash)),
        canister_tip_time: Some(tip.time),
        source_tip_height: Some(src_tip.height),
        source_tip_hash: Some(internal_to_rpc_hex(&src_tip.hash)),
        lag_blocks: Some(lag_blocks),
        tip_age_secs: Some(tip_age_secs),
        fresh: Some(fresh),
        error: None,
    }
}

/// Synchronizes one chain by up to `chain_cfg.max_headers_per_tick` headers, handling normal
/// catch-up and forks/reorgs.
pub async fn sync_chain<K: FinalityCanister, S: ChainSource>(
    chain_cfg: &ChainConfig,
    canister: &K,
    source: &S,
    max_reorg_walkback: usize,
) -> anyhow::Result<ChainSyncOutcome> {
    let tip = canister.tip().await?;
    let can_hash = tip_hash_array(&tip)?;
    let can_h = tip.height;

    let src_tip = source.tip().await?;
    let src_h = src_tip.height;

    if can_h == src_h && can_hash == src_tip.hash {
        return Ok(ChainSyncOutcome {
            chain: chain_cfg.chain.as_str(),
            enabled: true,
            status: "up_to_date",
            accepted: 0,
            batches_submitted: 0,
            canister_tip_height: Some(can_h),
            canister_tip_hash: Some(internal_to_rpc_hex(&can_hash)),
            source_tip_height: Some(src_h),
            remaining_lag: Some(0),
            reorg_ancestor_height: None,
            error: None,
        });
    }

    if can_h > src_h {
        return Ok(ChainSyncOutcome {
            chain: chain_cfg.chain.as_str(),
            enabled: true,
            status: "canister_ahead",
            accepted: 0,
            batches_submitted: 0,
            canister_tip_height: Some(can_h),
            canister_tip_hash: Some(internal_to_rpc_hex(&can_hash)),
            source_tip_height: Some(src_h),
            remaining_lag: Some(0),
            reorg_ancestor_height: None,
            error: None,
        });
    }

    let on_canonical_chain = if can_h == src_h {
        false
    } else {
        let hashes = source.canonical_hashes(can_h, can_h).await?;
        let canon_hash = *hashes
            .first()
            .ok_or_else(|| anyhow!("source returned empty hash list for height {can_h}"))?;
        canon_hash == can_hash
    };

    if on_canonical_chain {
        let start_h = can_h.saturating_add(1);
        let end_h = src_h.min(can_h.saturating_add(chain_cfg.max_headers_per_tick as u64));
        let headers = source.headers_in_range(start_h, end_h).await?;
        verify_contiguous_chain(can_hash, &headers)?;
        let submitted = submit_in_batches(chain_cfg, canister, &headers).await?;
        let new_h = submitted.last_result.tip_height;
        let new_hash = internal_to_rpc_hex(&submitted.last_result.tip_hash);
        return Ok(ChainSyncOutcome {
            chain: chain_cfg.chain.as_str(),
            enabled: true,
            status: "synced",
            accepted: submitted.accepted,
            batches_submitted: submitted.batches,
            canister_tip_height: Some(new_h),
            canister_tip_hash: Some(new_hash),
            source_tip_height: Some(src_h),
            remaining_lag: Some(src_h.saturating_sub(new_h)),
            reorg_ancestor_height: None,
            error: None,
        });
    }

    sync_reorg(
        chain_cfg,
        canister,
        source,
        can_h,
        can_hash,
        src_h,
        max_reorg_walkback,
    )
    .await
}

struct ReorgAnchor {
    /// Highest known canonical height already present in the canister's HeaderTree.
    anchor_height: u64,
    /// Block hash of `anchor_height` (internal byte order).
    anchor_hash: [u8; 32],
    /// Accepted headers from any canister probes performed during walkback.
    probe_accepted: u32,
    /// Number of probe `submit_headers` calls sent.
    probe_batches: usize,
    /// Latest `SubmitHeadersResult` from probing (if any probe succeeded).
    last_probe_result: Option<SubmitHeadersResult>,
}

async fn sync_reorg<K: FinalityCanister, S: ChainSource>(
    chain_cfg: &ChainConfig,
    canister: &K,
    source: &S,
    can_h: u64,
    can_hash: [u8; 32],
    src_h: u64,
    max_reorg_walkback: usize,
) -> anyhow::Result<ChainSyncOutcome> {
    let mut anchor =
        match find_lca_via_upstream(source, can_h, can_hash, max_reorg_walkback).await? {
            Some((lca_h, lca_hash)) => ReorgAnchor {
                anchor_height: lca_h,
                anchor_hash: lca_hash,
                probe_accepted: 0,
                probe_batches: 0,
                last_probe_result: None,
            },
            None => {
                find_anchor_via_canister_probes(canister, source, can_h, max_reorg_walkback).await?
            }
        };

    let lca_height = anchor.anchor_height;

    // If the fork is deeper than one tick's submission budget, binary-search `(anchor_height, can_h]`
    // to locate the frontier of any side-branch headers already inserted on an earlier cron tick.
    if can_h.saturating_sub(anchor.anchor_height) >= chain_cfg.max_headers_per_tick as u64 {
        advance_anchor_via_frontier_search(canister, source, &mut anchor, can_h).await?;
    }

    let start_h = anchor.anchor_height.saturating_add(1);
    let remaining_budget = chain_cfg
        .max_headers_per_tick
        .saturating_sub(anchor.probe_accepted as usize);
    let end_h = src_h.min(anchor.anchor_height.saturating_add(remaining_budget as u64));

    let mut total_accepted = anchor.probe_accepted;
    let mut total_batches = anchor.probe_batches;
    let mut last_res = anchor.last_probe_result;

    if remaining_budget > 0 && start_h <= end_h {
        let headers = source.headers_in_range(start_h, end_h).await?;
        verify_contiguous_chain(anchor.anchor_hash, &headers)?;
        let submitted = submit_in_batches(chain_cfg, canister, &headers).await?;
        total_accepted = total_accepted.saturating_add(submitted.accepted);
        total_batches += submitted.batches;
        last_res = Some(submitted.last_result);
    }

    let (final_h, final_hash_bytes) = match last_res {
        Some(res) => (res.tip_height, res.tip_hash),
        None => (can_h, can_hash.to_vec()),
    };
    let switched_branch = final_hash_bytes.as_slice() != can_hash.as_slice();
    let status = if switched_branch {
        "reorg_synced"
    } else {
        "reorg_in_progress"
    };

    Ok(ChainSyncOutcome {
        chain: chain_cfg.chain.as_str(),
        enabled: true,
        status,
        accepted: total_accepted,
        batches_submitted: total_batches,
        canister_tip_height: Some(final_h),
        canister_tip_hash: Some(internal_to_rpc_hex(&final_hash_bytes)),
        source_tip_height: Some(src_h),
        remaining_lag: Some(src_h.saturating_sub(final_h)),
        reorg_ancestor_height: Some(lca_height),
        error: None,
    })
}

/// Maximum block heights fetched per window while walking back along an orphaned fork.
const MAX_LCA_WINDOW: u64 = 10;

/// Tier 1 reorg resolution: walks `prev_blockhash` from the canister's orphaned tip via the
/// upstream node using exponentially growing lookback windows (1, 2, 4, 8, 10...) so shallow
/// reorgs only spend one subrequest while deeper forks stay batched.
async fn find_lca_via_upstream<S: ChainSource>(
    source: &S,
    can_h: u64,
    can_hash: [u8; 32],
    max_reorg_walkback: usize,
) -> anyhow::Result<Option<(u64, [u8; 32])>> {
    if can_h == 0 {
        return Ok(None);
    }
    let Some(first_link) = source.header_link(can_hash).await? else {
        return Ok(None);
    };
    let min_h = can_h.saturating_sub(max_reorg_walkback as u64);

    let mut cur_h = can_h;
    let mut cur_prev = first_link.prev_blockhash;
    let mut window_size = 1u64;
    let mut cached_lo = cur_h;
    let mut cached_hashes: Vec<[u8; 32]> = Vec::new();

    while cur_h > min_h {
        let parent_h = cur_h - 1;
        if parent_h < cached_lo {
            let fetch_hi = parent_h;
            let fetch_lo = parent_h.saturating_sub(window_size - 1).max(min_h);
            cached_hashes = source.canonical_hashes(fetch_lo, fetch_hi).await?;
            ensure!(
                cached_hashes.len() == (fetch_hi - fetch_lo + 1) as usize,
                "upstream canonical_hashes({fetch_lo}..={fetch_hi}) returned {} hashes, expected {}",
                cached_hashes.len(),
                fetch_hi - fetch_lo + 1
            );
            cached_lo = fetch_lo;
            window_size = window_size.saturating_mul(2).min(MAX_LCA_WINDOW);
        }

        let canon_at_parent = cached_hashes[(parent_h - cached_lo) as usize];
        if canon_at_parent == cur_prev {
            return Ok(Some((parent_h, cur_prev)));
        }
        let Some(link) = source.header_link(cur_prev).await? else {
            return Ok(None);
        };
        cur_h = parent_h;
        cur_prev = link.prev_blockhash;
    }

    bail!(
        "reorg fork exceeds max_reorg_walkback ({max_reorg_walkback} blocks below height {can_h})"
    )
}

/// Tier 2 reorg resolution: used when the upstream node has pruned/never seen the canister's
/// orphaned tip. Exponentially probes single canonical headers backwards until one connects to a
/// header already in the canister's HeaderTree.
async fn find_anchor_via_canister_probes<K: FinalityCanister, S: ChainSource>(
    canister: &K,
    source: &S,
    can_h: u64,
    max_reorg_walkback: usize,
) -> anyhow::Result<ReorgAnchor> {
    let steps = exponential_walkback_steps(max_reorg_walkback);

    for (idx, step) in steps.into_iter().enumerate() {
        let probe_h = can_h
            .saturating_sub(step as u64)
            .saturating_add(1)
            .min(can_h);
        let headers = source.headers_in_range(probe_h, probe_h).await?;
        let header = headers
            .into_iter()
            .next()
            .ok_or_else(|| anyhow!("source returned no header at probe height {probe_h}"))?;
        let header_hash = wire_block_hash(&header)?;

        let probe_batches = idx + 1;
        match canister.submit_headers(&[header]).await? {
            Ok(res) => {
                return Ok(ReorgAnchor {
                    anchor_height: probe_h,
                    anchor_hash: header_hash,
                    probe_accepted: res.accepted,
                    probe_batches,
                    last_probe_result: Some(res),
                });
            }
            Err(msg) if is_unknown_parent_error(&msg) => continue,
            Err(msg) => bail!("canister rejected reorg probe at height {probe_h}: {msg}"),
        }
    }

    bail!(
        "could not locate common ancestor within max_reorg_walkback ({max_reorg_walkback} blocks below height {can_h})"
    )
}

/// Binary-searches `(anchor.anchor_height, can_h]` to skip side-branch headers already inserted on
/// prior ticks during a deep multi-tick reorg.
async fn advance_anchor_via_frontier_search<K: FinalityCanister, S: ChainSource>(
    canister: &K,
    source: &S,
    anchor: &mut ReorgAnchor,
    can_h: u64,
) -> anyhow::Result<()> {
    let mut lo = anchor.anchor_height.saturating_add(1);
    let mut hi = can_h;

    while lo <= hi {
        let mid = lo + (hi - lo) / 2;
        let headers = source.headers_in_range(mid, mid).await?;
        let header = headers
            .into_iter()
            .next()
            .ok_or_else(|| anyhow!("source returned no header at frontier height {mid}"))?;
        let header_hash = wire_block_hash(&header)?;

        anchor.probe_batches += 1;
        match canister.submit_headers(&[header]).await? {
            Ok(res) => {
                anchor.probe_accepted = anchor.probe_accepted.saturating_add(res.accepted);
                anchor.anchor_height = mid;
                anchor.anchor_hash = header_hash;
                anchor.last_probe_result = Some(res);
                lo = mid.saturating_add(1);
            }
            Err(msg) if is_unknown_parent_error(&msg) => {
                if mid == 0 {
                    break;
                }
                hi = mid - 1;
            }
            Err(msg) => bail!("canister rejected frontier probe at height {mid}: {msg}"),
        }
    }
    Ok(())
}

/// Generates exponential probe offsets `[1, 2, 4, ..., max_walkback]`.
pub fn exponential_walkback_steps(max_walkback: usize) -> Vec<usize> {
    if max_walkback == 0 {
        return Vec::new();
    }
    let mut steps = Vec::new();
    let mut step = 1usize;
    while step < max_walkback {
        steps.push(step);
        step = step.saturating_mul(2);
    }
    steps.push(max_walkback);
    steps
}

/// Splits `headers` into contiguous slices obeying both header-count and total-byte canister limits.
pub fn plan_header_batches(
    headers: &[Vec<u8>],
    max_headers_per_batch: usize,
    max_batch_bytes: usize,
    max_header_bytes: usize,
) -> anyhow::Result<Vec<&[Vec<u8>]>> {
    ensure!(
        max_headers_per_batch >= 1,
        "max_headers_per_batch must be >= 1"
    );
    ensure!(
        max_batch_bytes >= PURE_HEADER_LEN,
        "max_batch_bytes too small"
    );
    if headers.is_empty() {
        return Ok(Vec::new());
    }

    let mut batches = Vec::new();
    let mut start = 0usize;
    let mut batch_bytes = 0usize;

    for (idx, wire) in headers.iter().enumerate() {
        ensure!(
            wire.len() >= PURE_HEADER_LEN && wire.len() <= max_header_bytes,
            "header[{idx}] length {} outside [{PURE_HEADER_LEN}, {max_header_bytes}]",
            wire.len()
        );
        ensure!(
            wire.len() <= max_batch_bytes,
            "header[{idx}] length {} exceeds max_batch_bytes {max_batch_bytes}",
            wire.len()
        );

        let count_would_exceed = idx - start >= max_headers_per_batch;
        let bytes_would_exceed = batch_bytes.saturating_add(wire.len()) > max_batch_bytes;
        if idx > start && (count_would_exceed || bytes_would_exceed) {
            batches.push(&headers[start..idx]);
            start = idx;
            batch_bytes = 0;
        }
        batch_bytes = batch_bytes.saturating_add(wire.len());
    }

    if start < headers.len() {
        batches.push(&headers[start..]);
    }
    Ok(batches)
}

struct SubmittedBatches {
    accepted: u32,
    batches: usize,
    last_result: SubmitHeadersResult,
}

async fn submit_in_batches<K: FinalityCanister>(
    chain_cfg: &ChainConfig,
    canister: &K,
    headers: &[Vec<u8>],
) -> anyhow::Result<SubmittedBatches> {
    let batches = plan_header_batches(
        headers,
        chain_cfg.chain.canister_max_batch_headers(),
        MAX_CANISTER_BATCH_BYTES,
        chain_cfg.chain.max_wire_header_bytes(),
    )?;
    ensure!(!batches.is_empty(), "cannot submit an empty header batch");

    let mut total_accepted = 0u32;
    let mut last_result = None;
    for batch in &batches {
        let res = canister
            .submit_headers(batch)
            .await?
            .map_err(|msg| anyhow!("canister submit_headers error: {msg}"))?;
        total_accepted = total_accepted.saturating_add(res.accepted);
        last_result = Some(res);
    }

    Ok(SubmittedBatches {
        accepted: total_accepted,
        batches: batches.len(),
        last_result: last_result.unwrap(),
    })
}

fn tip_hash_array(tip: &TipInfo) -> anyhow::Result<[u8; 32]> {
    tip.hash
        .as_slice()
        .try_into()
        .map_err(|_| anyhow!("canister tip hash must be 32 bytes, got {}", tip.hash.len()))
}

fn is_unknown_parent_error(msg: &str) -> bool {
    msg.to_ascii_lowercase().contains("unknown parent")
}

fn disabled_outcome(chain_cfg: &ChainConfig) -> ChainSyncOutcome {
    ChainSyncOutcome {
        chain: chain_cfg.chain.as_str(),
        enabled: false,
        status: "disabled",
        accepted: 0,
        batches_submitted: 0,
        canister_tip_height: None,
        canister_tip_hash: None,
        source_tip_height: None,
        remaining_lag: None,
        reorg_ancestor_height: None,
        error: None,
    }
}

fn error_outcome(chain_cfg: &ChainConfig, error: String) -> ChainSyncOutcome {
    ChainSyncOutcome {
        chain: chain_cfg.chain.as_str(),
        enabled: true,
        status: "error",
        accepted: 0,
        batches_submitted: 0,
        canister_tip_height: None,
        canister_tip_hash: None,
        source_tip_height: None,
        remaining_lag: None,
        reorg_ancestor_height: None,
        error: Some(error),
    }
}

fn error_status(chain_cfg: &ChainConfig, canister_id: String, error: String) -> ChainStatus {
    ChainStatus {
        chain: chain_cfg.chain.as_str(),
        enabled: true,
        canister_id: Some(canister_id),
        canister_tip_height: None,
        canister_tip_hash: None,
        canister_tip_time: None,
        source_tip_height: None,
        source_tip_hash: None,
        lag_blocks: None,
        tip_age_secs: None,
        fresh: None,
        error: Some(error),
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::HashMap;
    use std::future::Future;
    use std::task::{Context, Poll, Waker};

    use candid::Principal;

    use super::*;
    use crate::config::{Chain, SourceKind};
    use crate::header::{encode_pure_header, wire_prev_blockhash, wire_timestamp};
    use crate::http::BoxFuture;
    use crate::source::{HeaderLink, SourceTip};

    fn block_on<F: Future>(future: F) -> F::Output {
        let mut cx = Context::from_waker(Waker::noop());
        match std::pin::pin!(future).poll(&mut cx) {
            Poll::Ready(out) => out,
            Poll::Pending => panic!("mock future returned Pending"),
        }
    }

    #[derive(Clone)]
    struct SyntheticBlock {
        height: u64,
        hash: [u8; 32],
        prev: [u8; 32],
        raw: Vec<u8>,
        time: u32,
    }

    fn build_chain(
        base_height: u64,
        parent_hash: [u8; 32],
        count: usize,
        branch_tag: u32,
        start_time: u32,
    ) -> Vec<SyntheticBlock> {
        let mut out = Vec::with_capacity(count);
        let mut prev = parent_hash;
        for i in 0..count {
            let h = base_height + i as u64;
            let time = start_time + (i as u32) * 600;
            let mut merkle = [0u8; 32];
            merkle[0..8].copy_from_slice(&h.to_le_bytes());
            merkle[8..12].copy_from_slice(&branch_tag.to_le_bytes());
            let raw = encode_pure_header(
                0x2000_0000,
                prev,
                merkle,
                time,
                0x1d00_ffff,
                branch_tag + i as u32,
            );
            let hash = wire_block_hash(&raw).unwrap();
            out.push(SyntheticBlock {
                height: h,
                hash,
                prev,
                raw: raw.to_vec(),
                time,
            });
            prev = hash;
        }
        out
    }

    /// In-memory HeaderTree canister double that enforces parent presence, idempotent duplicates,
    /// and strict-greater height tip selection (proxy for heavier chainwork).
    struct MockCanister {
        state: RefCell<MockCanisterState>,
    }

    struct MockCanisterState {
        headers: HashMap<[u8; 32], (u64, u32)>,
        tip_height: u64,
        tip_hash: [u8; 32],
        tip_time: u32,
        submitted_batches: Vec<usize>,
    }

    impl MockCanister {
        fn new(seed: &[SyntheticBlock]) -> Self {
            let mut headers = HashMap::new();
            for blk in seed {
                headers.insert(blk.hash, (blk.height, blk.time));
            }
            let tip = seed.last().unwrap();
            Self {
                state: RefCell::new(MockCanisterState {
                    headers,
                    tip_height: tip.height,
                    tip_hash: tip.hash,
                    tip_time: tip.time,
                    submitted_batches: Vec::new(),
                }),
            }
        }
    }

    impl FinalityCanister for MockCanister {
        fn tip(&self) -> BoxFuture<'_, anyhow::Result<TipInfo>> {
            let s = self.state.borrow();
            let info = TipInfo {
                height: s.tip_height,
                hash: s.tip_hash.to_vec(),
                time: s.tip_time,
                chainwork: vec![0u8; 32],
            };
            Box::pin(async move { Ok(info) })
        }

        fn submit_headers<'a>(
            &'a self,
            headers: &'a [Vec<u8>],
        ) -> BoxFuture<'a, anyhow::Result<Result<SubmitHeadersResult, String>>> {
            let mut s = self.state.borrow_mut();
            s.submitted_batches.push(headers.len());

            // Stage atomically just like HeaderTree::submit_headers.
            let mut staged = s.headers.clone();
            let mut tip_h = s.tip_height;
            let mut tip_hash = s.tip_hash;
            let mut tip_time = s.tip_time;
            let mut accepted = 0u32;

            for (idx, wire) in headers.iter().enumerate() {
                let hash = wire_block_hash(wire).unwrap();
                if staged.contains_key(&hash) {
                    continue;
                }
                let prev = wire_prev_blockhash(wire).unwrap();
                let Some(&(parent_h, _)) = staged.get(&prev) else {
                    return Box::pin(async move {
                        Ok(Err(format!(
                            "Input error: header[{idx}]: unknown parent header"
                        )))
                    });
                };
                let new_h = parent_h + 1;
                let new_time = wire_timestamp(wire).unwrap();
                staged.insert(hash, (new_h, new_time));
                if new_h > tip_h {
                    tip_h = new_h;
                    tip_hash = hash;
                    tip_time = new_time;
                }
                accepted += 1;
            }

            s.headers = staged;
            s.tip_height = tip_h;
            s.tip_hash = tip_hash;
            s.tip_time = tip_time;

            let res = SubmitHeadersResult {
                accepted,
                tip_height: tip_h,
                tip_hash: tip_hash.to_vec(),
            };
            Box::pin(async move { Ok(Ok(res)) })
        }
    }

    struct MockSource {
        canonical: HashMap<u64, SyntheticBlock>,
        known_orphans: HashMap<[u8; 32], SyntheticBlock>,
        tip_height: u64,
    }

    impl MockSource {
        fn new(canonical_blocks: &[SyntheticBlock], orphans: &[SyntheticBlock]) -> Self {
            let mut canonical = HashMap::new();
            for blk in canonical_blocks {
                canonical.insert(blk.height, blk.clone());
            }
            let mut known_orphans = HashMap::new();
            for blk in orphans {
                known_orphans.insert(blk.hash, blk.clone());
            }
            let tip_height = canonical_blocks.last().unwrap().height;
            Self {
                canonical,
                known_orphans,
                tip_height,
            }
        }
    }

    impl ChainSource for MockSource {
        fn tip(&self) -> BoxFuture<'_, anyhow::Result<SourceTip>> {
            let blk = &self.canonical[&self.tip_height];
            let tip = SourceTip {
                height: blk.height,
                hash: blk.hash,
            };
            Box::pin(async move { Ok(tip) })
        }

        fn canonical_hashes(
            &self,
            start_height: u64,
            end_height: u64,
        ) -> BoxFuture<'_, anyhow::Result<Vec<[u8; 32]>>> {
            let res: anyhow::Result<Vec<[u8; 32]>> = (start_height..=end_height)
                .map(|h| {
                    self.canonical
                        .get(&h)
                        .map(|b| b.hash)
                        .ok_or_else(|| anyhow!("missing canonical height {h}"))
                })
                .collect();
            Box::pin(async move { res })
        }

        fn headers_in_range(
            &self,
            start_height: u64,
            end_height: u64,
        ) -> BoxFuture<'_, anyhow::Result<Vec<Vec<u8>>>> {
            let res: anyhow::Result<Vec<Vec<u8>>> = (start_height..=end_height)
                .map(|h| {
                    self.canonical
                        .get(&h)
                        .map(|b| b.raw.clone())
                        .ok_or_else(|| anyhow!("missing canonical height {h}"))
                })
                .collect();
            Box::pin(async move { res })
        }

        fn header_link(
            &self,
            block_hash: [u8; 32],
        ) -> BoxFuture<'_, anyhow::Result<Option<HeaderLink>>> {
            let found = self
                .known_orphans
                .get(&block_hash)
                .or_else(|| self.canonical.values().find(|b| b.hash == block_hash))
                .map(|b| HeaderLink {
                    hash: b.hash,
                    prev_blockhash: b.prev,
                });
            Box::pin(async move { Ok(found) })
        }
    }

    fn test_chain_config(max_headers_per_tick: usize) -> ChainConfig {
        ChainConfig {
            chain: Chain::Bitcoin,
            canister_id: Some(Principal::from_text("rrkah-fqaaa-aaaaa-aaaaq-cai").unwrap()),
            source_kind: SourceKind::Esplora,
            endpoint: "https://example.invalid".to_string(),
            auth_header: None,
            max_headers_per_tick,
            rpc_block_batch_size: 4,
        }
    }

    #[test]
    fn batch_planner_respects_count_and_byte_bounds() {
        let headers = vec![vec![0u8; 80]; 5];
        let by_count = plan_header_batches(&headers, 2, 10_000, 80).unwrap();
        assert_eq!(by_count.len(), 3);
        assert_eq!(by_count[0].len(), 2);
        assert_eq!(by_count[1].len(), 2);
        assert_eq!(by_count[2].len(), 1);

        let large_headers = vec![vec![0u8; 400]; 5];
        let by_bytes = plan_header_batches(&large_headers, 64, 900, 100_000).unwrap();
        assert_eq!(by_bytes.len(), 3);
        assert_eq!(by_bytes[0].len(), 2);
        assert_eq!(by_bytes[1].len(), 2);
        assert_eq!(by_bytes[2].len(), 1);

        let oversized = vec![vec![0u8; 81]];
        assert!(plan_header_batches(&oversized, 10, 10_000, 80).is_err());
    }

    #[test]
    fn bounded_catchup_advances_across_multiple_ticks() {
        let full = build_chain(100, [0x00; 32], 12, 1, 1_700_000_000);
        let canister = MockCanister::new(&full[..1]); // checkpoint at 100
        let source = MockSource::new(&full, &[]); // tip at 111
        let cfg = test_chain_config(4);

        let tick1 = block_on(sync_chain(&cfg, &canister, &source, 64)).unwrap();
        assert_eq!(tick1.status, "synced");
        assert_eq!(tick1.accepted, 4);
        assert_eq!(tick1.canister_tip_height, Some(104));
        assert_eq!(tick1.remaining_lag, Some(7));

        let tick2 = block_on(sync_chain(&cfg, &canister, &source, 64)).unwrap();
        assert_eq!(tick2.accepted, 4);
        assert_eq!(tick2.canister_tip_height, Some(108));
        assert_eq!(tick2.remaining_lag, Some(3));

        let tick3 = block_on(sync_chain(&cfg, &canister, &source, 64)).unwrap();
        assert_eq!(tick3.accepted, 3);
        assert_eq!(tick3.canister_tip_height, Some(111));
        assert_eq!(tick3.remaining_lag, Some(0));

        let tick4 = block_on(sync_chain(&cfg, &canister, &source, 64)).unwrap();
        assert_eq!(tick4.status, "up_to_date");
        assert_eq!(tick4.accepted, 0);
    }

    #[test]
    fn tier1_reorg_finds_exact_lca_via_upstream_and_switches_tip() {
        let shared = build_chain(100, [0x00; 32], 5, 1, 1_700_000_000); // 100..=104
        let lca = shared.last().unwrap();
        let orphan_fork = build_chain(105, lca.hash, 3, 2, lca.time + 600); // 105..=107
        let canon_fork = build_chain(105, lca.hash, 5, 3, lca.time + 600); // 105..=109

        let mut canister_seed = shared.clone();
        canister_seed.extend(orphan_fork.clone());
        let canister = MockCanister::new(&canister_seed);

        let mut canonical = shared;
        canonical.extend(canon_fork);
        let source = MockSource::new(&canonical, &orphan_fork);
        let cfg = test_chain_config(16);

        let res = block_on(sync_chain(&cfg, &canister, &source, 64)).unwrap();
        assert_eq!(res.status, "reorg_synced");
        assert_eq!(res.reorg_ancestor_height, Some(104));
        assert_eq!(res.accepted, 5);
        assert_eq!(res.canister_tip_height, Some(109));
        assert_eq!(
            res.canister_tip_hash,
            Some(internal_to_rpc_hex(&canonical.last().unwrap().hash))
        );
        // Tier 1 found LCA via upstream with only 1 submit_headers call!
        assert_eq!(res.batches_submitted, 1);
    }

    #[test]
    fn tier2_reorg_falls_back_to_canister_probes_when_upstream_lacks_orphans() {
        let shared = build_chain(100, [0x00; 32], 5, 1, 1_700_000_000); // 100..=104
        let lca = shared.last().unwrap();
        let orphan_fork = build_chain(105, lca.hash, 3, 2, lca.time + 600); // 105..=107
        let canon_fork = build_chain(105, lca.hash, 5, 3, lca.time + 600); // 105..=109

        let mut canister_seed = shared.clone();
        canister_seed.extend(orphan_fork);
        let canister = MockCanister::new(&canister_seed);

        let mut canonical = shared;
        canonical.extend(canon_fork);
        // Upstream has NO knowledge of orphan_fork!
        let source = MockSource::new(&canonical, &[]);
        let cfg = test_chain_config(16);

        let res = block_on(sync_chain(&cfg, &canister, &source, 64)).unwrap();
        assert_eq!(res.status, "reorg_synced");
        assert_eq!(res.canister_tip_height, Some(109));
        assert_eq!(res.accepted, 5);
        assert_eq!(
            res.canister_tip_hash,
            Some(internal_to_rpc_hex(&canonical.last().unwrap().hash))
        );
    }

    #[test]
    fn deep_reorg_deeper_than_tick_limit_converges_across_ticks() {
        let shared = build_chain(100, [0x00; 32], 12, 1, 1_700_000_000); // 100..=111
        let lca = shared.last().unwrap();
        let orphan_fork = build_chain(112, lca.hash, 9, 2, lca.time + 600); // 112..=120
        let canon_fork = build_chain(112, lca.hash, 11, 3, lca.time + 600); // 112..=122

        let mut canister_seed = shared.clone();
        canister_seed.extend(orphan_fork.clone());
        let canister = MockCanister::new(&canister_seed);

        let mut canonical = shared;
        canonical.extend(canon_fork);
        let source = MockSource::new(&canonical, &orphan_fork);
        // Tick cap (4) is smaller than fork depth (9).
        let cfg = test_chain_config(4);

        let tick1 = block_on(sync_chain(&cfg, &canister, &source, 64)).unwrap();
        assert_eq!(tick1.status, "reorg_in_progress");
        assert_eq!(tick1.accepted, 4);

        let tick2 = block_on(sync_chain(&cfg, &canister, &source, 64)).unwrap();
        assert_eq!(tick2.status, "reorg_in_progress");
        assert_eq!(tick2.accepted, 4);

        let tick3 = block_on(sync_chain(&cfg, &canister, &source, 64)).unwrap();
        assert_eq!(tick3.status, "reorg_synced");
        assert_eq!(tick3.accepted, 3);
        assert_eq!(tick3.canister_tip_height, Some(122));
        assert_eq!(
            tick3.canister_tip_hash,
            Some(internal_to_rpc_hex(&canonical.last().unwrap().hash))
        );
    }

    #[test]
    fn cron_tick_skips_unconfigured_chains_with_zero_subrequests() {
        struct PanicHttp;
        impl HttpClient for PanicHttp {
            fn send(
                &self,
                _req: crate::http::HttpRequest,
            ) -> BoxFuture<'_, anyhow::Result<crate::http::HttpResponse>> {
                panic!("disabled chains must not make HTTP requests")
            }
            fn sleep_ms(&self, _millis: u64) -> BoxFuture<'_, ()> {
                Box::pin(async {})
            }
            fn now_secs(&self) -> u64 {
                1_797_840_000
            }
        }

        let cfg = RelayerConfig::from_lookup(|_| None).unwrap();
        let tick = block_on(run_cron_tick(&cfg, &PanicHttp));
        assert_eq!(tick.subrequests_used, 0);
        assert_eq!(tick.chains.len(), 3);
        assert!(tick
            .chains
            .iter()
            .all(|c| !c.enabled && c.status == "disabled"));

        let status = block_on(collect_status(&cfg, &PanicHttp));
        assert!(status.ok);
        assert!(status.chains.iter().all(|c| !c.enabled));
    }

    #[test]
    fn exponential_walkback_covers_exact_limit() {
        assert_eq!(exponential_walkback_steps(1), vec![1]);
        assert_eq!(exponential_walkback_steps(8), vec![1, 2, 4, 8]);
        assert_eq!(exponential_walkback_steps(10), vec![1, 2, 4, 8, 10]);
        assert_eq!(exponential_walkback_steps(64), vec![1, 2, 4, 8, 16, 32, 64]);
    }

    #[test]
    fn status_flags_stale_tip_outside_two_hour_window() {
        let chain = build_chain(100, [0x00; 32], 3, 1, 1_700_000_000);
        let canister = MockCanister::new(&chain[..2]); // tip time = 1_700_000_600
        let source = MockSource::new(&chain, &[]);
        let cfg = test_chain_config(10);

        let fresh = block_on(collect_chain_status(
            &cfg,
            "rrkah-fqaaa-aaaaa-aaaaq-cai".to_string(),
            &canister,
            &source,
            1_700_000_600 + 300,
        ));
        assert_eq!(fresh.lag_blocks, Some(1));
        assert_eq!(fresh.tip_age_secs, Some(300));
        assert_eq!(fresh.fresh, Some(true));

        let stale = block_on(collect_chain_status(
            &cfg,
            "rrkah-fqaaa-aaaaa-aaaaq-cai".to_string(),
            &canister,
            &source,
            1_700_000_600 + FRESHNESS_WINDOW_SECS + 1,
        ));
        assert_eq!(stale.fresh, Some(false));
    }
}

//! Core header relay engine: subrequest-budget-aware catch-up batching, two-tier fork/reorg
//! resolution (including shorter heavier forks and multi-tick deep forks), and read-only status
//! reporting across Bitcoin, Litecoin, and Dogecoin finality canisters.

use anyhow::{anyhow, bail, ensure};
use serde::Serialize;

use crate::candid_types::{SubmitHeadersResult, TipInfo};
use crate::config::{
    ChainConfig, RelayerConfig, SourceKind, FRESHNESS_WINDOW_SECS, MAX_CANISTER_BATCH_BYTES,
};
use crate::header::{
    internal_to_rpc_hex, verify_contiguous_chain, wire_block_hash, PURE_HEADER_LEN,
};
use crate::http::{BudgetedHttpClient, HttpClient};
use crate::ic::{FinalityCanister, IcCanisterClient, MAX_READ_STATE_POLLS};
use crate::source::{ChainSource, HttpChainSource};

/// Maximum block heights fetched per window while walking back along an orphaned fork.
const MAX_LCA_WINDOW: u64 = 10;

/// Subrequests reserved for one `submit_headers` v3 call plus worst-case `read_state` polling.
pub const SUBMIT_AND_POLL_RESERVE: usize = 1 + MAX_READ_STATE_POLLS;

/// Cron tick interval in seconds (`*/5 * * * *`), used to rotate chain priority across ticks.
const CRON_ROTATION_SECS: u64 = 300;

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
    /// `reorg_in_progress`, `budget_exhausted`, `error`).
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

/// Minimum subrequests a chain needs to check both tips, verify canonical linkage, fetch at least
/// one header batch, and submit it with full `read_state` polling headroom (`10` for
/// Esplora/Blockbook, `11` for JSON-RPC).
pub fn min_chain_progress_budget(chain_cfg: &ChainConfig) -> usize {
    3 + single_header_fetch_cost(chain_cfg) + SUBMIT_AND_POLL_RESERVE
}

/// Allocates the subrequest share for `current` from `remaining_budget`, reserving
/// `min_chain_progress_budget` for every later enabled chain so an earlier catch-up chain cannot
/// starve later chains on the same tick.
pub fn allocate_chain_budget(
    remaining_budget: usize,
    current: &ChainConfig,
    later_enabled: &[&ChainConfig],
) -> usize {
    if later_enabled.is_empty() {
        return remaining_budget;
    }
    let later_reserve: usize = later_enabled
        .iter()
        .map(|cfg| min_chain_progress_budget(cfg))
        .sum();
    let current_min = min_chain_progress_budget(current);
    if remaining_budget >= current_min.saturating_add(later_reserve) {
        remaining_budget - later_reserve
    } else {
        remaining_budget
            .checked_div(later_enabled.len() + 1)
            .unwrap_or(0)
    }
}

/// Returns chain indices rotated by the 5-minute cron tick window so every enabled chain takes
/// turns running first and receiving surplus subrequests.
pub fn rotated_chain_indices(now_secs: u64, count: usize) -> Vec<usize> {
    if count == 0 {
        return Vec::new();
    }
    let offset = ((now_secs / CRON_ROTATION_SECS) as usize) % count;
    (0..count).map(|i| (offset + i) % count).collect()
}

/// Runs one scheduled relay tick across all configured chains, reserving each later enabled
/// chain's minimum progress budget and rotating execution order across 5-minute ticks.
pub async fn run_cron_tick<C: HttpClient>(config: &RelayerConfig, http: &C) -> TickReport {
    let now = http.now_secs();
    let budgeted = BudgetedHttpClient::new(http, config.max_subrequests_per_tick);
    let exec_order = rotated_chain_indices(now, config.chains.len());
    let enabled_in_order: Vec<(usize, &ChainConfig)> = exec_order
        .iter()
        .copied()
        .filter_map(|idx| {
            let cfg = &config.chains[idx];
            if cfg.is_enabled() && cfg.validate_enabled().is_ok() {
                Some((idx, cfg))
            } else {
                None
            }
        })
        .collect();

    let mut slots: Vec<Option<ChainSyncOutcome>> = (0..config.chains.len()).map(|_| None).collect();
    for (idx, chain_cfg) in config.chains.iter().enumerate() {
        if !chain_cfg.is_enabled() {
            slots[idx] = Some(disabled_outcome(chain_cfg));
        } else if let Err(err) = chain_cfg.validate_enabled() {
            slots[idx] = Some(error_outcome(chain_cfg, err.to_string()));
        }
    }

    for (pos, &(idx, chain_cfg)) in enabled_in_order.iter().enumerate() {
        let canister_id = chain_cfg
            .canister_id
            .expect("enabled chain has canister_id");
        let later: Vec<&ChainConfig> = enabled_in_order[pos + 1..]
            .iter()
            .map(|&(_, cfg)| cfg)
            .collect();
        let chain_share = allocate_chain_budget(budgeted.remaining(), chain_cfg, &later);
        let chain_http = BudgetedHttpClient::new(&budgeted, chain_share);
        let canister = IcCanisterClient::new(&chain_http, &config.ic_host, canister_id);
        let source = HttpChainSource::new(&chain_http, chain_cfg);
        let outcome = match sync_chain(
            chain_cfg,
            &canister,
            &source,
            config.max_reorg_walkback,
            now,
            &|| chain_http.remaining(),
        )
        .await
        {
            Ok(ok) => ok,
            Err(err) => error_outcome(chain_cfg, err.to_string()),
        };
        slots[idx] = Some(outcome);
    }

    // Pass 2: if any chain is still recovering from a fork or hit its pass-1 cap and other chains
    // left unused global subrequests behind, let the stalled chain borrow the surplus while
    // strictly preserving its remaining per-tick header allowance.
    for &(idx, chain_cfg) in &enabled_in_order {
        let Some(prev_outcome) = slots[idx].as_ref() else {
            continue;
        };
        let Some(retry_cfg) = pass2_chain_config(chain_cfg, prev_outcome, budgeted.remaining())
        else {
            continue;
        };
        let canister_id = retry_cfg
            .canister_id
            .expect("enabled chain has canister_id");
        let extra_http = BudgetedHttpClient::new(&budgeted, budgeted.remaining());
        let canister = IcCanisterClient::new(&extra_http, &config.ic_host, canister_id);
        let source = HttpChainSource::new(&extra_http, &retry_cfg);
        if let Ok(extra) = sync_chain(
            &retry_cfg,
            &canister,
            &source,
            config.max_reorg_walkback,
            now.saturating_add(CRON_ROTATION_SECS),
            &|| extra_http.remaining(),
        )
        .await
        {
            if let Some(prev) = slots[idx].as_mut() {
                prev.accepted = prev.accepted.saturating_add(extra.accepted);
                prev.batches_submitted += extra.batches_submitted;
                prev.status = extra.status;
                if extra.canister_tip_height.is_some() {
                    prev.canister_tip_height = extra.canister_tip_height;
                    prev.canister_tip_hash = extra.canister_tip_hash;
                }
                if extra.remaining_lag.is_some() {
                    prev.remaining_lag = extra.remaining_lag;
                }
                if extra.reorg_ancestor_height.is_some() {
                    prev.reorg_ancestor_height = extra.reorg_ancestor_height;
                }
            }
        }
    }

    TickReport {
        now: http.now_secs(),
        subrequests_used: budgeted.used(),
        chains: slots.into_iter().map(Option::unwrap).collect(),
    }
}

/// Computes the Pass-2 retry config for a chain that finished Pass 1 in `reorg_in_progress` or
/// `budget_exhausted`, subtracting headers already accepted in Pass 1 so the combined passes never
/// exceed `max_headers_per_tick`. Returns `None` once the per-tick header cap is spent or the
/// remaining global subrequest budget cannot fund another batch.
pub fn pass2_chain_config(
    chain_cfg: &ChainConfig,
    pass1: &ChainSyncOutcome,
    remaining_global_budget: usize,
) -> Option<ChainConfig> {
    if !matches!(pass1.status, "reorg_in_progress" | "budget_exhausted") {
        return None;
    }
    let remaining_headers = chain_cfg
        .max_headers_per_tick
        .saturating_sub(pass1.accepted as usize);
    if remaining_headers == 0 || remaining_global_budget < min_chain_progress_budget(chain_cfg) {
        return None;
    }
    let mut retry_cfg = chain_cfg.clone();
    retry_cfg.max_headers_per_tick = remaining_headers;
    Some(retry_cfg)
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

/// Computes how many headers can be fetched and submitted within `remaining_subrequests`,
/// reserving [`SUBMIT_AND_POLL_RESERVE`] subrequests for `submit_headers` and `read_state` polling.
pub fn max_headers_for_subrequest_budget(
    chain_cfg: &ChainConfig,
    remaining_subrequests: usize,
) -> usize {
    let fetch_budget = remaining_subrequests.saturating_sub(SUBMIT_AND_POLL_RESERVE);
    if fetch_budget == 0 {
        return 0;
    }
    let by_source = match chain_cfg.source_kind {
        SourceKind::Blockbook => fetch_budget,
        SourceKind::Esplora => fetch_budget.saturating_mul(10),
        SourceKind::JsonRpc => {
            if fetch_budget < 2 {
                0
            } else if !chain_cfg.chain.requires_auxpow() {
                chain_cfg.max_headers_per_tick
            } else {
                (fetch_budget - 1).saturating_mul(chain_cfg.rpc_block_batch_size.max(1))
            }
        }
    };
    by_source.min(chain_cfg.max_headers_per_tick)
}

fn single_header_fetch_cost(chain_cfg: &ChainConfig) -> usize {
    match chain_cfg.source_kind {
        SourceKind::Esplora | SourceKind::Blockbook => 1,
        SourceKind::JsonRpc => 2,
    }
}

/// Synchronizes one chain by up to `chain_cfg.max_headers_per_tick` headers (further bounded by
/// `remaining_subrequests`), handling normal catch-up, longer forks, and shorter heavier forks.
pub async fn sync_chain<K: FinalityCanister, S: ChainSource>(
    chain_cfg: &ChainConfig,
    canister: &K,
    source: &S,
    max_reorg_walkback: usize,
    now_secs: u64,
    remaining_subrequests: &dyn Fn() -> usize,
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
        return sync_canister_higher_than_source(
            chain_cfg,
            canister,
            source,
            can_h,
            can_hash,
            src_h,
            src_tip.hash,
            max_reorg_walkback,
            now_secs,
            remaining_subrequests,
        )
        .await;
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
        let allowed = max_headers_for_subrequest_budget(chain_cfg, remaining_subrequests());
        if allowed == 0 {
            return Ok(ChainSyncOutcome {
                chain: chain_cfg.chain.as_str(),
                enabled: true,
                status: "budget_exhausted",
                accepted: 0,
                batches_submitted: 0,
                canister_tip_height: Some(can_h),
                canister_tip_hash: Some(internal_to_rpc_hex(&can_hash)),
                source_tip_height: Some(src_h),
                remaining_lag: Some(src_h.saturating_sub(can_h)),
                reorg_ancestor_height: None,
                error: None,
            });
        }
        let start_h = can_h.saturating_add(1);
        let end_h = src_h.min(can_h.saturating_add(allowed as u64));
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
        now_secs,
        remaining_subrequests,
    )
    .await
}

/// Handles `can_h > src_h` without blindly assuming upstream lag: `HeaderTree` selects the tip by
/// cumulative chainwork, so a shorter heavier fork (e.g. under DigiShield) must still be relayed.
#[allow(clippy::too_many_arguments)]
async fn sync_canister_higher_than_source<K: FinalityCanister, S: ChainSource>(
    chain_cfg: &ChainConfig,
    canister: &K,
    source: &S,
    can_h: u64,
    can_hash: [u8; 32],
    src_h: u64,
    src_hash: [u8; 32],
    max_reorg_walkback: usize,
    now_secs: u64,
    remaining_subrequests: &dyn Fn() -> usize,
) -> anyhow::Result<ChainSyncOutcome> {
    if src_h <= chain_cfg.checkpoint_height {
        return Ok(canister_ahead_outcome(chain_cfg, can_h, can_hash, src_h));
    }

    // Step 1: If upstream knows the canister's tip and the height delta fits within walkback,
    // walk down to `src_h` to compare branches without sending a canister write.
    let height_diff = can_h - src_h;
    if height_diff <= max_reorg_walkback as u64 {
        let mut cur_h = can_h;
        let mut cur_hash = can_hash;
        let mut walked_to_src = true;
        while cur_h > src_h {
            if remaining_subrequests()
                <= single_header_fetch_cost(chain_cfg) + SUBMIT_AND_POLL_RESERVE
            {
                walked_to_src = false;
                break;
            }
            match source.header_link(cur_hash).await? {
                Some(link) => {
                    cur_h -= 1;
                    cur_hash = link.prev_blockhash;
                }
                None => {
                    walked_to_src = false;
                    break;
                }
            }
        }
        if walked_to_src {
            if cur_hash == src_hash {
                return Ok(canister_ahead_outcome(chain_cfg, can_h, can_hash, src_h));
            }
            // Proven shorter fork: walk further down from `(src_h, cur_hash)` to locate the LCA.
            let remaining_walkback = max_reorg_walkback.saturating_sub(height_diff as usize);
            let anchor = if remaining_walkback > 0 {
                match find_lca_via_upstream(
                    chain_cfg,
                    source,
                    src_h,
                    cur_hash,
                    remaining_walkback,
                    remaining_subrequests,
                )
                .await?
                {
                    Some((lca_h, lca_hash)) => ReorgAnchor {
                        anchor_height: lca_h,
                        anchor_hash: lca_hash,
                        probe_accepted: 0,
                        probe_batches: 0,
                        last_probe_result: None,
                    },
                    None => match find_anchor_via_canister_probes(
                        chain_cfg,
                        canister,
                        source,
                        src_h,
                        max_reorg_walkback,
                        now_secs,
                        remaining_subrequests,
                    )
                    .await?
                    {
                        Some(a) => a,
                        None => {
                            return Ok(budget_exhausted_reorg_outcome(
                                chain_cfg, can_h, can_hash, src_h,
                            ));
                        }
                    },
                }
            } else {
                match find_anchor_via_canister_probes(
                    chain_cfg,
                    canister,
                    source,
                    src_h,
                    max_reorg_walkback,
                    now_secs,
                    remaining_subrequests,
                )
                .await?
                {
                    Some(a) => a,
                    None => {
                        return Ok(budget_exhausted_reorg_outcome(
                            chain_cfg, can_h, can_hash, src_h,
                        ));
                    }
                }
            };
            return finish_reorg_from_anchor(
                chain_cfg,
                canister,
                source,
                can_h,
                can_hash,
                src_h,
                anchor,
                remaining_subrequests,
            )
            .await;
        }
    }

    // Step 2: Upstream doesn't know `can_hash` (either upstream lags behind the canister on the
    // same chain, or `can_hash` is an unseen orphan fork). Probe `[src_tip_header]` once:
    // - `Ok(accepted == 0)` proves `src_hash` is already stored in HeaderTree (upstream lags).
    // - `Ok(accepted > 0)` attaches a 1-block shorter fork immediately.
    // - `Err(unknown parent)` proves a deeper shorter fork and triggers Tier-2 walkback from `src_h - 1`.
    if remaining_subrequests() < single_header_fetch_cost(chain_cfg) + SUBMIT_AND_POLL_RESERVE {
        return Ok(budget_exhausted_reorg_outcome(
            chain_cfg, can_h, can_hash, src_h,
        ));
    }

    let tip_headers = source.headers_in_range(src_h, src_h).await?;
    let tip_header = tip_headers
        .into_iter()
        .next()
        .ok_or_else(|| anyhow!("source returned no header at tip height {src_h}"))?;
    match canister.submit_headers(&[tip_header]).await? {
        Ok(res) if res.accepted == 0 => {
            Ok(canister_ahead_outcome(chain_cfg, can_h, can_hash, src_h))
        }
        Ok(res) => {
            let switched = res.tip_hash.as_slice() != can_hash.as_slice();
            Ok(ChainSyncOutcome {
                chain: chain_cfg.chain.as_str(),
                enabled: true,
                status: if switched {
                    "reorg_synced"
                } else {
                    "reorg_in_progress"
                },
                accepted: res.accepted,
                batches_submitted: 1,
                canister_tip_height: Some(res.tip_height),
                canister_tip_hash: Some(internal_to_rpc_hex(&res.tip_hash)),
                source_tip_height: Some(src_h),
                remaining_lag: Some(src_h.saturating_sub(res.tip_height)),
                reorg_ancestor_height: Some(src_h.saturating_sub(1)),
                error: None,
            })
        }
        Err(msg) if is_unknown_parent_error(&msg) => {
            let walk_start = src_h.saturating_sub(1);
            let Some(mut anchor) = find_anchor_via_canister_probes(
                chain_cfg,
                canister,
                source,
                walk_start,
                max_reorg_walkback,
                now_secs,
                remaining_subrequests,
            )
            .await?
            else {
                return Ok(budget_exhausted_reorg_outcome(
                    chain_cfg, can_h, can_hash, src_h,
                ));
            };
            anchor.probe_batches += 1;
            finish_reorg_from_anchor(
                chain_cfg,
                canister,
                source,
                can_h,
                can_hash,
                src_h,
                anchor,
                remaining_subrequests,
            )
            .await
        }
        Err(msg) => bail!("canister rejected shorter-fork check at height {src_h}: {msg}"),
    }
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

#[allow(clippy::too_many_arguments)]
async fn sync_reorg<K: FinalityCanister, S: ChainSource>(
    chain_cfg: &ChainConfig,
    canister: &K,
    source: &S,
    can_h: u64,
    can_hash: [u8; 32],
    src_h: u64,
    max_reorg_walkback: usize,
    now_secs: u64,
    remaining_subrequests: &dyn Fn() -> usize,
) -> anyhow::Result<ChainSyncOutcome> {
    let tick_index = now_secs / CRON_ROTATION_SECS;
    // On even ticks try budget-bounded Tier 1 (upstream LCA walk, resolving shallow forks up to 8
    // blocks in 1 tick on Esplora/JSON-RPC). On odd ticks skip straight to Tier 2 so deeper forks
    // (9..=max_reorg_walkback) spend their full share on O(log D) canister probes instead of
    // repeatedly exhausting budget on a truncated linear walk.
    let lca_opt = if tick_index.is_multiple_of(2) {
        find_lca_via_upstream(
            chain_cfg,
            source,
            can_h,
            can_hash,
            max_reorg_walkback,
            remaining_subrequests,
        )
        .await?
    } else {
        None
    };

    let anchor = match lca_opt {
        Some((lca_h, lca_hash)) => ReorgAnchor {
            anchor_height: lca_h,
            anchor_hash: lca_hash,
            probe_accepted: 0,
            probe_batches: 0,
            last_probe_result: None,
        },
        None => match find_anchor_via_canister_probes(
            chain_cfg,
            canister,
            source,
            can_h,
            max_reorg_walkback,
            now_secs,
            remaining_subrequests,
        )
        .await?
        {
            Some(a) => a,
            None => {
                return Ok(budget_exhausted_reorg_outcome(
                    chain_cfg, can_h, can_hash, src_h,
                ));
            }
        },
    };

    finish_reorg_from_anchor(
        chain_cfg,
        canister,
        source,
        can_h,
        can_hash,
        src_h,
        anchor,
        remaining_subrequests,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn finish_reorg_from_anchor<K: FinalityCanister, S: ChainSource>(
    chain_cfg: &ChainConfig,
    canister: &K,
    source: &S,
    can_h: u64,
    can_hash: [u8; 32],
    src_h: u64,
    mut anchor: ReorgAnchor,
    remaining_subrequests: &dyn Fn() -> usize,
) -> anyhow::Result<ChainSyncOutcome> {
    let lca_height = anchor.anchor_height;
    let mut remaining_allowance = chain_cfg
        .max_headers_per_tick
        .saturating_sub(anchor.probe_accepted as usize);

    // Search `(anchor_height, src_h]` (including heights above the old tip) whenever the remaining
    // fork exceeds what one tick can submit, so headers stored on earlier ticks are never repeated.
    let current_batch_cap = remaining_allowance.min(max_headers_for_subrequest_budget(
        chain_cfg,
        remaining_subrequests(),
    ));
    if remaining_allowance > 0
        && src_h.saturating_sub(anchor.anchor_height) > current_batch_cap as u64
    {
        advance_anchor_via_frontier_search(
            chain_cfg,
            canister,
            source,
            &mut anchor,
            src_h,
            &mut remaining_allowance,
            remaining_subrequests,
        )
        .await?;
    }

    let budget_cap = max_headers_for_subrequest_budget(chain_cfg, remaining_subrequests());
    let batch_allowance = remaining_allowance.min(budget_cap);
    let start_h = anchor.anchor_height.saturating_add(1);
    let end_h = src_h.min(anchor.anchor_height.saturating_add(batch_allowance as u64));

    let mut total_accepted = anchor.probe_accepted;
    let mut total_batches = anchor.probe_batches;
    let mut last_res = anchor.last_probe_result;

    if batch_allowance > 0 && start_h <= end_h {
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
    } else if total_accepted == 0 && batch_allowance == 0 && start_h <= src_h {
        "budget_exhausted"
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

/// Tier 1 reorg resolution: walks `prev_blockhash` from the canister's orphaned tip via the
/// upstream node bounded at `checkpoint_height`. Uses 10-block windows on Esplora/JSON-RPC (where
/// 10 hashes cost 1 subrequest) and 1-block lookups on Blockbook, stopping cleanly before spending
/// the `min_batch_cost` reserve so the caller always retains budget to submit from the LCA or fall
/// back to Tier 2.
async fn find_lca_via_upstream<S: ChainSource>(
    chain_cfg: &ChainConfig,
    source: &S,
    walk_start_h: u64,
    walk_start_hash: [u8; 32],
    max_reorg_walkback: usize,
    remaining_subrequests: &dyn Fn() -> usize,
) -> anyhow::Result<Option<(u64, [u8; 32])>> {
    let checkpoint_height = chain_cfg.checkpoint_height;
    if walk_start_h <= checkpoint_height {
        return Ok(None);
    }
    let min_batch_cost = single_header_fetch_cost(chain_cfg) + SUBMIT_AND_POLL_RESERVE;
    if remaining_subrequests() < 1 + min_batch_cost {
        return Ok(None);
    }
    let Some(first_link) = source.header_link(walk_start_hash).await? else {
        return Ok(None);
    };
    let min_h = walk_start_h
        .saturating_sub(max_reorg_walkback as u64)
        .max(checkpoint_height);
    let window_size: u64 = match chain_cfg.source_kind {
        SourceKind::Esplora | SourceKind::JsonRpc => MAX_LCA_WINDOW,
        SourceKind::Blockbook => 1,
    };

    let mut cur_h = walk_start_h;
    let mut cur_prev = first_link.prev_blockhash;
    let mut cached_lo = cur_h;
    let mut cached_hashes: Vec<[u8; 32]> = Vec::new();

    while cur_h > min_h {
        let parent_h = cur_h - 1;
        if parent_h < cached_lo {
            let fetch_hi = parent_h;
            let fetch_lo = parent_h.saturating_sub(window_size - 1).max(min_h);
            let window_cost = match chain_cfg.source_kind {
                SourceKind::Esplora | SourceKind::JsonRpc => 1,
                SourceKind::Blockbook => (fetch_hi - fetch_lo + 1) as usize,
            };
            if remaining_subrequests() < window_cost + min_batch_cost {
                return Ok(None);
            }
            cached_hashes = source.canonical_hashes(fetch_lo, fetch_hi).await?;
            ensure!(
                cached_hashes.len() == (fetch_hi - fetch_lo + 1) as usize,
                "upstream canonical_hashes({fetch_lo}..={fetch_hi}) returned {} hashes, expected {}",
                cached_hashes.len(),
                fetch_hi - fetch_lo + 1
            );
            cached_lo = fetch_lo;
        }

        let canon_at_parent = cached_hashes[(parent_h - cached_lo) as usize];
        if canon_at_parent == cur_prev {
            return Ok(Some((parent_h, cur_prev)));
        }
        if remaining_subrequests() < 1 + min_batch_cost {
            return Ok(None);
        }
        let Some(link) = source.header_link(cur_prev).await? else {
            return Ok(None);
        };
        cur_h = parent_h;
        cur_prev = link.prev_blockhash;
    }

    bail!(
        "reorg fork exceeds max_reorg_walkback ({max_reorg_walkback} blocks below height {walk_start_h})"
    )
}

/// Computes the strictly decreasing sequence of canonical heights to probe during Tier-2 walkback,
/// bounded at `checkpoint_height + 1` so exponential jumps never skip over the checkpoint.
pub fn reorg_probe_heights(
    start_h: u64,
    checkpoint_height: u64,
    max_reorg_walkback: usize,
) -> Vec<u64> {
    let min_attach_h = checkpoint_height.saturating_add(1);
    if start_h < min_attach_h || max_reorg_walkback == 0 {
        return Vec::new();
    }
    let min_probe_h = start_h
        .saturating_sub(max_reorg_walkback as u64)
        .saturating_add(1)
        .max(min_attach_h);

    let mut heights = Vec::new();
    for step in exponential_walkback_steps(max_reorg_walkback) {
        let h = start_h
            .saturating_sub(step as u64)
            .saturating_add(1)
            .max(min_probe_h)
            .min(start_h);
        if heights.last() != Some(&h) {
            heights.push(h);
        }
        if h == min_probe_h {
            break;
        }
    }
    heights
}

/// Tier 2 reorg resolution: used when the upstream node has pruned/never seen the canister's
/// orphaned tip or when Tier 1 cannot fit in the remaining subrequest budget. Exponentially probes
/// single canonical headers backwards (bounded at `checkpoint_height + 1`), rotating the starting
/// probe offset across 5-minute ticks so even under tight per-tick budgets a deep fork attaches
/// within `ceil(log2(max_reorg_walkback))` ticks instead of repeating the same shallow probes.
async fn find_anchor_via_canister_probes<K: FinalityCanister, S: ChainSource>(
    chain_cfg: &ChainConfig,
    canister: &K,
    source: &S,
    walk_start_h: u64,
    max_reorg_walkback: usize,
    now_secs: u64,
    remaining_subrequests: &dyn Fn() -> usize,
) -> anyhow::Result<Option<ReorgAnchor>> {
    let mut probe_heights = reorg_probe_heights(
        walk_start_h,
        chain_cfg.checkpoint_height,
        max_reorg_walkback,
    );
    if probe_heights.is_empty() {
        bail!(
            "could not locate common ancestor within max_reorg_walkback ({max_reorg_walkback} blocks below height {walk_start_h})"
        );
    }
    let rotation = ((now_secs / CRON_ROTATION_SECS / 2) as usize) % probe_heights.len();
    probe_heights.rotate_left(rotation);

    let min_probe_cost = single_header_fetch_cost(chain_cfg) + SUBMIT_AND_POLL_RESERVE;
    let mut budget_limited = false;

    for (idx, probe_h) in probe_heights.into_iter().enumerate() {
        if remaining_subrequests() < min_probe_cost {
            budget_limited = true;
            break;
        }
        let headers = source.headers_in_range(probe_h, probe_h).await?;
        let header = headers
            .into_iter()
            .next()
            .ok_or_else(|| anyhow!("source returned no header at probe height {probe_h}"))?;
        let header_hash = wire_block_hash(&header)?;

        let probe_batches = idx + 1;
        match canister.submit_headers(&[header]).await? {
            Ok(res) => {
                return Ok(Some(ReorgAnchor {
                    anchor_height: probe_h,
                    anchor_hash: header_hash,
                    probe_accepted: res.accepted,
                    probe_batches,
                    last_probe_result: Some(res),
                }));
            }
            Err(msg) if is_unknown_parent_error(&msg) => continue,
            Err(msg) => bail!("canister rejected reorg probe at height {probe_h}: {msg}"),
        }
    }

    if budget_limited {
        return Ok(None);
    }

    bail!(
        "could not locate common ancestor within max_reorg_walkback ({max_reorg_walkback} blocks below height {walk_start_h})"
    )
}

/// Binary-searches `(anchor.anchor_height, search_hi]` to skip side-branch headers already
/// inserted on prior ticks during a multi-tick reorg. Stops immediately once a newly accepted
/// header is found (exact frontier), `remaining_allowance` is spent, or remaining subrequests
/// would drop below what is needed to still submit a fallback batch from `anchor`.
async fn advance_anchor_via_frontier_search<K: FinalityCanister, S: ChainSource>(
    chain_cfg: &ChainConfig,
    canister: &K,
    source: &S,
    anchor: &mut ReorgAnchor,
    search_hi: u64,
    remaining_allowance: &mut usize,
    remaining_subrequests: &dyn Fn() -> usize,
) -> anyhow::Result<()> {
    let mut lo = anchor.anchor_height.saturating_add(1);
    let mut hi = search_hi;
    let probe_worst_cost = single_header_fetch_cost(chain_cfg) + SUBMIT_AND_POLL_RESERVE;
    let min_batch_cost = single_header_fetch_cost(chain_cfg) + SUBMIT_AND_POLL_RESERVE;
    let min_budget_to_probe = probe_worst_cost.saturating_add(min_batch_cost);

    while lo <= hi && *remaining_allowance > 0 {
        if remaining_subrequests() < min_budget_to_probe {
            break;
        }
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
                *remaining_allowance = remaining_allowance.saturating_sub(res.accepted as usize);
                anchor.anchor_height = mid;
                anchor.anchor_hash = header_hash;
                let newly_accepted = res.accepted > 0;
                anchor.last_probe_result = Some(res);
                if newly_accepted {
                    // `mid` was not stored before this probe, so `mid + 1` cannot already exist
                    // in HeaderTree. Stop here so probes never exceed `max_headers_per_tick`.
                    break;
                }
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

fn canister_ahead_outcome(
    chain_cfg: &ChainConfig,
    can_h: u64,
    can_hash: [u8; 32],
    src_h: u64,
) -> ChainSyncOutcome {
    ChainSyncOutcome {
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
    }
}

fn budget_exhausted_reorg_outcome(
    chain_cfg: &ChainConfig,
    can_h: u64,
    can_hash: [u8; 32],
    src_h: u64,
) -> ChainSyncOutcome {
    ChainSyncOutcome {
        chain: chain_cfg.chain.as_str(),
        enabled: true,
        status: "budget_exhausted",
        accepted: 0,
        batches_submitted: 0,
        canister_tip_height: Some(can_h),
        canister_tip_hash: Some(internal_to_rpc_hex(&can_hash)),
        source_tip_height: Some(src_h),
        remaining_lag: Some(src_h.saturating_sub(can_h)),
        reorg_ancestor_height: None,
        error: None,
    }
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
    use std::cell::{Cell, RefCell};
    use std::collections::HashMap;
    use std::future::Future;
    use std::rc::Rc;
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
        work: u64,
    }

    fn build_chain_with_work(
        base_height: u64,
        parent_hash: [u8; 32],
        count: usize,
        branch_tag: u32,
        start_time: u32,
        work_per_block: u64,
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
                work_per_block as u32,
                branch_tag + i as u32,
            );
            let hash = wire_block_hash(&raw).unwrap();
            out.push(SyntheticBlock {
                height: h,
                hash,
                prev,
                raw: raw.to_vec(),
                time,
                work: work_per_block,
            });
            prev = hash;
        }
        out
    }

    fn build_chain(
        base_height: u64,
        parent_hash: [u8; 32],
        count: usize,
        branch_tag: u32,
        start_time: u32,
    ) -> Vec<SyntheticBlock> {
        build_chain_with_work(base_height, parent_hash, count, branch_tag, start_time, 10)
    }

    /// In-memory HeaderTree canister double enforcing parent presence, idempotent duplicates,
    /// and strict-greater cumulative chainwork tip selection.
    struct MockCanister {
        state: RefCell<MockCanisterState>,
    }

    struct MockCanisterState {
        headers: HashMap<[u8; 32], (u64, u32, u64)>,
        tip_height: u64,
        tip_hash: [u8; 32],
        tip_time: u32,
        tip_work: u64,
        submitted_batches: Vec<usize>,
    }

    impl MockCanister {
        fn new(seed: &[SyntheticBlock]) -> Self {
            let mut headers = HashMap::new();
            let mut cum_work = 0u64;
            for blk in seed {
                cum_work += blk.work;
                headers.insert(blk.hash, (blk.height, blk.time, cum_work));
            }
            let tip = seed.last().unwrap();
            Self {
                state: RefCell::new(MockCanisterState {
                    headers,
                    tip_height: tip.height,
                    tip_hash: tip.hash,
                    tip_time: tip.time,
                    tip_work: cum_work,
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
                chainwork: s.tip_work.to_be_bytes().to_vec(),
            };
            Box::pin(async move { Ok(info) })
        }

        fn submit_headers<'a>(
            &'a self,
            headers: &'a [Vec<u8>],
        ) -> BoxFuture<'a, anyhow::Result<Result<SubmitHeadersResult, String>>> {
            let mut s = self.state.borrow_mut();
            s.submitted_batches.push(headers.len());

            let mut staged = s.headers.clone();
            let mut tip_h = s.tip_height;
            let mut tip_hash = s.tip_hash;
            let mut tip_time = s.tip_time;
            let mut tip_work = s.tip_work;
            let mut accepted = 0u32;

            for (idx, wire) in headers.iter().enumerate() {
                let hash = wire_block_hash(wire).unwrap();
                if staged.contains_key(&hash) {
                    continue;
                }
                let prev = wire_prev_blockhash(wire).unwrap();
                let Some(&(parent_h, _, parent_work)) = staged.get(&prev) else {
                    return Box::pin(async move {
                        Ok(Err(format!(
                            "Input error: header[{idx}]: unknown parent header"
                        )))
                    });
                };
                let new_h = parent_h + 1;
                let new_time = wire_timestamp(wire).unwrap();
                let block_work = u64::from(u32::from_le_bytes(wire[72..76].try_into().unwrap()));
                let new_work = parent_work + block_work;
                staged.insert(hash, (new_h, new_time, new_work));
                if new_work > tip_work {
                    tip_h = new_h;
                    tip_hash = hash;
                    tip_time = new_time;
                    tip_work = new_work;
                }
                accepted += 1;
            }

            s.headers = staged;
            s.tip_height = tip_h;
            s.tip_hash = tip_hash;
            s.tip_time = tip_time;
            s.tip_work = tip_work;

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
        budget_left: Option<Cell<usize>>,
        cost_per_header: usize,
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
                budget_left: None,
                cost_per_header: 0,
            }
        }

        fn with_budget(mut self, total_budget: usize, cost_per_header: usize) -> Self {
            self.budget_left = Some(Cell::new(total_budget));
            self.cost_per_header = cost_per_header;
            self
        }

        fn consume(&self, n: usize) -> anyhow::Result<()> {
            if let Some(cell) = &self.budget_left {
                let left = cell.get();
                ensure!(left >= n, "subrequest budget exhausted ({left} < {n})");
                cell.set(left - n);
            }
            Ok(())
        }

        fn remaining(&self) -> usize {
            self.budget_left.as_ref().map_or(1_000, Cell::get)
        }
    }

    impl ChainSource for MockSource {
        fn tip(&self) -> BoxFuture<'_, anyhow::Result<SourceTip>> {
            let res = self.consume(1).map(|()| {
                let blk = &self.canonical[&self.tip_height];
                SourceTip {
                    height: blk.height,
                    hash: blk.hash,
                }
            });
            Box::pin(async move { res })
        }

        fn canonical_hashes(
            &self,
            start_height: u64,
            end_height: u64,
        ) -> BoxFuture<'_, anyhow::Result<Vec<[u8; 32]>>> {
            let count = (end_height.saturating_sub(start_height) + 1) as usize;
            let res: anyhow::Result<Vec<[u8; 32]>> = self.consume(count.min(1)).and_then(|()| {
                (start_height..=end_height)
                    .map(|h| {
                        self.canonical
                            .get(&h)
                            .map(|b| b.hash)
                            .ok_or_else(|| anyhow!("missing canonical height {h}"))
                    })
                    .collect()
            });
            Box::pin(async move { res })
        }

        fn headers_in_range(
            &self,
            start_height: u64,
            end_height: u64,
        ) -> BoxFuture<'_, anyhow::Result<Vec<Vec<u8>>>> {
            let count = (end_height.saturating_sub(start_height) + 1) as usize;
            let cost = if self.cost_per_header > 0 {
                count * self.cost_per_header
            } else {
                1
            };
            let res: anyhow::Result<Vec<Vec<u8>>> = self.consume(cost).and_then(|()| {
                (start_height..=end_height)
                    .map(|h| {
                        self.canonical
                            .get(&h)
                            .map(|b| b.raw.clone())
                            .ok_or_else(|| anyhow!("missing canonical height {h}"))
                    })
                    .collect()
            });
            Box::pin(async move { res })
        }

        fn header_link(
            &self,
            block_hash: [u8; 32],
        ) -> BoxFuture<'_, anyhow::Result<Option<HeaderLink>>> {
            let res = self.consume(1).map(|()| {
                self.known_orphans
                    .get(&block_hash)
                    .or_else(|| self.canonical.values().find(|b| b.hash == block_hash))
                    .map(|b| HeaderLink {
                        hash: b.hash,
                        prev_blockhash: b.prev,
                    })
            });
            Box::pin(async move { res })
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
            checkpoint_height: 100,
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
    fn blockbook_catchup_sizes_batch_to_remaining_subrequest_budget() {
        let full = build_chain(100, [0x00; 32], 50, 1, 1_700_000_000);
        let canister = MockCanister::new(&full[..1]);
        let source = MockSource::new(&full, &[]).with_budget(39, 1);
        let mut cfg = test_chain_config(40);
        cfg.source_kind = SourceKind::Blockbook;

        let tick1 = block_on(sync_chain(&cfg, &canister, &source, 64, 0, &|| {
            source.remaining()
        }))
        .unwrap();
        assert_eq!(tick1.status, "synced");
        assert_eq!(tick1.accepted, 31);
        assert_eq!(tick1.canister_tip_height, Some(131));
        assert!(source.remaining() >= SUBMIT_AND_POLL_RESERVE);

        let source2 = MockSource::new(&full, &[]).with_budget(39, 1);
        let tick2 = block_on(sync_chain(&cfg, &canister, &source2, 64, 0, &|| {
            source2.remaining()
        }))
        .unwrap();
        assert_eq!(tick2.status, "synced");
        assert_eq!(tick2.accepted, 18);
        assert_eq!(tick2.canister_tip_height, Some(149));
        assert_eq!(tick2.remaining_lag, Some(0));
    }

    #[test]
    fn tier2_probes_clamp_at_checkpoint_plus_one_and_never_skip_checkpoint() {
        assert_eq!(reorg_probe_heights(105, 100, 64), vec![105, 104, 102, 101]);

        let checkpoint = build_chain(100, [0x00; 32], 1, 1, 1_700_000_000);
        let cp = &checkpoint[0];
        let orphan_fork = build_chain(101, cp.hash, 5, 2, cp.time + 600);
        let canon_fork = build_chain(101, cp.hash, 6, 3, cp.time + 600);

        let mut canister_seed = checkpoint.clone();
        canister_seed.extend(orphan_fork);
        let canister = MockCanister::new(&canister_seed);

        let mut canonical = checkpoint;
        canonical.extend(canon_fork);
        let source = MockSource::new(&canonical, &[]);
        let cfg = test_chain_config(16);

        let res = block_on(sync_chain(&cfg, &canister, &source, 64, 0, &|| 1_000)).unwrap();
        assert_eq!(res.status, "reorg_synced");
        assert_eq!(res.canister_tip_height, Some(106));
        assert_eq!(
            res.canister_tip_hash,
            Some(internal_to_rpc_hex(&canonical.last().unwrap().hash))
        );
    }

    #[test]
    fn shorter_heavier_fork_is_relayed_while_true_upstream_lag_stays_canister_ahead() {
        let shared = build_chain_with_work(100, [0x00; 32], 1, 1, 1_700_000_000, 10);
        let lca = &shared[0];
        let long_weak = build_chain_with_work(101, lca.hash, 5, 2, lca.time + 600, 10);
        let short_heavy = build_chain_with_work(101, lca.hash, 3, 3, lca.time + 600, 30);

        let mut canister_seed = shared.clone();
        canister_seed.extend(long_weak.clone());
        let canister1 = MockCanister::new(&canister_seed);
        let mut canonical = shared.clone();
        canonical.extend(short_heavy.clone());
        let source_with_orphans = MockSource::new(&canonical, &long_weak);
        let cfg = test_chain_config(16);

        let res1 = block_on(sync_chain(
            &cfg,
            &canister1,
            &source_with_orphans,
            64,
            0,
            &|| 1_000,
        ))
        .unwrap();
        assert_eq!(res1.status, "reorg_synced");
        assert_eq!(res1.canister_tip_height, Some(103));
        assert_eq!(
            res1.canister_tip_hash,
            Some(internal_to_rpc_hex(&canonical.last().unwrap().hash))
        );

        let canister2 = MockCanister::new(&canister_seed);
        let source_no_orphans = MockSource::new(&canonical, &[]);
        let res2 = block_on(sync_chain(
            &cfg,
            &canister2,
            &source_no_orphans,
            64,
            0,
            &|| 1_000,
        ))
        .unwrap();
        assert_eq!(res2.status, "reorg_synced");
        assert_eq!(res2.canister_tip_height, Some(103));
        assert_eq!(
            res2.canister_tip_hash,
            Some(internal_to_rpc_hex(&canonical.last().unwrap().hash))
        );

        let same_chain = build_chain(100, [0x00; 32], 6, 4, 1_700_000_000);
        let canister3 = MockCanister::new(&same_chain);
        let lagging_source = MockSource::new(&same_chain[..4], &[]);
        let res3 = block_on(sync_chain(
            &cfg,
            &canister3,
            &lagging_source,
            64,
            0,
            &|| 1_000,
        ))
        .unwrap();
        assert_eq!(res3.status, "canister_ahead");
        assert_eq!(res3.accepted, 0);
    }

    #[test]
    fn unfinished_fork_above_old_tip_advances_instead_of_repeating_stored_headers() {
        let shared = build_chain_with_work(100, [0x00; 32], 1, 1, 1_700_000_000, 10);
        let lca = &shared[0];
        let old_heavy = build_chain_with_work(101, lca.hash, 3, 2, lca.time + 600, 30);
        let new_lighter = build_chain_with_work(101, lca.hash, 8, 3, lca.time + 600, 15);

        let mut canister_seed = shared.clone();
        canister_seed.extend(old_heavy.clone());
        let canister = MockCanister::new(&canister_seed);

        let mut canonical = shared;
        canonical.extend(new_lighter);
        let source = MockSource::new(&canonical, &old_heavy);
        let cfg = test_chain_config(4);

        let tick1 = block_on(sync_chain(&cfg, &canister, &source, 64, 0, &|| 1_000)).unwrap();
        assert_eq!(tick1.status, "reorg_in_progress");
        assert_eq!(tick1.accepted, 4);
        assert_eq!(tick1.canister_tip_height, Some(103));

        let tick2 = block_on(sync_chain(&cfg, &canister, &source, 64, 0, &|| 1_000)).unwrap();
        assert_eq!(tick2.status, "reorg_synced");
        assert_eq!(tick2.accepted, 4);
        assert_eq!(tick2.canister_tip_height, Some(108));
        assert_eq!(
            tick2.canister_tip_hash,
            Some(internal_to_rpc_hex(&canonical.last().unwrap().hash))
        );
    }

    #[test]
    fn frontier_search_never_exceeds_max_headers_per_tick_even_with_cap_one() {
        let shared = build_chain(100, [0x00; 32], 12, 1, 1_700_000_000);
        let lca = shared.last().unwrap();
        let old_fork = build_chain(112, lca.hash, 9, 2, lca.time + 600);
        let new_fork = build_chain(112, lca.hash, 11, 3, lca.time + 600);

        let mut canister_seed = shared.clone();
        canister_seed.extend(old_fork.clone());
        let canister = MockCanister::new(&canister_seed);
        let preseed: Vec<Vec<u8>> = new_fork[..4].iter().map(|b| b.raw.clone()).collect();
        let pre = block_on(canister.submit_headers(&preseed))
            .unwrap()
            .unwrap();
        assert_eq!(pre.accepted, 4);

        let mut canonical = shared;
        canonical.extend(new_fork);
        let source = MockSource::new(&canonical, &old_fork);
        let cfg = test_chain_config(1);

        let tick = block_on(sync_chain(&cfg, &canister, &source, 64, 0, &|| 1_000)).unwrap();
        assert_eq!(tick.status, "reorg_in_progress");
        assert_eq!(tick.accepted, 1);
    }

    #[test]
    fn bounded_catchup_advances_across_multiple_ticks() {
        let full = build_chain(100, [0x00; 32], 12, 1, 1_700_000_000);
        let canister = MockCanister::new(&full[..1]);
        let source = MockSource::new(&full, &[]);
        let cfg = test_chain_config(4);

        let tick1 = block_on(sync_chain(&cfg, &canister, &source, 64, 0, &|| 1_000)).unwrap();
        assert_eq!(tick1.status, "synced");
        assert_eq!(tick1.accepted, 4);
        assert_eq!(tick1.canister_tip_height, Some(104));
        assert_eq!(tick1.remaining_lag, Some(7));

        let tick2 = block_on(sync_chain(&cfg, &canister, &source, 64, 0, &|| 1_000)).unwrap();
        assert_eq!(tick2.accepted, 4);
        assert_eq!(tick2.canister_tip_height, Some(108));
        assert_eq!(tick2.remaining_lag, Some(3));

        let tick3 = block_on(sync_chain(&cfg, &canister, &source, 64, 0, &|| 1_000)).unwrap();
        assert_eq!(tick3.accepted, 3);
        assert_eq!(tick3.canister_tip_height, Some(111));
        assert_eq!(tick3.remaining_lag, Some(0));

        let tick4 = block_on(sync_chain(&cfg, &canister, &source, 64, 0, &|| 1_000)).unwrap();
        assert_eq!(tick4.status, "up_to_date");
        assert_eq!(tick4.accepted, 0);
    }

    #[test]
    fn tier1_reorg_finds_exact_lca_via_upstream_and_switches_tip() {
        let shared = build_chain(100, [0x00; 32], 5, 1, 1_700_000_000);
        let lca = shared.last().unwrap();
        let orphan_fork = build_chain(105, lca.hash, 3, 2, lca.time + 600);
        let canon_fork = build_chain(105, lca.hash, 5, 3, lca.time + 600);

        let mut canister_seed = shared.clone();
        canister_seed.extend(orphan_fork.clone());
        let canister = MockCanister::new(&canister_seed);

        let mut canonical = shared;
        canonical.extend(canon_fork);
        let source = MockSource::new(&canonical, &orphan_fork);
        let cfg = test_chain_config(16);

        let res = block_on(sync_chain(&cfg, &canister, &source, 64, 0, &|| 1_000)).unwrap();
        assert_eq!(res.status, "reorg_synced");
        assert_eq!(res.reorg_ancestor_height, Some(104));
        assert_eq!(res.accepted, 5);
        assert_eq!(res.canister_tip_height, Some(109));
        assert_eq!(
            res.canister_tip_hash,
            Some(internal_to_rpc_hex(&canonical.last().unwrap().hash))
        );
        assert_eq!(res.batches_submitted, 1);
    }

    #[test]
    fn tier2_reorg_falls_back_to_canister_probes_when_upstream_lacks_orphans() {
        let shared = build_chain(100, [0x00; 32], 5, 1, 1_700_000_000);
        let lca = shared.last().unwrap();
        let orphan_fork = build_chain(105, lca.hash, 3, 2, lca.time + 600);
        let canon_fork = build_chain(105, lca.hash, 5, 3, lca.time + 600);

        let mut canister_seed = shared.clone();
        canister_seed.extend(orphan_fork);
        let canister = MockCanister::new(&canister_seed);

        let mut canonical = shared;
        canonical.extend(canon_fork);
        let source = MockSource::new(&canonical, &[]);
        let cfg = test_chain_config(16);

        let res = block_on(sync_chain(&cfg, &canister, &source, 64, 0, &|| 1_000)).unwrap();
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
        let shared = build_chain(100, [0x00; 32], 12, 1, 1_700_000_000);
        let lca = shared.last().unwrap();
        let orphan_fork = build_chain(112, lca.hash, 9, 2, lca.time + 600);
        let canon_fork = build_chain(112, lca.hash, 11, 3, lca.time + 600);

        let mut canister_seed = shared.clone();
        canister_seed.extend(orphan_fork.clone());
        let canister = MockCanister::new(&canister_seed);

        let mut canonical = shared;
        canonical.extend(canon_fork);
        let source = MockSource::new(&canonical, &orphan_fork);
        let cfg = test_chain_config(4);

        let tick1 = block_on(sync_chain(&cfg, &canister, &source, 64, 0, &|| 1_000)).unwrap();
        assert_eq!(tick1.status, "reorg_in_progress");
        assert_eq!(tick1.accepted, 4);

        let tick2 = block_on(sync_chain(&cfg, &canister, &source, 64, 0, &|| 1_000)).unwrap();
        assert_eq!(tick2.status, "reorg_in_progress");
        assert_eq!(tick2.accepted, 4);

        let tick3 = block_on(sync_chain(&cfg, &canister, &source, 64, 0, &|| 1_000)).unwrap();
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
        let canister = MockCanister::new(&chain[..2]);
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

    #[test]
    fn reorg_under_tight_13_subrequest_budget_submits_from_lca_instead_of_stalling() {
        // Reproduces Greptile P1 #5027596254: 13-subrequest chain budget, 1-block reorg
        // (LCA=100, canister tip=101) with upstream 30 blocks beyond LCA (tip=130).
        // Counting EVERY subrequest (IC tip, source tip, branch compare, orphan link, LCA hash,
        // Esplora 10-block pages, and IC submit_headers): after 5 subrequests to find LCA=100,
        // 8 remain. Frontier search must NOT spend them on a failing midpoint probe; instead it
        // submits 20 headers directly from LCA+1 on tick 1 (switching tip to 120), then finishes
        // to 130 on tick 2.

        struct SharedBudgetCanister {
            inner: MockCanister,
            budget: Rc<Cell<usize>>,
        }
        impl FinalityCanister for SharedBudgetCanister {
            fn tip(&self) -> BoxFuture<'_, anyhow::Result<TipInfo>> {
                let left = self.budget.get();
                assert!(left >= 1, "subrequest budget exhausted in canister.tip");
                self.budget.set(left - 1);
                self.inner.tip()
            }
            fn submit_headers<'a>(
                &'a self,
                headers: &'a [Vec<u8>],
            ) -> BoxFuture<'a, anyhow::Result<Result<SubmitHeadersResult, String>>> {
                let left = self.budget.get();
                assert!(left >= 1, "subrequest budget exhausted in submit_headers");
                self.budget.set(left - 1);
                self.inner.submit_headers(headers)
            }
        }

        struct SharedBudgetEsplora {
            inner: MockSource,
            budget: Rc<Cell<usize>>,
        }
        impl ChainSource for SharedBudgetEsplora {
            fn tip(&self) -> BoxFuture<'_, anyhow::Result<SourceTip>> {
                let left = self.budget.get();
                assert!(left >= 1, "subrequest budget exhausted in source.tip");
                self.budget.set(left - 1);
                self.inner.tip()
            }
            fn canonical_hashes(
                &self,
                start_height: u64,
                end_height: u64,
            ) -> BoxFuture<'_, anyhow::Result<Vec<[u8; 32]>>> {
                let pages = ((end_height - start_height + 1) as usize).div_ceil(10);
                let left = self.budget.get();
                assert!(
                    left >= pages,
                    "subrequest budget exhausted in canonical_hashes"
                );
                self.budget.set(left - pages);
                self.inner.canonical_hashes(start_height, end_height)
            }
            fn headers_in_range(
                &self,
                start_height: u64,
                end_height: u64,
            ) -> BoxFuture<'_, anyhow::Result<Vec<Vec<u8>>>> {
                let pages = ((end_height - start_height + 1) as usize).div_ceil(10);
                let left = self.budget.get();
                assert!(
                    left >= pages,
                    "subrequest budget exhausted in headers_in_range"
                );
                self.budget.set(left - pages);
                self.inner.headers_in_range(start_height, end_height)
            }
            fn header_link(
                &self,
                block_hash: [u8; 32],
            ) -> BoxFuture<'_, anyhow::Result<Option<HeaderLink>>> {
                let left = self.budget.get();
                assert!(left >= 1, "subrequest budget exhausted in header_link");
                self.budget.set(left - 1);
                self.inner.header_link(block_hash)
            }
        }

        let shared = build_chain(100, [0x00; 32], 1, 1, 1_700_000_000); // 100
        let lca = &shared[0];
        let orphan = build_chain(101, lca.hash, 1, 2, lca.time + 600); // 101
        let canon = build_chain(101, lca.hash, 30, 3, lca.time + 600); // 101..=130

        let mut canister_seed = shared.clone();
        canister_seed.extend(orphan.clone());
        let mut canonical = shared;
        canonical.extend(canon);

        let budget1 = Rc::new(Cell::new(13));
        let canister = SharedBudgetCanister {
            inner: MockCanister::new(&canister_seed),
            budget: Rc::clone(&budget1),
        };
        let source = SharedBudgetEsplora {
            inner: MockSource::new(&canonical, &orphan),
            budget: Rc::clone(&budget1),
        };
        let cfg = test_chain_config(40);

        let tick1 = block_on(sync_chain(&cfg, &canister, &source, 64, 0, &|| {
            budget1.get()
        }))
        .unwrap();
        assert_eq!(tick1.status, "reorg_synced");
        assert_eq!(tick1.accepted, 20);
        assert_eq!(tick1.canister_tip_height, Some(120));
        assert_eq!(tick1.remaining_lag, Some(10));

        // Reset budget for tick 2 and confirm the remaining 10 headers catch up completely.
        budget1.set(13);
        let tick2 = block_on(sync_chain(&cfg, &canister, &source, 64, 0, &|| {
            budget1.get()
        }))
        .unwrap();
        assert_eq!(tick2.status, "synced");
        assert_eq!(tick2.accepted, 10);
        assert_eq!(tick2.canister_tip_height, Some(130));
        assert_eq!(tick2.remaining_lag, Some(0));
    }

    #[test]
    fn failed_frontier_probe_always_leaves_budget_for_fallback_batch_from_lca() {
        // With 19 total subrequests (5 used to find LCA=100, leaving 14 == probe_worst_cost +
        // min_batch_cost), frontier search runs 1 midpoint probe (fails with unknown parent),
        // stops while reserving room, and the fallback batch still submits headers from LCA+1.

        let shared = build_chain(100, [0x00; 32], 1, 1, 1_700_000_000);
        let lca = &shared[0];
        let orphan = build_chain(101, lca.hash, 1, 2, lca.time + 600);
        let canon = build_chain(101, lca.hash, 50, 3, lca.time + 600); // 101..=150

        let mut canister_seed = shared.clone();
        canister_seed.extend(orphan.clone());
        let mut canonical = shared;
        canonical.extend(canon);

        let budget = Rc::new(Cell::new(19));
        let canister_inner = MockCanister::new(&canister_seed);
        let source_inner = MockSource::new(&canonical, &orphan);

        struct MeteredCanister<'a> {
            inner: &'a MockCanister,
            budget: Rc<Cell<usize>>,
        }
        impl FinalityCanister for MeteredCanister<'_> {
            fn tip(&self) -> BoxFuture<'_, anyhow::Result<TipInfo>> {
                self.budget.set(self.budget.get().checked_sub(1).unwrap());
                self.inner.tip()
            }
            fn submit_headers<'a>(
                &'a self,
                headers: &'a [Vec<u8>],
            ) -> BoxFuture<'a, anyhow::Result<Result<SubmitHeadersResult, String>>> {
                self.budget.set(self.budget.get().checked_sub(1).unwrap());
                self.inner.submit_headers(headers)
            }
        }
        struct MeteredSource<'a> {
            inner: &'a MockSource,
            budget: Rc<Cell<usize>>,
        }
        impl ChainSource for MeteredSource<'_> {
            fn tip(&self) -> BoxFuture<'_, anyhow::Result<SourceTip>> {
                self.budget.set(self.budget.get().checked_sub(1).unwrap());
                self.inner.tip()
            }
            fn canonical_hashes(
                &self,
                start_height: u64,
                end_height: u64,
            ) -> BoxFuture<'_, anyhow::Result<Vec<[u8; 32]>>> {
                let pages = ((end_height - start_height + 1) as usize).div_ceil(10);
                self.budget
                    .set(self.budget.get().checked_sub(pages).unwrap());
                self.inner.canonical_hashes(start_height, end_height)
            }
            fn headers_in_range(
                &self,
                start_height: u64,
                end_height: u64,
            ) -> BoxFuture<'_, anyhow::Result<Vec<Vec<u8>>>> {
                let pages = ((end_height - start_height + 1) as usize).div_ceil(10);
                self.budget
                    .set(self.budget.get().checked_sub(pages).unwrap());
                self.inner.headers_in_range(start_height, end_height)
            }
            fn header_link(
                &self,
                block_hash: [u8; 32],
            ) -> BoxFuture<'_, anyhow::Result<Option<HeaderLink>>> {
                self.budget.set(self.budget.get().checked_sub(1).unwrap());
                self.inner.header_link(block_hash)
            }
        }

        let canister = MeteredCanister {
            inner: &canister_inner,
            budget: Rc::clone(&budget),
        };
        let source = MeteredSource {
            inner: &source_inner,
            budget: Rc::clone(&budget),
        };
        let cfg = test_chain_config(40);

        let tick = block_on(sync_chain(&cfg, &canister, &source, 64, 0, &|| {
            budget.get()
        }))
        .unwrap();
        assert_eq!(tick.status, "reorg_synced");
        assert!(
            tick.accepted >= 10,
            "expected >=10 accepted headers, got {}",
            tick.accepted
        );
        assert!(tick.canister_tip_height.unwrap() >= 110);
    }

    #[test]
    fn three_chain_tick_guarantees_progress_for_all_chains_when_first_exhausts_share() {
        // Reproduces Greptile P1 #5027646323: 3 enabled chains under the default 40-subrequest
        // budget. Chain 1 (Bitcoin on Blockbook) catches up and consumes 100% of its allocated
        // share including worst-case 5 read_state polls on submit_headers (6 subrequests).
        // Chain 2 (Litecoin on Esplora) and Chain 3 (Dogecoin on JSON-RPC) must STILL receive
        // enough budget to submit at least one header batch on the exact same tick.
        let mut btc_cfg = test_chain_config(40);
        btc_cfg.chain = Chain::Bitcoin;
        btc_cfg.source_kind = SourceKind::Blockbook;

        let mut ltc_cfg = test_chain_config(40);
        ltc_cfg.chain = Chain::Litecoin;
        ltc_cfg.source_kind = SourceKind::Esplora;

        let mut doge_cfg = test_chain_config(16);
        doge_cfg.chain = Chain::Dogecoin;
        doge_cfg.source_kind = SourceKind::JsonRpc;
        doge_cfg.rpc_block_batch_size = 4;

        let global_budget = Rc::new(Cell::new(40usize));

        // Helper metering canister calls with configurable worst-case submit+poll cost.
        struct GlobalMeteredCanister {
            inner: MockCanister,
            chain_budget: Rc<Cell<usize>>,
            global_budget: Rc<Cell<usize>>,
            submit_cost: usize,
        }
        impl FinalityCanister for GlobalMeteredCanister {
            fn tip(&self) -> BoxFuture<'_, anyhow::Result<TipInfo>> {
                self.chain_budget
                    .set(self.chain_budget.get().checked_sub(1).unwrap());
                self.global_budget
                    .set(self.global_budget.get().checked_sub(1).unwrap());
                self.inner.tip()
            }
            fn submit_headers<'a>(
                &'a self,
                headers: &'a [Vec<u8>],
            ) -> BoxFuture<'a, anyhow::Result<Result<SubmitHeadersResult, String>>> {
                self.chain_budget.set(
                    self.chain_budget
                        .get()
                        .checked_sub(self.submit_cost)
                        .unwrap(),
                );
                self.global_budget.set(
                    self.global_budget
                        .get()
                        .checked_sub(self.submit_cost)
                        .unwrap(),
                );
                self.inner.submit_headers(headers)
            }
        }

        struct GlobalMeteredSource {
            inner: MockSource,
            kind: SourceKind,
            rpc_batch_size: usize,
            chain_budget: Rc<Cell<usize>>,
            global_budget: Rc<Cell<usize>>,
        }
        impl GlobalMeteredSource {
            fn spend(&self, n: usize) {
                self.chain_budget
                    .set(self.chain_budget.get().checked_sub(n).unwrap());
                self.global_budget
                    .set(self.global_budget.get().checked_sub(n).unwrap());
            }
        }
        impl ChainSource for GlobalMeteredSource {
            fn tip(&self) -> BoxFuture<'_, anyhow::Result<SourceTip>> {
                self.spend(1);
                self.inner.tip()
            }
            fn canonical_hashes(
                &self,
                start_height: u64,
                end_height: u64,
            ) -> BoxFuture<'_, anyhow::Result<Vec<[u8; 32]>>> {
                let count = (end_height - start_height + 1) as usize;
                let cost = match self.kind {
                    SourceKind::Blockbook => count,
                    SourceKind::Esplora => count.div_ceil(10),
                    SourceKind::JsonRpc => 1,
                };
                self.spend(cost);
                self.inner.canonical_hashes(start_height, end_height)
            }
            fn headers_in_range(
                &self,
                start_height: u64,
                end_height: u64,
            ) -> BoxFuture<'_, anyhow::Result<Vec<Vec<u8>>>> {
                let count = (end_height - start_height + 1) as usize;
                let cost = match self.kind {
                    SourceKind::Blockbook => count,
                    SourceKind::Esplora => count.div_ceil(10),
                    SourceKind::JsonRpc => 1 + count.div_ceil(self.rpc_batch_size),
                };
                self.spend(cost);
                self.inner.headers_in_range(start_height, end_height)
            }
            fn header_link(
                &self,
                block_hash: [u8; 32],
            ) -> BoxFuture<'_, anyhow::Result<Option<HeaderLink>>> {
                self.spend(1);
                self.inner.header_link(block_hash)
            }
        }

        // 1. Bitcoin (Blockbook) gets 40 - (10 + 11) = 19, spends ALL 19 (including 6 submit+poll).
        let btc_chain = build_chain(100, [0x00; 32], 45, 1, 1_700_000_000);
        let btc_share =
            allocate_chain_budget(global_budget.get(), &btc_cfg, &[&ltc_cfg, &doge_cfg]);
        assert_eq!(btc_share, 19);
        let btc_rem = Rc::new(Cell::new(btc_share));
        let btc_can = GlobalMeteredCanister {
            inner: MockCanister::new(&btc_chain[..1]),
            chain_budget: Rc::clone(&btc_rem),
            global_budget: Rc::clone(&global_budget),
            submit_cost: SUBMIT_AND_POLL_RESERVE,
        };
        let btc_src = GlobalMeteredSource {
            inner: MockSource::new(&btc_chain, &[]),
            kind: SourceKind::Blockbook,
            rpc_batch_size: 4,
            chain_budget: Rc::clone(&btc_rem),
            global_budget: Rc::clone(&global_budget),
        };
        let btc_res = block_on(sync_chain(&btc_cfg, &btc_can, &btc_src, 64, 0, &|| {
            btc_rem.get()
        }))
        .unwrap();
        assert_eq!(btc_res.status, "synced");
        assert_eq!(btc_res.accepted, 10);
        assert_eq!(btc_rem.get(), 0); // Bitcoin consumed 100% of its share
        assert_eq!(global_budget.get(), 21); // Exact reserve preserved for LTC + DOGE

        // 2. Litecoin (Esplora) gets 21 - 11 = 10, submits 10 headers even with worst-case polls.
        let ltc_chain = build_chain(100, [0x00; 32], 25, 2, 1_700_000_000);
        let ltc_share = allocate_chain_budget(global_budget.get(), &ltc_cfg, &[&doge_cfg]);
        assert_eq!(ltc_share, 10);
        let ltc_rem = Rc::new(Cell::new(ltc_share));
        let ltc_can = GlobalMeteredCanister {
            inner: MockCanister::new(&ltc_chain[..1]),
            chain_budget: Rc::clone(&ltc_rem),
            global_budget: Rc::clone(&global_budget),
            submit_cost: SUBMIT_AND_POLL_RESERVE,
        };
        let ltc_src = GlobalMeteredSource {
            inner: MockSource::new(&ltc_chain, &[]),
            kind: SourceKind::Esplora,
            rpc_batch_size: 4,
            chain_budget: Rc::clone(&ltc_rem),
            global_budget: Rc::clone(&global_budget),
        };
        let ltc_res = block_on(sync_chain(&ltc_cfg, &ltc_can, &ltc_src, 64, 0, &|| {
            ltc_rem.get()
        }))
        .unwrap();
        assert_eq!(ltc_res.status, "synced");
        assert_eq!(ltc_res.accepted, 10);
        assert_eq!(global_budget.get(), 11); // Exact reserve preserved for DOGE

        // 3. Dogecoin (JSON-RPC) gets 11, submits 4 headers even with worst-case polls.
        let doge_chain = build_chain(100, [0x00; 32], 20, 3, 1_700_000_000);
        let doge_share = allocate_chain_budget(global_budget.get(), &doge_cfg, &[]);
        assert_eq!(doge_share, 11);
        let doge_rem = Rc::new(Cell::new(doge_share));
        let doge_can = GlobalMeteredCanister {
            inner: MockCanister::new(&doge_chain[..1]),
            chain_budget: Rc::clone(&doge_rem),
            global_budget: Rc::clone(&global_budget),
            submit_cost: SUBMIT_AND_POLL_RESERVE,
        };
        let doge_src = GlobalMeteredSource {
            inner: MockSource::new(&doge_chain, &[]),
            kind: SourceKind::JsonRpc,
            rpc_batch_size: 4,
            chain_budget: Rc::clone(&doge_rem),
            global_budget: Rc::clone(&global_budget),
        };
        let doge_res = block_on(sync_chain(&doge_cfg, &doge_can, &doge_src, 64, 0, &|| {
            doge_rem.get()
        }))
        .unwrap();
        assert_eq!(doge_res.status, "synced");
        assert_eq!(doge_res.accepted, 4);
        assert_eq!(global_budget.get(), 0); // All 40 subrequests used cleanly without exhausting

        // Verify 5-minute tick rotation cycles priority across all three chains.
        assert_eq!(rotated_chain_indices(0, 3), vec![0, 1, 2]);
        assert_eq!(rotated_chain_indices(300, 3), vec![1, 2, 0]);
        assert_eq!(rotated_chain_indices(600, 3), vec![2, 0, 1]);
        assert_eq!(rotated_chain_indices(900, 3), vec![0, 1, 2]);
    }

    #[test]
    fn eight_block_reorg_on_esplora_succeeds_within_19_subrequest_3chain_share() {
        // Reproduces Greptile P1 #5027700728: 3 enabled chains with default 40-request budget
        // (BTC on Esplora, LTC catching up on Blockbook, DOGE catching up on JSON-RPC).
        // BTC gets 19 requests when first; an 8-block fork must resolve and switch tip on tick 1
        // while preserving LTC's 10-request and DOGE's 11-request progress guarantees.
        let mut btc_cfg = test_chain_config(40);
        btc_cfg.chain = Chain::Bitcoin;
        btc_cfg.source_kind = SourceKind::Esplora;

        let mut ltc_cfg = test_chain_config(40);
        ltc_cfg.chain = Chain::Litecoin;
        ltc_cfg.source_kind = SourceKind::Blockbook;

        let mut doge_cfg = test_chain_config(16);
        doge_cfg.chain = Chain::Dogecoin;
        doge_cfg.source_kind = SourceKind::JsonRpc;
        doge_cfg.rpc_block_batch_size = 4;

        let global_budget = Rc::new(Cell::new(40usize));
        let btc_share =
            allocate_chain_budget(global_budget.get(), &btc_cfg, &[&ltc_cfg, &doge_cfg]);
        assert_eq!(btc_share, 19);

        let shared = build_chain(100, [0x00; 32], 1, 1, 1_700_000_000); // 100
        let lca = &shared[0];
        let orphan_fork = build_chain(101, lca.hash, 8, 2, lca.time + 600); // 101..=108
        let canon_fork = build_chain(101, lca.hash, 12, 3, lca.time + 600); // 101..=112

        let mut canister_seed = shared.clone();
        canister_seed.extend(orphan_fork.clone());
        let mut canonical = shared;
        canonical.extend(canon_fork);

        let btc_rem = Rc::new(Cell::new(btc_share));
        let btc_inner_can = MockCanister::new(&canister_seed);
        let btc_inner_src = MockSource::new(&canonical, &orphan_fork);

        struct EsploraMeteredCan<'a> {
            inner: &'a MockCanister,
            rem: Rc<Cell<usize>>,
            global: Rc<Cell<usize>>,
        }
        impl FinalityCanister for EsploraMeteredCan<'_> {
            fn tip(&self) -> BoxFuture<'_, anyhow::Result<TipInfo>> {
                self.rem.set(self.rem.get().checked_sub(1).unwrap());
                self.global.set(self.global.get().checked_sub(1).unwrap());
                self.inner.tip()
            }
            fn submit_headers<'a>(
                &'a self,
                headers: &'a [Vec<u8>],
            ) -> BoxFuture<'a, anyhow::Result<Result<SubmitHeadersResult, String>>> {
                self.rem.set(self.rem.get().checked_sub(1).unwrap());
                self.global.set(self.global.get().checked_sub(1).unwrap());
                self.inner.submit_headers(headers)
            }
        }
        struct EsploraMeteredSrc<'a> {
            inner: &'a MockSource,
            rem: Rc<Cell<usize>>,
            global: Rc<Cell<usize>>,
        }
        impl ChainSource for EsploraMeteredSrc<'_> {
            fn tip(&self) -> BoxFuture<'_, anyhow::Result<SourceTip>> {
                self.rem.set(self.rem.get().checked_sub(1).unwrap());
                self.global.set(self.global.get().checked_sub(1).unwrap());
                self.inner.tip()
            }
            fn canonical_hashes(
                &self,
                start_height: u64,
                end_height: u64,
            ) -> BoxFuture<'_, anyhow::Result<Vec<[u8; 32]>>> {
                let pages = ((end_height - start_height + 1) as usize).div_ceil(10);
                self.rem.set(self.rem.get().checked_sub(pages).unwrap());
                self.global
                    .set(self.global.get().checked_sub(pages).unwrap());
                self.inner.canonical_hashes(start_height, end_height)
            }
            fn headers_in_range(
                &self,
                start_height: u64,
                end_height: u64,
            ) -> BoxFuture<'_, anyhow::Result<Vec<Vec<u8>>>> {
                let pages = ((end_height - start_height + 1) as usize).div_ceil(10);
                self.rem.set(self.rem.get().checked_sub(pages).unwrap());
                self.global
                    .set(self.global.get().checked_sub(pages).unwrap());
                self.inner.headers_in_range(start_height, end_height)
            }
            fn header_link(
                &self,
                block_hash: [u8; 32],
            ) -> BoxFuture<'_, anyhow::Result<Option<HeaderLink>>> {
                self.rem.set(self.rem.get().checked_sub(1).unwrap());
                self.global.set(self.global.get().checked_sub(1).unwrap());
                self.inner.header_link(block_hash)
            }
        }

        let btc_can = EsploraMeteredCan {
            inner: &btc_inner_can,
            rem: Rc::clone(&btc_rem),
            global: Rc::clone(&global_budget),
        };
        let btc_src = EsploraMeteredSrc {
            inner: &btc_inner_src,
            rem: Rc::clone(&btc_rem),
            global: Rc::clone(&global_budget),
        };

        let btc_res = block_on(sync_chain(&btc_cfg, &btc_can, &btc_src, 64, 0, &|| {
            btc_rem.get()
        }))
        .unwrap();
        assert_eq!(btc_res.status, "reorg_synced");
        assert_eq!(btc_res.reorg_ancestor_height, Some(100));
        assert_eq!(btc_res.accepted, 10);
        assert_eq!(btc_res.canister_tip_height, Some(110));
        // Reserve for LTC (10) + DOGE (11) = 21 remains untouched (plus 5 unused poll headroom).
        assert!(global_budget.get() >= 21);
    }

    #[test]
    fn deep_16_block_reorg_under_tight_19_subrequest_budget_advances_across_ticks() {
        // Fork depth (16) exceeds what Tier 1 can walk within 19 subrequests. Even ticks stop
        // Tier 1 before exhausting the reserve and odd ticks run rotated Tier 2 probes directly,
        // so the fork still attaches and converges cleanly across ticks without stalling.
        let shared = build_chain(100, [0x00; 32], 1, 1, 1_700_000_000); // 100
        let lca = &shared[0];
        let orphan_fork = build_chain(101, lca.hash, 16, 2, lca.time + 600); // 101..=116
        let canon_fork = build_chain(101, lca.hash, 20, 3, lca.time + 600); // 101..=120

        let mut canister_seed = shared.clone();
        canister_seed.extend(orphan_fork.clone());
        let mut canonical = shared;
        canonical.extend(canon_fork);

        let budget = Rc::new(Cell::new(19usize));
        let inner_can = MockCanister::new(&canister_seed);
        let inner_src = MockSource::new(&canonical, &orphan_fork);

        struct TickCan<'a> {
            inner: &'a MockCanister,
            rem: Rc<Cell<usize>>,
        }
        impl FinalityCanister for TickCan<'_> {
            fn tip(&self) -> BoxFuture<'_, anyhow::Result<TipInfo>> {
                self.rem.set(self.rem.get().checked_sub(1).unwrap());
                self.inner.tip()
            }
            fn submit_headers<'a>(
                &'a self,
                headers: &'a [Vec<u8>],
            ) -> BoxFuture<'a, anyhow::Result<Result<SubmitHeadersResult, String>>> {
                self.rem.set(self.rem.get().checked_sub(1).unwrap());
                self.inner.submit_headers(headers)
            }
        }
        struct TickSrc<'a> {
            inner: &'a MockSource,
            rem: Rc<Cell<usize>>,
        }
        impl ChainSource for TickSrc<'_> {
            fn tip(&self) -> BoxFuture<'_, anyhow::Result<SourceTip>> {
                self.rem.set(self.rem.get().checked_sub(1).unwrap());
                self.inner.tip()
            }
            fn canonical_hashes(
                &self,
                start_height: u64,
                end_height: u64,
            ) -> BoxFuture<'_, anyhow::Result<Vec<[u8; 32]>>> {
                let pages = ((end_height - start_height + 1) as usize).div_ceil(10);
                self.rem.set(self.rem.get().checked_sub(pages).unwrap());
                self.inner.canonical_hashes(start_height, end_height)
            }
            fn headers_in_range(
                &self,
                start_height: u64,
                end_height: u64,
            ) -> BoxFuture<'_, anyhow::Result<Vec<Vec<u8>>>> {
                let pages = ((end_height - start_height + 1) as usize).div_ceil(10);
                self.rem.set(self.rem.get().checked_sub(pages).unwrap());
                self.inner.headers_in_range(start_height, end_height)
            }
            fn header_link(
                &self,
                block_hash: [u8; 32],
            ) -> BoxFuture<'_, anyhow::Result<Option<HeaderLink>>> {
                self.rem.set(self.rem.get().checked_sub(1).unwrap());
                self.inner.header_link(block_hash)
            }
        }

        let can = TickCan {
            inner: &inner_can,
            rem: Rc::clone(&budget),
        };
        let src = TickSrc {
            inner: &inner_src,
            rem: Rc::clone(&budget),
        };
        let cfg = test_chain_config(40);

        let mut synced = false;
        for tick in 0..8u64 {
            budget.set(19);
            let now = tick * CRON_ROTATION_SECS;
            let res = block_on(sync_chain(&cfg, &can, &src, 64, now, &|| budget.get())).unwrap();
            if res.canister_tip_height == Some(120)
                && res.canister_tip_hash
                    == Some(internal_to_rpc_hex(&canonical.last().unwrap().hash))
            {
                synced = true;
                break;
            }
        }
        assert!(
            synced,
            "16-block reorg must converge within 8 ticks under 19-subrequest cap"
        );
    }

    #[test]
    fn pass2_carries_remaining_header_allowance_and_skips_when_cap_spent() {
        // Reproduces Greptile P2 #5027764823: a 3-block fork with max_headers_per_tick=1 stores
        // 1 header in Pass 1 and returns `reorg_in_progress`. Even with spare global subrequests,
        // Pass 2 must be skipped once the per-tick header cap is spent; when partially spent
        // (e.g. 1 of 4), Pass 2 receives only the remaining 3-header allowance.
        let shared = build_chain(100, [0x00; 32], 1, 1, 1_700_000_000);
        let lca = &shared[0];
        let orphan_fork = build_chain(101, lca.hash, 3, 2, lca.time + 600);
        let canon_fork = build_chain(101, lca.hash, 5, 3, lca.time + 600);

        let mut canister_seed = shared.clone();
        canister_seed.extend(orphan_fork.clone());
        let canister = MockCanister::new(&canister_seed);

        let mut canonical = shared;
        canonical.extend(canon_fork);
        let source = MockSource::new(&canonical, &orphan_fork);

        let cfg_cap_one = test_chain_config(1);
        let pass1 = block_on(sync_chain(&cfg_cap_one, &canister, &source, 64, 0, &|| 19)).unwrap();
        assert_eq!(pass1.status, "reorg_in_progress");
        assert_eq!(pass1.accepted, 1);
        assert!(
            pass2_chain_config(&cfg_cap_one, &pass1, 30).is_none(),
            "Pass 2 must skip once max_headers_per_tick is exhausted in Pass 1"
        );

        let cfg_cap_four = test_chain_config(4);
        let retry_cfg = pass2_chain_config(&cfg_cap_four, &pass1, 30)
            .expect("Pass 2 should run with remaining allowance");
        assert_eq!(retry_cfg.max_headers_per_tick, 3);

        // Running Pass 2 with the carried 3-header cap keeps combined accepted <= 4.
        let pass2 = block_on(sync_chain(&retry_cfg, &canister, &source, 64, 300, &|| 30)).unwrap();
        assert_eq!(pass1.accepted + pass2.accepted, 4);
    }
}

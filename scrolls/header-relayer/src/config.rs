//! Configuration types and environment parsing for the PoW finality header relayer.

use anyhow::{anyhow, ensure};
use candid::Principal;

/// Two-hour freshness window enforced by the PoW finality canisters' `certify_final`.
pub const FRESHNESS_WINDOW_SECS: u64 = 2 * 60 * 60;

/// Maximum total byte size of a single `submit_headers` batch accepted by the canisters.
pub const MAX_CANISTER_BATCH_BYTES: usize = 1_500_000;

/// Maximum byte size of a single AuxPoW wire header accepted by `finality_dogecoin`.
pub const MAX_DOGECOIN_WIRE_HEADER_BYTES: usize = 100_000;

/// Default Internet Computer HTTP API host.
pub const DEFAULT_IC_HOST: &str = "https://icp-api.io";

/// Default Bitcoin Esplora endpoint.
pub const DEFAULT_BTC_ENDPOINT: &str = "https://mempool.space/api";

/// Default Litecoin Esplora endpoint.
pub const DEFAULT_LTC_ENDPOINT: &str = "https://litecoinspace.org/api";

/// Default maximum headers submitted per cron tick for Bitcoin.
pub const DEFAULT_BTC_MAX_HEADERS_PER_TICK: usize = 40;

/// Default maximum headers submitted per cron tick for Litecoin.
pub const DEFAULT_LTC_MAX_HEADERS_PER_TICK: usize = 40;

/// Default maximum headers submitted per cron tick for Dogecoin.
pub const DEFAULT_DOGE_MAX_HEADERS_PER_TICK: usize = 16;

/// Default maximum blocks to walk back while searching for a common ancestor during a reorg.
pub const DEFAULT_MAX_REORG_WALKBACK: usize = 64;

/// Default maximum outbound HTTP subrequests per Worker invocation (leaves headroom below the
/// 50-subrequest Workers Free cap; Paid plans can raise this via `MAX_SUBREQUESTS_PER_TICK`).
pub const DEFAULT_MAX_SUBREQUESTS_PER_TICK: usize = 40;

/// Default number of raw Dogecoin blocks fetched per JSON-RPC batch call.
pub const DEFAULT_DOGE_RPC_BLOCK_BATCH_SIZE: usize = 4;

/// Default edge cache TTL (seconds) for read-only `GET /health` and `GET /status` responses.
pub const DEFAULT_STATUS_CACHE_TTL_SECS: u64 = 30;

/// Maximum permitted `STATUS_CACHE_TTL_SECS` (kept well below the 2-hour freshness window).
pub const MAX_STATUS_CACHE_TTL_SECS: u64 = 300;

/// Supported PoW finality chains.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Chain {
    /// Bitcoin mainnet (`finality_bitcoin`).
    Bitcoin,
    /// Litecoin mainnet (`finality_litecoin`).
    Litecoin,
    /// Dogecoin mainnet (`finality_dogecoin`).
    Dogecoin,
}

impl Chain {
    /// All supported chains in deterministic relay order.
    pub const ALL: [Chain; 3] = [Chain::Bitcoin, Chain::Litecoin, Chain::Dogecoin];

    /// Lowercase chain identifier used in JSON responses and logs.
    pub const fn as_str(self) -> &'static str {
        match self {
            Chain::Bitcoin => "bitcoin",
            Chain::Litecoin => "litecoin",
            Chain::Dogecoin => "dogecoin",
        }
    }

    /// Environment variable prefix for this chain (`BTC`, `LTC`, `DOGE`).
    pub const fn env_prefix(self) -> &'static str {
        match self {
            Chain::Bitcoin => "BTC",
            Chain::Litecoin => "LTC",
            Chain::Dogecoin => "DOGE",
        }
    }

    /// Canister-enforced maximum headers per `submit_headers` call.
    pub const fn canister_max_batch_headers(self) -> usize {
        match self {
            Chain::Bitcoin => 256,
            Chain::Litecoin => 128,
            Chain::Dogecoin => 64,
        }
    }

    /// Whether this chain requires AuxPoW payloads appended to the 80-byte pure header.
    pub const fn requires_auxpow(self) -> bool {
        match self {
            Chain::Bitcoin | Chain::Litecoin => false,
            Chain::Dogecoin => true,
        }
    }

    /// Maximum accepted single wire header length in bytes.
    pub const fn max_wire_header_bytes(self) -> usize {
        match self {
            Chain::Bitcoin | Chain::Litecoin => 80,
            Chain::Dogecoin => MAX_DOGECOIN_WIRE_HEADER_BYTES,
        }
    }

    /// Default per-tick header submission cap.
    pub const fn default_max_headers_per_tick(self) -> usize {
        match self {
            Chain::Bitcoin => DEFAULT_BTC_MAX_HEADERS_PER_TICK,
            Chain::Litecoin => DEFAULT_LTC_MAX_HEADERS_PER_TICK,
            Chain::Dogecoin => DEFAULT_DOGE_MAX_HEADERS_PER_TICK,
        }
    }

    /// Default upstream API protocol.
    pub const fn default_source_kind(self) -> SourceKind {
        match self {
            Chain::Bitcoin | Chain::Litecoin => SourceKind::Esplora,
            Chain::Dogecoin => SourceKind::JsonRpc,
        }
    }

    /// Default public endpoint URL, if one is configured by default.
    pub const fn default_endpoint(self) -> &'static str {
        match self {
            Chain::Bitcoin => DEFAULT_BTC_ENDPOINT,
            Chain::Litecoin => DEFAULT_LTC_ENDPOINT,
            Chain::Dogecoin => "",
        }
    }

    /// Verified mainnet root checkpoint height for the corresponding finality canister.
    pub const fn default_checkpoint_height(self) -> u64 {
        match self {
            Chain::Bitcoin => 979_776,
            Chain::Litecoin => 3_231_648,
            Chain::Dogecoin => 6_507_432,
        }
    }
}

/// Upstream chain data source protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceKind {
    /// Esplora-compatible REST API (`mempool.space/api`, `blockstream.info/api`, `litecoinspace.org/api`).
    Esplora,
    /// Blockbook REST API (`/api/v2`, `/api/v2/block-index/{h}`, `/api/v2/block/{hash}`).
    Blockbook,
    /// Bitcoin/Litecoin/Dogecoin Core JSON-RPC (`getblockchaininfo`, `getblockhash`, `getblockheader`/`getblock`).
    JsonRpc,
}

impl SourceKind {
    /// Parses a source kind string (`esplora`, `blockbook`, `jsonrpc` / `rpc`).
    pub fn parse(raw: &str) -> anyhow::Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "esplora" => Ok(SourceKind::Esplora),
            "blockbook" => Ok(SourceKind::Blockbook),
            "jsonrpc" | "json-rpc" | "rpc" => Ok(SourceKind::JsonRpc),
            other => Err(anyhow!(
                "unsupported source kind '{other}' (expected esplora, blockbook, or jsonrpc)"
            )),
        }
    }
}

/// Configuration for one finality chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainConfig {
    /// Chain identifier.
    pub chain: Chain,
    /// Finality canister principal. `None` disables relaying for this chain.
    pub canister_id: Option<Principal>,
    /// Upstream source protocol.
    pub source_kind: SourceKind,
    /// Base URL for the upstream source.
    pub endpoint: String,
    /// Optional `Authorization` header value (loaded from Worker secrets, never committed).
    pub auth_header: Option<String>,
    /// Maximum headers to relay in a single cron tick (clamped to canister max batch).
    pub max_headers_per_tick: usize,
    /// Maximum blocks fetched per JSON-RPC batch call for AuxPoW raw blocks.
    pub rpc_block_batch_size: usize,
    /// Root checkpoint height of the canister's header tree (probes never walk below `checkpoint + 1`).
    pub checkpoint_height: u64,
}

impl ChainConfig {
    /// Returns `true` when this chain has a configured canister ID.
    pub const fn is_enabled(&self) -> bool {
        self.canister_id.is_some()
    }

    /// Validates that an enabled chain has a compatible endpoint and source kind.
    pub fn validate_enabled(&self) -> anyhow::Result<()> {
        ensure!(
            self.canister_id.is_some(),
            "{} canister_id is not configured",
            self.chain.as_str()
        );
        ensure!(
            !self.endpoint.trim().is_empty(),
            "{} endpoint is empty (set {}_ENDPOINT)",
            self.chain.as_str(),
            self.chain.env_prefix()
        );
        if self.chain.requires_auxpow() && self.source_kind != SourceKind::JsonRpc {
            return Err(anyhow!(
                "{} requires jsonrpc source_kind to fetch AuxPoW payloads",
                self.chain.as_str()
            ));
        }
        Ok(())
    }
}

/// Top-level relayer configuration parsed from Worker environment bindings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayerConfig {
    /// Internet Computer HTTP API host (e.g. `https://icp-api.io`).
    pub ic_host: String,
    /// Maximum blocks to walk back during fork/reorg resolution.
    pub max_reorg_walkback: usize,
    /// Maximum outbound HTTP subrequests allowed in one invocation.
    pub max_subrequests_per_tick: usize,
    /// Cache TTL (seconds) for `GET /health` and `GET /status` (`0` disables caching).
    pub status_cache_ttl_secs: u64,
    /// Per-chain configurations in `[Bitcoin, Litecoin, Dogecoin]` order.
    pub chains: [ChainConfig; 3],
}

impl RelayerConfig {
    /// Parses [`RelayerConfig`] from any string key-value lookup (Worker `Env` or test map).
    pub fn from_lookup<F>(lookup: F) -> anyhow::Result<Self>
    where
        F: Fn(&str) -> Option<String>,
    {
        let ic_host = non_empty(lookup("IC_HOST"))
            .unwrap_or_else(|| DEFAULT_IC_HOST.to_string())
            .trim_end_matches('/')
            .to_string();
        let max_reorg_walkback =
            parse_usize_var(&lookup, "MAX_REORG_WALKBACK", DEFAULT_MAX_REORG_WALKBACK)?;
        ensure!(
            max_reorg_walkback >= 1,
            "MAX_REORG_WALKBACK must be at least 1"
        );

        let max_subrequests_per_tick = parse_usize_var(
            &lookup,
            "MAX_SUBREQUESTS_PER_TICK",
            DEFAULT_MAX_SUBREQUESTS_PER_TICK,
        )?;
        ensure!(
            max_subrequests_per_tick >= 4,
            "MAX_SUBREQUESTS_PER_TICK must be at least 4"
        );

        let status_cache_ttl_secs = parse_u64_var(
            &lookup,
            "STATUS_CACHE_TTL_SECS",
            DEFAULT_STATUS_CACHE_TTL_SECS,
        )?
        .min(MAX_STATUS_CACHE_TTL_SECS);

        let chains = [
            parse_chain_config(Chain::Bitcoin, &lookup)?,
            parse_chain_config(Chain::Litecoin, &lookup)?,
            parse_chain_config(Chain::Dogecoin, &lookup)?,
        ];

        Ok(Self {
            ic_host,
            max_reorg_walkback,
            max_subrequests_per_tick,
            status_cache_ttl_secs,
            chains,
        })
    }

    /// Returns the configuration for a specific chain.
    pub fn chain(&self, chain: Chain) -> &ChainConfig {
        match chain {
            Chain::Bitcoin => &self.chains[0],
            Chain::Litecoin => &self.chains[1],
            Chain::Dogecoin => &self.chains[2],
        }
    }
}

fn parse_chain_config<F>(chain: Chain, lookup: &F) -> anyhow::Result<ChainConfig>
where
    F: Fn(&str) -> Option<String>,
{
    let prefix = chain.env_prefix();
    let canister_key = format!("{prefix}_CANISTER_ID");
    let canister_id = match non_empty(lookup(&canister_key)) {
        Some(text) => Some(
            Principal::from_text(&text)
                .map_err(|e| anyhow!("invalid {canister_key} '{text}': {e}"))?,
        ),
        None => None,
    };

    let kind_key = format!("{prefix}_SOURCE_KIND");
    let source_kind = match non_empty(lookup(&kind_key)) {
        Some(raw) => SourceKind::parse(&raw).map_err(|e| anyhow!("{kind_key}: {e}"))?,
        None => chain.default_source_kind(),
    };

    let endpoint_key = format!("{prefix}_ENDPOINT");
    let endpoint = non_empty(lookup(&endpoint_key))
        .unwrap_or_else(|| chain.default_endpoint().to_string())
        .trim_end_matches('/')
        .to_string();

    let auth_key = format!("{prefix}_AUTH_HEADER");
    let auth_header = non_empty(lookup(&auth_key));

    let max_headers_key = format!("{prefix}_MAX_HEADERS_PER_TICK");
    let max_headers_raw = parse_usize_var(
        lookup,
        &max_headers_key,
        chain.default_max_headers_per_tick(),
    )?;
    ensure!(max_headers_raw >= 1, "{max_headers_key} must be at least 1");
    let max_headers_per_tick = max_headers_raw.min(chain.canister_max_batch_headers());

    let rpc_batch_key = format!("{prefix}_RPC_BLOCK_BATCH_SIZE");
    let rpc_block_batch_size =
        parse_usize_var(lookup, &rpc_batch_key, DEFAULT_DOGE_RPC_BLOCK_BATCH_SIZE)?;
    ensure!(
        rpc_block_batch_size >= 1,
        "{rpc_batch_key} must be at least 1"
    );

    let checkpoint_key = format!("{prefix}_CHECKPOINT_HEIGHT");
    let checkpoint_height =
        parse_u64_var(lookup, &checkpoint_key, chain.default_checkpoint_height())?;

    Ok(ChainConfig {
        chain,
        canister_id,
        source_kind,
        endpoint,
        auth_header,
        max_headers_per_tick,
        rpc_block_batch_size,
        checkpoint_height,
    })
}

fn non_empty(value: Option<String>) -> Option<String> {
    value.and_then(|v| {
        let trimmed = v.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    })
}

fn parse_usize_var<F>(lookup: &F, key: &str, default: usize) -> anyhow::Result<usize>
where
    F: Fn(&str) -> Option<String>,
{
    match non_empty(lookup(key)) {
        Some(raw) => raw
            .parse::<usize>()
            .map_err(|e| anyhow!("invalid {key} '{raw}': {e}")),
        None => Ok(default),
    }
}

fn parse_u64_var<F>(lookup: &F, key: &str, default: u64) -> anyhow::Result<u64>
where
    F: Fn(&str) -> Option<String>,
{
    match non_empty(lookup(key)) {
        Some(raw) => raw
            .parse::<u64>()
            .map_err(|e| anyhow!("invalid {key} '{raw}': {e}")),
        None => Ok(default),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    #[test]
    fn empty_env_disables_all_chains_with_defaults() {
        let cfg = RelayerConfig::from_lookup(|_| None).unwrap();
        assert_eq!(cfg.ic_host, DEFAULT_IC_HOST);
        assert_eq!(cfg.max_reorg_walkback, DEFAULT_MAX_REORG_WALKBACK);
        assert_eq!(
            cfg.max_subrequests_per_tick,
            DEFAULT_MAX_SUBREQUESTS_PER_TICK
        );
        for chain_cfg in &cfg.chains {
            assert!(!chain_cfg.is_enabled());
        }
        assert_eq!(cfg.chain(Chain::Bitcoin).endpoint, DEFAULT_BTC_ENDPOINT);
        assert_eq!(cfg.chain(Chain::Litecoin).endpoint, DEFAULT_LTC_ENDPOINT);
        assert_eq!(cfg.chain(Chain::Dogecoin).endpoint, "");
    }

    #[test]
    fn parses_enabled_chain_and_clamps_batch_cap() {
        let env = HashMap::from([
            ("IC_HOST", "https://ic0.app/"),
            ("BTC_CANISTER_ID", "rrkah-fqaaa-aaaaa-aaaaq-cai"),
            ("BTC_MAX_HEADERS_PER_TICK", "999"),
            ("DOGE_CANISTER_ID", "ryjl3-tyaaa-aaaaa-aaaba-cai"),
            ("DOGE_ENDPOINT", "https://rpc.example.com/doge/"),
            ("DOGE_MAX_HEADERS_PER_TICK", "100"),
        ]);
        let cfg = RelayerConfig::from_lookup(|k| env.get(k).map(|v| (*v).to_string())).unwrap();
        assert_eq!(cfg.ic_host, "https://ic0.app");
        assert!(cfg.chain(Chain::Bitcoin).is_enabled());
        assert!(!cfg.chain(Chain::Litecoin).is_enabled());
        assert!(cfg.chain(Chain::Dogecoin).is_enabled());
        assert_eq!(cfg.chain(Chain::Bitcoin).max_headers_per_tick, 256);
        assert_eq!(cfg.chain(Chain::Dogecoin).max_headers_per_tick, 64);
        assert_eq!(
            cfg.chain(Chain::Dogecoin).endpoint,
            "https://rpc.example.com/doge"
        );
        cfg.chain(Chain::Dogecoin).validate_enabled().unwrap();
    }

    #[test]
    fn clamps_status_cache_ttl_and_allows_zero() {
        let clamped = RelayerConfig::from_lookup(|k| {
            (k == "STATUS_CACHE_TTL_SECS").then(|| "9999".to_string())
        })
        .unwrap();
        assert_eq!(clamped.status_cache_ttl_secs, MAX_STATUS_CACHE_TTL_SECS);

        let disabled =
            RelayerConfig::from_lookup(|k| (k == "STATUS_CACHE_TTL_SECS").then(|| "0".to_string()))
                .unwrap();
        assert_eq!(disabled.status_cache_ttl_secs, 0);
    }

    #[test]
    fn rejects_non_jsonrpc_for_auxpow_chain() {
        let env = HashMap::from([
            ("DOGE_CANISTER_ID", "ryjl3-tyaaa-aaaaa-aaaba-cai"),
            ("DOGE_SOURCE_KIND", "esplora"),
            ("DOGE_ENDPOINT", "https://example.com"),
        ]);
        let cfg = RelayerConfig::from_lookup(|k| env.get(k).map(|v| (*v).to_string())).unwrap();
        let err = cfg.chain(Chain::Dogecoin).validate_enabled().unwrap_err();
        assert!(err.to_string().contains("AuxPoW"), "{err}");
    }
}

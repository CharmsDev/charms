//! Off-chain spell data-availability client for the `charms_blobs` ICP canister.
//!
//! Blobs are content-addressed by their 32-byte BLAKE3 digest matching the `OP_RETURN`
//! commitment in a v16 UTXO transaction. Every fetched blob is checked against its expected
//! BLAKE3 digest before being returned or attached to [`charms_client::bitcoin_tx::UtxoTx`].

use crate::ic::{
    BlobHttpTransport, CanisterTransport, IcClientConfig, MAX_BLOB_RESPONSE_BYTES, non_empty_env,
    normalize_http_url, parse_optional_principal, parse_optional_u128, update_with_cycles,
};
use anyhow::{Context, anyhow, bail, ensure};
use candid::{CandidType, Principal};
use charms_client::tx::{EnchantedTx, Tx};
use serde::Deserialize;
use serde_bytes::{ByteArray, ByteBuf};
use std::{collections::BTreeMap, fmt};

/// Environment variable setting the `charms_blobs` canister principal.
pub const BLOBS_CANISTER_ENV: &str = "CHARMS_BLOBS_CANISTER";
/// Environment variable setting an optional `charms_blobs` HTTP gateway base URL for reads.
pub const BLOBS_HTTP_URL_ENV: &str = "CHARMS_BLOBS_HTTP_URL";
/// Environment variable setting an optional upper bound on cycles attached to a single `put`.
pub const BLOBS_MAX_CYCLES_ENV: &str = "CHARMS_BLOBS_MAX_CYCLES";

/// Endpoint and canister configuration for [`BlobsClient`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BlobsConfig {
    /// Shared IC boundary URL, optional cycles wallet, and optional test root key.
    pub ic: IcClientConfig,
    /// `charms_blobs` canister ID. `None` until configured via [`BLOBS_CANISTER_ENV`] or CLI flag.
    pub canister_id: Option<Principal>,
    /// Optional HTTP gateway base URL (e.g. `https://<canister>.icp0.io`) for `GET /<hash>?format=raw`.
    pub http_url: Option<String>,
    /// Optional cycle cap enforced when forwarding `put` through `ic.cycles_wallet`.
    pub max_cycles: Option<u128>,
}

impl BlobsConfig {
    /// Loads `charms_blobs` configuration from the process environment.
    pub fn from_env() -> anyhow::Result<Self> {
        Self::from_env_with(|name| std::env::var(name).ok())
    }

    /// Loads `charms_blobs` configuration from `env`.
    pub fn from_env_with(env: impl Fn(&str) -> Option<String>) -> anyhow::Result<Self> {
        let ic = IcClientConfig::from_env_with(&env)?;
        let canister_id = parse_optional_principal(&env, BLOBS_CANISTER_ENV)?;
        let http_url = non_empty_env(&env, BLOBS_HTTP_URL_ENV)
            .map(|url| normalize_http_url(&url, BLOBS_HTTP_URL_ENV))
            .transpose()?;
        let max_cycles = parse_optional_u128(&env, BLOBS_MAX_CYCLES_ENV)?;
        Ok(Self {
            ic,
            canister_id,
            http_url,
            max_cycles,
        })
    }

    /// Returns true when either an HTTP gateway URL or a `charms_blobs` canister ID is configured.
    pub fn is_read_configured(&self) -> bool {
        self.http_url.is_some() || self.canister_id.is_some()
    }

    /// Returns true when a `charms_blobs` canister ID is configured for Candid calls and writes.
    pub fn is_write_configured(&self) -> bool {
        self.canister_id.is_some()
    }

    /// Overrides the IC HTTP API boundary URL.
    pub fn with_ic_url(mut self, url: impl Into<String>) -> anyhow::Result<Self> {
        self.ic = self.ic.with_ic_url(url)?;
        Ok(self)
    }

    /// Overrides the `charms_blobs` canister principal.
    pub fn with_canister_id(mut self, canister_id: Option<Principal>) -> Self {
        self.canister_id = canister_id;
        self
    }

    /// Overrides the `charms_blobs` HTTP gateway base URL.
    pub fn with_http_url(mut self, http_url: Option<String>) -> anyhow::Result<Self> {
        self.http_url = http_url
            .map(|url| normalize_http_url(&url, "blobs_http_url"))
            .transpose()?;
        Ok(self)
    }

    /// Overrides the cycles wallet canister ID used for `put`.
    pub fn with_cycles_wallet(mut self, wallet: Option<Principal>) -> Self {
        self.ic = self.ic.with_cycles_wallet(wallet);
        self
    }

    /// Overrides the maximum cycles cap for `put`.
    pub fn with_max_cycles(mut self, max_cycles: Option<u128>) -> Self {
        self.max_cycles = max_cycles;
        self
    }

    /// Returns the configured `charms_blobs` canister principal, or an actionable error.
    pub fn require_canister_id(&self) -> anyhow::Result<Principal> {
        self.canister_id.ok_or_else(|| {
            anyhow!(
                "charms_blobs canister is not configured; set {BLOBS_CANISTER_ENV} or pass --blobs-canister"
            )
        })
    }
}

/// Runtime blob size limit and cycle pricing returned by `charms_blobs::get_config`.
#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlobConfig {
    /// Maximum accepted blob size in bytes.
    pub max_blob_bytes: u32,
    /// Flat cycles fee charged on every `put`, including duplicates.
    pub base_fee_cycles: u128,
    /// Cycles charged per byte when storing a new blob.
    pub cycles_per_byte: u128,
}

impl BlobConfig {
    /// Computes the exact cycles required by `charms_blobs::put` for a blob of `blob_len` bytes.
    pub fn required_cycles(&self, blob_len: usize, duplicate: bool) -> anyhow::Result<u128> {
        if duplicate {
            return Ok(self.base_fee_cycles);
        }
        let len = u128::try_from(blob_len).map_err(|_| anyhow!("blob length overflow"))?;
        let byte_fee = len
            .checked_mul(self.cycles_per_byte)
            .ok_or_else(|| anyhow!("blob cycle fee overflow"))?;
        self.base_fee_cycles
            .checked_add(byte_fee)
            .ok_or_else(|| anyhow!("blob cycle fee overflow"))
    }
}

/// Aggregate storage counts returned by `charms_blobs::stats`.
#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlobStats {
    /// Number of distinct blobs stored.
    pub blob_count: u64,
    /// Total payload bytes across all stored blobs.
    pub total_bytes: u64,
}

/// Error returned by `charms_blobs::put`.
#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum PutError {
    /// Submitted blob was empty.
    EmptyBlob,
    /// Submitted blob exceeded the canister's configured maximum size.
    BlobTooLarge {
        /// Submitted blob length in bytes.
        size: u64,
        /// Configured maximum blob size in bytes.
        max_bytes: u64,
    },
    /// Fewer cycles were attached or accepted than required for this `put`.
    InsufficientCycles {
        /// Cycles required to process the `put`.
        required: u128,
        /// Cycles available or accepted from the call.
        available: u128,
    },
    /// Fee calculation overflowed `u128`.
    FeeOverflow,
}

impl fmt::Display for PutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyBlob => f.write_str("blob must not be empty"),
            Self::BlobTooLarge { size, max_bytes } => {
                write!(f, "blob too large: {size} bytes exceeds max {max_bytes}")
            }
            Self::InsufficientCycles {
                required,
                available,
            } => write!(
                f,
                "insufficient cycles for charms_blobs::put: required {required}, available {available}"
            ),
            Self::FeeOverflow => f.write_str("charms_blobs fee calculation overflowed"),
        }
    }
}

impl std::error::Error for PutError {}

/// Client for reading and writing content-addressed blobs against `charms_blobs`.
pub struct BlobsClient<T> {
    transport: T,
    config: BlobsConfig,
}

impl<T> BlobsClient<T> {
    /// Creates a `charms_blobs` client backed by `transport` and `config`.
    pub fn new(transport: T, config: BlobsConfig) -> Self {
        Self { transport, config }
    }

    /// Returns the client configuration.
    pub fn config(&self) -> &BlobsConfig {
        &self.config
    }
}

impl<T: CanisterTransport> BlobsClient<T> {
    /// Fetches a blob by its 32-byte BLAKE3 digest via Candid `get(blob)` and verifies its hash.
    pub async fn get_via_candid(&self, hash: &[u8; 32]) -> anyhow::Result<Option<Vec<u8>>> {
        let canister = self.config.require_canister_id()?;
        let arg = candid::encode_one(ByteArray::new(*hash))
            .context("encoding charms_blobs::get argument")?;
        let reply = self
            .transport
            .query(canister, "get", &arg)
            .await
            .context("calling charms_blobs::get")?;
        let decoded: Option<ByteBuf> =
            candid::decode_one(&reply).context("decoding charms_blobs::get reply")?;
        decoded
            .map(|buf| verify_blob_digest(buf.into_vec(), hash))
            .transpose()
    }

    /// Checks whether a blob with 32-byte BLAKE3 digest `hash` is stored via Candid `has(blob)`.
    pub async fn has(&self, hash: &[u8; 32]) -> anyhow::Result<bool> {
        let canister = self.config.require_canister_id()?;
        let arg = candid::encode_one(ByteArray::new(*hash))
            .context("encoding charms_blobs::has argument")?;
        let reply = self
            .transport
            .query(canister, "has", &arg)
            .await
            .context("calling charms_blobs::has")?;
        candid::decode_one(&reply).context("decoding charms_blobs::has reply")
    }

    /// Queries runtime blob limits and cycle pricing via Candid `get_config()`.
    pub async fn get_config(&self) -> anyhow::Result<BlobConfig> {
        let canister = self.config.require_canister_id()?;
        let arg = candid::encode_args(()).context("encoding charms_blobs::get_config argument")?;
        let reply = self
            .transport
            .query(canister, "get_config", &arg)
            .await
            .context("calling charms_blobs::get_config")?;
        candid::decode_one(&reply).context("decoding charms_blobs::get_config reply")
    }

    /// Queries aggregate storage statistics via Candid `stats()`.
    pub async fn stats(&self) -> anyhow::Result<BlobStats> {
        let canister = self.config.require_canister_id()?;
        let arg = candid::encode_args(()).context("encoding charms_blobs::stats argument")?;
        let reply = self
            .transport
            .query(canister, "stats", &arg)
            .await
            .context("calling charms_blobs::stats")?;
        candid::decode_one(&reply).context("decoding charms_blobs::stats reply")
    }

    /// Stores `blob` in `charms_blobs` via `put(blob)` and verifies the returned 32-byte BLAKE3
    /// digest matches `blake3::hash(blob)`.
    ///
    /// When `config.ic.cycles_wallet` is configured, queries `get_config()` to compute the exact
    /// cycle fee (respecting `config.max_cycles` when set) and forwards `put` via `wallet_call128`.
    pub async fn put(&self, blob: &[u8]) -> anyhow::Result<[u8; 32]> {
        ensure!(
            !blob.is_empty(),
            "cannot store an empty blob in charms_blobs"
        );
        let canister = self.config.require_canister_id()?;
        let expected_hash = *blake3::hash(blob).as_bytes();
        let cycles = if self.config.ic.cycles_wallet.is_some() {
            let cfg = self.get_config().await?;
            ensure!(
                blob.len() <= cfg.max_blob_bytes as usize,
                "blob is {} bytes, exceeding charms_blobs max_blob_bytes {}",
                blob.len(),
                cfg.max_blob_bytes
            );
            let required = cfg.required_cycles(blob.len(), false)?;
            if let Some(cap) = self.config.max_cycles {
                ensure!(
                    required <= cap,
                    "charms_blobs::put requires {required} cycles, exceeding configured max {cap}"
                );
            }
            required
        } else {
            0
        };
        let arg = candid::encode_one(ByteBuf::from(blob.to_vec()))
            .context("encoding charms_blobs::put argument")?;
        let reply = update_with_cycles(
            &self.transport,
            self.config.ic.cycles_wallet,
            canister,
            "put",
            &arg,
            cycles,
        )
        .await
        .context("calling charms_blobs::put")?;
        let result: Result<ByteArray<32>, PutError> =
            candid::decode_one(&reply).context("decoding charms_blobs::put reply")?;
        let returned = result.map_err(|e| anyhow!("charms_blobs::put failed: {e}"))?;
        let returned_hash = returned.into_array();
        ensure!(
            returned_hash == expected_hash,
            "charms_blobs::put returned digest {}, expected {}",
            hex::encode(returned_hash),
            hex::encode(expected_hash)
        );
        Ok(expected_hash)
    }

    /// Stores `blob` only when `has(&blake3::hash(blob))` is false, avoiding duplicate `put` fees.
    pub async fn ensure_put(&self, blob: &[u8]) -> anyhow::Result<[u8; 32]> {
        ensure!(
            !blob.is_empty(),
            "cannot store an empty blob in charms_blobs"
        );
        let expected_hash = *blake3::hash(blob).as_bytes();
        if self.has(&expected_hash).await? {
            return Ok(expected_hash);
        }
        self.put(blob).await
    }

    /// Uploads the attached off-chain spell CBOR of a commitment-backed UTXO transaction if not
    /// already stored, after verifying it matches the transaction's 32-byte `OP_RETURN` digest.
    pub async fn store_utxo_spell(&self, tx: &Tx) -> anyhow::Result<Option<[u8; 32]>> {
        let Some(spell_bytes) = tx.utxo_spell_bytes() else {
            return Ok(None);
        };
        let commitment = tx.utxo_spell_commitment().ok_or_else(|| {
            anyhow!(
                "transaction {} carries off-chain spell bytes without a 32-byte commitment OP_RETURN",
                tx.tx_id()
            )
        })?;
        let actual = *blake3::hash(spell_bytes).as_bytes();
        ensure!(
            actual == commitment,
            "transaction {} off-chain spell digest {} does not match OP_RETURN commitment {}",
            tx.tx_id(),
            hex::encode(actual),
            hex::encode(commitment)
        );
        let stored = self.ensure_put(spell_bytes).await?;
        Ok(Some(stored))
    }
}

impl<T: BlobHttpTransport> BlobsClient<T> {
    /// Fetches a blob by its 32-byte BLAKE3 digest via `GET <http_url>/<64-hex>?format=raw` and
    /// verifies its BLAKE3 digest.
    pub async fn get_via_http(&self, hash: &[u8; 32]) -> anyhow::Result<Option<Vec<u8>>> {
        let base = self.config.http_url.as_deref().ok_or_else(|| {
            anyhow!(
                "charms_blobs HTTP URL is not configured; set {BLOBS_HTTP_URL_ENV} or pass --blobs-http-url"
            )
        })?;
        let url = format!("{base}/{}?format=raw", hex::encode(hash));
        let (status, body) =
            self.transport.get(&url).await.with_context(|| {
                format!("fetching blob {} from HTTP gateway", hex::encode(hash))
            })?;
        match status {
            200 => Ok(Some(verify_blob_digest(body, hash)?)),
            404 => Ok(None),
            _ => {
                let preview = String::from_utf8_lossy(&body[..body.len().min(200)]);
                bail!(
                    "charms_blobs HTTP GET {} returned status {status}: {}",
                    hex::encode(hash),
                    preview.trim()
                )
            }
        }
    }
}

impl<T: CanisterTransport + BlobHttpTransport> BlobsClient<T> {
    /// Fetches a blob by its 32-byte BLAKE3 digest, using `http_url` when configured and falling
    /// back to Candid `get(blob)` against `canister_id`.
    pub async fn get(&self, hash: &[u8; 32]) -> anyhow::Result<Option<Vec<u8>>> {
        if self.config.http_url.is_some() {
            return self.get_via_http(hash).await;
        }
        if self.config.canister_id.is_some() {
            return self.get_via_candid(hash).await;
        }
        bail!(
            "charms_blobs is not configured; set {BLOBS_CANISTER_ENV} or {BLOBS_HTTP_URL_ENV} \
             (or pass --blobs-canister / --blobs-http-url)"
        )
    }

    /// Hydrates a commitment-backed UTXO transaction whose off-chain `spell` bytes are missing by
    /// fetching the blob keyed by its 32-byte BLAKE3 `OP_RETURN` digest.
    pub async fn fetch_utxo_spell(&self, tx: Tx) -> anyhow::Result<Tx> {
        if tx.utxo_spell_bytes().is_some() {
            return Ok(tx);
        }
        let Some(commitment) = tx.utxo_spell_commitment() else {
            return Ok(tx);
        };
        let blob = self.get(&commitment).await?.ok_or_else(|| {
            anyhow!(
                "off-chain spell blob {} for transaction {} was not found in charms_blobs",
                hex::encode(commitment),
                tx.tx_id()
            )
        })?;
        tx.with_utxo_spell(blob)
    }

    /// Hydrates every commitment-backed UTXO transaction in `prev_txs` whose off-chain `spell`
    /// bytes are missing, caching fetched blobs by digest within the batch.
    pub async fn fetch_prev_tx_spells(&self, prev_txs: Vec<Tx>) -> anyhow::Result<Vec<Tx>> {
        let mut cache: BTreeMap<[u8; 32], Vec<u8>> = BTreeMap::new();
        let mut hydrated = Vec::with_capacity(prev_txs.len());
        for tx in prev_txs {
            if tx.utxo_spell_bytes().is_some() {
                hydrated.push(tx);
                continue;
            }
            let Some(commitment) = tx.utxo_spell_commitment() else {
                hydrated.push(tx);
                continue;
            };
            let blob = match cache.get(&commitment) {
                Some(cached) => cached.clone(),
                None => {
                    let fetched = self.get(&commitment).await?.ok_or_else(|| {
                        anyhow!(
                            "off-chain spell blob {} for prev_tx {} was not found in charms_blobs",
                            hex::encode(commitment),
                            tx.tx_id()
                        )
                    })?;
                    cache.insert(commitment, fetched.clone());
                    fetched
                }
            };
            hydrated.push(tx.with_utxo_spell(blob)?);
        }
        Ok(hydrated)
    }
}

/// Parses a 64-character hex string (with optional `0x` prefix) as a 32-byte BLAKE3 digest.
pub fn parse_blob_hash(hex_str: &str) -> anyhow::Result<[u8; 32]> {
    let trimmed = hex_str.trim();
    let trimmed = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let bytes = hex::decode(trimmed).context("blob hash must be valid hex")?;
    bytes
        .try_into()
        .map_err(|v: Vec<u8>| anyhow!("blob hash must be 32 bytes (64 hex chars), got {}", v.len()))
}

fn verify_blob_digest(blob: Vec<u8>, expected: &[u8; 32]) -> anyhow::Result<Vec<u8>> {
    ensure!(
        blob.len() <= MAX_BLOB_RESPONSE_BYTES,
        "fetched blob is {} bytes, exceeding maximum allowed size of {MAX_BLOB_RESPONSE_BYTES} bytes",
        blob.len()
    );
    let actual = *blake3::hash(&blob).as_bytes();
    ensure!(
        &actual == expected,
        "blob BLAKE3 digest mismatch: expected {}, got {}",
        hex::encode(expected),
        hex::encode(actual)
    );
    Ok(blob)
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use std::sync::Mutex;

    /// In-memory `charms_blobs` canister + HTTP gateway fake for unit and integration tests.
    pub struct FakeBlobsTransport {
        pub canister_id: Principal,
        pub wallet_id: Option<Principal>,
        pub config: Mutex<BlobConfig>,
        pub store: Mutex<BTreeMap<[u8; 32], Vec<u8>>>,
        pub corrupt_next_get: Mutex<bool>,
        pub calls: Mutex<Vec<String>>,
    }

    impl FakeBlobsTransport {
        pub fn new(canister_id: Principal) -> Self {
            Self {
                canister_id,
                wallet_id: None,
                config: Mutex::new(BlobConfig {
                    max_blob_bytes: 2 * 1024 * 1024,
                    base_fee_cycles: 50_000_000,
                    cycles_per_byte: 50_000,
                }),
                store: Mutex::new(BTreeMap::new()),
                corrupt_next_get: Mutex::new(false),
                calls: Mutex::new(Vec::new()),
            }
        }

        pub fn with_wallet(mut self, wallet_id: Principal) -> Self {
            self.wallet_id = Some(wallet_id);
            self
        }

        pub fn insert(&self, blob: Vec<u8>) -> [u8; 32] {
            let hash = *blake3::hash(&blob).as_bytes();
            self.store.lock().unwrap().insert(hash, blob);
            hash
        }

        fn handle_put(&self, args: &[u8], attached_cycles: u128) -> anyhow::Result<Vec<u8>> {
            let blob: ByteBuf = candid::decode_one(args)?;
            let cfg = *self.config.lock().unwrap();
            let result: Result<ByteArray<32>, PutError> = if blob.is_empty() {
                Err(PutError::EmptyBlob)
            } else if blob.len() > cfg.max_blob_bytes as usize {
                Err(PutError::BlobTooLarge {
                    size: blob.len() as u64,
                    max_bytes: u64::from(cfg.max_blob_bytes),
                })
            } else {
                let hash = *blake3::hash(&blob).as_bytes();
                let mut store = self.store.lock().unwrap();
                let duplicate = store.contains_key(&hash);
                let required = cfg.required_cycles(blob.len(), duplicate)?;
                if self.wallet_id.is_some() && attached_cycles < required {
                    Err(PutError::InsufficientCycles {
                        required,
                        available: attached_cycles,
                    })
                } else {
                    store.entry(hash).or_insert_with(|| blob.into_vec());
                    Ok(ByteArray::new(hash))
                }
            };
            Ok(candid::encode_one(result)?)
        }
    }

    #[derive(CandidType, Deserialize)]
    struct WalletCall128ArgsMirror {
        canister: Principal,
        method_name: String,
        args: ByteBuf,
        cycles: u128,
    }

    #[derive(CandidType, Deserialize)]
    struct WalletCallResultMirror {
        #[serde(rename = "return")]
        return_bytes: ByteBuf,
    }

    impl CanisterTransport for FakeBlobsTransport {
        async fn query(
            &self,
            canister: Principal,
            method: &str,
            args: &[u8],
        ) -> anyhow::Result<Vec<u8>> {
            ensure!(
                canister == self.canister_id,
                "unexpected canister {canister}"
            );
            self.calls.lock().unwrap().push(format!("query:{method}"));
            match method {
                "get" => {
                    let hash: ByteArray<32> = candid::decode_one(args)?;
                    let mut value = self.store.lock().unwrap().get(&hash.into_array()).cloned();
                    if let Some(bytes) = &mut value {
                        let mut corrupt = self.corrupt_next_get.lock().unwrap();
                        if *corrupt {
                            *corrupt = false;
                            bytes[0] ^= 0xff;
                        }
                    }
                    Ok(candid::encode_one(value.map(ByteBuf::from))?)
                }
                "has" => {
                    let hash: ByteArray<32> = candid::decode_one(args)?;
                    let present = self.store.lock().unwrap().contains_key(&hash.into_array());
                    Ok(candid::encode_one(present)?)
                }
                "get_config" => Ok(candid::encode_one(*self.config.lock().unwrap())?),
                "stats" => {
                    let store = self.store.lock().unwrap();
                    let stats = BlobStats {
                        blob_count: store.len() as u64,
                        total_bytes: store.values().map(|v| v.len() as u64).sum(),
                    };
                    Ok(candid::encode_one(stats)?)
                }
                other => bail!("unexpected query method {other}"),
            }
        }

        async fn update(
            &self,
            canister: Principal,
            method: &str,
            args: &[u8],
        ) -> anyhow::Result<Vec<u8>> {
            if Some(canister) == self.wallet_id && method == "wallet_call128" {
                self.calls
                    .lock()
                    .unwrap()
                    .push("update:wallet_call128".into());
                let fwd: WalletCall128ArgsMirror = candid::decode_one(args)?;
                ensure!(fwd.canister == self.canister_id, "wrong forwarded canister");
                ensure!(fwd.method_name == "put", "wrong forwarded method");
                let inner = self.handle_put(&fwd.args, fwd.cycles)?;
                let ok: Result<WalletCallResultMirror, String> = Ok(WalletCallResultMirror {
                    return_bytes: ByteBuf::from(inner),
                });
                return Ok(candid::encode_one(ok)?);
            }
            ensure!(
                canister == self.canister_id,
                "unexpected canister {canister}"
            );
            self.calls.lock().unwrap().push(format!("update:{method}"));
            match method {
                "put" => self.handle_put(args, 0),
                other => bail!("unexpected update method {other}"),
            }
        }
    }

    impl BlobHttpTransport for FakeBlobsTransport {
        async fn get(&self, url: &str) -> anyhow::Result<(u16, Vec<u8>)> {
            self.calls.lock().unwrap().push(format!("http_get:{url}"));
            let path = url
                .split_once("://")
                .and_then(|(_, rest)| rest.find('/').map(|idx| &rest[idx..]))
                .unwrap_or("");
            let segment = path
                .split_once('?')
                .map_or(path, |(p, _)| p)
                .trim_start_matches('/');
            let Ok(hash) = parse_blob_hash(segment) else {
                return Ok((400, b"Bad Request".to_vec()));
            };
            let Some(mut bytes) = self.store.lock().unwrap().get(&hash).cloned() else {
                return Ok((404, b"Not Found".to_vec()));
            };
            let mut corrupt = self.corrupt_next_get.lock().unwrap();
            if *corrupt {
                *corrupt = false;
                bytes[0] ^= 0xff;
            }
            Ok((200, bytes))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::FakeBlobsTransport;
    use super::*;
    use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness};
    use bitcoin::{absolute::LockTime, hashes::Hash, transaction::Version};
    use charms_client::bitcoin_tx::{
        BitcoinTx, DogecoinTx, LitecoinTx, spell_commitment_op_return,
    };
    use std::collections::HashMap;

    fn env_map(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        move |name| map.get(name).cloned()
    }

    fn commitment_tx(spell_cbor: &[u8]) -> Transaction {
        Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(Txid::from_byte_array([0x11; 32]), 0),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![
                TxOut {
                    value: Amount::from_sat(10_000),
                    script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
                },
                TxOut {
                    value: Amount::ZERO,
                    script_pubkey: spell_commitment_op_return(spell_cbor),
                },
            ],
        }
    }

    #[test]
    fn blobs_config_parses_env_and_applies_overrides() {
        let empty = BlobsConfig::from_env_with(env_map(&[])).unwrap();
        assert!(!empty.is_read_configured());
        assert!(!empty.is_write_configured());
        assert!(empty.require_canister_id().is_err());

        let canister = Principal::from_slice(&[0x42; 10]);
        let wallet = Principal::from_slice(&[0x43; 10]);
        let cfg = BlobsConfig::from_env_with(env_map(&[
            (BLOBS_CANISTER_ENV, &canister.to_text()),
            (BLOBS_HTTP_URL_ENV, "https://blobs.example.com/"),
            (BLOBS_MAX_CYCLES_ENV, "1000000000"),
            (crate::ic::IC_CYCLES_WALLET_ENV, &wallet.to_text()),
        ]))
        .unwrap();
        assert!(cfg.is_read_configured());
        assert!(cfg.is_write_configured());
        assert_eq!(cfg.canister_id, Some(canister));
        assert_eq!(cfg.http_url.as_deref(), Some("https://blobs.example.com"));
        assert_eq!(cfg.max_cycles, Some(1_000_000_000));
        assert_eq!(cfg.ic.cycles_wallet, Some(wallet));

        let overridden = cfg
            .with_http_url(Some("http://127.0.0.1:4943/".into()))
            .unwrap()
            .with_max_cycles(Some(500));
        assert_eq!(
            overridden.http_url.as_deref(),
            Some("http://127.0.0.1:4943")
        );
        assert_eq!(overridden.max_cycles, Some(500));
    }

    #[tokio::test]
    async fn candid_put_get_has_stats_and_digest_verification() {
        let canister = Principal::from_slice(&[0x31; 10]);
        let transport = FakeBlobsTransport::new(canister);
        let config = BlobsConfig::default().with_canister_id(Some(canister));
        let client = BlobsClient::new(&transport, config);

        let payload = b"offchain-spell-cbor-bytes".to_vec();
        let expected_hash = *blake3::hash(&payload).as_bytes();

        assert!(!client.has(&expected_hash).await.unwrap());
        assert_eq!(client.get(&expected_hash).await.unwrap(), None);

        let stored = client.put(&payload).await.unwrap();
        assert_eq!(stored, expected_hash);
        assert!(client.has(&expected_hash).await.unwrap());
        assert_eq!(
            client.get(&expected_hash).await.unwrap(),
            Some(payload.clone())
        );
        assert_eq!(
            client.stats().await.unwrap(),
            BlobStats {
                blob_count: 1,
                total_bytes: payload.len() as u64,
            }
        );

        // ensure_put skips paid update when already stored.
        let calls_before = transport.calls.lock().unwrap().len();
        assert_eq!(client.ensure_put(&payload).await.unwrap(), expected_hash);
        let new_calls: Vec<String> = transport.calls.lock().unwrap()[calls_before..].to_vec();
        assert_eq!(new_calls, vec!["query:has"]);

        // Corrupted Candid reply fails closed on BLAKE3 verification.
        *transport.corrupt_next_get.lock().unwrap() = true;
        let err = client.get(&expected_hash).await.unwrap_err();
        assert!(err.to_string().contains("BLAKE3 digest mismatch"), "{err}");

        // Empty blob is rejected before touching transport.
        assert!(client.put(&[]).await.is_err());
    }

    #[tokio::test]
    async fn wallet_backed_put_computes_exact_cycles_and_enforces_cap() {
        let canister = Principal::from_slice(&[0x32; 10]);
        let wallet = Principal::from_slice(&[0x33; 10]);
        let transport = FakeBlobsTransport::new(canister).with_wallet(wallet);
        let payload = vec![0xaa; 100];
        let expected_fee = 50_000_000u128 + 100 * 50_000;

        let capped = BlobsClient::new(
            &transport,
            BlobsConfig::default()
                .with_canister_id(Some(canister))
                .with_cycles_wallet(Some(wallet))
                .with_max_cycles(Some(expected_fee - 1)),
        );
        let err = capped.put(&payload).await.unwrap_err();
        assert!(
            err.to_string().contains("exceeding configured max"),
            "{err}"
        );

        let client = BlobsClient::new(
            &transport,
            BlobsConfig::default()
                .with_canister_id(Some(canister))
                .with_cycles_wallet(Some(wallet))
                .with_max_cycles(Some(expected_fee)),
        );
        let hash = client.put(&payload).await.unwrap();
        assert_eq!(hash, *blake3::hash(&payload).as_bytes());
        assert!(
            transport
                .calls
                .lock()
                .unwrap()
                .iter()
                .any(|c| c == "update:wallet_call128")
        );
    }

    #[tokio::test]
    async fn http_gateway_get_verifies_blake3_and_handles_404() {
        let canister = Principal::from_slice(&[0x34; 10]);
        let transport = FakeBlobsTransport::new(canister);
        let payload = b"http-gateway-blob".to_vec();
        let hash = transport.insert(payload.clone());

        // Read-only client configured with HTTP URL alone (no canister_id) works.
        let client = BlobsClient::new(
            &transport,
            BlobsConfig::default()
                .with_http_url(Some("https://blobs.example.com".into()))
                .unwrap(),
        );
        assert_eq!(client.get(&hash).await.unwrap(), Some(payload));
        assert_eq!(client.get(&[0x99; 32]).await.unwrap(), None);

        *transport.corrupt_next_get.lock().unwrap() = true;
        let err = client.get(&hash).await.unwrap_err();
        assert!(err.to_string().contains("BLAKE3 digest mismatch"), "{err}");

        // Oversized blob exceeding MAX_BLOB_RESPONSE_BYTES is rejected before hashing.
        let oversized = vec![0x5a; MAX_BLOB_RESPONSE_BYTES + 1];
        let oversized_hash = transport.insert(oversized);
        let err = client.get(&oversized_hash).await.unwrap_err();
        assert!(
            err.to_string().contains("exceeding maximum allowed size"),
            "{err}"
        );

        let candid_client = BlobsClient::new(
            &transport,
            BlobsConfig::default().with_canister_id(Some(canister)),
        );
        let err = candid_client.get(&oversized_hash).await.unwrap_err();
        assert!(
            err.to_string().contains("exceeding maximum allowed size"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn utxo_spell_store_and_hydration_works_for_all_three_utxo_chains() {
        let canister = Principal::from_slice(&[0x35; 10]);
        let transport = FakeBlobsTransport::new(canister);
        let client = BlobsClient::new(
            &transport,
            BlobsConfig::default().with_canister_id(Some(canister)),
        );

        let spell_a = b"utxo-spell-cbor-a".to_vec();
        let spell_b = b"utxo-spell-cbor-b".to_vec();
        let spell_c = b"utxo-spell-cbor-c".to_vec();
        let tx_a = commitment_tx(&spell_a);
        let tx_b = commitment_tx(&spell_b);
        let tx_c = commitment_tx(&spell_c);

        let ext_a = Tx::Bitcoin(BitcoinTx::extended(
            tx_a.clone(),
            Some(spell_a.clone()),
            None,
        ));
        let ext_b = Tx::Litecoin(LitecoinTx::extended(
            tx_b.clone(),
            Some(spell_b.clone()),
            None,
        ));
        let ext_c = Tx::Dogecoin(DogecoinTx::extended(
            tx_c.clone(),
            Some(spell_c.clone()),
            None,
        ));

        assert_eq!(
            client.store_utxo_spell(&ext_a).await.unwrap(),
            Some(*blake3::hash(&spell_a).as_bytes())
        );
        assert_eq!(
            client.store_utxo_spell(&ext_b).await.unwrap(),
            Some(*blake3::hash(&spell_b).as_bytes())
        );
        assert_eq!(
            client.store_utxo_spell(&ext_c).await.unwrap(),
            Some(*blake3::hash(&spell_c).as_bytes())
        );

        // Bare commitment transactions hydrate cleanly across all three UTXO chains.
        let hydrated = client
            .fetch_prev_tx_spells(vec![
                Tx::Bitcoin(BitcoinTx::Simple(tx_a.clone())),
                Tx::Litecoin(LitecoinTx::Simple(tx_b)),
                Tx::Dogecoin(DogecoinTx::Simple(tx_c)),
            ])
            .await
            .unwrap();
        assert_eq!(hydrated, vec![ext_a, ext_b, ext_c]);

        // Mismatched attachment refuses to upload.
        let bad = Tx::Bitcoin(BitcoinTx::extended(tx_a, Some(b"wrong".to_vec()), None));
        let err = client.store_utxo_spell(&bad).await.unwrap_err();
        assert!(
            err.to_string()
                .contains("does not match OP_RETURN commitment"),
            "{err}"
        );
    }
}

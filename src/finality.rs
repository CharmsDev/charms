//! Client for the proof-of-work finality canisters (`finality_bitcoin`, `finality_litecoin`,
//! and `finality_dogecoin`).
//!
//! Fetches Falcon-1024 finality certificates via `submit_headers` and `certify_final`, verifies
//! returned signatures against pinned finality keys when available, and attaches
//! [`FinalityCert`] onto [`charms_client::bitcoin_tx::UtxoTx::Extended`].

use crate::ic::{
    CanisterTransport, IcClientConfig, parse_optional_principal, parse_optional_u128,
    update_with_cycles,
};
use anyhow::{Context, anyhow, bail, ensure};
use bitcoin::{Transaction, consensus::deserialize, hashes::Hash};
use candid::{CandidType, Principal};
use charms_client::{
    VerificationPins,
    attestation::FALCON_1024_SIG_LEN,
    finality::{
        FinalityCert, bitcoin_finality_message, dogecoin_finality_message,
        litecoin_finality_message, verify_falcon_finality,
    },
    pins::FALCON_1024_PUBKEY_LEN,
    tx::{Chain, EnchantedTx, Tx},
};
use charms_data::TxId;
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;
use serde_with::{DisplayFromStr, hex::Hex, serde_as};
use std::{collections::BTreeMap, path::Path};
use teevm_core::{SignatureScheme, public_key_decodes};

/// Environment variable setting the `finality_bitcoin` canister principal.
pub const FINALITY_BITCOIN_CANISTER_ENV: &str = "CHARMS_FINALITY_BITCOIN_CANISTER";
/// Environment variable setting the `finality_litecoin` canister principal.
pub const FINALITY_LITECOIN_CANISTER_ENV: &str = "CHARMS_FINALITY_LITECOIN_CANISTER";
/// Environment variable setting the `finality_dogecoin` canister principal.
pub const FINALITY_DOGECOIN_CANISTER_ENV: &str = "CHARMS_FINALITY_DOGECOIN_CANISTER";
/// Environment variable overriding the cycles attached to `certify_final` via a cycles wallet.
pub const FINALITY_CERTIFY_CYCLES_ENV: &str = "CHARMS_FINALITY_CERTIFY_CYCLES";

/// Default cycles charged by each PoW finality canister's `certify_final` update call.
pub const POW_FINALITY_CERTIFY_CYCLES: u128 = 5_000_000_000;

/// Byte length of an 80-byte pure PoW block header.
pub const PURE_HEADER_LEN: usize = 80;
/// Maximum raw transaction size accepted by `certify_final` (1 MB).
pub const MAX_TX_BYTES: usize = 1_000_000;
/// Maximum Merkle branch depth accepted by `certify_final`.
pub const MAX_MERKLE_BRANCH_LEN: usize = 32;
/// Maximum serialized byte size of a single `submit_headers` batch (1.5 MB).
pub const MAX_BATCH_BYTES: usize = 1_500_000;
/// Maximum headers per `submit_headers` batch on `finality_bitcoin`.
pub const BITCOIN_MAX_HEADERS_PER_BATCH: usize = 256;
/// Maximum headers per `submit_headers` batch on `finality_litecoin`.
pub const LITECOIN_MAX_HEADERS_PER_BATCH: usize = 128;
/// Maximum headers per `submit_headers` batch on `finality_dogecoin`.
pub const DOGECOIN_MAX_HEADERS_PER_BATCH: usize = 64;
/// Maximum wire header size (including AuxPoW) accepted by `finality_dogecoin`.
pub const DOGECOIN_MAX_WIRE_HEADER_BYTES: usize = 100_000;

/// Endpoint and per-chain canister-ID configuration for [`PowFinalityClient`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PowFinalityConfig {
    /// Shared IC boundary URL, optional cycles wallet, and optional test root key.
    pub ic: IcClientConfig,
    /// Cycles attached to `certify_final` when `ic.cycles_wallet` is configured.
    pub certify_cycles: u128,
    /// `finality_bitcoin` canister principal.
    pub bitcoin_canister: Option<Principal>,
    /// `finality_litecoin` canister principal.
    pub litecoin_canister: Option<Principal>,
    /// `finality_dogecoin` canister principal.
    pub dogecoin_canister: Option<Principal>,
}

impl Default for PowFinalityConfig {
    fn default() -> Self {
        Self {
            ic: IcClientConfig::default(),
            certify_cycles: POW_FINALITY_CERTIFY_CYCLES,
            bitcoin_canister: None,
            litecoin_canister: None,
            dogecoin_canister: None,
        }
    }
}

impl PowFinalityConfig {
    /// Loads PoW finality client configuration from the process environment.
    pub fn from_env() -> anyhow::Result<Self> {
        Self::from_env_with(|name| std::env::var(name).ok())
    }

    /// Loads PoW finality client configuration from `env`.
    pub fn from_env_with(env: impl Fn(&str) -> Option<String>) -> anyhow::Result<Self> {
        let ic = IcClientConfig::from_env_with(&env)?;
        let certify_cycles = parse_optional_u128(&env, FINALITY_CERTIFY_CYCLES_ENV)?
            .unwrap_or(POW_FINALITY_CERTIFY_CYCLES);
        let bitcoin_canister = parse_optional_principal(&env, FINALITY_BITCOIN_CANISTER_ENV)?;
        let litecoin_canister = parse_optional_principal(&env, FINALITY_LITECOIN_CANISTER_ENV)?;
        let dogecoin_canister = parse_optional_principal(&env, FINALITY_DOGECOIN_CANISTER_ENV)?;
        Ok(Self {
            ic,
            certify_cycles,
            bitcoin_canister,
            litecoin_canister,
            dogecoin_canister,
        })
    }

    /// Overrides the IC HTTP API boundary URL.
    pub fn with_ic_url(mut self, url: impl Into<String>) -> anyhow::Result<Self> {
        self.ic = self.ic.with_ic_url(url)?;
        Ok(self)
    }

    /// Overrides the cycles wallet canister ID.
    pub fn with_cycles_wallet(mut self, wallet: Option<Principal>) -> Self {
        self.ic = self.ic.with_cycles_wallet(wallet);
        self
    }

    /// Overrides the cycles attached per `certify_final` call.
    pub fn with_certify_cycles(mut self, cycles: u128) -> Self {
        self.certify_cycles = cycles;
        self
    }

    /// Overrides the finality canister ID for a PoW UTXO chain.
    pub fn with_canister_for(
        mut self,
        chain: Chain,
        canister: Option<Principal>,
    ) -> anyhow::Result<Self> {
        match chain {
            Chain::Bitcoin => self.bitcoin_canister = canister,
            Chain::Litecoin => self.litecoin_canister = canister,
            Chain::Dogecoin => self.dogecoin_canister = canister,
            Chain::Cardano | Chain::Ethereum => {
                bail!(
                    "chain {} does not use a PoW finality canister",
                    chain.as_ref()
                )
            }
        }
        Ok(self)
    }

    /// Returns the configured finality canister principal for `chain`, or an actionable error.
    pub fn canister_for(&self, chain: Chain) -> anyhow::Result<Principal> {
        match chain {
            Chain::Bitcoin => self.bitcoin_canister.ok_or_else(|| {
                anyhow!(
                    "bitcoin finality canister is not configured; set {FINALITY_BITCOIN_CANISTER_ENV} or pass --finality-canister"
                )
            }),
            Chain::Litecoin => self.litecoin_canister.ok_or_else(|| {
                anyhow!(
                    "litecoin finality canister is not configured; set {FINALITY_LITECOIN_CANISTER_ENV} or pass --finality-canister"
                )
            }),
            Chain::Dogecoin => self.dogecoin_canister.ok_or_else(|| {
                anyhow!(
                    "finality canister for {} is not configured; set {FINALITY_DOGECOIN_CANISTER_ENV} or pass --finality-canister",
                    chain.as_ref()
                )
            }),
            Chain::Cardano | Chain::Ethereum => {
                bail!("chain {} does not use a PoW finality canister", chain.as_ref())
            }
        }
    }
}

/// Summary of a PoW finality canister's canonical tip returned by `tip()`.
#[serde_as]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TipInfo {
    /// Canonical tip height.
    pub height: u64,
    /// Canonical tip block hash (32 bytes, internal byte order).
    #[serde_as(as = "Hex")]
    pub hash: [u8; 32],
    /// Canonical tip header timestamp (Unix seconds).
    pub time: u32,
    /// Cumulative chainwork from the checkpoint (32 bytes, big-endian).
    #[serde_as(as = "Hex")]
    pub chainwork: [u8; 32],
}

/// Result of a single `submit_headers` canister update call.
#[serde_as]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmitHeadersResult {
    /// Number of newly accepted headers in the batch.
    pub accepted: u32,
    /// Canonical tip height after applying the batch.
    pub tip_height: u64,
    /// Canonical tip block hash (32 bytes, internal byte order) after applying the batch.
    #[serde_as(as = "Hex")]
    pub tip_hash: [u8; 32],
}

/// Aggregate result across one or more chunked `submit_headers` calls.
#[serde_as]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmitHeadersSummary {
    /// Number of `submit_headers` canister calls issued.
    pub batches: usize,
    /// Total newly accepted headers across all batches.
    pub accepted: u32,
    /// Canonical tip height after the final batch.
    pub tip_height: u64,
    /// Canonical tip block hash (32 bytes, internal byte order) after the final batch.
    #[serde_as(as = "Hex")]
    pub tip_hash: [u8; 32],
}

/// Transaction inclusion proof passed to a PoW finality canister's `certify_final` method.
#[serde_as]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PowFinalityProof {
    /// Consensus-encoded raw transaction bytes.
    #[serde_as(as = "Hex")]
    pub tx: Vec<u8>,
    /// Canonical block hash containing `tx` (32 bytes, internal byte order).
    #[serde_as(as = "Hex")]
    pub block_hash: [u8; 32],
    /// Sibling 32-byte Merkle branch hashes from leaf to root (internal byte order).
    #[serde_as(as = "Vec<Hex>")]
    pub merkle_branch: Vec<[u8; 32]>,
    /// Zero-based transaction index within the block.
    pub tx_index: u32,
}

/// Inclusion proof and optional wire headers used to certify a UTXO transaction's finality.
#[serde_as]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PowFinalityBundle {
    /// Canonical block hash containing the transaction (32 bytes, internal byte order).
    #[serde_as(as = "Hex")]
    pub block_hash: [u8; 32],
    /// Sibling 32-byte Merkle branch hashes from leaf to root (internal byte order).
    #[serde_as(as = "Vec<Hex>")]
    pub merkle_branch: Vec<[u8; 32]>,
    /// Zero-based transaction index within the block.
    pub tx_index: u32,
    /// Optional wire block headers to submit via `submit_headers` before `certify_final`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde_as(as = "Vec<Hex>")]
    pub headers: Vec<Vec<u8>>,
}

#[serde_as]
#[derive(Clone, Debug, Deserialize)]
struct FinalityProofsFile(
    #[serde_as(as = "BTreeMap<DisplayFromStr, _>")] BTreeMap<TxId, PowFinalityBundle>,
);

/// Reads a YAML or JSON map of `txid -> PowFinalityBundle` from `path`.
pub fn read_finality_proofs(path: &Path) -> anyhow::Result<BTreeMap<TxId, PowFinalityBundle>> {
    let data = std::fs::read(crate::utils::open_path(path))
        .with_context(|| format!("reading finality proofs {}", path.display()))?;
    let parsed: FinalityProofsFile = serde_yaml::from_slice(&data)
        .with_context(|| format!("parsing finality proofs {}", path.display()))?;
    Ok(parsed.0)
}

#[derive(CandidType, Deserialize, Clone, Debug)]
struct CandidTipInfo {
    height: u64,
    hash: ByteBuf,
    time: u32,
    chainwork: ByteBuf,
}

#[derive(CandidType, Deserialize, Clone, Debug)]
struct CandidSubmitHeadersResult {
    accepted: u32,
    tip_height: u64,
    tip_hash: ByteBuf,
}

#[derive(CandidType, Deserialize, Clone, Debug)]
struct CandidFinalityProof {
    tx: ByteBuf,
    block_hash: ByteBuf,
    merkle_branch: Vec<ByteBuf>,
    tx_index: u32,
}

#[derive(CandidType, Deserialize, Clone, Debug)]
struct CandidFinalityCert {
    block_height: u64,
    signature: ByteBuf,
}

/// Client for the Bitcoin, Litecoin, and third UTXO chain PoW finality canisters.
pub struct PowFinalityClient<T> {
    transport: T,
    config: PowFinalityConfig,
}

impl<T> PowFinalityClient<T> {
    /// Creates a PoW finality client backed by `transport` and `config`.
    pub fn new(transport: T, config: PowFinalityConfig) -> Self {
        Self { transport, config }
    }

    /// Returns the client configuration.
    pub fn config(&self) -> &PowFinalityConfig {
        &self.config
    }
}

impl<T: CanisterTransport> PowFinalityClient<T> {
    /// Queries the canonical header-tree tip of the finality canister for `chain`.
    ///
    /// This is an uncertified IC query for operational inspection only; do not rely on it as
    /// consensus-certified state.
    pub async fn tip(&self, chain: Chain) -> anyhow::Result<TipInfo> {
        let canister = self.config.canister_for(chain)?;
        let arg = candid::encode_args(()).context("encoding finality::tip argument")?;
        let reply = self
            .transport
            .query(canister, "tip", &arg)
            .await
            .with_context(|| format!("calling {} finality::tip", chain.as_ref()))?;
        let raw: CandidTipInfo =
            candid::decode_one(&reply).context("decoding finality::tip reply")?;
        Ok(TipInfo {
            height: raw.height,
            hash: fixed_32(raw.hash.into_vec(), "tip.hash")?,
            time: raw.time,
            chainwork: fixed_32(raw.chainwork.into_vec(), "tip.chainwork")?,
        })
    }

    /// Queries and validates the 1,793-byte Falcon-1024 verifying key of `chain`'s finality canister.
    ///
    /// This is an uncertified IC query; callers must compare the returned key against the
    /// deployment's pinned finality verifying key rather than trusting the query response directly.
    pub async fn vkey(&self, chain: Chain) -> anyhow::Result<Vec<u8>> {
        let canister = self.config.canister_for(chain)?;
        let arg = candid::encode_args(()).context("encoding finality::vkey argument")?;
        let reply = self
            .transport
            .query(canister, "vkey", &arg)
            .await
            .with_context(|| format!("calling {} finality::vkey", chain.as_ref()))?;
        let result: Result<String, String> =
            candid::decode_one(&reply).context("decoding finality::vkey reply")?;
        let vkey_hex =
            result.map_err(|e| anyhow!("{} finality canister vkey failed: {e}", chain.as_ref()))?;
        let trimmed = vkey_hex.trim();
        ensure!(
            trimmed.len() == FALCON_1024_PUBKEY_LEN * 2,
            "{} finality vkey hex must be {} chars, got {}",
            chain.as_ref(),
            FALCON_1024_PUBKEY_LEN * 2,
            trimmed.len()
        );
        let bytes = hex::decode(trimmed).with_context(|| {
            format!("{} finality canister returned non-hex vkey", chain.as_ref())
        })?;
        ensure!(
            bytes.len() == FALCON_1024_PUBKEY_LEN,
            "{} finality vkey must be {FALCON_1024_PUBKEY_LEN} bytes, got {}",
            chain.as_ref(),
            bytes.len()
        );
        ensure!(
            public_key_decodes(SignatureScheme::Fn_Dsa_1024_V0_4_0, &bytes),
            "{} finality vkey is not a valid Falcon-1024 verifying key",
            chain.as_ref()
        );
        Ok(bytes)
    }

    /// Permissionlessly submits wire block headers to `chain`'s finality canister, chunking
    /// automatically into batches within the canister's header-count and byte-size limits.
    pub async fn submit_headers(
        &self,
        chain: Chain,
        headers: &[Vec<u8>],
    ) -> anyhow::Result<SubmitHeadersSummary> {
        ensure!(!headers.is_empty(), "headers must not be empty");
        let canister = self.config.canister_for(chain)?;
        let chunks = chunk_headers(chain, headers)?;
        let mut total_accepted: u32 = 0;
        let mut last = None;

        for (batch_idx, chunk) in chunks.iter().enumerate() {
            let payload: Vec<ByteBuf> = chunk.iter().map(|h| ByteBuf::from(h.to_vec())).collect();
            let arg = candid::encode_one(&payload)
                .context("encoding finality::submit_headers argument")?;
            let reply = self
                .transport
                .update(canister, "submit_headers", &arg)
                .await
                .with_context(|| {
                    format!(
                        "calling {} finality::submit_headers (batch {}/{})",
                        chain.as_ref(),
                        batch_idx + 1,
                        chunks.len()
                    )
                })?;
            let result: Result<CandidSubmitHeadersResult, String> =
                candid::decode_one(&reply).context("decoding finality::submit_headers reply")?;
            let raw = result.map_err(|e| {
                anyhow!(
                    "{} finality::submit_headers rejected batch {}/{}: {e}",
                    chain.as_ref(),
                    batch_idx + 1,
                    chunks.len()
                )
            })?;
            let parsed = SubmitHeadersResult {
                accepted: raw.accepted,
                tip_height: raw.tip_height,
                tip_hash: fixed_32(raw.tip_hash.into_vec(), "submit_headers.tip_hash")?,
            };
            total_accepted = total_accepted.saturating_add(parsed.accepted);
            last = Some(parsed);
        }

        let last = last.expect("non-empty chunks");
        Ok(SubmitHeadersSummary {
            batches: chunks.len(),
            accepted: total_accepted,
            tip_height: last.tip_height,
            tip_hash: last.tip_hash,
        })
    }

    /// Calls `certify_final` on `chain`'s finality canister and returns the Falcon-1024
    /// [`FinalityCert`].
    ///
    /// When `pins` is provided, fails closed if `chain`'s Falcon-1024 finality key is unset or if
    /// the returned signature does not verify under the pinned key.
    pub async fn certify_final(
        &self,
        chain: Chain,
        proof: &PowFinalityProof,
        pins: Option<&VerificationPins>,
    ) -> anyhow::Result<FinalityCert> {
        let canister = self.config.canister_for(chain)?;
        let pinned_vkey = pins
            .map(|pins| require_finality_vkey(chain, pins))
            .transpose()?;
        validate_proof(proof)?;
        let tx: Transaction =
            deserialize(&proof.tx).context("finality proof tx is not a valid UTXO transaction")?;
        ensure!(
            tx.base_size() != 64,
            "64-byte UTXO transactions cannot be certified against a Bitcoin-style Merkle tree"
        );
        let txid = tx.compute_txid().to_byte_array();

        let candid_proof = CandidFinalityProof {
            tx: ByteBuf::from(proof.tx.clone()),
            block_hash: ByteBuf::from(proof.block_hash.to_vec()),
            merkle_branch: proof
                .merkle_branch
                .iter()
                .map(|h| ByteBuf::from(h.to_vec()))
                .collect(),
            tx_index: proof.tx_index,
        };
        let arg = candid::encode_one(&candid_proof)
            .context("encoding finality::certify_final argument")?;
        let reply = update_with_cycles(
            &self.transport,
            self.config.ic.cycles_wallet,
            canister,
            "certify_final",
            &arg,
            self.config.certify_cycles,
        )
        .await
        .with_context(|| format!("calling {} finality::certify_final", chain.as_ref()))?;
        let result: Result<CandidFinalityCert, String> =
            candid::decode_one(&reply).context("decoding finality::certify_final reply")?;
        let raw = result.map_err(|e| {
            anyhow!(
                "{} finality::certify_final rejected proof: {e}",
                chain.as_ref()
            )
        })?;
        ensure!(
            raw.signature.len() == FALCON_1024_SIG_LEN,
            "{} finality canister returned {}-byte signature, expected {FALCON_1024_SIG_LEN}",
            chain.as_ref(),
            raw.signature.len()
        );
        let cert = FinalityCert {
            block_height: raw.block_height,
            signature: raw.signature.into_vec(),
        };
        if let Some(vkey) = pinned_vkey {
            let msg = finality_message_for(chain, &txid, cert.block_height)?;
            ensure!(
                verify_falcon_finality(Some(vkey), &msg, &cert.signature),
                "{} finality certificate did not verify under the pinned Falcon-1024 finality vkey",
                chain.as_ref()
            );
        }
        Ok(cert)
    }

    /// Submits any headers in `bundle`, fetches a Falcon-1024 finality certificate for `tx`, and
    /// attaches it as `UtxoTx::Extended.finality` (preserving any attached off-chain spell bytes).
    ///
    /// When `pins` is provided, fails closed before issuing network calls if the chain's
    /// Falcon-1024 finality key is unset.
    pub async fn certify_tx(
        &self,
        tx: Tx,
        bundle: &PowFinalityBundle,
        pins: Option<&VerificationPins>,
    ) -> anyhow::Result<Tx> {
        let chain = Chain::from(&tx);
        let raw_tx = tx.utxo_consensus_bytes()?;
        if let Some(pins) = pins {
            let _ = require_finality_vkey(chain, pins)?;
        }
        if !bundle.headers.is_empty() {
            self.submit_headers(chain, &bundle.headers).await?;
        }
        let proof = PowFinalityProof {
            tx: raw_tx,
            block_hash: bundle.block_hash,
            merkle_branch: bundle.merkle_branch.clone(),
            tx_index: bundle.tx_index,
        };
        let cert = self.certify_final(chain, &proof, pins).await?;
        let attached = tx.with_utxo_finality(cert)?;
        if let Some(pins) = pins {
            ensure!(
                attached.proven_final_with_pins(pins),
                "attached {} finality certificate failed proven_final_with_pins check",
                chain.as_ref()
            );
        }
        Ok(attached)
    }

    /// Fetches and attaches PoW finality certificates for every UTXO transaction in `prev_txs`
    /// named in `proofs`. Fails fast before issuing network calls if any entry in `proofs` does
    /// not match a UTXO transaction in `prev_txs` or if `pins` lacks a finality key for that chain.
    pub async fn attach_prev_tx_finality(
        &self,
        prev_txs: Vec<Tx>,
        proofs: &BTreeMap<TxId, PowFinalityBundle>,
        pins: Option<&VerificationPins>,
    ) -> anyhow::Result<Vec<Tx>> {
        if proofs.is_empty() {
            return Ok(prev_txs);
        }
        let by_id: BTreeMap<TxId, Chain> = prev_txs
            .iter()
            .map(|tx| (tx.tx_id(), Chain::from(tx)))
            .collect();
        for txid in proofs.keys() {
            let Some(&chain) = by_id.get(txid) else {
                bail!("finality proof entry {txid} does not match any transaction in prev_txs");
            };
            let _ = self.config.canister_for(chain)?;
            if let Some(pins) = pins {
                let _ = require_finality_vkey(chain, pins)?;
            }
        }

        let mut updated = Vec::with_capacity(prev_txs.len());
        for tx in prev_txs {
            let txid = tx.tx_id();
            if let Some(bundle) = proofs.get(&txid) {
                updated.push(self.certify_tx(tx, bundle, pins).await?);
            } else {
                updated.push(tx);
            }
        }
        Ok(updated)
    }
}

fn fixed_32(bytes: Vec<u8>, field: &str) -> anyhow::Result<[u8; 32]> {
    bytes
        .try_into()
        .map_err(|v: Vec<u8>| anyhow!("{field} must be 32 bytes, got {}", v.len()))
}

fn validate_proof(proof: &PowFinalityProof) -> anyhow::Result<()> {
    ensure!(!proof.tx.is_empty(), "finality proof tx must not be empty");
    ensure!(
        proof.tx.len() <= MAX_TX_BYTES,
        "finality proof tx is {} bytes, exceeding max {MAX_TX_BYTES}",
        proof.tx.len()
    );
    ensure!(
        proof.merkle_branch.len() <= MAX_MERKLE_BRANCH_LEN,
        "finality proof merkle_branch has {} hashes, exceeding max {MAX_MERKLE_BRANCH_LEN}",
        proof.merkle_branch.len()
    );
    Ok(())
}

fn batch_limits_for(chain: Chain) -> anyhow::Result<(usize, usize, bool)> {
    match chain {
        Chain::Bitcoin => Ok((BITCOIN_MAX_HEADERS_PER_BATCH, PURE_HEADER_LEN, true)),
        Chain::Litecoin => Ok((LITECOIN_MAX_HEADERS_PER_BATCH, PURE_HEADER_LEN, true)),
        Chain::Dogecoin => Ok((
            DOGECOIN_MAX_HEADERS_PER_BATCH,
            DOGECOIN_MAX_WIRE_HEADER_BYTES,
            false,
        )),
        Chain::Cardano | Chain::Ethereum => {
            bail!(
                "chain {} does not use a PoW finality canister",
                chain.as_ref()
            )
        }
    }
}

fn chunk_headers<'a>(chain: Chain, headers: &'a [Vec<u8>]) -> anyhow::Result<Vec<Vec<&'a [u8]>>> {
    let (max_headers, max_header_bytes, exact_80) = batch_limits_for(chain)?;
    let mut chunks: Vec<Vec<&'a [u8]>> = Vec::new();
    let mut current: Vec<&'a [u8]> = Vec::new();
    let mut current_bytes: usize = 0;

    for (idx, header) in headers.iter().enumerate() {
        if exact_80 {
            ensure!(
                header.len() == PURE_HEADER_LEN,
                "header[{idx}] for {} must be exactly {PURE_HEADER_LEN} bytes, got {}",
                chain.as_ref(),
                header.len()
            );
        } else {
            ensure!(
                header.len() >= PURE_HEADER_LEN && header.len() <= max_header_bytes,
                "header[{idx}] for {} length {} outside [{PURE_HEADER_LEN}, {max_header_bytes}]",
                chain.as_ref(),
                header.len()
            );
        }
        let would_exceed_count = current.len() >= max_headers;
        let would_exceed_bytes = current_bytes.saturating_add(header.len()) > MAX_BATCH_BYTES;
        if !current.is_empty() && (would_exceed_count || would_exceed_bytes) {
            chunks.push(current);
            current = Vec::new();
            current_bytes = 0;
        }
        current.push(header.as_slice());
        current_bytes = current_bytes.saturating_add(header.len());
    }
    if !current.is_empty() {
        chunks.push(current);
    }
    Ok(chunks)
}

fn finality_message_for(
    chain: Chain,
    txid: &[u8; 32],
    block_height: u64,
) -> anyhow::Result<[u8; 32]> {
    match chain {
        Chain::Bitcoin => Ok(bitcoin_finality_message(txid, block_height)),
        Chain::Litecoin => Ok(litecoin_finality_message(txid, block_height)),
        Chain::Dogecoin => Ok(dogecoin_finality_message(txid, block_height)),
        Chain::Cardano | Chain::Ethereum => {
            bail!(
                "chain {} does not use a PoW finality canister",
                chain.as_ref()
            )
        }
    }
}

fn finality_vkey_for(chain: Chain, pins: &VerificationPins) -> Option<&[u8]> {
    match chain {
        Chain::Bitcoin => pins.finality_vkeys.bitcoin.as_deref(),
        Chain::Litecoin => pins.finality_vkeys.litecoin.as_deref(),
        Chain::Dogecoin => pins.finality_vkeys.dogecoin.as_deref(),
        Chain::Cardano | Chain::Ethereum => None,
    }
}

fn require_finality_vkey<'a>(
    chain: Chain,
    pins: &'a VerificationPins,
) -> anyhow::Result<&'a [u8]> {
    let env_var = match chain {
        Chain::Bitcoin => "CHARMS_V16_BITCOIN_FINALITY_VKEY",
        Chain::Litecoin => "CHARMS_V16_LITECOIN_FINALITY_VKEY",
        Chain::Dogecoin => "CHARMS_V16_DOGECOIN_FINALITY_VKEY",
        Chain::Cardano | Chain::Ethereum => {
            bail!(
                "chain {} does not use a PoW finality canister",
                chain.as_ref()
            )
        }
    };
    finality_vkey_for(chain, pins).ok_or_else(|| {
        anyhow!(
            "{} finality verifying key is not pinned (set {env_var} or CHARMS_V16_PINS_FILE); \
             refusing to accept unverified finality certificate",
            chain.as_ref()
        )
    })
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use bitcoin::secp256k1::rand::{SeedableRng, rngs::StdRng};
    use charms_client::attestation::test_support::{keygen_falcon_1024, sign_falcon_1024};
    use std::sync::Mutex;

    /// In-memory PoW finality canister fake supporting all three UTXO chains.
    pub struct FakeFinalityTransport {
        pub canisters: BTreeMap<Principal, Chain>,
        pub wallet_id: Option<Principal>,
        pub keys: BTreeMap<Chain, (Vec<u8>, Vec<u8>)>,
        pub block_heights: BTreeMap<Chain, u64>,
        pub submitted_batches: Mutex<Vec<(Chain, usize)>>,
        pub certified_txids: Mutex<Vec<(Chain, [u8; 32])>>,
        pub tamper_next_signature: Mutex<bool>,
    }

    impl FakeFinalityTransport {
        pub fn new(
            btc_canister: Principal,
            ltc_canister: Principal,
            doge_canister: Principal,
        ) -> Self {
            let mut rng = StdRng::seed_from_u64(909);
            let btc = keygen_falcon_1024(&mut rng);
            let ltc = keygen_falcon_1024(&mut rng);
            let doge = keygen_falcon_1024(&mut rng);
            Self {
                canisters: BTreeMap::from([
                    (btc_canister, Chain::Bitcoin),
                    (ltc_canister, Chain::Litecoin),
                    (doge_canister, Chain::Dogecoin),
                ]),
                wallet_id: None,
                keys: BTreeMap::from([
                    (Chain::Bitcoin, btc),
                    (Chain::Litecoin, ltc),
                    (Chain::Dogecoin, doge),
                ]),
                block_heights: BTreeMap::from([
                    (Chain::Bitcoin, 980_000),
                    (Chain::Litecoin, 3_232_000),
                    (Chain::Dogecoin, 6_508_000),
                ]),
                submitted_batches: Mutex::new(Vec::new()),
                certified_txids: Mutex::new(Vec::new()),
                tamper_next_signature: Mutex::new(false),
            }
        }

        pub fn with_wallet(mut self, wallet_id: Principal) -> Self {
            self.wallet_id = Some(wallet_id);
            self
        }

        pub fn vkey(&self, chain: Chain) -> Vec<u8> {
            self.keys[&chain].1.clone()
        }

        fn handle_certify_final(
            &self,
            chain: Chain,
            args: &[u8],
            attached_cycles: u128,
        ) -> anyhow::Result<Vec<u8>> {
            if self.wallet_id.is_some() && attached_cycles < POW_FINALITY_CERTIFY_CYCLES {
                let err: Result<CandidFinalityCert, String> = Err(format!(
                    "Input error: certification requires {POW_FINALITY_CERTIFY_CYCLES} cycles, attached {attached_cycles}"
                ));
                return Ok(candid::encode_one(err)?);
            }
            let proof: CandidFinalityProof = candid::decode_one(args)?;
            let tx: Transaction = deserialize(&proof.tx)?;
            let txid = tx.compute_txid().to_byte_array();
            let block_height = self.block_heights[&chain];
            let msg = finality_message_for(chain, &txid, block_height)?;
            let mut sig =
                sign_falcon_1024(&self.keys[&chain].0, &msg, &mut StdRng::seed_from_u64(42))?;
            let mut tamper = self.tamper_next_signature.lock().unwrap();
            if *tamper {
                *tamper = false;
                sig[0] ^= 0xff;
            }
            self.certified_txids.lock().unwrap().push((chain, txid));
            let ok: Result<CandidFinalityCert, String> = Ok(CandidFinalityCert {
                block_height,
                signature: ByteBuf::from(sig),
            });
            Ok(candid::encode_one(ok)?)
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

    impl CanisterTransport for FakeFinalityTransport {
        async fn query(
            &self,
            canister: Principal,
            method: &str,
            _args: &[u8],
        ) -> anyhow::Result<Vec<u8>> {
            let chain = *self
                .canisters
                .get(&canister)
                .ok_or_else(|| anyhow!("unknown finality canister {canister}"))?;
            match method {
                "tip" => {
                    let tip = CandidTipInfo {
                        height: self.block_heights[&chain],
                        hash: ByteBuf::from(vec![0xaa; 32]),
                        time: 1_750_000_000,
                        chainwork: ByteBuf::from(vec![0x01; 32]),
                    };
                    Ok(candid::encode_one(tip)?)
                }
                "vkey" => {
                    let res: Result<String, String> = Ok(hex::encode(&self.keys[&chain].1));
                    Ok(candid::encode_one(res)?)
                }
                other => bail!("unexpected finality query {other}"),
            }
        }

        async fn update(
            &self,
            canister: Principal,
            method: &str,
            args: &[u8],
        ) -> anyhow::Result<Vec<u8>> {
            if Some(canister) == self.wallet_id && method == "wallet_call128" {
                let fwd: WalletCall128ArgsMirror = candid::decode_one(args)?;
                let chain = *self
                    .canisters
                    .get(&fwd.canister)
                    .ok_or_else(|| anyhow!("unknown forwarded canister {}", fwd.canister))?;
                ensure!(
                    fwd.method_name == "certify_final",
                    "unexpected forwarded method"
                );
                let inner = self.handle_certify_final(chain, &fwd.args, fwd.cycles)?;
                let ok: Result<WalletCallResultMirror, String> = Ok(WalletCallResultMirror {
                    return_bytes: ByteBuf::from(inner),
                });
                return Ok(candid::encode_one(ok)?);
            }
            let chain = *self
                .canisters
                .get(&canister)
                .ok_or_else(|| anyhow!("unknown finality canister {canister}"))?;
            match method {
                "submit_headers" => {
                    let headers: Vec<ByteBuf> = candid::decode_one(args)?;
                    let count = headers.len() as u32;
                    self.submitted_batches
                        .lock()
                        .unwrap()
                        .push((chain, headers.len()));
                    let res: Result<CandidSubmitHeadersResult, String> =
                        Ok(CandidSubmitHeadersResult {
                            accepted: count,
                            tip_height: self.block_heights[&chain] + u64::from(count),
                            tip_hash: ByteBuf::from(vec![0xbb; 32]),
                        });
                    Ok(candid::encode_one(res)?)
                }
                "certify_final" => self.handle_certify_final(chain, args, 0),
                other => bail!("unexpected finality update {other}"),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::FakeFinalityTransport;
    use super::*;
    use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, TxIn, TxOut, Txid, Witness};
    use bitcoin::{absolute::LockTime, transaction::Version};
    use charms_client::bitcoin_tx::{BitcoinTx, DogecoinTx, LitecoinTx};
    use std::collections::HashMap;

    fn env_map(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        move |name| map.get(name).cloned()
    }

    fn sample_tx(tag: u8) -> Transaction {
        Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(Txid::from_byte_array([tag; 32]), 0),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(50_000),
                script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
            }],
        }
    }

    #[test]
    fn finality_config_parses_all_three_utxo_chains_and_rejects_non_pow() {
        let btc = Principal::from_slice(&[0x01; 10]);
        let ltc = Principal::from_slice(&[0x02; 10]);
        let doge = Principal::from_slice(&[0x03; 10]);
        let wallet = Principal::from_slice(&[0x04; 10]);

        let cfg = PowFinalityConfig::from_env_with(env_map(&[
            (FINALITY_BITCOIN_CANISTER_ENV, &btc.to_text()),
            (FINALITY_LITECOIN_CANISTER_ENV, &ltc.to_text()),
            (FINALITY_DOGECOIN_CANISTER_ENV, &doge.to_text()),
            (FINALITY_CERTIFY_CYCLES_ENV, "7000000000"),
            (crate::ic::IC_CYCLES_WALLET_ENV, &wallet.to_text()),
        ]))
        .unwrap();

        assert_eq!(cfg.canister_for(Chain::Bitcoin).unwrap(), btc);
        assert_eq!(cfg.canister_for(Chain::Litecoin).unwrap(), ltc);
        assert_eq!(cfg.canister_for(Chain::Dogecoin).unwrap(), doge);
        assert_eq!(cfg.certify_cycles, 7_000_000_000);
        assert_eq!(cfg.ic.cycles_wallet, Some(wallet));
        assert!(cfg.canister_for(Chain::Cardano).is_err());
        assert!(cfg.canister_for(Chain::Ethereum).is_err());

        let unconfigured = PowFinalityConfig::default();
        assert!(unconfigured.canister_for(Chain::Bitcoin).is_err());
        assert!(unconfigured.canister_for(Chain::Litecoin).is_err());
        assert!(unconfigured.canister_for(Chain::Dogecoin).is_err());
    }

    #[tokio::test]
    async fn submit_headers_chunks_per_chain_limits_and_byte_budget() {
        let btc = Principal::from_slice(&[0x11; 10]);
        let ltc = Principal::from_slice(&[0x12; 10]);
        let doge = Principal::from_slice(&[0x13; 10]);
        let transport = FakeFinalityTransport::new(btc, ltc, doge);
        let cfg = PowFinalityConfig::default()
            .with_canister_for(Chain::Bitcoin, Some(btc))
            .unwrap()
            .with_canister_for(Chain::Litecoin, Some(ltc))
            .unwrap()
            .with_canister_for(Chain::Dogecoin, Some(doge))
            .unwrap();
        let client = PowFinalityClient::new(&transport, cfg);

        // 300 Bitcoin headers -> 256 + 44.
        let btc_summary = client
            .submit_headers(Chain::Bitcoin, &vec![vec![0u8; 80]; 300])
            .await
            .unwrap();
        assert_eq!(btc_summary.batches, 2);
        assert_eq!(btc_summary.accepted, 300);

        // 130 Litecoin headers -> 128 + 2.
        let ltc_summary = client
            .submit_headers(Chain::Litecoin, &vec![vec![0u8; 80]; 130])
            .await
            .unwrap();
        assert_eq!(ltc_summary.batches, 2);
        assert_eq!(ltc_summary.accepted, 130);

        // 20 large 90 KB AuxPoW wire headers on the third UTXO chain -> byte cap splits 16 + 4.
        let doge_summary = client
            .submit_headers(Chain::Dogecoin, &vec![vec![0u8; 90_000]; 20])
            .await
            .unwrap();
        assert_eq!(doge_summary.batches, 2);
        assert_eq!(doge_summary.accepted, 20);

        let batches = transport.submitted_batches.lock().unwrap().clone();
        assert_eq!(
            batches,
            vec![
                (Chain::Bitcoin, 256),
                (Chain::Bitcoin, 44),
                (Chain::Litecoin, 128),
                (Chain::Litecoin, 2),
                (Chain::Dogecoin, 16),
                (Chain::Dogecoin, 4),
            ]
        );

        // Rejects non-80-byte Bitcoin header and empty list.
        assert!(
            client
                .submit_headers(Chain::Bitcoin, &[vec![0u8; 81]])
                .await
                .is_err()
        );
        assert!(client.submit_headers(Chain::Bitcoin, &[]).await.is_err());
    }

    #[tokio::test]
    async fn certify_tx_attaches_verified_falcon_certs_across_all_three_utxo_chains() {
        let btc = Principal::from_slice(&[0x21; 10]);
        let ltc = Principal::from_slice(&[0x22; 10]);
        let doge = Principal::from_slice(&[0x23; 10]);
        let wallet = Principal::from_slice(&[0x24; 10]);
        let transport = FakeFinalityTransport::new(btc, ltc, doge).with_wallet(wallet);
        let cfg = PowFinalityConfig::default()
            .with_cycles_wallet(Some(wallet))
            .with_canister_for(Chain::Bitcoin, Some(btc))
            .unwrap()
            .with_canister_for(Chain::Litecoin, Some(ltc))
            .unwrap()
            .with_canister_for(Chain::Dogecoin, Some(doge))
            .unwrap();
        let client = PowFinalityClient::new(&transport, cfg);

        let mut pins = VerificationPins::default();
        pins.finality_vkeys.bitcoin = Some(client.vkey(Chain::Bitcoin).await.unwrap());
        pins.finality_vkeys.litecoin = Some(client.vkey(Chain::Litecoin).await.unwrap());
        pins.finality_vkeys.dogecoin = Some(client.vkey(Chain::Dogecoin).await.unwrap());

        assert_eq!(client.tip(Chain::Bitcoin).await.unwrap().height, 980_000);
        assert_eq!(client.tip(Chain::Litecoin).await.unwrap().height, 3_232_000);
        assert_eq!(client.tip(Chain::Dogecoin).await.unwrap().height, 6_508_000);

        let spell_bytes = b"attached-spell-cbor".to_vec();
        let txs = [
            Tx::Bitcoin(BitcoinTx::extended(
                sample_tx(1),
                Some(spell_bytes.clone()),
                None,
            )),
            Tx::Litecoin(LitecoinTx::extended(
                sample_tx(2),
                Some(spell_bytes.clone()),
                None,
            )),
            Tx::Dogecoin(DogecoinTx::extended(
                sample_tx(3),
                Some(spell_bytes.clone()),
                None,
            )),
        ];

        for tx in txs {
            let bundle = PowFinalityBundle {
                block_hash: [0x55; 32],
                merkle_branch: vec![[0x66; 32]],
                tx_index: 1,
                headers: vec![vec![0u8; 80]],
            };
            let certified = client.certify_tx(tx, &bundle, Some(&pins)).await.unwrap();
            assert!(certified.proven_final_with_pins(&pins));
            assert_eq!(certified.utxo_spell_bytes(), Some(spell_bytes.as_slice()));
        }

        // Tampered signature is rejected when finality vkey is pinned.
        *transport.tamper_next_signature.lock().unwrap() = true;
        let bundle = PowFinalityBundle {
            block_hash: [0x55; 32],
            merkle_branch: vec![],
            tx_index: 0,
            headers: vec![],
        };
        let err = client
            .certify_tx(
                Tx::Bitcoin(BitcoinTx::Simple(sample_tx(4))),
                &bundle,
                Some(&pins),
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("did not verify"), "{err}");
    }

    #[tokio::test]
    async fn attach_prev_tx_finality_rejects_unmatched_txids_before_network_calls() {
        let btc = Principal::from_slice(&[0x31; 10]);
        let ltc = Principal::from_slice(&[0x32; 10]);
        let doge = Principal::from_slice(&[0x33; 10]);
        let transport = FakeFinalityTransport::new(btc, ltc, doge);
        let cfg = PowFinalityConfig::default()
            .with_canister_for(Chain::Bitcoin, Some(btc))
            .unwrap();
        let client = PowFinalityClient::new(&transport, cfg);

        let tx = Tx::Bitcoin(BitcoinTx::Simple(sample_tx(9)));
        let wrong_id = TxId([0xee; 32]);
        let proofs = BTreeMap::from([(
            wrong_id,
            PowFinalityBundle {
                block_hash: [0x11; 32],
                merkle_branch: vec![],
                tx_index: 0,
                headers: vec![],
            },
        )]);

        let err = client
            .attach_prev_tx_finality(vec![tx], &proofs, None)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("does not match any transaction"),
            "{err}"
        );
        assert!(transport.certified_txids.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn certify_and_attach_fail_closed_when_chain_finality_vkey_is_unpinned() {
        let btc = Principal::from_slice(&[0x41; 10]);
        let ltc = Principal::from_slice(&[0x42; 10]);
        let doge = Principal::from_slice(&[0x43; 10]);
        let transport = FakeFinalityTransport::new(btc, ltc, doge);
        let cfg = PowFinalityConfig::default()
            .with_canister_for(Chain::Bitcoin, Some(btc))
            .unwrap()
            .with_canister_for(Chain::Litecoin, Some(ltc))
            .unwrap()
            .with_canister_for(Chain::Dogecoin, Some(doge))
            .unwrap();
        let client = PowFinalityClient::new(&transport, cfg);
        let unpinned = VerificationPins::default();

        for (chain, tx) in [
            (Chain::Bitcoin, Tx::Bitcoin(BitcoinTx::Simple(sample_tx(11)))),
            (Chain::Litecoin, Tx::Litecoin(LitecoinTx::Simple(sample_tx(12)))),
            (Chain::Dogecoin, Tx::Dogecoin(DogecoinTx::Simple(sample_tx(13)))),
        ] {
            let bundle = PowFinalityBundle {
                block_hash: [0x55; 32],
                merkle_branch: vec![[0x66; 32]],
                tx_index: 0,
                headers: vec![vec![0u8; 80]],
            };
            let proof = PowFinalityProof {
                tx: tx.utxo_consensus_bytes().unwrap(),
                block_hash: bundle.block_hash,
                merkle_branch: bundle.merkle_branch.clone(),
                tx_index: bundle.tx_index,
            };

            let err = client
                .certify_final(chain, &proof, Some(&unpinned))
                .await
                .unwrap_err();
            assert!(err.to_string().contains("is not pinned"), "{chain:?}: {err}");

            let err = client
                .certify_tx(tx.clone(), &bundle, Some(&unpinned))
                .await
                .unwrap_err();
            assert!(err.to_string().contains("is not pinned"), "{chain:?}: {err}");

            let proofs = BTreeMap::from([(tx.tx_id(), bundle)]);
            let err = client
                .attach_prev_tx_finality(vec![tx], &proofs, Some(&unpinned))
                .await
                .unwrap_err();
            assert!(err.to_string().contains("is not pinned"), "{chain:?}: {err}");
        }

        assert!(transport.submitted_batches.lock().unwrap().is_empty());
        assert!(transport.certified_txids.lock().unwrap().is_empty());
    }
}

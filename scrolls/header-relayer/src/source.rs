//! Upstream chain data sources: Esplora REST, Blockbook REST, and Bitcoin-style JSON-RPC.

use std::collections::BTreeMap;

use anyhow::{anyhow, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::auxpow::extract_auxpow_header_from_raw_block;
use crate::config::{ChainConfig, SourceKind};
use crate::header::{
    encode_pure_header, internal_to_rpc_hex, rpc_hex_to_internal, wire_block_hash,
    wire_prev_blockhash, PURE_HEADER_LEN,
};
use crate::http::{
    enforce_response_body_limit, redact_url, BoxFuture, HttpClient, HttpRequest,
    MAX_JSON_RESPONSE_BYTES, MAX_RAW_BLOCK_RESPONSE_BYTES,
};

/// Canonical chain tip returned by an upstream source.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SourceTip {
    /// Canonical tip height.
    pub height: u64,
    /// Canonical tip block hash in internal byte order.
    pub hash: [u8; 32],
}

/// Minimal header parent pointer used to walk back an orphaned branch during reorg resolution.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeaderLink {
    /// Block hash in internal byte order.
    pub hash: [u8; 32],
    /// Parent block hash in internal byte order.
    pub prev_blockhash: [u8; 32],
}

/// Abstraction over upstream chain endpoints (Esplora, Blockbook, or Core JSON-RPC).
pub trait ChainSource {
    /// Fetches the upstream canonical tip `(height, internal_hash)`.
    fn tip(&self) -> BoxFuture<'_, anyhow::Result<SourceTip>>;

    /// Fetches canonical block hashes (internal byte order) for `start_height..=end_height` in
    /// ascending height order.
    fn canonical_hashes(
        &self,
        start_height: u64,
        end_height: u64,
    ) -> BoxFuture<'_, anyhow::Result<Vec<[u8; 32]>>>;

    /// Fetches wire headers (80-byte pure headers for Bitcoin/Litecoin; full AuxPoW wire headers
    /// for Dogecoin) for `start_height..=end_height` in ascending height order.
    fn headers_in_range(
        &self,
        start_height: u64,
        end_height: u64,
    ) -> BoxFuture<'_, anyhow::Result<Vec<Vec<u8>>>>;

    /// Looks up a header's `prev_blockhash` by internal block hash, including orphaned blocks when
    /// known to the upstream node. Returns `Ok(None)` if the upstream node does not have it.
    fn header_link(
        &self,
        block_hash: [u8; 32],
    ) -> BoxFuture<'_, anyhow::Result<Option<HeaderLink>>>;
}

/// Concrete [`ChainSource`] backed by an [`HttpClient`] and a [`ChainConfig`].
pub struct HttpChainSource<'a, C: HttpClient> {
    http: &'a C,
    config: &'a ChainConfig,
}

impl<'a, C: HttpClient> HttpChainSource<'a, C> {
    /// Creates an upstream source client for `config`.
    pub fn new(http: &'a C, config: &'a ChainConfig) -> Self {
        Self { http, config }
    }

    fn apply_auth(&self, req: HttpRequest) -> HttpRequest {
        match &self.config.auth_header {
            Some(auth) => req.with_header("Authorization", auth.clone()),
            None => req,
        }
    }

    async fn get_text(&self, url: String) -> anyhow::Result<String> {
        let safe_host = redact_url(&url);
        let req = self.apply_auth(HttpRequest::get(url));
        let resp = self.http.send(req).await?;
        ensure!(
            resp.status == 200,
            "GET {safe_host} returned HTTP {}",
            resp.status
        );
        enforce_response_body_limit(&resp.body, MAX_JSON_RESPONSE_BYTES, &safe_host)?;
        String::from_utf8(resp.body).map_err(|e| anyhow!("GET {safe_host} non-UTF8 response: {e}"))
    }

    async fn get_json<T: for<'de> Deserialize<'de>>(&self, url: String) -> anyhow::Result<T> {
        let safe_host = redact_url(&url);
        let req = self.apply_auth(HttpRequest::get(url));
        let resp = self.http.send(req).await?;
        ensure!(
            resp.status == 200,
            "GET {safe_host} returned HTTP {}",
            resp.status
        );
        enforce_response_body_limit(&resp.body, MAX_JSON_RESPONSE_BYTES, &safe_host)?;
        serde_json::from_slice(&resp.body).map_err(|e| anyhow!("GET {safe_host} invalid JSON: {e}"))
    }

    async fn esplora_tip(&self) -> anyhow::Result<SourceTip> {
        let blocks: Vec<EsploraBlock> = self
            .get_json(format!("{}/blocks", self.config.endpoint))
            .await?;
        let head = blocks
            .first()
            .ok_or_else(|| anyhow!("Esplora /blocks returned empty array"))?;
        Ok(SourceTip {
            height: head.height,
            hash: rpc_hex_to_internal(&head.id)?,
        })
    }

    async fn esplora_canonical_hashes(
        &self,
        start_height: u64,
        end_height: u64,
    ) -> anyhow::Result<Vec<[u8; 32]>> {
        if start_height > end_height {
            return Ok(Vec::new());
        }
        if start_height == end_height {
            let hash_hex = self
                .get_text(format!(
                    "{}/block-height/{start_height}",
                    self.config.endpoint
                ))
                .await?;
            return Ok(vec![rpc_hex_to_internal(&hash_hex)?]);
        }
        let blocks = self
            .esplora_fetch_blocks_range(start_height, end_height)
            .await?;
        let mut hashes = Vec::with_capacity(blocks.len());
        for h in start_height..=end_height {
            let blk = blocks
                .get(&h)
                .ok_or_else(|| anyhow!("Esplora missing block at height {h}"))?;
            hashes.push(rpc_hex_to_internal(&blk.id)?);
        }
        Ok(hashes)
    }

    async fn esplora_headers_in_range(
        &self,
        start_height: u64,
        end_height: u64,
    ) -> anyhow::Result<Vec<Vec<u8>>> {
        if start_height > end_height {
            return Ok(Vec::new());
        }
        let blocks = self
            .esplora_fetch_blocks_range(start_height, end_height)
            .await?;
        let mut out = Vec::with_capacity((end_height - start_height + 1) as usize);
        for h in start_height..=end_height {
            let blk = blocks
                .get(&h)
                .ok_or_else(|| anyhow!("Esplora missing block at height {h}"))?;
            let expected_hash = rpc_hex_to_internal(&blk.id)?;
            if let Some(reconstructed) = try_reconstruct_esplora_header(blk, expected_hash)? {
                out.push(reconstructed.to_vec());
            } else {
                let raw = self
                    .esplora_fetch_raw_header(&blk.id, expected_hash)
                    .await?;
                out.push(raw);
            }
        }
        Ok(out)
    }

    async fn esplora_fetch_blocks_range(
        &self,
        start_height: u64,
        end_height: u64,
    ) -> anyhow::Result<BTreeMap<u64, EsploraBlock>> {
        let mut by_height: BTreeMap<u64, EsploraBlock> = BTreeMap::new();
        let mut cursor = end_height;
        loop {
            let page: Vec<EsploraBlock> = self
                .get_json(format!("{}/blocks/{cursor}", self.config.endpoint))
                .await?;
            ensure!(
                !page.is_empty(),
                "Esplora /blocks/{cursor} returned empty array"
            );
            let mut lowest = u64::MAX;
            for blk in page {
                if blk.height < lowest {
                    lowest = blk.height;
                }
                if blk.height >= start_height && blk.height <= end_height {
                    by_height.entry(blk.height).or_insert(blk);
                }
            }
            if lowest <= start_height || lowest == 0 {
                break;
            }
            let next_cursor = lowest - 1;
            ensure!(
                next_cursor < cursor,
                "Esplora /blocks/{cursor} did not advance downward (lowest={lowest})"
            );
            cursor = next_cursor;
        }
        Ok(by_height)
    }

    async fn esplora_fetch_raw_header(
        &self,
        rpc_hash: &str,
        expected_hash: [u8; 32],
    ) -> anyhow::Result<Vec<u8>> {
        let raw_hex = self
            .get_text(format!("{}/block/{rpc_hash}/header", self.config.endpoint))
            .await?;
        let raw = hex::decode(raw_hex.trim())
            .map_err(|e| anyhow!("invalid Esplora raw header hex for {rpc_hash}: {e}"))?;
        ensure!(
            raw.len() == PURE_HEADER_LEN,
            "Esplora raw header for {rpc_hash} must be {PURE_HEADER_LEN} bytes, got {}",
            raw.len()
        );
        ensure!(
            wire_block_hash(&raw)? == expected_hash,
            "Esplora raw header hash mismatch for {rpc_hash}"
        );
        Ok(raw)
    }

    async fn esplora_header_link(
        &self,
        block_hash: [u8; 32],
    ) -> anyhow::Result<Option<HeaderLink>> {
        let rpc_hex = internal_to_rpc_hex(&block_hash);
        let url = format!("{}/block/{rpc_hex}/header", self.config.endpoint);
        let safe_host = redact_url(&url);
        let req = self.apply_auth(HttpRequest::get(url));
        let resp = self.http.send(req).await?;
        if resp.status == 404 {
            return Ok(None);
        }
        ensure!(
            resp.status == 200,
            "GET {safe_host} returned HTTP {}",
            resp.status
        );
        enforce_response_body_limit(&resp.body, MAX_JSON_RESPONSE_BYTES, &safe_host)?;
        let hex_str =
            String::from_utf8(resp.body).map_err(|e| anyhow!("GET {safe_host} non-UTF8: {e}"))?;
        let raw = hex::decode(hex_str.trim())
            .map_err(|e| anyhow!("invalid Esplora header hex for {rpc_hex}: {e}"))?;
        ensure!(
            raw.len() == PURE_HEADER_LEN,
            "Esplora header for {rpc_hex} must be {PURE_HEADER_LEN} bytes"
        );
        ensure!(
            wire_block_hash(&raw)? == block_hash,
            "Esplora header hash mismatch for {rpc_hex}"
        );
        Ok(Some(HeaderLink {
            hash: block_hash,
            prev_blockhash: wire_prev_blockhash(&raw)?,
        }))
    }

    async fn blockbook_tip(&self) -> anyhow::Result<SourceTip> {
        let status: BlockbookStatus = self
            .get_json(format!("{}/api/v2", self.config.endpoint))
            .await?;
        let height = status.blockbook.best_height;
        let hash = match status.backend.best_block_hash {
            Some(ref h) if !h.trim().is_empty() => rpc_hex_to_internal(h)?,
            _ => {
                let idx: BlockbookIndex = self
                    .get_json(format!(
                        "{}/api/v2/block-index/{height}",
                        self.config.endpoint
                    ))
                    .await?;
                rpc_hex_to_internal(&idx.block_hash)?
            }
        };
        Ok(SourceTip { height, hash })
    }

    async fn blockbook_canonical_hashes(
        &self,
        start_height: u64,
        end_height: u64,
    ) -> anyhow::Result<Vec<[u8; 32]>> {
        if start_height > end_height {
            return Ok(Vec::new());
        }
        let mut out = Vec::with_capacity((end_height - start_height + 1) as usize);
        for h in start_height..=end_height {
            let idx: BlockbookIndex = self
                .get_json(format!("{}/api/v2/block-index/{h}", self.config.endpoint))
                .await?;
            out.push(rpc_hex_to_internal(&idx.block_hash)?);
        }
        Ok(out)
    }

    async fn blockbook_headers_in_range(
        &self,
        start_height: u64,
        end_height: u64,
    ) -> anyhow::Result<Vec<Vec<u8>>> {
        if start_height > end_height {
            return Ok(Vec::new());
        }
        let mut out = Vec::with_capacity((end_height - start_height + 1) as usize);
        for h in start_height..=end_height {
            let blk: BlockbookBlock = self
                .get_json(format!(
                    "{}/api/v2/block/{h}?page=1&pageSize=1",
                    self.config.endpoint
                ))
                .await?;
            out.push(reconstruct_blockbook_header(&blk)?.to_vec());
        }
        Ok(out)
    }

    async fn blockbook_header_link(
        &self,
        block_hash: [u8; 32],
    ) -> anyhow::Result<Option<HeaderLink>> {
        let rpc_hex = internal_to_rpc_hex(&block_hash);
        let url = format!(
            "{}/api/v2/block/{rpc_hex}?page=1&pageSize=1",
            self.config.endpoint
        );
        let safe_host = redact_url(&url);
        let req = self.apply_auth(HttpRequest::get(url));
        let resp = self.http.send(req).await?;
        if resp.status == 404 {
            return Ok(None);
        }
        ensure!(
            resp.status == 200,
            "GET {safe_host} returned HTTP {}",
            resp.status
        );
        enforce_response_body_limit(&resp.body, MAX_JSON_RESPONSE_BYTES, &safe_host)?;
        let raw_json: Value = serde_json::from_slice(&resp.body)
            .map_err(|e| anyhow!("GET {safe_host} invalid JSON: {e}"))?;
        if raw_json.get("error").is_some() {
            return Ok(None);
        }
        let blk: BlockbookBlock = serde_json::from_value(raw_json)
            .map_err(|e| anyhow!("GET {safe_host} malformed block JSON: {e}"))?;
        let header = reconstruct_blockbook_header(&blk)?;
        ensure!(
            wire_block_hash(&header)? == block_hash,
            "Blockbook header hash mismatch for {rpc_hex}"
        );
        Ok(Some(HeaderLink {
            hash: block_hash,
            prev_blockhash: wire_prev_blockhash(&header)?,
        }))
    }

    async fn rpc_call_batch(
        &self,
        calls: Vec<(&str, Value)>,
        max_response_bytes: usize,
    ) -> anyhow::Result<Vec<Result<Value, RpcError>>> {
        if calls.is_empty() {
            return Ok(Vec::new());
        }
        let body = if calls.len() == 1 {
            let (method, params) = &calls[0];
            serde_json::to_vec(&RpcRequest {
                jsonrpc: "2.0",
                id: 0,
                method,
                params,
            })?
        } else {
            let batch: Vec<RpcRequest<'_>> = calls
                .iter()
                .enumerate()
                .map(|(id, (method, params))| RpcRequest {
                    jsonrpc: "2.0",
                    id: id as u64,
                    method,
                    params,
                })
                .collect();
            serde_json::to_vec(&batch)?
        };
        let safe_host = redact_url(&self.config.endpoint);
        let req = self.apply_auth(
            HttpRequest::post(self.config.endpoint.clone(), "application/json", body)
                .with_max_response_bytes(max_response_bytes),
        );
        let resp = self.http.send(req).await?;
        enforce_response_body_limit(&resp.body, max_response_bytes, &safe_host)?;
        // Bitcoin/Litecoin/Dogecoin Core return HTTP 500 with a JSON-RPC error object for
        // application-level errors such as `-5 Block not found`.
        if calls.len() == 1 && resp.status == 500 {
            if let Ok(single) = serde_json::from_slice::<RpcResponse>(&resp.body) {
                if single.error.is_some() {
                    return Ok(vec![rpc_into_result(single)]);
                }
            }
        }
        ensure!(
            resp.status == 200,
            "JSON-RPC POST {safe_host} returned HTTP {}",
            resp.status
        );
        if calls.len() == 1 {
            let single: RpcResponse = serde_json::from_slice(&resp.body)
                .map_err(|e| anyhow!("JSON-RPC {safe_host} invalid response: {e}"))?;
            return Ok(vec![rpc_into_result(single)]);
        }
        let batch_resp: Vec<RpcResponse> = serde_json::from_slice(&resp.body)
            .map_err(|e| anyhow!("JSON-RPC {safe_host} invalid batch response: {e}"))?;
        ensure!(
            batch_resp.len() == calls.len(),
            "JSON-RPC batch returned {} items, expected {}",
            batch_resp.len(),
            calls.len()
        );
        let mut ordered: Vec<Option<Result<Value, RpcError>>> =
            (0..calls.len()).map(|_| None).collect();
        for item in batch_resp {
            let idx = usize::try_from(item.id)
                .map_err(|_| anyhow!("JSON-RPC response id {} out of range", item.id))?;
            ensure!(
                idx < calls.len(),
                "JSON-RPC response id {idx} >= batch len {}",
                calls.len()
            );
            ordered[idx] = Some(rpc_into_result(item));
        }
        ordered
            .into_iter()
            .enumerate()
            .map(|(i, slot)| slot.ok_or_else(|| anyhow!("JSON-RPC batch missing id {i}")))
            .collect()
    }

    async fn rpc_tip(&self) -> anyhow::Result<SourceTip> {
        let mut results = self
            .rpc_call_batch(
                vec![("getblockchaininfo", serde_json::json!([]))],
                MAX_JSON_RESPONSE_BYTES,
            )
            .await?;
        let val = results
            .pop()
            .unwrap()
            .map_err(|e| anyhow!("getblockchaininfo RPC error ({}): {}", e.code, e.message))?;
        let info: RpcBlockchainInfo = serde_json::from_value(val)
            .map_err(|e| anyhow!("invalid getblockchaininfo payload: {e}"))?;
        Ok(SourceTip {
            height: info.blocks,
            hash: rpc_hex_to_internal(&info.bestblockhash)?,
        })
    }

    async fn rpc_canonical_hashes(
        &self,
        start_height: u64,
        end_height: u64,
    ) -> anyhow::Result<Vec<[u8; 32]>> {
        if start_height > end_height {
            return Ok(Vec::new());
        }
        let calls: Vec<(&str, Value)> = (start_height..=end_height)
            .map(|h| ("getblockhash", serde_json::json!([h])))
            .collect();
        let results = self.rpc_call_batch(calls, MAX_JSON_RESPONSE_BYTES).await?;
        let mut hashes = Vec::with_capacity(results.len());
        for (offset, res) in results.into_iter().enumerate() {
            let h = start_height + offset as u64;
            let val = res
                .map_err(|e| anyhow!("getblockhash({h}) RPC error ({}): {}", e.code, e.message))?;
            let hex_str = val
                .as_str()
                .ok_or_else(|| anyhow!("getblockhash({h}) did not return string"))?;
            hashes.push(rpc_hex_to_internal(hex_str)?);
        }
        Ok(hashes)
    }

    async fn rpc_headers_in_range(
        &self,
        start_height: u64,
        end_height: u64,
    ) -> anyhow::Result<Vec<Vec<u8>>> {
        if start_height > end_height {
            return Ok(Vec::new());
        }
        let hashes = self.rpc_canonical_hashes(start_height, end_height).await?;
        if !self.config.chain.requires_auxpow() {
            let calls: Vec<(&str, Value)> = hashes
                .iter()
                .map(|h| {
                    (
                        "getblockheader",
                        serde_json::json!([internal_to_rpc_hex(h), false]),
                    )
                })
                .collect();
            let results = self.rpc_call_batch(calls, MAX_JSON_RESPONSE_BYTES).await?;
            let mut out = Vec::with_capacity(results.len());
            for (idx, (res, expected_hash)) in results.into_iter().zip(hashes.iter()).enumerate() {
                let h = start_height + idx as u64;
                let val = res.map_err(|e| {
                    anyhow!(
                        "getblockheader(height={h}) RPC error ({}): {}",
                        e.code,
                        e.message
                    )
                })?;
                let raw_hex = val
                    .as_str()
                    .ok_or_else(|| anyhow!("getblockheader(height={h}) did not return hex"))?;
                let raw = hex::decode(raw_hex.trim())
                    .map_err(|e| anyhow!("invalid header hex at height {h}: {e}"))?;
                ensure!(
                    raw.len() == PURE_HEADER_LEN,
                    "header at height {h} must be {PURE_HEADER_LEN} bytes, got {}",
                    raw.len()
                );
                ensure!(
                    wire_block_hash(&raw)? == *expected_hash,
                    "header hash mismatch at height {h}"
                );
                out.push(raw);
            }
            return Ok(out);
        }

        // AuxPoW chain (Dogecoin): fetch raw consensus blocks in bounded RPC batches via
        // `getblock <hash> false` (boolean `false` is required by Dogecoin Core 1.14) and slice
        // the exact `[80-byte pure header][AuxPoW payload]` prefix.
        let chunk_size = self.config.rpc_block_batch_size.max(1);
        let mut out = Vec::with_capacity(hashes.len());
        for (chunk_idx, chunk) in hashes.chunks(chunk_size).enumerate() {
            let calls: Vec<(&str, Value)> = chunk
                .iter()
                .map(|h| {
                    (
                        "getblock",
                        serde_json::json!([internal_to_rpc_hex(h), false]),
                    )
                })
                .collect();
            let results = self
                .rpc_call_batch(calls, MAX_RAW_BLOCK_RESPONSE_BYTES)
                .await?;
            for (offset, (res, expected_hash)) in results.into_iter().zip(chunk.iter()).enumerate()
            {
                let h = start_height + (chunk_idx * chunk_size + offset) as u64;
                let val = res.map_err(|e| {
                    anyhow!("getblock(height={h}) RPC error ({}): {}", e.code, e.message)
                })?;
                let raw_hex = val
                    .as_str()
                    .ok_or_else(|| anyhow!("getblock(height={h}) did not return raw hex"))?;
                let raw_block = hex::decode(raw_hex.trim())
                    .map_err(|e| anyhow!("invalid raw block hex at height {h}: {e}"))?;
                let wire = extract_auxpow_header_from_raw_block(&raw_block)
                    .map_err(|e| anyhow!("AuxPoW extraction failed at height {h}: {e}"))?;
                ensure!(
                    wire_block_hash(&wire)? == *expected_hash,
                    "AuxPoW header hash mismatch at height {h}"
                );
                out.push(wire);
            }
        }
        Ok(out)
    }

    async fn rpc_header_link(&self, block_hash: [u8; 32]) -> anyhow::Result<Option<HeaderLink>> {
        let rpc_hex = internal_to_rpc_hex(&block_hash);
        let mut results = self
            .rpc_call_batch(
                vec![("getblockheader", serde_json::json!([rpc_hex, false]))],
                MAX_JSON_RESPONSE_BYTES,
            )
            .await?;
        match results.pop().unwrap() {
            Ok(val) => {
                let raw_hex = val
                    .as_str()
                    .ok_or_else(|| anyhow!("getblockheader({rpc_hex}) did not return hex"))?;
                let raw = hex::decode(raw_hex.trim())
                    .map_err(|e| anyhow!("invalid header hex for {rpc_hex}: {e}"))?;
                ensure!(
                    raw.len() == PURE_HEADER_LEN,
                    "getblockheader({rpc_hex}) must be {PURE_HEADER_LEN} bytes, got {}",
                    raw.len()
                );
                ensure!(
                    wire_block_hash(&raw)? == block_hash,
                    "getblockheader({rpc_hex}) hash mismatch"
                );
                Ok(Some(HeaderLink {
                    hash: block_hash,
                    prev_blockhash: wire_prev_blockhash(&raw)?,
                }))
            }
            Err(err) if err.code == -5 => Ok(None),
            Err(err) => bail!(
                "getblockheader({rpc_hex}) RPC error ({}): {}",
                err.code,
                err.message
            ),
        }
    }
}

impl<C: HttpClient> ChainSource for HttpChainSource<'_, C> {
    fn tip(&self) -> BoxFuture<'_, anyhow::Result<SourceTip>> {
        Box::pin(async move {
            match self.config.source_kind {
                SourceKind::Esplora => self.esplora_tip().await,
                SourceKind::Blockbook => self.blockbook_tip().await,
                SourceKind::JsonRpc => self.rpc_tip().await,
            }
        })
    }

    fn canonical_hashes(
        &self,
        start_height: u64,
        end_height: u64,
    ) -> BoxFuture<'_, anyhow::Result<Vec<[u8; 32]>>> {
        Box::pin(async move {
            match self.config.source_kind {
                SourceKind::Esplora => {
                    self.esplora_canonical_hashes(start_height, end_height)
                        .await
                }
                SourceKind::Blockbook => {
                    self.blockbook_canonical_hashes(start_height, end_height)
                        .await
                }
                SourceKind::JsonRpc => self.rpc_canonical_hashes(start_height, end_height).await,
            }
        })
    }

    fn headers_in_range(
        &self,
        start_height: u64,
        end_height: u64,
    ) -> BoxFuture<'_, anyhow::Result<Vec<Vec<u8>>>> {
        Box::pin(async move {
            match self.config.source_kind {
                SourceKind::Esplora => {
                    self.esplora_headers_in_range(start_height, end_height)
                        .await
                }
                SourceKind::Blockbook => {
                    self.blockbook_headers_in_range(start_height, end_height)
                        .await
                }
                SourceKind::JsonRpc => self.rpc_headers_in_range(start_height, end_height).await,
            }
        })
    }

    fn header_link(
        &self,
        block_hash: [u8; 32],
    ) -> BoxFuture<'_, anyhow::Result<Option<HeaderLink>>> {
        Box::pin(async move {
            match self.config.source_kind {
                SourceKind::Esplora => self.esplora_header_link(block_hash).await,
                SourceKind::Blockbook => self.blockbook_header_link(block_hash).await,
                SourceKind::JsonRpc => self.rpc_header_link(block_hash).await,
            }
        })
    }
}

#[derive(Debug, Deserialize)]
struct EsploraBlock {
    id: String,
    height: u64,
    version: Option<i64>,
    timestamp: Option<u32>,
    bits: Option<u32>,
    nonce: Option<u32>,
    merkle_root: Option<String>,
    previousblockhash: Option<String>,
}

fn try_reconstruct_esplora_header(
    blk: &EsploraBlock,
    expected_hash: [u8; 32],
) -> anyhow::Result<Option<[u8; PURE_HEADER_LEN]>> {
    let (Some(version_i64), Some(time), Some(bits), Some(nonce), Some(merkle_hex), Some(prev_hex)) = (
        blk.version,
        blk.timestamp,
        blk.bits,
        blk.nonce,
        blk.merkle_root.as_deref(),
        blk.previousblockhash.as_deref(),
    ) else {
        return Ok(None);
    };
    let version = i64_to_header_version(version_i64)?;
    let prev = rpc_hex_to_internal(prev_hex)?;
    let merkle = rpc_hex_to_internal(merkle_hex)?;
    let raw = encode_pure_header(version, prev, merkle, time, bits, nonce);
    if wire_block_hash(&raw)? == expected_hash {
        Ok(Some(raw))
    } else {
        Ok(None)
    }
}

#[derive(Debug, Deserialize)]
struct BlockbookStatus {
    blockbook: BlockbookStatusInner,
    backend: BlockbookBackendStatus,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BlockbookStatusInner {
    best_height: u64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BlockbookBackendStatus {
    best_block_hash: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BlockbookIndex {
    block_hash: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BlockbookBlock {
    hash: String,
    previous_block_hash: String,
    merkle_root: String,
    version: i64,
    time: u32,
    bits: Value,
    nonce: Value,
}

fn reconstruct_blockbook_header(blk: &BlockbookBlock) -> anyhow::Result<[u8; PURE_HEADER_LEN]> {
    let expected_hash = rpc_hex_to_internal(&blk.hash)?;
    let version = i64_to_header_version(blk.version)?;
    let prev = rpc_hex_to_internal(&blk.previous_block_hash)?;
    let merkle = rpc_hex_to_internal(&blk.merkle_root)?;
    let bits = parse_bits_value(&blk.bits)?;
    let nonce = parse_u32_value(&blk.nonce, "nonce")?;
    let raw = encode_pure_header(version, prev, merkle, blk.time, bits, nonce);
    ensure!(
        wire_block_hash(&raw)? == expected_hash,
        "Blockbook reconstructed header hash mismatch for {}",
        blk.hash
    );
    Ok(raw)
}

fn i64_to_header_version(v: i64) -> anyhow::Result<u32> {
    if v >= 0 {
        u32::try_from(v).map_err(|_| anyhow!("header version {v} out of u32 range"))
    } else {
        i32::try_from(v)
            .map(|signed| signed as u32)
            .map_err(|_| anyhow!("header version {v} out of i32 range"))
    }
}

fn parse_bits_value(val: &Value) -> anyhow::Result<u32> {
    match val {
        Value::String(s) => {
            u32::from_str_radix(s.trim(), 16).map_err(|e| anyhow!("invalid hex bits '{s}': {e}"))
        }
        Value::Number(n) => n
            .as_u64()
            .and_then(|u| u32::try_from(u).ok())
            .ok_or_else(|| anyhow!("bits number out of u32 range")),
        _ => bail!("unexpected JSON type for block bits"),
    }
}

fn parse_u32_value(val: &Value, label: &str) -> anyhow::Result<u32> {
    match val {
        Value::Number(n) => n
            .as_u64()
            .and_then(|u| u32::try_from(u).ok())
            .ok_or_else(|| anyhow!("{label} out of u32 range")),
        Value::String(s) => s
            .trim()
            .parse::<u32>()
            .map_err(|e| anyhow!("invalid {label} '{s}': {e}")),
        _ => bail!("unexpected JSON type for {label}"),
    }
}

#[derive(Serialize)]
struct RpcRequest<'a> {
    jsonrpc: &'static str,
    id: u64,
    method: &'a str,
    params: &'a Value,
}

#[derive(Debug, Deserialize)]
struct RpcResponse {
    id: u64,
    result: Option<Value>,
    error: Option<RpcError>,
}

#[derive(Debug, Deserialize)]
struct RpcError {
    code: i64,
    message: String,
}

#[derive(Debug, Deserialize)]
struct RpcBlockchainInfo {
    blocks: u64,
    bestblockhash: String,
}

fn rpc_into_result(resp: RpcResponse) -> Result<Value, RpcError> {
    if let Some(err) = resp.error {
        return Err(err);
    }
    Ok(resp.result.unwrap_or(Value::Null))
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::future::Future;
    use std::task::{Context, Poll, Waker};

    use candid::Principal;

    use super::*;
    use crate::config::Chain;
    use crate::http::HttpResponse;

    fn block_on<F: Future>(future: F) -> F::Output {
        let mut cx = Context::from_waker(Waker::noop());
        match std::pin::pin!(future).poll(&mut cx) {
            Poll::Ready(out) => out,
            Poll::Pending => panic!("mock future returned Pending"),
        }
    }

    struct MockHttp {
        responses: RefCell<VecDeque<HttpResponse>>,
        requests: RefCell<Vec<HttpRequest>>,
    }

    impl MockHttp {
        fn new(responses: Vec<HttpResponse>) -> Self {
            Self {
                responses: RefCell::new(responses.into()),
                requests: RefCell::new(Vec::new()),
            }
        }
    }

    impl HttpClient for MockHttp {
        fn send(&self, req: HttpRequest) -> BoxFuture<'_, anyhow::Result<HttpResponse>> {
            self.requests.borrow_mut().push(req);
            let resp = self
                .responses
                .borrow_mut()
                .pop_front()
                .expect("unexpected HTTP request");
            Box::pin(async move { Ok(resp) })
        }

        fn sleep_ms(&self, _millis: u64) -> BoxFuture<'_, ()> {
            Box::pin(async {})
        }

        fn now_secs(&self) -> u64 {
            1_797_840_000
        }
    }

    fn make_chain_config(chain: Chain, source_kind: SourceKind, endpoint: &str) -> ChainConfig {
        ChainConfig {
            chain,
            canister_id: Some(Principal::from_text("rrkah-fqaaa-aaaaa-aaaaq-cai").unwrap()),
            source_kind,
            endpoint: endpoint.to_string(),
            auth_header: Some("Bearer test-token".to_string()),
            max_headers_per_tick: 16,
            rpc_block_batch_size: 2,
            checkpoint_height: chain.default_checkpoint_height(),
        }
    }

    #[test]
    fn esplora_reconstructs_and_verifies_headers_from_blocks_page() {
        let h0 = encode_pure_header(
            0x2000_0000,
            [0x01; 32],
            [0xaa; 32],
            1_700_000_000,
            0x1d00_ffff,
            42,
        );
        let h0_hash = wire_block_hash(&h0).unwrap();
        let h1 = encode_pure_header(
            0x2000_0000,
            h0_hash,
            [0xbb; 32],
            1_700_000_600,
            0x1d00_ffff,
            43,
        );
        let h1_hash = wire_block_hash(&h1).unwrap();

        let page_json = serde_json::json!([
            {
                "id": internal_to_rpc_hex(&h1_hash),
                "height": 101,
                "version": 0x2000_0000u32,
                "timestamp": 1_700_000_600u32,
                "bits": 0x1d00_ffffu32,
                "nonce": 43u32,
                "merkle_root": internal_to_rpc_hex(&[0xbb; 32]),
                "previousblockhash": internal_to_rpc_hex(&h0_hash),
            },
            {
                "id": internal_to_rpc_hex(&h0_hash),
                "height": 100,
                "version": 0x2000_0000u32,
                "timestamp": 1_700_000_000u32,
                "bits": 0x1d00_ffffu32,
                "nonce": 42u32,
                "merkle_root": internal_to_rpc_hex(&[0xaa; 32]),
                "previousblockhash": internal_to_rpc_hex(&[0x01; 32]),
            }
        ]);

        let http = MockHttp::new(vec![HttpResponse {
            status: 200,
            body: serde_json::to_vec(&page_json).unwrap(),
        }]);
        let cfg = make_chain_config(
            Chain::Bitcoin,
            SourceKind::Esplora,
            "https://mempool.space/api",
        );
        let src = HttpChainSource::new(&http, &cfg);

        let headers = block_on(src.headers_in_range(100, 101)).unwrap();
        assert_eq!(headers, vec![h0.to_vec(), h1.to_vec()]);
        assert_eq!(http.requests.borrow().len(), 1);
    }

    #[test]
    fn jsonrpc_dogecoin_extracts_auxpow_headers_in_order_from_batch() {
        let wire_hex = "04016200c262ab2e49caeb9c14870023b352945aa98f45c9e6c4a302debd8508ad0d571a48fad07aea17f77593e01eaaa84f4e79cd7b26a56d6bd5a544a7b18f4e0c29f732d6286bb494001a0000000001000000010000000000000000000000000000000000000000000000000000000000000000ffffffff4f03c05731082f5669614254432f2cfabe6d6dc024ffdb21a1544a2f03d25a31834b7fb9155af9be0f5c1f69f82f61da09a2b4200000000000000010fb9cbc0256405d255ee5bec7dc00000000000000ffffffff02d5eb4025000000001976a91493e278b485679cfd2d21441a94bb29dd7c99d72088ac0000000000000000266a24aa21a9eda1d10629d232af569fd1c473f439fa8ff98320c933f9d9b8469d04fc69f47d0200000000ff3d0ab342f6743f37fd0fa139d46ef4a3c4753cb2531b247716a4ec3ceabfb50474c5d2bbcae16ccfcafc8a3eb81753051aab022d1080fcf74dd67c4f9996468f01e15a15e4ad8f1a50707aed183e651fac44186db806c2fb2b68be9491e4dd359d3f7766007947cd2c384ce35639533523ac86cd6bb0955fdcb7161275a3fb0486895515dc7d075eab0b1bee170240222f2b182da1ed45ecb6bc62c0aef9665c00000000050000000000000000000000000000000000000000000000000000000000000000c2a0d3882da2113016fcc8e00e9f31251216b7348c36da7c62b32e6cd4722a3f7d24db2bfa41474bfb2f877d688fac5faa5e10a2808cf9de307370b93352e548aefaa0fb5cca59817c58dd0937566916dc3dd57a7261554c56acb7024ccf2df8944cf1588282216d895d77dc91c5748d03ef65ccd91553ac39674771f97c5af91800000000000020e7e7c94b92eafcb9c089c541d43fba08e9365d36e7d9a14d7051a7babf2bf755425e9fd490ffd45c0fa243544faba718c26549718d9d30ef049b023d191fc494a6d5286b554e3719270a1e76";
        let expected_wire = hex::decode(wire_hex).unwrap();
        let hash = wire_block_hash(&expected_wire).unwrap();
        let rpc_hash = internal_to_rpc_hex(&hash);
        let raw_block_hex = format!("{wire_hex}0101000000deadbeef");

        let http = MockHttp::new(vec![
            HttpResponse {
                status: 200,
                body: serde_json::to_vec(&serde_json::json!({
                    "id": 0,
                    "result": rpc_hash,
                    "error": null
                }))
                .unwrap(),
            },
            HttpResponse {
                status: 200,
                body: serde_json::to_vec(&serde_json::json!({
                    "id": 0,
                    "result": raw_block_hex,
                    "error": null
                }))
                .unwrap(),
            },
        ]);
        let cfg = make_chain_config(
            Chain::Dogecoin,
            SourceKind::JsonRpc,
            "https://doge-rpc.example",
        );
        let src = HttpChainSource::new(&http, &cfg);

        let headers = block_on(src.headers_in_range(6_507_433, 6_507_433)).unwrap();
        assert_eq!(headers, vec![expected_wire]);
        // Verify Authorization header was forwarded.
        assert!(http.requests.borrow()[0]
            .headers
            .iter()
            .any(|(k, v)| k == "Authorization" && v == "Bearer test-token"));
    }

    #[test]
    fn jsonrpc_header_link_returns_none_on_block_not_found() {
        for status in [200u16, 500u16] {
            let http = MockHttp::new(vec![HttpResponse {
                status,
                body: serde_json::to_vec(&serde_json::json!({
                    "id": 0,
                    "result": null,
                    "error": { "code": -5, "message": "Block not found" }
                }))
                .unwrap(),
            }]);
            let cfg = make_chain_config(
                Chain::Bitcoin,
                SourceKind::JsonRpc,
                "https://btc-rpc.example",
            );
            let src = HttpChainSource::new(&http, &cfg);
            assert_eq!(block_on(src.header_link([0x42; 32])).unwrap(), None);
        }
    }

    #[test]
    fn blockbook_reconstructs_header_with_hex_bits() {
        let h = encode_pure_header(
            0x2000_0000,
            [0x01; 32],
            [0xaa; 32],
            1_700_000_000,
            0x1702_1709,
            99,
        );
        let hash = wire_block_hash(&h).unwrap();
        let blk_json = serde_json::json!({
            "hash": internal_to_rpc_hex(&hash),
            "previousBlockHash": internal_to_rpc_hex(&[0x01; 32]),
            "merkleRoot": internal_to_rpc_hex(&[0xaa; 32]),
            "version": 0x2000_0000u32,
            "time": 1_700_000_000u32,
            "bits": "17021709",
            "nonce": "99"
        });
        let http = MockHttp::new(vec![HttpResponse {
            status: 200,
            body: serde_json::to_vec(&blk_json).unwrap(),
        }]);
        let cfg = make_chain_config(
            Chain::Litecoin,
            SourceKind::Blockbook,
            "https://ltc.blockbook.example",
        );
        let src = HttpChainSource::new(&http, &cfg);
        let got = block_on(src.headers_in_range(100, 100)).unwrap();
        assert_eq!(got, vec![h.to_vec()]);
    }

    #[test]
    fn http_errors_redact_credentials_and_omit_raw_error_bodies() {
        let http = MockHttp::new(vec![
            HttpResponse {
                status: 503,
                body:
                    b"upstream 503 for https://user:pw@rpc.example.com/v2/SECRET_PATH?key=SECRET_Q"
                        .to_vec(),
            },
            HttpResponse {
                status: 503,
                body: b"<html>503 SECRET_HTML_ECHO</html>".to_vec(),
            },
        ]);
        let rpc_cfg = make_chain_config(
            Chain::Bitcoin,
            SourceKind::JsonRpc,
            "https://user:pw@rpc.example.com/v2/SECRET_PATH?key=SECRET_Q",
        );
        let rpc_src = HttpChainSource::new(&http, &rpc_cfg);
        let rpc_err = block_on(rpc_src.tip()).unwrap_err().to_string();
        assert!(rpc_err.contains("https://rpc.example.com"), "{rpc_err}");
        assert!(!rpc_err.contains("SECRET_PATH"), "{rpc_err}");
        assert!(!rpc_err.contains("SECRET_Q"), "{rpc_err}");
        assert!(!rpc_err.contains("user:pw"), "{rpc_err}");

        let esplora_cfg = make_chain_config(
            Chain::Bitcoin,
            SourceKind::Esplora,
            "https://esplora.example.com/SECRET_PATH?token=SECRET_T",
        );
        let esplora_src = HttpChainSource::new(&http, &esplora_cfg);
        let esplora_err = block_on(esplora_src.tip()).unwrap_err().to_string();
        assert!(
            esplora_err.contains("https://esplora.example.com"),
            "{esplora_err}"
        );
        assert!(!esplora_err.contains("SECRET_PATH"), "{esplora_err}");
        assert!(!esplora_err.contains("SECRET_T"), "{esplora_err}");
        assert!(!esplora_err.contains("SECRET_HTML_ECHO"), "{esplora_err}");
    }

    #[test]
    fn oversized_upstream_responses_are_rejected_before_json_decoding() {
        let oversized = vec![b'{'; MAX_JSON_RESPONSE_BYTES + 1];
        let http = MockHttp::new(vec![
            HttpResponse {
                status: 200,
                body: oversized.clone(),
            },
            HttpResponse {
                status: 200,
                body: oversized,
            },
        ]);

        let esplora_cfg = make_chain_config(
            Chain::Bitcoin,
            SourceKind::Esplora,
            "https://mempool.space/api",
        );
        let esplora_src = HttpChainSource::new(&http, &esplora_cfg);
        let err_esplora = block_on(esplora_src.tip()).unwrap_err().to_string();
        assert!(
            err_esplora.contains(&format!("exceeds {MAX_JSON_RESPONSE_BYTES}-byte limit")),
            "{err_esplora}"
        );
        assert_eq!(
            http.requests.borrow()[0].max_response_bytes,
            MAX_JSON_RESPONSE_BYTES
        );

        let rpc_cfg = make_chain_config(
            Chain::Bitcoin,
            SourceKind::JsonRpc,
            "https://btc-rpc.example",
        );
        let rpc_src = HttpChainSource::new(&http, &rpc_cfg);
        let err_rpc = block_on(rpc_src.tip()).unwrap_err().to_string();
        assert!(
            err_rpc.contains(&format!("exceeds {MAX_JSON_RESPONSE_BYTES}-byte limit")),
            "{err_rpc}"
        );
        assert_eq!(
            http.requests.borrow()[1].max_response_bytes,
            MAX_JSON_RESPONSE_BYTES
        );
    }
}

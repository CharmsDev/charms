//! Candid types matching `finality_bitcoin`, `finality_litecoin`, and `finality_dogecoin`.

use anyhow::anyhow;
use candid::{CandidType, Decode, Deserialize, Encode};

/// Summary of the current canonical tip returned by `tip() -> (TipInfo) query`.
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

/// Result returned inside `Ok(...)` by `submit_headers(vec blob) -> (Result<SubmitHeadersResult, text>)`.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct SubmitHeadersResult {
    /// Number of newly accepted headers in the batch (duplicates already in the tree are skipped).
    pub accepted: u32,
    /// Canonical tip height after applying the batch.
    pub tip_height: u64,
    /// Canonical tip block hash (32 bytes, internal byte order) after applying the batch.
    pub tip_hash: Vec<u8>,
}

/// Encodes zero arguments for `tip() -> (TipInfo) query`.
pub fn encode_empty_args() -> anyhow::Result<Vec<u8>> {
    Encode!().map_err(|e| anyhow!("failed to encode empty Candid args: {e}"))
}

/// Decodes the Candid response of `tip()`.
pub fn decode_tip_info(bytes: &[u8]) -> anyhow::Result<TipInfo> {
    Decode!(bytes, TipInfo).map_err(|e| anyhow!("failed to decode TipInfo: {e}"))
}

/// Encodes `headers: Vec<Vec<u8>>` as Candid `(vec blob)` for `submit_headers`.
pub fn encode_submit_headers_args(headers: &[Vec<u8>]) -> anyhow::Result<Vec<u8>> {
    Encode!(&headers).map_err(|e| anyhow!("failed to encode submit_headers args: {e}"))
}

/// Decodes the Candid response of `submit_headers`.
pub fn decode_submit_headers_result(
    bytes: &[u8],
) -> anyhow::Result<Result<SubmitHeadersResult, String>> {
    Decode!(bytes, Result<SubmitHeadersResult, String>)
        .map_err(|e| anyhow!("failed to decode SubmitHeadersResult: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_args_is_minimal_didl() {
        assert_eq!(encode_empty_args().unwrap(), b"DIDL\x00\x00");
    }

    #[test]
    fn tip_info_roundtrips_via_candid() {
        let tip = TipInfo {
            height: 979_782,
            hash: vec![0xab; 32],
            time: 1_797_063_000,
            chainwork: vec![0x01; 32],
        };
        let encoded = Encode!(&tip).unwrap();
        let decoded = decode_tip_info(&encoded).unwrap();
        assert_eq!(decoded, tip);
    }

    #[test]
    fn submit_headers_args_and_result_roundtrip() {
        let headers = vec![vec![0x11u8; 80], vec![0x22u8; 80]];
        let encoded_args = encode_submit_headers_args(&headers).unwrap();
        let decoded_args = Decode!(&encoded_args, Vec<Vec<u8>>).unwrap();
        assert_eq!(decoded_args, headers);

        let ok_res: Result<SubmitHeadersResult, String> = Ok(SubmitHeadersResult {
            accepted: 2,
            tip_height: 979_778,
            tip_hash: vec![0xcd; 32],
        });
        let encoded_ok = Encode!(&ok_res).unwrap();
        assert_eq!(decode_submit_headers_result(&encoded_ok).unwrap(), ok_res);

        let err_res: Result<SubmitHeadersResult, String> =
            Err("Input error: header[0]: unknown parent header".to_string());
        let encoded_err = Encode!(&err_res).unwrap();
        assert_eq!(decode_submit_headers_result(&encoded_err).unwrap(), err_res);
    }
}

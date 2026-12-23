//! Pure 80-byte PoW block header framing, hashing, and chain-linkage validation.

use anyhow::{anyhow, ensure};
use sha2::{Digest, Sha256};

/// Exact byte length of a pure Bitcoin/Litecoin/Dogecoin block header.
pub const PURE_HEADER_LEN: usize = 80;

/// Computes double SHA-256 (`SHA-256(SHA-256(data))`), used for PoW block identity hashes.
pub fn double_sha256(data: &[u8]) -> [u8; 32] {
    let first = Sha256::digest(data);
    Sha256::digest(first).into()
}

/// Converts a 64-char big-endian RPC display hash hex string into a 32-byte internal-order hash.
pub fn rpc_hex_to_internal(rpc_hex: &str) -> anyhow::Result<[u8; 32]> {
    let trimmed = rpc_hex.trim();
    ensure!(
        trimmed.len() == 64,
        "expected 64-char block hash hex, got {} chars",
        trimmed.len()
    );
    let mut bytes = [0u8; 32];
    hex::decode_to_slice(trimmed, &mut bytes)
        .map_err(|e| anyhow!("invalid block hash hex '{trimmed}': {e}"))?;
    bytes.reverse();
    Ok(bytes)
}

/// Converts a 32-byte internal-order hash into a lowercase 64-char big-endian RPC display string.
pub fn internal_to_rpc_hex(internal: &[u8]) -> String {
    let mut reversed = internal.to_vec();
    reversed.reverse();
    hex::encode(reversed)
}

/// Serializes pure header fields into an exact 80-byte consensus wire header.
pub fn encode_pure_header(
    version: u32,
    prev_blockhash: [u8; 32],
    merkle_root: [u8; 32],
    time: u32,
    bits: u32,
    nonce: u32,
) -> [u8; PURE_HEADER_LEN] {
    let mut raw = [0u8; PURE_HEADER_LEN];
    raw[0..4].copy_from_slice(&version.to_le_bytes());
    raw[4..36].copy_from_slice(&prev_blockhash);
    raw[36..68].copy_from_slice(&merkle_root);
    raw[68..72].copy_from_slice(&time.to_le_bytes());
    raw[72..76].copy_from_slice(&bits.to_le_bytes());
    raw[76..80].copy_from_slice(&nonce.to_le_bytes());
    raw
}

/// Computes the block identity hash (`SHA-256d` of the leading 80 bytes) in internal byte order.
pub fn wire_block_hash(wire: &[u8]) -> anyhow::Result<[u8; 32]> {
    ensure!(
        wire.len() >= PURE_HEADER_LEN,
        "wire header shorter than {PURE_HEADER_LEN} bytes (got {})",
        wire.len()
    );
    Ok(double_sha256(&wire[..PURE_HEADER_LEN]))
}

/// Reads the 32-byte `prev_blockhash` (internal byte order) from a wire header.
pub fn wire_prev_blockhash(wire: &[u8]) -> anyhow::Result<[u8; 32]> {
    ensure!(
        wire.len() >= PURE_HEADER_LEN,
        "wire header shorter than {PURE_HEADER_LEN} bytes (got {})",
        wire.len()
    );
    let mut prev = [0u8; 32];
    prev.copy_from_slice(&wire[4..36]);
    Ok(prev)
}

/// Reads the 32-bit Unix timestamp from a wire header.
pub fn wire_timestamp(wire: &[u8]) -> anyhow::Result<u32> {
    ensure!(
        wire.len() >= PURE_HEADER_LEN,
        "wire header shorter than {PURE_HEADER_LEN} bytes (got {})",
        wire.len()
    );
    Ok(u32::from_le_bytes(wire[68..72].try_into().unwrap()))
}

/// Reads the 32-bit little-endian version field from a wire header.
pub fn wire_version(wire: &[u8]) -> anyhow::Result<u32> {
    ensure!(
        wire.len() >= PURE_HEADER_LEN,
        "wire header shorter than {PURE_HEADER_LEN} bytes (got {})",
        wire.len()
    );
    Ok(u32::from_le_bytes(wire[0..4].try_into().unwrap()))
}

/// Verifies that `headers` form a contiguous chain extending `expected_parent`, returning the
/// final header's internal block hash.
pub fn verify_contiguous_chain(
    expected_parent: [u8; 32],
    headers: &[Vec<u8>],
) -> anyhow::Result<[u8; 32]> {
    let mut parent = expected_parent;
    for (idx, wire) in headers.iter().enumerate() {
        let prev = wire_prev_blockhash(wire)?;
        ensure!(
            prev == parent,
            "header[{idx}] prev_blockhash {} does not link to expected parent {}",
            internal_to_rpc_hex(&prev),
            internal_to_rpc_hex(&parent)
        );
        parent = wire_block_hash(wire)?;
    }
    Ok(parent)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bitcoin_checkpoint_979776_hash_matches_rpc_hex() {
        let raw_hex = "00e0a628f35c793db65a724843b054e894fe3aca2b233df807b90100000000000000000007c800182295e6278f4f7478317b213d1b542c2dde120eafe214855d495c94add8f41c6b09170217400abc28";
        let raw = hex::decode(raw_hex).unwrap();
        let hash = wire_block_hash(&raw).unwrap();
        assert_eq!(
            internal_to_rpc_hex(&hash),
            "00000000000000000000c067ef208d790c0c7412a13491415298d39117cb8324"
        );
        assert_eq!(
            rpc_hex_to_internal("00000000000000000000c067ef208d790c0c7412a13491415298d39117cb8324")
                .unwrap(),
            hash
        );
        assert_eq!(wire_timestamp(&raw).unwrap(), 1_797_059_800);
    }

    #[test]
    fn encode_pure_header_and_verify_contiguous_chain() {
        let h0 = encode_pure_header(
            0x2000_0000,
            [0x00; 32],
            [0x11; 32],
            1_700_000_000,
            0x1d00_ffff,
            1,
        );
        let h0_hash = wire_block_hash(&h0).unwrap();
        let h1 = encode_pure_header(
            0x2000_0000,
            h0_hash,
            [0x22; 32],
            1_700_000_600,
            0x1d00_ffff,
            2,
        );
        let h1_hash = wire_block_hash(&h1).unwrap();
        let h2 = encode_pure_header(
            0x2000_0000,
            h1_hash,
            [0x33; 32],
            1_700_001_200,
            0x1d00_ffff,
            3,
        );
        let h2_hash = wire_block_hash(&h2).unwrap();

        let tip = verify_contiguous_chain(h0_hash, &[h1.to_vec(), h2.to_vec()]).unwrap();
        assert_eq!(tip, h2_hash);

        let err = verify_contiguous_chain([0xff; 32], &[h1.to_vec()]).unwrap_err();
        assert!(err.to_string().contains("does not link"), "{err}");
    }
}

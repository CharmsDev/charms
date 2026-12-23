//! Dogecoin AuxPoW wire header extraction and framing matching `finality_dogecoin::submit_headers`.
//!
//! Wire layout expected by `finality_pow::auxpow::validate_dogecoin_auxpow_wire`:
//! 1. 80-byte pure Dogecoin header (`version & 0x100 != 0`, `version >> 16 == 98`).
//! 2. Consensus-encoded parent coinbase transaction (supports legacy and SegWit serialization).
//! 3. 32-byte `CMerkleTx::hashBlock` (ignored by consensus).
//! 4. `coinbase_merkle_branch`: CompactSize length (`<= 32`) + 32-byte internal-order hashes.
//! 5. `coinbase_index`: `i32` little-endian (must be `0`).
//! 6. `chain_merkle_branch`: CompactSize length (`<= 30`) + 32-byte internal-order hashes.
//! 7. `chain_index`: `i32` little-endian (must be `>= 0`).
//! 8. 80-byte pure parent block header (`parent_version >> 16 != 98`).

use anyhow::{anyhow, bail, ensure};
use serde::Deserialize;

use crate::config::MAX_DOGECOIN_WIRE_HEADER_BYTES;
use crate::header::{rpc_hex_to_internal, wire_version, PURE_HEADER_LEN};

/// AuxPoW version bit (`BLOCK_VERSION_AUXPOW`).
pub const BLOCK_VERSION_AUXPOW: u32 = 0x100;

/// Dogecoin mainnet AuxPoW chain ID (`0x0062`).
pub const DOGECOIN_CHAIN_ID: u32 = 98;

/// Maximum permitted length of the parent coinbase Merkle branch.
pub const MAX_COINBASE_MERKLE_BRANCH_LEN: usize = 32;

/// Maximum permitted length of the AuxPoW chain Merkle branch.
pub const MAX_CHAIN_MERKLE_BRANCH_LEN: usize = 30;

/// Verbose `auxpow` JSON structure returned by Dogecoin Core `getblock(hash, true)`.
#[derive(Clone, Debug, Deserialize)]
pub struct VerboseAuxPow {
    /// Parent coinbase transaction object containing `"hex"`.
    pub tx: VerboseAuxPowTx,
    /// Parent coinbase Merkle branch hashes in RPC display hex order.
    pub merklebranch: Vec<String>,
    /// Parent coinbase Merkle index (must be `0`).
    pub index: i32,
    /// AuxPoW chain Merkle branch hashes in RPC display hex order.
    pub chainmerklebranch: Vec<String>,
    /// AuxPoW chain Merkle index (must be `>= 0`).
    pub chainindex: i32,
    /// 80-byte parent block header as 160-char hex.
    pub parentblock: String,
}

/// Parent coinbase transaction object nested inside Dogecoin Core verbose `auxpow`.
#[derive(Clone, Debug, Deserialize)]
pub struct VerboseAuxPowTx {
    /// Consensus-encoded raw parent coinbase transaction hex.
    pub hex: String,
}

/// Extracts the exact `[80-byte pure header][AuxPoW payload]` prefix from a raw consensus-encoded
/// Dogecoin block (such as `getblock <hash> false`), discarding the block's transaction list.
pub fn extract_auxpow_header_from_raw_block(raw_block: &[u8]) -> anyhow::Result<Vec<u8>> {
    let end = parse_auxpow_wire_len(raw_block)?;
    Ok(raw_block[..end].to_vec())
}

/// Validates that `wire` is an exact `[80-byte pure header][AuxPoW payload]` with no trailing bytes.
pub fn validate_auxpow_wire_framing(wire: &[u8]) -> anyhow::Result<()> {
    let end = parse_auxpow_wire_len(wire)?;
    ensure!(
        end == wire.len(),
        "trailing bytes after AuxPoW parent header: expected {end}, got {}",
        wire.len()
    );
    Ok(())
}

/// Encodes a pure 80-byte Dogecoin header and Dogecoin Core verbose `auxpow` JSON object into the
/// exact wire format accepted by `finality_dogecoin::submit_headers`.
pub fn encode_auxpow_header_from_verbose(
    pure_header: [u8; PURE_HEADER_LEN],
    auxpow: &VerboseAuxPow,
) -> anyhow::Result<Vec<u8>> {
    let version = wire_version(&pure_header)?;
    ensure!(
        (version & BLOCK_VERSION_AUXPOW) != 0,
        "header version {version:#010x} missing AuxPoW bit 0x100"
    );
    ensure!(
        (version >> 16) == DOGECOIN_CHAIN_ID,
        "header chain ID {} != {DOGECOIN_CHAIN_ID}",
        version >> 16
    );
    ensure!(
        auxpow.index == 0,
        "AuxPoW coinbase Merkle index must be 0, got {}",
        auxpow.index
    );
    ensure!(
        auxpow.chainindex >= 0,
        "AuxPoW chain Merkle index must be non-negative, got {}",
        auxpow.chainindex
    );
    ensure!(
        auxpow.merklebranch.len() <= MAX_COINBASE_MERKLE_BRANCH_LEN,
        "AuxPoW coinbase branch length {} exceeds {MAX_COINBASE_MERKLE_BRANCH_LEN}",
        auxpow.merklebranch.len()
    );
    ensure!(
        auxpow.chainmerklebranch.len() <= MAX_CHAIN_MERKLE_BRANCH_LEN,
        "AuxPoW chain branch length {} exceeds {MAX_CHAIN_MERKLE_BRANCH_LEN}",
        auxpow.chainmerklebranch.len()
    );

    let coinbase_tx = hex::decode(auxpow.tx.hex.trim())
        .map_err(|e| anyhow!("invalid AuxPoW coinbase tx hex: {e}"))?;
    let parent_header = hex::decode(auxpow.parentblock.trim())
        .map_err(|e| anyhow!("invalid AuxPoW parentblock hex: {e}"))?;
    ensure!(
        parent_header.len() == PURE_HEADER_LEN,
        "AuxPoW parentblock must be {PURE_HEADER_LEN} bytes, got {}",
        parent_header.len()
    );

    let mut wire = Vec::with_capacity(
        PURE_HEADER_LEN
            + coinbase_tx.len()
            + 32
            + 1
            + auxpow.merklebranch.len() * 32
            + 4
            + 1
            + auxpow.chainmerklebranch.len() * 32
            + 4
            + PURE_HEADER_LEN,
    );
    wire.extend_from_slice(&pure_header);
    wire.extend_from_slice(&coinbase_tx);
    // CMerkleTx::hashBlock is ignored by Dogecoin Core and finality_pow consensus.
    wire.extend_from_slice(&[0u8; 32]);

    encode_compact_size(auxpow.merklebranch.len() as u64, &mut wire);
    for hash_hex in &auxpow.merklebranch {
        wire.extend_from_slice(&rpc_hex_to_internal(hash_hex)?);
    }
    wire.extend_from_slice(&auxpow.index.to_le_bytes());

    encode_compact_size(auxpow.chainmerklebranch.len() as u64, &mut wire);
    for hash_hex in &auxpow.chainmerklebranch {
        wire.extend_from_slice(&rpc_hex_to_internal(hash_hex)?);
    }
    wire.extend_from_slice(&auxpow.chainindex.to_le_bytes());

    wire.extend_from_slice(&parent_header);

    validate_auxpow_wire_framing(&wire)?;
    Ok(wire)
}

/// Parses an AuxPoW wire header prefix from `data` and returns its exact byte length.
fn parse_auxpow_wire_len(data: &[u8]) -> anyhow::Result<usize> {
    ensure!(
        data.len() > PURE_HEADER_LEN,
        "Dogecoin block/header too short for AuxPoW payload ({} bytes)",
        data.len()
    );
    let version = wire_version(data)?;
    ensure!(
        (version & BLOCK_VERSION_AUXPOW) != 0,
        "Dogecoin header missing AuxPoW version bit 0x100 (version={version:#010x})"
    );
    ensure!(
        (version >> 16) == DOGECOIN_CHAIN_ID,
        "Dogecoin header chain ID {} != {DOGECOIN_CHAIN_ID}",
        version >> 16
    );

    let mut pos = PURE_HEADER_LEN;

    // 1. Parent coinbase transaction.
    skip_consensus_tx(data, &mut pos)?;

    // 2. CMerkleTx::hashBlock (32 bytes).
    skip_bytes(data, &mut pos, 32, "AuxPoW hashBlock")?;

    // 3. Parent coinbase Merkle branch + index (0).
    let cb_branch_len = read_compact_size(data, &mut pos, "AuxPoW coinbase branch len")?;
    ensure!(
        cb_branch_len <= MAX_COINBASE_MERKLE_BRANCH_LEN as u64,
        "AuxPoW coinbase branch len {cb_branch_len} exceeds {MAX_COINBASE_MERKLE_BRANCH_LEN}"
    );
    skip_bytes(
        data,
        &mut pos,
        (cb_branch_len as usize) * 32,
        "AuxPoW coinbase branch hashes",
    )?;
    let cb_index = read_i32_le(data, &mut pos, "AuxPoW coinbase index")?;
    ensure!(
        cb_index == 0,
        "AuxPoW coinbase Merkle index must be 0, got {cb_index}"
    );

    // 4. Chain Merkle branch + chain index (>= 0).
    let chain_branch_len = read_compact_size(data, &mut pos, "AuxPoW chain branch len")?;
    ensure!(
        chain_branch_len <= MAX_CHAIN_MERKLE_BRANCH_LEN as u64,
        "AuxPoW chain branch len {chain_branch_len} exceeds {MAX_CHAIN_MERKLE_BRANCH_LEN}"
    );
    skip_bytes(
        data,
        &mut pos,
        (chain_branch_len as usize) * 32,
        "AuxPoW chain branch hashes",
    )?;
    let chain_index = read_i32_le(data, &mut pos, "AuxPoW chain index")?;
    ensure!(
        chain_index >= 0,
        "AuxPoW chain Merkle index must be non-negative, got {chain_index}"
    );

    // 5. Parent block 80-byte pure header.
    let parent_start = pos;
    skip_bytes(data, &mut pos, PURE_HEADER_LEN, "AuxPoW parent header")?;
    let parent_version = wire_version(&data[parent_start..pos])?;
    ensure!(
        (parent_version >> 16) != DOGECOIN_CHAIN_ID,
        "AuxPoW parent header cannot have Dogecoin chain ID {DOGECOIN_CHAIN_ID}"
    );

    ensure!(
        pos <= MAX_DOGECOIN_WIRE_HEADER_BYTES,
        "AuxPoW wire header length {pos} exceeds canister limit {MAX_DOGECOIN_WIRE_HEADER_BYTES}"
    );
    Ok(pos)
}

fn skip_consensus_tx(data: &[u8], pos: &mut usize) -> anyhow::Result<()> {
    // nVersion (4 bytes)
    skip_bytes(data, pos, 4, "coinbase tx version")?;

    // Check optional BIP-144 SegWit marker (0x00) + flag (0x01).
    ensure!(
        *pos + 2 <= data.len(),
        "truncated coinbase tx before vin count"
    );
    let is_segwit = data[*pos] == 0x00 && data[*pos + 1] != 0x00;
    if is_segwit {
        ensure!(
            data[*pos + 1] == 0x01,
            "unsupported SegWit flag {:#04x} in AuxPoW parent coinbase tx",
            data[*pos + 1]
        );
        *pos += 2;
    }

    let vin_count = read_compact_size(data, pos, "coinbase tx vin count")?;
    ensure!(vin_count >= 1, "AuxPoW parent coinbase tx has zero inputs");
    for _ in 0..vin_count {
        // outpoint (32-byte txid + 4-byte vout)
        skip_bytes(data, pos, 36, "coinbase tx input outpoint")?;
        let script_len = read_compact_size(data, pos, "coinbase tx scriptSig len")?;
        skip_bytes(
            data,
            pos,
            usize::try_from(script_len).map_err(|_| anyhow!("scriptSig len overflow"))?,
            "coinbase tx scriptSig",
        )?;
        // nSequence
        skip_bytes(data, pos, 4, "coinbase tx sequence")?;
    }

    let vout_count = read_compact_size(data, pos, "coinbase tx vout count")?;
    for _ in 0..vout_count {
        // nValue (8 bytes)
        skip_bytes(data, pos, 8, "coinbase tx output value")?;
        let script_len = read_compact_size(data, pos, "coinbase tx scriptPubKey len")?;
        skip_bytes(
            data,
            pos,
            usize::try_from(script_len).map_err(|_| anyhow!("scriptPubKey len overflow"))?,
            "coinbase tx scriptPubKey",
        )?;
    }

    if is_segwit {
        for _ in 0..vin_count {
            let stack_items = read_compact_size(data, pos, "coinbase tx witness stack count")?;
            for _ in 0..stack_items {
                let item_len = read_compact_size(data, pos, "coinbase tx witness item len")?;
                skip_bytes(
                    data,
                    pos,
                    usize::try_from(item_len).map_err(|_| anyhow!("witness item len overflow"))?,
                    "coinbase tx witness item",
                )?;
            }
        }
    }

    // nLockTime (4 bytes)
    skip_bytes(data, pos, 4, "coinbase tx locktime")?;
    Ok(())
}

fn read_compact_size(data: &[u8], pos: &mut usize, label: &str) -> anyhow::Result<u64> {
    ensure!(*pos < data.len(), "truncated {label}");
    let prefix = data[*pos];
    *pos += 1;
    match prefix {
        0..=0xfc => Ok(u64::from(prefix)),
        0xfd => {
            ensure!(*pos + 2 <= data.len(), "truncated {label} (u16)");
            let v = u16::from_le_bytes(data[*pos..*pos + 2].try_into().unwrap());
            ensure!(v >= 0xfd, "non-canonical CompactSize u16 for {label}");
            *pos += 2;
            Ok(u64::from(v))
        }
        0xfe => {
            ensure!(*pos + 4 <= data.len(), "truncated {label} (u32)");
            let v = u32::from_le_bytes(data[*pos..*pos + 4].try_into().unwrap());
            ensure!(v >= 0x10000, "non-canonical CompactSize u32 for {label}");
            *pos += 4;
            Ok(u64::from(v))
        }
        0xff => {
            ensure!(*pos + 8 <= data.len(), "truncated {label} (u64)");
            let v = u64::from_le_bytes(data[*pos..*pos + 8].try_into().unwrap());
            ensure!(
                v >= 0x1_0000_0000,
                "non-canonical CompactSize u64 for {label}"
            );
            *pos += 8;
            Ok(v)
        }
    }
}

fn encode_compact_size(n: u64, out: &mut Vec<u8>) {
    if n < 0xfd {
        out.push(n as u8);
    } else if n <= u64::from(u16::MAX) {
        out.push(0xfd);
        out.extend_from_slice(&(n as u16).to_le_bytes());
    } else if n <= u64::from(u32::MAX) {
        out.push(0xfe);
        out.extend_from_slice(&(n as u32).to_le_bytes());
    } else {
        out.push(0xff);
        out.extend_from_slice(&n.to_le_bytes());
    }
}

fn read_i32_le(data: &[u8], pos: &mut usize, label: &str) -> anyhow::Result<i32> {
    ensure!(*pos + 4 <= data.len(), "truncated {label}");
    let val = i32::from_le_bytes(data[*pos..*pos + 4].try_into().unwrap());
    *pos += 4;
    Ok(val)
}

fn skip_bytes(data: &[u8], pos: &mut usize, len: usize, label: &str) -> anyhow::Result<()> {
    let next = pos
        .checked_add(len)
        .ok_or_else(|| anyhow!("{label} offset overflow"))?;
    if next > data.len() {
        bail!(
            "truncated {label}: need {len} bytes at offset {}, len {}",
            *pos,
            data.len()
        );
    }
    *pos = next;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::header::{internal_to_rpc_hex, wire_block_hash};

    // Mainnet Dogecoin AuxPoW wire header at height 6,507,433 from finality_pow/testdata/mainnet_fixtures.json.
    const MAINNET_DOGE_AUXPOW_HEX: &str = "04016200c262ab2e49caeb9c14870023b352945aa98f45c9e6c4a302debd8508ad0d571a48fad07aea17f77593e01eaaa84f4e79cd7b26a56d6bd5a544a7b18f4e0c29f732d6286bb494001a0000000001000000010000000000000000000000000000000000000000000000000000000000000000ffffffff4f03c05731082f5669614254432f2cfabe6d6dc024ffdb21a1544a2f03d25a31834b7fb9155af9be0f5c1f69f82f61da09a2b4200000000000000010fb9cbc0256405d255ee5bec7dc00000000000000ffffffff02d5eb4025000000001976a91493e278b485679cfd2d21441a94bb29dd7c99d72088ac0000000000000000266a24aa21a9eda1d10629d232af569fd1c473f439fa8ff98320c933f9d9b8469d04fc69f47d0200000000ff3d0ab342f6743f37fd0fa139d46ef4a3c4753cb2531b247716a4ec3ceabfb50474c5d2bbcae16ccfcafc8a3eb81753051aab022d1080fcf74dd67c4f9996468f01e15a15e4ad8f1a50707aed183e651fac44186db806c2fb2b68be9491e4dd359d3f7766007947cd2c384ce35639533523ac86cd6bb0955fdcb7161275a3fb0486895515dc7d075eab0b1bee170240222f2b182da1ed45ecb6bc62c0aef9665c00000000050000000000000000000000000000000000000000000000000000000000000000c2a0d3882da2113016fcc8e00e9f31251216b7348c36da7c62b32e6cd4722a3f7d24db2bfa41474bfb2f877d688fac5faa5e10a2808cf9de307370b93352e548aefaa0fb5cca59817c58dd0937566916dc3dd57a7261554c56acb7024ccf2df8944cf1588282216d895d77dc91c5748d03ef65ccd91553ac39674771f97c5af91800000000000020e7e7c94b92eafcb9c089c541d43fba08e9365d36e7d9a14d7051a7babf2bf755425e9fd490ffd45c0fa243544faba718c26549718d9d30ef049b023d191fc494a6d5286b554e3719270a1e76";

    #[test]
    fn extracts_exact_auxpow_header_from_mainnet_raw_block() {
        let expected_wire = hex::decode(MAINNET_DOGE_AUXPOW_HEX).unwrap();
        validate_auxpow_wire_framing(&expected_wire).unwrap();

        // Simulate a raw block from `getblock <hash> false` by appending tx count + dummy tx bytes.
        let mut raw_block = expected_wire.clone();
        raw_block.extend_from_slice(&[0x01, 0x01, 0x00, 0x00, 0x00, 0xde, 0xad, 0xbe, 0xef]);

        let extracted = extract_auxpow_header_from_raw_block(&raw_block).unwrap();
        assert_eq!(extracted, expected_wire);
        assert_eq!(
            wire_block_hash(&extracted).unwrap(),
            wire_block_hash(&expected_wire).unwrap()
        );
    }

    #[test]
    fn rejects_trailing_bytes_and_non_auxpow_header() {
        let mut with_trailing = hex::decode(MAINNET_DOGE_AUXPOW_HEX).unwrap();
        with_trailing.push(0x00);
        let err = validate_auxpow_wire_framing(&with_trailing).unwrap_err();
        assert!(err.to_string().contains("trailing bytes"), "{err}");

        // Pure Bitcoin header (version 0x20000000, missing 0x100 and chain ID 98).
        let mut non_auxpow = vec![0u8; 200];
        non_auxpow[0..4].copy_from_slice(&0x2000_0000u32.to_le_bytes());
        let err = extract_auxpow_header_from_raw_block(&non_auxpow).unwrap_err();
        assert!(err.to_string().contains("AuxPoW version bit"), "{err}");
    }

    #[test]
    fn encodes_verbose_auxpow_matching_mainnet_wire_structure() {
        let wire = hex::decode(MAINNET_DOGE_AUXPOW_HEX).unwrap();
        let pure_header: [u8; PURE_HEADER_LEN] = wire[..PURE_HEADER_LEN].try_into().unwrap();

        // Parse the mainnet wire header's exact fields into a VerboseAuxPow object.
        let mut pos = PURE_HEADER_LEN;
        let tx_start = pos;
        skip_consensus_tx(&wire, &mut pos).unwrap();
        let tx_hex = hex::encode(&wire[tx_start..pos]);
        pos += 32; // hashBlock

        let cb_len = read_compact_size(&wire, &mut pos, "cb_len").unwrap() as usize;
        let mut merklebranch = Vec::with_capacity(cb_len);
        for _ in 0..cb_len {
            merklebranch.push(internal_to_rpc_hex(&wire[pos..pos + 32]));
            pos += 32;
        }
        let index = read_i32_le(&wire, &mut pos, "cb_index").unwrap();

        let chain_len = read_compact_size(&wire, &mut pos, "chain_len").unwrap() as usize;
        let mut chainmerklebranch = Vec::with_capacity(chain_len);
        for _ in 0..chain_len {
            chainmerklebranch.push(internal_to_rpc_hex(&wire[pos..pos + 32]));
            pos += 32;
        }
        let chainindex = read_i32_le(&wire, &mut pos, "chainindex").unwrap();
        let parentblock = hex::encode(&wire[pos..pos + PURE_HEADER_LEN]);

        let verbose = VerboseAuxPow {
            tx: VerboseAuxPowTx { hex: tx_hex },
            merklebranch,
            index,
            chainmerklebranch,
            chainindex,
            parentblock,
        };
        let reencoded = encode_auxpow_header_from_verbose(pure_header, &verbose).unwrap();
        assert_eq!(reencoded.len(), wire.len());
        // Everything except the 32-byte ignored hashBlock must match byte-for-byte.
        let hash_block_start = tx_start + (verbose.tx.hex.len() / 2);
        assert_eq!(&reencoded[..hash_block_start], &wire[..hash_block_start]);
        assert_eq!(
            &reencoded[hash_block_start..hash_block_start + 32],
            &[0u8; 32]
        );
        assert_eq!(
            &reencoded[hash_block_start + 32..],
            &wire[hash_block_start + 32..]
        );
    }
}

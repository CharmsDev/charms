//! Dogecoin AuxPoW wire decoding and consensus verification.
//!
//! Implements the exact post-371,337 Dogecoin Core `CAuxPow::check` rules:
//! - Mandatory AuxPoW flag (`0x100`) and strict chain ID `98` on the Dogecoin header.
//! - Rejects legacy non-AuxPoW headers and parent headers whose chain ID is `98`.
//! - Parent Scrypt(1024, 1, 1) PoW must meet the Dogecoin header's target.
//! - Coinbase Merkle branch at index `0` links the parent coinbase txid to `parent.merkle_root`.
//! - Chain Merkle branch (`len <= 30`) links the Dogecoin identity hash to the merged-mining root,
//!   reversed to RPC byte order inside the parent coinbase `scriptSig`.
//! - Merged-mining magic `0xfabe6d6d` appears at most once immediately before the root; if absent,
//!   the root must start within the first 20 bytes of `scriptSig`.
//! - Immediately after the root, 4-byte LE `size == 1 << branch_len` and 4-byte LE `nonce`,
//!   with `nChainIndex == get_expected_index(nonce, 98, branch_len)`.

use std::io::Read;

use anyhow::{anyhow, bail, ensure};
use bitcoin::{Transaction, VarInt, consensus::Decodable, hashes::Hash};

use crate::{
    header::{PURE_HEADER_LEN, PureHeader},
    merkle::check_merkle_branch,
    scrypt_pow::scrypt_pow_hash,
    u256::U256,
};

/// Dogecoin mainnet AuxPoW chain ID (`0x0062`).
pub const DOGECOIN_CHAIN_ID: u32 = 98;

/// AuxPoW version bit (`BLOCK_VERSION_AUXPOW`).
pub const BLOCK_VERSION_AUXPOW: u32 = 0x100;

/// Four-byte merged-mining magic header (`0xfabe6d6d`) in parent coinbase `scriptSig`.
pub const MERGED_MINING_MAGIC: [u8; 4] = [0xfa, 0xbe, 0x6d, 0x6d];

/// Maximum permitted length of the AuxPoW chain Merkle branch (`vChainMerkleBranch.size() <= 30`).
pub const MAX_CHAIN_MERKLE_BRANCH_LEN: usize = 30;

/// Maximum permitted length of the parent coinbase Merkle branch.
pub const MAX_COINBASE_MERKLE_BRANCH_LEN: usize = 32;

/// Maximum offset for the reversed chain Merkle root when `MERGED_MINING_MAGIC` is omitted.
pub const MAX_MAGICLESS_ROOT_OFFSET: usize = 20;

/// Dogecoin Core `CAuxPow::getExpectedIndex(nNonce, nChainId, h)` linear congruential generator.
pub fn get_expected_index(nonce: u32, chain_id: u32, merkle_height: usize) -> u32 {
    debug_assert!(merkle_height <= MAX_CHAIN_MERKLE_BRANCH_LEN);
    let mut rand = nonce;
    rand = rand.wrapping_mul(1_103_515_245).wrapping_add(12_345);
    rand = rand.wrapping_add(chain_id);
    rand = rand.wrapping_mul(1_103_515_245).wrapping_add(12_345);
    rand % (1u32 << merkle_height)
}

/// Decodes and validates a Dogecoin AuxPoW wire header against `target`, returning the pure 80-byte
/// Dogecoin header on success (discarding the AuxPoW payload).
pub fn validate_dogecoin_auxpow_wire(wire: &[u8], target: U256) -> anyhow::Result<PureHeader> {
    ensure!(
        wire.len() > PURE_HEADER_LEN,
        "dogecoin header missing mandatory AuxPoW payload"
    );
    let doge_header = PureHeader::from_bytes(&wire[..PURE_HEADER_LEN])?;
    ensure!(
        (doge_header.version & BLOCK_VERSION_AUXPOW) != 0,
        "dogecoin header missing AuxPoW version bit 0x100"
    );
    ensure!(
        doge_header.chain_id() == DOGECOIN_CHAIN_ID,
        "dogecoin header chain ID {} != {DOGECOIN_CHAIN_ID}",
        doge_header.chain_id()
    );

    let mut cursor = std::io::Cursor::new(&wire[PURE_HEADER_LEN..]);

    // 1. Parent coinbase transaction (CMerkleTx::tx).
    let coinbase_tx = Transaction::consensus_decode(&mut cursor)
        .map_err(|e| anyhow!("invalid AuxPoW parent coinbase transaction: {e}"))?;
    ensure!(
        !coinbase_tx.input.is_empty(),
        "AuxPoW parent coinbase transaction has no inputs"
    );

    // 2. CMerkleTx::hashBlock (32 bytes, ignored by Dogecoin Core consensus).
    let mut ignored_hash_block = [0u8; 32];
    cursor
        .read_exact(&mut ignored_hash_block)
        .map_err(|e| anyhow!("truncated AuxPoW hashBlock: {e}"))?;

    // 3. Parent coinbase Merkle branch + index (must be 0).
    let coinbase_branch = read_hash_vec(
        &mut cursor,
        MAX_COINBASE_MERKLE_BRANCH_LEN,
        "AuxPoW coinbase merkle branch",
    )?;
    let coinbase_index = read_i32_le(&mut cursor, "AuxPoW coinbase index")?;
    ensure!(
        coinbase_index == 0,
        "AuxPoW coinbase Merkle index must be 0, got {coinbase_index}"
    );

    // 4. AuxPoW chain Merkle branch (len <= 30) + chain index.
    let chain_branch = read_hash_vec(
        &mut cursor,
        MAX_CHAIN_MERKLE_BRANCH_LEN,
        "AuxPoW chain merkle branch",
    )?;
    let chain_index_i32 = read_i32_le(&mut cursor, "AuxPoW chain index")?;
    ensure!(
        chain_index_i32 >= 0,
        "AuxPoW chain Merkle index must be non-negative, got {chain_index_i32}"
    );
    let chain_index = chain_index_i32 as u32;

    // 5. Parent block 80-byte pure header.
    let mut parent_raw = [0u8; PURE_HEADER_LEN];
    cursor
        .read_exact(&mut parent_raw)
        .map_err(|e| anyhow!("truncated AuxPoW parent header: {e}"))?;
    if cursor.position() as usize != wire.len() - PURE_HEADER_LEN {
        bail!("trailing bytes after AuxPoW parent header");
    }
    let parent_header = PureHeader::from_array(parent_raw);

    // Strict chain ID: parent must not be a Dogecoin header.
    ensure!(
        parent_header.chain_id() != DOGECOIN_CHAIN_ID,
        "AuxPoW parent block cannot have Dogecoin chain ID {DOGECOIN_CHAIN_ID}"
    );

    // Parent coinbase transaction must sit at index 0 of the parent block's Merkle tree.
    let coinbase_txid = coinbase_tx.compute_txid().to_byte_array();
    let computed_parent_root = check_merkle_branch(coinbase_txid, &coinbase_branch, 0);
    ensure!(
        computed_parent_root == parent_header.merkle_root,
        "AuxPoW coinbase Merkle branch does not match parent merkle_root"
    );

    // Fold Dogecoin identity hash through the chain Merkle branch and reverse to RPC byte order.
    let doge_hash = doge_header.block_hash();
    let mut root_rpc = check_merkle_branch(doge_hash, &chain_branch, chain_index);
    root_rpc.reverse();

    let script_sig = coinbase_tx.input[0].script_sig.as_bytes();
    let pc = find_subslice(script_sig, &root_rpc).ok_or_else(|| {
        anyhow!("AuxPoW chain Merkle root missing from parent coinbase scriptSig")
    })?;

    if let Some(pc_head) = find_subslice(script_sig, &MERGED_MINING_MAGIC) {
        ensure!(
            find_subslice(&script_sig[pc_head + 1..], &MERGED_MINING_MAGIC).is_none(),
            "multiple AuxPoW merged-mining magic headers in parent coinbase scriptSig"
        );
        ensure!(
            pc_head + MERGED_MINING_MAGIC.len() == pc,
            "AuxPoW merged-mining magic must appear immediately before chain Merkle root"
        );
    } else {
        ensure!(
            pc <= MAX_MAGICLESS_ROOT_OFFSET,
            "AuxPoW chain Merkle root without magic must start within first {MAX_MAGICLESS_ROOT_OFFSET} bytes of scriptSig"
        );
    }

    let tail_start = pc + root_rpc.len();
    ensure!(
        script_sig.len() >= tail_start + 8,
        "AuxPoW parent coinbase scriptSig missing size and nonce after chain Merkle root"
    );
    let size = u32::from_le_bytes(script_sig[tail_start..tail_start + 4].try_into().unwrap());
    let expected_size = 1u32 << chain_branch.len();
    ensure!(
        size == expected_size,
        "AuxPoW merged-mining tree size {size} != expected {expected_size}"
    );
    let nonce = u32::from_le_bytes(
        script_sig[tail_start + 4..tail_start + 8]
            .try_into()
            .unwrap(),
    );
    let expected_index = get_expected_index(nonce, DOGECOIN_CHAIN_ID, chain_branch.len());
    ensure!(
        chain_index == expected_index,
        "AuxPoW chain Merkle index {chain_index} != expected {expected_index}"
    );

    // Run Scrypt(1024, 1, 1) last so structurally invalid AuxPoW headers fail before hashing.
    let parent_pow = U256::from_le_bytes(scrypt_pow_hash(&parent_header.raw));
    ensure!(
        parent_pow <= target,
        "AuxPoW parent Scrypt PoW misses Dogecoin target"
    );

    Ok(doge_header)
}

fn read_hash_vec(
    cursor: &mut std::io::Cursor<&[u8]>,
    max_len: usize,
    label: &str,
) -> anyhow::Result<Vec<[u8; 32]>> {
    let count = VarInt::consensus_decode(cursor)
        .map_err(|e| anyhow!("invalid {label} length: {e}"))?
        .0;
    ensure!(
        count <= max_len as u64,
        "{label} length {count} exceeds maximum {max_len}"
    );
    let mut hashes = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let mut hash = [0u8; 32];
        cursor
            .read_exact(&mut hash)
            .map_err(|e| anyhow!("truncated {label}: {e}"))?;
        hashes.push(hash);
    }
    Ok(hashes)
}

fn read_i32_le(cursor: &mut std::io::Cursor<&[u8]>, label: &str) -> anyhow::Result<i32> {
    let mut buf = [0u8; 4];
    cursor
        .read_exact(&mut buf)
        .map_err(|e| anyhow!("truncated {label}: {e}"))?;
    Ok(i32::from_le_bytes(buf))
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

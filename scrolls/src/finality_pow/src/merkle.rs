//! Double-SHA256 Merkle branch folding and transaction inclusion verification.

use anyhow::ensure;
use bitcoin::{
    Transaction,
    hashes::{Hash, sha256d},
};

/// Maximum Merkle tree depth for a 32-bit transaction index.
pub const MAX_MERKLE_BRANCH_LEN: usize = 32;

/// Computes `SHA256(SHA256(data))` in internal byte order.
pub fn double_sha256(data: &[u8]) -> [u8; 32] {
    sha256d::Hash::hash(data).to_byte_array()
}

/// Computes `SHA256(SHA256(left || right))` in internal byte order.
pub fn double_sha256_pair(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 64];
    buf[..32].copy_from_slice(left);
    buf[32..].copy_from_slice(right);
    double_sha256(&buf)
}

/// Folds `leaf` up `branch` using the low bits of `index` to choose left/right sibling placement.
pub fn check_merkle_branch(leaf: [u8; 32], branch: &[[u8; 32]], index: u32) -> [u8; 32] {
    let mut hash = leaf;
    let mut idx = index;
    for sibling in branch {
        hash = if (idx & 1) == 1 {
            double_sha256_pair(sibling, &hash)
        } else {
            double_sha256_pair(&hash, sibling)
        };
        idx >>= 1;
    }
    hash
}

/// Verifies that `tx` is included at `tx_index` in a block whose header commits to
/// `expected_merkle_root`, enforcing the 64-byte leaf ambiguity guard (`tx.base_size() != 64`).
///
/// Returns `tx.compute_txid()` in internal byte order.
pub fn verify_tx_inclusion(
    tx: &Transaction,
    expected_merkle_root: [u8; 32],
    merkle_branch: &[[u8; 32]],
    tx_index: u32,
) -> anyhow::Result<[u8; 32]> {
    // A 64-byte stripped transaction has the same byte length as a concatenated pair of 32-byte
    // inner Merkle nodes, so a truncated branch could pass an internal node off as a leaf.
    ensure!(
        tx.base_size() != 64,
        "64-byte transactions are ambiguous in a Merkle proof"
    );
    ensure!(
        merkle_branch.len() <= MAX_MERKLE_BRANCH_LEN,
        "merkle branch exceeds {MAX_MERKLE_BRANCH_LEN} hashes"
    );
    if merkle_branch.len() < 32 {
        ensure!(
            (u64::from(tx_index) >> merkle_branch.len()) == 0,
            "tx_index {tx_index} out of range for merkle branch length {}",
            merkle_branch.len()
        );
    }
    let txid = tx.compute_txid().to_byte_array();
    let root = check_merkle_branch(txid, merkle_branch, tx_index);
    ensure!(
        root == expected_merkle_root,
        "merkle proof does not match canonical header merkle_root"
    );
    Ok(txid)
}

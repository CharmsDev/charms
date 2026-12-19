//! Block inclusion and header-chain work checks shared by the proof-of-work finality canisters.

#![warn(missing_docs)]

use anyhow::{anyhow, ensure};
use bitcoin::{MerkleBlock, Transaction, Txid, Work, block::Header};
use charms_client::scrolls::extract_coinbase_height;

/// The BIP34 height of the block that `tx_proof` places `tx` in, once `coinbase_proof` places
/// `coinbase_tx` first in the same block.
pub fn block_height(
    tx: &Transaction,
    coinbase_tx: &Transaction,
    coinbase_proof: &MerkleBlock,
    tx_proof: &MerkleBlock,
) -> anyhow::Result<u64> {
    ensure!(
        tx_proof.header == coinbase_proof.header,
        "the coinbase and transaction proofs are for different blocks"
    );
    // A 64-byte transaction hashes like an inner Merkle node, so a partial tree of another
    // shape could pass it off as a leaf. The coinbase at index 0 pins the tree's shape.
    ensure!(
        tx.base_size() != 64 && coinbase_tx.base_size() != 64,
        "64-byte transactions are ambiguous in a Merkle proof"
    );
    ensure!(
        tx_proof.txn.num_transactions() == coinbase_proof.txn.num_transactions(),
        "the coinbase and transaction proofs disagree on the block's transaction count"
    );
    ensure!(coinbase_tx.is_coinbase(), "not a coinbase transaction");
    ensure!(
        matches(coinbase_proof)?.contains(&(coinbase_tx.compute_txid(), 0)),
        "the coinbase proof does not place the coinbase first in the block"
    );
    let txid = tx.compute_txid();
    ensure!(
        matches(tx_proof)?
            .iter()
            .any(|(matched, _)| *matched == txid),
        "the transaction proof does not include the transaction"
    );
    let height = extract_coinbase_height(coinbase_tx.input[0].script_sig.as_bytes())?;
    Ok(u64::from(height))
}

/// The cumulative work of `block` and `headers`, which must extend it one by one and each pass
/// `meets_pow` for its own target.
pub fn chain_work(
    block: &Header,
    headers: &[Header],
    meets_pow: impl Fn(&Header) -> bool,
) -> anyhow::Result<Work> {
    ensure!(
        meets_pow(block),
        "the block header misses its proof-of-work target"
    );
    let (_, work) = headers
        .iter()
        .try_fold((block, block.work()), |(prev, work), header| {
            ensure!(
                header.prev_blockhash == prev.block_hash(),
                "the headers do not extend the block"
            );
            ensure!(
                meets_pow(header),
                "a header misses its proof-of-work target"
            );
            Ok((header, work + header.work()))
        })?;
    Ok(work)
}

/// `(txid, index in block)` of every transaction `proof` matches, once its Merkle root equals
/// its header's.
fn matches(proof: &MerkleBlock) -> anyhow::Result<Vec<(Txid, u32)>> {
    let mut txids = Vec::new();
    let mut indexes = Vec::new();
    proof
        .extract_matches(&mut txids, &mut indexes)
        .map_err(|e| anyhow!("invalid Merkle proof: {e}"))?;
    Ok(txids.into_iter().zip(indexes).collect())
}

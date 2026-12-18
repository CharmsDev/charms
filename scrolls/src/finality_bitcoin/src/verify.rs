use anyhow::ensure;
use bitcoin::{CompactTarget, MerkleBlock, Target, Transaction, block::Header};
use finality_pow::{block_height, chain_work};

/// The BIP34 height of the block holding `tx`, once that block and the `headers` extending it
/// carry at least the work of one block at `min_finality_target_bits`.
pub fn verify_bitcoin_finality(
    tx: &Transaction,
    coinbase_tx: &Transaction,
    coinbase_proof: &MerkleBlock,
    tx_proof: &MerkleBlock,
    headers: &[Header],
    min_finality_target_bits: u32,
) -> anyhow::Result<u64> {
    let height = block_height(tx, coinbase_tx, coinbase_proof, tx_proof)?;
    let work = chain_work(&tx_proof.header, headers, |header| {
        header.validate_pow(header.target()).is_ok()
    })?;
    let required =
        Target::from_compact(CompactTarget::from_consensus(min_finality_target_bits)).to_work();
    ensure!(work >= required, "insufficient work");
    Ok(height)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use bitcoin::{
        Amount, Block, BlockHash, OutPoint, ScriptBuf, Sequence, TxIn, TxMerkleNode, TxOut, Txid,
        Witness, absolute::LockTime, block::Version, hashes::Hash, transaction,
    };

    const REGTEST_BITS: u32 = 0x207f_ffff;
    /// Work 11: more than five regtest blocks (work 2 each), at most six.
    pub(crate) const SIX_REGTEST_BLOCKS_BITS: u32 = 0x2017_45d1;
    /// BIP34 push of height 840_000.
    const HEIGHT_PUSH: [u8; 4] = [0x03, 0x40, 0xd1, 0x0c];

    pub(crate) struct Fixture {
        pub(crate) tx: Transaction,
        pub(crate) coinbase_tx: Transaction,
        pub(crate) coinbase_proof: MerkleBlock,
        pub(crate) tx_proof: MerkleBlock,
        pub(crate) headers: Vec<Header>,
        block: Block,
    }

    impl Fixture {
        fn verify(&self) -> anyhow::Result<u64> {
            verify_bitcoin_finality(
                &self.tx,
                &self.coinbase_tx,
                &self.coinbase_proof,
                &self.tx_proof,
                &self.headers,
                SIX_REGTEST_BLOCKS_BITS,
            )
        }
    }

    fn coinbase(script_sig: &[u8]) -> Transaction {
        Transaction {
            version: transaction::Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::from_bytes([script_sig, b"/charms miner/"].concat()),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(312_500_000),
                script_pubkey: ScriptBuf::new_op_return([0u8; 8]),
            }],
        }
    }

    fn spend(marker: u8) -> Transaction {
        Transaction {
            version: transaction::Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(Txid::from_byte_array([marker; 32]), 0),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(1_000),
                script_pubkey: ScriptBuf::new_op_return([marker; 8]),
            }],
        }
    }

    fn header(prev_blockhash: BlockHash, merkle_root: TxMerkleNode) -> Header {
        let mut header = Header {
            version: Version::ONE,
            prev_blockhash,
            merkle_root,
            time: 1_700_000_000,
            bits: CompactTarget::from_consensus(REGTEST_BITS),
            nonce: 0,
        };
        while header.validate_pow(header.target()).is_err() {
            header.nonce += 1;
        }
        header
    }

    fn headers_after(block: &Header, count: usize) -> Vec<Header> {
        let mut headers: Vec<Header> = Vec::new();
        for i in 0..count {
            let prev = headers.last().unwrap_or(block).block_hash();
            headers.push(header(prev, TxMerkleNode::from_byte_array([i as u8; 32])));
        }
        headers
    }

    fn proof(block: &Block, txid: Txid) -> MerkleBlock {
        MerkleBlock::from_block_with_predicate(block, |t| *t == txid)
    }

    pub(crate) fn fixture_with(script_sig: &[u8], confirmations: usize) -> Fixture {
        let coinbase_tx = coinbase(script_sig);
        let tx = spend(7);
        let mut block = Block {
            header: header(BlockHash::all_zeros(), TxMerkleNode::all_zeros()),
            txdata: vec![coinbase_tx.clone(), spend(6), tx.clone(), spend(8)],
        };
        block.header = header(BlockHash::all_zeros(), block.compute_merkle_root().unwrap());
        Fixture {
            coinbase_proof: proof(&block, coinbase_tx.compute_txid()),
            tx_proof: proof(&block, tx.compute_txid()),
            headers: headers_after(&block.header, confirmations - 1),
            tx,
            coinbase_tx,
            block,
        }
    }

    pub(crate) fn fixture() -> Fixture {
        fixture_with(&HEIGHT_PUSH, 6)
    }

    #[test]
    fn six_confirmations_prove_finality_at_the_bip34_height() {
        assert_eq!(fixture().verify().unwrap(), 840_000);
        let mut small = fixture_with(&[0x01, 17], 6);
        assert_eq!(small.verify().unwrap(), 17);
        small.tx = small.coinbase_tx.clone();
        small.tx_proof = small.coinbase_proof.clone();
        assert_eq!(small.verify().unwrap(), 17);
    }

    #[test]
    fn five_confirmations_are_insufficient_work() {
        let err = fixture_with(&HEIGHT_PUSH, 5).verify().unwrap_err();
        assert_eq!(err.to_string(), "insufficient work");
    }

    #[test]
    fn a_broken_header_chain_is_rejected() {
        let mut f = fixture();
        f.headers.swap(1, 2);
        let err = f.verify().unwrap_err();
        assert_eq!(err.to_string(), "the headers do not extend the block");
    }

    #[test]
    fn a_header_that_only_claims_work_is_rejected() {
        let mut f = fixture();
        f.headers.truncate(1);
        f.headers.push(Header {
            bits: CompactTarget::from_consensus(0x1700_ffff),
            ..header(f.headers[0].block_hash(), TxMerkleNode::all_zeros())
        });
        let err = f.verify().unwrap_err();
        assert_eq!(err.to_string(), "a header misses its proof-of-work target");
    }

    #[test]
    fn a_transaction_outside_the_block_is_rejected() {
        let mut f = fixture();
        f.tx = spend(9);
        let err = f.verify().unwrap_err();
        assert_eq!(
            err.to_string(),
            "the transaction proof does not include the transaction"
        );

        let mut f = fixture();
        let other = fixture_with(&[0x01, 18], 6);
        f.tx_proof = other.tx_proof;
        assert_eq!(
            f.verify().unwrap_err().to_string(),
            "the coinbase and transaction proofs are for different blocks"
        );
    }

    #[test]
    fn the_coinbase_must_be_a_coinbase_first_in_the_block() {
        let mut f = fixture();
        f.coinbase_tx = f.tx.clone();
        f.coinbase_proof = f.tx_proof.clone();
        assert_eq!(
            f.verify().unwrap_err().to_string(),
            "not a coinbase transaction"
        );

        let decoy = coinbase(&[0x01, 99]);
        let f = remined(fixture(), |txdata| txdata[1] = decoy.clone());
        let f = Fixture {
            coinbase_proof: proof(&f.block, decoy.compute_txid()),
            coinbase_tx: decoy,
            ..f
        };
        assert_eq!(
            f.verify().unwrap_err().to_string(),
            "the coinbase proof does not place the coinbase first in the block"
        );
    }

    #[test]
    fn a_64_byte_transaction_is_rejected() {
        let mut tx = spend(7);
        tx.output[0].script_pubkey = ScriptBuf::from_bytes(vec![0x6a; 4]);
        assert_eq!(tx.base_size(), 64);
        let f = remined(fixture(), |txdata| txdata[2] = tx.clone());
        let f = Fixture {
            tx_proof: proof(&f.block, tx.compute_txid()),
            tx,
            ..f
        };
        assert_eq!(
            f.verify().unwrap_err().to_string(),
            "64-byte transactions are ambiguous in a Merkle proof"
        );
    }

    fn remined(f: Fixture, edit: impl FnOnce(&mut Vec<Transaction>)) -> Fixture {
        let mut block = f.block;
        edit(&mut block.txdata);
        block.header = header(BlockHash::all_zeros(), block.compute_merkle_root().unwrap());
        Fixture {
            coinbase_proof: proof(&block, f.coinbase_tx.compute_txid()),
            tx_proof: proof(&block, f.tx.compute_txid()),
            headers: headers_after(&block.header, f.headers.len()),
            block,
            ..f
        }
    }

    #[test]
    fn an_unparseable_bip34_height_is_rejected() {
        for script_sig in [&[0x4c, 0x01, 0x11][..], &[0x02, 0x40, 0x00][..]] {
            assert!(fixture_with(script_sig, 6).verify().is_err());
        }
    }
}

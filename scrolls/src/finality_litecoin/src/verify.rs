use anyhow::ensure;
use bitcoin::{
    BlockHash, CompactTarget, MerkleBlock, Target, Transaction, Work, block::Header,
    consensus::serialize, hashes::Hash,
};
use finality_pow::{block_height, chain_work};

/// Compact `nBits` of Litecoin block 3,206,445. Six blocks of that work are the Litecoin
/// proof-of-work finality threshold.
const LITECOIN_NBITS_3206445: u32 = 0x192b_8d45;

/// The BIP34 height of the block holding `tx`, once that block and the `headers` extending it
/// carry at least `min_work` of scrypt proof of work.
pub fn verify_litecoin_finality(
    tx: &Transaction,
    coinbase_tx: &Transaction,
    coinbase_proof: &MerkleBlock,
    tx_proof: &MerkleBlock,
    headers: &[Header],
    min_work: Work,
) -> anyhow::Result<u64> {
    let height = block_height(tx, coinbase_tx, coinbase_proof, tx_proof)?;
    let work = chain_work(&tx_proof.header, headers, |header| {
        header.target().is_met_by(scrypt_hash(header))
    })?;
    ensure!(work >= min_work, "insufficient work");
    Ok(height)
}

/// Six blocks at the difficulty of Litecoin block 3206445, rounded through compact bits as in
/// `charms-client`.
pub fn litecoin_finality_work() -> Work {
    let one = Target::from_compact(CompactTarget::from_consensus(LITECOIN_NBITS_3206445)).to_work();
    let six = one + one + one + one + one + one;
    let bits = six
        .to_target()
        .to_compact_lossy()
        .to_consensus()
        .wrapping_add(1);
    Target::from_compact(CompactTarget::from_consensus(bits)).to_work()
}

/// Litecoin proof of work: scrypt (N = 1024, r = 1, p = 1) of the 80-byte header, salted with
/// itself.
fn scrypt_hash(header: &Header) -> BlockHash {
    let raw = serialize(header);
    let params = scrypt::Params::new(10, 1, 1).expect("litecoin scrypt parameters");
    let mut out = [0u8; 32];
    scrypt::scrypt(&raw, &raw, &params, &mut out).expect("32-byte scrypt output");
    BlockHash::from_byte_array(out)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use bitcoin::{
        Amount, Block, OutPoint, ScriptBuf, Sequence, TxIn, TxMerkleNode, TxOut, Txid, Witness,
        absolute::LockTime, block::Version, consensus::encode::deserialize_hex, transaction,
    };

    pub(crate) const MAINNET_COINBASE: &str = "010000000001010000000000000000000000000000000000000000000000000000000000000000ffffffff55032ded30040f45e96a0afabe6d6d6349b435103ce020ba8722e963bac11ed10754c6936b47840b18b643368568b700010000000000004000000064eaa80700001900122f4d696e696e672d44757463682f2d505053000000000278294d25000000001976a91466b4153493a3034dd256ef416ac7ed2c1b1b310d88ac0000000000000000266a24aa21a9ed864e2eaa421bd2cbd7338194d62c543e8f20803fcac6d6e757aeeb43b71bf1fe0120000000000000000000000000000000000000000000000000000000000000000000000000";

    pub(crate) const MAINNET_PROOF: &str = "0000002039fe22eef67c0e29bde27d8dbf0afba0bcd9900b4a1ddb441ba1d6b020ffaa5162eddf3ff97974dc1882f455b3cd9077656e856f08be1b1456c6e5eb364c29610e45e96a458d2b1941805c8b3a0100000a6713d306f9d3132cb89c0fcbcbaca39b91627bdeed961545f44867c42d4c9625c72886a930e194ae7bcdf132bcca0d8af068135dd6c9bf7883a50a80101f1df0ee8fdf5a7ed581b425ff8ec945bbb6e8945dfc3f09ff2064010bbe9a8c3756790deae9bfc0e5d0373016e2c694a66a5e191f8cbe4c89d8a88f8ea3e994493b2b358ff133f0ea832f8b0623cc1f07cbc2617fa795a52e6348a1416de8d55bf7ceefc565cd2ac904f928991cd4805d8d080bb3d96caac5f52898c97f2bb2757a947d00d459b71356e32aadb6e2f14bb175cf5bfd0e8a1a0809d87fe652d0954fa2ecd493ad85ec2599d654229e7079b666552d2ce89400ac47177ec9d7bc5e271a51362416d446aee5561e1120bfb28dd2481467ed56f8c960afa2a8c1aefe1db3d453cb1a480cb369ce4017b6eb6dc675a6aa949c783e152e1b3ecf7584a6d22e03ff0300";

    pub(crate) const MAINNET_HEADERS: [&str; 5] = [
        "00000020f450b58e22dc899c9030a66ca44b627dd203e0d23b193d673a80a85ed036dad77efe307501967aeb5aea286aeeb00b8d8d89f1b8a36458a08eaf6a0cf2bac9283045e96a458d2b19036ea7aa",
        "000000204162d1fe537c2bd821535761fd3ae3dc85246a2723ec784f05cd3d186ec002903e298a235061e835b125516464e78d6a593c0b4c3546290b9ee9767eb314ce50d945e96a458d2b19cba101c0",
        "000000208f5c8e92094b41276552e2132c073064a2a3ed3c6ecd2b18334d9b437270f209f6333a4807c217959e3c4208d3ddbcf33f1da127e6c098b877999171fda21a677b46e96a458d2b1942f776aa",
        "00000020c3684ad146d848b920a72907ac5340c08437699fbbb7fed304c779b15cf10bb6c28a72f106eb9179ed80550f54bcefcf7016f00641b0dee2c9a87be90c4c6fe70f47e96a458d2b1952708398",
        "0000002069dbadebb2dbae1adc07655e866fe56175f518009287fb1609b47bfee42d8c06a50e1b04b42f164bc756babad5e67017e7cde72f9c06a5c582105fa6f374582c5247e96a458d2b192802ad2c",
    ];

    pub(crate) const MAINNET_HEIGHT: u64 = 3_206_445;

    struct Mainnet {
        coinbase: Transaction,
        proof: MerkleBlock,
        headers: Vec<Header>,
    }

    impl Mainnet {
        fn load() -> Self {
            Self {
                coinbase: deserialize_hex(MAINNET_COINBASE).unwrap(),
                proof: deserialize_hex(MAINNET_PROOF).unwrap(),
                headers: MAINNET_HEADERS
                    .iter()
                    .map(|hex| deserialize_hex(hex).unwrap())
                    .collect(),
            }
        }

        fn verify(&self) -> anyhow::Result<u64> {
            verify_litecoin_finality(
                &self.coinbase,
                &self.coinbase,
                &self.proof,
                &self.proof,
                &self.headers,
                litecoin_finality_work(),
            )
        }
    }

    #[test]
    fn mainnet_scrypt_work_proves_finality_at_the_bip34_height() {
        assert_eq!(Mainnet::load().verify().unwrap(), MAINNET_HEIGHT);
    }

    #[test]
    fn scrypt_is_the_proof_of_work() {
        let header: Header = deserialize_hex("01000000f615f7ce3b4fc6b8f61e8f89aedb1d0852507650533a9e3b10b9bbcc30639f279fcaa86746e1ef52d3edb3c4ad8259920d509bd073605c9bf1d59983752a6b06b817bb4ea78e011d012d59d4").unwrap();
        assert_eq!(
            scrypt_hash(&header).to_string(),
            "0000000110c8357966576df46f3b802ca897deb7ad18b12f1c24ecff6386ebd9"
        );
        assert!(header.target().is_met_by(scrypt_hash(&header)));
        assert!(header.validate_pow(header.target()).is_err());
    }

    #[test]
    fn five_blocks_are_insufficient_work() {
        let mut mainnet = Mainnet::load();
        mainnet.headers.pop();
        assert_eq!(
            mainnet.verify().unwrap_err().to_string(),
            "insufficient work"
        );
    }

    #[test]
    fn a_header_without_scrypt_work_is_rejected() {
        let mut mainnet = Mainnet::load();
        mainnet.headers[4].nonce ^= 1;
        assert_eq!(
            mainnet.verify().unwrap_err().to_string(),
            "a header misses its proof-of-work target"
        );
    }

    #[test]
    fn a_broken_header_chain_is_rejected() {
        let mut mainnet = Mainnet::load();
        mainnet.headers.swap(2, 3);
        assert_eq!(
            mainnet.verify().unwrap_err().to_string(),
            "the headers do not extend the block"
        );
    }

    #[test]
    fn a_coinbase_after_index_0_is_rejected() {
        let coinbase = |height: u8| Transaction {
            version: transaction::Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::from_bytes(vec![0x01, height, 0x51, 0x51]),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(625_000_000),
                script_pubkey: ScriptBuf::new_op_return([height; 8]),
            }],
        };
        let mut tx = coinbase(0x40);
        tx.input[0].previous_output = OutPoint::new(Txid::from_byte_array([1; 32]), 0);
        let decoy = coinbase(99);
        let mut block = Block {
            header: Header {
                version: Version::ONE,
                prev_blockhash: BlockHash::all_zeros(),
                merkle_root: TxMerkleNode::all_zeros(),
                time: 1_700_000_000,
                bits: CompactTarget::from_consensus(0x207f_ffff),
                nonce: 0,
            },
            txdata: vec![coinbase(17), decoy.clone(), tx.clone()],
        };
        block.header.merkle_root = block.compute_merkle_root().unwrap();
        let proof_of = |txid: Txid| MerkleBlock::from_block_with_predicate(&block, |t| *t == txid);
        let err = verify_litecoin_finality(
            &tx,
            &decoy,
            &proof_of(decoy.compute_txid()),
            &proof_of(tx.compute_txid()),
            &[],
            Work::from_be_bytes([0; 32]),
        )
        .unwrap_err();
        assert_eq!(
            err.to_string(),
            "the coinbase proof does not place the coinbase first in the block"
        );
    }
}

//! Comprehensive unit and mainnet-vector tests for the unified PoW header-chain protocol.

use bitcoin::{
    Amount, CompactTarget, OutPoint, ScriptBuf, Sequence, Target, Transaction, TxIn, TxOut, Txid,
    VarInt, Witness,
    absolute::LockTime,
    consensus::{Encodable, deserialize, serialize},
    hashes::Hash,
    transaction,
};
use finality_pow::{
    BITCOIN_MAINNET, BITCOIN_MAINNET_CHECKPOINT, ChainSpec, Checkpoint, DOGECOIN_MAINNET,
    DOGECOIN_MAINNET_CHECKPOINT, FinalityParams, HeaderTree, InMemoryStore, LITECOIN_MAINNET,
    LITECOIN_MAINNET_CHECKPOINT, PowRule, PureHeader, RetargetRule, StableHeaderStore,
    TWO_HOURS_SECS, U256,
    auxpow::{
        BLOCK_VERSION_AUXPOW, DOGECOIN_CHAIN_ID, MERGED_MINING_MAGIC, get_expected_index,
        validate_dogecoin_auxpow_wire,
    },
    check_merkle_branch, decode_compact_target, double_sha256_pair, encode_compact_target,
    expected_next_target, pow_limit_from_compact, scrypt_pow_hash,
};
use ic_stable_structures::{
    DefaultMemoryImpl,
    memory_manager::{MemoryId, MemoryManager},
};
use serde::Deserialize;

#[derive(Deserialize)]
struct ChainFixture {
    headers: Vec<String>,
    block_height: u64,
    block_hash_internal: String,
    tx_hex: String,
    tx_index: u32,
    merkle_branch_internal: Vec<String>,
}

#[derive(Deserialize)]
struct MainnetFixtures {
    bitcoin: ChainFixture,
    litecoin: ChainFixture,
    dogecoin: ChainFixture,
}

fn load_mainnet_fixtures() -> MainnetFixtures {
    serde_json::from_str(include_str!("../testdata/mainnet_fixtures.json"))
        .expect("valid mainnet_fixtures.json")
}

fn hex_bytes(s: &str) -> Vec<u8> {
    hex::decode(s).expect("valid hex")
}

fn hex_32(s: &str) -> [u8; 32] {
    hex_bytes(s).try_into().expect("32-byte hex")
}

fn sample_tx(marker: u8) -> Transaction {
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

fn sample_64_byte_tx() -> Transaction {
    let mut tx = sample_tx(7);
    tx.output[0].script_pubkey = ScriptBuf::from_bytes(vec![0x6a; 4]);
    assert_eq!(tx.base_size(), 64);
    tx
}

fn merkle_root_and_branch(txids: &[[u8; 32]], target_idx: usize) -> ([u8; 32], Vec<[u8; 32]>) {
    let mut layer = txids.to_vec();
    let mut branch = Vec::new();
    let mut pos = target_idx;
    while layer.len() > 1 {
        if !layer.len().is_multiple_of(2) {
            layer.push(*layer.last().unwrap());
        }
        branch.push(layer[pos ^ 1]);
        layer = layer
            .as_chunks::<2>()
            .0
            .iter()
            .map(|[a, b]| double_sha256_pair(a, b))
            .collect();
        pos /= 2;
    }
    (layer[0], branch)
}

fn mine_sha256d_header(
    prev_blockhash: [u8; 32],
    merkle_root: [u8; 32],
    time: u32,
    bits: u32,
    pow_limit: U256,
) -> PureHeader {
    let target = decode_compact_target(bits, pow_limit).expect("valid bits");
    for nonce in 0..u32::MAX {
        let hdr =
            PureHeader::from_fields(0x2000_0000, prev_blockhash, merkle_root, time, bits, nonce);
        if U256::from_le_bytes(hdr.block_hash()) <= target {
            return hdr;
        }
    }
    panic!("failed to mine sha256d header for bits {bits:#010x}");
}

fn mine_scrypt_header(
    prev_blockhash: [u8; 32],
    merkle_root: [u8; 32],
    time: u32,
    bits: u32,
    pow_limit: U256,
) -> PureHeader {
    let target = decode_compact_target(bits, pow_limit).expect("valid bits");
    for nonce in 0..u32::MAX {
        let hdr =
            PureHeader::from_fields(0x2000_0000, prev_blockhash, merkle_root, time, bits, nonce);
        if U256::from_le_bytes(scrypt_pow_hash(&hdr.raw)) <= target {
            return hdr;
        }
    }
    panic!("failed to mine scrypt header for bits {bits:#010x}");
}

#[derive(Clone)]
struct AuxPowBuilder {
    doge_version: u32,
    prev_blockhash: [u8; 32],
    merkle_root: [u8; 32],
    time: u32,
    bits: u32,
    doge_nonce: u32,
    parent_version: u32,
    coinbase_index: i32,
    coinbase_branch: Vec<[u8; 32]>,
    chain_branch: Vec<[u8; 32]>,
    chain_index_override: Option<i32>,
    mm_nonce: u32,
    size_override: Option<u32>,
    prefix: Vec<u8>,
    include_magic: bool,
    duplicate_magic: bool,
    gap_after_magic: Vec<u8>,
    reverse_root: bool,
    omit_root: bool,
    omit_tail: bool,
    trailing_bytes: Vec<u8>,
    corrupt_parent_pow: bool,
    corrupt_parent_merkle: bool,
}

impl AuxPowBuilder {
    fn valid(prev_blockhash: [u8; 32], merkle_root: [u8; 32], time: u32, bits: u32) -> Self {
        Self {
            doge_version: (DOGECOIN_CHAIN_ID << 16) | BLOCK_VERSION_AUXPOW | 4,
            prev_blockhash,
            merkle_root,
            time,
            bits,
            doge_nonce: 0,
            parent_version: 0x2000_0000,
            coinbase_index: 0,
            coinbase_branch: vec![[0x11; 32], [0x22; 32]],
            chain_branch: vec![[0x33; 32], [0x44; 32], [0x55; 32]],
            chain_index_override: None,
            mm_nonce: 42,
            size_override: None,
            prefix: vec![0x03, 0x01, 0x02, 0x03],
            include_magic: true,
            duplicate_magic: false,
            gap_after_magic: Vec::new(),
            reverse_root: true,
            omit_root: false,
            omit_tail: false,
            trailing_bytes: Vec::new(),
            corrupt_parent_pow: false,
            corrupt_parent_merkle: false,
        }
    }

    fn build(&self, pow_limit: U256) -> (PureHeader, Vec<u8>) {
        let doge_header = PureHeader::from_fields(
            self.doge_version,
            self.prev_blockhash,
            self.merkle_root,
            self.time,
            self.bits,
            self.doge_nonce,
        );
        let doge_hash = doge_header.block_hash();

        let branch_len_for_lcg = self.chain_branch.len().min(30);
        let expected_idx = get_expected_index(self.mm_nonce, DOGECOIN_CHAIN_ID, branch_len_for_lcg);
        let chain_index = self.chain_index_override.unwrap_or(expected_idx as i32);

        let mut root =
            check_merkle_branch(doge_hash, &self.chain_branch, chain_index.max(0) as u32);
        if self.reverse_root {
            root.reverse();
        }

        let mut script_sig = self.prefix.clone();
        if self.include_magic {
            script_sig.extend_from_slice(&MERGED_MINING_MAGIC);
            script_sig.extend_from_slice(&self.gap_after_magic);
        }
        if !self.omit_root {
            script_sig.extend_from_slice(&root);
        }
        if !self.omit_tail {
            let size = self.size_override.unwrap_or_else(|| {
                1u32.checked_shl(self.chain_branch.len() as u32)
                    .unwrap_or(0)
            });
            script_sig.extend_from_slice(&size.to_le_bytes());
            script_sig.extend_from_slice(&self.mm_nonce.to_le_bytes());
        }
        if self.duplicate_magic {
            script_sig.extend_from_slice(&MERGED_MINING_MAGIC);
        }

        let coinbase_tx = Transaction {
            version: transaction::Version::ONE,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::from_bytes(script_sig),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(625_000_000),
                script_pubkey: ScriptBuf::new_op_return([0xaa; 8]),
            }],
        };

        let cb_txid = coinbase_tx.compute_txid().to_byte_array();
        let mut parent_merkle_root = check_merkle_branch(cb_txid, &self.coinbase_branch, 0);
        if self.corrupt_parent_merkle {
            parent_merkle_root[0] ^= 0xff;
        }

        let target = decode_compact_target(self.bits, pow_limit).expect("valid bits");
        let mut parent_nonce = 0u32;
        let parent_header = loop {
            let hdr = PureHeader::from_fields(
                self.parent_version,
                [0x77; 32],
                parent_merkle_root,
                self.time,
                self.bits,
                parent_nonce,
            );
            let pow_ok = U256::from_le_bytes(scrypt_pow_hash(&hdr.raw)) <= target;
            if (!self.corrupt_parent_pow && pow_ok) || (self.corrupt_parent_pow && !pow_ok) {
                break hdr;
            }
            parent_nonce = parent_nonce.checked_add(1).expect("parent nonce search");
        };

        let mut wire = Vec::new();
        wire.extend_from_slice(&doge_header.raw);
        wire.extend_from_slice(&serialize(&coinbase_tx));
        wire.extend_from_slice(&[0u8; 32]); // ignored hashBlock
        VarInt(self.coinbase_branch.len() as u64)
            .consensus_encode(&mut wire)
            .unwrap();
        for h in &self.coinbase_branch {
            wire.extend_from_slice(h);
        }
        wire.extend_from_slice(&self.coinbase_index.to_le_bytes());
        VarInt(self.chain_branch.len() as u64)
            .consensus_encode(&mut wire)
            .unwrap();
        for h in &self.chain_branch {
            wire.extend_from_slice(h);
        }
        wire.extend_from_slice(&chain_index.to_le_bytes());
        wire.extend_from_slice(&parent_header.raw);
        wire.extend_from_slice(&self.trailing_bytes);
        (doge_header, wire)
    }
}

fn synthetic_spec(
    pow_rule: PowRule,
    retarget_rule: RetargetRule,
    k: u64,
    w: u64,
    max_reorg_depth: u64,
) -> ChainSpec {
    ChainSpec {
        name: "synthetic",
        pow_limit_bits: 0x207f_ffff,
        pow_rule,
        retarget_rule,
        finality: FinalityParams {
            k,
            w,
            max_reorg_depth,
        },
    }
}

fn synthetic_checkpoint(height: u64, time: u32, bits: u32, spacing: u32) -> Checkpoint {
    let pow_limit = pow_limit_from_compact(0x207f_ffff);
    let hdr = mine_sha256d_header([0u8; 32], [1u8; 32], time, bits, pow_limit);
    let mut prior = [0u32; 11];
    for (i, slot) in prior.iter_mut().enumerate() {
        *slot = time - spacing * (11 - i as u32);
    }
    Checkpoint {
        height,
        header: hdr.raw,
        expected_hash: hdr.block_hash(),
        prior_timestamps: prior,
        retarget_ref_time: time - spacing,
    }
}

#[test]
fn u256_work_matches_bitcoin_crate_across_mainnet_targets() {
    for bits in [
        0x1d00_ffff, // BTC powLimit
        0x1702_1709, // BTC 979,776
        0x1e0f_ffff, // LTC/DOGE powLimit
        0x1939_a837, // LTC 3,231,648
        0x1a00_94b4, // DOGE 6,507,432
        0x207f_ffff, // regtest
    ] {
        let target = decode_compact_target(bits, U256::MAX).unwrap();
        let our_work = U256::work_from_target(target).unwrap();
        let btc_work = Target::from_compact(CompactTarget::from_consensus(bits)).to_work();
        assert_eq!(
            our_work.to_be_bytes(),
            btc_work.to_be_bytes(),
            "work mismatch for nBits {bits:#010x}"
        );
    }
    assert_eq!(U256::work_from_target(U256::ZERO), None);
    assert_eq!(U256::work_from_target(U256::MAX), Some(U256::ONE));
}

#[test]
fn compact_target_rejects_negative_zero_overflow_non_canonical_and_above_pow_limit() {
    let btc_limit = BITCOIN_MAINNET.pow_limit();
    let ltc_limit = LITECOIN_MAINNET.pow_limit();

    // Valid canonical values
    assert!(decode_compact_target(0x1d00_ffff, btc_limit).is_ok());
    assert!(decode_compact_target(0x1702_1709, btc_limit).is_ok());
    assert!(decode_compact_target(0x1e0f_ffff, ltc_limit).is_ok());
    assert!(decode_compact_target(0x0101_0000, btc_limit).is_ok());

    // Negative
    assert!(decode_compact_target(0x1d80_ffff, btc_limit).is_err());
    assert!(decode_compact_target(0x0380_0001, btc_limit).is_err());
    assert!(decode_compact_target(0x0380_0000, btc_limit).is_err());

    // Zero
    assert!(decode_compact_target(0x0000_0000, btc_limit).is_err());
    assert!(decode_compact_target(0x0300_0000, btc_limit).is_err());
    assert!(decode_compact_target(0x0100_0001, btc_limit).is_err()); // shifted down to 0

    // Overflowing 256 bits
    assert!(decode_compact_target(0x2101_0000, U256::MAX).is_err());
    assert!(decode_compact_target(0x2200_0100, U256::MAX).is_err());
    assert!(decode_compact_target(0x2300_0001, U256::MAX).is_err());

    // Non-canonical
    assert!(decode_compact_target(0x1e00_00ff, U256::MAX).is_err());
    assert!(decode_compact_target(0x1d00_0080, U256::MAX).is_err());
    assert!(decode_compact_target(0x0101_0001, U256::MAX).is_err()); // truncated low bits

    // Above powLimit
    assert!(decode_compact_target(0x1d01_0000, btc_limit).is_err());
    assert!(decode_compact_target(0x1e0f_ffff, btc_limit).is_err());
    assert!(decode_compact_target(0x1e10_0000, ltc_limit).is_err());
}

#[test]
fn retarget_btc_h_minus_2016_vs_ltc_h_minus_2017_and_litecoin_shift_guard() {
    // Real Bitcoin mainnet retarget at height 979,776:
    // h - 2016 = 977,760 (t = 1795756640? exact from header), h - 1 = 979,775 (bits = 0x1701f0a3)
    let btc_977760 = PureHeader::from_bytes(&hex_bytes(
        "0040bf31bfddb3ed4ce890a6cd46f25dfc6c8b324096898e894c01000000000000000000a65c6dc9d964e093e833374e7905849eef42f34000bc039f960f9e2d8c4d5edc6012096ba3f00117c42a2697",
    ))
    .unwrap();
    let btc_979775 = PureHeader::from_bytes(&hex_bytes(
        "0000003c78dafd511ce110612a813d697eab35ed7d14cac2f8fa00000000000000000000f568cf3e5eac56aeea12ac1a8503ecada74f6a871a0144ed33d05eafb7d6c16ab6f41c6ba3f001173deb77b0",
    ))
    .unwrap();
    let btc_979776 = PureHeader::from_array(BITCOIN_MAINNET_CHECKPOINT.header);

    let btc_expected = expected_next_target(
        BITCOIN_MAINNET.retarget_rule,
        BITCOIN_MAINNET.pow_limit(),
        979_775,
        btc_979775.bits,
        btc_979775.time,
        |h| {
            assert_eq!(h, 977_760, "Bitcoin must request h - 2016");
            Ok(btc_977760.time)
        },
    )
    .unwrap();
    assert_eq!(btc_expected, btc_979776.bits);

    // Real Litecoin mainnet retarget at height 3,231,648:
    // h - 2017 = 3,229,631, h - 2016 = 3,229,632, h - 1 = 3,231,647
    let ltc_3229631 = PureHeader::from_bytes(&hex_bytes(
        "000000206983ac5afd33edefb74070a714e6d84c00d8d62cf4de912020b5fc3e92ae678f829950846b1320276e2fe4f92a6eb5ffeafd01cfeae2f7b506e16ee800e0b0c077651f6bc64636194ca088a8",
    ))
    .unwrap();
    let ltc_3229632 = PureHeader::from_bytes(&hex_bytes(
        "000000205228cb9be54821876e6f10a6b7e920a17eaf3e91caa49ad21948e728a87edf224bb7a357831fb71252c5755d5c251bdf235b08318409d9615a554efb181cbc4585651f6bc7713619c4b40354",
    ))
    .unwrap();
    let ltc_3231647 = PureHeader::from_bytes(&hex_bytes(
        "00000020a751284718d9647e7add3855fe4dfe1c76f950d9c7186c7a6ceec7cd0aeb79f5a1bb21957ff64dd741246e7aa919569e02bb4f77d052b325db52ca01a5d7855b6b48246bc771361962740eb0",
    ))
    .unwrap();
    let ltc_3231648 = PureHeader::from_array(LITECOIN_MAINNET_CHECKPOINT.header);

    let ltc_expected = expected_next_target(
        LITECOIN_MAINNET.retarget_rule,
        LITECOIN_MAINNET.pow_limit(),
        3_231_647,
        ltc_3231647.bits,
        ltc_3231647.time,
        |h| {
            assert_eq!(h, 3_229_631, "Litecoin must request h - 2017");
            Ok(ltc_3229631.time)
        },
    )
    .unwrap();
    assert_eq!(ltc_expected, ltc_3231648.bits);

    // Using Bitcoin's h - 2016 span on Litecoin produces the WRONG target and must not match.
    let wrong_btc_span = expected_next_target(
        RetargetRule::Bitcoin {
            interval: 2_016,
            target_timespan: 302_400,
        },
        LITECOIN_MAINNET.pow_limit(),
        3_231_647,
        ltc_3231647.bits,
        ltc_3231647.time,
        |h| {
            assert_eq!(h, 3_229_632);
            Ok(ltc_3229632.time)
        },
    )
    .unwrap();
    assert_ne!(wrong_btc_span, ltc_3231648.bits);

    // Litecoin 1-bit right-shift overflow guard:
    // bnNew = target(0x1e0fffff) has 236 bits (> powLimit.bits() - 1 == 235).
    // Multiplying by 4 * 302_400 = 1_209_600 (21 bits) without the 1-bit shift overflows U256!
    let ltc_limit = LITECOIN_MAINNET.pow_limit();
    let max_ltc_target = decode_compact_target(0x1e0f_ffff, ltc_limit).unwrap();
    assert!(
        max_ltc_target.checked_mul_u64(302_400 * 4).is_none(),
        "unshifted U256 multiply would overflow"
    );
    let shifted_clamped = expected_next_target(
        LITECOIN_MAINNET.retarget_rule,
        ltc_limit,
        4_031,
        0x1e0f_ffff,
        1_000_000 + 302_400 * 4,
        |_| Ok(1_000_000),
    )
    .unwrap();
    assert_eq!(shifted_clamped, 0x1e0f_ffff);

    // Also test a 236-bit target that shrinks (timespan < target_timespan) where the shift path runs.
    let shrunk = expected_next_target(
        LITECOIN_MAINNET.retarget_rule,
        ltc_limit,
        4_031,
        0x1e08_0001,
        1_000_000 + 302_400 / 2,
        |_| Ok(1_000_000),
    )
    .unwrap();
    let expected_shifted = encode_compact_target(
        decode_compact_target(0x1e08_0001, ltc_limit)
            .unwrap()
            .shr(1)
            .checked_mul_u64(302_400 / 2)
            .unwrap()
            .div_u64(302_400)
            .shl(1),
    );
    assert_eq!(shrunk, expected_shifted);
}

#[test]
fn digishield_negative_timespan_truncation_toward_zero_and_clamping() {
    let limit = DOGECOIN_MAINNET.pow_limit();
    let rule = DOGECOIN_MAINNET.retarget_rule;
    let prev_bits = 0x1a01_07fb; // Dogecoin mainnet block 6,507,437

    // actual = 1s -> (1 - 60) / 8 = -59 / 8 = -7 (C++ truncation toward zero, NOT -8 floor).
    // modulated = 60 - 7 = 53 -> matches real mainnet block 6,507,438 (0x1a00e92e)!
    let bits_dt1 = expected_next_target(rule, limit, 6_507_437, prev_bits, 1_797_838_803, |_| {
        Ok(1_797_838_802)
    })
    .unwrap();
    assert_eq!(bits_dt1, 0x1a00_e92e);

    // actual = 53s -> (53 - 60) / 8 = -7 / 8 = 0 (truncation toward zero), modulated = 60 -> unchanged!
    let bits_dt53 =
        expected_next_target(rule, limit, 100, prev_bits, 1_000_053, |_| Ok(1_000_000)).unwrap();
    assert_eq!(bits_dt53, prev_bits);

    // actual = 52s -> (52 - 60) / 8 = -8 / 8 = -1, modulated = 59 -> strictly harder!
    let bits_dt52 =
        expected_next_target(rule, limit, 100, prev_bits, 1_000_052, |_| Ok(1_000_000)).unwrap();
    assert_ne!(bits_dt52, prev_bits);
    assert!(
        decode_compact_target(bits_dt52, limit).unwrap()
            < decode_compact_target(prev_bits, limit).unwrap()
    );

    // Negative actual timespan (-100s) -> clamped to modulated = 45.
    let bits_neg =
        expected_next_target(rule, limit, 100, prev_bits, 1_000_000, |_| Ok(1_000_100)).unwrap();
    let expected_min = encode_compact_target(
        decode_compact_target(prev_bits, limit)
            .unwrap()
            .checked_mul_u64(45)
            .unwrap()
            .div_u64(60),
    );
    assert_eq!(bits_neg, expected_min);

    // Huge actual timespan (+500s) -> clamped to modulated = 90.
    let bits_huge =
        expected_next_target(rule, limit, 100, prev_bits, 1_000_500, |_| Ok(1_000_000)).unwrap();
    let expected_max = encode_compact_target(
        decode_compact_target(prev_bits, limit)
            .unwrap()
            .checked_mul_u64(90)
            .unwrap()
            .div_u64(60),
    );
    assert_eq!(bits_huge, expected_max);
}

#[test]
fn dogecoin_auxpow_rejects_every_failure_mode_and_accepts_magicless_within_20_bytes() {
    let pow_limit = pow_limit_from_compact(0x207f_ffff);
    let bits = 0x203f_ffff;
    let target = decode_compact_target(bits, pow_limit).unwrap();

    // Baseline valid AuxPoW passes.
    let base = AuxPowBuilder::valid([0x01; 32], [0x02; 32], 1_700_000_000, bits);
    let (hdr, valid_wire) = base.build(pow_limit);
    assert_eq!(
        validate_dogecoin_auxpow_wire(&valid_wire, target).unwrap(),
        hdr
    );

    // 1. Legacy 80-byte header (no AuxPoW payload) rejected.
    assert!(validate_dogecoin_auxpow_wire(&hdr.raw, target).is_err());

    // 2. Missing AuxPoW version bit 0x100 rejected.
    let mut b = base.clone();
    b.doge_version = (DOGECOIN_CHAIN_ID << 16) | 4;
    assert!(validate_dogecoin_auxpow_wire(&b.build(pow_limit).1, target).is_err());

    // 3. Wrong chain ID (!= 98) rejected.
    let mut b = base.clone();
    b.doge_version = (97 << 16) | BLOCK_VERSION_AUXPOW | 4;
    assert!(validate_dogecoin_auxpow_wire(&b.build(pow_limit).1, target).is_err());

    // 4. Parent chain ID == 98 rejected.
    let mut b = base.clone();
    b.parent_version = (DOGECOIN_CHAIN_ID << 16) | 4;
    assert!(validate_dogecoin_auxpow_wire(&b.build(pow_limit).1, target).is_err());

    // 5. Parent Scrypt PoW misses Dogecoin target.
    let mut b = base.clone();
    b.corrupt_parent_pow = true;
    assert!(validate_dogecoin_auxpow_wire(&b.build(pow_limit).1, target).is_err());

    // 6. Non-zero coinbase Merkle index rejected.
    let mut b = base.clone();
    b.coinbase_index = 1;
    assert!(validate_dogecoin_auxpow_wire(&b.build(pow_limit).1, target).is_err());

    // 7. Bad coinbase Merkle branch (does not match parent.merkle_root) rejected.
    let mut b = base.clone();
    b.corrupt_parent_merkle = true;
    assert!(validate_dogecoin_auxpow_wire(&b.build(pow_limit).1, target).is_err());

    // 8. Chain Merkle branch len == 31 (> 30) rejected.
    let mut b = base.clone();
    b.chain_branch = vec![[0xaa; 32]; 31];
    b.size_override = Some(1 << 30);
    assert!(validate_dogecoin_auxpow_wire(&b.build(pow_limit).1, target).is_err());

    // 9. Missing chain Merkle root in scriptSig rejected.
    let mut b = base.clone();
    b.omit_root = true;
    assert!(validate_dogecoin_auxpow_wire(&b.build(pow_limit).1, target).is_err());

    // 10. Chain Merkle root NOT reversed to RPC byte order rejected.
    let mut b = base.clone();
    b.reverse_root = false;
    assert!(validate_dogecoin_auxpow_wire(&b.build(pow_limit).1, target).is_err());

    // 11. Multiple 0xfabe6d6d magic headers rejected.
    let mut b = base.clone();
    b.duplicate_magic = true;
    assert!(validate_dogecoin_auxpow_wire(&b.build(pow_limit).1, target).is_err());

    // 12. Magic not immediately before root rejected.
    let mut b = base.clone();
    b.gap_after_magic = vec![0x00];
    assert!(validate_dogecoin_auxpow_wire(&b.build(pow_limit).1, target).is_err());

    // 13. Magic absent: root at offset 20 ACCEPTED, offset 21 REJECTED.
    let mut b = base.clone();
    b.include_magic = false;
    b.prefix = vec![0x51; 20];
    assert!(validate_dogecoin_auxpow_wire(&b.build(pow_limit).1, target).is_ok());

    let mut b = base.clone();
    b.include_magic = false;
    b.prefix = vec![0x51; 21];
    assert!(validate_dogecoin_auxpow_wire(&b.build(pow_limit).1, target).is_err());

    // 14. Missing size/nonce after root rejected.
    let mut b = base.clone();
    b.omit_tail = true;
    assert!(validate_dogecoin_auxpow_wire(&b.build(pow_limit).1, target).is_err());

    // 15. Wrong size (!= 2^branch_len) rejected.
    let mut b = base.clone();
    b.size_override = Some(1 << (base.chain_branch.len() + 1));
    assert!(validate_dogecoin_auxpow_wire(&b.build(pow_limit).1, target).is_err());

    // 16. Wrong nChainIndex (!= LCG(nonce, 98) mod size) rejected.
    let mut b = base.clone();
    let good_idx = get_expected_index(base.mm_nonce, DOGECOIN_CHAIN_ID, base.chain_branch.len());
    b.chain_index_override = Some(((good_idx + 1) % (1 << base.chain_branch.len())) as i32);
    assert!(validate_dogecoin_auxpow_wire(&b.build(pow_limit).1, target).is_err());

    // 17. Negative nChainIndex rejected.
    let mut b = base.clone();
    b.chain_index_override = Some(-1);
    assert!(validate_dogecoin_auxpow_wire(&b.build(pow_limit).1, target).is_err());

    // 18. Trailing bytes after parent header rejected.
    let mut b = base.clone();
    b.trailing_bytes = vec![0x00];
    assert!(validate_dogecoin_auxpow_wire(&b.build(pow_limit).1, target).is_err());
}

#[test]
fn real_mainnet_vectors_verify_end_to_end_on_bitcoin_litecoin_and_dogecoin() {
    let fixtures = load_mainnet_fixtures();

    // --- Bitcoin mainnet (checkpoint 979,776, k = 6) ---
    let mut btc = HeaderTree::new(
        BITCOIN_MAINNET,
        BITCOIN_MAINNET_CHECKPOINT,
        InMemoryStore::new(),
    )
    .unwrap();
    let btc_headers: Vec<Vec<u8>> = fixtures
        .bitcoin
        .headers
        .iter()
        .map(|h| hex_bytes(h))
        .collect();
    let btc_tx: Transaction = deserialize(&hex_bytes(&fixtures.bitcoin.tx_hex)).unwrap();
    let btc_block_hash = hex_32(&fixtures.bitcoin.block_hash_internal);
    let btc_branch: Vec<[u8; 32]> = fixtures
        .bitcoin
        .merkle_branch_internal
        .iter()
        .map(|h| hex_32(h))
        .collect();
    let btc_tip5_time = PureHeader::from_bytes(&btc_headers[4]).unwrap().time as u64;
    let btc_tip6_time = PureHeader::from_bytes(&btc_headers[5]).unwrap().time as u64;

    // Submit 5 headers (979,777..=979,781): depth(979,777) == 5 < 6 -> rejected.
    let refs5: Vec<&[u8]> = btc_headers[..5].iter().map(Vec::as_slice).collect();
    let res5 = btc.submit_headers(&refs5, btc_tip5_time).unwrap();
    assert_eq!(res5.accepted, 5);
    assert_eq!(res5.tip_height, 979_781);
    let err = btc
        .verify_final(
            &btc_tx,
            btc_block_hash,
            &btc_branch,
            fixtures.bitcoin.tx_index,
            btc_tip5_time,
        )
        .unwrap_err();
    assert!(err.to_string().contains("insufficient depth"), "{err}");

    // Submit 6th header (979,782): depth == 6 and chainwork >= 6 * w_ref -> certified!
    let res6 = btc
        .submit_headers(&[&btc_headers[5]], btc_tip6_time)
        .unwrap();
    assert_eq!(res6.accepted, 1);
    assert_eq!(res6.tip_height, 979_782);
    let verified = btc
        .verify_final(
            &btc_tx,
            btc_block_hash,
            &btc_branch,
            fixtures.bitcoin.tx_index,
            btc_tip6_time,
        )
        .unwrap();
    assert_eq!(verified.block_height, fixtures.bitcoin.block_height);
    assert_eq!(verified.txid, btc_tx.compute_txid().to_byte_array());

    // Idempotent duplicate submission skips already-known headers.
    let dup = btc.submit_headers(&refs5, btc_tip6_time).unwrap();
    assert_eq!(dup.accepted, 0);
    assert_eq!(dup.tip_height, 979_782);

    // --- Litecoin mainnet (checkpoint 3,231,648, k = 24) ---
    let mut ltc = HeaderTree::new(
        LITECOIN_MAINNET,
        LITECOIN_MAINNET_CHECKPOINT,
        InMemoryStore::new(),
    )
    .unwrap();
    let ltc_headers: Vec<Vec<u8>> = fixtures
        .litecoin
        .headers
        .iter()
        .map(|h| hex_bytes(h))
        .collect();
    let ltc_tx: Transaction = deserialize(&hex_bytes(&fixtures.litecoin.tx_hex)).unwrap();
    let ltc_block_hash = hex_32(&fixtures.litecoin.block_hash_internal);
    let ltc_branch: Vec<[u8; 32]> = fixtures
        .litecoin
        .merkle_branch_internal
        .iter()
        .map(|h| hex_32(h))
        .collect();
    let ltc_tip23_time = PureHeader::from_bytes(&ltc_headers[22]).unwrap().time as u64;
    let ltc_tip24_time = PureHeader::from_bytes(&ltc_headers[23]).unwrap().time as u64;

    let ltc_refs23: Vec<&[u8]> = ltc_headers[..23].iter().map(Vec::as_slice).collect();
    let res23 = ltc.submit_headers(&ltc_refs23, ltc_tip23_time).unwrap();
    assert_eq!(res23.accepted, 23);
    assert_eq!(res23.tip_height, 3_231_671);
    assert!(
        ltc.verify_final(
            &ltc_tx,
            ltc_block_hash,
            &ltc_branch,
            fixtures.litecoin.tx_index,
            ltc_tip23_time
        )
        .is_err()
    );

    let res24 = ltc
        .submit_headers(&[&ltc_headers[23]], ltc_tip24_time)
        .unwrap();
    assert_eq!(res24.accepted, 1);
    assert_eq!(res24.tip_height, 3_231_672);
    let verified = ltc
        .verify_final(
            &ltc_tx,
            ltc_block_hash,
            &ltc_branch,
            fixtures.litecoin.tx_index,
            ltc_tip24_time,
        )
        .unwrap();
    assert_eq!(verified.block_height, fixtures.litecoin.block_height);
    assert_eq!(verified.txid, ltc_tx.compute_txid().to_byte_array());

    // --- Dogecoin mainnet (checkpoint 6,507,432, k = 60, real AuxPoW + DigiShield) ---
    let mut doge = HeaderTree::new(
        DOGECOIN_MAINNET,
        DOGECOIN_MAINNET_CHECKPOINT,
        InMemoryStore::new(),
    )
    .unwrap();
    let doge_headers: Vec<Vec<u8>> = fixtures
        .dogecoin
        .headers
        .iter()
        .map(|h| hex_bytes(h))
        .collect();
    let doge_tx: Transaction = deserialize(&hex_bytes(&fixtures.dogecoin.tx_hex)).unwrap();
    let doge_block_hash = hex_32(&fixtures.dogecoin.block_hash_internal);
    let doge_branch: Vec<[u8; 32]> = fixtures
        .dogecoin
        .merkle_branch_internal
        .iter()
        .map(|h| hex_32(h))
        .collect();
    let doge_tip59_time = PureHeader::from_bytes(&doge_headers[58][..80])
        .unwrap()
        .time as u64;
    let doge_tip60_time = PureHeader::from_bytes(&doge_headers[59][..80])
        .unwrap()
        .time as u64;

    // Submit 59 AuxPoW headers (6,507,433..=6,507,491): depth == 59 < 60 -> rejected even though work >= 60*w_ref.
    let doge_refs59: Vec<&[u8]> = doge_headers[..59].iter().map(Vec::as_slice).collect();
    let res59 = doge.submit_headers(&doge_refs59, doge_tip59_time).unwrap();
    assert_eq!(res59.accepted, 59);
    assert_eq!(res59.tip_height, 6_507_491);
    let err = doge
        .verify_final(
            &doge_tx,
            doge_block_hash,
            &doge_branch,
            fixtures.dogecoin.tx_index,
            doge_tip59_time,
        )
        .unwrap_err();
    assert!(err.to_string().contains("insufficient depth"), "{err}");

    // Submit 60th AuxPoW header (6,507,492): both hybrid checks pass!
    let res60 = doge
        .submit_headers(&[&doge_headers[59]], doge_tip60_time)
        .unwrap();
    assert_eq!(res60.accepted, 1);
    assert_eq!(res60.tip_height, 6_507_492);
    let verified = doge
        .verify_final(
            &doge_tx,
            doge_block_hash,
            &doge_branch,
            fixtures.dogecoin.tx_index,
            doge_tip60_time,
        )
        .unwrap();
    assert_eq!(verified.block_height, fixtures.dogecoin.block_height);
    assert_eq!(verified.txid, doge_tx.compute_txid().to_byte_array());

    // Confirm AuxPoW payload was discarded: stored record holds only the 80-byte pure header.
    let stored = doge.get_header(&doge_block_hash).unwrap();
    assert_eq!(stored.raw.len(), 80);
    assert_eq!(stored.raw.as_slice(), &doge_headers[0][..80]);
}

#[test]
fn hybrid_finality_enforces_both_depth_and_work_edges() {
    // Use DigiShield over SHA-256d so difficulty changes every block while mining stays instant.
    let spec = synthetic_spec(
        PowRule::Sha256d,
        RetargetRule::DigiShield { target_spacing: 60 },
        4, // k = 4
        8, // W = 8
        100,
    );
    let pow_limit = spec.pow_limit();
    // Harder starting target (247 bits, safe for * 90 in U256 and fast to mine) so DigiShield can ease difficulty upward.
    let start_bits = 0x1f7f_ffff;
    let base_time = 1_700_000_000u32;
    let cp = synthetic_checkpoint(100, base_time, start_bits, 60);
    let mut tree = HeaderTree::new(spec, cp, InMemoryStore::new()).unwrap();

    let tx = sample_tx(1);
    let (merkle_root, branch) = merkle_root_and_branch(&[tx.compute_txid().to_byte_array()], 0);

    // 1. Mine 10 steady blocks (60s spacing) to populate the W=8 steady-state window with work(start_bits).
    let mut prev_hash = cp.expected_hash;
    let mut prev_time = base_time;
    let mut prev_prev_time = cp.retarget_ref_time;
    let mut prev_bits = start_bits;
    let mut height = 100u64;

    for _ in 0..10 {
        let next_bits = expected_next_target(
            spec.retarget_rule,
            pow_limit,
            height,
            prev_bits,
            prev_time,
            |_| Ok(prev_prev_time),
        )
        .unwrap();
        let next_time = prev_time + 60;
        let hdr = mine_sha256d_header(prev_hash, merkle_root, next_time, next_bits, pow_limit);
        tree.submit_headers(&[&hdr.raw], u64::from(next_time))
            .unwrap();
        prev_prev_time = prev_time;
        prev_time = next_time;
        prev_bits = next_bits;
        prev_hash = hdr.block_hash();
        height += 1;
    }

    // 2. Now mine a slow block (delta = +400s -> DigiShield eases difficulty up by 1.5x!),
    //    then mine target block B plus 3 more blocks at the lower difficulty (depth(B) == 4 == k,
    //    but each block has ~2/3 of w_ref so 4 blocks < 4 * w_ref!).
    let mut target_block_hash = [0u8; 32];
    for step in 0..5 {
        let next_bits = expected_next_target(
            spec.retarget_rule,
            pow_limit,
            height,
            prev_bits,
            prev_time,
            |_| Ok(prev_prev_time),
        )
        .unwrap();
        let delta = if step <= 1 { 400 } else { 60 };
        let next_time = prev_time + delta;
        let hdr = mine_sha256d_header(prev_hash, merkle_root, next_time, next_bits, pow_limit);
        tree.submit_headers(&[&hdr.raw], u64::from(next_time))
            .unwrap();
        if step == 1 {
            target_block_hash = hdr.block_hash();
        }
        prev_prev_time = prev_time;
        prev_time = next_time;
        prev_bits = next_bits;
        prev_hash = hdr.block_hash();
        height += 1;
    }

    // At depth == 4 == k, work is strictly less than 4 * w_ref -> MUST BE REJECTED!
    let err = tree
        .verify_final(&tx, target_block_hash, &branch, 0, u64::from(prev_time))
        .unwrap_err();
    assert!(
        err.to_string().contains("insufficient chainwork"),
        "expected work rejection at depth == k after difficulty drop, got: {err}"
    );

    // Mining additional blocks eventually clears the work threshold while depth >= k!
    let mut certified = false;
    for _ in 0..10 {
        let next_bits = expected_next_target(
            spec.retarget_rule,
            pow_limit,
            height,
            prev_bits,
            prev_time,
            |_| Ok(prev_prev_time),
        )
        .unwrap();
        let next_time = prev_time + 60;
        let hdr = mine_sha256d_header(prev_hash, merkle_root, next_time, next_bits, pow_limit);
        tree.submit_headers(&[&hdr.raw], u64::from(next_time))
            .unwrap();
        prev_prev_time = prev_time;
        prev_time = next_time;
        prev_bits = next_bits;
        prev_hash = hdr.block_hash();
        height += 1;
        if tree
            .verify_final(&tx, target_block_hash, &branch, 0, u64::from(prev_time))
            .is_ok()
        {
            certified = true;
            break;
        }
    }
    assert!(
        certified,
        "target block must eventually clear hybrid work threshold"
    );
}

#[test]
fn equal_work_ties_keep_incumbent_reorgs_switch_canonical_and_pruning_drops_deep_side_branches() {
    let spec = synthetic_spec(
        PowRule::Sha256d,
        RetargetRule::Bitcoin {
            interval: 2_016,
            target_timespan: 1_209_600,
        },
        2, // k = 2
        8, // W = 8
        4, // MAX_REORG_DEPTH = 4
    );
    let pow_limit = spec.pow_limit();
    let bits = 0x207f_ffff;
    let base_time = 1_700_000_000u32;
    let cp = synthetic_checkpoint(100, base_time, bits, 600);
    let mut tree = HeaderTree::new(spec, cp, InMemoryStore::new()).unwrap();

    let tx_a = sample_tx(0xaa);
    let tx_b = sample_tx(0xbb);
    let (mr_a, br_a) = merkle_root_and_branch(&[tx_a.compute_txid().to_byte_array()], 0);
    let (mr_b, br_b) = merkle_root_and_branch(&[tx_b.compute_txid().to_byte_array()], 0);

    // Build branch A: 101A -> 102A
    let a101 = mine_sha256d_header(cp.expected_hash, mr_a, base_time + 600, bits, pow_limit);
    let a102 = mine_sha256d_header(a101.block_hash(), mr_a, base_time + 1200, bits, pow_limit);
    tree.submit_headers(&[&a101.raw, &a102.raw], u64::from(base_time + 1200))
        .unwrap();
    assert_eq!(tree.tip_info().hash, a102.block_hash().to_vec());
    assert!(
        tree.verify_final(
            &tx_a,
            a101.block_hash(),
            &br_a,
            0,
            u64::from(base_time + 1200)
        )
        .is_ok()
    );

    // Build equal-work competing branch B: 101B -> 102B (same chainwork as 102A) -> incumbent stays!
    let b101 = mine_sha256d_header(cp.expected_hash, mr_b, base_time + 601, bits, pow_limit);
    let b102 = mine_sha256d_header(b101.block_hash(), mr_b, base_time + 1201, bits, pow_limit);
    tree.submit_headers(&[&b101.raw, &b102.raw], u64::from(base_time + 1201))
        .unwrap();
    assert_eq!(
        tree.tip_info().hash,
        a102.block_hash().to_vec(),
        "equal-work tie must keep incumbent tip"
    );
    assert_eq!(tree.store().side_block_count(), 2);

    // Extend branch B to 103B -> strictly greater chainwork -> REORG to B!
    let b103 = mine_sha256d_header(b102.block_hash(), mr_b, base_time + 1800, bits, pow_limit);
    tree.submit_headers(&[&b103.raw], u64::from(base_time + 1800))
        .unwrap();
    assert_eq!(tree.tip_info().height, 103);
    assert_eq!(tree.tip_info().hash, b103.block_hash().to_vec());
    // Orphaned 101A is no longer canonical; 101B is now canonical and final!
    assert!(
        tree.verify_final(
            &tx_a,
            a101.block_hash(),
            &br_a,
            0,
            u64::from(base_time + 1800)
        )
        .is_err()
    );
    assert_eq!(
        tree.verify_final(
            &tx_b,
            b101.block_hash(),
            &br_b,
            0,
            u64::from(base_time + 1800)
        )
        .unwrap()
        .block_height,
        101
    );
    // Detached A blocks (101A, 102A) moved into side_blocks.
    assert_eq!(tree.store().side_block_count(), 2);

    // Advance tip along B to 106B (cutoff = 106 - 4 = 102 -> 101A < 102 is pruned, and its child
    // 102A is cascade-pruned too!).
    let mut prev = b103;
    for step in 1..=3u32 {
        let next = mine_sha256d_header(
            prev.block_hash(),
            mr_b,
            base_time + 1800 + step * 600,
            bits,
            pow_limit,
        );
        tree.submit_headers(&[&next.raw], u64::from(next.time))
            .unwrap();
        prev = next;
    }
    assert_eq!(tree.tip_info().height, 106);
    assert!(
        tree.get_header(&a101.block_hash()).is_none(),
        "101A must be pruned"
    );
    assert!(
        tree.get_header(&a102.block_hash()).is_none(),
        "102A descending from pruned 101A must be cascade-pruned"
    );
    assert_eq!(tree.store().side_block_count(), 0);

    // Trying to fork off canonical block 101B (height 101 < cutoff 102) must be rejected!
    let deep_fork = mine_sha256d_header(b101.block_hash(), mr_a, prev.time, bits, pow_limit);
    let err = tree
        .submit_headers(&[&deep_fork.raw], u64::from(prev.time))
        .unwrap_err();
    assert!(
        err.to_string().contains("deeper than max reorg depth"),
        "{err}"
    );
}

#[test]
fn mtp_11_future_timestamp_two_hour_freshness_64_byte_tx_guard_and_atomic_batch_rollback() {
    let spec = synthetic_spec(
        PowRule::Sha256d,
        RetargetRule::Bitcoin {
            interval: 2_016,
            target_timespan: 1_209_600,
        },
        1,
        8,
        10,
    );
    let pow_limit = spec.pow_limit();
    let bits = 0x207f_ffff;
    let base_time = 1_700_000_000u32;
    let cp = synthetic_checkpoint(100, base_time, bits, 600);
    // MTP_11(H_0) is median of [t-10*600, ..., t-600, t] = t - 5*600 = base_time - 3000.
    let expected_mtp = base_time - 3_000;
    let mut tree = HeaderTree::new(spec, cp, InMemoryStore::new()).unwrap();

    // 1. B.time == MTP_11(H_0) -> REJECTED.
    let bad_mtp = mine_sha256d_header(cp.expected_hash, [0u8; 32], expected_mtp, bits, pow_limit);
    let err = tree
        .submit_headers(&[&bad_mtp.raw], u64::from(base_time))
        .unwrap_err();
    assert!(err.to_string().contains("must exceed MTP(11)"), "{err}");

    // 2. B.time > verifier_time + 2h -> REJECTED.
    let too_future = mine_sha256d_header(
        cp.expected_hash,
        [0u8; 32],
        base_time + TWO_HOURS_SECS as u32 + 1,
        bits,
        pow_limit,
    );
    let err = tree
        .submit_headers(&[&too_future.raw], u64::from(base_time))
        .unwrap_err();
    assert!(err.to_string().contains("verifier_time + 2h"), "{err}");

    // 3. Atomic rollback: batch [valid, invalid] leaves tree untouched.
    let tx_ok = sample_tx(0x42);
    let tx_64 = sample_64_byte_tx();
    let txids = [
        tx_ok.compute_txid().to_byte_array(),
        tx_64.compute_txid().to_byte_array(),
    ];
    let (mr, br_ok) = merkle_root_and_branch(&txids, 0);
    let (_, br_64) = merkle_root_and_branch(&txids, 1);

    let good_101 = mine_sha256d_header(cp.expected_hash, mr, expected_mtp + 1, bits, pow_limit);
    let bad_102 = mine_sha256d_header([0xde; 32], mr, base_time + 600, bits, pow_limit);
    assert!(
        tree.submit_headers(&[&good_101.raw, &bad_102.raw], u64::from(base_time))
            .is_err()
    );
    assert_eq!(tree.tip_info().height, 100);
    assert!(tree.get_header(&good_101.block_hash()).is_none());

    // 4. B.time == MTP_11(H_0) + 1 -> ACCEPTED, and B.time == verifier_time + 2h -> ACCEPTED.
    let good_102 = mine_sha256d_header(
        good_101.block_hash(),
        mr,
        base_time + TWO_HOURS_SECS as u32,
        bits,
        pow_limit,
    );
    tree.submit_headers(&[&good_101.raw, &good_102.raw], u64::from(base_time))
        .unwrap();
    assert_eq!(tree.tip_info().height, 102);

    // 5. 2-hour freshness boundary on verify_final.
    let tip_time = u64::from(good_102.time);
    assert!(
        tree.verify_final(
            &tx_ok,
            good_101.block_hash(),
            &br_ok,
            0,
            tip_time + TWO_HOURS_SECS
        )
        .is_ok()
    );
    let stale_err = tree
        .verify_final(
            &tx_ok,
            good_101.block_hash(),
            &br_ok,
            0,
            tip_time + TWO_HOURS_SECS + 1,
        )
        .unwrap_err();
    assert!(
        stale_err.to_string().contains("stale header tip"),
        "{stale_err}"
    );

    // 6. 64-byte transaction guard rejects tx_64 even with a valid Merkle branch!
    let err64 = tree
        .verify_final(&tx_64, good_101.block_hash(), &br_64, 1, tip_time)
        .unwrap_err();
    assert!(
        err64.to_string().contains("64-byte transactions"),
        "{err64}"
    );

    // 7. Out-of-range tx_index rejected.
    let err_idx = tree
        .verify_final(&tx_ok, good_101.block_hash(), &br_ok, 2, tip_time)
        .unwrap_err();
    assert!(err_idx.to_string().contains("out of range"), "{err_idx}");
}

#[test]
fn stable_header_store_persists_tree_across_reopen_and_scrypt_synthetic_chain_works() {
    let spec = synthetic_spec(
        PowRule::Scrypt,
        RetargetRule::Litecoin {
            interval: 2_016,
            target_timespan: 302_400,
        },
        2,
        8,
        16,
    );
    let pow_limit = spec.pow_limit();
    let bits = 0x207f_ffff;
    let base_time = 1_700_000_000u32;
    let cp = synthetic_checkpoint(200, base_time, bits, 150);

    let manager = MemoryManager::init(DefaultMemoryImpl::default());
    let tx = sample_tx(0x99);
    let (mr, branch) = merkle_root_and_branch(&[tx.compute_txid().to_byte_array()], 0);

    let b201 = mine_scrypt_header(cp.expected_hash, mr, base_time + 150, bits, pow_limit);
    let b202 = mine_scrypt_header(b201.block_hash(), mr, base_time + 300, bits, pow_limit);

    {
        let store = StableHeaderStore::init(
            manager.get(MemoryId::new(3)),
            manager.get(MemoryId::new(4)),
            manager.get(MemoryId::new(5)),
            manager.get(MemoryId::new(6)),
        );
        let mut tree = HeaderTree::new(spec, cp, store).unwrap();
        let res = tree
            .submit_headers(&[&b201.raw, &b202.raw], u64::from(b202.time))
            .unwrap();
        assert_eq!(res.accepted, 2);
        assert_eq!(res.tip_height, 202);
    }

    // Reopen over the exact same stable memory regions (simulates canister upgrade).
    let reopened_store = StableHeaderStore::init(
        manager.get(MemoryId::new(3)),
        manager.get(MemoryId::new(4)),
        manager.get(MemoryId::new(5)),
        manager.get(MemoryId::new(6)),
    );
    let reopened = HeaderTree::new(spec, cp, reopened_store).unwrap();
    assert_eq!(reopened.tip_info().height, 202);
    assert_eq!(reopened.tip_info().hash, b202.block_hash().to_vec());
    let verified = reopened
        .verify_final(&tx, b201.block_hash(), &branch, 0, u64::from(b202.time))
        .unwrap();
    assert_eq!(verified.block_height, 201);
}

#[test]
fn shorter_heavier_branch_reorg_cleans_stale_canonical_heights() {
    let spec = synthetic_spec(
        PowRule::Sha256d,
        RetargetRule::DigiShield { target_spacing: 60 },
        1,
        8,
        20,
    );
    let pow_limit = spec.pow_limit();
    let start_bits = 0x1f7f_ffff;
    let base_time = 1_700_000_000u32;
    let cp = synthetic_checkpoint(100, base_time, start_bits, 60);
    let mut tree = HeaderTree::new(spec, cp, InMemoryStore::new()).unwrap();

    // Branch A (slower timestamps -> DigiShield eases difficulty -> 4 lighter blocks at heights 101..=104)
    let mut a_prev_hash = cp.expected_hash;
    let mut a_prev_time = base_time;
    let mut a_prev_prev_time = cp.retarget_ref_time;
    let mut a_prev_bits = start_bits;
    let mut a_blocks = Vec::new();
    for step in 0..4u64 {
        let next_bits = expected_next_target(
            spec.retarget_rule,
            pow_limit,
            100 + step,
            a_prev_bits,
            a_prev_time,
            |_| Ok(a_prev_prev_time),
        )
        .unwrap();
        let next_time = a_prev_time + 500; // max ease (90/60 = 1.5x target -> 2/3 work!)
        let hdr = mine_sha256d_header(a_prev_hash, [0xaa; 32], next_time, next_bits, pow_limit);
        tree.submit_headers(&[&hdr.raw], u64::from(next_time))
            .unwrap();
        a_blocks.push(hdr);
        a_prev_prev_time = a_prev_time;
        a_prev_time = next_time;
        a_prev_bits = next_bits;
        a_prev_hash = hdr.block_hash();
    }
    assert_eq!(tree.tip_info().height, 104);
    assert!(tree.canonical_hash_at(104).is_some());

    // Branch B (fast timestamps -> DigiShield tightens difficulty -> 3 heavier blocks at heights 101..=103)
    let mut b_prev_hash = cp.expected_hash;
    let mut b_prev_time = base_time;
    let mut b_prev_prev_time = cp.retarget_ref_time;
    let mut b_prev_bits = start_bits;
    let mut b_blocks = Vec::new();
    for step in 0..3u64 {
        let next_bits = expected_next_target(
            spec.retarget_rule,
            pow_limit,
            100 + step,
            b_prev_bits,
            b_prev_time,
            |_| Ok(b_prev_prev_time),
        )
        .unwrap();
        let next_time = b_prev_time + 1;
        let hdr = mine_sha256d_header(b_prev_hash, [0xbb; 32], next_time, next_bits, pow_limit);
        tree.submit_headers(&[&hdr.raw], u64::from(a_prev_time))
            .unwrap();
        b_blocks.push(hdr);
        b_prev_prev_time = b_prev_time;
        b_prev_time = next_time;
        b_prev_bits = next_bits;
        b_prev_hash = hdr.block_hash();
    }

    // Verify B (height 103) has strictly more chainwork than A (height 104) and triggered a shorter-heavier reorg!
    let cw_a = tree
        .get_header(&a_blocks[3].block_hash())
        .unwrap()
        .chainwork;
    let cw_b = tree
        .get_header(&b_blocks[2].block_hash())
        .unwrap()
        .chainwork;
    assert!(
        cw_b > cw_a,
        "expected 3 heavier blocks to beat 4 lighter blocks"
    );
    assert_eq!(tree.tip_info().height, 103);
    assert_eq!(tree.tip_info().hash, b_blocks[2].block_hash().to_vec());
    assert_eq!(
        tree.canonical_hash_at(104),
        None,
        "stale canonical entry above new shorter tip must be cleared"
    );
    assert_eq!(tree.canonical_hash_at(103), Some(b_blocks[2].block_hash()));
}

#[test]
fn in_tree_retarget_boundary_uses_btc_h_minus_interval_vs_ltc_h_minus_interval_minus_1() {
    let interval = 6u64;
    let target_timespan = 600u64;
    let pow_limit = pow_limit_from_compact(0x207f_ffff);
    let bits = 0x1e7f_ffff;
    let base_time = 1_700_000_000u32;

    // Checkpoint at retarget boundary height 60 (60 % 6 == 0).
    // Give H_0 time = base_time, and retarget_ref_time = t(59) = base_time - 200 (distinct from H_0.time!).
    let mut cp = synthetic_checkpoint(60, base_time, bits, 100);
    cp.retarget_ref_time = base_time - 200;

    let btc_spec = synthetic_spec(
        PowRule::Sha256d,
        RetargetRule::Bitcoin {
            interval,
            target_timespan,
        },
        2,
        8,
        20,
    );
    let ltc_spec = synthetic_spec(
        PowRule::Sha256d, // isolate retarget rule from Scrypt cost in synthetic test
        RetargetRule::Litecoin {
            interval,
            target_timespan,
        },
        2,
        8,
        20,
    );

    let mut btc_tree = HeaderTree::new(btc_spec, cp, InMemoryStore::new()).unwrap();
    let mut ltc_tree = HeaderTree::new(ltc_spec, cp, InMemoryStore::new()).unwrap();

    // Mine blocks 61..=65 (same bits, 100s spacing -> t(65) = base_time + 500).
    let mut prev = cp.expected_hash;
    let mut last_time = base_time;
    for step in 1..interval {
        last_time = base_time + (step as u32) * 100;
        let hdr = mine_sha256d_header(prev, [step as u8; 32], last_time, bits, pow_limit);
        btc_tree
            .submit_headers(&[&hdr.raw], u64::from(last_time))
            .unwrap();
        ltc_tree
            .submit_headers(&[&hdr.raw], u64::from(last_time))
            .unwrap();
        prev = hdr.block_hash();
    }

    // At height 66 (retarget boundary):
    // - Bitcoin uses span t(65) - t(60) = 500s
    // - Litecoin uses span t(65) - t(59) = 500 - (-200) = 700s
    let btc_bits = expected_next_target(
        btc_spec.retarget_rule,
        pow_limit,
        65,
        bits,
        last_time,
        |_| Ok(base_time),
    )
    .unwrap();
    let ltc_bits = expected_next_target(
        ltc_spec.retarget_rule,
        pow_limit,
        65,
        bits,
        last_time,
        |_| Ok(cp.retarget_ref_time),
    )
    .unwrap();
    assert_ne!(btc_bits, ltc_bits);

    let btc_retarget_hdr =
        mine_sha256d_header(prev, [0x66; 32], last_time + 100, btc_bits, pow_limit);
    let ltc_retarget_hdr =
        mine_sha256d_header(prev, [0x67; 32], last_time + 100, ltc_bits, pow_limit);

    // Bitcoin accepts BTC span and rejects LTC span.
    assert!(
        btc_tree
            .submit_headers(&[&ltc_retarget_hdr.raw], u64::from(last_time + 100))
            .is_err()
    );
    btc_tree
        .submit_headers(&[&btc_retarget_hdr.raw], u64::from(last_time + 100))
        .unwrap();

    // Litecoin rejects BTC h-2016 span and accepts LTC h-2017 span!
    assert!(
        ltc_tree
            .submit_headers(&[&btc_retarget_hdr.raw], u64::from(last_time + 100))
            .is_err()
    );
    ltc_tree
        .submit_headers(&[&ltc_retarget_hdr.raw], u64::from(last_time + 100))
        .unwrap();
}

#[test]
fn side_branch_retarget_uses_side_branch_ancestors_not_canonical() {
    let interval = 4u64;
    let target_timespan = 400u64;
    let pow_limit = pow_limit_from_compact(0x207f_ffff);
    let bits = 0x1f7f_ffff;
    let base_time = 1_700_000_000u32;
    let cp = synthetic_checkpoint(40, base_time, bits, 100);
    let spec = synthetic_spec(
        PowRule::Sha256d,
        RetargetRule::Bitcoin {
            interval,
            target_timespan,
        },
        2,
        8,
        20,
    );
    let mut tree = HeaderTree::new(spec, cp, InMemoryStore::new()).unwrap();

    // Build canonical branch: 41..=44 (retarget at 44), then 45..=47 with fast timestamps (20s spacing)
    let mut prev = cp.expected_hash;
    let mut t = base_time;
    let mut b44_canon_time = 0u32;
    let mut b43_hash = [0u8; 32];
    let mut b43_time = 0u32;
    for h in 41..=47u64 {
        let cur_bits = if h >= 44 {
            expected_next_target(spec.retarget_rule, pow_limit, 43, bits, b43_time, |_| {
                Ok(base_time)
            })
            .unwrap()
        } else {
            bits
        };
        t += if h <= 43 { 100 } else { 20 };
        let hdr = mine_sha256d_header(prev, [h as u8; 32], t, cur_bits, pow_limit);
        tree.submit_headers(&[&hdr.raw], u64::from(t + 2000))
            .unwrap();
        if h == 43 {
            b43_hash = hdr.block_hash();
            b43_time = t;
        }
        if h == 44 {
            b44_canon_time = t;
        }
        prev = hdr.block_hash();
    }

    // Now fork off canonical 43 with a SLOW side branch 44' (timestamp +300s later than canonical 44)
    // and extend 45' -> 46' -> 47' -> 48' (retarget at 48' MUST use t(44'), NOT canonical t(44)!).
    let b44_bits = expected_next_target(spec.retarget_rule, pow_limit, 43, bits, b43_time, |_| {
        Ok(base_time)
    })
    .unwrap();
    let b44_side_time = b44_canon_time + 300;
    let b44_side = mine_sha256d_header(b43_hash, [0xf4; 32], b44_side_time, b44_bits, pow_limit);
    let b45_side = mine_sha256d_header(
        b44_side.block_hash(),
        [0xf5; 32],
        b44_side_time + 20,
        b44_bits,
        pow_limit,
    );
    let b46_side = mine_sha256d_header(
        b45_side.block_hash(),
        [0xf6; 32],
        b44_side_time + 40,
        b44_bits,
        pow_limit,
    );
    let b47_side_time = b44_side_time + 60;
    let b47_side = mine_sha256d_header(
        b46_side.block_hash(),
        [0xf7; 32],
        b47_side_time,
        b44_bits,
        pow_limit,
    );
    tree.submit_headers(
        &[&b44_side.raw, &b45_side.raw, &b46_side.raw, &b47_side.raw],
        u64::from(b47_side_time + 200),
    )
    .unwrap();

    // At 48', side span = b47_side_time - b44_side_time = 60s (clamped to 100s),
    // whereas canonical ref span = b47_side_time - b44_canon_time = 360s!
    let expected_side_bits = expected_next_target(
        spec.retarget_rule,
        pow_limit,
        47,
        b44_bits,
        b47_side_time,
        |_| Ok(b44_side_time),
    )
    .unwrap();
    let wrong_canon_ref_bits = expected_next_target(
        spec.retarget_rule,
        pow_limit,
        47,
        b44_bits,
        b47_side_time,
        |_| Ok(b44_canon_time),
    )
    .unwrap();
    assert_ne!(expected_side_bits, wrong_canon_ref_bits);

    let wrong_48 = mine_sha256d_header(
        b47_side.block_hash(),
        [0xf8; 32],
        b47_side_time + 20,
        wrong_canon_ref_bits,
        pow_limit,
    );
    assert!(
        tree.submit_headers(&[&wrong_48.raw], u64::from(b47_side_time + 200))
            .is_err()
    );

    let right_48 = mine_sha256d_header(
        b47_side.block_hash(),
        [0xf9; 32],
        b47_side_time + 20,
        expected_side_bits,
        pow_limit,
    );
    tree.submit_headers(&[&right_48.raw], u64::from(b47_side_time + 200))
        .unwrap();
    assert_eq!(tree.tip_info().height, 48);
    assert_eq!(tree.tip_info().hash, right_48.block_hash().to_vec());
}

#[test]
fn non_boundary_checkpoint_retarget_rejects_pre_checkpoint_lookup_before_h0_minus_1() {
    let interval = 6u64;
    let target_timespan = 600u64;
    let pow_limit = pow_limit_from_compact(0x207f_ffff);
    let bits = 0x1e7f_ffff;
    let base_time = 1_700_000_000u32;

    // Non-boundary checkpoint at height 62 (62 % 6 != 0): retarget at height 66 needs h - 6 = 60 < h0 - 1 (61).
    let cp = synthetic_checkpoint(62, base_time, bits, 100);
    let spec = synthetic_spec(
        PowRule::Sha256d,
        RetargetRule::Bitcoin {
            interval,
            target_timespan,
        },
        2,
        8,
        20,
    );
    let mut tree = HeaderTree::new(spec, cp, InMemoryStore::new()).unwrap();

    let mut prev = cp.expected_hash;
    let mut last_time = base_time;
    for h in 63..=65u64 {
        last_time += 100;
        let hdr = mine_sha256d_header(prev, [h as u8; 32], last_time, bits, pow_limit);
        tree.submit_headers(&[&hdr.raw], u64::from(last_time))
            .unwrap();
        prev = hdr.block_hash();
    }

    let hdr_66 = mine_sha256d_header(prev, [66u8; 32], last_time + 100, bits, pow_limit);
    let err = tree
        .submit_headers(&[&hdr_66.raw], u64::from(last_time + 100))
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("only h0 - 1")
            && err.contains("checkpoint.retarget_ref_time")
            && err.contains("non-boundary checkpoint"),
        "expected non-boundary checkpoint rejection, got: {err}"
    );
}

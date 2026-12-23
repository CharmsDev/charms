//! Chain specifications and verified mainnet checkpoints for Bitcoin, Litecoin, and Dogecoin.

use crate::{
    compact::pow_limit_from_compact, header::PURE_HEADER_LEN, retarget::RetargetRule, u256::U256,
};

/// Proof-of-work validation mode for a chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PowRule {
    /// Bitcoin: 80-byte wire header, `SHA-256d(header) <= target`.
    Sha256d,
    /// Litecoin: 80-byte wire header, `Scrypt(N=1024, r=1, p=1)(header) <= target`.
    Scrypt,
    /// Dogecoin: 80-byte pure header + mandatory AuxPoW payload (post-block 371,337).
    DogecoinAuxPow,
}

/// Hybrid finality and reorg bounds for a chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FinalityParams {
    /// Minimum canonical block depth (`tip.height - h + 1 >= k`) and work multiplier (`k * w_ref`).
    pub k: u64,
    /// Trailing window size (in blocks) used to compute `w_ref` ending at `tip - k`.
    pub w: u64,
    /// Maximum reorg depth; side branches deeper than this are rejected and pruned.
    pub max_reorg_depth: u64,
}

/// Static consensus specification for a PoW header chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainSpec {
    /// Human-readable chain identifier.
    pub name: &'static str,
    /// Compact `powLimit` (`nBits`).
    pub pow_limit_bits: u32,
    /// Proof-of-work rule.
    pub pow_rule: PowRule,
    /// Difficulty adjustment rule.
    pub retarget_rule: RetargetRule,
    /// Hybrid finality and pruning parameters.
    pub finality: FinalityParams,
}

impl ChainSpec {
    /// Decoded `U256` proof-of-work limit.
    pub fn pow_limit(&self) -> U256 {
        pow_limit_from_compact(self.pow_limit_bits)
    }
}

/// Root checkpoint initializing a canonical header tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    /// Block height `h_0` of the checkpoint header `H_0`.
    pub height: u64,
    /// Raw 80-byte pure header `H_0`.
    pub header: [u8; PURE_HEADER_LEN],
    /// Expected identity hash (`SHA-256d(H_0)`) in internal byte order.
    pub expected_hash: [u8; 32],
    /// Timestamps of the 11 blocks strictly prior to `H_0`: `[t(h_0 - 11), ..., t(h_0 - 1)]`.
    ///
    /// Used to compute exact `MTP_11(P)` for the first 10 heights above `h_0`.
    pub prior_timestamps: [u32; 11],
    /// Reference timestamp required for the first retarget whose reference block precedes `h_0`:
    /// - Bitcoin (`h_0 = 979,776`, period boundary): `t(979,776)` (equals `H_0.time`).
    /// - Litecoin (`h_0 = 3,231,648`, period boundary): `t(3,231,647)` (`h - 2017` for `3,233,664`).
    /// - Dogecoin (`h_0 = 6,507,432`): `t(6,507,431)` (`h - 2` for DigiShield at `6,507,433`).
    pub retarget_ref_time: u32,
}

/// Bitcoin mainnet consensus parameters (`k = 6`, `W = 144`, `MAX_REORG_DEPTH = 2,016` ~ 2 weeks).
pub const BITCOIN_MAINNET: ChainSpec = ChainSpec {
    name: "bitcoin",
    pow_limit_bits: 0x1d00_ffff,
    pow_rule: PowRule::Sha256d,
    retarget_rule: RetargetRule::Bitcoin {
        interval: 2_016,
        target_timespan: 1_209_600,
    },
    finality: FinalityParams {
        k: 6,
        w: 144,
        max_reorg_depth: 2_016,
    },
};

/// Litecoin mainnet consensus parameters (`k = 24`, `W = 576`, `MAX_REORG_DEPTH = 8,064`).
///
/// `MAX_REORG_DEPTH = 8,064` equals 4 retarget epochs at 150s spacing (~14 days), matching
/// Bitcoin's ~2-week reorg window and comfortably covering Litecoin's 2,017-block retarget lookback.
pub const LITECOIN_MAINNET: ChainSpec = ChainSpec {
    name: "litecoin",
    pow_limit_bits: 0x1e0f_ffff,
    pow_rule: PowRule::Scrypt,
    retarget_rule: RetargetRule::Litecoin {
        interval: 2_016,
        target_timespan: 302_400,
    },
    finality: FinalityParams {
        k: 24,
        w: 576,
        max_reorg_depth: 8_064,
    },
};

/// Dogecoin mainnet consensus parameters (`k = 60`, `W = 1,440`, `MAX_REORG_DEPTH = 20,160` ~ 2 weeks).
pub const DOGECOIN_MAINNET: ChainSpec = ChainSpec {
    name: "dogecoin",
    pow_limit_bits: 0x1e0f_ffff,
    pow_rule: PowRule::DogecoinAuxPow,
    retarget_rule: RetargetRule::DigiShield { target_spacing: 60 },
    finality: FinalityParams {
        k: 60,
        w: 1_440,
        max_reorg_depth: 20_160,
    },
};

/// Verified Bitcoin mainnet checkpoint at height `979,776` (retarget epoch 486 boundary).
/// Hash (RPC): `00000000000000000000c067ef208d790c0c7412a13491415298d39117cb8324`.
pub const BITCOIN_MAINNET_CHECKPOINT: Checkpoint = Checkpoint {
    height: 979_776,
    header: [
        0x00, 0xe0, 0xa6, 0x28, 0xf3, 0x5c, 0x79, 0x3d, 0xb6, 0x5a, 0x72, 0x48, 0x43, 0xb0, 0x54,
        0xe8, 0x94, 0xfe, 0x3a, 0xca, 0x2b, 0x23, 0x3d, 0xf8, 0x07, 0xb9, 0x01, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, 0xc8, 0x00, 0x18, 0x22, 0x95, 0xe6, 0x27, 0x8f,
        0x4f, 0x74, 0x78, 0x31, 0x7b, 0x21, 0x3d, 0x1b, 0x54, 0x2c, 0x2d, 0xde, 0x12, 0x0e, 0xaf,
        0xe2, 0x14, 0x85, 0x5d, 0x49, 0x5c, 0x94, 0xad, 0xd8, 0xf4, 0x1c, 0x6b, 0x09, 0x17, 0x02,
        0x17, 0x40, 0x0a, 0xbc, 0x28,
    ],
    expected_hash: [
        0x24, 0x83, 0xcb, 0x17, 0x91, 0xd3, 0x98, 0x52, 0x41, 0x91, 0x34, 0xa1, 0x12, 0x74, 0x0c,
        0x0c, 0x79, 0x8d, 0x20, 0xef, 0x67, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ],
    // Timestamps for heights 979,765..=979,775.
    prior_timestamps: [
        1_797_056_010,
        1_797_056_289,
        1_797_058_097,
        1_797_058_199,
        1_797_058_689,
        1_797_058_750,
        1_797_058_879,
        1_797_059_128,
        1_797_059_305,
        1_797_059_633,
        1_797_059_766,
    ],
    // t(979,776) — start of retarget epoch 486.
    retarget_ref_time: 1_797_059_800,
};

/// Verified Litecoin mainnet checkpoint at height `3,231,648` (retarget epoch 1,603 boundary).
/// Hash (RPC): `945ceb278e4bf1f99053cd47b44c21ba98dbeb29a1c3d909e200d674b05da002`.
pub const LITECOIN_MAINNET_CHECKPOINT: Checkpoint = Checkpoint {
    height: 3_231_648,
    header: [
        0x14, 0x00, 0x00, 0x20, 0x92, 0x75, 0xdd, 0x0c, 0x9f, 0x9f, 0xdf, 0x57, 0xe0, 0x07, 0xe4,
        0x9a, 0x85, 0xaa, 0x56, 0x97, 0x13, 0xff, 0x76, 0xae, 0x99, 0x47, 0x31, 0x9f, 0xe1, 0xa7,
        0x7c, 0xfe, 0x0f, 0x35, 0xff, 0xf2, 0x18, 0x45, 0x72, 0x1f, 0xde, 0xf3, 0x41, 0x87, 0xd6,
        0xb1, 0x05, 0x6a, 0x03, 0x7c, 0xf1, 0xa6, 0x72, 0x57, 0xd1, 0x82, 0x7e, 0x39, 0xc7, 0x8d,
        0xd5, 0xcc, 0x0a, 0xbc, 0x8b, 0x17, 0xed, 0x3d, 0x8f, 0x49, 0x24, 0x6b, 0x37, 0xa8, 0x39,
        0x19, 0x2f, 0x60, 0x70, 0xfa,
    ],
    expected_hash: [
        0x02, 0xa0, 0x5d, 0xb0, 0x74, 0xd6, 0x00, 0xe2, 0x09, 0xd9, 0xc3, 0xa1, 0x29, 0xeb, 0xdb,
        0x98, 0xba, 0x21, 0x4c, 0xb4, 0x47, 0xcd, 0x53, 0x90, 0xf9, 0xf1, 0x4b, 0x8e, 0x27, 0xeb,
        0x5c, 0x94,
    ],
    // Timestamps for heights 3,231,637..=3,231,647.
    prior_timestamps: [
        1_797_538_745,
        1_797_538_762,
        1_797_538_767,
        1_797_538_772,
        1_797_538_920,
        1_797_539_689,
        1_797_539_694,
        1_797_539_768,
        1_797_539_807,
        1_797_539_903,
        1_797_539_947,
    ],
    // t(3,231,647) — `h - 2017` reference timestamp for the retarget at height 3,233,664.
    retarget_ref_time: 1_797_539_947,
};

/// Verified Dogecoin mainnet checkpoint at height `6,507,432`.
/// Hash (RPC): `1a570dad0885bdde02a3c4e6c9458fa95a9452b3230087149cebca492eab62c2`.
pub const DOGECOIN_MAINNET_CHECKPOINT: Checkpoint = Checkpoint {
    height: 6_507_432,
    header: [
        0x04, 0x01, 0x62, 0x00, 0xc9, 0xdc, 0x48, 0xae, 0x5e, 0xae, 0x75, 0x59, 0x3e, 0x53, 0x24,
        0x21, 0xbd, 0x41, 0xdb, 0xf6, 0xde, 0xdc, 0x1d, 0x60, 0x3d, 0x32, 0xd2, 0xfd, 0x88, 0x67,
        0x37, 0xba, 0xdd, 0x63, 0x05, 0xfc, 0x9e, 0xe3, 0x91, 0x6e, 0xdd, 0x3f, 0x43, 0x74, 0xd2,
        0x25, 0x90, 0x43, 0xd9, 0x95, 0xc7, 0x54, 0x6f, 0x2d, 0x58, 0x11, 0x9d, 0x8f, 0xc2, 0xed,
        0xe4, 0xb1, 0x67, 0xb9, 0x71, 0x6f, 0xff, 0x9b, 0xa6, 0xd5, 0x28, 0x6b, 0xb4, 0x94, 0x00,
        0x1a, 0x00, 0x00, 0x00, 0x00,
    ],
    expected_hash: [
        0xc2, 0x62, 0xab, 0x2e, 0x49, 0xca, 0xeb, 0x9c, 0x14, 0x87, 0x00, 0x23, 0xb3, 0x52, 0x94,
        0x5a, 0xa9, 0x8f, 0x45, 0xc9, 0xe6, 0xc4, 0xa3, 0x02, 0xde, 0xbd, 0x85, 0x08, 0xad, 0x0d,
        0x57, 0x1a,
    ],
    // Timestamps for heights 6,507,421..=6,507,431.
    prior_timestamps: [
        1_797_837_674,
        1_797_837_693,
        1_797_837_734,
        1_797_837_790,
        1_797_837_809,
        1_797_837_888,
        1_797_837_929,
        1_797_837_984,
        1_797_838_056,
        1_797_838_097,
        1_797_838_190,
    ],
    // t(6,507,431) — DigiShield `t(h - 2)` reference for height 6,507,433.
    retarget_ref_time: 1_797_838_190,
};

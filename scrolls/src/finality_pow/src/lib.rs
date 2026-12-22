//! Unified checkpointed, retarget-validated canonical header-chain protocol shared by the
//! proof-of-work finality canisters (Bitcoin, Litecoin, and Dogecoin).

#![warn(missing_docs)]

/// Dogecoin AuxPoW wire decoding and strict Dogecoin Core validation.
pub mod auxpow;
/// Chain consensus specifications and verified mainnet checkpoints.
pub mod chain;
/// Canonical compact target (`nBits`) decoding and encoding.
pub mod compact;
/// Pure 80-byte PoW block header parsing.
pub mod header;
/// Double-SHA256 Merkle branch folding and transaction inclusion with the 64-byte leaf guard.
pub mod merkle;
/// Chain-specific difficulty retargeting rules (Bitcoin, Litecoin, DigiShield).
pub mod retarget;
/// Scrypt(N=1024, r=1, p=1) proof-of-work hashing.
pub mod scrypt_pow;
/// Stable-memory persistence backend (`ic-stable-structures`) for ICP canisters.
pub mod stable;
/// Canonical header tree, hybrid finality checks, reorg handling, and side-branch pruning.
pub mod tree;
/// Fixed-width 256-bit unsigned integer arithmetic for targets and chainwork.
pub mod u256;

pub use chain::{
    BITCOIN_MAINNET, BITCOIN_MAINNET_CHECKPOINT, ChainSpec, Checkpoint, DOGECOIN_MAINNET,
    DOGECOIN_MAINNET_CHECKPOINT, FinalityParams, LITECOIN_MAINNET, LITECOIN_MAINNET_CHECKPOINT,
    PowRule,
};
pub use compact::{decode_compact_target, encode_compact_target, pow_limit_from_compact};
pub use header::{PURE_HEADER_LEN, PureHeader};
pub use merkle::{
    MAX_MERKLE_BRANCH_LEN, check_merkle_branch, double_sha256, double_sha256_pair,
    verify_tx_inclusion,
};
pub use retarget::{RetargetRule, expected_next_target};
pub use scrypt_pow::scrypt_pow_hash;
pub use stable::StableHeaderStore;
pub use tree::{
    FinalityCert, FinalityProof, HeaderStore, HeaderTree, InMemoryStore, MAX_BATCH_BYTES,
    MAX_TX_BYTES, StoredHeader, SubmitHeadersResult, TWO_HOURS_SECS, TipInfo, VerifiedFinalTx,
    check_batch_bounds, check_proof_bounds,
};
pub use u256::U256;

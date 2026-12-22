use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    process::Command,
    sync::OnceLock,
};

use alloy::{
    consensus::TrieAccount,
    primitives::{Address, B256, U256, b256, keccak256},
};
use alloy_rlp::{Encodable, Header as RlpHeader};
use alloy_trie::{HashBuilder, Nibbles, proof::ProofRetainer};
use bitcoin::{Transaction, consensus::encode::deserialize_hex, hashes::Hash};
use bls12_381::{
    G1Affine, G1Projective, G2Affine, G2Projective, Scalar,
    hash_to_curve::{ExpandMsgXmd, HashToCurve},
};
use candid::{CandidType, Deserialize, Principal, decode_one, encode_args, encode_one};
use charms_client::{
    ethereum_tx::finality_message as ethereum_finality_message,
    finality::{
        bitcoin_finality_message, cardano_finality_message, litecoin_finality_message,
        verify_falcon_finality,
    },
};
use helios_consensus_core::{
    consensus_spec::MainnetConsensusSpec,
    types::{
        BeaconBlockHeader, ExecutionPayloadHeader, ExecutionPayloadHeaderElectra, LogsBloom,
        SyncAggregate, SyncCommittee,
        bls::{PublicKey, Signature},
        bytes::ByteList,
    },
};
use pocket_ic::{PocketIc, PocketIcBuilder, Time, query_candid_as, update_candid_as};
use rand_chacha::{ChaCha20Rng, rand_core::SeedableRng};
use serde_bytes::ByteBuf;
use sha2::{Digest, Sha256};
use sha2_v9::Sha256 as Sha256v9;
use ssz::{Decode, Encode};
use ssz_types::{BitVector, FixedVector, typenum, typenum::Unsigned};
use teevm_hedge::{
    PROVISION_CIPHERTEXT_LEN, PROVISION_PUBLIC_KEY_LEN,
    canister::{HedgeError, HedgeState, HedgeStatus},
    check_value,
    falcon::{PUBLIC_KEY_LEN, SIGNATURE_LEN},
    seal_provision,
};
use tree_hash::TreeHash;

const VETKD_KEY_NAME: &str = "test_key_1";
const INITIAL_CANISTER_CYCLES: u128 = 100_000_000_000_000;
const POW_CERTIFY_FEE: u128 = 5_000_000_000;
const CARDANO_BASE_FEE: u128 = 5_000_000_000;
const CARDANO_PER_CERT_FEE: u128 = 5_000_000_000;
const ETH_SIGN_FEE: u128 = 5_000_000_000;

/// Generic cycles-forwarding canister for attaching exact cycles and reading refunded cycles.
///
/// Input wire layout for `forward`:
/// `[cycles: u128 LE (16B)] [callee_len: u8 (1B)] [callee] [method_len: u8 (1B)] [method] [arg...]`
///
/// Reply wire layout:
/// `[refunded_cycles: u128 LE (16B)] [reply_bytes...]`
const CYCLES_FORWARDER_WAT: &str = r#"
(module
  (import "ic0" "msg_arg_data_size" (func $arg_size (result i32)))
  (import "ic0" "msg_arg_data_copy" (func $arg_copy (param i32 i32 i32)))
  (import "ic0" "msg_reply_data_append" (func $reply_append (param i32 i32)))
  (import "ic0" "msg_reply" (func $reply))
  (import "ic0" "msg_reject" (func $reject (param i32 i32)))
  (import "ic0" "msg_reject_msg_size" (func $reject_msg_size (result i32)))
  (import "ic0" "msg_reject_msg_copy" (func $reject_msg_copy (param i32 i32 i32)))
  (import "ic0" "msg_cycles_refunded128" (func $cycles_refunded128 (param i32)))
  (import "ic0" "call_new"
    (func $call_new (param i32 i32 i32 i32 i32 i32 i32 i32)))
  (import "ic0" "call_data_append" (func $call_data_append (param i32 i32)))
  (import "ic0" "call_cycles_add128" (func $call_cycles_add128 (param i64 i64)))
  (import "ic0" "call_perform" (func $call_perform (result i32)))
  (memory 64)
  (data (i32.const 0) "call_perform")
  (table 2 funcref)
  (elem (i32.const 0) func $on_reply $on_reject)
  (func $on_reply (param $env i32)
    (local $n i32)
    (call $cycles_refunded128 (i32.const 16))
    (call $reply_append (i32.const 16) (i32.const 16))
    (local.set $n (call $arg_size))
    (call $arg_copy (i32.const 64) (i32.const 0) (local.get $n))
    (call $reply_append (i32.const 64) (local.get $n))
    (call $reply))
  (func $on_reject (param $env i32)
    (local $n i32)
    (local.set $n (call $reject_msg_size))
    (call $reject_msg_copy (i32.const 64) (i32.const 0) (local.get $n))
    (call $reject (i32.const 64) (local.get $n)))
  (func $forward
    (local $total i32)
    (local $callee_len i32)
    (local $method_len_off i32)
    (local $method_len i32)
    (local $method_off i32)
    (local $arg_off i32)
    (local $arg_len i32)
    (local.set $total (call $arg_size))
    (call $arg_copy (i32.const 64) (i32.const 0) (local.get $total))
    (local.set $callee_len (i32.load8_u (i32.const 80)))
    (local.set $method_len_off (i32.add (i32.const 81) (local.get $callee_len)))
    (local.set $method_len (i32.load8_u (local.get $method_len_off)))
    (local.set $method_off (i32.add (local.get $method_len_off) (i32.const 1)))
    (local.set $arg_off (i32.add (local.get $method_off) (local.get $method_len)))
    (local.set $arg_len (i32.sub (i32.add (i32.const 64) (local.get $total)) (local.get $arg_off)))
    (call $call_new
      (i32.const 81) (local.get $callee_len)
      (local.get $method_off) (local.get $method_len)
      (i32.const 0) (i32.const 0)
      (i32.const 1) (i32.const 0))
    (call $call_cycles_add128
      (i64.load (i32.const 72))
      (i64.load (i32.const 64)))
    (call $call_data_append (local.get $arg_off) (local.get $arg_len))
    (if (call $call_perform)
      (then (call $reject (i32.const 0) (i32.const 12)))))
  (export "canister_update forward" (func $forward)))
"#;

// Real Bitcoin mainnet block 981,133 coinbase tx, MerkleBlock proof, and 6 extending headers
// (981,134..=981,139) exceeding `FINALITY_TARGET_BITS = 0x1650_7000`.
const BTC_MAINNET_HEIGHT: u64 = 981_133;
const BTC_MAINNET_COINBASE: &str = "010000000001010000000000000000000000000000000000000000000000000000000000000000ffffffff4f038df80e082f5669614254432f2cfabe6d6df9efa4af1ff31dd53120cdab5ea78a63edf4535773508e829ca371eb01556ab31000000000000000100d9fc11b556a86985d9119770000000000000000feffffff040921e212000000001976a914fb37342f6275b13936799def06f2eb4c0f20151588ac00000000000000002f6a2d434f52450164db24a662e20bbdf72d1cc6e973dbb2d12897d56a931d9de30a5f313a566775a135cf47d40c0ccd00000000000000002b6a2952534b424c4f434b3a49a2b2d4423b7edd5b7ff0e32fce595748085128b57fd619dc3bc31c009139590000000000000000266a24aa21a9ed81dab54e800f9b2bb91029812db113d30e5b20a7db4dc239d2273e622299797a012000000000000000000000000000000000000000000000000000000000000000008cf80e00";
const BTC_MAINNET_PROOF: &str = "00e02225f2379a5e52f7d133253b3125dc02c04128f1d3eee68f00000000000000000000027a34440d4beebefffbffe08f8ba0f815c22441287a04578f7a7069a210ab6fd7032a6b0917021701d9710a090e00000d8ff775ee7bbf348f95a2ebfa8b5ec2087e955e9c91de307fba5f3cd63c1357eae2608ce45e1e9fa4c4b3b3911b639ced12bf764c63b5647e4ae10f6e413faa08a9ceb8d5ef3cdcb44265774bda04df443e3ed8b46aae205d9bcb39b1243bacbdfbc9d5c789407ae8991b4293fd53daaabb0b897b3d5595cd3b8e983ee373a134cbc14fb0e51e13b78976e14285e726987cf05907983e0b689967c3b2e247ef2e73178268d6993e5319c0c90574c6b745d55f1aa95d055b0f88107b35de0918512c44b7e7a8b2a833ee579c3f602297aecf77548eaee11973db6f176decb66f5ce3ee86aeabba5daeb7122a498488ae8a0f370b05de40a710200f4c7066c29f296648081ef9b7b4abd1fed5eea408b7567fb2f3edd7549ad38eab62700e339dab03182735a762259a1199764a2f7b64e9601afde51dfaf9deb932395a9a78dc0861f22c3e6edb1215b083c8b4fd8542f3c6c31ea0408628b2b6a19aa83d7a64aa02871c2bf0460ac075d094d7d3815e452923016770229527851c716f1ffe2952cf44996e0dd28a010c3a451bca657ec0b7784a88335433057267cd2c6e6c7ed304ff1f0000";
const BTC_MAINNET_HEADERS: [&str; 6] = [
    "002002200b419d560e16ccf42720ac6fe48ca1dd6b56d47b5f0f02000000000000000000b7bf89831d7f84362026baf9068cda04bf71fc77dd366a0f74c6c23f1386938926072a6b0917021725b98fcb",
    "00004b27b268f5e5c39ae9163e4ca7378706c5e0708bfd3373d80000000000000000000039c292c585c31404944b0a1a69e38a3b7022573a82b565a2a3e15f870e2a29d242072a6b09170217901dcdcc",
    "000014273f97e591c2f8803cc2710e04e196d903e71d54d48057000000000000000000008c27ed024eb2991d90758d1ab3516530e4db3d8adeb0dd70a2ef056905c509f36d0d2a6b09170217199e05b7",
    "0000002010293377d5dd428c6df49b9c5e0661132377fc74a88701000000000000000000b012b936004370860bb610a668769bd5119d09c6267e15d24aeb89ca34d2e57a6e132a6b09170217aed67a8b",
    "00800020bc50149541106bef1524b61794ef0870690a8fd634f40000000000000000000043103701073c0cdc5a8171a270edf859ec5629d271a5f326a5c3360fde712f2690122a6b091702177443736d",
    "0020032b05ed0d575bf6d484fcdc6692bf8a6165a3b1f091c5b701000000000000000000125e7e5d577b0b180d4c7755d4f36c23957b1aa7ef19ba502119759e17e625e6f4152a6b0917021752d4142d",
];

// Real Litecoin mainnet block 3,206,445 coinbase tx, MerkleBlock proof, and 5 extending headers
// matching `finality_litecoin/src/verify.rs`.
const LTC_MAINNET_HEIGHT: u64 = 3_206_445;
const LTC_MAINNET_COINBASE: &str = "010000000001010000000000000000000000000000000000000000000000000000000000000000ffffffff55032ded30040f45e96a0afabe6d6d6349b435103ce020ba8722e963bac11ed10754c6936b47840b18b643368568b700010000000000004000000064eaa80700001900122f4d696e696e672d44757463682f2d505053000000000278294d25000000001976a91466b4153493a3034dd256ef416ac7ed2c1b1b310d88ac0000000000000000266a24aa21a9ed864e2eaa421bd2cbd7338194d62c543e8f20803fcac6d6e757aeeb43b71bf1fe0120000000000000000000000000000000000000000000000000000000000000000000000000";
const LTC_MAINNET_PROOF: &str = "0000002039fe22eef67c0e29bde27d8dbf0afba0bcd9900b4a1ddb441ba1d6b020ffaa5162eddf3ff97974dc1882f455b3cd9077656e856f08be1b1456c6e5eb364c29610e45e96a458d2b1941805c8b3a0100000a6713d306f9d3132cb89c0fcbcbaca39b91627bdeed961545f44867c42d4c9625c72886a930e194ae7bcdf132bcca0d8af068135dd6c9bf7883a50a80101f1df0ee8fdf5a7ed581b425ff8ec945bbb6e8945dfc3f09ff2064010bbe9a8c3756790deae9bfc0e5d0373016e2c694a66a5e191f8cbe4c89d8a88f8ea3e994493b2b358ff133f0ea832f8b0623cc1f07cbc2617fa795a52e6348a1416de8d55bf7ceefc565cd2ac904f928991cd4805d8d080bb3d96caac5f52898c97f2bb2757a947d00d459b71356e32aadb6e2f14bb175cf5bfd0e8a1a0809d87fe652d0954fa2ecd493ad85ec2599d654229e7079b666552d2ce89400ac47177ec9d7bc5e271a51362416d446aee5561e1120bfb28dd2481467ed56f8c960afa2a8c1aefe1db3d453cb1a480cb369ce4017b6eb6dc675a6aa949c783e152e1b3ecf7584a6d22e03ff0300";
const LTC_MAINNET_HEADERS: [&str; 5] = [
    "00000020f450b58e22dc899c9030a66ca44b627dd203e0d23b193d673a80a85ed036dad77efe307501967aeb5aea286aeeb00b8d8d89f1b8a36458a08eaf6a0cf2bac9283045e96a458d2b19036ea7aa",
    "000000204162d1fe537c2bd821535761fd3ae3dc85246a2723ec784f05cd3d186ec002903e298a235061e835b125516464e78d6a593c0b4c3546290b9ee9767eb314ce50d945e96a458d2b19cba101c0",
    "000000208f5c8e92094b41276552e2132c073064a2a3ed3c6ecd2b18334d9b437270f209f6333a4807c217959e3c4208d3ddbcf33f1da127e6c098b877999171fda21a677b46e96a458d2b1942f776aa",
    "00000020c3684ad146d848b920a72907ac5340c08437699fbbb7fed304c779b15cf10bb6c28a72f106eb9179ed80550f54bcefcf7016f00641b0dee2c9a87be90c4c6fe70f47e96a458d2b1952708398",
    "0000002069dbadebb2dbae1adc07655e866fe56175f518009287fb1609b47bfee42d8c06a50e1b04b42f164bc756babad5e67017e7cde72f9c06a5c582105fa6f374582c5247e96a458d2b192802ad2c",
];

// Official Cardano mainnet Mithril genesis certificate (epoch 539).
const CARDANO_GENESIS_CERTIFICATE: &str =
    include_str!("../../../finality_cardano/testdata/genesis-certificate.json");
const CARDANO_GENESIS_HASH: &str =
    "25acfcfe76db231ca9fb394937e9ebde07ba3608cffd51e3a164413bb83bf641";

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
struct InitArgs {
    vetkd_key_name: Option<String>,
}

#[derive(CandidType, Deserialize, Clone, Debug)]
struct PowFinalityProof {
    tx: Vec<u8>,
    coinbase_tx: Vec<u8>,
    coinbase_proof: Vec<u8>,
    tx_proof: Vec<u8>,
    headers: Vec<Vec<u8>>,
}

#[derive(CandidType, Deserialize, Clone, Debug)]
struct PowFinalityCert {
    block_height: u64,
    signature: Vec<u8>,
}

#[derive(CandidType, Deserialize, Clone, Debug)]
struct CardanoFinalityProof {
    tx: Vec<u8>,
    certificates: Vec<String>,
    transactions_proof: String,
}

#[derive(CandidType, Deserialize, Clone, Debug)]
struct CardanoFinalityCert {
    tx_body_hash: Vec<u8>,
    signature: Vec<u8>,
}

#[derive(CandidType, Deserialize, Clone, Debug)]
struct EthDeployConfig {
    beacon_api: String,
    execution_api: String,
    charms: Vec<u8>,
    implementation: Vec<u8>,
    proxy_code_hash: Vec<u8>,
    beam_source_slot: u64,
    ws_period_epochs: u64,
    vetkd_key_name: Option<String>,
}

#[derive(CandidType, Deserialize, Clone, Debug)]
struct EthStorageProofArg {
    key: Vec<u8>,
    proof: Vec<Vec<u8>>,
}

#[derive(CandidType, Deserialize, Clone, Debug)]
struct EthCertifyProofs {
    updates: Vec<Vec<u8>>,
    finality: Vec<u8>,
    account_proof: Vec<Vec<u8>>,
    storage_proofs: Vec<EthStorageProofArg>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FinalityCanister {
    Bitcoin,
    Litecoin,
    Cardano,
    Ethereum,
}

impl FinalityCanister {
    const ALL: [Self; 4] = [Self::Bitcoin, Self::Litecoin, Self::Cardano, Self::Ethereum];

    fn pkg_name(self) -> &'static str {
        match self {
            Self::Bitcoin => "finality_bitcoin",
            Self::Litecoin => "finality_litecoin",
            Self::Cardano => "finality_cardano",
            Self::Ethereum => "scrolls_ethereum",
        }
    }

    fn env_var(self) -> &'static str {
        match self {
            Self::Bitcoin => "FINALITY_BITCOIN_WASM",
            Self::Litecoin => "FINALITY_LITECOIN_WASM",
            Self::Cardano => "FINALITY_CARDANO_WASM",
            Self::Ethereum => "SCROLLS_ETHEREUM_WASM",
        }
    }

    fn wasm(self) -> &'static [u8] {
        static BTC: OnceLock<Vec<u8>> = OnceLock::new();
        static LTC: OnceLock<Vec<u8>> = OnceLock::new();
        static ADA: OnceLock<Vec<u8>> = OnceLock::new();
        static ETH: OnceLock<Vec<u8>> = OnceLock::new();
        let slot = match self {
            Self::Bitcoin => &BTC,
            Self::Litecoin => &LTC,
            Self::Cardano => &ADA,
            Self::Ethereum => &ETH,
        };
        slot.get_or_init(|| load_or_build_wasm(self.env_var(), self.pkg_name()))
    }

    fn init_arg(self, vetkd_key_name: &str) -> Vec<u8> {
        match self {
            Self::Bitcoin | Self::Litecoin | Self::Cardano => encode_one(Some(InitArgs {
                vetkd_key_name: Some(vetkd_key_name.to_string()),
            }))
            .expect("encode InitArgs"),
            Self::Ethereum => {
                encode_one(eth_fixture::deploy_config(Some(vetkd_key_name.to_string())))
                    .expect("encode EthDeployConfig")
            }
        }
    }

    fn upgrade_arg(self) -> Vec<u8> {
        match self {
            Self::Bitcoin | Self::Litecoin | Self::Cardano => {
                encode_one(None::<InitArgs>).expect("encode empty InitArgs")
            }
            Self::Ethereum => {
                encode_one(None::<EthDeployConfig>).expect("encode empty EthDeployConfig")
            }
        }
    }
}

fn principal(tag: u8) -> Principal {
    Principal::from_slice(&[tag; 29])
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(4)
        .expect("pocket-tests lives four levels below repo root")
        .to_path_buf()
}

fn load_or_build_wasm(env_var: &str, pkg: &str) -> Vec<u8> {
    if let Ok(raw) = std::env::var(env_var) {
        let candidate = PathBuf::from(&raw);
        let path = if candidate.is_absolute() || candidate.exists() {
            candidate
        } else {
            repo_root().join(candidate)
        };
        return std::fs::read(&path)
            .unwrap_or_else(|e| panic!("failed to read {env_var}={raw}: {e}"));
    }

    let scrolls_dir = repo_root().join("scrolls");
    let wasm_path = scrolls_dir
        .join("target/wasm32-unknown-unknown/release")
        .join(format!("{pkg}.wasm"));
    if wasm_path.exists() {
        return std::fs::read(&wasm_path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", wasm_path.display()));
    }

    let status = Command::new("cargo")
        .args([
            "build",
            "--target",
            "wasm32-unknown-unknown",
            "--release",
            "--manifest-path",
        ])
        .arg(scrolls_dir.join("Cargo.toml"))
        .args(["-p", pkg, "--locked"])
        .status()
        .unwrap_or_else(|e| panic!("failed to invoke cargo build for {pkg}: {e}"));
    assert!(
        status.success(),
        "cargo build for {pkg} failed with {status}"
    );
    std::fs::read(&wasm_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", wasm_path.display()))
}

fn build_cardano_test_override_wasm(genesis_vk_hex: &str) -> Vec<u8> {
    if let Ok(raw) = std::env::var("FINALITY_CARDANO_TEST_WASM") {
        let candidate = PathBuf::from(&raw);
        let path = if candidate.is_absolute() || candidate.exists() {
            candidate
        } else {
            repo_root().join(candidate)
        };
        return std::fs::read(&path)
            .unwrap_or_else(|e| panic!("failed to read FINALITY_CARDANO_TEST_WASM={raw}: {e}"));
    }

    let scrolls_dir = repo_root().join("scrolls");
    let target_dir = scrolls_dir.join("target/pocket-cardano-test-overrides");
    let status = Command::new("cargo")
        .args([
            "build",
            "--target",
            "wasm32-unknown-unknown",
            "--release",
            "--manifest-path",
        ])
        .arg(scrolls_dir.join("Cargo.toml"))
        .args([
            "-p",
            "finality_cardano",
            "--features",
            "test-overrides",
            "--locked",
            "--target-dir",
        ])
        .arg(&target_dir)
        .env("FINALITY_CARDANO_TEST_GENESIS_VK", genesis_vk_hex)
        .status()
        .expect("failed to invoke cargo build for finality_cardano test-overrides");
    assert!(
        status.success(),
        "cargo build for finality_cardano --features test-overrides failed with {status}"
    );
    let wasm_path = target_dir.join("wasm32-unknown-unknown/release/finality_cardano.wasm");
    std::fs::read(&wasm_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", wasm_path.display()))
}

#[derive(serde::Deserialize)]
struct CardanoCertifyFixture {
    genesis_vk: String,
    tx_hex: String,
    tx_body_hash: String,
    certificates: Vec<String>,
    transactions_proof: String,
}

fn cardano_certify_fixture() -> CardanoCertifyFixture {
    serde_json::from_str(include_str!("../testdata/cardano_certify_fixture.json"))
        .expect("valid cardano_certify_fixture.json")
}

fn cycles_forwarder_wasm() -> &'static [u8] {
    static WASM: OnceLock<Vec<u8>> = OnceLock::new();
    WASM.get_or_init(|| {
        wat::parse_str(CYCLES_FORWARDER_WAT).expect("CYCLES_FORWARDER_WAT compiles")
    })
}

fn from_hex(s: &str) -> Vec<u8> {
    hex::decode(s).expect("valid hex fixture")
}

fn bitcoin_mainnet_proof() -> (Transaction, PowFinalityProof) {
    let tx: Transaction = deserialize_hex(BTC_MAINNET_COINBASE).expect("valid bitcoin coinbase");
    let proof = PowFinalityProof {
        tx: from_hex(BTC_MAINNET_COINBASE),
        coinbase_tx: from_hex(BTC_MAINNET_COINBASE),
        coinbase_proof: from_hex(BTC_MAINNET_PROOF),
        tx_proof: from_hex(BTC_MAINNET_PROOF),
        headers: BTC_MAINNET_HEADERS.iter().map(|h| from_hex(h)).collect(),
    };
    (tx, proof)
}

fn litecoin_mainnet_proof() -> (Transaction, PowFinalityProof) {
    let tx: Transaction = deserialize_hex(LTC_MAINNET_COINBASE).expect("valid litecoin coinbase");
    let proof = PowFinalityProof {
        tx: from_hex(LTC_MAINNET_COINBASE),
        coinbase_tx: from_hex(LTC_MAINNET_COINBASE),
        coinbase_proof: from_hex(LTC_MAINNET_PROOF),
        tx_proof: from_hex(LTC_MAINNET_PROOF),
        headers: LTC_MAINNET_HEADERS.iter().map(|h| from_hex(h)).collect(),
    };
    (tx, proof)
}

fn cardano_minimal_proof(certificates: Vec<String>) -> CardanoFinalityProof {
    CardanoFinalityProof {
        tx: from_hex("84a3008001800200a0f5f6"),
        certificates,
        transactions_proof: "{}".to_string(),
    }
}

struct TestEnv {
    pic: PocketIc,
    subnet: Principal,
    forwarder_id: Principal,
    controller: Principal,
    stranger: Principal,
}

impl TestEnv {
    fn new() -> Self {
        let pic = PocketIcBuilder::new()
            .with_nns_subnet()
            .with_test_threshold_keys_subnet()
            .with_application_subnet()
            .build();
        let subnet = pic.topology().get_app_subnets()[0];
        let controller = principal(0xc0);
        let stranger = principal(0x55);

        let forwarder_id = pic.create_canister_on_subnet(Some(controller), None, subnet);
        pic.add_cycles(forwarder_id, INITIAL_CANISTER_CYCLES);
        pic.install_canister(
            forwarder_id,
            cycles_forwarder_wasm().to_vec(),
            Vec::new(),
            Some(controller),
        );

        Self {
            pic,
            subnet,
            forwarder_id,
            controller,
            stranger,
        }
    }

    fn install(&self, kind: FinalityCanister) -> Principal {
        self.install_wasm(kind.wasm(), kind.init_arg(VETKD_KEY_NAME))
    }

    fn install_wasm(&self, wasm: &[u8], init_arg: Vec<u8>) -> Principal {
        let id = self
            .pic
            .create_canister_on_subnet(Some(self.controller), None, self.subnet);
        self.pic.add_cycles(id, INITIAL_CANISTER_CYCLES);
        self.pic
            .install_canister(id, wasm.to_vec(), init_arg, Some(self.controller));
        id
    }

    fn upgrade(&self, id: Principal, kind: FinalityCanister) {
        self.upgrade_wasm(id, kind.wasm(), kind.upgrade_arg());
    }

    fn upgrade_wasm(&self, id: Principal, wasm: &[u8], upgrade_arg: Vec<u8>) {
        self.pic
            .upgrade_canister(id, wasm.to_vec(), upgrade_arg, Some(self.controller))
            .expect("upgrade_canister succeeds");
    }

    fn reinstall(&self, id: Principal, kind: FinalityCanister) {
        self.pic
            .reinstall_canister(
                id,
                kind.wasm().to_vec(),
                kind.init_arg(VETKD_KEY_NAME),
                Some(self.controller),
            )
            .expect("reinstall_canister succeeds");
    }

    fn provisioning_key(&self, id: Principal, sender: Principal) -> Result<Vec<u8>, HedgeError> {
        let (res,): (Result<ByteBuf, HedgeError>,) =
            update_candid_as(&self.pic, id, sender, "provisioning_key", ())
                .expect("provisioning_key update is not rejected");
        res.map(ByteBuf::into_vec)
    }

    fn provision(
        &self,
        id: Principal,
        sender: Principal,
        sealed: Vec<u8>,
    ) -> Result<HedgeStatus, HedgeError> {
        let (res,): (Result<HedgeStatus, HedgeError>,) =
            update_candid_as(&self.pic, id, sender, "provision", (ByteBuf::from(sealed),))
                .expect("provision update is not rejected");
        res
    }

    fn hedge_status(&self, id: Principal, sender: Principal) -> Result<HedgeStatus, HedgeError> {
        let (res,): (Result<HedgeStatus, HedgeError>,) =
            update_candid_as(&self.pic, id, sender, "hedge_status", ())
                .expect("hedge_status update is not rejected");
        res
    }

    fn provision_secret(
        &self,
        id: Principal,
        secret: &[u8; 32],
        rng_seed: [u8; 32],
    ) -> HedgeStatus {
        let pk = self
            .provisioning_key(id, self.controller)
            .expect("controller fetches provisioning_key");
        assert_eq!(pk.len(), PROVISION_PUBLIC_KEY_LEN);
        let mut rng = ChaCha20Rng::from_seed(rng_seed);
        let sealed =
            seal_provision(&pk, id.as_slice(), secret, &mut rng).expect("seal_provision succeeds");
        assert_eq!(sealed.len(), PROVISION_CIPHERTEXT_LEN);
        self.provision(id, self.controller, sealed)
            .expect("provision succeeds")
    }

    fn query_public_key(
        &self,
        id: Principal,
        kind: FinalityCanister,
        sender: Principal,
    ) -> Result<Vec<u8>, String> {
        match kind {
            FinalityCanister::Bitcoin | FinalityCanister::Litecoin | FinalityCanister::Cardano => {
                let (res,): (Result<String, String>,) =
                    query_candid_as(&self.pic, id, sender, "vkey", ())
                        .expect("vkey query is not rejected");
                res.map(|hex_pk| {
                    let bytes = hex::decode(&hex_pk).expect("vkey returns valid hex");
                    assert_eq!(bytes.len(), PUBLIC_KEY_LEN);
                    bytes
                })
            }
            FinalityCanister::Ethereum => {
                match query_candid_as::<(), (Vec<u8>,)>(
                    &self.pic,
                    id,
                    sender,
                    "finality_public_key",
                    (),
                ) {
                    Ok((pk,)) => {
                        assert_eq!(pk.len(), PUBLIC_KEY_LEN);
                        Ok(pk)
                    }
                    Err(reject) => Err(reject.reject_message),
                }
            }
        }
    }

    fn forward_with_cycles<R>(
        &self,
        callee: Principal,
        method: &str,
        candid_arg: Vec<u8>,
        cycles: u128,
    ) -> (R, u128)
    where
        R: CandidType + for<'de> Deserialize<'de>,
    {
        let callee_bytes = callee.as_slice();
        let method_bytes = method.as_bytes();
        let mut raw = Vec::with_capacity(
            16 + 1 + callee_bytes.len() + 1 + method_bytes.len() + candid_arg.len(),
        );
        raw.extend_from_slice(&cycles.to_le_bytes());
        raw.push(u8::try_from(callee_bytes.len()).expect("principal fits in u8"));
        raw.extend_from_slice(callee_bytes);
        raw.push(u8::try_from(method_bytes.len()).expect("method fits in u8"));
        raw.extend_from_slice(method_bytes);
        raw.extend_from_slice(&candid_arg);

        let reply = self
            .pic
            .update_call(self.forwarder_id, self.stranger, "forward", raw)
            .unwrap_or_else(|e| panic!("forward({method}) rejected: {e:?}"));
        assert!(
            reply.len() >= 16,
            "forward({method}) reply too short ({} bytes)",
            reply.len()
        );
        let refunded = u128::from_le_bytes(reply[..16].try_into().unwrap());
        let decoded: R = decode_one(&reply[16..])
            .unwrap_or_else(|e| panic!("decode forward({method}) reply: {e}"));
        (decoded, refunded)
    }

    fn certify_pow(
        &self,
        id: Principal,
        proof: &PowFinalityProof,
        cycles: u128,
    ) -> (Result<PowFinalityCert, String>, u128) {
        let arg = encode_one(proof).expect("encode PowFinalityProof");
        self.forward_with_cycles(id, "certify_final", arg, cycles)
    }

    fn certify_cardano(
        &self,
        id: Principal,
        proof: &CardanoFinalityProof,
        cycles: u128,
    ) -> (Result<CardanoFinalityCert, String>, u128) {
        let arg = encode_one(proof).expect("encode CardanoFinalityProof");
        self.forward_with_cycles(id, "certify_final", arg, cycles)
    }

    fn add_cardano_certificates(
        &self,
        id: Principal,
        certificates: Vec<String>,
        cycles: u128,
    ) -> (Result<(), String>, u128) {
        let arg = encode_one(certificates).expect("encode Vec<String>");
        self.forward_with_cycles(id, "add_certificates", arg, cycles)
    }

    fn cardano_is_verified(&self, id: Principal, certificate_hash: &str) -> bool {
        let (verified,): (bool,) = query_candid_as(
            &self.pic,
            id,
            self.stranger,
            "is_verified",
            (certificate_hash.to_string(),),
        )
        .expect("is_verified query succeeds");
        verified
    }

    fn eth_reset_checkpoint(&self, id: Principal, bootstrap: Vec<u8>) {
        let (res,): (Result<(), String>,) = update_candid_as(
            &self.pic,
            id,
            self.controller,
            "reset_checkpoint",
            (bootstrap,),
        )
        .expect("reset_checkpoint update is not rejected");
        res.expect("reset_checkpoint succeeds");
    }

    fn certify_ethereum(
        &self,
        id: Principal,
        eth_tx_id: [u8; 32],
        proofs: Option<EthCertifyProofs>,
        cycles: u128,
    ) -> (Result<Vec<u8>, String>, u128) {
        let arg = encode_args((eth_tx_id.to_vec(), proofs)).expect("encode eth certify_final args");
        self.forward_with_cycles(id, "certify_final", arg, cycles)
    }

    fn set_unix_time_secs(&self, secs: u64) {
        let target = Time::from_nanos_since_unix_epoch(secs.saturating_mul(1_000_000_000));
        assert!(
            target >= self.pic.get_time(),
            "PocketIC clock must advance monotonically"
        );
        self.pic.set_time(target);
    }
}

/// Deterministic Electra light-client bootstrap, finality update, and MPT storage-proof builder
/// matching `scrolls_ethereum`'s consensus and trie verifier.
mod eth_fixture {
    use super::*;

    pub const CHAIN_ID: u64 = 1;
    pub const GENESIS_TIME: u64 = 1_606_824_023;
    pub const FULU_START_SLOT: u64 = 13_164_544;
    pub const PERIOD_SLOTS: u64 = 8_192;
    pub const CHARMS_ADDR: [u8; 20] = [0x11; 20];
    pub const IMPL_ADDR: [u8; 20] = [0x33; 20];
    pub const PROXY_CODE_HASH: [u8; 32] = [0x44; 32];
    pub const BEAM_SOURCE_SLOT: u64 = 7;
    pub const WS_PERIOD_EPOCHS: u64 = 3532;
    const COMMITTEE_SK: u64 = 1;
    const GENESIS_ROOT: B256 =
        b256!("4b363db94e286120d76eb905340fdd4e54bfe9f06bf33ff6cf5ad27f511bfe95");
    const DST: &[u8] = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";
    const ERC1967_SLOT: [u8; 32] = [
        0x36, 0x08, 0x94, 0xa1, 0x3b, 0xa1, 0xa3, 0x21, 0x06, 0x67, 0xc8, 0x28, 0x49, 0x2d, 0xb9,
        0x8d, 0xca, 0x3e, 0x20, 0x76, 0xcc, 0x37, 0x35, 0xa9, 0x20, 0xa3, 0xca, 0x50, 0x5d, 0x38,
        0x2b, 0xbc,
    ];
    const EVEN_LEAF_HEX_PREFIX: u8 = 0x20;

    type Committee = SyncCommittee<MainnetConsensusSpec>;
    type Aggregate = SyncAggregate<MainnetConsensusSpec>;

    pub fn deploy_config(vetkd_key_name: Option<String>) -> EthDeployConfig {
        EthDeployConfig {
            beacon_api: "https://beacon.example".into(),
            execution_api: "https://execution.example".into(),
            charms: CHARMS_ADDR.to_vec(),
            implementation: IMPL_ADDR.to_vec(),
            proxy_code_hash: PROXY_CODE_HASH.to_vec(),
            beam_source_slot: BEAM_SOURCE_SLOT,
            ws_period_epochs: WS_PERIOD_EPOCHS,
            vetkd_key_name,
        }
    }

    pub fn slot_unix_secs(slot: u64) -> u64 {
        GENESIS_TIME + slot * 12
    }

    /// Picks a period-aligned Electra/Fulu bootstrap slot safely ahead of `pic`'s current clock.
    pub fn aligned_bootstrap_slot(pic: &PocketIc) -> u64 {
        let now_secs = pic.get_time().as_nanos_since_unix_epoch() / 1_000_000_000;
        let current_slot = now_secs.saturating_sub(GENESIS_TIME) / 12;
        let min_slot = current_slot.max(FULU_START_SLOT) + 64;
        min_slot.div_ceil(PERIOD_SLOTS) * PERIOD_SLOTS
    }

    pub fn bootstrap_bytes(bootstrap_slot: u64) -> Vec<u8> {
        let committee = committee(COMMITTEE_SK);
        let dummy = execution_payload(B256::ZERO, 1, B256::ZERO);
        let (bootstrap_root, current_branch) = committee_root(&committee, 22);
        let (_, bootstrap_header_bytes) = light_header(bootstrap_slot, bootstrap_root, &dummy);
        encode_bootstrap(&bootstrap_header_bytes, &committee, &current_branch)
    }

    pub fn certify_proofs(
        fin_slot: u64,
        eth_tx_id: &[u8; 32],
        beam_block: u64,
        finalized_block_number: u64,
    ) -> (u64, EthCertifyProofs) {
        let (state_root, account_proof, storage_proofs) = exec_proofs(eth_tx_id, beam_block);
        let dummy = execution_payload(B256::ZERO, 1, B256::ZERO);
        let execution =
            execution_payload(state_root, finalized_block_number, B256::from([0xab; 32]));
        let (fin_beacon, fin_bytes) = light_header(fin_slot, B256::ZERO, &execution);
        let (fin_state_root, finality_branch) = finality_root(&fin_beacon);
        let attested_slot = fin_slot + 1;
        let signature_slot = fin_slot + 2;
        let (attested, attested_bytes) = light_header(attested_slot, fin_state_root, &dummy);
        let aggregate = aggregate_for(&attested, signature_slot, COMMITTEE_SK);
        let finality = encode_finality(
            &attested_bytes,
            &fin_bytes,
            &finality_branch,
            &aggregate,
            signature_slot,
        );
        (
            signature_slot,
            EthCertifyProofs {
                updates: Vec::new(),
                finality,
                account_proof,
                storage_proofs,
            },
        )
    }

    fn mapping_key(key: &[u8; 32], slot: u64) -> [u8; 32] {
        let mut preimage = [0u8; 64];
        preimage[..32].copy_from_slice(key);
        preimage[32..].copy_from_slice(&U256::from(slot).to_be_bytes::<32>());
        keccak256(preimage).0
    }

    fn exec_proofs(
        eth_tx_id: &[u8; 32],
        beam_block: u64,
    ) -> (B256, Vec<Vec<u8>>, Vec<EthStorageProofArg>) {
        let beam_key = mapping_key(eth_tx_id, BEAM_SOURCE_SLOT);
        let beam_path = Nibbles::unpack(keccak256(beam_key));
        let impl_path = Nibbles::unpack(keccak256(ERC1967_SLOT));
        let beam_value = rlp_uint(&U256::from(beam_block).to_be_bytes::<32>());
        let impl_value = rlp_uint(&address_word(&IMPL_ADDR));
        let mut leaves = [(beam_path, beam_value), (impl_path, impl_value)];
        if leaves[0].0 > leaves[1].0 {
            leaves.swap(0, 1);
        }
        let retainer = ProofRetainer::new(vec![leaves[0].0, leaves[1].0]);
        let mut builder = HashBuilder::default().with_proof_retainer(retainer);
        for (path, value) in &leaves {
            builder.add_leaf(*path, value);
        }
        let storage_root = builder.root();
        let nodes = builder.take_proof_nodes();
        let account = TrieAccount {
            nonce: 1,
            balance: U256::ZERO,
            storage_root,
            code_hash: B256::from(PROXY_CODE_HASH),
        };
        let (state_root, account_proof) =
            leaf_proof(&keccak256(CHARMS_ADDR).0, &alloy_rlp::encode(account));
        let storage_proofs = vec![
            EthStorageProofArg {
                key: beam_key.to_vec(),
                proof: nodes
                    .matching_nodes_sorted(&beam_path)
                    .into_iter()
                    .map(|(_, node)| node.to_vec())
                    .collect(),
            },
            EthStorageProofArg {
                key: ERC1967_SLOT.to_vec(),
                proof: nodes
                    .matching_nodes_sorted(&impl_path)
                    .into_iter()
                    .map(|(_, node)| node.to_vec())
                    .collect(),
            },
        ];
        (state_root, account_proof, storage_proofs)
    }

    fn leaf_proof(key: &[u8; 32], value: &[u8]) -> (B256, Vec<Vec<u8>>) {
        let mut path = Vec::with_capacity(33);
        path.push(EVEN_LEAF_HEX_PREFIX);
        path.extend_from_slice(key);
        let node = rlp_pair(&path, value);
        (keccak256(&node), vec![node])
    }

    fn rlp_pair(left: &[u8], right: &[u8]) -> Vec<u8> {
        let mut payload = Vec::new();
        left.encode(&mut payload);
        right.encode(&mut payload);
        let mut out = Vec::new();
        RlpHeader {
            list: true,
            payload_length: payload.len(),
        }
        .encode(&mut out);
        out.extend(payload);
        out
    }

    fn rlp_uint(word: &[u8]) -> Vec<u8> {
        let start = word.iter().position(|b| *b != 0).unwrap_or(word.len());
        alloy_rlp::encode(&word[start..])
    }

    fn address_word(address: &[u8; 20]) -> [u8; 32] {
        let mut word = [0u8; 32];
        word[12..].copy_from_slice(address);
        word
    }

    fn committee(sk: u64) -> Committee {
        let pubkey = pubkey_multiple(sk, 1);
        Committee {
            pubkeys: FixedVector::new(vec![pubkey; 512]).unwrap(),
            aggregate_pubkey: pubkey_multiple(sk, 512),
        }
    }

    fn pubkey_multiple(sk: u64, copies: u64) -> PublicKey {
        let point = G1Projective::generator() * (Scalar::from(sk) * Scalar::from(copies));
        PublicKey::from_ssz_bytes(&G1Affine::from(point).to_compressed()).unwrap()
    }

    fn aggregate_for(header: &BeaconBlockHeader, signature_slot: u64, sk: u64) -> Aggregate {
        Aggregate {
            sync_committee_bits: quorum_bits(),
            sync_committee_signature: sign(header, signature_slot, sk),
        }
    }

    fn quorum_bits() -> BitVector<typenum::U512> {
        let mut bits = BitVector::<typenum::U512>::default();
        for i in 0..342 {
            bits.set(i, true).unwrap();
        }
        bits
    }

    fn sign(header: &BeaconBlockHeader, signature_slot: u64, sk: u64) -> Signature {
        let root = signing_root(header.tree_hash_root(), signature_slot);
        let message = <G2Projective as HashToCurve<ExpandMsgXmd<Sha256v9>>>::hash_to_curve(
            root.as_slice(),
            DST,
        );
        let sig = G2Affine::from(message * (Scalar::from(342u64) * Scalar::from(sk)));
        Signature::from_ssz_bytes(&sig.to_compressed()).unwrap()
    }

    fn signing_root(header_root: B256, signature_slot: u64) -> B256 {
        assert!(signature_slot > FULU_START_SLOT);
        let mut version = [0u8; 32];
        version[..4].copy_from_slice(&[6, 0, 0, 0]);
        let fork_data = sha256_pair(B256::from(version), GENESIS_ROOT);
        let mut domain = [0u8; 32];
        domain[0] = 7;
        domain[4..].copy_from_slice(&fork_data[..28]);
        sha256_pair(header_root, B256::from(domain))
    }

    fn execution_payload(state_root: B256, block_number: u64, block_hash: B256) -> Vec<u8> {
        ExecutionPayloadHeaderElectra {
            parent_hash: B256::ZERO,
            fee_recipient: Address::ZERO,
            state_root,
            receipts_root: B256::ZERO,
            logs_bloom: LogsBloom::default(),
            prev_randao: B256::ZERO,
            block_number,
            gas_limit: 0,
            gas_used: 0,
            timestamp: 0,
            extra_data: ByteList::default(),
            base_fee_per_gas: U256::ZERO,
            block_hash,
            transactions_root: B256::ZERO,
            withdrawals_root: B256::ZERO,
            blob_gas_used: 0,
            excess_blob_gas: 0,
        }
        .as_ssz_bytes()
    }

    fn execution_root(bytes: &[u8]) -> B256 {
        ExecutionPayloadHeader::from_ssz_bytes(bytes)
            .expect("execution payload")
            .tree_hash_root()
    }

    fn light_header(slot: u64, state_root: B256, execution: &[u8]) -> (BeaconBlockHeader, Vec<u8>) {
        let branch = vec![B256::ZERO; 4];
        let body_root = fold(execution_root(execution), 9, &branch);
        let beacon = BeaconBlockHeader {
            slot,
            proposer_index: 0,
            parent_root: B256::ZERO,
            state_root,
            body_root,
        };
        let bytes = pack(&[
            Part::Fixed(beacon.as_ssz_bytes()),
            Part::Variable(execution.to_vec()),
            Part::Fixed(words::<typenum::U4>(&branch).as_ssz_bytes()),
        ]);
        (beacon, bytes)
    }

    fn committee_root(committee: &Committee, index: usize) -> (B256, Vec<B256>) {
        let branch = vec![B256::ZERO; 6];
        let root = fold(committee.tree_hash_root(), index, &branch);
        (root, branch)
    }

    fn finality_root(beacon: &BeaconBlockHeader) -> (B256, Vec<B256>) {
        let mut branch = vec![B256::ZERO; 7];
        branch[0] = B256::from([1u8; 32]);
        let root = fold(beacon.tree_hash_root(), 41, &branch);
        (root, branch)
    }

    fn fold(leaf: B256, index: usize, branch: &[B256]) -> B256 {
        let mut derived = leaf;
        let mut hasher = Sha256::new();
        for (i, node) in branch.iter().enumerate() {
            if (index / 2usize.pow(i as u32)).is_multiple_of(2) {
                hasher.update(derived);
                hasher.update(node);
            } else {
                hasher.update(node);
                hasher.update(derived);
            }
            derived = B256::from_slice(&hasher.finalize_reset());
        }
        derived
    }

    fn sha256_pair(left: B256, right: B256) -> B256 {
        let mut hasher = Sha256::new();
        hasher.update(left);
        hasher.update(right);
        B256::from_slice(&hasher.finalize())
    }

    fn encode_bootstrap(header: &[u8], committee: &Committee, branch: &[B256]) -> Vec<u8> {
        pack(&[
            Part::Variable(header.to_vec()),
            Part::Fixed(committee.as_ssz_bytes()),
            Part::Fixed(words::<typenum::U6>(branch).as_ssz_bytes()),
        ])
    }

    fn encode_finality(
        attested: &[u8],
        finalized: &[u8],
        finality_branch: &[B256],
        aggregate: &Aggregate,
        signature_slot: u64,
    ) -> Vec<u8> {
        pack(&[
            Part::Variable(attested.to_vec()),
            Part::Variable(finalized.to_vec()),
            Part::Fixed(words::<typenum::U7>(finality_branch).as_ssz_bytes()),
            Part::Fixed(aggregate.as_ssz_bytes()),
            Part::Fixed(signature_slot.to_le_bytes().to_vec()),
        ])
    }

    fn words<N: Unsigned>(branch: &[B256]) -> FixedVector<B256, N> {
        FixedVector::new(branch.to_vec()).unwrap()
    }

    enum Part {
        Fixed(Vec<u8>),
        Variable(Vec<u8>),
    }

    fn pack(parts: &[Part]) -> Vec<u8> {
        let fixed_len: usize = parts
            .iter()
            .map(|part| match part {
                Part::Fixed(bytes) => bytes.len(),
                Part::Variable(_) => 4,
            })
            .sum();
        let mut head = Vec::<u8>::new();
        let mut tail = Vec::<u8>::new();
        let mut offset = fixed_len;
        for part in parts {
            match part {
                Part::Fixed(bytes) => head.extend(bytes),
                Part::Variable(bytes) => {
                    head.extend_from_slice(&(offset as u32).to_le_bytes());
                    offset += bytes.len();
                    tail.extend(bytes);
                }
            }
        }
        head.extend(tail);
        head
    }
}

#[test]
fn controller_only_access_control_on_all_four_canisters() {
    let env = TestEnv::new();
    let dummy_sealed = vec![0u8; PROVISION_CIPHERTEXT_LEN];

    for kind in FinalityCanister::ALL {
        let id = env.install(kind);

        for unauthorized in [Principal::anonymous(), env.stranger] {
            assert_eq!(
                env.provisioning_key(id, unauthorized),
                Err(HedgeError::Unauthorized),
                "{} must reject provisioning_key from {unauthorized}",
                kind.pkg_name()
            );
            assert_eq!(
                env.provision(id, unauthorized, dummy_sealed.clone()),
                Err(HedgeError::Unauthorized),
                "{} must reject provision from {unauthorized}",
                kind.pkg_name()
            );
            assert_eq!(
                env.hedge_status(id, unauthorized),
                Err(HedgeError::Unauthorized),
                "{} must reject hedge_status from {unauthorized}",
                kind.pkg_name()
            );
        }

        assert_eq!(
            env.hedge_status(id, env.controller),
            Ok(HedgeStatus {
                state: HedgeState::WaitingForProvisioningKey,
                check_value: None,
            }),
            "{} state must stay untouched after unauthorized calls",
            kind.pkg_name()
        );
    }
}

#[test]
fn unset_secret_refuses_vkey_and_certify_final_with_full_cycle_refund_on_all_four_canisters() {
    let env = TestEnv::new();
    let attached = 20_000_000_000u128;

    for kind in FinalityCanister::ALL {
        let id = env.install(kind);

        assert_eq!(
            env.hedge_status(id, env.controller),
            Ok(HedgeStatus {
                state: HedgeState::WaitingForProvisioningKey,
                check_value: None,
            })
        );

        let pk_err = env
            .query_public_key(id, kind, Principal::anonymous())
            .expect_err("unprovisioned canister must refuse public key query");
        assert!(
            pk_err.contains("not provisioned"),
            "{} unexpected public key error: {pk_err}",
            kind.pkg_name()
        );

        let (err, refunded) = match kind {
            FinalityCanister::Bitcoin => {
                let (_, proof) = bitcoin_mainnet_proof();
                let (res, refunded) = env.certify_pow(id, &proof, attached);
                (res.expect_err("unprovisioned btc must fail"), refunded)
            }
            FinalityCanister::Litecoin => {
                let (_, proof) = litecoin_mainnet_proof();
                let (res, refunded) = env.certify_pow(id, &proof, attached);
                (res.expect_err("unprovisioned ltc must fail"), refunded)
            }
            FinalityCanister::Cardano => {
                let proof = cardano_minimal_proof(Vec::new());
                let (res, refunded) = env.certify_cardano(id, &proof, attached);
                (res.expect_err("unprovisioned ada must fail"), refunded)
            }
            FinalityCanister::Ethereum => {
                let (res, refunded) = env.certify_ethereum(id, [0x22; 32], None, attached);
                (res.expect_err("unprovisioned eth must fail"), refunded)
            }
        };
        assert!(
            err.contains("not provisioned"),
            "{} unexpected certify_final error: {err}",
            kind.pkg_name()
        );
        assert_eq!(
            refunded,
            attached,
            "{} must refund 100% of attached cycles when unprovisioned",
            kind.pkg_name()
        );
    }
}

#[test]
fn provisioning_hpke_binding_write_once_and_free_vkey_on_all_four_canisters() {
    let env = TestEnv::new();
    let secret_a = [0x42u8; 32];
    let secret_b = [0x99u8; 32];
    let expected_cv = ByteBuf::from(check_value(&secret_a).to_vec());
    let mut distinct_pks = BTreeSet::new();

    for (idx, kind) in FinalityCanister::ALL.into_iter().enumerate() {
        let id = env.install(kind);

        let prov_pk = env
            .provisioning_key(id, env.controller)
            .expect("controller fetches provisioning_key");
        assert_eq!(prov_pk.len(), PROVISION_PUBLIC_KEY_LEN);
        assert_eq!(
            env.hedge_status(id, env.controller),
            Ok(HedgeStatus {
                state: HedgeState::AwaitingSecret,
                check_value: None,
            })
        );

        // Wrong ciphertext lengths are rejected and preserve `AwaitingSecret`.
        for bad_len in [
            0,
            PROVISION_CIPHERTEXT_LEN - 1,
            PROVISION_CIPHERTEXT_LEN + 1,
        ] {
            let err = env
                .provision(id, env.controller, vec![0xaa; bad_len])
                .expect_err("wrong ciphertext length must fail");
            assert!(
                matches!(err, HedgeError::InvalidArgument(_)),
                "{} wrong length {bad_len} returned {err:?}",
                kind.pkg_name()
            );
            assert_eq!(
                env.hedge_status(id, env.controller),
                Ok(HedgeStatus {
                    state: HedgeState::AwaitingSecret,
                    check_value: None,
                })
            );
        }

        // Flipped ciphertext byte fails HPKE opening and preserves `AwaitingSecret`.
        let mut rng = ChaCha20Rng::from_seed([0x10 + idx as u8; 32]);
        let valid_sealed =
            seal_provision(&prov_pk, id.as_slice(), &secret_a, &mut rng).expect("seal succeeds");
        assert_eq!(valid_sealed.len(), PROVISION_CIPHERTEXT_LEN);

        let mut flipped = valid_sealed.clone();
        *flipped.last_mut().unwrap() ^= 0x01;
        assert_eq!(
            env.provision(id, env.controller, flipped),
            Err(HedgeError::DecryptionFailed),
            "{} must reject tampered ciphertext",
            kind.pkg_name()
        );
        assert_eq!(
            env.hedge_status(id, env.controller),
            Ok(HedgeStatus {
                state: HedgeState::AwaitingSecret,
                check_value: None,
            })
        );

        // Ciphertext sealed to a different canister ID is rejected (HPKE info binding).
        let wrong_canister = principal(0xee);
        assert_ne!(wrong_canister, id);
        let wrong_target_sealed =
            seal_provision(&prov_pk, wrong_canister.as_slice(), &secret_a, &mut rng)
                .expect("seal to wrong canister succeeds");
        assert_eq!(
            env.provision(id, env.controller, wrong_target_sealed),
            Err(HedgeError::DecryptionFailed),
            "{} must reject ciphertext bound to a different canister ID",
            kind.pkg_name()
        );
        assert_eq!(
            env.hedge_status(id, env.controller),
            Ok(HedgeStatus {
                state: HedgeState::AwaitingSecret,
                check_value: None,
            })
        );

        // Valid sealed secret succeeds and transitions to `Ready` with `check_value(S)`.
        let status = env
            .provision(id, env.controller, valid_sealed)
            .expect("valid provision succeeds");
        assert_eq!(
            status,
            HedgeStatus {
                state: HedgeState::Ready,
                check_value: Some(expected_cv.clone()),
            }
        );

        // Immediately after provision, free public key query returns the 1,793-byte Falcon-1024 pk.
        let pk = env
            .query_public_key(id, kind, Principal::anonymous())
            .expect("free public key query succeeds immediately after provision");
        assert_eq!(pk.len(), PUBLIC_KEY_LEN);
        assert!(
            distinct_pks.insert(pk.clone()),
            "{} must derive a chain/canister-distinct public key",
            kind.pkg_name()
        );

        // Write-once enforcement: re-provisioning a DIFFERENT secret S2 is rejected.
        let prov_pk2 = env
            .provisioning_key(id, env.controller)
            .expect("controller fetches second provisioning_key");
        let sealed_b =
            seal_provision(&prov_pk2, id.as_slice(), &secret_b, &mut rng).expect("seal S2");
        assert_eq!(
            env.provision(id, env.controller, sealed_b),
            Err(HedgeError::InvalidArgument(
                "hedge secret already set".to_string()
            )),
            "{} must reject overwriting hedge secret with a different value",
            kind.pkg_name()
        );
        assert_eq!(
            env.hedge_status(id, env.controller),
            Ok(HedgeStatus {
                state: HedgeState::Ready,
                check_value: Some(expected_cv.clone()),
            })
        );

        // Idempotent re-provision of the SAME secret S succeeds and preserves the exact same pk.
        let prov_pk3 = env
            .provisioning_key(id, env.controller)
            .expect("controller fetches third provisioning_key");
        let sealed_same =
            seal_provision(&prov_pk3, id.as_slice(), &secret_a, &mut rng).expect("seal S again");
        assert_eq!(
            env.provision(id, env.controller, sealed_same),
            Ok(HedgeStatus {
                state: HedgeState::Ready,
                check_value: Some(expected_cv.clone()),
            })
        );
        let pk_after = env
            .query_public_key(id, kind, env.stranger)
            .expect("public key query still succeeds");
        assert_eq!(pk_after, pk);
    }
}

#[test]
fn finality_bitcoin_certify_final_pricing_and_heap_cache() {
    let env = TestEnv::new();
    let id = env.install(FinalityCanister::Bitcoin);
    env.provision_secret(id, &[0xb1; 32], [0x01; 32]);
    let pk = env
        .query_public_key(id, FinalityCanister::Bitcoin, Principal::anonymous())
        .expect("vkey succeeds");

    let (tx, proof) = bitcoin_mainnet_proof();
    let txid = tx.compute_txid().to_byte_array();
    let expected_msg = bitcoin_finality_message(&txid, BTC_MAINNET_HEIGHT);

    // Insufficient cycles -> rejected with 100% refund.
    let (res, refunded) = env.certify_pow(id, &proof, POW_CERTIFY_FEE - 1);
    let err = res.expect_err("insufficient cycles must fail");
    assert!(err.contains("5000000000"), "unexpected error: {err}");
    assert_eq!(refunded, POW_CERTIFY_FEE - 1);

    // Invalid work (4 extending headers instead of 6) -> exact 5B verification fee is charged
    // before running PoW verification, and excess cycles are refunded.
    let mut weak_proof = proof.clone();
    weak_proof.headers.truncate(4);
    let (res, refunded) = env.certify_pow(id, &weak_proof, 15_000_000_000);
    assert_eq!(res.unwrap_err(), "Input error: insufficient work");
    assert_eq!(refunded, 15_000_000_000 - POW_CERTIFY_FEE);

    // Valid mainnet 7-block proof with excess cycles -> exact 5B fee charged, excess refunded.
    let attached = 12_345_678_901u128;
    let (res, refunded) = env.certify_pow(id, &proof, attached);
    let cert1 = res.expect("valid bitcoin mainnet proof certifies");
    assert_eq!(cert1.block_height, BTC_MAINNET_HEIGHT);
    assert_eq!(cert1.signature.len(), SIGNATURE_LEN);
    assert_eq!(refunded, attached - POW_CERTIFY_FEE);
    assert!(verify_falcon_finality(
        Some(&pk),
        &expected_msg,
        &cert1.signature
    ));
    assert!(!verify_falcon_finality(
        Some(&pk),
        &bitcoin_finality_message(&txid, BTC_MAINNET_HEIGHT + 1),
        &cert1.signature
    ));
    assert!(!verify_falcon_finality(
        Some(&pk),
        &litecoin_finality_message(&txid, BTC_MAINNET_HEIGHT),
        &cert1.signature
    ));

    // Second certify_final proves heap-cached keypair: fresh valid signature AND canister
    // cycle balance increases (no 26.15B vetKD call).
    let balance_before = env.pic.cycle_balance(id);
    let (res2, refunded2) = env.certify_pow(id, &proof, POW_CERTIFY_FEE);
    let cert2 = res2.expect("second bitcoin certify_final succeeds");
    let balance_after = env.pic.cycle_balance(id);
    assert_eq!(refunded2, 0);
    assert_eq!(cert2.block_height, BTC_MAINNET_HEIGHT);
    assert_eq!(cert2.signature.len(), SIGNATURE_LEN);
    assert_ne!(
        cert2.signature, cert1.signature,
        "fresh raw_rand must produce a distinct signature"
    );
    assert!(verify_falcon_finality(
        Some(&pk),
        &expected_msg,
        &cert2.signature
    ));
    let delta = balance_after as i128 - balance_before as i128;
    assert!(
        balance_after > balance_before,
        "cached-key certify_final must increase canister cycle balance (before={balance_before}, after={balance_after}, delta={delta})"
    );
    eprintln!(
        "[finality_bitcoin] 2nd certify_final cycle delta: +{delta} (before={balance_before}, after={balance_after})"
    );
}

#[test]
fn finality_litecoin_certify_final_pricing_and_heap_cache() {
    let env = TestEnv::new();
    let id = env.install(FinalityCanister::Litecoin);
    env.provision_secret(id, &[0x1c; 32], [0x02; 32]);
    let pk = env
        .query_public_key(id, FinalityCanister::Litecoin, Principal::anonymous())
        .expect("vkey succeeds");

    let (tx, proof) = litecoin_mainnet_proof();
    let txid = tx.compute_txid().to_byte_array();
    let expected_msg = litecoin_finality_message(&txid, LTC_MAINNET_HEIGHT);

    // Insufficient cycles -> rejected with 100% refund.
    let (res, refunded) = env.certify_pow(id, &proof, POW_CERTIFY_FEE - 1);
    let err = res.expect_err("insufficient cycles must fail");
    assert!(err.contains("5000000000"), "unexpected error: {err}");
    assert_eq!(refunded, POW_CERTIFY_FEE - 1);

    // 5 total blocks (4 extending headers) -> exact 5B verification fee is charged before
    // running scrypt verification, and excess cycles are refunded.
    let mut weak_proof = proof.clone();
    weak_proof.headers.pop();
    let (res, refunded) = env.certify_pow(id, &weak_proof, 15_000_000_000);
    assert_eq!(res.unwrap_err(), "Input error: insufficient work");
    assert_eq!(refunded, 15_000_000_000 - POW_CERTIFY_FEE);

    // Valid mainnet 6-block proof with excess cycles -> exact 5B fee charged, excess refunded.
    let attached = 9_000_000_000u128;
    let (res, refunded) = env.certify_pow(id, &proof, attached);
    let cert1 = res.expect("valid litecoin mainnet proof certifies");
    assert_eq!(cert1.block_height, LTC_MAINNET_HEIGHT);
    assert_eq!(cert1.signature.len(), SIGNATURE_LEN);
    assert_eq!(refunded, attached - POW_CERTIFY_FEE);
    assert!(verify_falcon_finality(
        Some(&pk),
        &expected_msg,
        &cert1.signature
    ));
    assert!(!verify_falcon_finality(
        Some(&pk),
        &litecoin_finality_message(&txid, LTC_MAINNET_HEIGHT + 1),
        &cert1.signature
    ));
    assert!(!verify_falcon_finality(
        Some(&pk),
        &bitcoin_finality_message(&txid, LTC_MAINNET_HEIGHT),
        &cert1.signature
    ));

    // Second certify_final proves heap-cached keypair (no vetKD).
    let balance_before = env.pic.cycle_balance(id);
    let (res2, refunded2) = env.certify_pow(id, &proof, POW_CERTIFY_FEE);
    let cert2 = res2.expect("second litecoin certify_final succeeds");
    let balance_after = env.pic.cycle_balance(id);
    assert_eq!(refunded2, 0);
    assert_eq!(cert2.block_height, LTC_MAINNET_HEIGHT);
    assert_eq!(cert2.signature.len(), SIGNATURE_LEN);
    assert_ne!(cert2.signature, cert1.signature);
    assert!(verify_falcon_finality(
        Some(&pk),
        &expected_msg,
        &cert2.signature
    ));
    let delta = balance_after as i128 - balance_before as i128;
    assert!(
        balance_after > balance_before,
        "cached-key certify_final must increase canister cycle balance (before={balance_before}, after={balance_after}, delta={delta})"
    );
    eprintln!(
        "[finality_litecoin] 2nd certify_final cycle delta: +{delta} (before={balance_before}, after={balance_after})"
    );
}

#[test]
fn finality_cardano_cycle_pricing_and_mainnet_genesis_verification() {
    let env = TestEnv::new();
    let id = env.install(FinalityCanister::Cardano);
    env.provision_secret(id, &[0xca; 32], [0x03; 32]);
    let pk = env
        .query_public_key(id, FinalityCanister::Cardano, Principal::anonymous())
        .expect("vkey succeeds");
    assert_eq!(pk.len(), PUBLIC_KEY_LEN);

    assert!(!env.cardano_is_verified(id, CARDANO_GENESIS_HASH));

    // `add_certificates` charges `5B + 5B * n`; insufficient cycles for n=1 is rejected with full refund.
    let one_cert_fee = CARDANO_BASE_FEE + CARDANO_PER_CERT_FEE;
    let (res, refunded) = env.add_cardano_certificates(
        id,
        vec![CARDANO_GENESIS_CERTIFICATE.to_string()],
        one_cert_fee - 1,
    );
    let err = res.expect_err("insufficient cycles for add_certificates must fail");
    assert!(err.contains("10000000000"), "unexpected error: {err}");
    assert_eq!(refunded, one_cert_fee - 1);
    assert!(!env.cardano_is_verified(id, CARDANO_GENESIS_HASH));

    // Valid mainnet Mithril genesis certificate with excess cycles -> exact 10B charged, excess refunded.
    let attached = 15_000_000_000u128;
    let (res, refunded) =
        env.add_cardano_certificates(id, vec![CARDANO_GENESIS_CERTIFICATE.to_string()], attached);
    res.expect("mainnet genesis certificate verifies");
    assert_eq!(refunded, attached - one_cert_fee);
    assert!(env.cardano_is_verified(id, CARDANO_GENESIS_HASH));

    // Empty `add_certificates` (n=0) charges exact base fee 5B and refunds excess.
    let (res, refunded) = env.add_cardano_certificates(id, Vec::new(), 7_000_000_000);
    res.expect("empty add_certificates succeeds");
    assert_eq!(refunded, 7_000_000_000 - CARDANO_BASE_FEE);

    // `certify_final` checks `5B + 5B * n` before verifying; insufficient cycles for n=2 gets full refund.
    let two_cert_fee = CARDANO_BASE_FEE + 2 * CARDANO_PER_CERT_FEE;
    let proof_two = cardano_minimal_proof(vec!["{}".to_string(), "{}".to_string()]);
    let (res, refunded) = env.certify_cardano(id, &proof_two, two_cert_fee - 1);
    let err = res.expect_err("insufficient cycles for certify_final must fail");
    assert!(err.contains("15000000000"), "unexpected error: {err}");
    assert_eq!(refunded, two_cert_fee - 1);

    // Invalid/unverified transaction proof with sufficient cycles -> exact 5B verification fee
    // is charged before running Mithril verification, and excess cycles are refunded.
    let proof_zero = cardano_minimal_proof(Vec::new());
    let (res, refunded) = env.certify_cardano(id, &proof_zero, 10_000_000_000);
    assert!(res.unwrap_err().starts_with("Input error: "));
    assert_eq!(refunded, 10_000_000_000 - CARDANO_BASE_FEE);
}

#[test]
fn finality_cardano_certify_final_signing_and_heap_cache() {
    let fixture = cardano_certify_fixture();
    // Build before starting PocketIC so the PocketIC server never idles out during compilation.
    let wasm = build_cardano_test_override_wasm(&fixture.genesis_vk);
    let env = TestEnv::new();
    let id = env.install_wasm(&wasm, FinalityCanister::Cardano.init_arg(VETKD_KEY_NAME));
    env.provision_secret(id, &[0xca; 32], [0x03; 32]);
    let pk = env
        .query_public_key(id, FinalityCanister::Cardano, Principal::anonymous())
        .expect("vkey succeeds");
    assert_eq!(pk.len(), PUBLIC_KEY_LEN);

    let expected_hash: [u8; 32] = from_hex(&fixture.tx_body_hash)
        .try_into()
        .expect("32-byte tx_body_hash");
    let expected_msg = cardano_finality_message(&expected_hash);
    let full_proof = CardanoFinalityProof {
        tx: from_hex(&fixture.tx_hex),
        certificates: fixture.certificates.clone(),
        transactions_proof: fixture.transactions_proof.clone(),
    };

    // Valid 4-certificate Mithril chain + Merkle tx proof -> exact 5B + 4*5B = 25B charged,
    // excess refunded, and Falcon-1024 signature verifies under vkey.
    let four_cert_fee = CARDANO_BASE_FEE + 4 * CARDANO_PER_CERT_FEE;
    let attached = four_cert_fee + 5_000_000_000;
    let (res1, refunded1) = env.certify_cardano(id, &full_proof, attached);
    let cert1 = res1.expect("valid cardano Mithril proof certifies");
    assert_eq!(cert1.tx_body_hash, expected_hash.to_vec());
    assert_eq!(cert1.signature.len(), SIGNATURE_LEN);
    assert_eq!(refunded1, attached - four_cert_fee);
    assert!(verify_falcon_finality(
        Some(&pk),
        &expected_msg,
        &cert1.signature
    ));
    assert!(!verify_falcon_finality(
        Some(&pk),
        &cardano_finality_message(&[0x99; 32]),
        &cert1.signature
    ));
    assert!(!verify_falcon_finality(
        Some(&pk),
        &bitcoin_finality_message(&expected_hash, 104),
        &cert1.signature
    ));

    // Second certify_final reuses the verified certificate chain (n=0 -> 5B fee) and proves the
    // heap-cached keypair: distinct valid Falcon signature AND positive canister cycle delta.
    let cached_chain_proof = CardanoFinalityProof {
        tx: from_hex(&fixture.tx_hex),
        certificates: Vec::new(),
        transactions_proof: fixture.transactions_proof.clone(),
    };
    let balance_before = env.pic.cycle_balance(id);
    let (res2, refunded2) = env.certify_cardano(id, &cached_chain_proof, CARDANO_BASE_FEE);
    let cert2 = res2.expect("second cardano certify_final succeeds");
    let balance_after = env.pic.cycle_balance(id);
    assert_eq!(refunded2, 0);
    assert_eq!(cert2.tx_body_hash, expected_hash.to_vec());
    assert_eq!(cert2.signature.len(), SIGNATURE_LEN);
    assert_ne!(cert2.signature, cert1.signature);
    assert!(verify_falcon_finality(
        Some(&pk),
        &expected_msg,
        &cert2.signature
    ));
    let delta = balance_after as i128 - balance_before as i128;
    assert!(
        balance_after > balance_before,
        "cached-key certify_final must increase canister cycle balance (before={balance_before}, after={balance_after}, delta={delta})"
    );
    eprintln!(
        "[finality_cardano] 2nd certify_final cycle delta: +{delta} (before={balance_before}, after={balance_after})"
    );

    // Upgrading clears heap state; lazy re-derivation restores the exact same Falcon keypair.
    env.upgrade_wasm(id, &wasm, FinalityCanister::Cardano.upgrade_arg());
    let cert3 = retry_if_deriving(four_cert_fee, || {
        env.certify_cardano(id, &full_proof, four_cert_fee)
    });
    assert_eq!(cert3.tx_body_hash, expected_hash.to_vec());
    assert!(verify_falcon_finality(
        Some(&pk),
        &expected_msg,
        &cert3.signature
    ));
}

#[test]
fn scrolls_ethereum_certify_final_pricing_signature_cache_and_heap_cache() {
    let env = TestEnv::new();
    let bootstrap_slot = eth_fixture::aligned_bootstrap_slot(&env.pic);
    env.set_unix_time_secs(eth_fixture::slot_unix_secs(bootstrap_slot));
    let id = env.install(FinalityCanister::Ethereum);
    env.eth_reset_checkpoint(id, eth_fixture::bootstrap_bytes(bootstrap_slot));

    env.provision_secret(id, &[0xe7; 32], [0x04; 32]);
    let pk = env
        .query_public_key(id, FinalityCanister::Ethereum, Principal::anonymous())
        .expect("finality_public_key succeeds");

    let eth_tx_id_1 = [0x22u8; 32];
    let (sig_slot_1, proofs_1) =
        eth_fixture::certify_proofs(bootstrap_slot + 32, &eth_tx_id_1, 100, 150);
    env.set_unix_time_secs(eth_fixture::slot_unix_secs(sig_slot_1));

    // Insufficient cycles -> rejected with 100% refund.
    let (res, refunded) =
        env.certify_ethereum(id, eth_tx_id_1, Some(proofs_1.clone()), ETH_SIGN_FEE - 1);
    let err = res.expect_err("insufficient cycles must fail");
    assert!(err.contains("5000000000"), "unexpected error: {err}");
    assert_eq!(refunded, ETH_SIGN_FEE - 1);

    // Valid proof with excess cycles -> exact 5B charged, excess refunded, Falcon-1024 verifies.
    let attached = 8_500_000_000u128;
    let (res, refunded) = env.certify_ethereum(id, eth_tx_id_1, Some(proofs_1.clone()), attached);
    let sig1 = res.expect("valid ethereum finality proof certifies");
    assert_eq!(sig1.len(), SIGNATURE_LEN);
    assert_eq!(refunded, attached - ETH_SIGN_FEE);

    let msg1 = ethereum_finality_message(
        eth_fixture::CHAIN_ID,
        &eth_fixture::CHARMS_ADDR,
        &eth_tx_id_1,
    );
    assert!(verify_falcon_finality(Some(&pk), &msg1, &sig1));
    let wrong_msg = ethereum_finality_message(
        eth_fixture::CHAIN_ID,
        &eth_fixture::CHARMS_ADDR,
        &[0x99; 32],
    );
    assert!(!verify_falcon_finality(Some(&pk), &wrong_msg, &sig1));

    // Replaying the same (eth_tx_id_1, finalized_header) returns the cached signature for free.
    let (res_cached, refunded_cached) =
        env.certify_ethereum(id, eth_tx_id_1, Some(proofs_1), ETH_SIGN_FEE);
    assert_eq!(res_cached.expect("cached replay succeeds"), sig1);
    assert_eq!(refunded_cached, ETH_SIGN_FEE);

    // Certifying a fresh eth_tx_id_2 proves heap-cached keypair: fresh signature AND cycle
    // balance increases (no 26.15B vetKD call).
    let eth_tx_id_2 = [0x33u8; 32];
    let (sig_slot_2, proofs_2) =
        eth_fixture::certify_proofs(bootstrap_slot + 64, &eth_tx_id_2, 120, 180);
    env.set_unix_time_secs(eth_fixture::slot_unix_secs(sig_slot_2));

    let balance_before = env.pic.cycle_balance(id);
    let (res2, refunded2) = env.certify_ethereum(id, eth_tx_id_2, Some(proofs_2), ETH_SIGN_FEE);
    let sig2 = res2.expect("second ethereum certify_final succeeds");
    let balance_after = env.pic.cycle_balance(id);
    assert_eq!(refunded2, 0);
    assert_eq!(sig2.len(), SIGNATURE_LEN);
    assert_ne!(sig2, sig1);
    let msg2 = ethereum_finality_message(
        eth_fixture::CHAIN_ID,
        &eth_fixture::CHARMS_ADDR,
        &eth_tx_id_2,
    );
    assert!(verify_falcon_finality(Some(&pk), &msg2, &sig2));

    let delta = balance_after as i128 - balance_before as i128;
    assert!(
        balance_after > balance_before,
        "cached-key certify_final must increase canister cycle balance (before={balance_before}, after={balance_after}, delta={delta})"
    );
    eprintln!(
        "[scrolls_ethereum] 2nd certify_final cycle delta: +{delta} (before={balance_before}, after={balance_after})"
    );
}

fn retry_if_deriving<T>(
    expected_fee: u128,
    mut call: impl FnMut() -> (Result<T, String>, u128),
) -> T {
    for _ in 0..8 {
        match call() {
            (Ok(value), refunded) => {
                assert_eq!(refunded, 0);
                return value;
            }
            (Err(err), refunded)
                if err == "System error: finality key derivation already in progress; retry" =>
            {
                assert_eq!(refunded, expected_fee);
            }
            (Err(err), _) => panic!("unexpected immediate post-upgrade error: {err}"),
        }
    }
    panic!("certify_final stayed in KeyState::Deriving after 8 attempts");
}

#[test]
fn upgrade_persistence_warmup_lazy_rederivation_and_reinstall_reset_on_all_four_canisters() {
    let env = TestEnv::new();
    let secret = [0x5a; 32];
    let expected_cv = ByteBuf::from(check_value(&secret).to_vec());

    let bootstrap_slot = eth_fixture::aligned_bootstrap_slot(&env.pic);
    env.set_unix_time_secs(eth_fixture::slot_unix_secs(bootstrap_slot));

    let btc_id = env.install(FinalityCanister::Bitcoin);
    let ltc_id = env.install(FinalityCanister::Litecoin);
    let ada_id = env.install(FinalityCanister::Cardano);
    let eth_id = env.install(FinalityCanister::Ethereum);
    env.eth_reset_checkpoint(eth_id, eth_fixture::bootstrap_bytes(bootstrap_slot));

    let canisters = [
        (btc_id, FinalityCanister::Bitcoin),
        (ltc_id, FinalityCanister::Litecoin),
        (ada_id, FinalityCanister::Cardano),
        (eth_id, FinalityCanister::Ethereum),
    ];

    let mut pks_before = Vec::new();
    for (idx, &(id, kind)) in canisters.iter().enumerate() {
        env.provision_secret(id, &secret, [0x70 + idx as u8; 32]);
        let pk = env
            .query_public_key(id, kind, Principal::anonymous())
            .expect("initial public key query succeeds");
        assert_eq!(pk.len(), PUBLIC_KEY_LEN);
        pks_before.push(pk);
    }

    // --- Upgrade path A: immediate free post-upgrade query + zero-delay warmup timer ---
    for ((id, kind), pk_before) in canisters.iter().zip(&pks_before) {
        env.upgrade(*id, *kind);

        // Before running any ticks, hedge_status and free public key query must already match.
        assert_eq!(
            env.hedge_status(*id, env.controller),
            Ok(HedgeStatus {
                state: HedgeState::Ready,
                check_value: Some(expected_cv.clone()),
            }),
            "{} hedge_status must survive upgrade",
            kind.pkg_name()
        );
        let pk_immediate = env
            .query_public_key(*id, *kind, Principal::anonymous())
            .expect("post-upgrade public key query must succeed immediately from stable cache");
        assert_eq!(
            &pk_immediate,
            pk_before,
            "{} post-upgrade public key must match pre-upgrade key",
            kind.pkg_name()
        );
    }

    // Tick PocketIC so the zero-delay post-upgrade warmup timers re-derive (sk, pk) onto the heap.
    for _ in 0..10 {
        env.pic.tick();
    }

    let (btc_tx, btc_proof) = bitcoin_mainnet_proof();
    let btc_msg =
        bitcoin_finality_message(&btc_tx.compute_txid().to_byte_array(), BTC_MAINNET_HEIGHT);
    let (ltc_tx, ltc_proof) = litecoin_mainnet_proof();
    let ltc_msg =
        litecoin_finality_message(&ltc_tx.compute_txid().to_byte_array(), LTC_MAINNET_HEIGHT);

    // Warm post-upgrade certify_final on BTC, LTC, ETH must sign under pk_before AND increase
    // cycle balance (confirming warmup already hydrated the heap cache before certify_final ran).
    let btc_bal_before = env.pic.cycle_balance(btc_id);
    let (btc_cert, btc_refund) = env.certify_pow(btc_id, &btc_proof, POW_CERTIFY_FEE);
    let btc_cert = btc_cert.expect("warm post-upgrade btc certify_final succeeds");
    let btc_bal_after = env.pic.cycle_balance(btc_id);
    assert_eq!(btc_refund, 0);
    assert!(verify_falcon_finality(
        Some(&pks_before[0]),
        &btc_msg,
        &btc_cert.signature
    ));
    assert!(
        btc_bal_after > btc_bal_before,
        "btc warmup timer should have hydrated heap cache before certify_final"
    );

    let ltc_bal_before = env.pic.cycle_balance(ltc_id);
    let (ltc_cert, ltc_refund) = env.certify_pow(ltc_id, &ltc_proof, POW_CERTIFY_FEE);
    let ltc_cert = ltc_cert.expect("warm post-upgrade ltc certify_final succeeds");
    let ltc_bal_after = env.pic.cycle_balance(ltc_id);
    assert_eq!(ltc_refund, 0);
    assert!(verify_falcon_finality(
        Some(&pks_before[1]),
        &ltc_msg,
        &ltc_cert.signature
    ));
    assert!(
        ltc_bal_after > ltc_bal_before,
        "ltc warmup timer should have hydrated heap cache before certify_final"
    );

    let eth_tx_warm = [0x41u8; 32];
    let (eth_sig_slot_warm, eth_proofs_warm) =
        eth_fixture::certify_proofs(bootstrap_slot + 32, &eth_tx_warm, 100, 150);
    env.set_unix_time_secs(eth_fixture::slot_unix_secs(eth_sig_slot_warm));
    let eth_bal_before = env.pic.cycle_balance(eth_id);
    let (eth_sig_warm, eth_refund) =
        env.certify_ethereum(eth_id, eth_tx_warm, Some(eth_proofs_warm), ETH_SIGN_FEE);
    let eth_sig_warm = eth_sig_warm.expect("warm post-upgrade eth certify_final succeeds");
    let eth_bal_after = env.pic.cycle_balance(eth_id);
    assert_eq!(eth_refund, 0);
    let eth_msg_warm = ethereum_finality_message(
        eth_fixture::CHAIN_ID,
        &eth_fixture::CHARMS_ADDR,
        &eth_tx_warm,
    );
    assert!(verify_falcon_finality(
        Some(&pks_before[3]),
        &eth_msg_warm,
        &eth_sig_warm
    ));
    assert!(
        eth_bal_after > eth_bal_before,
        "eth warmup timer should have hydrated heap cache before certify_final"
    );

    // --- Upgrade path B: immediate post-upgrade certify_final without ticking ---
    // Without manual ticks, the forwarder's inter-canister call either lazily drives
    // `ensure_keypair` itself or hits the concurrent-fetch guard while the zero-delay warmup
    // timer is in `KeyState::Deriving`, then succeeds immediately on retry.
    env.upgrade(btc_id, FinalityCanister::Bitcoin);
    let btc_lazy = retry_if_deriving(POW_CERTIFY_FEE, || {
        env.certify_pow(btc_id, &btc_proof, POW_CERTIFY_FEE)
    });
    assert!(verify_falcon_finality(
        Some(&pks_before[0]),
        &btc_msg,
        &btc_lazy.signature
    ));
    let btc_bal_before = env.pic.cycle_balance(btc_id);
    let (btc_cached, btc_cached_refund) = env.certify_pow(btc_id, &btc_proof, POW_CERTIFY_FEE);
    assert!(verify_falcon_finality(
        Some(&pks_before[0]),
        &btc_msg,
        &btc_cached.expect("cached btc call succeeds").signature
    ));
    assert_eq!(btc_cached_refund, 0);
    assert!(env.pic.cycle_balance(btc_id) > btc_bal_before);

    env.upgrade(ltc_id, FinalityCanister::Litecoin);
    let ltc_lazy = retry_if_deriving(POW_CERTIFY_FEE, || {
        env.certify_pow(ltc_id, &ltc_proof, POW_CERTIFY_FEE)
    });
    assert!(verify_falcon_finality(
        Some(&pks_before[1]),
        &ltc_msg,
        &ltc_lazy.signature
    ));
    let ltc_bal_before = env.pic.cycle_balance(ltc_id);
    let (ltc_cached, ltc_cached_refund) = env.certify_pow(ltc_id, &ltc_proof, POW_CERTIFY_FEE);
    assert!(verify_falcon_finality(
        Some(&pks_before[1]),
        &ltc_msg,
        &ltc_cached.expect("cached ltc call succeeds").signature
    ));
    assert_eq!(ltc_cached_refund, 0);
    assert!(env.pic.cycle_balance(ltc_id) > ltc_bal_before);

    env.upgrade(eth_id, FinalityCanister::Ethereum);
    let eth_tx_lazy = [0x42u8; 32];
    let (eth_sig_slot_lazy, eth_proofs_lazy) =
        eth_fixture::certify_proofs(bootstrap_slot + 64, &eth_tx_lazy, 120, 180);
    env.set_unix_time_secs(eth_fixture::slot_unix_secs(eth_sig_slot_lazy));
    let eth_lazy = retry_if_deriving(ETH_SIGN_FEE, || {
        env.certify_ethereum(
            eth_id,
            eth_tx_lazy,
            Some(eth_proofs_lazy.clone()),
            ETH_SIGN_FEE,
        )
    });
    let eth_msg_lazy = ethereum_finality_message(
        eth_fixture::CHAIN_ID,
        &eth_fixture::CHARMS_ADDR,
        &eth_tx_lazy,
    );
    assert!(verify_falcon_finality(
        Some(&pks_before[3]),
        &eth_msg_lazy,
        &eth_lazy
    ));
    let eth_tx_cached = [0x43u8; 32];
    let (eth_sig_slot_cached, eth_proofs_cached) =
        eth_fixture::certify_proofs(bootstrap_slot + 96, &eth_tx_cached, 140, 210);
    env.set_unix_time_secs(eth_fixture::slot_unix_secs(eth_sig_slot_cached));
    let eth_bal_before = env.pic.cycle_balance(eth_id);
    let (eth_cached, eth_cached_refund) =
        env.certify_ethereum(eth_id, eth_tx_cached, Some(eth_proofs_cached), ETH_SIGN_FEE);
    let eth_msg_cached = ethereum_finality_message(
        eth_fixture::CHAIN_ID,
        &eth_fixture::CHARMS_ADDR,
        &eth_tx_cached,
    );
    assert!(verify_falcon_finality(
        Some(&pks_before[3]),
        &eth_msg_cached,
        &eth_cached.expect("cached eth call succeeds")
    ));
    assert_eq!(eth_cached_refund, 0);
    assert!(env.pic.cycle_balance(eth_id) > eth_bal_before);

    // --- Reinstall reset + deterministic key recovery with the same secret S (all 4 canisters) ---
    for (idx, (&(id, kind), pk_before)) in canisters.iter().zip(&pks_before).enumerate() {
        env.reinstall(id, kind);

        assert_eq!(
            env.hedge_status(id, env.controller),
            Ok(HedgeStatus {
                state: HedgeState::WaitingForProvisioningKey,
                check_value: None,
            }),
            "{} reinstall must clear hedge secret",
            kind.pkg_name()
        );
        let err = env
            .query_public_key(id, kind, Principal::anonymous())
            .expect_err("reinstalled canister must refuse public key query");
        assert!(
            err.contains("not provisioned"),
            "{} unexpected post-reinstall error: {err}",
            kind.pkg_name()
        );

        let status = env.provision_secret(id, &secret, [0x90 + idx as u8; 32]);
        assert_eq!(
            status,
            HedgeStatus {
                state: HedgeState::Ready,
                check_value: Some(expected_cv.clone()),
            }
        );
        let pk_recovered = env
            .query_public_key(id, kind, Principal::anonymous())
            .expect("re-provisioned canister returns public key");
        assert_eq!(
            &pk_recovered,
            pk_before,
            "{} re-provisioning same S must reproduce exact same 1,793-byte Falcon-1024 public key",
            kind.pkg_name()
        );
    }
}
